//! Decides when cells leave and when a session stops, independently of the traffic inside.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Result};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use rand::Rng;
use x_wing::EncapsulationKey;

use crate::cell::{BODY_SIZE, CELL_SIZE, Cell, Frame, Sealer};

/// Rates a node may ask for. A short, network-wide list: a custom rate would identify the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RateTier {
    /// 50 kbit/s, one cell every 192 ms.
    Kbps50 = 0,
    /// 250 kbit/s, one cell every 38.4 ms.
    Kbps250 = 1,
    /// 1 Mbit/s, one cell every 9.6 ms.
    Mbps1 = 2,
    /// 3 Mbit/s, one cell every 3.2 ms.
    Mbps3 = 3,
}

impl RateTier {
    /// Reads the tier byte of a node descriptor.
    pub fn from_byte(byte: u8) -> Option<Self> {
        [Self::Kbps50, Self::Kbps250, Self::Mbps1, Self::Mbps3]
            .into_iter()
            .find(|tier| *tier as u8 == byte)
    }

    /// Average time between two cells.
    pub fn mean_interval(self) -> Duration {
        let bits_per_second: u64 = match self {
            Self::Kbps50 => 50_000,
            Self::Kbps250 => 250_000,
            Self::Mbps1 => 1_000_000,
            Self::Mbps3 => 3_000_000,
        };
        Duration::from_nanos(CELL_SIZE as u64 * 8 * 1_000_000_000 / bits_per_second)
    }
}

/// Every session begins with this many hellos, in case some are lost.
const FIRST_HELLOS: u64 = 3;
/// After that, one hello is sent this often. It lets a session recover from a long interruption.
const HELLO_INTERVAL: Duration = Duration::from_secs(60);

/// How the time between two cells is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Timing {
    /// No time padding: real cells leave as soon as there is data. Baseline for the attacks.
    Burst,
    /// Always the mean interval, as drawn in issue #5.
    Constant,
    /// A fresh random interval per cell, with the same mean.
    Jittered,
}

impl Timing {
    /// Draws the gap before the next cell.
    ///
    /// Jitter is the sum of two uniform draws, giving gaps between 0.1 and 1.9 times the mean.
    /// The resulting density fades to zero at both ends: with a plain uniform draw, any gap just
    /// past the edge would betray a delayed timer.
    pub fn next_gap(self, mean_interval: Duration, rng: &mut impl Rng) -> Duration {
        match self {
            Self::Burst => Duration::ZERO,
            Self::Constant => mean_interval,
            Self::Jittered => mean_interval
                .mul_f64(1.0 + rng.random_range(-0.45..0.45) + rng.random_range(-0.45..0.45)),
        }
    }
}

/// How a session hides where the real traffic begins and ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopPolicy {
    /// Up to `max_cells` random decoys before and after the data, as drawn in issue #5.
    RandomEnds {
        /// Largest number of decoys at each end.
        max_cells: u64,
    },
    /// Continue until the session is `smallest`, 2x, 4x, 8x... cells long.
    Buckets {
        /// Length of the shortest session.
        smallest: u64,
    },
    /// Never stop while the node runs.
    AlwaysOn,
    /// Stop after exactly this many cells even if data remains. Only used to run experiments.
    Fixed {
        /// Session length.
        cells: u64,
    },
}

impl StopPolicy {
    /// The padding drawn in issue #5: 0 to 2 seconds of decoys at each end.
    pub fn random_ends(tier: RateTier) -> Self {
        let max_cells = Duration::from_secs(2).div_duration_f64(tier.mean_interval()) as u64;
        Self::RandomEnds { max_cells }
    }

    /// Number of decoys to send before the first real cell.
    pub fn leading_cells(self, rng: &mut impl Rng) -> u64 {
        match self {
            Self::RandomEnds { max_cells } => rng.random_range(0..=max_cells),
            _ => 0,
        }
    }

    /// Total session length, given that the data ended after `cells_so_far` cells.
    pub fn final_length(self, cells_so_far: u64, rng: &mut impl Rng) -> u64 {
        match self {
            Self::RandomEnds { max_cells } => cells_so_far + rng.random_range(0..=max_cells),
            Self::Buckets { smallest } => {
                smallest * cells_so_far.div_ceil(smallest).next_power_of_two()
            }
            Self::AlwaysOn => u64::MAX,
            Self::Fixed { cells } => cells,
        }
    }
}

/// Everything an observer can learn about a session's shape.
#[derive(Debug, Clone, Copy)]
pub struct Shape {
    /// Average time between two cells.
    pub mean_interval: Duration,
    /// How individual gaps are chosen.
    pub timing: Timing,
    /// How the session length is chosen.
    pub stop: StopPolicy,
}

/// Traffic handed over by the local application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    /// Bytes of the current stream.
    Data(Vec<u8>),
    /// The application closed the current stream.
    End,
    /// The connection to the application failed in the middle of the current stream.
    Abort,
}

/// Cells sent during one session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SessionReport {
    /// All cells, including the hello and decoys.
    pub total_cells: u64,
    /// Cells that carried application data.
    pub data_cells: u64,
    /// Cells the operating system refused to send. They count as lost on the way: ending the
    /// session instead would show an observer that something went wrong.
    pub failed_sends: u64,
}

impl SessionReport {
    fn record(&mut self, sent: Result<()>) {
        self.total_cells += 1;
        self.failed_sends += u64::from(sent.is_err());
    }
}

/// Where cells leave the node.
pub trait Wire {
    /// Sends one cell without waiting for the other side.
    fn send_cell(&self, cell: &Cell) -> Result<()>;
}

/// Sends cells to another node over UDP.
///
/// The socket stays unconnected: a connected one reports ICMP errors, which anyone can forge.
pub struct UdpWire {
    socket: UdpSocket,
    destination: SocketAddr,
}

impl UdpWire {
    /// Opens a new local port, so that sessions do not share a source address.
    pub fn new(destination: SocketAddr) -> Result<Self> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        Ok(Self {
            socket,
            destination,
        })
    }
}

impl Wire for UdpWire {
    fn send_cell(&self, cell: &Cell) -> Result<()> {
        self.socket.send_to(cell, self.destination).map(|_| ())
    }
}

/// Forwards one application connection into the shaper's queue until either side closes.
///
/// Whenever the application was quiet for `patience`, `is_replaced` decides whether to give up on
/// it. The stream then ends as aborted, because nobody knows whether more was coming.
pub fn pump_stream(
    mut stream: TcpStream,
    queue: &SyncSender<AppEvent>,
    patience: Duration,
    mut is_replaced: impl FnMut() -> bool,
) {
    if stream.set_read_timeout(Some(patience)).is_err() {
        let _ = queue.send(AppEvent::Abort);
        return;
    }
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let event = match stream.read(&mut chunk) {
            Ok(0) => AppEvent::End,
            Ok(length) => AppEvent::Data(chunk[..length].to_vec()),
            Err(error) => match error.kind() {
                ErrorKind::Interrupted => continue,
                ErrorKind::WouldBlock | ErrorKind::TimedOut if !is_replaced() => continue,
                _ => AppEvent::Abort,
            },
        };
        let is_last = !matches!(event, AppEvent::Data(_));
        // A send error means that the shaper is gone.
        if queue.send(event).is_err() || is_last {
            return;
        }
    }
}

/// Application bytes that are waiting for a cell.
struct Backlog<'a> {
    queue: &'a Receiver<AppEvent>,
    bytes: VecDeque<u8>,
    /// How the current stream ended, until that has been sent.
    ending: Option<Frame>,
    closed: bool,
}

impl Backlog<'_> {
    fn push(&mut self, event: AppEvent) {
        match event {
            AppEvent::Data(bytes) => self.bytes.extend(bytes),
            AppEvent::End => self.ending = Some(Frame::End),
            AppEvent::Abort => self.ending = Some(Frame::Abort),
        }
    }

    /// Takes the next real frame if one is ready, without ever waiting for the application.
    fn next_frame(&mut self) -> Option<Frame> {
        while self.ending.is_none() && !self.closed && self.bytes.len() < BODY_SIZE {
            match self.queue.try_recv() {
                Ok(event) => self.push(event),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => self.closed = true,
            }
        }
        if !self.bytes.is_empty() {
            let length = self.bytes.len().min(BODY_SIZE);
            return Some(Frame::Data(self.bytes.drain(..length).collect()));
        }
        self.ending.take()
    }
}

fn sleep_until(deadline: Instant) {
    thread::sleep(deadline.saturating_duration_since(Instant::now()));
}

/// Sends one session over `wire` and returns when its [`StopPolicy`] says so,
/// or when `queue` is closed and drained.
///
/// `first_event` is what made the caller start the session, if anything did.
pub fn run_session(
    wire: &impl Wire,
    recipient: &EncapsulationKey,
    shape: &Shape,
    first_event: Option<AppEvent>,
    queue: &Receiver<AppEvent>,
) -> SessionReport {
    let mut backlog = Backlog {
        queue,
        bytes: VecDeque::new(),
        ending: None,
        closed: false,
    };
    if let Some(event) = first_event {
        backlog.push(event);
    }
    let mut sealer = Sealer::new(recipient);
    let mut report = SessionReport::default();
    report.record(wire.send_cell(&sealer.hello()));
    if shape.timing == Timing::Burst {
        send_unshaped(wire, &mut sealer, &mut backlog, &mut report);
        return report;
    }

    // The thread-local generator is cryptographically secure. With a predictable one, an
    // observer could compute the intended gaps and subtract them.
    let mut rng = rand::rng();
    let leading_cells = shape.stop.leading_cells(&mut rng);
    let length_while_busy = match shape.stop {
        StopPolicy::Fixed { cells } => cells,
        _ => u64::MAX,
    };
    let mut final_length = length_while_busy;
    // Sealing happens this long before the deadline, so that a cell's content cannot influence
    // the moment it is sent.
    let preparation_time = (shape.mean_interval / 4).min(Duration::from_millis(1));
    let cells_per_hello = HELLO_INTERVAL.div_duration_f64(shape.mean_interval) as u64;
    let mut deadline = Instant::now();

    while report.total_cells < final_length {
        deadline += shape.timing.next_gap(shape.mean_interval, &mut rng);
        sleep_until(deadline - preparation_time);

        let is_hello =
            report.total_cells < FIRST_HELLOS || report.total_cells.is_multiple_of(cells_per_hello);
        let frame = if is_hello || report.total_cells < FIRST_HELLOS + leading_cells {
            None
        } else {
            backlog.next_frame()
        };
        match &frame {
            Some(Frame::Data(_)) => {
                report.data_cells += 1;
                final_length = length_while_busy;
            }
            None if !backlog.closed || final_length != u64::MAX => {}
            None if shape.stop == StopPolicy::AlwaysOn => break,
            // The stream ended, or its queue closed without a proper end.
            _ => final_length = shape.stop.final_length(report.total_cells + 1, &mut rng),
        }
        let cell = if is_hello {
            sealer.hello()
        } else {
            sealer.seal(&frame.unwrap_or(Frame::Decoy))
        };

        sleep_until(deadline);
        report.record(wire.send_cell(&cell));

        // After a stall, resume the normal pace. Catching up in a burst would reveal the stall.
        let now = Instant::now();
        if now.duration_since(deadline) > shape.mean_interval {
            deadline = now;
        }
    }
    report
}

/// Sends real cells at full speed and no decoys: size padding alone, as in PoC 12.
fn send_unshaped(
    wire: &impl Wire,
    sealer: &mut Sealer,
    backlog: &mut Backlog,
    report: &mut SessionReport,
) {
    loop {
        while let Some(frame) = backlog.next_frame() {
            report.record(wire.send_cell(&sealer.seal(&frame)));
            match frame {
                Frame::Data(_) => report.data_cells += 1,
                _ => return,
            }
        }
        match backlog.queue.recv() {
            Ok(event) => backlog.push(event),
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::{Opened, Opener};
    use std::cell::RefCell;
    use std::sync::mpsc::sync_channel;
    use x_wing::{Kem, XWingKem};

    const STALL: Duration = Duration::from_millis(50);

    /// Keeps the cells and their departure times instead of sending them.
    #[derive(Default)]
    struct Recorder {
        sent: RefCell<Vec<(Instant, Cell)>>,
        /// Sending this cell takes long, and then fails.
        trouble_at: Option<usize>,
    }

    impl Wire for Recorder {
        fn send_cell(&self, cell: &Cell) -> Result<()> {
            let index = self.sent.borrow().len();
            self.sent.borrow_mut().push((Instant::now(), *cell));
            if self.trouble_at == Some(index) {
                thread::sleep(STALL);
                return Err(ErrorKind::OutOfMemory.into());
            }
            Ok(())
        }
    }

    /// Runs one session for `events`, and returns the frames that each of its cells delivers.
    fn frames_per_cell(stop: StopPolicy, events: &[AppEvent]) -> Vec<Vec<Frame>> {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let shape = Shape {
            mean_interval: Duration::from_micros(100),
            timing: Timing::Jittered,
            stop,
        };
        let (queue_in, queue_out) = sync_channel(events.len());
        for event in &events[1..] {
            queue_in.send(event.clone()).unwrap();
        }
        // An endless session ends with its queue, any other one ends by itself.
        let _open_queue = (stop != StopPolicy::AlwaysOn).then_some(queue_in);
        let recorder = Recorder::default();
        let first_event = Some(events[0].clone());
        let report = run_session(&recorder, &public_key, &shape, first_event, &queue_out);

        let mut opener = Opener::new(secret_key, shape.mean_interval);
        let sent = recorder.sent.into_inner();
        assert_eq!(report.total_cells, sent.len() as u64);
        let frames: Vec<Vec<Frame>> = sent
            .iter()
            .map(
                |(_, cell)| match opener.open(([127, 0, 0, 1], 1).into(), cell, Instant::now()) {
                    Opened::Frames(_, frames) => frames,
                    _ => Vec::new(),
                },
            )
            .collect();
        let is_data = |frame: &&Frame| matches!(frame, Frame::Data(_));
        let data_cells = frames.iter().flatten().filter(is_data).count();
        assert_eq!(report.data_cells, data_cells as u64);
        frames
    }

    #[test]
    fn demonstrates_cells_leave_on_schedule_even_after_a_stall() {
        let (_, public_key) = XWingKem::generate_keypair();
        let interval = Duration::from_millis(5);
        let shape = Shape {
            mean_interval: interval,
            timing: Timing::Constant,
            stop: StopPolicy::Fixed { cells: 40 },
        };
        let recorder = Recorder {
            trouble_at: Some(20),
            ..Recorder::default()
        };
        // Plenty of data, which must not speed anything up.
        let first_event = Some(AppEvent::Data(vec![7; 100 * BODY_SIZE]));
        let (_queue_in, queue_out) = sync_channel(1);
        let report = run_session(&recorder, &public_key, &shape, first_event, &queue_out);
        assert_eq!((report.total_cells, report.failed_sends), (40, 1));

        let sent = recorder.sent.into_inner();
        for (index, (departure, _)) in sent.iter().enumerate() {
            let stall = if index > 20 { STALL } else { Duration::ZERO };
            let earliest = interval * index as u32 + stall;
            // Never early. How late a cell may be depends on the machine.
            assert!(*departure - sent[0].0 >= earliest, "cell {index}");
        }
    }

    #[test]
    fn a_session_is_padded_after_its_last_stream_and_loses_nothing() {
        let stream = |cells: usize| [AppEvent::Data(vec![7; cells * BODY_SIZE]), AppEvent::End];
        let buckets = StopPolicy::Buckets { smallest: 16 };
        // Hellos, data and the end take 3 + n + 1 cells.
        for (events, stop, length) in [
            (stream(12).to_vec(), buckets, 16),
            (stream(13).to_vec(), buckets, 32),
            // The second stream begins when the length for the first one is already chosen.
            ([stream(1), stream(20)].concat(), buckets, 32),
            (stream(5).to_vec(), StopPolicy::AlwaysOn, 9),
        ] {
            let frames = frames_per_cell(stop, &events);
            assert_eq!(frames.len(), length);
            let count = |wanted: &AppEvent| match wanted {
                AppEvent::Data(bytes) => bytes.len() / BODY_SIZE,
                _ => 1,
            };
            let expected: usize = events.iter().map(count).sum();
            assert_eq!(frames.iter().flatten().count(), expected);
        }
    }

    #[test]
    fn random_ends_hide_where_the_data_begins_and_ends() {
        let stop = StopPolicy::RandomEnds { max_cells: 50 };
        let events = [AppEvent::Data(b"hi".to_vec()), AppEvent::End];
        let (leading, trailing): (Vec<usize>, Vec<usize>) = (0..40)
            .map(|_| {
                let frames = frames_per_cell(stop, &events);
                let first = frames.iter().position(|f| !f.is_empty()).unwrap();
                let last = frames.iter().rposition(|f| !f.is_empty()).unwrap();
                (first - FIRST_HELLOS as usize, frames.len() - 1 - last)
            })
            .unzip();
        for decoys in [leading, trailing] {
            assert!(decoys.iter().all(|count| *count <= 50));
            // Chance fails this about once in 10^26 runs.
            assert!(decoys.iter().any(|count| *count > 10));
        }
    }

    #[test]
    fn a_session_survives_the_loss_of_all_but_one_hello() {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let shape = Shape {
            mean_interval: Duration::from_millis(1),
            timing: Timing::Jittered,
            stop: StopPolicy::Buckets { smallest: 16 },
        };
        let (queue_in, queue_out) = sync_channel(2);
        queue_in.send(AppEvent::Data(b"hi".to_vec())).unwrap();
        queue_in.send(AppEvent::End).unwrap();
        let recorder = Recorder::default();
        run_session(&recorder, &public_key, &shape, None, &queue_out);

        let mut opener = Opener::new(secret_key, shape.mean_interval);
        let mut delivered = Vec::new();
        for (_, cell) in &recorder.sent.borrow()[FIRST_HELLOS as usize - 1..] {
            if let Opened::Frames(_, frames) =
                opener.open(([127, 0, 0, 1], 1).into(), cell, Instant::now())
            {
                delivered.extend(frames);
            }
        }
        assert_eq!(delivered, [Frame::Data(b"hi".to_vec()), Frame::End]);
    }

    #[test]
    fn jitter_keeps_the_mean_rate_and_stays_in_bounds() {
        let interval = Duration::from_millis(10);
        let mut rng = rand::rng();
        let gaps: Vec<Duration> = (0..20_000)
            .map(|_| Timing::Jittered.next_gap(interval, &mut rng))
            .collect();
        let average = gaps.iter().sum::<Duration>() / gaps.len() as u32;
        assert!(average.abs_diff(interval) < Duration::from_micros(200));
        assert!(gaps.iter().all(|gap| *gap >= interval / 10));
        assert!(gaps.iter().all(|gap| *gap <= interval * 19 / 10));
    }

    #[test]
    fn bucketed_sessions_have_few_possible_lengths() {
        let stop = StopPolicy::Buckets { smallest: 512 };
        let mut rng = rand::rng();
        for (needed, expected) in [(1, 512), (512, 512), (513, 1024), (1025, 2048)] {
            assert_eq!(stop.final_length(needed, &mut rng), expected);
        }
    }
}
