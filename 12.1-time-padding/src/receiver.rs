//! Node B: strips the padding and forwards each stream to the local service.

use std::collections::HashMap;
use std::fs;
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver as QueueOutput, RecvTimeoutError, SyncSender, sync_channel};
use std::thread;
use std::time::{Duration, Instant};

use socket2::SockRef;
use x_wing::{Kem, XWingKem};

use crate::cell::{CELL_SIZE, Frame, NodeDescriptor, Opened, Opener, SessionId};
use crate::shaper::RateTier;

/// Streams that may be written to the local service at once. Each one takes a thread, and without
/// a limit a sender could open streams until the node runs out of them.
const MAX_STREAMS: usize = 256;
/// Places that every session may use. It gets more only while over half of all places are free, so
/// that one sender cannot take them all, and a burst of small streams still works on a quiet node.
const STREAMS_PER_SESSION: usize = 4;
/// A stream keeps its place for at least this long. Every connection to the service uses up a local
/// port for a while after it closes, and without a pause senders could use up all of them.
const MIN_STREAM_TIME: Duration = Duration::from_secs(1);
/// Cells that wait for a slow service before its stream is dropped. Hostile senders can fill all of
/// them, so together with [`MAX_STREAMS`] this decides how much memory a node needs.
const STREAM_BACKLOG: usize = 256;
/// Bytes the kernel should buffer for the node. macOS already grants most of this by default.
const SOCKET_BUFFER: usize = 1024 * 1024;
/// Datagrams that wait to be processed.
const ARRIVAL_BACKLOG: usize = 4096;
/// How long the local service may block a connection attempt or a write.
const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);
/// Answer bytes to read before each write, at most. Far more than the write itself, so a service may
/// answer with much more than it receives.
const MAX_READY_ANSWER: u64 = 256 * 1024;
/// How long a service may keep answering after a stream ended. Without a limit, a sender could ask
/// for an endless answer and keep its place even after its session is gone.
const MAX_ANSWER_TIME: Duration = Duration::from_secs(60);
/// How long to wait before a stream that was cut off is reset. A service that was stuck and catches
/// up at that very moment can miss the reset, at least on macOS, and would then wait forever.
const RESET_DELAY: Duration = Duration::from_secs(1);
/// How often the streams of silent sessions are cleaned up.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(1);
/// How often the receiving node may print what happened. Strangers decide how many sessions and
/// streams there are, so a line for each would let them fill the disk.
const STATUS_INTERVAL: Duration = Duration::from_secs(10);

/// How the streams that reached the service ended. Their threads do the counting, because only they
/// know whether the service got everything.
#[derive(Debug, Default)]
struct Endings {
    complete: AtomicU64,
    /// The sender aborted, data was lost on the way, or the service failed or was too slow.
    cut_off: AtomicU64,
}

/// The state of Node B.
struct Receiver {
    opener: Opener,
    service: SocketAddr,
    /// Streams in progress. `None` marks a stream that failed; the rest of it is discarded.
    streams: HashMap<SessionId, Option<SyncSender<Frame>>>,
    /// Every stream thread holds a clone, so the reference count tells how many are running.
    running_streams: Arc<()>,
    /// The same for the streams of each session.
    running_per_session: HashMap<SessionId, Arc<()>>,
    /// The next three are counted since the last status line.
    new_sessions: u64,
    /// Streams that found no free place.
    dropped_streams: u64,
    endings: Arc<Endings>,
    status_printed_at: Option<Instant>,
}

impl Receiver {
    fn new(opener: Opener, service: SocketAddr) -> Self {
        Self {
            opener,
            service,
            streams: HashMap::new(),
            running_streams: Arc::new(()),
            running_per_session: HashMap::new(),
            new_sessions: 0,
            dropped_streams: 0,
            endings: Arc::default(),
            status_printed_at: None,
        }
    }

    fn handle(&mut self, source: SocketAddr, datagram: &[u8], now: Instant) {
        match self.opener.open(source, datagram, now) {
            Opened::NewSession(_) => self.new_sessions += 1,
            Opened::Frames(session, frames) => {
                for frame in frames {
                    self.forward(session, frame);
                }
            }
            Opened::Rejected => {}
        }
    }

    fn forward(&mut self, session: SessionId, frame: Frame) {
        let is_last = matches!(frame, Frame::End | Frame::Abort);
        if !self.streams.contains_key(&session) && !is_last {
            let stream = self.connect_to_service(session);
            self.dropped_streams += u64::from(stream.is_none());
            self.streams.insert(session, stream);
        }
        if let Some(stream) = self.streams.get_mut(&session) {
            // Never wait here: one slow service must not delay every other session.
            if stream.as_ref().is_some_and(|s| s.try_send(frame).is_err()) {
                // The service failed or is too slow.
                *stream = None;
            }
        }
        if is_last {
            self.streams.remove(&session);
        }
    }

    /// Starts a thread that writes one stream to the local service.
    fn connect_to_service(&mut self, session: SessionId) -> Option<SyncSender<Frame>> {
        let of_session = self.running_per_session.entry(session).or_default();
        // One reference belongs to the node itself.
        let running = Arc::strong_count(&self.running_streams) - 1;
        let has_share_left = Arc::strong_count(of_session) <= STREAMS_PER_SESSION;
        if running >= MAX_STREAMS || (running >= MAX_STREAMS / 2 && !has_share_left) {
            return None;
        }
        let (frames_in, frames_out) = sync_channel(STREAM_BACKLOG);
        let service = self.service;
        let endings = Arc::clone(&self.endings);
        let place = (Arc::clone(&self.running_streams), Arc::clone(of_session));
        thread::Builder::new()
            .spawn(move || {
                let _place = place;
                let started = Instant::now();
                let mut stream = connect(service);
                // The node notices when the queue is closed.
                let is_complete = stream
                    .as_mut()
                    .is_ok_and(|stream| write_stream(stream, frames_out).is_ok());
                match stream {
                    Ok(stream) if is_complete => {
                        endings.complete.fetch_add(1, Ordering::Relaxed);
                        discard_answer(stream, MAX_ANSWER_TIME);
                    }
                    cut_off => {
                        endings.cut_off.fetch_add(1, Ordering::Relaxed);
                        thread::sleep(RESET_DELAY);
                        drop(cut_off);
                    }
                }
                thread::sleep(MIN_STREAM_TIME.saturating_sub(started.elapsed()));
            })
            .ok()?;
        Some(frames_in)
    }

    /// Cuts off the streams of sessions that fell silent.
    fn drop_silent_streams(&mut self, now: Instant) {
        self.running_per_session
            .retain(|_, running| Arc::strong_count(running) > 1);
        for session in self.opener.cut_off_silent_sessions(now) {
            self.streams.remove(&session);
        }
    }

    /// Returns a status line if something happened and the last one is long enough ago.
    fn status_line(&mut self, now: Instant) -> Option<String> {
        let is_too_early = self
            .status_printed_at
            .is_some_and(|last| now.duration_since(last) < STATUS_INTERVAL);
        if is_too_early {
            return None;
        }
        let counts = [
            std::mem::take(&mut self.new_sessions),
            self.endings.complete.swap(0, Ordering::Relaxed),
            self.endings.cut_off.swap(0, Ordering::Relaxed),
            std::mem::take(&mut self.dropped_streams),
        ];
        if counts == [0; 4] {
            return None;
        }
        self.status_printed_at = Some(now);
        let [sessions, complete, cut_off, dropped] = counts;
        Some(format!(
            "{sessions} new sessions, {complete} streams complete, {cut_off} cut off, \
             {dropped} dropped"
        ))
    }
}

/// Connects to the local service. Unless [`write_stream`] succeeds, the connection is reset instead
/// of closed. Otherwise the service would take a stream that was cut off for a complete one.
fn connect(service: SocketAddr) -> Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&service, SERVICE_TIMEOUT)?;
    stream.set_write_timeout(Some(SERVICE_TIMEOUT))?;
    SockRef::from(&stream).set_linger(Some(Duration::ZERO))?;
    Ok(stream)
}

/// Writes one stream to the local service. Fails unless the stream ends with [`Frame::End`].
fn write_stream(stream: &mut TcpStream, frames: QueueOutput<Frame>) -> Result<()> {
    for frame in frames {
        match frame {
            Frame::Data(body) => {
                discard_ready_answers(stream)?;
                stream.write_all(&body)?;
            }
            Frame::End => {
                SockRef::from(&*stream).set_linger(None)?;
                return stream.shutdown(Shutdown::Write);
            }
            Frame::Abort | Frame::Decoy => break,
        }
    }
    Err(ErrorKind::ConnectionAborted.into())
}

/// Reads what the service still answers after the stream ended, for at most `limit`.
///
/// Traffic flows one way, so an answer has nowhere to go. It still has to be read: closing a
/// connection with unread data can cut off what the service receives.
fn discard_answer(mut stream: TcpStream, limit: Duration) {
    let started = Instant::now();
    let mut answer = [0u8; 4096];
    if stream.set_read_timeout(Some(SERVICE_TIMEOUT)).is_ok() {
        while started.elapsed() < limit && stream.read(&mut answer).is_ok_and(|length| length > 0) {
        }
    }
}

/// Reads what the service has answered so far, without waiting for more.
///
/// A service that answers while it still receives would otherwise get stuck on its full buffers,
/// stop reading, and be cut off.
fn discard_ready_answers(stream: &mut TcpStream) -> Result<()> {
    stream.set_nonblocking(true)?;
    // Limited, because an endless answer must not keep the stream from being written. The error
    // that ends the copy usually means that nothing is left; a real one shows up in the next write.
    let _ = std::io::copy(&mut stream.take(MAX_READY_ANSWER), &mut std::io::sink());
    stream.set_nonblocking(false)
}

/// A datagram, its sender, and when it arrived.
type Arrival = (SocketAddr, Vec<u8>, Instant);

/// Empties the socket as fast as possible. Linux buffers fewer than 100 cells by default, so
/// without a thread of its own, a short delay elsewhere would already lose cells.
fn receive_datagrams(socket: &UdpSocket, arrivals: &SyncSender<Arrival>) -> Result<()> {
    // One byte more than a cell, so that longer datagrams are noticed and rejected.
    let mut buffer = [0u8; CELL_SIZE + 1];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((length, source)) => arrivals
                .send((source, buffer[..length].to_vec(), Instant::now()))
                .map_err(Error::other)?,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Runs Node B: writes its descriptor to `path`, then forwards whatever arrives on `udp_port`.
pub fn run_receiver(udp_port: u16, service_port: u16, path: &str, tier: RateTier) -> Result<()> {
    let (secret_key, public_key) = XWingKem::generate_keypair();
    let socket = UdpSocket::bind(("127.0.0.1", udp_port))?;
    fs::write(path, NodeDescriptor { public_key, tier }.to_bytes())?;
    println!("[Node B] listening on UDP {udp_port}, descriptor written to {path}");

    let mut receiver = Receiver::new(
        Opener::new(secret_key, tier.mean_interval()),
        ([127, 0, 0, 1], service_port).into(),
    );
    // Only a request: Linux grants about twice its default unless an administrator allows more.
    let _ = SockRef::from(&socket).set_recv_buffer_size(SOCKET_BUFFER);
    let (arrivals_in, arrivals_out) = sync_channel(ARRIVAL_BACKLOG);
    let socket_thread = thread::spawn(move || receive_datagrams(&socket, &arrivals_in));
    let mut last_cleanup = Instant::now();
    loop {
        match arrivals_out.recv_timeout(CLEANUP_INTERVAL) {
            Ok((source, datagram, arrived)) => receiver.handle(source, &datagram, arrived),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return socket_thread.join().expect("socket thread does not panic");
            }
        }
        if last_cleanup.elapsed() >= CLEANUP_INTERVAL {
            last_cleanup = Instant::now();
            receiver.drop_silent_streams(last_cleanup);
            if let Some(status) = receiver.status_line(last_cleanup) {
                println!("[Node B] {status}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::Sealer;
    use std::net::TcpListener;

    /// A receiving node with one open session, and what a sender needs to use it.
    struct TestNode {
        receiver: Receiver,
        sealer: Sealer,
        listener: TcpListener,
    }

    const SOURCE: SocketAddr = SocketAddr::V4(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        1,
    ));

    impl TestNode {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let (secret_key, public_key) = XWingKem::generate_keypair();
            let opener = Opener::new(secret_key, Duration::from_micros(1));
            let mut receiver = Receiver::new(opener, listener.local_addr().unwrap());
            let sealer = Sealer::new(&public_key);
            receiver.handle(SOURCE, &sealer.hello(), Instant::now());
            Self {
                receiver,
                sealer,
                listener,
            }
        }

        fn send(&mut self, frame: Frame) {
            let cell = self.sealer.seal(&frame);
            self.receiver.handle(SOURCE, &cell, Instant::now());
        }

        /// What the service reads from the next connection, and how that connection ends.
        fn served(&self) -> (String, Result<usize>) {
            let mut text = String::new();
            let (mut stream, _) = self.listener.accept().unwrap();
            let ending = stream.read_to_string(&mut text);
            (text, ending)
        }

        /// Waits until `count` streams ended since the last status line.
        fn wait_for_endings(&self, count: u64) {
            let endings = &self.receiver.endings;
            let deadline = Instant::now() + Duration::from_secs(5);
            while endings.complete.load(Ordering::Relaxed) + endings.cut_off.load(Ordering::Relaxed)
                < count
            {
                assert!(Instant::now() < deadline, "a stream never ended");
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    #[test]
    fn receiver_survives_a_missing_service_and_serves_the_next_stream() {
        let mut node = TestNode::new();
        let service = node.receiver.service;
        node.receiver.service = ([127, 0, 0, 1], 1).into();
        for _ in 0..5 {
            node.send(Frame::Data(b"lost".to_vec()));
            thread::sleep(Duration::from_millis(20));
        }
        node.send(Frame::End);

        node.receiver.service = service;
        node.send(Frame::Data(b"served".to_vec()));
        node.send(Frame::End);
        let (text, ending) = node.served();
        assert_eq!(text, "served");
        assert!(ending.is_ok());
    }

    #[test]
    fn a_service_that_replies_still_gets_everything() {
        let mut node = TestNode::new();
        let sent = "x".repeat(100 * 1024);
        node.send(Frame::Data(sent.as_bytes()[..1000].to_vec()));
        let (mut service, _) = node.listener.accept().unwrap();
        service.write_all(b"welcome").unwrap();
        thread::sleep(Duration::from_millis(50));
        for part in sent.as_bytes()[1000..].chunks(1000) {
            node.send(Frame::Data(part.to_vec()));
        }
        node.send(Frame::End);
        thread::sleep(Duration::from_millis(50));
        let mut received = String::new();
        service
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        service.read_to_string(&mut received).unwrap();
        assert_eq!(received, sent);
    }

    #[test]
    fn a_service_that_answers_while_it_receives_is_not_cut_off() {
        let node = TestNode::new();
        let (frames_in, frames_out) = sync_channel(STREAM_BACKLOG);
        let service = node.receiver.service;
        let writer = thread::spawn(move || {
            let mut stream = connect(service)?;
            write_stream(&mut stream, frames_out).map(|()| stream)
        });
        let (mut echo, _) = node.listener.accept().unwrap();
        thread::spawn(move || {
            // Slow at first, so that writing has to wait as well.
            thread::sleep(Duration::from_millis(300));
            std::io::copy(&mut echo.try_clone().unwrap(), &mut echo)
        });
        // Far more than the kernel can buffer.
        for _ in 0..20_000 {
            frames_in.send(Frame::Data(vec![7; 1000])).unwrap();
        }
        frames_in.send(Frame::End).unwrap();
        let stream = writer.join().unwrap().unwrap();
        // A service that stops reading must not keep its place forever.
        assert_eq!(stream.write_timeout().unwrap(), Some(SERVICE_TIMEOUT));
        // Closing the connection must not throw away what is still on its way.
        assert_eq!(SockRef::from(&stream).linger().unwrap(), None);
    }

    #[test]
    fn a_service_that_is_slow_to_read_gets_everything_after_the_end() {
        for closes_its_side in [true, false] {
            let mut node = TestNode::new();
            node.send(Frame::Data(b"served".to_vec()));
            node.send(Frame::End);
            let (mut service, _) = node.listener.accept().unwrap();
            thread::sleep(Duration::from_millis(50));
            if closes_its_side {
                service.shutdown(Shutdown::Write).unwrap();
            } else {
                service.write_all(b"thanks").unwrap();
            }
            thread::sleep(Duration::from_millis(50));
            let mut received = String::new();
            service.read_to_string(&mut received).unwrap();
            assert_eq!(received, "served");
            drop(service);

            // The place becomes free, and the node forgets the session.
            let deadline = Instant::now() + MIN_STREAM_TIME * 5;
            while !node.receiver.running_per_session.is_empty() {
                assert!(Instant::now() < deadline, "the stream keeps its place");
                thread::sleep(Duration::from_millis(10));
                node.receiver.drop_silent_streams(Instant::now());
            }
        }
    }

    #[test]
    fn demonstrates_a_stream_with_a_hole_does_not_look_complete() {
        let mut node = TestNode::new();
        // Far more than fits into the backlog and the kernel, while the service reads nothing.
        for _ in 0..20_000 {
            node.send(Frame::Data(vec![7; 1000]));
        }
        let (mut service, _) = node.listener.accept().unwrap();
        service
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let reader = thread::spawn(move || service.read_to_end(&mut Vec::new()));
        // Now there is room again, but what was dropped is still missing.
        thread::sleep(Duration::from_millis(500));
        node.send(Frame::Data(b"the rest".to_vec()));
        node.send(Frame::End);
        // The service has to notice, too: it must not wait forever.
        let ending = reader.join().unwrap().unwrap_err();
        assert_eq!(ending.kind(), ErrorKind::ConnectionReset);
    }

    #[test]
    fn demonstrates_a_cut_off_stream_does_not_look_complete() {
        // The sender reports a failure.
        let mut node = TestNode::new();
        node.send(Frame::Data(b"pay 100".to_vec()));
        node.send(Frame::Abort);
        assert_eq!(
            node.served().1.unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );

        // The sender vanishes.
        let mut node = TestNode::new();
        node.send(Frame::Data(b"pay 100".to_vec()));
        let later = Instant::now() + Duration::from_secs(60);
        node.receiver.drop_silent_streams(later);
        assert_eq!(
            node.served().1.unwrap_err().kind(),
            ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn a_stream_that_the_service_never_got_is_not_reported_as_complete() {
        let mut node = TestNode::new();
        node.receiver.service = ([127, 0, 0, 1], 1).into();
        for _ in 0..20 {
            node.send(Frame::Data(b"lost".to_vec()));
            node.send(Frame::End);
        }
        node.wait_for_endings(20);
        assert_eq!(
            node.receiver.status_line(Instant::now()).unwrap(),
            "1 new sessions, 0 streams complete, 20 cut off, 0 dropped"
        );
    }

    #[test]
    fn an_endless_answer_does_not_keep_a_connection_open() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut service, _) = listener.accept().unwrap();
        let (done_in, done) = sync_channel(1);
        thread::spawn(move || {
            discard_answer(stream, Duration::from_millis(300));
            done_in.send(()).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        while done.try_recv().is_err() {
            assert!(Instant::now() < deadline, "the connection is still open");
            let _ = service.write_all(b"more");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn strangers_cannot_flood_the_log() {
        let mut node = TestNode::new();
        let start = Instant::now();
        let mut lines = Vec::new();
        // One stream per second for a minute, of which every third is aborted.
        for second in 0..60 {
            // This service never closes a connection, which is not the point here.
            node.receiver.running_per_session.clear();
            node.send(Frame::Data(b"x".to_vec()));
            node.send(if second % 3 == 0 {
                Frame::Abort
            } else {
                Frame::End
            });
            // The first line covers one stream, and every later one ten.
            node.wait_for_endings(if second == 0 {
                1
            } else {
                (second - 1) % 10 + 1
            });
            lines.extend(
                node.receiver
                    .status_line(start + Duration::from_secs(second)),
            );
        }
        assert_eq!(lines.len(), 6);
        assert_eq!(
            lines[1],
            "0 new sessions, 7 streams complete, 3 cut off, 0 dropped"
        );

        // All places are taken. A stream that is dropped does not count as complete as well.
        let later = start + Duration::from_secs(100);
        node.receiver.status_line(later);
        node.receiver.running_streams = Arc::new(());
        node.receiver.running_per_session.clear();
        let _others = vec![Arc::clone(&node.receiver.running_streams); MAX_STREAMS];
        node.send(Frame::Data(b"x".to_vec()));
        node.send(Frame::End);
        assert_eq!(
            node.receiver.status_line(later + STATUS_INTERVAL).unwrap(),
            "0 new sessions, 0 streams complete, 0 cut off, 1 dropped"
        );
        // Nothing happened since, so there is nothing to say.
        assert_eq!(node.receiver.status_line(later + STATUS_INTERVAL * 9), None);
    }

    #[test]
    fn one_session_cannot_take_all_connections() {
        let mut node = TestNode::new();
        // Nothing listens there, so every stream is over at once and only keeps its place.
        node.receiver.service = ([127, 0, 0, 1], 1).into();
        let mut connect = |session: usize| {
            let id = (session as u128).to_le_bytes();
            node.receiver.connect_to_service(id)
        };
        // On a quiet node one session may take half of the places, but no more.
        let mut streams: Vec<_> = (0..MAX_STREAMS / 2)
            .map(|_| connect(0).expect("half of the places are free"))
            .collect();
        assert!(connect(0).is_none());
        // Every other session still gets its share, until all places are taken.
        for stream in 0..MAX_STREAMS / 2 {
            let session = 1 + stream / STREAMS_PER_SESSION;
            streams.push(connect(session).expect("within its share"));
            if stream % STREAMS_PER_SESSION == STREAMS_PER_SESSION - 1 {
                assert!(connect(session).is_none());
            }
        }
        assert!(connect(MAX_STREAMS).is_none());

        // Finished streams give their places back, but not at once.
        streams.clear();
        thread::sleep(MIN_STREAM_TIME / 2);
        assert!(connect(0).is_none());
        thread::sleep(MIN_STREAM_TIME);
        assert!(connect(0).is_some());
    }
}
