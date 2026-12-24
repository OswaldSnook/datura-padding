//! Plays the passive adversary against the shaper and prints how often each attack succeeds.
//!
//! The observer sees only departure times and datagram counts, recorded on real sockets. That is
//! a better view than an ISP has, because no network noise blurs it.

use std::cell::RefCell;
use std::io::{Result, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::mpsc::sync_channel;
use std::thread;
use std::time::{Duration, Instant};

use rand::Rng;
use x_wing::{Kem, XWingKem};

use crate::PATIENCE;
use crate::cell::{BODY_SIZE, Cell, Frame, Opened, Opener};
use crate::shaper::{
    AppEvent, RateTier, Shape, StopPolicy, Timing, UdpWire, Wire, pump_stream, run_session,
};

/// Faster than any real tier. Timer disturbances stay the same size while the jitter shrinks
/// with the interval, so this is harder to defend than the 3.2 ms of the fastest tier.
const STRESS_INTERVAL: Duration = Duration::from_millis(1);
/// Real source plus seven decoy sources, the default anonymity set of the specification.
const FLOWS: usize = 8;

/// Everything an observer next to the sending node records.
///
/// Departures are noted by the sending thread as each send call on a real socket returns. A
/// separate observer thread would wake up later whenever this machine is busy, and the attacks
/// would then detect that delay instead of a leak.
struct WireTap {
    wire: UdpWire,
    /// Bound but never read, so that the datagrams take the normal path through the kernel.
    _destination: UdpSocket,
    departures: RefCell<Vec<(Instant, Cell)>>,
}

impl WireTap {
    fn new(expected_cells: usize) -> Result<Self> {
        let destination = UdpSocket::bind("127.0.0.1:0")?;
        Ok(Self {
            wire: UdpWire::new(destination.local_addr()?)?,
            _destination: destination,
            departures: RefCell::new(Vec::with_capacity(expected_cells)),
        })
    }

    fn departure_times(&self) -> Vec<Instant> {
        self.departures
            .borrow()
            .iter()
            .map(|(time, _)| *time)
            .collect()
    }
}

impl Wire for WireTap {
    fn send_cell(&self, cell: &Cell) -> Result<()> {
        self.wire.send_cell(cell)?;
        self.departures.borrow_mut().push((Instant::now(), *cell));
        Ok(())
    }
}

fn gaps_in_micros(times: &[Instant]) -> Vec<f64> {
    times
        .windows(2)
        .map(|pair| pair[1].duration_since(pair[0]).as_secs_f64() * 1e6)
        .collect()
}

fn mean(samples: &[f64]) -> f64 {
    samples.iter().sum::<f64>() / samples.len().max(1) as f64
}

fn standard_deviation(samples: &[f64]) -> f64 {
    let center = mean(samples);
    let squares: Vec<f64> = samples.iter().map(|s| (s - center).powi(2)).collect();
    mean(&squares).sqrt()
}

fn percentile(samples: &[f64], fraction: f64) -> f64 {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[((sorted.len() - 1) as f64 * fraction) as usize]
}

/// Entropy of the samples in 5-microsecond bins, the strongest statistic of Fu et al. (2003).
fn entropy(samples: &[f64]) -> f64 {
    let mut bins: Vec<i64> = samples.iter().map(|s| (s / 5.0).floor() as i64).collect();
    bins.sort_unstable();
    bins.chunk_by(|a, b| a == b)
        .map(|bin| bin.len() as f64 / samples.len() as f64)
        .map(|share| -share * share.ln())
        .sum()
}

/// Pearson correlation, or 0 when either side is constant.
fn correlation(left: &[f64], right: &[f64]) -> f64 {
    let (left_mean, right_mean) = (mean(left), mean(right));
    let products: Vec<f64> = left
        .iter()
        .zip(right)
        .map(|(l, r)| (l - left_mean) * (r - right_mean))
        .collect();
    let scale = standard_deviation(left) * standard_deviation(right);
    if scale == 0.0 {
        0.0
    } else {
        mean(&products) / scale
    }
}

/// A named statistic that the adversary computes over a window of gaps.
type Statistic = (&'static str, fn(&[f64]) -> f64);

const TIMER_STATISTICS: [Statistic; 4] = [
    ("mean", mean),
    ("standard deviation", standard_deviation),
    ("entropy", entropy),
    ("interquartile range", |gaps| {
        percentile(gaps, 0.75) - percentile(gaps, 0.25)
    }),
];

/// One-feature classifier: "busy" when the statistic is on one side of a threshold.
struct Threshold {
    value: f64,
    busy_is_above: bool,
}

impl Threshold {
    fn accuracy(&self, samples: &[(f64, bool)]) -> f64 {
        let correct = samples
            .iter()
            .filter(|(statistic, busy)| ((*statistic > self.value) == self.busy_is_above) == *busy)
            .count();
        correct as f64 / samples.len() as f64
    }

    fn train(samples: &[(f64, bool)]) -> Self {
        samples
            .iter()
            .flat_map(|(value, _)| {
                [true, false].map(|busy_is_above| Self {
                    value: *value,
                    busy_is_above,
                })
            })
            .max_by(|a, b| a.accuracy(samples).total_cmp(&b.accuracy(samples)))
            .expect("training set is not empty")
    }
}

/// Learns the best statistic on the first half of the windows and scores it on the second half.
fn best_timer_attack(windows: &[(Vec<f64>, bool)]) -> (&'static str, f64) {
    let (name, _, test_accuracy) = TIMER_STATISTICS
        .iter()
        .map(|(name, statistic)| {
            let samples: Vec<(f64, bool)> = windows
                .iter()
                .map(|(gaps, busy)| (statistic(gaps), *busy))
                .collect();
            let (training, test) = samples.split_at(samples.len() / 2);
            let threshold = Threshold::train(training);
            (name, threshold.accuracy(training), threshold.accuracy(test))
        })
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .expect("there is at least one statistic");
    (name, test_accuracy)
}

/// Captures the gaps of one session whose application is either silent or sending flat out.
fn observe_load(timing: Timing, cells: u64, busy: bool) -> Result<Vec<f64>> {
    let tap = WireTap::new(cells as usize)?;
    let (_, public_key) = XWingKem::generate_keypair();
    let shape = Shape {
        mean_interval: STRESS_INTERVAL,
        timing,
        stop: StopPolicy::Fixed { cells },
    };
    // The application is a real TCP client, so its interrupts and wake-ups are part of the test.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut application = TcpStream::connect(listener.local_addr()?)?;
    let (stream, _) = listener.accept()?;
    let (queue_in, queue_out) = sync_channel(64);

    let pump = thread::spawn(move || pump_stream(stream, &queue_in, PATIENCE, || false));
    let writer = thread::spawn(move || {
        let chunk = [7u8; 16 * 1024];
        while busy && application.write_all(&chunk).is_ok() {}
        application
    });
    run_session(&tap, &public_key, &shape, None, &queue_out);

    // Closing the queue ends the pump, whose closed socket then ends the writer.
    drop(queue_out);
    if busy {
        pump.join().expect("pump does not panic");
        writer.join().expect("writer does not panic");
    } else {
        drop(writer.join().expect("writer does not panic"));
        pump.join().expect("pump does not panic");
    }
    Ok(gaps_in_micros(&tap.departure_times()))
}

/// Can the observer tell a busy link from an idle one by tiny delays of the send timer?
///
/// Returns the most telling statistic and its accuracy on unseen windows, where 0.5 is guessing.
pub fn timer_attack(timing: Timing, windows: usize, cells: u64) -> Result<(&'static str, f64)> {
    let mut rng = rand::rng();
    // Random order, so that slow drifts of the machine cannot pass for a signal.
    let observations = (0..windows)
        .map(|_| {
            let busy = rng.random_bool(0.5);
            Ok((observe_load(timing, cells, busy)?, busy))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(best_timer_attack(&observations))
}

/// Length of the slots in which the matching attack counts traffic.
const SLOT: Duration = Duration::from_millis(100);
const SLOTS_PER_ROUND: usize = 25;

/// Sends random on/off traffic and returns the bytes handed over in each slot.
fn generate_bursts(start: Instant, queue: &std::sync::mpsc::SyncSender<AppEvent>) -> Vec<f64> {
    let mut rng = rand::rng();
    (0..SLOTS_PER_ROUND)
        .map(|slot| {
            let slot_start = start + SLOT * slot as u32;
            thread::sleep(slot_start.saturating_duration_since(Instant::now()));
            if !rng.random_bool(0.4) {
                return 0.0;
            }
            // Below the 100 cells a slot can hold, so the pattern is not smeared by queueing.
            let size = rng.random_range(10..70) * BODY_SIZE;
            // A closed queue only means that the session already sent its last cell.
            let _ = queue.send(AppEvent::Data(vec![7; size]));
            size as f64
        })
        .collect()
}

/// Bytes that the application handed over in each slot, and cells that left in each slot.
type ObservedFlow = (Vec<f64>, Vec<f64>);

fn observe_flow(timing: Timing, start: Instant) -> Result<ObservedFlow> {
    let tap = WireTap::new(SLOTS_PER_ROUND * 100)?;
    let (_, public_key) = XWingKem::generate_keypair();
    let shape = Shape {
        mean_interval: STRESS_INTERVAL,
        timing,
        stop: StopPolicy::Fixed {
            cells: (SLOT.as_micros() / STRESS_INTERVAL.as_micros()) as u64 * SLOTS_PER_ROUND as u64,
        },
    };
    let (queue_in, queue_out) = sync_channel(64);
    let application = thread::spawn(move || generate_bursts(start, &queue_in));
    thread::sleep(start.saturating_duration_since(Instant::now()));
    run_session(&tap, &public_key, &shape, None, &queue_out);
    drop(queue_out);

    let application_bytes = application.join().expect("application does not panic");
    let mut cells_per_slot = vec![0.0; SLOTS_PER_ROUND];
    for departure in tap.departure_times() {
        let slot = departure.duration_since(start).as_micros() / SLOT.as_micros();
        if let Some(cells) = cells_per_slot.get_mut(slot as usize) {
            *cells += 1.0;
        }
    }
    Ok((application_bytes, cells_per_slot))
}

/// Picks the candidate that correlates best with `pattern`, allowing for up to two slots of delay.
fn best_match(pattern: &[f64], candidates: &[&[f64]]) -> usize {
    let score = |candidate: &[f64]| {
        (0..3)
            .map(|delay| correlation(&pattern[..pattern.len() - delay], &candidate[delay..]).abs())
            .fold(0.0, f64::max)
    };
    let scores: Vec<f64> = candidates.iter().map(|c| score(c)).collect();
    (0..scores.len())
        .max_by(|a, b| scores[*a].total_cmp(&scores[*b]))
        .expect("there is at least one candidate")
}

/// A malicious service knows the traffic pattern of its visitor. Can an observer who watches all
/// [`FLOWS`] possible sources find the visitor?
///
/// Returns the success rate, where 0.125 is guessing.
pub fn matching_attack(timing: Timing, rounds: usize) -> Result<f64> {
    let mut hits = 0;
    for _ in 0..rounds {
        let start = Instant::now() + Duration::from_millis(50);
        let threads: Vec<_> = (0..FLOWS)
            .map(|_| thread::spawn(move || observe_flow(timing, start)))
            .collect();
        let flows = threads
            .into_iter()
            .map(|thread| thread.join().expect("flow does not panic"))
            .collect::<Result<Vec<_>>>()?;
        let candidates: Vec<&[f64]> = flows.iter().map(|(_, cells)| &cells[..]).collect();
        for (index, (pattern, _)) in flows.iter().enumerate() {
            hits += usize::from(best_match(pattern, &candidates) == index);
        }
    }
    Ok(hits as f64 / (rounds * FLOWS) as f64)
}

/// Data cells of eight pages that the volume attack tries to tell apart (0.6 to 1.0 MB).
const PAGE_CELLS: [u64; FLOWS] = [500, 550, 600, 650, 700, 750, 800, 850];

/// Which of eight pages does a user keep visiting, judging by total session length alone?
///
/// Uses only the stop policy, not the clock. Returns the success rate after observing `visits`
/// sessions, where 0.125 is guessing, and the average number of cells sent per data cell.
pub fn volume_attack(stop: StopPolicy, visits: usize, trials: usize) -> (f64, f64) {
    let mut rng = rand::rng();
    let mut average_length = |page_cells: u64, sessions: usize| {
        let lengths: Vec<f64> = (0..sessions)
            .map(|_| {
                let cells_so_far = stop.leading_cells(&mut rng) + page_cells;
                stop.final_length(cells_so_far, &mut rng) as f64
            })
            .collect();
        mean(&lengths)
    };
    // The software is public, so the adversary can measure every page beforehand.
    let fingerprints = PAGE_CELLS.map(|cells| average_length(cells, 20_000));
    let mut picker = rand::rng();
    let hits = (0..trials)
        .filter(|_| {
            let visited = picker.random_range(0..PAGE_CELLS.len());
            let observed = average_length(PAGE_CELLS[visited], visits);
            let distances = fingerprints.map(|fingerprint| (fingerprint - observed).abs());
            let closest = distances.iter().copied().fold(f64::INFINITY, f64::min);
            let candidates: Vec<usize> = (0..distances.len())
                .filter(|page| distances[*page] == closest)
                .collect();
            candidates[picker.random_range(0..candidates.len())] == visited
        })
        .count();
    let overhead = mean(&fingerprints) / mean(&PAGE_CELLS.map(|cells| cells as f64));
    (hits as f64 / trials as f64, overhead)
}

const MESSAGE_SIZE: usize = 200;

/// Milliseconds from handing over a small message to its cell leaving the node.
pub fn message_delays(timing: Timing, tier: RateTier, messages: usize) -> Result<Vec<f64>> {
    let tap = WireTap::new(messages * 8)?;
    let (secret_key, public_key) = XWingKem::generate_keypair();
    let shape = Shape {
        mean_interval: tier.mean_interval(),
        timing,
        stop: StopPolicy::AlwaysOn,
    };
    let (queue_in, queue_out) = sync_channel(64);
    let application = thread::spawn(move || {
        let mut rng = rand::rng();
        (0..messages)
            .map(|_| {
                thread::sleep(Duration::from_millis(rng.random_range(10..50)));
                let handed_over = Instant::now();
                queue_in
                    .send(AppEvent::Data(vec![7; MESSAGE_SIZE]))
                    .expect("session runs until the queue closes");
                handed_over
            })
            .collect::<Vec<_>>()
    });
    run_session(&tap, &public_key, &shape, None, &queue_out);
    let handed_over = application.join().expect("application does not panic");

    let mut opener = Opener::new(secret_key, tier.mean_interval());
    let mut received_bytes = 0;
    let mut delays = Vec::with_capacity(messages);
    for (departure, cell) in tap.departures.borrow().iter() {
        let Opened::Frames(_, frames) = opener.open(([127, 0, 0, 1], 1).into(), cell, *departure)
        else {
            continue;
        };
        for frame in frames {
            if let Frame::Data(body) = frame {
                received_bytes += body.len();
            }
            while delays.len() < received_bytes / MESSAGE_SIZE {
                let delay = departure.duration_since(handed_over[delays.len()]);
                delays.push(delay.as_secs_f64() * 1e3);
            }
        }
    }
    Ok(delays)
}

const ALL_TIMINGS: [Timing; 3] = [Timing::Burst, Timing::Constant, Timing::Jittered];

/// Runs the attack called `name`, or all of them, and prints the results.
pub fn report(name: Option<&str>) -> Result<()> {
    let selected = |attack: &str| name.is_none_or(|name| name == attack);
    if selected("match") {
        println!("\n[match] find the visitor among {FLOWS} sources (guessing: 12.5%)");
        for timing in ALL_TIMINGS {
            let accuracy = matching_attack(timing, 6)? * 100.0;
            println!("  {:<10} {accuracy:>5.1}%", format!("{timing:?}"));
        }
    }
    if selected("timer") {
        println!("\n[timer] is the link busy or idle, from 299 gaps (guessing: 50%)");
        for timing in [Timing::Constant, Timing::Jittered] {
            let (statistic, accuracy) = timer_attack(timing, 80, 300)?;
            println!(
                "  {:<10} {:>5.1}% using {statistic}",
                format!("{timing:?}"),
                accuracy * 100.0
            );
        }
    }
    if selected("volume") {
        println!("\n[volume] which of 8 pages, from session length (guessing: 12.5%)");
        println!(
            "  policy                         1 visit  10 visits  100 visits  cells sent/needed"
        );
        for (label, stop) in [
            ("size padding only", StopPolicy::RandomEnds { max_cells: 0 }),
            (
                "random 0-2 s ends (issue #5)",
                StopPolicy::random_ends(RateTier::Mbps1),
            ),
            ("doubling buckets", StopPolicy::Buckets { smallest: 512 }),
        ] {
            let results = [1, 10, 100].map(|visits| volume_attack(stop, visits, 2_000));
            println!(
                "  {label:<30} {:>6.1}% {:>9.1}% {:>10.1}% {:>12.2}x",
                results[0].0 * 100.0,
                results[1].0 * 100.0,
                results[2].0 * 100.0,
                results[0].1
            );
        }
    }
    if selected("delay") {
        println!("\n[delay] added to a small message at 1 Mbit/s");
        for timing in ALL_TIMINGS {
            let delays = message_delays(timing, RateTier::Mbps1, 100)?;
            println!(
                "  {:<10} median {:>5.2} ms   99th percentile {:>5.2} ms",
                format!("{timing:?}"),
                percentile(&delays, 0.5),
                percentile(&delays, 0.99)
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without this, a broken attack would look like a perfect defence.
    #[test]
    fn attacks_find_a_leak_that_is_known_to_exist() {
        let window = |spread: f64| {
            (0..300)
                .map(|i| 1000.0 + (i % 10) as f64 * spread)
                .collect()
        };
        let windows: Vec<(Vec<f64>, bool)> = (0..40)
            .map(|i| (window(if i % 3 == 0 { 9.0 } else { 3.0 }), i % 3 == 0))
            .collect();
        assert_eq!(best_timer_attack(&windows).1, 1.0);

        let pattern = [0.0, 9.0, 0.0, 4.0, 7.0, 0.0, 0.0, 5.0];
        let delayed = [1.0, 0.0, 9.0, 0.0, 4.0, 7.0, 0.0, 0.0];
        let unrelated = [3.0, 3.0, 4.0, 3.0, 1.0, 0.0, 6.0, 6.0];
        assert_eq!(best_match(&pattern, &[&unrelated, &delayed]), 1);
    }

    #[test]
    fn demonstrates_random_ends_average_out_but_buckets_do_not() {
        let random_ends = StopPolicy::random_ends(RateTier::Mbps1);
        let buckets = StopPolicy::Buckets { smallest: 512 };
        assert!(volume_attack(random_ends, 1, 1_000).0 < 0.5);
        assert!(volume_attack(random_ends, 100, 1_000).0 > 0.9);
        assert!(volume_attack(buckets, 100, 1_000).0 < 0.35);
    }

    #[test]
    fn demonstrates_time_padding_hides_the_traffic_pattern() {
        let unshaped = matching_attack(Timing::Burst, 1).unwrap();
        let shaped = matching_attack(Timing::Jittered, 1).unwrap();
        // Usually 8 of 8, but a busy machine disturbs the attack.
        assert!(unshaped >= 0.5, "size padding alone should not hide it");
        assert!(shaped <= 0.625, "8 guesses at 1 in 8 should rarely hit 6");
    }
}
