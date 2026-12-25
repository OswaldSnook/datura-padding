//! PoC 12.1: time and session padding on top of the size padding of PoC 12.
//!
//! A sending node turns arbitrary TCP traffic into a stream of identical UDP cells whose timing
//! and total number do not follow the traffic inside. The `attack` command then plays the passive
//! adversary of the specification ("Passive Adversary Threats (Traffic Correlation Attacks)" in
//! `spec/specification.md`) and measures how much the stream still reveals.

#![forbid(unsafe_code)]

mod adversary;
mod cell;
mod receiver;
mod shaper;

use std::io::{Error, ErrorKind, Result};
use std::net::TcpListener;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::time::Duration;
use std::{env, fs, thread};

use cell::NodeDescriptor;
use receiver::run_receiver;
use shaper::{AppEvent, RateTier, Shape, StopPolicy, Timing, UdpWire, pump_stream, run_session};

const USAGE: &str = "usage:
  time-padding receiver <udp-port> <forward-to-tcp-port> <descriptor-file> [50k|250k|1m|3m]
  time-padding sender <tcp-port> <receiver-udp-port> <descriptor-file> \
[constant|jittered] [random-ends|buckets|always-on]
  time-padding attack [match|timer|volume|delay]";

/// How long a quiet local connection may keep others waiting.
const PATIENCE: Duration = Duration::from_secs(10);
/// Local connections that may wait for their turn. Each one takes a thread.
const MAX_WAITING_CONNECTIONS: usize = 128;

fn usage_error() -> Error {
    Error::new(ErrorKind::InvalidInput, USAGE)
}

fn parse_port(argument: &str) -> Result<u16> {
    argument.parse().map_err(|_| usage_error())
}

/// Forwards local connections into the shaper's queue, one after the other.
///
/// A connection gets its turn once it has something to send, and loses it when it goes quiet for
/// `patience` while another one is ready. Otherwise one idle program would block all others.
fn pump_connections(listener: &TcpListener, queue: &SyncSender<AppEvent>, patience: Duration) {
    let (ready_in, ready_out) = sync_channel(0);
    thread::scope(|scope| {
        scope.spawn(move || {
            let mut next = None;
            while let Some(stream) = next.take().or_else(|| ready_out.recv().ok()) {
                pump_stream(stream, queue, patience, || {
                    next = ready_out.try_recv().ok();
                    next.is_some()
                });
            }
        });
        // Every waiting thread holds a clone, so the reference count tells how many there are.
        let waiting = Arc::new(());
        for stream in listener.incoming().flatten() {
            if Arc::strong_count(&waiting) > MAX_WAITING_CONNECTIONS {
                println!("[Node A] too many waiting connections, dropping a new one");
                continue;
            }
            let (ready_in, waiting) = (ready_in.clone(), Arc::clone(&waiting));
            let _ = thread::Builder::new().spawn(move || {
                let _waiting = waiting;
                // Waits for the first byte without taking it. A connection that closes without
                // sending anything needs no session, and one that stays silent would use up a
                // place forever.
                let has_timeout = stream.set_read_timeout(Some(patience * 6)).is_ok();
                if has_timeout && stream.peek(&mut [0]).is_ok_and(|length| length > 0) {
                    let _ = ready_in.send(stream);
                }
            });
        }
    });
}

/// Node A: accepts local TCP connections and sends their traffic to Node B in shaped sessions.
fn run_sender(
    tcp_port: u16,
    udp_port: u16,
    receiver: &NodeDescriptor,
    timing: Timing,
    stop: StopPolicy,
) -> Result<()> {
    let shape = Shape {
        mean_interval: receiver.tier.mean_interval(),
        timing,
        stop,
    };
    let listener = TcpListener::bind(("127.0.0.1", tcp_port))?;
    println!("[Node A] listening on TCP {tcp_port}, sending as {shape:?}");

    let (queue_in, queue_out) = sync_channel(64);
    thread::spawn(move || pump_connections(&listener, &queue_in, PATIENCE));
    loop {
        let first_event = match stop {
            StopPolicy::AlwaysOn => None,
            _ => Some(queue_out.recv().map_err(Error::other)?),
        };
        let wire = UdpWire::new(([127, 0, 0, 1], udp_port).into())?;
        let report = run_session(&wire, &receiver.public_key, &shape, first_event, &queue_out);
        println!("[Node A] session finished: {report:?}");
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        ["receiver", udp_port, forward_port, path, ref options @ ..] => {
            let tier = match options {
                ["50k"] => RateTier::Kbps50,
                ["250k"] => RateTier::Kbps250,
                [] | ["1m"] => RateTier::Mbps1,
                ["3m"] => RateTier::Mbps3,
                _ => return Err(usage_error()),
            };
            run_receiver(parse_port(udp_port)?, parse_port(forward_port)?, path, tier)
        }
        ["sender", tcp_port, udp_port, path, ref options @ ..] => {
            let receiver = NodeDescriptor::from_bytes(&fs::read(path)?)?;
            let mut timing = Timing::Jittered;
            let mut stop = StopPolicy::Buckets { smallest: 512 };
            for option in options {
                match *option {
                    "constant" => timing = Timing::Constant,
                    "jittered" => timing = Timing::Jittered,
                    "random-ends" => stop = StopPolicy::random_ends(receiver.tier),
                    "buckets" => stop = StopPolicy::Buckets { smallest: 512 },
                    "always-on" => stop = StopPolicy::AlwaysOn,
                    _ => return Err(usage_error()),
                }
            }
            run_sender(
                parse_port(tcp_port)?,
                parse_port(udp_port)?,
                &receiver,
                timing,
                stop,
            )
        }
        ["attack"] => adversary::report(None),
        ["attack", name @ ("match" | "timer" | "volume" | "delay")] => {
            adversary::report(Some(name))
        }
        _ => Err(usage_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cell::{CELL_SIZE, Frame, Opened, Opener};
    use std::io::{Read, Write};
    use std::net::{TcpStream, UdpSocket};
    use std::time::Instant;
    use x_wing::{Kem, XWingKem};

    /// Sends `payload` through a real shaped UDP session.
    /// Returns the payload the receiver recovered and the length of every datagram it saw.
    fn transfer(payload: &[u8]) -> (Vec<u8>, Vec<usize>) {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let receiving = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiving
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sending = UdpWire::new(receiving.local_addr().unwrap()).unwrap();

        let shape = Shape {
            mean_interval: Duration::from_millis(1),
            timing: Timing::Jittered,
            stop: StopPolicy::Buckets { smallest: 64 },
        };
        let (queue_in, queue_out) = sync_channel(64);
        for chunk in payload.chunks(5_000) {
            queue_in.send(AppEvent::Data(chunk.to_vec())).unwrap();
        }
        queue_in.send(AppEvent::End).unwrap();
        let sender =
            thread::spawn(move || run_session(&sending, &public_key, &shape, None, &queue_out));

        let mut opener = Opener::new(secret_key, shape.mean_interval);
        let mut recovered = Vec::new();
        let mut datagram_lengths = Vec::new();
        let mut buffer = [0u8; 2 * CELL_SIZE];
        while let Ok((length, source)) = receiving.recv_from(&mut buffer) {
            datagram_lengths.push(length);
            // The second and third copy of the hello are rejected.
            if let Opened::Frames(_, frames) =
                opener.open(source, &buffer[..length], Instant::now())
            {
                for frame in frames {
                    match frame {
                        Frame::Data(body) => recovered.extend(body),
                        other => assert_eq!(other, Frame::End),
                    }
                }
            }
        }
        assert_eq!(
            sender.join().unwrap().total_cells,
            datagram_lengths.len() as u64
        );
        (recovered, datagram_lengths)
    }

    #[test]
    fn demonstrates_different_payloads_look_identical_and_arrive_intact() {
        let small: Vec<u8> = (0..1_000).map(|i| i as u8).collect();
        let large: Vec<u8> = (0..60_000).map(|i| (i / 7) as u8).collect();
        let (small_recovered, small_datagrams) = transfer(&small);
        let (large_recovered, large_datagrams) = transfer(&large);
        assert_eq!(small_recovered, small);
        assert_eq!(large_recovered, large);
        assert_eq!(small_datagrams, large_datagrams);
        assert_eq!(small_datagrams, vec![CELL_SIZE; 64]);
    }

    #[test]
    fn both_nodes_together_deliver_a_stream() {
        let free_port = || {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap().port()
        };
        let service = TcpListener::bind("127.0.0.1:0").unwrap();
        let service_port = service.local_addr().unwrap().port();
        let (udp_port, tcp_port) = (free_port(), free_port());
        let path = env::temp_dir().join(format!("time-padding-test-{udp_port}"));
        let descriptor = path.to_str().unwrap().to_owned();
        // Both nodes run until the test program ends.
        thread::spawn(move || run_receiver(udp_port, service_port, &descriptor, RateTier::Mbps3));

        let retry_until = Instant::now() + Duration::from_secs(5);
        let wait = || {
            assert!(Instant::now() < retry_until, "a node did not start");
            thread::sleep(Duration::from_millis(10));
        };
        let node = loop {
            match fs::read(&path).and_then(|bytes| NodeDescriptor::from_bytes(&bytes)) {
                Ok(node) => break node,
                Err(_) => wait(),
            }
        };
        fs::remove_file(&path).unwrap();
        let stop = StopPolicy::Buckets { smallest: 64 };
        thread::spawn(move || run_sender(tcp_port, udp_port, &node, Timing::Jittered, stop));
        let mut application = loop {
            match TcpStream::connect(("127.0.0.1", tcp_port)) {
                Ok(stream) => break stream,
                Err(_) => wait(),
            }
        };
        let payload: Vec<u8> = (0..40_000).map(|i| (i / 7) as u8).collect();
        application.write_all(&payload).unwrap();
        drop(application);
        let mut received = Vec::new();
        let (mut stream, _) = service.accept().unwrap();
        stream.read_to_end(&mut received).unwrap();
        assert_eq!(received, payload);
    }

    #[test]
    fn a_quiet_connection_does_not_block_the_others() {
        let patience = Duration::from_millis(300);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (queue_in, queue) = sync_channel(64);
        thread::spawn(move || pump_connections(&listener, &queue_in, patience));
        let connect = |text: &str| {
            let mut stream = TcpStream::connect(address).unwrap();
            stream.write_all(text.as_bytes()).unwrap();
            stream
        };
        let expect = |events: &[AppEvent]| {
            for event in events {
                let received = queue.recv_timeout(Duration::from_secs(5));
                assert_eq!(received.as_ref(), Ok(event));
            }
        };
        let data = |text: &str| AppEvent::Data(text.into());

        // A connection that closes without sending anything needs no session.
        drop(connect(""));
        // One program never says anything, the other stops halfway.
        let mut silent = connect("");
        let mut stopped = connect("half");
        expect(&[data("half")]);
        // Nobody else is waiting, so it may take its time.
        assert!(queue.recv_timeout(patience * 3).is_err());
        stopped.write_all(b" more").unwrap();
        expect(&[data(" more")]);

        drop(connect("complete"));
        expect(&[AppEvent::Abort, data("complete"), AppEvent::End]);

        // The silent one is closed in the end.
        silent
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(silent.read(&mut [0]).unwrap(), 0);
    }
}
