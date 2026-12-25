//! PoC 12: end-to-end encrypted traffic padding.
//!
//! Node A pads a message so that it fills whole packets of [`PACKET_SIZE`] bytes, encrypts it and
//! sends it to Node B, which decrypts it and removes the padding. Everything is
//! sent in pieces of that one size, including the key exchange.

use std::{
    error::Error,
    hash::{DefaultHasher, Hash, Hasher},
    io::{self, ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};

use hpke_rs::{hpke_types::*, *};
use hpke_rs_libcrux::HpkeLibcrux;

// Can be changed
const PACKET_SIZE: usize = 1337;
// tag for poly1305
const AEAD_TAG_SIZE: usize = 16;
// Indicates length of padding; uses 2 bytes
const PADDING_INDICATOR_SIZE: usize = 2;
// The padding is at most one byte longer than a packet, and has to fit into the indicator
const _: () = assert!(PACKET_SIZE < u16::MAX as usize);
// A message ends when the application closes the connection or is quiet for this long. Some
// versions of netcat keep the connection open after the end of the file.
const END_OF_MESSAGE: Duration = Duration::from_millis(500);
// The nodes handle one connection at a time, so a silent one must not keep the others waiting
// forever
const MAX_SILENCE: Duration = Duration::from_secs(30);
// Node B has to keep a whole message to decrypt it. Without a limit, anyone could fill its memory
const MAX_MESSAGE_SIZE: usize = 64 * 1024 * 1024;

const KEM_PUBKEY_LEN: usize = 1216;
const CIPHERTEXT_LEN: usize = 1120;

const NUM_PACKETS_KEM_PUBKEY: usize = KEM_PUBKEY_LEN.div_ceil(PACKET_SIZE);
const NUM_PACKETS_KEM_CIPHERTEXT: usize = CIPHERTEXT_LEN.div_ceil(PACKET_SIZE);

const KEM_PUBKEY_PADDING_AMOUNT: usize = NUM_PACKETS_KEM_PUBKEY * PACKET_SIZE - KEM_PUBKEY_LEN;
const KEM_C_PADDING_AMOUNT: usize = NUM_PACKETS_KEM_CIPHERTEXT * PACKET_SIZE - CIPHERTEXT_LEN;

fn usage_and_die() -> ! {
    eprintln!("Usage:");
    eprintln!();
    eprintln!("cargo run -- server [server-listen-port]");
    eprintln!("cargo run -- client [client-listen-port] [server-listen-port]");
    std::process::exit(-1);
}

fn port_or_die(args: &[String], index: usize) -> u16 {
    args.get(index)
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| usage_and_die())
}

fn calc_hash<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn send_equal_data_per_packet(stream: &mut TcpStream, data: &[u8]) -> io::Result<usize> {
    /*
     * Returns amount of data sent.
     */

    // data.len() should be a multiple of PACKET_SIZE already
    let num_packets = data.len() / PACKET_SIZE;
    let mut start = 0;
    for _ in 0..num_packets {
        stream.write_all(&data[start..(start + PACKET_SIZE)])?;
        start += PACKET_SIZE;
    }
    Ok(start)
}

fn read_message(stream: &mut TcpStream, max_silence: Duration) -> io::Result<Vec<u8>> {
    /*
     * Reads everything the application sends. A single read may return any part of it, so a
     * short read does not mean that the message is over.
     */
    let started = Instant::now();
    stream.set_read_timeout(Some(END_OF_MESSAGE))?;
    let mut message = Vec::new();
    let mut buffer = [0; PACKET_SIZE];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return Ok(message),
            Ok(bytes_read) if message.len() + bytes_read > MAX_MESSAGE_SIZE => {
                return Err(ErrorKind::FileTooLarge.into());
            }
            Ok(bytes_read) => message.extend(&buffer[..bytes_read]),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if !message.is_empty() {
                    return Ok(message);
                }
                // The application may take some time before it starts.
                if started.elapsed() >= max_silence {
                    return Err(ErrorKind::TimedOut.into());
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn add_padding(message: &mut Vec<u8>) -> usize {
    /*
     * Appends zeros and the length of the padding, so that the message fills whole packets once
     * the AEAD tag is added. Returns that length, which includes the indicator itself.
     */
    let smallest_size = message.len() + PADDING_INDICATOR_SIZE + AEAD_TAG_SIZE;
    let padded_len = smallest_size.next_multiple_of(PACKET_SIZE) - AEAD_TAG_SIZE;
    let padding_len = padded_len - message.len();
    message.resize(padded_len - PADDING_INDICATOR_SIZE, 0);
    message.extend((padding_len as u16).to_be_bytes());
    padding_len
}

fn message_len(padded: &[u8]) -> Option<usize> {
    /*
     * Returns the length of a decrypted message without its padding, or None if the sender put a
     * padding length there that is not possible.
     */
    let indicator = padded.last_chunk()?;
    padded
        .len()
        .checked_sub(u16::from_be_bytes(*indicator) as usize)
}

// HpkeError cannot be converted into a boxed error
fn describe(error: HpkeError) -> String {
    format!("{error:?}")
}

fn receive_from_node_a(
    hpke: &mut Hpke<HpkeLibcrux>,
    stream: &mut TcpStream,
    max_silence: Duration,
) -> Result<(), Box<dyn Error>> {
    stream.set_read_timeout(Some(max_silence))?;
    let now = Instant::now();

    let (server_private_key, server_public_key) =
        hpke.generate_key_pair().map_err(describe)?.into_keys();
    let mut padded_public_key: Vec<u8> = server_public_key.as_slice().to_vec();
    // Use 0s for padding here, but should implement random bytes to hide
    // the fact that this is a key.
    // 1216 is X-Wing ecapsulation public key length.
    padded_public_key.extend_from_slice(&[0_u8; KEM_PUBKEY_PADDING_AMOUNT]);
    send_equal_data_per_packet(stream, &padded_public_key)?;
    println!(
        "[Node B] Sent encapsulation key to Node A in {:?}",
        now.elapsed()
    );

    // Receive padded ciphertext.

    let mut padded_ciphertext: Vec<u8> = Vec::new();
    for _ in 0..NUM_PACKETS_KEM_CIPHERTEXT {
        let mut packet_buf: [u8; PACKET_SIZE] = [0; PACKET_SIZE];
        stream.read_exact(&mut packet_buf)?;
        padded_ciphertext.extend(packet_buf);
    }

    println!("[Node B] Received ciphertext from Node A");

    // X-Wing ciphertext len is 1120 bytes, so chop of extra padding
    let ciphertext = &padded_ciphertext[..CIPHERTEXT_LEN];

    let now = Instant::now();
    let mut receiver_context = hpke
        .setup_receiver(ciphertext, &server_private_key, b"", None, None, None)
        .map_err(describe)?;
    println!("[Node B] Derived shared secret in {:?}", now.elapsed());

    // Process encrypted data

    let mut encrypted: Vec<u8> = vec![];

    // Node A closes the connection after the last packet. The padding and the tag add less than
    // two packets to the message.
    let max_size = MAX_MESSAGE_SIZE + 2 * PACKET_SIZE;
    stream.take(max_size as u64).read_to_end(&mut encrypted)?;
    if encrypted.len() == max_size {
        return Err(io::Error::from(ErrorKind::FileTooLarge).into());
    }

    println!("[Node B] Encrypted size: {} bytes", encrypted.len());
    println!("[Node B] Encrypted hash: {}", calc_hash(&encrypted));

    let now = Instant::now();
    let decrypted: Vec<u8> = receiver_context.open(b"", &encrypted).map_err(describe)?;
    println!("[Node B] Decrypted data in {:?}", now.elapsed());
    let decrypted_len = decrypted.len();

    let message_len = message_len(&decrypted).ok_or("invalid padding length")?;

    println!("[Node B] Decrypted size: {} bytes", decrypted_len);
    println!("[Node B] Decrypted hash: {}", calc_hash(&decrypted));
    println!("[Node B] Len padding: {}", decrypted_len - message_len);
    println!("[Node B] Message size: {message_len} bytes");
    println!("\n");
    Ok(())
}

fn send_to_node_b(
    hpke: &mut Hpke<HpkeLibcrux>,
    recv_stream: &mut TcpStream,
    server_listen_port: u16,
) -> Result<(), Box<dyn Error>> {
    let now = Instant::now();

    // Before connecting to Node B, which would otherwise have to wait for the application as well
    let mut msg = read_message(recv_stream, MAX_SILENCE)?;

    println!("[Node A] Received data to send in {:?}", now.elapsed());

    // Connection bewteen Node A and Node B
    let mut send_stream = TcpStream::connect(format!("127.0.0.1:{}", server_listen_port))?;

    // Receive KEM pubkey and setup ciphertext
    let mut padded_public_key: Vec<u8> = Vec::new();
    for _ in 0..NUM_PACKETS_KEM_PUBKEY {
        let mut packet_buf: [u8; PACKET_SIZE] = [0; PACKET_SIZE];
        send_stream.read_exact(&mut packet_buf)?;
        padded_public_key.extend(packet_buf);
    }

    println!("[Node A] Received encapsulation key from Node B");

    let now = Instant::now();

    let server_public_key = HpkePublicKey::new(padded_public_key[..KEM_PUBKEY_LEN].to_vec());
    let (ciphertext, mut sender_context) = hpke
        .setup_sender(&server_public_key, b"", None, None, None)
        .map_err(describe)?;

    let mut padded_ciphertext: Vec<u8> = Vec::new();
    padded_ciphertext.extend_from_slice(&ciphertext);
    padded_ciphertext.extend_from_slice(&[0_u8; KEM_C_PADDING_AMOUNT]);

    // Send ciphertext to server
    send_equal_data_per_packet(&mut send_stream, &padded_ciphertext)?;
    println!(
        "[Node A] Created and sent KEM ciphertext to Node B in {:?}",
        now.elapsed()
    );

    // Encrypted packet format:
    // data
    // padding (0 to PACKET_SIZE - 1 bytes)
    // len_padding (2 bytes)
    // AEAD tag (16 bytes)

    let padding_len = add_padding(&mut msg);
    let msg_len = msg.len();

    let now = Instant::now();
    // No AAD
    let msg_encrypted: Vec<u8> = sender_context.seal(b"", &msg).map_err(describe)?;
    println!("[Node A] Encrypted padded data in {:?}", now.elapsed());

    println!("[Node A] Unencrypted size: {msg_len} bytes");
    println!("[Node A] Unencrypted hash: {}", calc_hash(&msg));
    println!("[Node A] Encrypted size: {} bytes", msg_encrypted.len());
    println!("[Node A] Encrypted hash: {}", calc_hash(&msg_encrypted));
    println!("[Node A] Number of padding bytes: {padding_len}");

    let num_packets = msg_encrypted.len() / PACKET_SIZE;

    let now = Instant::now();
    println!("[Node A] Sending {num_packets} packets");

    let bytes_sent = send_equal_data_per_packet(&mut send_stream, &msg_encrypted)?;

    println!("[Node A] Sent {} bytes in {:?}", bytes_sent, now.elapsed());
    println!("\n");
    Ok(())
}

fn main() {
    println!("PACKET_SIZE is {PACKET_SIZE}");
    let args: Vec<String> = std::env::args().collect();

    // server (node B) or client (node A)
    let role = args.get(1).map(|role| role.to_lowercase());
    if !matches!(role.as_deref(), Some("server" | "client")) {
        usage_and_die();
    }

    let mut hpke = Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    );

    if role.as_deref() == Some("server") {
        // Node B

        let server_listen_port = port_or_die(&args, 2);
        let listener = TcpListener::bind(format!("127.0.0.1:{}", server_listen_port)).unwrap();
        println!("[Node B] Listening on {server_listen_port}");

        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            // Anyone can connect, so a failed connection must not stop the node.
            if let Err(error) = receive_from_node_a(&mut hpke, &mut stream, MAX_SILENCE) {
                eprintln!("[Node B] Connection failed: {error}");
            }
        }
    } else {
        // client Node A
        let client_listen_port = port_or_die(&args, 2);
        let server_listen_port = port_or_die(&args, 3);

        println!("[Node A] Listening on {client_listen_port}");
        println!("[Node A] Will connect to Node B on {server_listen_port}");

        // Node A listens for traffic to send to Node B
        let listener = TcpListener::bind(format!("127.0.0.1:{}", client_listen_port)).unwrap();

        for stream in listener.incoming() {
            let mut recv_stream = stream.unwrap();
            if let Err(error) = send_to_node_b(&mut hpke, &mut recv_stream, server_listen_port) {
                eprintln!("[Node A] Connection failed: {error}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demonstrates_every_message_size_fills_whole_packets_and_arrives_whole() {
        let mut hpke = Hpke::<HpkeLibcrux>::new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::ChaCha20Poly1305,
        );
        let (private_key, public_key) = hpke.generate_key_pair().unwrap().into_keys();
        let (ciphertext, mut sender) = hpke
            .setup_sender(&public_key, b"", None, None, None)
            .unwrap();
        let mut receiver = hpke
            .setup_receiver(&ciphertext, &private_key, b"", None, None, None)
            .unwrap();

        for size in 0..=3 * PACKET_SIZE {
            // No zeros, so that lost data cannot pass for padding.
            let message: Vec<u8> = (0..size).map(|i| (i % 255) as u8 + 1).collect();
            let mut padded = message.clone();
            add_padding(&mut padded);
            let encrypted = sender.seal(b"", &padded).unwrap();
            assert_eq!(encrypted.len() % PACKET_SIZE, 0, "size {size}");
            // Never more packets than needed.
            let needed = size + PADDING_INDICATOR_SIZE + AEAD_TAG_SIZE;
            assert_eq!(encrypted.len() / PACKET_SIZE, needed.div_ceil(PACKET_SIZE));

            let decrypted = receiver.open(b"", &encrypted).unwrap();
            let received = &decrypted[..message_len(&decrypted).unwrap()];
            assert_eq!(received, message, "size {size}");
        }
    }

    #[test]
    fn a_message_in_several_parts_is_read_whole() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut application = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let writer = std::thread::spawn(move || {
            for _ in 0..3 {
                std::thread::sleep(END_OF_MESSAGE / 5);
                application.write_all(&[7; 1000]).unwrap();
            }
            // Returned instead of dropped: the message has to end even if nobody closes it.
            application
        });
        assert_eq!(read_message(&mut stream, MAX_SILENCE).unwrap(), [7; 3000]);
        drop(writer.join().unwrap());
    }

    #[test]
    fn the_largest_message_is_read_and_a_larger_one_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        for (size, is_accepted) in [(MAX_MESSAGE_SIZE, true), (MAX_MESSAGE_SIZE + 1, false)] {
            let mut application = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            // Node A may hang up before the last byte.
            std::thread::spawn(move || application.write_all(&vec![7; size]));
            let message = read_message(&mut stream, MAX_SILENCE).ok();
            let length = message.map(|message| message.len());
            assert_eq!(length, is_accepted.then_some(size));
        }
    }

    #[test]
    fn both_nodes_together_deliver_messages() {
        let new_hpke = || {
            Hpke::<HpkeLibcrux>::new(
                Mode::Base,
                KemAlgorithm::XWingDraft06,
                KdfAlgorithm::HkdfSha256,
                AeadAlgorithm::ChaCha20Poly1305,
            )
        };
        let node_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = node_b.local_addr().unwrap().port();
        let node_a = TcpListener::bind("127.0.0.1:0").unwrap();
        for size in [0, 1, PACKET_SIZE, 100_000] {
            let mut application = TcpStream::connect(node_a.local_addr().unwrap()).unwrap();
            let (mut stream, _) = node_a.accept().unwrap();
            std::thread::spawn(move || application.write_all(&vec![7; size]));
            let sending = std::thread::spawn(move || {
                let sent = send_to_node_b(&mut new_hpke(), &mut stream, port);
                sent.map_err(|error| error.to_string())
            });
            let (mut stream, _) = node_b.accept().unwrap();
            // Succeeds only if the message arrives whole, because it is authenticated.
            let received = receive_from_node_a(&mut new_hpke(), &mut stream, MAX_SILENCE);
            assert_eq!(received.map_err(|error| error.to_string()), Ok(()));
            assert_eq!(sending.join().unwrap(), Ok(()));
        }
    }

    #[test]
    fn a_failed_connection_does_not_stop_node_b() {
        let mut hpke = Hpke::<HpkeLibcrux>::new(
            Mode::Base,
            KemAlgorithm::XWingDraft06,
            KdfAlgorithm::HkdfSha256,
            AeadAlgorithm::ChaCha20Poly1305,
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // One stranger leaves at once, the other sends nonsense.
        for nonsense in [0, 3 * PACKET_SIZE] {
            let mut stranger = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            stranger.write_all(&vec![7; nonsense]).unwrap();
            stranger.shutdown(std::net::Shutdown::Write).unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            assert!(receive_from_node_a(&mut hpke, &mut stream, MAX_SILENCE).is_err());
        }
        // The third one never stops.
        let mut stranger = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let endless =
            std::thread::spawn(move || while stranger.write_all(&[7; 64 * 1024]).is_ok() {});
        let (mut stream, _) = listener.accept().unwrap();
        let error = receive_from_node_a(&mut hpke, &mut stream, MAX_SILENCE).unwrap_err();
        assert_eq!(error.to_string(), "file too large");
        drop(stream);
        endless.join().unwrap();
        // The fourth one says nothing, to either node.
        let _stranger = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let max_silence = Duration::from_millis(600);
        assert!(receive_from_node_a(&mut hpke, &mut stream, max_silence).is_err());
        let error = read_message(&mut stream, max_silence).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);

        // Anyone can encrypt for Node B, so even a decrypted padding length may be wrong.
        assert_eq!(message_len(&[]), None);
        assert_eq!(message_len(&[7, 0, 4]), None);
        assert_eq!(message_len(&[7, 0, 2]), Some(1));
    }
}
