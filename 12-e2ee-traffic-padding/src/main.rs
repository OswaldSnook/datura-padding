//! PoC 12: end-to-end encrypted traffic padding.
//!
//! Node A pads a message so that it fills whole packets of [`PACKET_SIZE`] bytes, encrypts it and
//! sends it to Node B, which decrypts it and removes the padding. Everything is
//! sent in pieces of that one size, including the key exchange.

use std::{
    hash::{DefaultHasher, Hash, Hasher},
    io::{ErrorKind, Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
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

const KEM_PUBKEY_LEN: usize = 1216;
const CIPHERTEXT_LEN: usize = 1120;

const NUM_PACKETS_KEM_PUBKEY: usize = KEM_PUBKEY_LEN.div_ceil(PACKET_SIZE);
const NUM_PACKETS_KEM_CIPHERTEXT: usize = CIPHERTEXT_LEN.div_ceil(PACKET_SIZE);

const KEM_PUBKEY_PADDING_AMOUNT: usize = NUM_PACKETS_KEM_PUBKEY * PACKET_SIZE - KEM_PUBKEY_LEN;
const KEM_C_PADDING_AMOUNT: usize = NUM_PACKETS_KEM_CIPHERTEXT * PACKET_SIZE - CIPHERTEXT_LEN;

fn usage_and_die() {
    eprintln!("Usage:");
    eprintln!();
    eprintln!("cargo run -- server [server-listen-port]");
    eprintln!("cargo run -- client [client-listen-port] [server-listen-port]");
    std::process::exit(-1);
}

fn calc_hash<T: Hash>(value: &T) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

fn send_equal_data_per_packet(stream: &mut TcpStream, data: &[u8]) -> usize {
    /*
     * Returns amount of data sent.
     */

    // data.len() should be a multiple of PACKET_SIZE already
    let num_packets = data.len() / PACKET_SIZE;
    let mut start = 0;
    for _ in 0..num_packets {
        stream
            .write_all(&data[start..(start + PACKET_SIZE)])
            .unwrap();
        start += PACKET_SIZE;
    }
    start
}

fn read_message(stream: &mut TcpStream) -> Vec<u8> {
    /*
     * Reads everything the application sends. A single read may return any part of it, so a
     * short read does not mean that the message is over.
     */
    stream.set_read_timeout(Some(END_OF_MESSAGE)).unwrap();
    let mut message = Vec::new();
    let mut buffer = [0; PACKET_SIZE];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return message,
            Ok(bytes_read) => message.extend(&buffer[..bytes_read]),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                // The application may take its time before it starts.
                if !message.is_empty() {
                    return message;
                }
            }
            Err(error) => panic!("cannot read the message: {error}"),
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

fn padding_len(padded: &[u8]) -> usize {
    /*
     * Reads the length of the padding from the end of a decrypted message.
     */
    let indicator = padded
        .last_chunk()
        .expect("a padded message holds an indicator");
    u16::from_be_bytes(*indicator) as usize
}

fn main() {
    println!("PACKET_SIZE is {PACKET_SIZE}");
    let args: Vec<String> = std::env::args().collect();

    if args.len() < 2 {
        usage_and_die();
    }

    let role = &args[1]; // server (node B) or client (node A)
    if role.to_lowercase() != "server" && role.to_lowercase() != "client" {
        usage_and_die();
    }

    let mut hpke = Hpke::<HpkeLibcrux>::new(
        Mode::Base,
        KemAlgorithm::XWingDraft06,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    );

    if role == "server" {
        // Node B

        let server_listen_port: i32 = args[2].parse().unwrap();
        let listener = TcpListener::bind(format!("127.0.0.1:{}", server_listen_port)).unwrap();
        println!("[Node B] Listening on {server_listen_port}");

        for stream in listener.incoming() {
            let mut stream = stream.unwrap();

            let now = std::time::Instant::now();

            let (server_private_key, server_public_key) =
                hpke.generate_key_pair().unwrap().into_keys();
            let mut padded_public_key: Vec<u8> = server_public_key.as_slice().to_vec();
            // Use 0s for padding here, but should implement random bytes to hide
            // the fact that this is a key.
            // 1216 is X-Wing ecapsulation public key length.
            padded_public_key.extend_from_slice(&[0_u8; KEM_PUBKEY_PADDING_AMOUNT]);
            send_equal_data_per_packet(&mut stream, &padded_public_key);
            println!(
                "[Node B] Sent encapsulation key to Node A in {:?}",
                now.elapsed()
            );

            // Receive padded ciphertext.

            let mut padded_ciphertext: Vec<u8> = Vec::new();
            for _ in 0..NUM_PACKETS_KEM_CIPHERTEXT {
                let mut packet_buf: [u8; PACKET_SIZE] = [0; PACKET_SIZE];
                stream.read_exact(&mut packet_buf).unwrap();
                padded_ciphertext.extend(packet_buf);
            }

            println!("[Node B] Received ciphertext from Node A");

            // X-Wing ciphertext len is 1120 bytes, so chop of extra padding
            let ciphertext = &padded_ciphertext[..CIPHERTEXT_LEN];

            let now = std::time::Instant::now();
            let mut receiver_context = hpke
                .setup_receiver(ciphertext, &server_private_key, b"", None, None, None)
                .unwrap();
            println!("[Node B] Derived shared secret in {:?}", now.elapsed());

            // Process encrypted data

            let mut encrypted: Vec<u8> = vec![];

            // Node A closes the connection after the last packet.
            stream.read_to_end(&mut encrypted).unwrap();

            println!("[Node B] Encrypted size: {} bytes", encrypted.len());
            println!("[Node B] Encrypted hash: {}", calc_hash(&encrypted));

            let now = std::time::Instant::now();
            let decrypted: Vec<u8> = receiver_context.open(b"", &encrypted).unwrap();
            println!("[Node B] Decrypted data in {:?}", now.elapsed());
            let decrypted_len = decrypted.len();

            let len_padding = padding_len(&decrypted);

            println!("[Node B] Decrypted size: {} bytes", decrypted_len);
            println!("[Node B] Decrypted hash: {}", calc_hash(&decrypted));
            println!("[Node B] Len padding: {len_padding}");
            println!(
                "[Node B] Message size: {} bytes",
                decrypted_len - len_padding
            );
            println!("\n");
        }
    } else {
        // client Node A
        let client_listen_port: i32 = args[2].parse().unwrap();
        let server_listen_port: i32 = args[3].parse().unwrap();

        println!("[Node A] Listening on {client_listen_port}");
        println!("[Node A] Will connect to Node B on {server_listen_port}");

        // Node A listens for traffic to send to Node B
        let listener = TcpListener::bind(format!("127.0.0.1:{}", client_listen_port)).unwrap();

        for stream in listener.incoming() {
            let mut recv_stream = stream.unwrap();

            // Connection bewteen Node A and Node B
            let mut send_stream =
                TcpStream::connect(format!("127.0.0.1:{}", server_listen_port)).unwrap();

            // Receive KEM pubkey and setup ciphertext
            let mut padded_public_key: Vec<u8> = Vec::new();
            for _ in 0..NUM_PACKETS_KEM_PUBKEY {
                let mut packet_buf: [u8; PACKET_SIZE] = [0; PACKET_SIZE];
                send_stream.read_exact(&mut packet_buf).unwrap();
                padded_public_key.extend(packet_buf);
            }

            println!("[Node A] Received encapsulation key from Node B");

            let now = std::time::Instant::now();

            let server_public_key =
                HpkePublicKey::new(padded_public_key[..KEM_PUBKEY_LEN].to_vec());
            let (ciphertext, mut sender_context) = hpke
                .setup_sender(&server_public_key, b"", None, None, None)
                .unwrap();

            let mut padded_ciphertext: Vec<u8> = Vec::new();
            padded_ciphertext.extend_from_slice(&ciphertext);
            padded_ciphertext.extend_from_slice(&[0_u8; KEM_C_PADDING_AMOUNT]);

            // Send ciphertext to server
            send_equal_data_per_packet(&mut send_stream, &padded_ciphertext);
            println!(
                "[Node A] Created and sent KEM ciphertext to Node B in {:?}",
                now.elapsed()
            );

            let now = std::time::Instant::now();

            let mut msg = read_message(&mut recv_stream);

            println!("[Node A] Received data to send in {:?}", now.elapsed());

            // Encrypted packet format:
            // data
            // padding (0 to PACKET_SIZE - 1 bytes)
            // len_padding (2 bytes)
            // AEAD tag (16 bytes)

            let padding_len = add_padding(&mut msg);
            let msg_len = msg.len();

            let now = std::time::Instant::now();
            // No AAD
            let msg_encrypted: Vec<u8> = sender_context.seal(b"", &msg).unwrap();
            println!("[Node A] Encrypted padded data in {:?}", now.elapsed());

            println!("[Node A] Unencrypted size: {msg_len} bytes");
            println!("[Node A] Unencrypted hash: {}", calc_hash(&msg));
            println!("[Node A] Encrypted size: {} bytes", msg_encrypted.len());
            println!("[Node A] Encrypted hash: {}", calc_hash(&msg_encrypted));
            println!("[Node A] Number of padding bytes: {padding_len}");

            let num_packets = msg_encrypted.len() / PACKET_SIZE;

            let now = std::time::Instant::now();
            println!("[Node A] Sending {num_packets} packets");

            let bytes_sent = send_equal_data_per_packet(&mut send_stream, &msg_encrypted);

            println!("[Node A] Sent {} bytes in {:?}", bytes_sent, now.elapsed());
            println!("\n");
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
            let received = &decrypted[..decrypted.len() - padding_len(&decrypted)];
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
        assert_eq!(read_message(&mut stream), [7; 3000]);
        drop(writer.join().unwrap());
    }
}
