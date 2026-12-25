## PoC 12: E2EE traffic padding

This is a fixed copy of PoC 12 from the Datura Network (CC0). The packet format is unchanged, so it works together with the original.

| Message | Original | Fixed |
|---|---|---|
| Exact multiple of 1337 bytes | the last packet of data is lost | arrives whole |
| 1 to 17 bytes short of a multiple | Node B crashes | arrives whole |
| Empty | both nodes crash | arrives as an empty message |
| 1 MB | cut off in 5 of 6 tries | 6 of 6 whole |
| Sent in two parts, 50 ms apart | the second part is lost | arrives whole |
| Someone connects to Node B and leaves, or sends nonsense | Node B crashes | prints an error and continues |
| Endless data to Node B | keeps all of it in memory | refused above 64 MB |
| A connection to either node that says nothing | blocks everyone else forever | dropped after 30 seconds |
| Missing or wrong arguments | crash | shows the usage |

`PACKET_SIZE` can now also be 1120 to 1215 or a small value such as 64, which did not compile before. `cargo test` checks every message size up to three packets.

The encryption libraries are updated from 0.5 to 0.8.3, because the old versions have published security advisories.

A message ends when the application closes the connection, or is quiet for half a second. An application that pauses for longer in the middle of a message still has it cut off. A message can be at most 64 MB, because Node B has to hold all of it to decrypt it. Each node handles one connection at a time, so a silent one delays the others for up to 30 seconds, and strangers who keep connecting to Node B can still hold it up.

### Usage:
```
$ cargo run -- server [server-listen-port]
$ cargo run -- client [client-listen-port] [server-listen-port]
```

Client listens on client-listen-port, pads traffic, encrypts traffic. Then, client sends traffic to server:server-listen-port. Server decrypts traffic, identifies how much padding there is. Padding can easily be stripped.

You are able to change PACKET_SIZE to anything. KEM padding and traffic padding are automatically adjusted.


### Demo
```
# (Window 1, netcat)
$ wc -c file.small
3000 file.small

$ wc -c file.big

8534 file.big



# (Window 2, server)
$ cargo run -- server 4444
   Compiling e2ee-traffic-padding v0.0.0 (/home/user/Datura-Network/Poc/12-e2ee-traffic-padding)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.16s
     Running `target/debug/e2ee-traffic-padding server 4444`
PACKET_SIZE is 1337
[Node B] Listening on 4444



# (Window 3, client)
$ cargo run -- client 5555 4444
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.03s
     Running `target/debug/e2ee-traffic-padding client 5555 4444`
PACKET_SIZE is 1337
[Node A] Listening on 5555
[Node A] Will connect to Node B on 4444



# (Window 1, netcat)
$ nc 127.0.0.1 5555 < file.big



# (Window 3, client)
...
[Node A] Received data to send in 25.397µs
[Node A] Received encapsulation key from Node B
[Node A] Created and sent KEM ciphertext to Node B in 5.523482ms
[Node A] Encrypted padded data in 859µs
[Node A] Unencrypted size: 9343 bytes
[Node A] Unencrypted hash: 6002068591939699001
[Node A] Encrypted size: 9359 bytes
[Node A] Encrypted hash: 141972074113600315
[Node A] Number of padding bytes: 809
[Node A] Sending 7 packets
[Node A] Sent 9359 bytes in 133.029µs



# (Window 2, server)
...
[Node B] Sent encapsulation key to Node A in 3.694685ms
[Node B] Received ciphertext from Node A
[Node B] Derived shared secret in 7.852367ms
[Node B] Encrypted size: 9359 bytes
[Node B] Encrypted hash: 141972074113600315
[Node B] Decrypted data in 874.529µs
[Node B] Decrypted size: 9343 bytes
[Node B] Decrypted hash: 6002068591939699001
[Node B] Len padding: 809



# (Window 1, netcat)
$ nc 127.0.0.1 5555 < file.small



# (Window 3, client)
[Node A] Received data to send in 19.356µs
[Node A] Received encapsulation key from Node B
[Node A] Created and sent KEM ciphertext to Node B in 5.287049ms
[Node A] Encrypted padded data in 558.868µs
[Node A] Unencrypted size: 3995 bytes
[Node A] Unencrypted hash: 5478095654138720446
[Node A] Encrypted size: 4011 bytes
[Node A] Encrypted hash: 11075420337445114709
[Node A] Number of padding bytes: 995
[Node A] Sending 3 packets
[Node A] Sent 4011 bytes in 57.097µs



# (Window 2, server)  
[Node B] Sent encapsulation key to Node A in 3.474822ms
[Node B] Received ciphertext from Node A
[Node B] Derived shared secret in 7.456054ms
[Node B] Encrypted size: 4011 bytes
[Node B] Encrypted hash: 11075420337445114709
[Node B] Decrypted data in 489.758µs
[Node B] Decrypted size: 3995 bytes
[Node B] Decrypted hash: 5478095654138720446
[Node B] Len padding: 995

```

![](screenshot.png)


Screenshot of wireshark during sending file.big, with PACKET_SIZE set to 1024. The first 8588 byte packet is from netcat. After that, all PSH/ACK packets are 1078 bytes (1024 + 54), even KEM packets (although, they remain padded with 0s, as mentioned in a comment in the code).