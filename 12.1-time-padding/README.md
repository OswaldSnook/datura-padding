# PoC 12.1: Time padding

PoC 12 makes every packet the same size. This PoC also hides **when** packets are sent and **how many** there are (issue #5), then attacks itself to check that it works.

## How it works

- Every UDP packet is 1200 bytes and encrypted, including its packet number. Real data and decoys look the same.
- Packets leave on a timer. If there is no data, a decoy goes out instead.
- The gaps are random, around a fixed average rate that the receiving node picks: 50k, 250k, 1m or 3m bit/s.
- When the data ends, decoys continue until the session is 512, 1024, 2048... packets long.
- The receiving node drops packets above its rate, and limits what junk from strangers can cost it.
- Late packets are put back in order. A lost packet or an outage cuts off only the current stream, never the whole session, and the service sees a broken connection instead of a complete file.

## Try it

Needs Rust 1.89 or newer, which Debian 13 does not package. Install it with [rustup](https://rustup.rs).

```
cargo build --release
nc -l 127.0.0.1 7003 > received                                   # the hidden service
./target/release/time-padding receiver 7002 7003 node-b.desc      # Node B
./target/release/time-padding sender 7001 7002 node-b.desc        # Node A
nc 127.0.0.1 7001 < some-file                                     # the user
```

On Debian, install `netcat-openbsd` and use `nc -N` in the last line. Without `-N` it never reports the end of the file.

Sender options: `constant` or `jittered` (default), and `random-ends`, `buckets` (default) or `always-on`.

Run the attacks with `./target/release/time-padding attack` (about 2 minutes, on an otherwise idle machine) and the tests with `cargo test`.

## Results

| Attack | Guessing | Size padding only | Issue #5 as drawn | This PoC |
|---|---|---|---|---|
| Find the visitor among 8 sources | 12.5% | 100% | 13% | 14% |
| Tell which of 8 pages is visited, after 100 visits | 12.5% | 100% | 99.8% | 25% |
| Tell a busy link from an idle one, 1 ms per packet | 50% | not tested | 77% | 62% |
| The same at 3.2 ms, the fastest real setting | 50% | not tested | 52% | 50% |

This suggests one change to issue #5, and one precaution:

1. **Change: pad to fixed session lengths, not by a random 0-2 seconds.** Random padding averages out when someone visits often.
2. **Precaution: use random gaps, not a constant interval.** At 1 ms per packet, a stress test no real setting uses, both leak, and random gaps leak less. At 3.2 ms neither leaked. If random gaps leak there at all, someone would have to watch a link that stays busy or idle for at least 3 minutes to be right 90% of the time. A [2003 paper](https://people.engr.tamu.edu/bettati/Papers/icdcs2003/icdcs2003.pdf) found the constant timer leaking at 10 ms on other hardware.

The `attack` command makes only 40 busy-or-idle guesses, so its result varies a lot (40% to 95% for the constant timer). The table uses 200 to 850.

The cost at 1 Mbit/s: 5-7 ms of delay per hop, 1.42 packets sent per packet needed in the page test, and at least 5 seconds per session.

On a bad network (1% of packets lost, 2% late), 101 of 120 small streams arrived intact and none was corrupted.

Measured on an Apple M1 over loopback. Not yet tested on Debian or a real network.

## Limits

- An observer still sees when a session starts, and its rough size. Only `always-on` hides that, at about 11 GB per day for 1 Mbit/s.
- The packets that announce a session can be recognised. They follow a fixed schedule, so they do not show whether a link is busy.
- Lost packets are detected but not resent, so large transfers will fail on a lossy link. If the first packet of a stream is lost, the service never sees that stream. Resending belongs to the transport in issue #161.
- A receiver that restarts has a new key, so its senders must be restarted with the new descriptor.
- If a node's key is stolen, recorded traffic to it can be decrypted. Node keys need regular rotation.
- During a flood of junk, new sessions rarely get through, and strangers can fill all 1024 session slots. With 64 sessions they can also fill the 256 connections to the service, because each session is guaranteed 4. All of this needs the PoW limits of PoC 6. Above roughly 25,000-60,000 junk packets per second, open sessions fail too.
- Nothing tells the sender to slow down. A service that reads more slowly than the link delivers is cut off once its buffers are full.
- Under attack the receiver can use about 220 MB of memory.
- Local connections are sent one at a time, so a large file delays the ones behind it. A connection that goes quiet for 10 seconds while another is ready is cut off.
