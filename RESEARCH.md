# Research notes for issue #5 (traffic padding)

Notes behind the design of [`12.1-time-padding`](12.1-time-padding/README.md). Not part of the PoC itself.

## What the issue asks for

Issue #5 has three layers, drawn in nihilist's diagram:

1. **Size padding:** every packet has the same size.
2. **Time padding:** packets leave at a fixed interval, and a decoy fills any gap.
3. **Traffic padding:** 0-2 s of random decoys before and after each sequence.

Upstream PoC 12 (issue #69, paid and merged) covers layer 1. It reads one blob, pads it, and sends it as fast as the socket allows. PoC 7.5 paces decoys, but only decoys. Layers 2 and 3 for real traffic were not built anywhere on 23 December 2026.

Constraints found elsewhere in the tracker:

| Source | Constraint |
|---|---|
| #28 | The receiving node dictates what incoming traffic looks like |
| #41 | 50 kbit/s to 3 Mbit/s; anonymity first, usability second |
| #27, spec | The observer logs timing, sizes and total amounts, for months |
| #161 | Transport should be UDP and one-directional; retransmission is a separate PoC |
| #92 | Keep dependencies few |
| #125 | Tested on Debian 13; closed-source systems are not supported |

Requests from the comments on #5, reread from a screen recording of 23 December 2026 (10 comments, nothing new since the first read):

| Comment | Status in this PoC |
|---|---|
| nihilist: nodes that break the rules are rejected | Each session is held to the receiver's rate |
| CivilContemporary: consider bad connections | Reordering is repaired and loss costs one stream. A session resumes after an outage or a change of address |
| nihilist, Ghost: PoW for new nodes, then traffic credits | Not here. PoC 6 and #45 cover it |

Excess packets are dropped, and nobody is banned by address. UDP source addresses can be forged, so a ban would let anyone get someone else banned. Only packets that decrypt count towards the limit, for the same reason.

## What the literature says about each layer

**Constant intervals leak through the timer.** Fu, Graham, Bettati and Zhao built this exact design: a 10 ms timer that sends a payload packet if one is waiting and a dummy otherwise. Incoming payload slightly delays the timer interrupt. With 1,000 packets, the variance or the entropy of the gaps separated 10 from 40 packets/s with almost 100% accuracy. They advise against constant intervals and propose random ones, drawn from a normal distribution truncated to 1-19 ms. ([ICPP 2003](https://people.engr.tamu.edu/bettati/Papers/icpp2003/html/icpp2003.html), [ICDCS 2003](https://people.engr.tamu.edu/bettati/Papers/icdcs2003/icdcs2003.pdf))

**Random amounts of padding average out.** Tamaraw pads the number of packets to a multiple of a parameter L. Its authors credit this for giving a provable limit on attack accuracy, which its predecessor BuFLO lacks. ([CCS 2014](https://www.cs.uwaterloo.ca/%7Eiang/pubs/webfingerprint-ccs14.pdf)) CS-BuFLO pads to powers of two instead, which reveals at most a logarithmic amount about the size and costs at most a factor of two. ([arXiv 1401.6022](https://arxiv.org/pdf/1401.6022))

**Partial obfuscation is not enough.** DeepCorr links the two ends of a Tor connection from timing and sizes, and found that Tor's obfs4 without timing obfuscation gives no protection. ([CCS 2018](https://arxiv.org/pdf/1808.07285)) DeepCoFFEA reports that lightweight defences do not stop it either. ([abstract](https://experts.umn.edu/en/publications/deepcoffea-improved-flow-correlation-attacks-on-tor-via-metric-le/))

**Always-on cover traffic is what the strongest systems use.** Loopix clients send at random (Poisson) times whether or not they have messages, so an observer cannot tell if they are communicating. ([arXiv 1703.00536](https://arxiv.org/pdf/1703.00536)) Even so, MixMatch linked flows across the Nym mixnet, though cover traffic made it much harder. ([PoPETs 2024](https://www.petsymposium.org/popets/2024/popets-2024-0050.php))

**Users coming and going still leaks.** Intersection attacks compare who was active when, over many sessions. Padding inside a session does not help. ([Mathewson and Dingledine](https://www.freehaven.net/anonbib/cache/draft-e2e-traffic.pdf))

**Accepting packets out of order is standard.** IPsec receivers keep a sliding window, usually 32 or 64 packets, to accept late packets and still refuse replays. This PoC uses 64. ([RFC 6479](https://www.rfc-editor.org/rfc/rfc6479))

**Active attackers also exist.** "Dropping on the Edge" shows that cells which Tor relays silently drop can be used to mark a flow. Here the output of a node does not depend on what it receives, but relaying across several hops was not built or tested. ([PoPETs 2018](https://petsymposium.org/popets/2018/popets-2018-0011.php))

**Privacy can be a dial.** NetShaper shapes traffic with differential privacy, which trades bandwidth for a measurable amount of leakage. It is an alternative to fixed session lengths if those prove too expensive. ([USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/sabzi))

## How strong is the jitter?

- **Short observations at 1 ms:** random gaps leak. With 300 packets per guess, the attack named busy or idle correctly in 369 of 600 cases (61.5% ± 3.9). Earlier rounds pooled runs of 40 guesses, got 50%, and wrongly concluded that there was no leak.
- **Constant intervals at 1 ms** leak more: 184 of 240 correct (76.7%) over the last six runs, which ranged from 40% to 95%.
- **Why:** the timer restarts from "now" after a stall, so lost time is never made up. Idle links lose more of it: 68 µs per packet against 50 µs on busy ones.
- **Long observations:** 3,000 packets per guess. In the first run of 55, the standard deviation of the gaps scored 71%. It did not repeat: 56% in the second run, and no signal with both runs combined. The best other statistic, entropy, scored 60% of 110, which shuffled labels matched 7% of the time.
- **Visitor matching at 1 ms:** 222 of 1,600 correct (13.9%, guessing 12.5%, p = 0.05), pooled over all rounds. After 800 tries it stood at 15.1% (p = 0.016). The direct correlation between a visitor's traffic and the packet counts was +0.025 ± 0.016 at best (176 flows). If that is real, it would take roughly 24 minutes of on/off traffic to single out a visitor at 1 ms per packet.
- **Where it comes from:** at 1 ms, stalls of the sending thread hit 0.20% of real packets and 0.12% of decoys (52,000 and 268,000 packets). At 3.2 ms the difference was gone: 0.43% and 0.52% (16,000 and 84,000 packets).
- **At a real speed:** at 3.2 ms, with 300 packets per guess, constant intervals scored 129 of 250 (51.6% ± 6.2) and random gaps 427 of 850 (50.2% ± 3.4).
- **Watching for longer:** the largest difference those 850 samples still allow would take at least 3 minutes of a constantly busy or idle link to be right 90% of the time (entropy; 5 to 7 minutes for the other three statistics). This is a lower limit for these four statistics on one Mac, not a guarantee: each limit holds with 95% confidence on its own, and a cleverer statistic could do better.
- **What this means:** the leak at 1 ms is real, and none was found at real speeds. It should shrink quickly on slower tiers, because the timer error stays the same size while the jitter grows.
- **Tried and rejected:** catching up after a stall. Busy and idle links then ran at the same average speed (1002.4 and 1002.3 µs), but the shape of the gaps gave them away instead: 365 of 600 (60.8%).
- **Tried and rejected:** busy-waiting for the last 100 or 300 µs before each send. Constant intervals still leaked (70-85%), because the remaining difference comes from the send call itself, not from waking up late.

## How well these sources were read

- Relevant sections read in the original: ICPP 2003, ICDCS 2003, Tamaraw, CS-BuFLO, DeepCorr's countermeasures, about a third of Loopix.
- Search summary or abstract only: DeepCoFFEA, MixMatch, Mathewson and Dingledine, RFC 6479, Dropping on the Edge, NetShaper.
- Not accessible: the "Anonymity Trilemma" paper cited in #41 (the server refused the download).

## Side finding: PoC 12 corrupts some messages

Found by reading the code, then confirmed by running it. [`12-e2ee-traffic-padding`](12-e2ee-traffic-padding/README.md) holds a fixed copy and a table of what changed. The causes:

- **Padding:** the code did not reserve room for the tag and the length field when a message was an exact multiple of 1337 bytes, and miscounted the padding just below one. About 1.3% of message lengths were affected.
- **Reading:** a read that returned less than a full packet was taken for the end of the message. TCP may split data anywhere, so large or slowly written messages were cut off without an error.
- **Packet size:** the number of packets for the public key was computed from the length of the ciphertext, so some packet sizes did not compile.

## Notes for the real implementation

- **Let the kernel time the packets.** On Linux, `SO_TXTIME` with the `fq` queue takes a departure time for each packet, so waking up late in user space matters less. This would shrink the timer leak at its source. ([LWN](https://lwn.net/Articles/822726/), [tc-etf](https://man7.org/linux/man-pages/man8/ETF.8.html))
- **Hellos can be recognised.** ML-KEM ciphertexts are not uniformly random bytes. Kemeleon is an IETF draft that encodes them to look random. It matters only if Datura wants to hide that a session is starting. ([draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-kemeleon/))

## Security audit of the PoC

Found by reading the code, then fixed:

| Problem | Fix |
|---|---|
| A failing local service stopped the whole node | Each stream has its own thread and can fail alone |
| A recorded session could be replayed to the service | Hellos carry the current minute and are accepted once |
| Anyone could replace the active session with their own | Sessions are kept per source address and cannot be replaced |
| A forged ICMP error ended the sender's session | The socket is unconnected, and a failed send counts as a lost packet |
| Every junk packet cost a key exchange (88 µs) | Junk on an open session costs 1.3 µs; unknown addresses still cost 88 µs |
| A session could stop without its final padding | A closed queue is now treated as the end of the data |
| Counter overflow after 2^32 data packets; keys left in memory | Counter wraps; X-Wing keys are wiped |

Tests cover the first three. The rest were checked by reading or by benchmark.

Second round. Every problem was reproduced before it was fixed, and each now has a test:

| Problem | Fix |
|---|---|
| The receiver did not enforce its rate (20,000 packets accepted in the time for 16) | Token bucket per session: 1.1x the rate, bursts of 128 |
| Two swapped packets ended the session | 64-packet window and a reorder buffer |
| One lost packet ended the session, which left an `always-on` link dead for good | Only the damaged stream is cut off |
| A stream with missing data looked complete to the service | The connection is reset unless the end was received |
| A sender could open threads without limit | At most 256 streams, and timeouts on the service |

Mistakes in the new code, found by testing and review before finishing:

- The reorder buffer was one packet too small, so one loss on a busy link damaged up to six streams.
- A hostile sequence number could overflow a counter.
- A service that sent an answer never saw the end of its stream.

The hello is now also sent three times, because losing a single one lost the whole session. A test drops the first two.

Old and new version on the same bad network (1% lost, 2% delayed by 5-50 ms, 120 streams of 20 kB):

| | Intact | Cut off, but reported as complete |
|---|---|---|
| Before | 3 | 3 |
| After | 99 | 0 |

Third round, measured on the real programs before and after:

| Situation | Before | After |
|---|---|---|
| 25,000-28,000 junk packets/s from one stranger | 1 of 20 streams intact | 20 of 20 |
| 46,000-80,000 junk packets/s from three | 0-1 of 20 | 0-1 of 20 |
| 12 s offline, `always-on` | 0 of 20, never recovers | 20 of 20 |
| 12 s offline, then a new address | not measured | 20 of 20 within a minute |

- **Junk floods:** every junk packet cost a key exchange. The receiver now examines at most 1000 possible hellos per second. In the case that still fails, it spends about 90% of its time in the kernel's receive call, so the limit is no longer this code.
- **Interruptions:** the sender repeats an encrypted hello every minute, whatever the traffic. It carries the session's name and key, so the receiver can pick the session up again.
- **Replays:** a repeated hello is a new thing to replay. The receiver therefore remembers each session for 12 minutes (4 at first, see the next round), longer than any hello stays valid, and keeps refusing packets it already accepted. An attacker who replays a hello during an outage can delay the sender's return by up to a minute.
- **Stream starts are marked.** After a loss, the receiver skips to the next marked start. Before, losing the end of one stream also cost the whole next one.
- **Do the tests notice?** Seven protections were disabled one at a time in a copy. The tests missed one at first, so a case was added. Now all seven are caught.
- **Dependencies:** all 62 crates were checked against the [OSV database](https://osv.dev) on 23 December 2026, with no known vulnerabilities.
- **Not optimised:** the X-Wing library regenerates its ML-KEM key on every key exchange. Caching it would be faster, but would mean writing our own version of the cryptography.

Fourth round:

| Problem | Before | After |
|---|---|---|
| Hostile senders fill the reorder buffers and stream queues | about 420 MB | about 220 MB |
| Senders whose clock is off by a few minutes were silently ignored | 1 minute tolerated | 5 minutes |
| Every new session scanned all remembered ones (added in round three) | 30-100 µs extra with 23,000 remembered | none |
| The receiver printed the IP address of every sender | printed | not printed |

The memory figures are extrapolated to the limits from 1,000 sessions (89 MB) and 48 streams (63 MB before, 26 MB after). [Whonix](https://www.whonix.org/wiki/TimeSync) sets a clock up to 3 minutes wrong at boot on purpose, which is why the clock matters here.

Unsafe code is now forbidden in the crate, and the loop that decides when a session ends was simplified.

Fifth round, looking for what would break on Debian 13. Nothing was run on Debian:

| Problem | Fix |
|---|---|
| Debian 13 packages Rust 1.85, but `ml-kem` and `keccak` need 1.89 | `Cargo.toml` states the version, so older compilers explain the problem. CONTRIBUTING.md already asks for rustup |
| Debian's `nc` keeps the connection open after the end of the file, so the README example would never finish ([manual](https://manpages.debian.org/trixie/netcat-openbsd/nc.1.en.html)) | The README says to use `nc -N` |
| Linux buffers about 208 KiB per socket by default, estimated at under 100 cells. A buffer of about that many cells, set on the Mac, weakened the junk flood protection | A thread that only empties the socket, and a request for a larger buffer |

Streams that arrived intact during 24,000 junk packets/s, all measured on the Mac:

| Socket buffer | One thread | Own thread for the socket |
|---|---|---|
| Linux default, about 100 cells | 34 of 60 | 33 of 40 |
| Most that Linux grants without an administrator, about 200 cells | 35 of 40 | 39 of 40 |

An administrator can raise the limit with `sysctl net.core.rmem_max`.

Sixth round:

| Problem | Before | After |
|---|---|---|
| One idle local program blocked all others on the sending node | 0 of 10 other transfers arrived | 10 of 10 in 0.9 s |
| The same, after the idle program had sent something | 0 of 10 | 10 of 10 after 10 s |
| 200 silent programs used up every waiting place | blocked forever | dropped after a minute, then 10 of 10 |

Padding rules compared on 1,000 invented pages (log-normal sizes, median 2,000 packets). "Page guessed" is how often an observer who knows all sizes names the right page:

| Rule | Page guessed | Pages with a length of their own | Traffic sent per packet needed |
|---|---|---|---|
| None | 92.0% | 84.6% | 1.00 |
| Random 0-2 s at both ends, 100 visits | 32.3% | - | 1.06 |
| [Padme](https://www.petsymposium.org/popets/2019/popets-2019-0056.pdf) | 11.9% | 1.9% | 1.02 |
| Multiples of 512 packets | 4.6% | 1.4% | 1.08 |
| Steps of 1.25x | 2.2% | 0.2% | 1.13 |
| Steps of 1.5x | 1.3% | 0.1% | 1.24 |
| Doubling (this PoC) | 0.9% | 0.2% | 1.44 |
| Steps of 4x | 0.5% | 0.0% | 2.14 |

Doubling is a reasonable default. Steps of 1.5x would be the choice if traffic matters more.

Seventh round, found by reading the packet-handling code again:

| Problem | Before | After |
|---|---|---|
| Sessions that fell silent and came back were not counted, so the limit of 1,024 could be bypassed | 355 MB with 4,000 sessions, growing with every further wave | 95 MB |
| A session that moved to a new address removed the entry of another session that now used its old one | the other session was cut off | unaffected |

The memory limits given for round four only hold since this fix.

Each new protection was switched off on purpose to see whether a test notices. One was not noticed at first, so its test was extended.

Eighth round:

| Problem | Before | After |
|---|---|---|
| Every data packet carried its packet number in the clear. An observer could read how long a session had been running, and link the old and new address of a sender that moved | readable | encrypted |

[RFC 9147](https://www.rfc-editor.org/rfc/rfc9147.html) (DTLS 1.3) encrypts packet numbers for this reason. The method is the one QUIC uses ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html), section 5.4): a separate key, and the end of the encrypted packet as the nonce. It takes no extra bytes and no new dependency.

What remains visible: hellos can be recognised, because they contain an X25519 public key. One bit of it is always zero, and it is always a valid curve point (200 of 200 hellos, against 103 of 200 random strings). Hellos are sent on a fixed schedule, so they say nothing about the traffic, but the schedule itself could help to recognise a sender that moved. Hiding this needs a special encoding such as Elligator, which was not tried.

The test that shows how easily unpadded traffic is matched failed once in about 60 runs, right after a compile on a Mac short of memory. It did not fail again, even with six busy processes, so the cause is a guess. Its limit was lowered from 6 of 8 to 4 of 8 correct matches.

Ninth round, no change to the code:

- **Random event sequences** ([session_fuzz.rs](session_fuzz.rs)): three honest senders with loss, delays, repeats, moves and silence, against an attacker who replays recordings and forges addresses. In about 620 runs with this attacker, 188 of them with overflow checks, no stream was corrupted or delivered twice, no packet was accepted twice, and every sender recovered.
- **Does that test notice anything?** Yes: it finds both bugs of round seven, and four protections that were switched off on purpose. A first version missed two of the four, because its attacker never replayed a recording in order.

Tenth round:

| Problem | Before | After |
|---|---|---|
| The receiver printed a line for every session and stream, so strangers could fill the disk (60 hostile sessions, 12 seconds) | 115,779 lines, 30 GB per day | 3 lines, at most about 1 MB per day |

It now prints totals at most every 10 seconds, and nothing if nothing happened. This also avoids keeping a record of when each session began and ended.

Eleventh round: the same 60 sessions also took up the connections to the local service. An honest sender sent 30 small streams during the attack:

| Honest streams that arrived | Before | After |
|---|---|---|
| Service closes connections at once | 31 of 90 | 112 of 120 |
| Service takes 1 second to close | 2 of 60 | 79 of 90 |
| Connections opened by the attack in 12 seconds (service closes at once) | 13,000 to 16,000 | 2,900 |

- **The rule:** every session is guaranteed 4 of the 256 places, and gets more only while over half of them are free. A stream keeps its place for at least 1 second.
- **Why not a fixed limit:** it hurt honest senders without any attack. With a service that takes 0.2 seconds to close, a limit of 4 let 8 of 30 streams through, and a limit of 8 let 15 through. With the rule above it was 30 of 30.
- **Why 1 second:** a closed connection keeps its local port number for a while (30 seconds on macOS, 60 on Linux). Without a pause the attack used up all 16,384 of them on the Mac, and unrelated programs could no longer connect. With it, a node opens at most 256 connections per second, or 15,360 per minute, which should fit the roughly 28,000 ports Linux offers by default. That was calculated, not tested on Linux.
- **What remains:** 64 sessions, each using its share, can still fill all places. The honest sender in this test sent about 4 streams per second, right at its share, which probably explains the few that were lost.

Twelfth round, a review of every line, tests included. Node B now has its own file, `receiver.rs`, and the matching attack no longer tries timer noise, which the README never used. Four faults turned up:

| Problem | Before | After |
|---|---|---|
| A service answers forever, and the sender disappears | Connection still held after 65 seconds | Closed after 1 minute |
| A service stops reading after 327 KB of 600 KB | Status line says "complete" | Status line says "cut off" |
| `random-ends` should add 0-2 seconds, but used 208 packets at every rate | Up to 40 seconds at 50k, 0.7 seconds at 3m | Up to 2 seconds at every rate |
| Wrong arguments | Raw debug output | Readable usage text |

- **Why the first one matters:** a sender could ask for endless answers in one session after the other, and collect all 256 connections despite the limit of round eleven.
- **The price:** a service that is still answering 1 minute after a stream ended has its connection closed, and may see an error.
- **What the status line counts now:** "complete" means that everything was handed to the service's connection. "Dropped" means that there was no free place. Everything else is "cut off".
- **One odd result:** a run of 48 guesses matched 29% of the visitors. Two repeats of 192 guesses gave 11.5% and 12.5%, and the old code 9.4%. All runs are part of the total above, except the one with the old code.

Thirteenth round:

| Problem | Before | After |
|---|---|---|
| 12.1: a service that echoes 5 MB while receiving it got stuck and was cut off | 560 KB arrived | all of it |
| 12.1: the same with 20 times as much answer | 63 KB arrived | all of it |
| PoC 12: a stranger connects to Node B and leaves | Node B crashes | prints an error and continues |
| PoC 12: libraries with published advisories ([OSV](https://osv.dev), 24 December 2026) | 11 crates | 1, a build tool that is unmaintained |

- **The cause in 12.1:** the node read the service's answer only after the stream ended. With both buffers full, each side waited for the other. It now discards what has been answered before every write.
- **How serious the advisories are:** judging by their descriptions, most concern functions that PoC 12 does not call. The update needed no change to its code, and new and old nodes still understand each other.
- **A stream can vanish without a trace:** if its first packet is lost, the rest is skipped, because it must not pass for a complete file. The service sees no connection, and the status line does not count it.
- **Nothing found:** the way from the sending program to the service takes 3.2 ms (median) and 14 ms at worst at 3 Mbit/s, so nothing was changed there. 12.1 has no known vulnerable libraries.

Fourteenth round, no new features:

| Problem | Before | After |
|---|---|---|
| PoC 12: a stranger sends Node B endless data | kept in memory, 223 MB after 300 MB | refused above 64 MB, 67 MB at most |
| 12.1: a random number generator that is never used was compiled in | 48 crates | 46 crates |

- **PoC 12, exact limit:** a message of 67,108,864 bytes arrives whole. One byte more is refused by Node A, and the next message still arrives. The original has no limit, but it crashes on such data as soon as the stranger stops.
- **12.1, slow services:** nothing tells the sender to slow down. At 3 Mbit/s, a service that read 1 Mbit/s got 1.4 of 3 MB before it was cut off. A 600 KB transfer fit into the buffers and arrived. Fixing this needs a message back to the sender, which is a new feature.
- **Long run:** 1,253 streams over one session in about a minute, all intact. Memory, threads and open files did not pile up.
- **Tests on a busy machine:** 20 runs, four at a time, all passed.
- **Memory attack:** 1,000 sessions with full reorder buffers took 90 MB. 48 streams to a service that never reads took 19 MB.
- **X-Wing:** still a draft. The library follows version 06, and the newest is version 11 (September 2026). The test vectors of version 11 match the ones the library is tested with, so nothing has to change.

Fifteenth round, no new features. This time the code was broken on purpose, automatically and one spot at a time, to see what the tests notice:

| Program | Changes that compile | Missed before | Missed now |
|---|---|---|---|
| 12.1 | 209 | 66 | 19 |
| PoC 12 | 39 | 19 | 8 |

- **The worst gap:** with the time padding of 12.1 removed, all 37 tests still passed. Only the `attack` command would have shown it. No test noticed either when all sessions used the same key, when recorded packets were accepted again, or when a stream with a hole was reported as complete.
- **The program was right** in every one of these cases. 12.1 has 46 tests now.
- **One fault in 12.1, found because a new test got stuck once:** a service that is stuck and then catches up can miss that its stream was cut off, and waits forever. Before, 8 of 48 such services were never told. Now it is 0 of 60, because the node waits 1 second before it resets the connection. The service never took the stream for complete.
- **The cause is macOS:** a script without any of this code loses the reset in 64 of 240 tries, and in none of 240 with a short wait. Not tested on Linux.
- **What is still missed** makes no practical difference (a limit that is off by one), is hard to test (wiping a key from memory), or was tried with the real programs instead (arguments, the 64 MB limit).
- **PoC 12, silent connections:** one connection that said nothing blocked Node A or Node B for as long as it stayed open. It is dropped after 30 seconds now. Node A also reads the whole message before it connects to Node B, so a slow application no longer occupies Node B. An original Node A connects first, so its application has 30 seconds to start.
- **Still open in PoC 12:** a stranger who connects again and again, or sends one byte at a time, can still hold up Node B. That needs connections side by side, which is a new feature.
