# Traffic padding for Datura Network

A proof of concept for issue #5 of the Datura Network: hide when packets are sent and how many there are, not only how big they are.

- [`12.1-time-padding`](12.1-time-padding/README.md): the PoC, how to run it, and its results
- [`12-e2ee-traffic-padding`](12-e2ee-traffic-padding/README.md): a fix for the existing PoC 12, which lost or cut off some messages
- [`RESEARCH.md`](RESEARCH.md): sources, measurements and security audits
- [`session_fuzz.rs`](session_fuzz.rs): a random test of the session logic

This is an experiment. It has not been tested on Debian or a real network yet, so do not rely on it for anonymity.
