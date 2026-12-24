// Random test of the session logic. Not part of the PoC, only a tool for checking it.
//
// Three honest senders lose, delay and repeat packets, change addresses and go quiet, while an
// attacker replays recordings, forges addresses and sends nonsense. After every packet, the rules
// in `deliver` and `check` must hold, and in the end every sender must get a stream through.
//
// To use it, append this file to `src/cell.rs` in a COPY of the PoC and run:
//   SECS=30 cargo test --release fuzz_sessions -- --nocapture
// It prints any broken rule with a seed. SEED=<number> repeats that one run.

#[cfg(test)]
mod fuzz {
    use super::*;
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use x_wing::{Kem, XWingKem};
    const GAP: Duration = Duration::from_millis(10);
    struct Honest {
        sealer: Sealer,
        port: u16,
        stream: i64,
        part: u32,
        open: bool,
        lens: HashMap<i64, u32>,
        held: Vec<Cell>,
        log: Vec<(i64, u32)>,
        done: i64,
        completed: Vec<i64>,
    }
    impl Honest {
        fn next(&mut self, rng: &mut StdRng) -> Cell {
            let frame = if self.open {
                match rng.random_range(0..10) {
                    0 | 1 => Frame::Decoy,
                    2 => {
                        self.open = false;
                        self.lens.insert(self.stream, self.part);
                        Frame::End
                    }
                    3 if rng.random_bool(0.2) => {
                        self.open = false;
                        Frame::Abort
                    }
                    _ => self.data(),
                }
            } else if rng.random_bool(0.5) {
                self.start()
            } else {
                Frame::Decoy
            };
            self.sealer.seal(&frame)
        }
        fn start(&mut self) -> Frame {
            self.open = true;
            self.stream += 1;
            self.part = 0;
            self.data()
        }
        fn data(&mut self) -> Frame {
            self.part += 1;
            Frame::Data(format!("{} {}", self.stream, self.part - 1).into_bytes())
        }
    }
    struct World {
        opener: Opener,
        now: Instant,
        start: Instant,
        swept: Instant,
        honest: Vec<Honest>,
        tape: Vec<(Cell, bool, Instant)>,
        seen: std::collections::HashSet<[u8; 16]>,
    }
    impl World {
        fn deliver(&mut self, port: u16, cell: &Cell) -> Result<bool> {
            let opened = self
                .opener
                .open(([127, 0, 0, 1], port).into(), cell, self.now);
            let is_hello = self
                .tape
                .iter()
                .rev()
                .any(|(c, hello, _)| *hello && c[..16] == cell[..16]);
            if matches!(opened, Opened::Frames(..))
                && !is_hello
                && !self.seen.insert(cell[1184..].try_into().unwrap())
            {
                return Err(Error::other("REPLAY accepted twice"));
            }
            if let Opened::Frames(id, frames) = &opened
                && let Some(h) = self.honest.iter_mut().find(|h| h.sealer.id == *id)
            {
                for f in frames {
                    match f {
                        Frame::Data(b) => {
                            let t = String::from_utf8(b.clone()).unwrap();
                            let (a, b) = t.split_once(' ').unwrap();
                            h.log.push((a.parse().unwrap(), b.parse().unwrap()));
                        }
                        Frame::Abort => h.log.clear(),
                        Frame::End => {
                            let log = std::mem::take(&mut h.log);
                            if log.is_empty() {
                                continue;
                            }
                            let s = log[0].0;
                            if !log.iter().enumerate().all(|(i, p)| *p == (s, i as u32))
                                || h.lens.get(&s) != Some(&(log.len() as u32))
                            {
                                return Err(Error::other(format!("CORRUPT stream {log:?}")));
                            }
                            if s <= h.done {
                                return Err(Error::other("REPEATED stream"));
                            }
                            h.done = s;
                            h.completed.push(s);
                        }
                        Frame::Decoy => {}
                    }
                }
            }
            self.check()?;
            Ok(opened != Opened::Rejected)
        }
        fn check(&self) -> Result<()> {
            let mut active = 0;
            for (id, s) in &self.opener.sessions {
                if s.reassembly.waiting.len() > MAX_WAITING_FRAMES {
                    return Err(Error::other("BUFFER"));
                }
                if !s.is_silent(self.now) {
                    active += 1;
                    if self.opener.sources.get(&s.source) != Some(id) {
                        return Err(Error::other("LOST active session has no address entry"));
                    }
                }
            }
            if active > self.opener.active_sessions {
                return Err(Error::other(format!(
                    "COUNT {active} active, {} counted",
                    self.opener.active_sessions
                )));
            }
            Ok(())
        }
        fn pass(&mut self, d: Duration) {
            self.now += d;
            while self.swept + Duration::from_secs(1) <= self.now {
                self.swept += Duration::from_secs(1);
                let silent = self.opener.cut_off_silent_sessions(self.swept);
                for h in &mut self.honest {
                    if silent.contains(&h.sealer.id) {
                        h.log.clear();
                    }
                }
            }
        }
    }
    fn run(seed: u64) -> Result<(usize, usize)> {
        let mut rng = StdRng::seed_from_u64(seed);
        let (sk, pk) = XWingKem::generate_keypair();
        let now = Instant::now();
        let mut w = World {
            opener: Opener::new(sk, GAP),
            now,
            start: now,
            swept: now,
            honest: Vec::new(),
            tape: Vec::new(),
            seen: Default::default(),
        };
        for i in 0..3 {
            w.honest.push(Honest {
                sealer: Sealer::new(&pk),
                port: i + 1,
                stream: 0,
                part: 0,
                open: false,
                lens: HashMap::new(),
                held: Vec::new(),
                log: Vec::new(),
                done: 0,
                completed: Vec::new(),
            });
        }
        for i in 0..3 {
            let c = w.honest[i].sealer.hello();
            w.tape.push((c, true, now));
            let p = w.honest[i].port;
            w.deliver(p, &c)?;
        }
        let mut hostile: Vec<(Sealer, u16)> = Vec::new();
        for _ in 0..300 {
            if w.now - w.start > Duration::from_secs(700) {
                break;
            }
            let i = rng.random_range(0..3);
            match rng.random_range(0..100) {
                0..45 => {
                    let lost = rng.random_bool(0.07);
                    for _ in 0..rng.random_range(1..90) {
                        w.pass(GAP);
                        let c = w.honest[i].next(&mut rng);
                        w.tape.push((c, false, w.now));
                        let port = w.honest[i].port;
                        if lost || rng.random_bool(0.01) {
                            continue;
                        }
                        if rng.random_bool(0.05) {
                            w.honest[i].held.push(c);
                            continue;
                        }
                        w.deliver(port, &c)?;
                        if rng.random_bool(0.02) {
                            w.deliver(port, &c)?;
                        }
                        if rng.random_bool(0.2) && !w.honest[i].held.is_empty() {
                            let n = rng.random_range(0..w.honest[i].held.len());
                            let h = w.honest[i].held.swap_remove(n);
                            w.deliver(port, &h)?;
                        }
                    }
                }
                45..57 => {
                    let c = w.honest[i].sealer.hello();
                    w.tape.push((c, true, w.now));
                    let p = w.honest[i].port;
                    w.deliver(p, &c)?;
                }
                57..67 => {
                    let p = rng.random_range(1..7);
                    if w.honest.iter().all(|h| h.port != p) {
                        w.honest[i].port = p;
                        if rng.random_bool(0.7) {
                            let c = w.honest[i].sealer.hello();
                            w.tape.push((c, true, w.now));
                            w.deliver(p, &c)?;
                        }
                    }
                }
                67..80 if !w.tape.is_empty() => {
                    for _ in 0..rng.random_range(1..6) {
                        let (c, hello, at) = w.tape[rng.random_range(0..w.tape.len())];
                        if !hello || w.now - at < Duration::from_secs(330) {
                            let p = rng.random_range(1..7);
                            w.deliver(p, &c)?;
                        }
                    }
                }
                80..84 if !w.tape.is_empty() => {
                    // Replays a recorded hello and everything that followed it, in order.
                    let recent: Vec<usize> = (0..w.tape.len())
                        .filter(|k| w.tape[*k].1 && w.now - w.tape[*k].2 < Duration::from_secs(330))
                        .collect();
                    if !recent.is_empty() {
                        let k = recent[rng.random_range(0..recent.len())];
                        let p = rng.random_range(1..7);
                        for j in k..(k + 200).min(w.tape.len()) {
                            let c = w.tape[j].0;
                            w.pass(GAP);
                            w.deliver(p, &c)?;
                        }
                    }
                }
                84..90 => {
                    if hostile.is_empty() || rng.random_bool(0.5) {
                        let s = Sealer::new(&pk);
                        let p = rng.random_range(1..7);
                        let c = s.hello();
                        w.tape.push((c, true, w.now));
                        w.deliver(p, &c)?;
                        hostile.push((s, p));
                    }
                    let k = rng.random_range(0..hostile.len());
                    for _ in 0..rng.random_range(0..40) {
                        w.pass(Duration::from_millis(1));
                        hostile[k].0.next_data_seq = if rng.random_bool(0.5) {
                            rng.random_range(0..200)
                        } else {
                            rng.random()
                        };
                        if rng.random_bool(0.1) {
                            hostile[k].0.next_counter = rng.random_range(0..1 << 40);
                        }
                        let c = hostile[k].0.seal(&Frame::Data(vec![1]));
                        let p = hostile[k].1;
                        w.deliver(p, &c)?;
                    }
                }
                _ => {
                    let d = rng.random_range(0..14_000);
                    w.pass(Duration::from_millis(d));
                    w.check()?;
                }
            }
        }
        // The network recovers and the attacker stops: everyone must get a whole stream through.
        w.pass(SILENCE + Duration::from_secs(1));
        for i in 0..3 {
            let port = w.honest[i].port;
            let c = w.honest[i].sealer.hello();
            w.tape.push((c, true, w.now));
            w.deliver(port, &c)?;
            let mut cells = Vec::new();
            if w.honest[i].open {
                w.honest[i].open = false;
                cells.push(w.honest[i].sealer.seal(&Frame::Abort));
            }
            let f = w.honest[i].start();
            cells.push(w.honest[i].sealer.seal(&f));
            let s = w.honest[i].stream;
            w.honest[i].open = false;
            w.honest[i].lens.insert(s, 1);
            cells.push(w.honest[i].sealer.seal(&Frame::End));
            for _ in 0..70 {
                cells.push(w.honest[i].sealer.seal(&Frame::Decoy));
            }
            for c in &cells {
                w.pass(GAP);
                w.deliver(port, c)?;
            }
            if w.honest[i].completed.last() != Some(&s) {
                return Err(Error::other(format!("STUCK sender {i} did not recover")));
            }
        }
        Ok((
            w.honest.iter().map(|h| h.completed.len()).sum(),
            w.honest.iter().map(|h| h.lens.len()).sum(),
        ))
    }
    #[test]
    fn fuzz_sessions() {
        let secs: u64 = std::env::var("SECS").map_or(5, |s| s.parse().unwrap());
        if let Ok(s) = std::env::var("SEED") {
            println!("FUZZ seed {s}: {:?}", run(s.parse().unwrap()));
            return;
        }
        let results: Vec<_> = (0..4u64)
            .map(|t| {
                std::thread::spawn(move || {
                    let (end, mut n, mut ok, mut all) =
                        (Instant::now() + Duration::from_secs(secs), 0, 0, 0);
                    let mut bad: BTreeMap<String, (u32, u64)> = BTreeMap::new();
                    while Instant::now() < end {
                        let seed = t * 1_000_000_000 + n;
                        match run(seed) {
                            Ok((a, b)) => {
                                ok += a;
                                all += b;
                            }
                            Err(e) => {
                                let k = e.to_string().split(' ').next().unwrap().to_string();
                                bad.entry(k).or_insert((0, seed)).0 += 1;
                            }
                        }
                        n += 1;
                    }
                    (n, ok, all, bad)
                })
            })
            .collect();
        let (mut n, mut ok, mut all) = (0, 0, 0);
        for r in results {
            let r = r.join().unwrap();
            n += r.0;
            ok += r.1;
            all += r.2;
            if !r.3.is_empty() {
                println!("FUZZ failures (count, first seed): {:?}", r.3);
            }
        }
        println!("FUZZ {n} runs, {ok} of {all} finished streams complete");
    }
}
