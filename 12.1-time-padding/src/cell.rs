//! Wire format: every datagram is exactly [`CELL_SIZE`] bytes, whatever it carries.
//!
//! ```text
//! hello  [X-Wing ciphertext: 1120][sealed: unix minute 8 | session id 16 | session key 32 | zeros 8]
//!        [tag 16]
//! cell   [counter: 8 LE, masked][sealed: kind 1 | data_seq 8 | len 2 | body 1165][tag 16]
//! ```

use std::collections::{BTreeMap, HashMap};
use std::io::{Error, ErrorKind, Result};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce, Tag};
use rand::RngCore;
use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, Decapsulate, DecapsulationKey, ENCAPSULATION_KEY_SIZE,
    Encapsulate, EncapsulationKey, KeyExport,
};
use zeroize::{Zeroize, Zeroizing};

use crate::shaper::RateTier;

/// Size of every datagram. Fits the 1280-byte IPv6 minimum MTU, so cells are never fragmented.
pub const CELL_SIZE: usize = 1200;
/// Application bytes that fit in one cell.
pub const BODY_SIZE: usize = CELL_SIZE - COUNTER_SIZE - FRAME_HEADER_SIZE - TAG_SIZE;

const COUNTER_SIZE: usize = 8;
const FRAME_HEADER_SIZE: usize = 1 + 8 + 2;
const TAG_SIZE: usize = 16;
/// Never reached by a data cell. Seals hellos, and derives the masking key of a session.
const HELLO_COUNTER: u64 = u64::MAX;

/// How far the clocks of two nodes may be apart. Whonix, for example, starts with a clock that is up
/// to 3 minutes wrong. Hellos carry whole minutes, which tells the receiver less about that clock.
const HELLO_TOLERANCE_MINUTES: u64 = 5;
/// Active sessions a node accepts at once.
const MAX_SESSIONS: usize = 1024;
/// A session without valid cells for this long is silent, and its stream is cut off. The slowest
/// tier sends every 0.2 s.
const SILENCE: Duration = Duration::from_secs(10);
/// A silent session can be resumed for this long. It must be longer than any hello stays valid:
/// a forgotten session could be opened again with a recorded hello, and its cells replayed.
const SESSION_MEMORY: Duration = Duration::from_secs(12 * 60);
const _: () = assert!(SESSION_MEMORY.as_secs() > 60 * (2 * HELLO_TOLERANCE_MINUTES + 1));
/// Hellos a node examines per second. Each one costs a key exchange, so without a limit, junk
/// from strangers would leave no time for open sessions.
const HELLOS_PER_SECOND: u32 = 1000;
/// Hellos a node examines at once after a quiet period.
const HELLO_BURST: f64 = 100.0;
/// A cell may arrive this many cells late, the usual window of IPsec (RFC 6479). Later than that,
/// it counts as lost.
const REORDER_WINDOW: u64 = 64;
/// Frames kept per session while an earlier one is missing. Honest senders need one window plus the
/// cell that ends it; the limit stops others from filling the memory.
const MAX_WAITING_FRAMES: usize = 2 * REORDER_WINDOW as usize;
/// Cells that may arrive at once after a hiccup of the network.
const BURST_ALLOWANCE: f64 = 128.0;
/// How much faster than its tier a session may run. Random gaps and inexact clocks need some room.
const RATE_HEADROOM: f64 = 1.1;

const KIND_DECOY: u8 = 0;
const KIND_DATA: u8 = 1;
const KIND_END: u8 = 2;
const KIND_ABORT: u8 = 3;
/// Like [`KIND_DATA`], for the first data of a stream.
const KIND_START: u8 = 4;

/// One datagram, ready to send.
pub type Cell = [u8; CELL_SIZE];

/// Random name of a session, known only to its two ends.
pub type SessionId = [u8; 16];

/// What a cell means once decrypted. Outside observers cannot tell these apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Filler that the receiver discards.
    Decoy,
    /// Up to [`BODY_SIZE`] bytes of the application stream.
    Data(Vec<u8>),
    /// The application stream is complete.
    End,
    /// The application stream was cut off: either end failed, or data was lost on the way.
    Abort,
}

/// What a receiving node publishes: its public key and the rate it accepts.
pub struct NodeDescriptor {
    /// Key that senders encapsulate to.
    pub public_key: EncapsulationKey,
    /// Rate at which cells must arrive.
    pub tier: RateTier,
}

impl NodeDescriptor {
    /// Serialises as the public key followed by one tier byte.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.public_key.to_bytes().to_vec();
        bytes.push(self.tier as u8);
        bytes
    }

    /// Parses [`NodeDescriptor::to_bytes`] output, rejecting unknown tiers.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = |reason: &str| Error::new(ErrorKind::InvalidData, reason);
        if bytes.len() != ENCAPSULATION_KEY_SIZE + 1 {
            return Err(invalid("descriptor has the wrong length"));
        }
        let (key_bytes, tier_byte) = bytes.split_at(ENCAPSULATION_KEY_SIZE);
        Ok(Self {
            public_key: EncapsulationKey::try_from(key_bytes)
                .map_err(|_| invalid("descriptor holds an invalid public key"))?,
            tier: RateTier::from_byte(tier_byte[0]).ok_or_else(|| invalid("unknown rate tier"))?,
        })
    }
}

fn nonce_for(counter: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

fn current_minute() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() / 60)
}

/// The two keys that protect the cells of a session.
struct SessionCipher {
    /// Encrypts everything but the counter.
    content: ChaCha20Poly1305,
    /// Encrypts the counter.
    masking: ChaCha20Poly1305,
}

impl SessionCipher {
    fn new(session_key: &[u8]) -> Self {
        let content = ChaCha20Poly1305::new(session_key.into());
        // Encrypting zeros under a nonce that no cell uses yields an independent key.
        let mut masking_key = Zeroizing::new([0u8; 32 + TAG_SIZE]);
        seal_in_place(&content, HELLO_COUNTER, &mut *masking_key);
        Self {
            masking: ChaCha20Poly1305::new(masking_key[..32].into()),
            content,
        }
    }

    /// Hides the counter of a sealed cell, or reveals it again.
    ///
    /// Works like the header protection of QUIC (RFC 9001, section 5.4): the end of the cell is
    /// different every time, so it can serve as the nonce. A changed counter needs no check of
    /// its own, because the content then fails to decrypt.
    fn mask_counter(&self, cell: &mut Cell) {
        let (rest, nonce) = cell.split_at_mut(CELL_SIZE - Nonce::default().len());
        self.masking
            .encrypt_in_place_detached(Nonce::from_slice(nonce), &[], &mut rest[..COUNTER_SIZE])
            .expect("a counter is far below the ChaCha20 length limit");
    }
}

/// Sender half of a one-way session.
pub struct Sealer {
    recipient: EncapsulationKey,
    id: SessionId,
    key: Zeroizing<[u8; 32]>,
    cipher: SessionCipher,
    next_counter: u64,
    next_data_seq: u64,
    in_stream: bool,
}

impl Sealer {
    /// Starts a session with a fresh key.
    pub fn new(recipient: &EncapsulationKey) -> Self {
        let mut rng = rand::rng();
        let mut id = SessionId::default();
        let mut key = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut id);
        rng.fill_bytes(&mut *key);
        Self {
            recipient: recipient.clone(),
            id,
            cipher: SessionCipher::new(&*key),
            key,
            next_counter: 0,
            next_data_seq: 0,
            in_stream: false,
        }
    }

    /// Announces the session to the receiver. Can be repeated at any time, so that a receiver
    /// that missed or lost the session finds it again.
    pub fn hello(&self) -> Cell {
        let (kem_ciphertext, hello_key) = self.recipient.encapsulate();
        let mut hello = [0u8; CELL_SIZE];
        let (kem_part, announcement) = hello.split_at_mut(CIPHERTEXT_SIZE);
        kem_part.copy_from_slice(kem_ciphertext.as_slice());
        announcement[..8].copy_from_slice(&current_minute().to_le_bytes());
        announcement[8..24].copy_from_slice(&self.id);
        announcement[24..56].copy_from_slice(&*self.key);
        let cipher = ChaCha20Poly1305::new(hello_key.as_slice().into());
        seal_in_place(&cipher, HELLO_COUNTER, announcement);
        hello
    }

    /// Encrypts one frame. Decoys go through the same steps on the same number of bytes.
    pub fn seal(&mut self, frame: &Frame) -> Cell {
        let (kind, body): (u8, &[u8]) = match frame {
            Frame::Decoy => (KIND_DECOY, &[]),
            Frame::Data(body) if self.in_stream => (KIND_DATA, body),
            Frame::Data(body) => (KIND_START, body),
            Frame::End => (KIND_END, &[]),
            Frame::Abort => (KIND_ABORT, &[]),
        };
        assert!(body.len() <= BODY_SIZE, "frame body exceeds one cell");

        let mut cell = [0u8; CELL_SIZE];
        let (counter_field, sealed) = cell.split_at_mut(COUNTER_SIZE);
        counter_field.copy_from_slice(&self.next_counter.to_le_bytes());
        sealed[0] = kind;
        sealed[1..9].copy_from_slice(&self.next_data_seq.to_le_bytes());
        sealed[9..11].copy_from_slice(&(body.len() as u16).to_le_bytes());
        sealed[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + body.len()].copy_from_slice(body);
        seal_in_place(&self.cipher.content, self.next_counter, sealed);
        self.cipher.mask_counter(&mut cell);

        self.next_counter += 1;
        if kind != KIND_DECOY {
            self.next_data_seq = self.next_data_seq.wrapping_add(1);
            self.in_stream = matches!(frame, Frame::Data(_));
        }
        cell
    }
}

/// Encrypts all but the last [`TAG_SIZE`] bytes of `buffer` and writes the tag there.
fn seal_in_place(cipher: &ChaCha20Poly1305, counter: u64, buffer: &mut [u8]) {
    let (plaintext, tag_field) = buffer.split_at_mut(buffer.len() - TAG_SIZE);
    let tag = cipher
        .encrypt_in_place_detached(&nonce_for(counter), &[], plaintext)
        .expect("a cell is far below the ChaCha20 length limit");
    tag_field.copy_from_slice(&tag);
}

fn open_in_place<'a>(
    cipher: &ChaCha20Poly1305,
    counter: u64,
    buffer: &'a mut [u8],
) -> Option<&'a [u8]> {
    let (ciphertext, tag) = buffer.split_at_mut(buffer.len() - TAG_SIZE);
    cipher
        .decrypt_in_place_detached(&nonce_for(counter), &[], ciphertext, Tag::from_slice(tag))
        .ok()?;
    Some(ciphertext)
}

/// Token bucket that limits how often something may happen.
struct Allowance {
    tokens: f64,
    burst: f64,
    refilled_at: Instant,
}

impl Allowance {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            burst,
            refilled_at: now,
        }
    }

    /// Takes a token if one is left. One is added every `interval`.
    fn take(&mut self, interval: Duration, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.refilled_at);
        self.tokens = (self.tokens + elapsed.div_duration_f64(interval)).min(self.burst);
        self.refilled_at = now;
        let is_allowed = self.tokens >= 1.0;
        if is_allowed {
            self.tokens -= 1.0;
        }
        is_allowed
    }
}

/// Refuses counters that were already used or are too old to tell.
#[derive(Default)]
struct ReplayWindow {
    highest: u64,
    /// Bit `n` is set once counter `highest - n` was accepted.
    accepted: u64,
}

impl ReplayWindow {
    fn is_fresh(&self, counter: u64) -> bool {
        match self.highest.checked_sub(counter) {
            None => true,
            Some(age) => age < REORDER_WINDOW && self.accepted >> age & 1 == 0,
        }
    }

    fn accept(&mut self, counter: u64) {
        if counter > self.highest {
            let advance = counter - self.highest;
            self.accepted = if advance < REORDER_WINDOW {
                self.accepted << advance
            } else {
                0
            };
            self.highest = counter;
        }
        self.accepted |= 1 << (self.highest - counter);
    }
}

/// Puts frames back in order and notices when one is missing for good.
#[derive(Default)]
struct Reassembly {
    next_data_seq: u64,
    /// Frames that arrived early, and whether each one starts a stream.
    waiting: BTreeMap<u64, (Frame, bool)>,
    /// The first cell that proved a frame is missing: its `data_seq` and its counter.
    gap: Option<(u64, u64)>,
    /// Set after a loss, until the next stream starts.
    skipping: bool,
}

impl Reassembly {
    /// Gives up on the current stream.
    fn cut_off(&mut self) {
        *self = Self {
            next_data_seq: self.next_data_seq,
            skipping: true,
            ..Self::default()
        };
    }

    /// Takes the frame of an accepted cell and returns the frames that are now deliverable.
    ///
    /// `counter` belongs to that cell, and `highest` is the highest one accepted so far.
    fn push(
        &mut self,
        data_seq: u64,
        (frame, starts_stream): (Frame, bool),
        counter: u64,
        highest: u64,
    ) -> Vec<Frame> {
        // A decoy carries the number of the next real frame, so it reveals gaps as well.
        if data_seq > self.next_data_seq && self.gap.is_none() {
            self.gap = Some((data_seq, counter));
        }
        let is_wanted = frame != Frame::Decoy && data_seq >= self.next_data_seq;
        if is_wanted && self.waiting.len() < MAX_WAITING_FRAMES {
            self.waiting.insert(data_seq, (frame, starts_stream));
        }
        let mut deliverable = Vec::new();
        loop {
            while let Some((frame, starts_stream)) = self.waiting.remove(&self.next_data_seq) {
                self.next_data_seq = self.next_data_seq.wrapping_add(1);
                self.skipping &= !starts_stream;
                if !self.skipping {
                    deliverable.push(frame);
                }
            }
            let Some((seq_after_gap, proof)) =
                self.gap.filter(|(seq, _)| *seq > self.next_data_seq)
            else {
                self.gap = None;
                return deliverable;
            };
            // The missing cell was sent before the proof, so it can still arrive for a while.
            if highest.saturating_sub(proof) < REORDER_WINDOW {
                return deliverable;
            }
            if !self.skipping {
                deliverable.push(Frame::Abort);
            }
            self.skipping = true;
            self.next_data_seq = self
                .waiting
                .first_key_value()
                .map_or(seq_after_gap, |(seq, _)| seq_after_gap.min(*seq));
        }
    }
}

struct OpenSession {
    source: SocketAddr,
    cipher: SessionCipher,
    replay_window: ReplayWindow,
    reassembly: Reassembly,
    allowance: Allowance,
    last_valid_cell: Instant,
}

impl OpenSession {
    fn is_silent(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last_valid_cell) >= SILENCE
    }

    fn open(
        &mut self,
        mut cell: Cell,
        mean_interval: Duration,
        now: Instant,
    ) -> Option<Vec<Frame>> {
        self.cipher.mask_counter(&mut cell);
        let (counter_field, sealed) = cell.split_at_mut(COUNTER_SIZE);
        let counter = u64::from_le_bytes(counter_field.try_into().expect("8-byte field"));
        if counter == HELLO_COUNTER || !self.replay_window.is_fresh(counter) {
            return None;
        }
        let plaintext = open_in_place(&self.cipher.content, counter, sealed)?;

        // Only cells that decrypt are counted. Otherwise a stranger who forges the source address
        // could use up the allowance.
        self.last_valid_cell = now;
        if !self
            .allowance
            .take(mean_interval.div_f64(RATE_HEADROOM), now)
        {
            return None;
        }
        self.replay_window.accept(counter);

        let data_seq = u64::from_le_bytes(plaintext[1..9].try_into().expect("8-byte field"));
        let body_len = u16::from_le_bytes([plaintext[9], plaintext[10]]) as usize;
        let kind = plaintext[0];
        let frame = match kind {
            KIND_DECOY => Frame::Decoy,
            KIND_START | KIND_DATA if body_len <= BODY_SIZE => {
                Frame::Data(plaintext[FRAME_HEADER_SIZE..][..body_len].to_vec())
            }
            KIND_END => Frame::End,
            _ => Frame::Abort,
        };
        let highest = self.replay_window.highest;
        let frame = (frame, kind == KIND_START);
        Some(self.reassembly.push(data_seq, frame, counter, highest))
    }
}

/// Result of feeding one datagram to an [`Opener`].
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// A valid hello started a session.
    NewSession(SessionId),
    /// The session continues. Holds the frames that became deliverable, often none.
    Frames(SessionId, Vec<Frame>),
    /// Not addressed to this node, malformed, replayed, or above the allowed rate.
    Rejected,
}

/// Receiver half: recognises hellos, decrypts cells and strips the padding.
///
/// Cells are matched to sessions by source address, and nobody can take over the address of an
/// active session. Otherwise any stranger could interrupt it with a hello of their own.
pub struct Opener {
    secret_key: DecapsulationKey,
    mean_interval: Duration,
    hello_allowance: Allowance,
    sessions: HashMap<SessionId, OpenSession>,
    sources: HashMap<SocketAddr, SessionId>,
    /// Sessions that were not silent at the last cleanup, plus those that started or returned
    /// since. Counting them for every hello would let strangers slow the node down.
    active_sessions: usize,
}

impl Opener {
    /// Creates a receiver that accepts one cell per `mean_interval` and session.
    pub fn new(secret_key: DecapsulationKey, mean_interval: Duration) -> Self {
        Self {
            secret_key,
            mean_interval,
            hello_allowance: Allowance::new(HELLO_BURST, Instant::now()),
            sessions: HashMap::new(),
            sources: HashMap::new(),
            active_sessions: 0,
        }
    }

    /// Processes one datagram that arrived from `source` at `now`.
    pub fn open(&mut self, source: SocketAddr, datagram: &[u8], now: Instant) -> Opened {
        let Ok(cell) = Cell::try_from(datagram) else {
            return Opened::Rejected;
        };
        if let Some(id) = self.sources.get(&source)
            && let Some(session) = self.sessions.get_mut(id)
        {
            let was_silent = session.is_silent(now);
            // A silent session gave up its place, and needs a free one to return.
            let has_place = !was_silent || self.active_sessions < MAX_SESSIONS;
            if has_place && let Some(frames) = session.open(cell, self.mean_interval, now) {
                self.active_sessions += usize::from(was_silent);
                return Opened::Frames(*id, frames);
            }
            if !was_silent {
                return Opened::Rejected;
            }
        }
        if !self
            .hello_allowance
            .take(Duration::from_secs(1) / HELLOS_PER_SECOND, now)
        {
            return Opened::Rejected;
        }
        self.open_hello(source, cell, now)
            .unwrap_or(Opened::Rejected)
    }

    fn open_hello(&mut self, source: SocketAddr, mut cell: Cell, now: Instant) -> Option<Opened> {
        let (kem_part, announcement) = cell.split_at_mut(CIPHERTEXT_SIZE);
        let kem_ciphertext = Ciphertext::try_from(&*kem_part).ok()?;
        let hello_key = self.secret_key.decapsulate(&kem_ciphertext);
        let hello_cipher = ChaCha20Poly1305::new(hello_key.as_slice().into());
        let plaintext = open_in_place(&hello_cipher, HELLO_COUNTER, announcement)?;
        let minute = u64::from_le_bytes(plaintext[..8].try_into().expect("8-byte field"));
        let id = SessionId::try_from(&plaintext[8..24]).expect("16-byte field");
        let cipher = SessionCipher::new(&plaintext[24..56]);
        announcement.zeroize();

        if minute.abs_diff(current_minute()) > HELLO_TOLERANCE_MINUTES {
            return None;
        }
        if let Some(session) = self.sessions.get_mut(&id) {
            // The sender is back from another address, or someone replays its hello. Either way
            // the session keeps its replay window, so old cells stay refused.
            if !session.is_silent(now) {
                return None;
            }
            // The old address may belong to another session by now.
            if self.sources.get(&session.source) == Some(&id) {
                self.sources.remove(&session.source);
            }
            self.sources.insert(source, id);
            session.source = source;
            return Some(Opened::Frames(id, Vec::new()));
        }
        if self.active_sessions >= MAX_SESSIONS {
            return None;
        }
        self.active_sessions += 1;
        self.sources.insert(source, id);
        self.sessions.insert(
            id,
            OpenSession {
                source,
                cipher,
                replay_window: ReplayWindow::default(),
                reassembly: Reassembly::default(),
                allowance: Allowance::new(BURST_ALLOWANCE, now),
                last_valid_cell: now,
            },
        );
        Some(Opened::NewSession(id))
    }

    /// Cuts off the streams of silent sessions and returns those sessions. Forgets the ones that
    /// can no longer be resumed. Must be called regularly.
    pub fn cut_off_silent_sessions(&mut self, now: Instant) -> Vec<SessionId> {
        self.sessions.retain(|_, session| {
            now.saturating_duration_since(session.last_valid_cell) < SESSION_MEMORY
        });
        self.sources.retain(|_, id| self.sessions.contains_key(id));
        let mut silent = Vec::new();
        for (id, session) in &mut self.sessions {
            if session.is_silent(now) {
                session.reassembly.cut_off();
                silent.push(*id);
            }
        }
        self.active_sessions = self.sessions.len() - silent.len();
        silent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x_wing::{Kem, XWingKem};

    const INTERVAL: Duration = Duration::from_millis(10);

    fn source(port: u16) -> SocketAddr {
        ([127, 0, 0, 1], port).into()
    }

    fn connected_pair() -> (Sealer, Opener) {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let sealer = Sealer::new(&public_key);
        let mut opener = Opener::new(secret_key, INTERVAL);
        assert_eq!(
            opener.open(source(1), &sealer.hello(), Instant::now()),
            Opened::NewSession(sealer.id)
        );
        (sealer, opener)
    }

    fn data(text: &str) -> Frame {
        Frame::Data(text.into())
    }

    /// Feeds cells to the receiver at the allowed pace and collects everything it delivers.
    fn deliver_from(
        opener: &mut Opener,
        source: SocketAddr,
        cells: &[Cell],
        start: Instant,
    ) -> Vec<Frame> {
        let mut delivered = Vec::new();
        for (index, cell) in cells.iter().enumerate() {
            match opener.open(source, cell, start + INTERVAL * index as u32) {
                Opened::Frames(_, frames) => delivered.extend(frames),
                other => panic!("unexpected {other:?}"),
            }
        }
        delivered
    }

    fn deliver(opener: &mut Opener, cells: &[Cell]) -> Vec<Frame> {
        deliver_from(opener, source(1), cells, Instant::now())
    }

    #[test]
    fn frames_of_every_length_round_trip() {
        let (mut sealer, mut opener) = connected_pair();
        let mut frames: Vec<Frame> = [0, 1, BODY_SIZE - 1, BODY_SIZE]
            .map(|length| Frame::Data(vec![7; length]))
            .into();
        frames.extend([Frame::End, Frame::Abort]);
        let cells: Vec<Cell> = frames.iter().map(|frame| sealer.seal(frame)).collect();
        assert_eq!(deliver(&mut opener, &cells), frames);
    }

    #[test]
    fn other_nodes_and_modified_cells_are_rejected() {
        let (mut sealer, mut opener) = connected_pair();
        let (stranger_key, _) = XWingKem::generate_keypair();
        let mut stranger = Opener::new(stranger_key, INTERVAL);
        let mut cell = sealer.seal(&data("secret"));
        let now = Instant::now();
        assert_eq!(stranger.open(source(1), &cell, now), Opened::Rejected);
        assert_eq!(
            stranger.open(source(1), &sealer.hello(), now),
            Opened::Rejected
        );
        cell[600] ^= 1;
        assert_eq!(opener.open(source(1), &cell, now), Opened::Rejected);
        assert_eq!(opener.open(source(1), &cell[..100], now), Opened::Rejected);
    }

    #[test]
    fn demonstrates_cells_look_random_from_the_first_to_the_last_bit() {
        let (mut sealer, _) = connected_pair();
        let cells: Vec<Cell> = (0..1000).map(|_| sealer.seal(&Frame::Decoy)).collect();
        // A packet number in the clear would tell how long a session has been running, and link
        // the old and the new address of a sender that moves.
        for bit in 0..8 * CELL_SIZE {
            let ones = cells.iter().filter(|c| c[bit / 8] >> (bit % 8) & 1 == 1);
            let ones = ones.count();
            // Seven standard deviations, so chance fails this about once in 10^8 runs.
            assert!((389..=611).contains(&ones), "bit {bit} is set {ones} times");
        }
    }

    #[test]
    fn replayed_cells_and_hellos_are_rejected() {
        let (mut sealer, mut opener) = connected_pair();
        // The receiver never needed this hello, so it has not seen it before.
        let recorded_hello = sealer.hello();
        let cell = sealer.seal(&data("pay 100"));
        assert_eq!(deliver(&mut opener, &[cell]), [data("pay 100")]);
        let now = Instant::now();
        assert_eq!(opener.open(source(1), &cell, now), Opened::Rejected);
        assert_eq!(
            opener.open(source(2), &recorded_hello, now),
            Opened::Rejected
        );

        // Once the session is silent, the hello works again, but its old cells do not.
        let later = now + SILENCE * 2;
        assert_eq!(
            opener.open(source(2), &recorded_hello, later),
            Opened::Frames(sealer.id, vec![])
        );
        assert_eq!(opener.open(source(2), &cell, later), Opened::Rejected);
    }

    #[test]
    fn demonstrates_every_session_has_its_own_keys() {
        let (first, _) = connected_pair();
        let second = Sealer::new(&first.recipient);
        // Two sessions with the same keys would still work, so nothing else would notice.
        assert_ne!(first.id, second.id);
        assert_ne!(*first.key, *second.key);
        let [first_mask, second_mask] = [first, second].map(|sealer| {
            let mut cell = [0u8; CELL_SIZE];
            sealer.cipher.mask_counter(&mut cell);
            cell
        });
        assert_ne!(first_mask[..COUNTER_SIZE], second_mask[..COUNTER_SIZE]);
    }

    #[test]
    fn no_counter_is_accepted_twice() {
        use rand::Rng;
        let mut rng = rand::rng();
        for _ in 0..200 {
            let mut window = ReplayWindow::default();
            let mut accepted = std::collections::HashSet::new();
            let mut highest = 0;
            for _ in 0..500 {
                // Mostly small steps, sometimes one that moves past the whole window.
                let reach = [2, REORDER_WINDOW, 2 * REORDER_WINDOW][rng.random_range(0..3)];
                let earliest = highest.max(2 * REORDER_WINDOW) - 2 * REORDER_WINDOW;
                let counter = rng.random_range(earliest..=highest + reach);
                let is_recent = counter + REORDER_WINDOW > highest;
                let is_fresh = is_recent && !accepted.contains(&counter);
                assert_eq!(
                    window.is_fresh(counter),
                    is_fresh,
                    "{counter} after {highest}"
                );
                if is_fresh {
                    window.accept(counter);
                    accepted.insert(counter);
                    highest = highest.max(counter);
                }
            }
        }
    }

    #[test]
    fn hellos_from_another_time_are_rejected() {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let mut opener = Opener::new(secret_key, INTERVAL);
        for (offset, is_accepted) in [
            (HELLO_TOLERANCE_MINUTES - 1, true),
            (HELLO_TOLERANCE_MINUTES + 1, false),
        ] {
            let (kem_ciphertext, hello_key) = public_key.encapsulate();
            let mut hello = [0u8; CELL_SIZE];
            hello[..CIPHERTEXT_SIZE].copy_from_slice(kem_ciphertext.as_slice());
            let announcement = &mut hello[CIPHERTEXT_SIZE..];
            announcement[..8].copy_from_slice(&(current_minute() - offset).to_le_bytes());
            let cipher = ChaCha20Poly1305::new(hello_key.as_slice().into());
            seal_in_place(&cipher, HELLO_COUNTER, announcement);
            let opened = opener.open(source(offset as u16), &hello, Instant::now());
            assert_eq!(opened != Opened::Rejected, is_accepted);
        }
    }

    #[test]
    fn a_stranger_cannot_interrupt_an_open_session() {
        let (mut sealer, mut opener) = connected_pair();
        let stranger = Sealer::new(&sealer.recipient);
        let now = Instant::now();
        // Even with a forged source address, the open session stays.
        assert_eq!(
            opener.open(source(1), &stranger.hello(), now),
            Opened::Rejected
        );
        assert_eq!(
            opener.open(source(2), &stranger.hello(), now),
            Opened::NewSession(stranger.id)
        );
        let cell = sealer.seal(&data("still here"));
        assert_eq!(deliver(&mut opener, &[cell]), [data("still here")]);
    }

    #[test]
    fn demonstrates_junk_cannot_use_up_the_receiver() {
        let (mut sealer, mut opener) = connected_pair();
        let newcomer = Sealer::new(&sealer.recipient);
        let now = Instant::now();
        for i in 0..20_000 {
            opener.open(source(2 + i), &[7; CELL_SIZE], now);
        }
        assert!(opener.hello_allowance.tokens < 1.0, "junk was not limited");
        let cell = sealer.seal(&data("unaffected"));
        assert_eq!(deliver(&mut opener, &[cell]), [data("unaffected")]);
        // A new session has to wait until the junk stops.
        let hello = newcomer.hello();
        assert_eq!(opener.open(source(2), &hello, now), Opened::Rejected);
        let later = now + Duration::from_secs(1);
        assert_eq!(
            opener.open(source(2), &hello, later),
            Opened::NewSession(newcomer.id)
        );
    }

    #[test]
    fn the_number_of_active_sessions_is_limited() {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let mut opener = Opener::new(secret_key, INTERVAL);
        let mut now = Instant::now();
        let mut start_session = |opener: &mut Opener, port: usize| {
            now += Duration::from_millis(2);
            let hello = Sealer::new(&public_key).hello();
            opener.open(source(port as u16), &hello, now) != Opened::Rejected
        };
        assert!((1..=MAX_SESSIONS).all(|port| start_session(&mut opener, port)));
        assert!(!start_session(&mut opener, MAX_SESSIONS + 1));
        opener.cut_off_silent_sessions(Instant::now() + SILENCE * 2);
        assert!(start_session(&mut opener, MAX_SESSIONS + 1));
    }

    #[test]
    fn returning_sessions_count_towards_the_limit() {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let mut opener = Opener::new(secret_key, INTERVAL);
        let start = Instant::now();
        let mut now = start;
        let mut senders = Vec::new();
        // A full set of sessions falls silent, and a second one takes its place.
        for port in 1..=2 * MAX_SESSIONS {
            now += Duration::from_millis(2);
            let sender = Sealer::new(&public_key);
            let opened = opener.open(source(port as u16), &sender.hello(), now);
            assert_ne!(opened, Opened::Rejected);
            senders.push(sender);
            if port == MAX_SESSIONS {
                now += SILENCE;
                opener.cut_off_silent_sessions(now);
            }
        }
        let mut count_returning = |opener: &mut Opener, now| {
            let mut returns = |(index, sender): (usize, &mut Sealer)| {
                let cell = sender.seal(&Frame::Decoy);
                opener.open(source(index as u16 + 1), &cell, now) != Opened::Rejected
            };
            let first_set = senders.iter_mut().enumerate().take(MAX_SESSIONS);
            first_set.filter_map(|s| returns(s).then_some(())).count()
        };
        assert_eq!(count_returning(&mut opener, now), 0);
        // Once the second set is silent as well, there is room for one set, not for both.
        now += SILENCE;
        opener.cut_off_silent_sessions(now);
        assert_eq!(count_returning(&mut opener, now), MAX_SESSIONS);
        let late = Sealer::new(&public_key).hello();
        assert_eq!(opener.open(source(5000), &late, now), Opened::Rejected);
    }

    #[test]
    fn a_session_that_moves_leaves_others_alone() {
        let (secret_key, public_key) = XWingKem::generate_keypair();
        let mut opener = Opener::new(secret_key, INTERVAL);
        let now = Instant::now();
        let (first, mut second) = (Sealer::new(&public_key), Sealer::new(&public_key));
        opener.open(source(1), &first.hello(), now);
        // The second session takes over the address of the first, which then moves elsewhere.
        let later = now + SILENCE;
        opener.open(source(1), &second.hello(), later);
        opener.open(source(2), &first.hello(), later);
        let opened = opener.open(source(1), &second.seal(&Frame::Decoy), later);
        assert_ne!(opened, Opened::Rejected);

        // Old addresses are forgotten. Otherwise they would slowly fill the memory.
        opener.open(source(3), &first.hello(), later + SILENCE);
        assert_eq!(opener.sources.len(), 2);
        opener.cut_off_silent_sessions(later + SESSION_MEMORY * 2);
        assert!(opener.sources.is_empty() && opener.sessions.is_empty());
    }

    /// Two streams, the first of which is interrupted for `silence` after its first cell.
    fn interrupted(silence: Duration, new_address: bool, lost: &[Frame]) -> Vec<Frame> {
        let (mut sealer, mut opener) = connected_pair();
        let start = Instant::now();
        let cell = sealer.seal(&data("a1"));
        let mut delivered = deliver_from(&mut opener, source(1), &[cell], start);
        for frame in lost {
            sealer.seal(frame); // Sent into the void.
        }
        for second in 1..=silence.as_secs() {
            opener.cut_off_silent_sessions(start + Duration::from_secs(second));
        }

        let resumed = start + silence;
        let address = source(if new_address { 2 } else { 1 });
        opener.open(address, &sealer.hello(), resumed);
        let stream = [data("a4"), Frame::End, data("b1"), data("b2"), Frame::End];
        let mut cells: Vec<Cell> = stream.iter().map(|frame| sealer.seal(frame)).collect();
        cells.extend((0..REORDER_WINDOW).map(|_| sealer.seal(&Frame::Decoy)));
        delivered.extend(deliver_from(&mut opener, address, &cells, resumed));
        delivered
    }

    #[test]
    fn demonstrates_a_session_resumes_after_an_interruption() {
        let next_stream = [data("b1"), data("b2"), Frame::End];
        let (short, long) = (SILENCE * 2, SESSION_MEMORY * 2);
        for (silence, new_address) in [(short, false), (short, true), (long, false), (long, true)] {
            for lost in [&[data("a2"), data("a3")][..], &[Frame::Decoy]] {
                let mut delivered = interrupted(silence, new_address, lost);
                assert_eq!(delivered.remove(0), data("a1"));
                // "a4" must never appear. The service would take it for the start of a stream.
                delivered.retain(|frame| *frame != Frame::Abort);
                assert_eq!(delivered, next_stream);
            }
        }
    }

    #[test]
    fn an_interruption_between_streams_costs_nothing() {
        let (mut sealer, mut opener) = connected_pair();
        let start = Instant::now();
        let first = [data("a"), Frame::End].map(|frame| sealer.seal(&frame));
        deliver_from(&mut opener, source(1), &first, start);
        let later = start + SILENCE * 2;
        opener.cut_off_silent_sessions(later);
        let second = [data("b"), Frame::End];
        let cells = second.clone().map(|frame| sealer.seal(&frame));
        assert_eq!(deliver_from(&mut opener, source(1), &cells, later), second);
    }

    #[test]
    fn demonstrates_reordered_cells_are_put_back_in_order() {
        let (mut sealer, mut opener) = connected_pair();
        let frames: Vec<Frame> = (0..60).map(|i| data(&i.to_string())).collect();
        let mut cells: Vec<Cell> = frames.iter().map(|frame| sealer.seal(frame)).collect();
        cells.reverse();
        assert_eq!(deliver(&mut opener, &cells), frames);
    }

    #[test]
    fn demonstrates_lost_data_aborts_one_stream_and_spares_the_next() {
        let (mut sealer, mut opener) = connected_pair();
        let stream = [
            Frame::Decoy, // Lost, which is harmless.
            data("a"),
            data("lost"),
            data("b"),
            Frame::End,
            data("c"),
            Frame::End,
        ];
        let mut cells: Vec<Cell> = stream.iter().map(|frame| sealer.seal(frame)).collect();
        cells.extend((0..REORDER_WINDOW).map(|_| sealer.seal(&Frame::Decoy)));
        cells.remove(2);
        cells.remove(0);
        let expected = [data("a"), Frame::Abort, data("c"), Frame::End];
        assert_eq!(deliver(&mut opener, &cells), expected);
    }

    #[test]
    fn one_loss_on_a_busy_link_costs_one_stream() {
        let (mut sealer, mut opener) = connected_pair();
        let stream = [data("x"), data("y"), data("z"), Frame::End];
        let mut cells: Vec<Cell> = (0..100)
            .flat_map(|_| stream.clone())
            .map(|frame| sealer.seal(&frame))
            .collect();
        cells.remove(1);
        let delivered = deliver(&mut opener, &cells);
        let count = |wanted: Frame| delivered.iter().filter(|f| **f == wanted).count();
        assert_eq!((count(Frame::Abort), count(Frame::End)), (1, 99));
    }

    #[test]
    fn a_lost_end_is_noticed_from_decoys_alone() {
        let (mut sealer, mut opener) = connected_pair();
        let mut cells = vec![sealer.seal(&data("a"))];
        let _lost = sealer.seal(&Frame::End);
        cells.extend((0..=REORDER_WINDOW).map(|_| sealer.seal(&Frame::Decoy)));
        assert_eq!(deliver(&mut opener, &cells), [data("a"), Frame::Abort]);
    }

    #[test]
    fn a_loss_after_a_reordering_is_noticed() {
        let (mut sealer, mut opener) = connected_pair();
        let stream = [data("a"), data("b"), data("lost"), Frame::End];
        let mut cells: Vec<Cell> = stream.iter().map(|frame| sealer.seal(frame)).collect();
        cells.extend((0..REORDER_WINDOW).map(|_| sealer.seal(&Frame::Decoy)));
        cells.remove(2);
        cells.swap(0, 1);
        let expected = [data("a"), data("b"), Frame::Abort];
        assert_eq!(deliver(&mut opener, &cells), expected);
    }

    #[test]
    fn random_loss_and_reordering_never_corrupt_a_stream() {
        use rand::{Rng, seq::SliceRandom};
        let mut rng = rand::rng();
        for _ in 0..200 {
            let (mut sealer, mut opener) = connected_pair();
            let mut cells = Vec::new();
            for stream in 0..20 {
                for part in 0..rng.random_range(1..8) {
                    cells.push(sealer.seal(&data(&format!("{stream}.{part} "))));
                    if rng.random_bool(0.3) {
                        cells.push(sealer.seal(&Frame::Decoy));
                    }
                }
                cells.push(sealer.seal(&Frame::End));
            }
            cells.retain(|_| rng.random_bool(0.97));
            for nearby in cells.chunks_mut(rng.random_range(1..20)) {
                nearby.shuffle(&mut rng);
            }
            let delivered = deliver(&mut opener, &cells);
            // Every stream that is reported complete must hold parts 0, 1, 2... of one stream.
            for stream in delivered.split_inclusive(|f| matches!(f, Frame::End | Frame::Abort)) {
                let Some((Frame::End, parts)) = stream.split_last() else {
                    continue;
                };
                let Some(Frame::Data(first)) = parts.first() else {
                    panic!("complete stream without data");
                };
                let first = String::from_utf8(first.clone()).unwrap();
                let id = first.split('.').next().unwrap();
                for (number, part) in parts.iter().enumerate() {
                    assert_eq!(*part, data(&format!("{id}.{number} ")));
                }
            }
        }
    }

    #[test]
    fn a_hostile_sender_cannot_crash_or_fill_the_receiver() {
        use rand::Rng;
        let mut rng = rand::rng();
        for _ in 0..50 {
            let (mut sealer, mut opener) = connected_pair();
            let start = Instant::now();
            for i in 0..2_000 {
                sealer.next_counter += rng.random_range(0..3);
                sealer.next_data_seq = match rng.random_range(0..3) {
                    0 => u64::MAX,
                    1 => rng.random_range(0..200),
                    _ => rng.random_range(0..u64::MAX),
                };
                let cell = sealer.seal(&data("x"));
                opener.open(source(1), &cell, start + INTERVAL * i);
                let waiting = &opener.sessions[&sealer.id].reassembly.waiting;
                assert!(waiting.len() <= MAX_WAITING_FRAMES);
            }
        }
    }

    #[test]
    fn demonstrates_a_sender_cannot_exceed_the_rate_of_the_receiver() {
        let (mut sealer, mut opener) = connected_pair();
        let start = Instant::now();
        // Ten times too fast for ten seconds, which has room for 1000 cells.
        let accepted = (0..10_000)
            .filter(|i| {
                let cell = sealer.seal(&Frame::Decoy);
                opener.open(source(1), &cell, start + INTERVAL / 10 * *i) != Opened::Rejected
            })
            .count();
        assert!((1_100..=1_230).contains(&accepted), "{accepted} accepted");
    }

    #[test]
    fn an_honest_sender_never_hits_the_rate_limit() {
        use crate::shaper::Timing;
        let (mut sealer, mut opener) = connected_pair();
        let mut rng = rand::rng();
        let mut now = Instant::now();
        for _ in 0..100_000 {
            now += Timing::Jittered.next_gap(INTERVAL, &mut rng);
            let cell = sealer.seal(&Frame::Decoy);
            assert_ne!(opener.open(source(1), &cell, now), Opened::Rejected);
        }
    }

    #[test]
    fn descriptor_round_trips_and_rejects_garbage() {
        let (_, public_key) = XWingKem::generate_keypair();
        let descriptor = NodeDescriptor {
            public_key,
            tier: RateTier::Kbps250,
        };
        let mut bytes = descriptor.to_bytes();
        let parsed = NodeDescriptor::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.tier, RateTier::Kbps250);
        *bytes.last_mut().unwrap() = 99;
        assert!(NodeDescriptor::from_bytes(&bytes).is_err());
        assert!(NodeDescriptor::from_bytes(&bytes[1..]).is_err());
    }
}
