use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

use crate::crypto::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use parking_lot::Mutex;
use zeroize::Zeroize;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// One round trip when the initiator already knows the responder's static key.
const NOISE_IK_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// A Noise X25519 keypair used to authenticate and encrypt ZUDP connections.
#[derive(Clone)]
pub struct Keypair {
    pub public: [u8; 32],
    pub private: [u8; 32],
}

impl Keypair {
    /// Generate a fresh X25519 keypair using the OS RNG.
    ///
    /// # Panics
    /// Never panics in practice; panics only if the OS RNG is unavailable.
    #[must_use]
    pub fn generate() -> Self {
        let builder = snow::Builder::new(NOISE_PATTERN.parse().expect("valid noise pattern"));
        let kp = builder.generate_keypair().expect("X25519 keygen");
        let mut public = [0u8; 32];
        let mut private = [0u8; 32];
        public.copy_from_slice(&kp.public);
        private.copy_from_slice(&kp.private);
        Self { public, private }
    }

    /// Raw public key bytes (32 bytes, X25519).
    #[must_use]
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public
    }
}

impl Drop for Keypair {
    /// The private key does not outlive the keypair in memory.
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

/// Noise prologue of every handshake: the protocol and its wire version, so peers of two
/// versions never derive keys from one another's messages, whatever the version byte on
/// the wire says.
pub(crate) const PROLOGUE: [u8; 5] = [b'z', b'u', b'd', b'p', crate::frame::WIRE_VERSION];

pub fn build_initiator(kp: &Keypair) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(NOISE_PATTERN.parse().expect("valid noise pattern"))
        .local_private_key(&kp.private)
        .prologue(&PROLOGUE)
        .build_initiator()
}

pub fn build_responder(kp: &Keypair) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(NOISE_PATTERN.parse().expect("valid noise pattern"))
        .local_private_key(&kp.private)
        .prologue(&PROLOGUE)
        .build_responder()
}

pub fn build_ik_initiator(
    kp: &Keypair,
    remote_static: &[u8; 32],
) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(NOISE_IK_PATTERN.parse().expect("valid noise pattern"))
        .local_private_key(&kp.private)
        .remote_public_key(remote_static)
        .prologue(&PROLOGUE)
        .build_initiator()
}

pub fn build_ik_responder(kp: &Keypair) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(NOISE_IK_PATTERN.parse().expect("valid noise pattern"))
        .local_private_key(&kp.private)
        .prologue(&PROLOGUE)
        .build_responder()
}

/// Messages after which the side that initiated a key starts a new handshake (WireGuard's
/// `REKEY_AFTER_MESSAGES`), far below the hard [`REJECT_AFTER_MESSAGES`].
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

/// 64-bit sliding window for AEAD anti-replay protection.
///
/// Tracks which nonces have been seen in the last 64 slots relative to `highest`.
/// Nonces more than 64 behind `highest` are unconditionally rejected.
///
/// Exported for callers that want an explicit window of their own; ZUDP's secure
/// channels already reject replayed frames with a wider internal window.
#[derive(Default)]
pub struct ReplayWindow {
    highest: u64,
    /// Bitmask: bit `(highest - n)` is set if nonce `n` has been seen.
    window: u64,
}

impl ReplayWindow {
    /// Returns `true` and records the nonce if it is fresh; `false` if it is a replay or too old.
    pub fn check_and_update(&mut self, nonce: u64) -> bool {
        if nonce > self.highest {
            let shift = nonce - self.highest;
            self.window = if shift >= 64 { 0 } else { self.window << shift };
            self.window |= 1;
            self.highest = nonce;
            true
        } else {
            let diff = self.highest - nonce;
            if diff >= 64 {
                return false;
            }
            let bit = 1u64 << diff;
            if self.window & bit != 0 {
                false
            } else {
                self.window |= bit;
                true
            }
        }
    }
}

/// Bits in a [`NonceWindow`].  One word is kept as slack for the slide, so the window
/// accepts a frame up to `NONCE_WINDOW - 64` nonces behind the newest one: at 1 Mpps (about
/// 11 Gbit/s of full-size frames) a frame may still arrive 8 ms late.
const NONCE_WINDOW: u64 = 8_192;
const NONCE_WORDS: usize = (NONCE_WINDOW / 64) as usize;

/// Messages after which a key is never used again, either way (WireGuard's
/// `REJECT_AFTER_MESSAGES`): the counter can never wrap, so a nonce is never reused.
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);

/// Anti-replay window over the last authenticated nonces (RFC 6479 bitmap).
///
/// Every Secure frame is accepted at most once, whichever path it arrived on — a relay
/// that re-sends an old frame, or an attacker that replays a captured datagram, gets
/// nothing delivered.  Frames older than the window are rejected too.  Sliding forward
/// clears whole words, so a jump costs at most [`NONCE_WORDS`] stores.
struct NonceWindow {
    /// One past the highest nonce accepted so far; 0 before the first one.
    next: u64,
    /// Bit `n % 64` of word `(n / 64) % NONCE_WORDS` is set once nonce `n` was accepted.
    seen: [u64; NONCE_WORDS],
}

impl Default for NonceWindow {
    fn default() -> Self {
        Self {
            next: 0,
            seen: [0; NONCE_WORDS],
        }
    }
}

impl NonceWindow {
    fn word(block: u64) -> usize {
        // block % NONCE_WORDS < NONCE_WORDS, so the cast cannot truncate.
        #[allow(
            clippy::cast_possible_truncation,
            reason = "reduced modulo NONCE_WORDS"
        )]
        let word = (block % NONCE_WORDS as u64) as usize;
        word
    }

    /// Record `nonce`; `false` when it was already accepted, is too old, or is past the
    /// last nonce a key may use.
    fn accept(&mut self, nonce: u64) -> bool {
        if nonce >= REJECT_AFTER_MESSAGES {
            return false;
        }
        let block = nonce / 64;
        if nonce >= self.next {
            // Clear the words between the newest block and this one; a jump past the whole
            // window clears it all.
            let first_new = if self.next == 0 {
                0
            } else {
                (self.next - 1) / 64 + 1
            };
            let fresh_words = (block + 1)
                .saturating_sub(first_new)
                .min(NONCE_WORDS as u64);
            for b in (block + 1 - fresh_words)..=block {
                self.seen[Self::word(b)] = 0;
            }
            self.next = nonce + 1;
        } else if self.next - nonce > NONCE_WINDOW - 64 {
            return false;
        }
        let word = &mut self.seen[Self::word(block)];
        let mask = 1u64 << (nonce % 64);
        let fresh = *word & mask == 0;
        *word |= mask;
        fresh
    }
}

/// The AEAD a session's transport keys are used with, negotiated in the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// ChaCha20-Poly1305: fast everywhere, constant time without special instructions.
    ChaCha20Poly1305,
    /// AES-256-GCM: several times faster where the CPU has AES and carry-less multiply
    /// instructions (x86 AES-NI + PCLMULQDQ, ARMv8 AES + PMULL).
    Aes256Gcm,
}

/// What a handshake message advertises about its sender, one bit per feature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Capabilities(u8);

impl Capabilities {
    /// The sender runs AES-256-GCM in hardware and wants it.
    const AES_256_GCM: u8 = 0x01;

    /// What this host offers; AES only when `aes` allows it and the CPU accelerates it.
    pub(crate) fn local(aes: bool) -> Self {
        Self(if aes && hardware_aes() {
            Self::AES_256_GCM
        } else {
            0
        })
    }

    pub(crate) fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    pub(crate) fn bits(self) -> u8 {
        self.0
    }

    /// The cipher two ends with these capabilities use: AES-256-GCM only when both run it
    /// in hardware, so neither ever falls back to a slow software AES.
    pub(crate) fn cipher_with(self, other: Self) -> Cipher {
        if self.0 & other.0 & Self::AES_256_GCM != 0 {
            Cipher::Aes256Gcm
        } else {
            Cipher::ChaCha20Poly1305
        }
    }
}

/// `true` when the CPU runs AES-GCM in hardware.
fn hardware_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// One direction's half of a session: a key from the Noise split and its cipher.
///
/// The 96-bit AEAD nonce is the Noise one for the cipher, 32 zero bits then the 64-bit
/// counter (little endian for `ChaChaPoly`, big endian for `AESGCM`), so the frames are
/// what a Noise transport with that cipher would produce.
struct DirectionKey {
    key: LessSafeKey,
    cipher: Cipher,
}

impl DirectionKey {
    fn new(key: &[u8; 32], cipher: Cipher) -> Self {
        let algorithm = match cipher {
            Cipher::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
            Cipher::Aes256Gcm => &aead::AES_256_GCM,
        };
        let unbound = UnboundKey::new(algorithm, key)
            .expect("invariant: a 32-byte key is valid for both ciphers");
        Self {
            key: LessSafeKey::new(unbound),
            cipher,
        }
    }

    fn nonce(&self, counter: u64) -> Nonce {
        let mut bytes = [0u8; aead::NONCE_LEN];
        bytes[4..].copy_from_slice(&match self.cipher {
            Cipher::ChaCha20Poly1305 => counter.to_le_bytes(),
            Cipher::Aes256Gcm => counter.to_be_bytes(),
        });
        Nonce::assume_unique_for_key(bytes)
    }
}

/// Bytes a sealed frame carries on top of its plaintext: the AEAD tag.
pub(crate) const TAG_LEN: usize = 16;

/// Established transport keys for one peer.
///
/// The two directions use the independent keys of the Noise split, and each frame carries
/// its counter explicitly, which UDP needs because frames arrive out of order.  Sealing
/// takes `&self` and no lock: the send counter is atomic.  Received counters go through a
/// [`NonceWindow`], so a replayed frame is rejected even when it carries something the
/// stream layer would not deduplicate (an unreliable datagram, a Ping).
pub struct SecureChannel {
    send: DirectionKey,
    recv: DirectionKey,
    send_nonce: AtomicU64,
    replay: Mutex<NonceWindow>,
    /// One past the highest counter authenticated so far, so only a newer frame moves the
    /// session.
    highest_seen: AtomicU64,
    /// When the handshake that made this key finished.
    created: Instant,
    /// After this the key neither seals nor opens anything.
    expires: Instant,
    /// We initiated the handshake that made this key, so we are the side that rekeys.
    initiated: bool,
    /// Session index we chose; the remote stamps it on Secure frames it sends us.
    local_index: u32,
    /// Session index the remote chose; stamped on every Secure frame we send it.
    remote_index: u32,
}

impl SecureChannel {
    /// Derive the transport keys of a finished handshake.
    ///
    /// # Errors
    /// [`snow::Error::State`] when the handshake is not finished.
    pub fn from_handshake(
        hs: &mut snow::HandshakeState,
        local_index: u32,
        remote_index: u32,
        cipher: Cipher,
        lifetime: Duration,
    ) -> Result<Self, snow::Error> {
        if !hs.is_handshake_finished() {
            return Err(snow::Error::State(
                snow::error::StateProblem::HandshakeNotFinished,
            ));
        }
        // (initiator → responder, responder → initiator)
        let mut split = hs.dangerously_get_raw_split();
        let (send, recv) = if hs.is_initiator() {
            (&split.0, &split.1)
        } else {
            (&split.1, &split.0)
        };
        let created = Instant::now();
        let channel = Self {
            send: DirectionKey::new(send, cipher),
            recv: DirectionKey::new(recv, cipher),
            send_nonce: AtomicU64::new(0),
            replay: Mutex::new(NonceWindow::default()),
            highest_seen: AtomicU64::new(0),
            created,
            expires: created + lifetime,
            initiated: hs.is_initiator(),
            local_index,
            remote_index,
        };
        split.0.zeroize();
        split.1.zeroize();
        Ok(channel)
    }

    #[must_use]
    pub fn local_index(&self) -> u32 {
        self.local_index
    }

    #[must_use]
    pub fn remote_index(&self) -> u32 {
        self.remote_index
    }

    #[must_use]
    pub fn cipher(&self) -> Cipher {
        self.send.cipher
    }

    /// How long ago the key was made.
    #[must_use]
    pub fn age(&self) -> Duration {
        self.created.elapsed()
    }

    /// `true` once the key is past its lifetime and must not be used either way.
    #[must_use]
    pub fn expired(&self) -> bool {
        self.expired_at(Instant::now())
    }

    /// [`expired`](Self::expired) at `now`, so a batch of frames reads the clock once.
    #[must_use]
    pub fn expired_at(&self, now: Instant) -> bool {
        now >= self.expires
    }

    /// We initiated the handshake that made this key.
    #[must_use]
    pub fn initiated(&self) -> bool {
        self.initiated
    }

    /// Frames sealed with this key so far.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.send_nonce.load(Ordering::Relaxed)
    }

    /// Record an authenticated counter; `true` when it is the newest seen so far.
    pub fn advance(&self, nonce: u64) -> bool {
        // Authenticated counters are below `REJECT_AFTER_MESSAGES`, so this cannot wrap.
        self.highest_seen.fetch_max(nonce + 1, Ordering::AcqRel) <= nonce
    }

    /// Encrypt `plaintext` in place under a fresh counter.  Returns the counter and the
    /// tag; the caller puts both on the wire.  `None` once the key used up every counter or
    /// outlived its lifetime.
    pub fn seal_in_place(&self, plaintext: &mut [u8]) -> Option<(u64, [u8; TAG_LEN])> {
        self.seal_in_place_at(Instant::now(), plaintext)
    }

    /// [`seal_in_place`](Self::seal_in_place) with the key's lifetime checked at `now`.
    pub(crate) fn seal_in_place_at(
        &self,
        now: Instant,
        plaintext: &mut [u8],
    ) -> Option<(u64, [u8; TAG_LEN])> {
        if self.expired_at(now) {
            return None;
        }
        let nonce = self.send_nonce.fetch_add(1, Ordering::Relaxed);
        if nonce >= REJECT_AFTER_MESSAGES {
            // Keep the counter pinned past the limit so it can never wrap back to 0.
            self.send_nonce
                .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
            return None;
        }
        let tag = self
            .send
            .key
            .seal_in_place_separate_tag(self.send.nonce(nonce), Aad::empty(), plaintext)
            .ok()?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Some((nonce, out))
    }

    /// Decrypt `sealed` (ciphertext then tag) in place, authenticated with `nonce`.
    /// Returns the plaintext length: the plaintext is `sealed[..len]`.
    ///
    /// `None` when the tag is wrong (wrong key, tampered payload, mismatched nonce) and
    /// when the nonce was already accepted or fell out of the replay window.  Only an
    /// authenticated frame advances the window, so forged frames cannot burn nonces.
    pub fn open_in_place(&self, nonce: u64, sealed: &mut [u8]) -> Option<usize> {
        self.open_in_place_at(Instant::now(), nonce, sealed)
    }

    /// [`open_in_place`](Self::open_in_place) with the key's lifetime checked at `now`.
    pub(crate) fn open_in_place_at(
        &self,
        now: Instant,
        nonce: u64,
        sealed: &mut [u8],
    ) -> Option<usize> {
        let len = self.authenticate_in_place(now, nonce, sealed)?;
        self.accept(nonce).then_some(len)
    }

    /// The AEAD half of [`open_in_place`](Self::open_in_place): decrypt and authenticate
    /// `sealed` in place without touching the replay window, so frames of one session can
    /// be opened on several threads at once.  The caller must pass each authenticated
    /// nonce to [`accept`](Self::accept) before using the plaintext.
    pub(crate) fn authenticate_in_place(
        &self,
        now: Instant,
        nonce: u64,
        sealed: &mut [u8],
    ) -> Option<usize> {
        if self.expired_at(now) {
            return None;
        }
        let len = self
            .recv
            .key
            .open_in_place(self.recv.nonce(nonce), Aad::empty(), sealed)
            .ok()?
            .len();
        Some(len)
    }

    /// Record the nonce of an authenticated frame in the replay window; `false` when it was
    /// already accepted or fell out of the window, and the frame must be dropped.
    pub(crate) fn accept(&self, nonce: u64) -> bool {
        self.replay.lock().accept(nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(3600);

    #[test]
    fn expired_key_neither_seals_nor_opens() {
        let (mut init, mut resp) = handshake_states(&Keypair::generate(), &Keypair::generate());
        let short = Duration::from_millis(30);
        let ch_i = SecureChannel::from_handshake(&mut init, 1, 2, Cipher::ChaCha20Poly1305, short)
            .unwrap();
        let ch_r = SecureChannel::from_handshake(&mut resp, 2, 1, Cipher::ChaCha20Poly1305, short)
            .unwrap();
        let (nonce, sealed) = seal(&ch_i, b"in time");
        std::thread::sleep(short);
        let mut buf = sealed;
        assert_eq!(open(&ch_r, nonce, &mut buf), None);
        assert!(ch_i.seal_in_place(&mut [0u8; 4]).is_none());
    }

    #[test]
    fn replay_window_in_order() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_update(1));
        assert!(w.check_and_update(2));
        assert!(w.check_and_update(3));
        assert!(!w.check_and_update(2)); // replay
    }

    #[test]
    fn replay_window_out_of_order() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_update(5));
        assert!(w.check_and_update(3)); // out of order but within window
        assert!(!w.check_and_update(3)); // replay
    }

    #[test]
    fn replay_window_too_old() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_update(100));
        assert!(!w.check_and_update(35)); // 100 - 35 = 65 > 64, too old
    }

    #[test]
    fn replay_window_window_advance() {
        let mut w = ReplayWindow::default();
        assert!(w.check_and_update(1));
        assert!(w.check_and_update(65)); // big jump — window resets
        assert!(!w.check_and_update(1)); // now too old
    }

    #[test]
    fn nonce_window_rejects_replays_and_stale_nonces() {
        let mut w = NonceWindow::default();
        assert!(w.accept(0));
        assert!(!w.accept(0));
        assert!(w.accept(5));
        assert!(w.accept(3), "reordered but fresh");
        assert!(!w.accept(3));
        assert!(w.accept(NONCE_WINDOW + 10));
        assert!(!w.accept(5), "slid out of the window");
        assert!(w.accept(NONCE_WINDOW + 9));
        assert!(w.accept(3 * NONCE_WINDOW), "a jump clears the window");
        assert!(!w.accept(3 * NONCE_WINDOW));
        assert!(
            !w.accept(REJECT_AFTER_MESSAGES),
            "past the key's last nonce"
        );
    }

    #[test]
    fn nonce_window_tracks_every_slot_after_long_runs() {
        let mut w = NonceWindow::default();
        for n in 0..100_000 {
            assert!(w.accept(n));
        }
        let oldest = 100_000 - (NONCE_WINDOW - 64);
        assert!(!w.accept(oldest - 1), "just out of the window");
        assert!(!w.accept(oldest), "inside the window but already seen");
        // Skip ahead by less than the window: the skipped slots are fresh, the old ones not.
        assert!(w.accept(100_000 + 1_000));
        assert!(w.accept(100_500));
        assert!(!w.accept(100_500));
        assert!(!w.accept(99_999));
    }

    #[test]
    fn noise_handshake_and_roundtrip() {
        let kp_i = Keypair::generate();
        let kp_r = Keypair::generate();

        let mut init = build_initiator(&kp_i).unwrap();
        let mut resp = build_responder(&kp_r).unwrap();

        let mut buf = vec![0u8; 256];

        // msg1: initiator → responder
        let n = init.write_message(&[], &mut buf).unwrap();
        let msg1 = buf[..n].to_vec();

        // msg2: responder reads msg1, writes msg2
        let mut tmp = vec![0u8; 256];
        resp.read_message(&msg1, &mut tmp).unwrap();
        let n = resp.write_message(&[], &mut buf).unwrap();
        let msg2 = buf[..n].to_vec();

        // msg3: initiator reads msg2, writes msg3
        let mut tmp2 = vec![0u8; 256];
        init.read_message(&msg2, &mut tmp2).unwrap();
        let n = init.write_message(&[], &mut buf).unwrap();
        let msg3 = buf[..n].to_vec();

        // finalize
        let mut tmp3 = vec![0u8; 256];
        resp.read_message(&msg3, &mut tmp3).unwrap();

        let ch_i =
            SecureChannel::from_handshake(&mut init, 1, 2, Cipher::ChaCha20Poly1305, LONG).unwrap();
        let ch_r =
            SecureChannel::from_handshake(&mut resp, 2, 1, Cipher::ChaCha20Poly1305, LONG).unwrap();

        for (from, to) in [(&ch_i, &ch_r), (&ch_r, &ch_i)] {
            let plaintext = b"hello zudp security";
            let (nonce, sealed) = seal(from, plaintext);
            let mut buf = sealed.clone();
            assert_eq!(open(to, nonce, &mut buf), Some(&plaintext[..]));
            let mut replay = sealed.clone();
            assert_eq!(
                open(to, nonce, &mut replay),
                None,
                "replayed frame accepted"
            );
        }
    }

    fn seal(ch: &SecureChannel, plaintext: &[u8]) -> (u64, Vec<u8>) {
        let mut buf = plaintext.to_vec();
        let (nonce, tag) = ch.seal_in_place(&mut buf).unwrap();
        buf.extend_from_slice(&tag);
        (nonce, buf)
    }

    fn open<'a>(ch: &SecureChannel, nonce: u64, buf: &'a mut [u8]) -> Option<&'a [u8]> {
        let len = ch.open_in_place(nonce, buf)?;
        Some(&buf[..len])
    }

    /// Frames sealed by our transport are exactly what a Noise transport produces, and the
    /// other way round.
    #[test]
    fn interoperates_with_noise_transport() {
        let (mut init, resp) = handshake_states(&Keypair::generate(), &Keypair::generate());
        let ours =
            SecureChannel::from_handshake(&mut init, 1, 2, Cipher::ChaCha20Poly1305, LONG).unwrap();
        let noise = resp.into_stateless_transport_mode().unwrap();
        let (nonce, sealed) = seal(&ours, b"from ring");
        let mut out = [0u8; 64];
        let n = noise.read_message(nonce, &sealed, &mut out).unwrap();
        assert_eq!(&out[..n], b"from ring");
        let n = noise.write_message(7, b"from snow", &mut out).unwrap();
        let mut buf = out[..n].to_vec();
        assert_eq!(open(&ours, 7, &mut buf), Some(&b"from snow"[..]));
    }

    fn handshake_states(
        kp_i: &Keypair,
        kp_r: &Keypair,
    ) -> (snow::HandshakeState, snow::HandshakeState) {
        let mut init = build_initiator(kp_i).unwrap();
        let mut resp = build_responder(kp_r).unwrap();
        let mut buf = vec![0u8; 256];
        let mut tmp = vec![0u8; 256];
        let n = init.write_message(&[], &mut buf).unwrap();
        resp.read_message(&buf[..n], &mut tmp).unwrap();
        let n = resp.write_message(&[], &mut buf).unwrap();
        init.read_message(&buf[..n], &mut tmp).unwrap();
        let n = init.write_message(&[], &mut buf).unwrap();
        resp.read_message(&buf[..n], &mut tmp).unwrap();
        (init, resp)
    }

    #[test]
    fn wrong_key_rejected() {
        let kp_a = Keypair::generate();
        let (mut ti, _) = handshake_states(&kp_a, &Keypair::generate());
        let (_, mut tr_wrong) = handshake_states(&kp_a, &Keypair::generate());
        let ch_send =
            SecureChannel::from_handshake(&mut ti, 1, 2, Cipher::ChaCha20Poly1305, LONG).unwrap();
        let ch_recv_wrong =
            SecureChannel::from_handshake(&mut tr_wrong, 2, 1, Cipher::ChaCha20Poly1305, LONG)
                .unwrap();
        let (nonce, mut sealed) = seal(&ch_send, b"secret");
        assert_eq!(open(&ch_recv_wrong, nonce, &mut sealed), None);
    }

    #[test]
    fn unfinished_handshake_has_no_keys() {
        let mut init = build_initiator(&Keypair::generate()).unwrap();
        assert!(
            SecureChannel::from_handshake(&mut init, 1, 2, Cipher::ChaCha20Poly1305, LONG).is_err()
        );
    }

    #[test]
    fn aes_gcm_roundtrip_and_cipher_mismatch() {
        let (mut init, mut resp) = handshake_states(&Keypair::generate(), &Keypair::generate());
        let ch_i = SecureChannel::from_handshake(&mut init, 1, 2, Cipher::Aes256Gcm, LONG).unwrap();
        let ch_r = SecureChannel::from_handshake(&mut resp, 2, 1, Cipher::Aes256Gcm, LONG).unwrap();
        let (nonce, sealed) = seal(&ch_i, b"over aes");
        let mut buf = sealed.clone();
        assert_eq!(open(&ch_r, nonce, &mut buf), Some(&b"over aes"[..]));
        // Same keys, other cipher: nothing authenticates.
        let (mut init, mut resp) = handshake_states(&Keypair::generate(), &Keypair::generate());
        let aes = SecureChannel::from_handshake(&mut init, 1, 2, Cipher::Aes256Gcm, LONG).unwrap();
        let chacha =
            SecureChannel::from_handshake(&mut resp, 2, 1, Cipher::ChaCha20Poly1305, LONG).unwrap();
        let (nonce, mut sealed) = seal(&aes, b"x");
        assert_eq!(open(&chacha, nonce, &mut sealed), None);
    }

    /// `plaintext` sealed by `DirectionKey` under a fixed key and `counter`: ciphertext
    /// then tag, as on the wire.
    fn sealed_by_backend(cipher: Cipher, counter: u64, plaintext: &[u8]) -> Vec<u8> {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let direction = DirectionKey::new(&key, cipher);
        let mut buf = plaintext.to_vec();
        let tag = direction
            .key
            .seal_in_place_separate_tag(direction.nonce(counter), Aad::empty(), &mut buf)
            .unwrap();
        buf.extend_from_slice(tag.as_ref());
        buf
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Known answers for both ciphers and the nonce layout, so every backend puts the same
    /// bytes on the wire.
    #[test]
    fn sealing_matches_known_answers() {
        let plaintext = b"zudp known answer";
        assert_eq!(
            hex(&sealed_by_backend(
                Cipher::ChaCha20Poly1305,
                0x0102_0304_0506_0708,
                plaintext
            )),
            "8a3cc9948b52847713c50aad1d0b16dd92ae0bf3fbabceaacbac5f330fe9b80b7d"
        );
        assert_eq!(
            hex(&sealed_by_backend(
                Cipher::Aes256Gcm,
                0x0102_0304_0506_0708,
                plaintext
            )),
            "7e24017efd8a67f174f1dd8e70144e9508866ae2ebcf56d2e4220db181caa70856"
        );
    }

    /// With both backends compiled, they seal every size alike and open each other's
    /// frames.
    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn ring_and_aws_lc_produce_identical_frames() {
        let key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7));
        for (ring_alg, aws_alg) in [
            (
                &ring::aead::CHACHA20_POLY1305,
                &aws_lc_rs::aead::CHACHA20_POLY1305,
            ),
            (&ring::aead::AES_256_GCM, &aws_lc_rs::aead::AES_256_GCM),
        ] {
            let ring_key =
                ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(ring_alg, &key).unwrap());
            let aws_key = aws_lc_rs::aead::LessSafeKey::new(
                aws_lc_rs::aead::UnboundKey::new(aws_alg, &key).unwrap(),
            );
            for (counter, len) in (0u64..).zip([0, 1, 15, 16, 17, 63, 64, 1_000, 1_380, 9_000]) {
                let mut nonce = [0u8; 12];
                nonce[4..].copy_from_slice(&counter.to_le_bytes());
                let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();

                let mut by_ring = plaintext.clone();
                let tag = ring_key
                    .seal_in_place_separate_tag(
                        ring::aead::Nonce::assume_unique_for_key(nonce),
                        ring::aead::Aad::empty(),
                        &mut by_ring,
                    )
                    .unwrap();
                by_ring.extend_from_slice(tag.as_ref());

                let mut by_aws = plaintext.clone();
                let tag = aws_key
                    .seal_in_place_separate_tag(
                        aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce),
                        aws_lc_rs::aead::Aad::empty(),
                        &mut by_aws,
                    )
                    .unwrap();
                by_aws.extend_from_slice(tag.as_ref());
                assert_eq!(by_ring, by_aws, "length {len}");

                let opened = aws_key
                    .open_in_place(
                        aws_lc_rs::aead::Nonce::assume_unique_for_key(nonce),
                        aws_lc_rs::aead::Aad::empty(),
                        &mut by_ring,
                    )
                    .unwrap();
                assert_eq!(opened, &plaintext[..]);
            }
        }
    }

    #[test]
    fn aes_is_chosen_only_when_both_ends_offer_it() {
        let aes = Capabilities(Capabilities::AES_256_GCM);
        let none = Capabilities::default();
        assert_eq!(aes.cipher_with(aes), Cipher::Aes256Gcm);
        assert_eq!(aes.cipher_with(none), Cipher::ChaCha20Poly1305);
        assert_eq!(none.cipher_with(aes), Cipher::ChaCha20Poly1305);
        assert_eq!(Capabilities::local(false), none);
    }
}
