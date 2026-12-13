use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroize;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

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

pub fn build_initiator(kp: &Keypair) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(NOISE_PATTERN.parse().expect("valid noise pattern"))
        .local_private_key(&kp.private)
        .build_initiator()
}

pub fn build_responder(kp: &Keypair) -> Result<snow::HandshakeState, snow::Error> {
    snow::Builder::new(NOISE_PATTERN.parse().expect("valid noise pattern"))
        .local_private_key(&kp.private)
        .build_responder()
}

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

/// One direction's half of a session: a ChaCha20-Poly1305 key from the Noise split.
///
/// The 96-bit AEAD nonce is the Noise `ChaChaPoly` one, 32 zero bits then the 64-bit
/// counter little endian, so the frames are what a Noise transport would produce.
struct DirectionKey(LessSafeKey);

impl DirectionKey {
    fn new(key: &[u8; 32]) -> Self {
        let unbound = UnboundKey::new(&aead::CHACHA20_POLY1305, key)
            .expect("invariant: a 32-byte key is valid for ChaCha20-Poly1305");
        Self(LessSafeKey::new(unbound))
    }

    fn nonce(counter: u64) -> Nonce {
        let mut bytes = [0u8; aead::NONCE_LEN];
        bytes[4..].copy_from_slice(&counter.to_le_bytes());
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
    /// Session index we chose; the remote stamps it on Secure frames it sends us.
    local_index: u64,
    /// Session index the remote chose; stamped on every Secure frame we send it.
    remote_index: u64,
}

impl SecureChannel {
    /// Derive the transport keys of a finished handshake.
    ///
    /// # Errors
    /// [`snow::Error::State`] when the handshake is not finished.
    pub fn from_handshake(
        hs: &mut snow::HandshakeState,
        local_index: u64,
        remote_index: u64,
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
        let channel = Self {
            send: DirectionKey::new(send),
            recv: DirectionKey::new(recv),
            send_nonce: AtomicU64::new(0),
            replay: Mutex::new(NonceWindow::default()),
            local_index,
            remote_index,
        };
        split.0.zeroize();
        split.1.zeroize();
        Ok(channel)
    }

    #[must_use]
    pub fn local_index(&self) -> u64 {
        self.local_index
    }

    #[must_use]
    pub fn remote_index(&self) -> u64 {
        self.remote_index
    }

    /// Encrypt `plaintext` in place under a fresh counter.  Returns the counter and the
    /// tag; the caller puts both on the wire.  `None` once the key used up every counter.
    pub fn seal_in_place(&self, plaintext: &mut [u8]) -> Option<(u64, [u8; TAG_LEN])> {
        let nonce = self.send_nonce.fetch_add(1, Ordering::Relaxed);
        if nonce >= REJECT_AFTER_MESSAGES {
            // Keep the counter pinned past the limit so it can never wrap back to 0.
            self.send_nonce
                .store(REJECT_AFTER_MESSAGES, Ordering::Relaxed);
            return None;
        }
        let tag = self
            .send
            .0
            .seal_in_place_separate_tag(DirectionKey::nonce(nonce), Aad::empty(), plaintext)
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
        let len = self
            .recv
            .0
            .open_in_place(DirectionKey::nonce(nonce), Aad::empty(), sealed)
            .ok()?
            .len();
        self.replay.lock().accept(nonce).then_some(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let ch_i = SecureChannel::from_handshake(&mut init, 1, 2).unwrap();
        let ch_r = SecureChannel::from_handshake(&mut resp, 2, 1).unwrap();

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
        let ours = SecureChannel::from_handshake(&mut init, 1, 2).unwrap();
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
        let ch_send = SecureChannel::from_handshake(&mut ti, 1, 2).unwrap();
        let ch_recv_wrong = SecureChannel::from_handshake(&mut tr_wrong, 2, 1).unwrap();
        let (nonce, mut sealed) = seal(&ch_send, b"secret");
        assert_eq!(open(&ch_recv_wrong, nonce, &mut sealed), None);
    }

    #[test]
    fn unfinished_handshake_has_no_keys() {
        let mut init = build_initiator(&Keypair::generate()).unwrap();
        assert!(SecureChannel::from_handshake(&mut init, 1, 2).is_err());
    }
}
