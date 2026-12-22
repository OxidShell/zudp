//! Noise handshake driver: XX for peers whose key we do not know, IK for those we do.
//!
//! Message flow (`step` byte on the wire):
//!
//! ```text
//! XX, 1.5 round trips:
//! 1  initiator → responder   e                    payload: hello
//! 2  responder → initiator   e, ee, s, es         payload: hello
//! 3  initiator → responder   s, se                (no payload)
//!
//! IK, one round trip, when the initiator knows the responder's static key:
//! 4  initiator → responder   e, es, s, ss         payload: hello, timestamp, rekeyed index
//! 5  responder → initiator   e, ee, se            payload: hello
//! ```
//!
//! A hello is the sender's session index (32-bit big endian, never 0) and a capability
//! byte (bit 0: AES-256-GCM in hardware).  The transport cipher is AES-256-GCM when both
//! hellos set bit 0, ChaCha20-Poly1305 otherwise.  msg1's payload is not encrypted but is
//! part of the handshake transcript, so tampering with it makes msg2 fail.
//!
//! IK's first message is encrypted to the responder and authenticates the initiator, so
//! it can be replayed but not forged: it carries a timestamp that must grow for every
//! initiator key, and a replay is answered with the cached reply instead of a new session.
//! Its "rekeyed index" names the session it replaces (0 for none): a rekey keeps the peer's
//! streams and state and only swaps keys, without losing a frame.
//!
//! Recovery rules, because any of these datagrams can be lost or the remote can restart:
//!
//! - The initiator retransmits msg1 (msg4) with back-off until msg2 (msg5) arrives or the
//!   handshake times out.  A responder that sees the same msg1 (msg4) twice resends its
//!   cached reply.
//! - A msg1 that does not match the responder's half-open state replaces it: the remote
//!   restarted mid-handshake, and its old state can never complete.
//! - The XX initiator is done after writing msg3, so [`initiate`] keeps resending msg3 and
//!   an encrypted Ping until something authenticated comes back from the responder.
//! - Half-open states expire after the handshake timeout.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::oneshot;

use crate::{
    Error, PeerAddr,
    cookie::{COOKIE_LEN, Mac1Key, mac},
    engine::EngineInner,
    frame::{Frame, WIRE_VERSION},
    peer::{PeerState, random_u64},
    security::{
        Capabilities, Keypair, REKEY_AFTER_MESSAGES, SecureChannel, build_ik_initiator,
        build_ik_responder, build_initiator, build_responder,
    },
};

const STEP_INIT: u8 = 1;
const STEP_RESPONSE: u8 = 2;
const STEP_FINISH: u8 = 3;
const STEP_IK_INIT: u8 = 4;
const STEP_IK_RESPONSE: u8 = 5;

/// `true` for the first message of a handshake, the one that costs the responder work.
pub(crate) fn is_initiation(step: u8) -> bool {
    step == STEP_INIT || step == STEP_IK_INIT
}

/// `true` for an XX first message, which leaves half-open state with the responder.
pub(crate) fn is_xx_initiation(step: u8) -> bool {
    step == STEP_INIT
}

/// Which Noise handshakes a socket runs; see [`Zudp::handshake_mode`](crate::Zudp::handshake_mode).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum HandshakeMode {
    /// Noise XX with peers whose key is unknown, IK with peers whose key is known.
    #[default]
    Any,
    /// Noise IK only: XX first messages are ignored without an answer, and this socket
    /// never starts XX.  Only peers that already hold this socket's static key can open a
    /// session with it.
    IkOnly,
}

/// `true` when this socket ignores a handshake message before any other work: an XX
/// first message on an IK-only socket ([`HandshakeMode`]), or an IK initiation whose MAC
/// does not prove its sender holds our static key.  Counted; nothing is sent and nothing
/// is kept, not even a cookie, so a scan learns nothing, not even that a socket is there.
pub(crate) fn refused(inner: &EngineInner, step: u8, payload: &[u8]) -> bool {
    if step == STEP_INIT && inner.config.handshake_mode == HandshakeMode::IkOnly {
        tracing::trace!(target: "zudp::handshake", "XX initiation ignored — IK only");
        inner.dropped_xx_initiations.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    if step == STEP_IK_INIT
        && !inner
            .mac1
            .as_ref()
            .is_some_and(|k| k.open(payload).is_some())
    {
        tracing::trace!(target: "zudp::handshake", "IK initiation without a valid MAC ignored");
        inner
            .dropped_unauthenticated
            .fetch_add(1, Ordering::Relaxed);
        return true;
    }
    false
}

/// First retransmit delay; doubles up to [`RETRY_MAX`].
const RETRY_MIN: Duration = Duration::from_millis(200);
const RETRY_MAX: Duration = Duration::from_secs(1);

/// Largest Noise message we exchange (IK msg4: 32 e + 48 s + 17 payload + 16 tag), with
/// headroom.
const MSG_BUF: usize = 256;

/// What every first and second message carries: the sender's session index and
/// capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Hello {
    index: u32,
    caps: Capabilities,
}

impl Hello {
    const LEN: usize = 5;

    fn to_bytes(self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..4].copy_from_slice(&self.index.to_be_bytes());
        out[4] = self.caps.bits();
        out
    }

    fn parse(payload: &[u8]) -> Option<Self> {
        let index = u32::from_be_bytes(payload.get(..4)?.try_into().ok()?);
        let caps = Capabilities::from_bits(*payload.get(4)?);
        (index != 0).then_some(Self { index, caps })
    }
}

/// The payload of IK msg4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Initiation {
    hello: Hello,
    /// Nanoseconds since the Unix epoch, strictly growing per initiator process.
    timestamp: u64,
    /// The responder's index of the session this one replaces; 0 when it replaces none.
    rekeys: u32,
}

impl Initiation {
    const LEN: usize = Hello::LEN + 12;

    fn to_bytes(self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..Hello::LEN].copy_from_slice(&self.hello.to_bytes());
        out[Hello::LEN..Hello::LEN + 8].copy_from_slice(&self.timestamp.to_be_bytes());
        out[Hello::LEN + 8..].copy_from_slice(&self.rekeys.to_be_bytes());
        out
    }

    fn parse(payload: &[u8]) -> Option<Self> {
        let hello = Hello::parse(payload)?;
        let rest = payload.get(Hello::LEN..Self::LEN)?;
        Some(Self {
            hello,
            timestamp: u64::from_be_bytes(rest.get(..8)?.try_into().ok()?),
            rekeys: u32::from_be_bytes(rest.get(8..)?.try_into().ok()?),
        })
    }
}

/// A timestamp later than every one this process handed out before: IK responders reject
/// anything not newer than what they saw, so a clock step backwards must not make our own
/// initiations look like replays.
fn initiation_timestamp() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let mut last = LAST.load(Ordering::Acquire);
    loop {
        let next = now.max(last.saturating_add(1));
        match LAST.compare_exchange_weak(last, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(actual) => last = actual,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Pattern {
    Xx,
    Ik,
}

/// How a handshake that someone is waiting on ended.
pub(crate) enum Outcome {
    /// The session with the peer: the one this handshake installed, or the one that already
    /// held the peer's key when it finished (a socket keeps one session per remote key).
    Ready(Arc<PeerState>),
    KeyMismatch,
    /// The relay could not deliver to the target.
    Unreachable,
    /// The application removed the peer while we were dialing it.
    Removed,
}

/// Whoever waits for a session with one peer.
pub(crate) type Waiters = Vec<oneshot::Sender<Outcome>>;

/// Tell every waiter in `waiters` how its dial ended.
pub(crate) fn notify(waiters: Waiters, outcome: impl Fn() -> Outcome) {
    for waiter in waiters {
        let _ = waiter.send(outcome());
    }
}

/// Dials that wait for a session with a key without a handshake of their own: dials that
/// lost a simultaneous open to the remote's handshake, and dials that found a session the
/// remote is opening.  The next session installed with the key settles them.
#[derive(Default)]
pub(crate) struct Followers(HashMap<[u8; 32], Waiters>);

impl Followers {
    /// Wait for the next session with `key`.
    pub(crate) fn add(&mut self, key: [u8; 32], waiters: Waiters) {
        if !waiters.is_empty() {
            self.0.entry(key).or_default().extend(waiters);
        }
    }

    /// Everyone waiting for a session with `key`.
    pub(crate) fn take(&mut self, key: &[u8; 32]) -> Waiters {
        self.0.remove(key).unwrap_or_default()
    }

    /// Forget waiters that stopped waiting.
    fn prune(&mut self) {
        self.0.retain(|_, waiters| {
            waiters.retain(|w| !w.is_closed());
            !waiters.is_empty()
        });
    }
}

/// A handshake in progress with one remote address.
pub(crate) struct Pending {
    hs: snow::HandshakeState,
    role: Role,
    pattern: Pattern,
    /// Session index we told the remote to put on Secure frames addressed to us.
    pub(crate) local_index: u32,
    /// Holds `local_index` for this handshake until it is dropped.
    _claim: IndexClaim,
    /// Remote's session index, learned from its hello.
    remote_index: u32,
    /// What the remote advertised, learned with its index.
    remote_caps: Capabilities,
    /// IK initiator: the remote's index of the session this handshake rekeys, or 0.
    rekeys: u32,
    started: Instant,
    /// Wire bytes of the last message we sent, resent on retransmit.
    last_sent: Bytes,
    /// Initiator: the Noise bytes and step of our first message, to resend it with a
    /// cookie MAC when the responder asks for one.
    first: Option<(u8, Bytes)>,
    /// The remote message that produced `last_sent`; a byte-identical copy is a retransmit.
    last_received: Option<Bytes>,
    /// Our first message's ephemeral key, used to break the tie when both sides initiate
    /// at once.
    our_ephemeral: Option<[u8; 32]>,
    /// IK initiator: the static key we asked for; only a session with it satisfies us.
    target: Option<[u8; 32]>,
    waiter: Option<oneshot::Sender<Outcome>>,
}

impl Pending {
    /// May a session authenticated with `key` settle what our initiator waits for?  An IK
    /// initiator wants exactly the key it dialed; an XX initiator takes any key the socket
    /// admits (the caller checked that already).
    fn settled_by(&self, key: Option<[u8; 32]>) -> bool {
        match self.target {
            Some(target) => key.is_some_and(|k| keys_equal(&k, &target)),
            None => true,
        }
    }

    /// `true` for a dial that opens a new session with exactly `key` (not a rekey).
    fn dials_fresh(&self, key: &[u8; 32]) -> bool {
        self.role == Role::Initiator
            && self.rekeys == 0
            && self.target.is_some_and(|t| keys_equal(&t, key))
    }

    /// `true` when our first message's ephemeral key beats the one `payload` starts with:
    /// both sides initiated at once and ours is the handshake that goes on.
    fn wins_tie(&self, payload: &[u8]) -> bool {
        let theirs: Option<[u8; 32]> = payload.get(..32).and_then(|e| e.try_into().ok());
        self.our_ephemeral > theirs
    }
}

/// Half-open XX responder states kept per remote address.  A first message we cannot
/// authenticate never displaces another: a forged one only takes a slot of its own.
const RESPONDERS_PER_ADDR: usize = 4;

/// The handshakes in progress with one remote address: ours, if we are dialing it, and the
/// XX first messages from it we answered.  The two never replace each other, so nothing
/// that arrives unauthenticated can end a handshake.
#[derive(Default)]
pub(crate) struct Slot {
    initiator: Option<Pending>,
    responders: Vec<Pending>,
}

impl Slot {
    fn states(&self) -> impl Iterator<Item = &Pending> {
        self.initiator.iter().chain(&self.responders)
    }

    fn is_empty(&self) -> bool {
        self.initiator.is_none() && self.responders.is_empty()
    }

    /// `true` while we are dialing this address.
    pub(crate) fn dialing(&self) -> bool {
        self.initiator.is_some()
    }

    fn fail(&mut self, outcome: impl Fn() -> Outcome) {
        if let Some(waiter) = self.initiator.as_mut().and_then(|p| p.waiter.take()) {
            let _ = waiter.send(outcome());
        }
    }
}

/// `true` while we dial a new session with `key` at any address.
fn dialing_key(pending: &PendingMap, key: &[u8; 32]) -> bool {
    pending
        .values()
        .any(|slot| slot.initiator.as_ref().is_some_and(|p| p.dials_fresh(key)))
}

/// End every dial of a new session with `key`, wherever it goes: a session with the key
/// exists or is coming, and the socket keeps one.  Returns their waiters.
pub(crate) fn settle_dials(pending: &mut PendingMap, key: &[u8; 32]) -> Waiters {
    let mut waiters = Vec::new();
    pending.retain(|_, slot| {
        if slot.initiator.as_ref().is_some_and(|p| p.dials_fresh(key)) {
            waiters.extend(slot.initiator.take().and_then(|mut p| p.waiter.take()));
        }
        !slot.is_empty()
    });
    waiters
}

pub(crate) type PendingMap = HashMap<PeerAddr, Slot>;

/// The latest IK initiation seen from one initiator key, and our answer to it.
pub(crate) struct SeenInitiation {
    timestamp: u64,
    /// When it was recorded; a full table forgets the oldest record first.
    recorded: Instant,
    message: Bytes,
    reply: Bytes,
}

pub(crate) type InitiationMap = HashMap<[u8; 32], SeenInitiation>;

/// A finished handshake and whoever is waiting for it.
pub(crate) type Done = (Established, Waiters);

/// What one handshake message produced: a reply to send, and a finished session.
pub(crate) type StepResult = (Option<Bytes>, Option<Done>);

/// What a finished handshake does to the session with its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Install {
    /// A new session: whatever existed at the address is replaced, state and all.
    Fresh,
    /// New keys for a live session, named by our local index of it (responder) or by the
    /// remote's (initiator); streams, buffers and state carry on.
    Rekey(u32),
}

/// Material for a freshly established session, handed to the engine to install.
pub(crate) struct Established {
    pub channel: Arc<SecureChannel>,
    pub remote_static: Option<[u8; 32]>,
    pub initiator: bool,
    pub pattern: Pattern,
    pub install: Install,
    /// XX msg3 wire bytes; the initiator resends them until the responder answers.
    pub finish_wire: Option<Bytes>,
    /// IK responder: the initiation's timestamp, kept with the session it opened.
    pub ik_timestamp: Option<u64>,
    /// When the handshake reached us (responder) or we started it (initiator).
    pub started: Instant,
}

fn wire(step: u8, payload: impl Into<Bytes>) -> Bytes {
    framed(step, payload.into(), None)
}

fn framed(step: u8, payload: Bytes, cookie_mac: Option<[u8; COOKIE_LEN]>) -> Bytes {
    Frame::Handshake {
        step,
        version: WIRE_VERSION,
        payload,
        cookie_mac,
    }
    .encode()
}

/// The session indexes of handshakes in progress, so a Secure frame for one of them is
/// recognised in constant time however many handshakes are in progress.
#[derive(Default)]
pub(crate) struct PendingIndexes(Mutex<HashSet<u32>>);

impl PendingIndexes {
    fn contains(&self, index: u32) -> bool {
        self.0.lock().contains(&index)
    }
}

/// A session index held by one handshake in progress; released when it is dropped.
pub(crate) struct IndexClaim {
    index: u32,
    indexes: Arc<PendingIndexes>,
}

impl Drop for IndexClaim {
    fn drop(&mut self) {
        self.indexes.0.lock().remove(&self.index);
    }
}

/// A session index nobody uses: not 0, not an installed session's, not a pending one's.
fn fresh_index(inner: &EngineInner) -> Result<IndexClaim, Error> {
    loop {
        // Truncation keeps 32 of 64 random bits.
        #[allow(
            clippy::cast_possible_truncation,
            reason = "any 32 random bits will do"
        )]
        let index = random_u64()? as u32;
        if index == 0 || inner.by_index.contains_key(&index) {
            continue;
        }
        if inner.pending_indexes.0.lock().insert(index) {
            return Ok(IndexClaim {
                index,
                indexes: inner.pending_indexes.clone(),
            });
        }
    }
}

/// What this socket advertises in its handshakes.
fn local_caps(inner: &EngineInner) -> Capabilities {
    Capabilities::local(inner.config.aes_gcm)
}

fn remote_static(hs: &snow::HandshakeState) -> Option<[u8; 32]> {
    hs.get_remote_static()?.try_into().ok()
}

/// `true` while a session with `key` may exist on this socket.
pub(crate) fn key_allowed(inner: &EngineInner, key: Option<[u8; 32]>) -> bool {
    inner.allowed_keys.admits(key)
}

/// Whose static keys a socket opens sessions with; see
/// [`Zudp::key_policy`](crate::Zudp::key_policy).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPolicy {
    /// Any key that completes a valid handshake (opportunistic encryption).
    #[default]
    AcceptAny,
    /// Only keys in the socket's allowlist, which may be empty and changes at runtime.
    AllowList,
}

/// The static keys a socket accepts, under its [`KeyPolicy`].
///
/// Read once per handshake message that reveals a key, written only when the application
/// changes the list: a lock held for one set lookup or one update.
pub(crate) struct AllowedKeys {
    policy: KeyPolicy,
    keys: parking_lot::RwLock<std::collections::HashSet<[u8; 32]>>,
}

impl AllowedKeys {
    pub(crate) fn new(policy: KeyPolicy, keys: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self {
            policy,
            keys: parking_lot::RwLock::new(keys.into_iter().collect()),
        }
    }

    /// May a session with `key` exist?  A handshake that has not revealed a key yet is
    /// admitted only by a socket that accepts any key.
    pub(crate) fn admits(&self, key: Option<[u8; 32]>) -> bool {
        match self.policy {
            KeyPolicy::AcceptAny => true,
            KeyPolicy::AllowList => key.is_some_and(|key| self.keys.read().contains(&key)),
        }
    }

    /// `true` when `key` is listed explicitly (never on a socket that accepts any key).
    pub(crate) fn lists(&self, key: &[u8; 32]) -> bool {
        self.policy == KeyPolicy::AllowList && self.keys.read().contains(key)
    }

    fn restricted(&self) -> Result<(), Error> {
        match self.policy {
            KeyPolicy::AllowList => Ok(()),
            KeyPolicy::AcceptAny => Err(Error::NoAllowlist),
        }
    }

    /// Add `key`; `true` when it was not listed yet.
    pub(crate) fn insert(&self, key: [u8; 32]) -> Result<bool, Error> {
        self.restricted()?;
        Ok(self.keys.write().insert(key))
    }

    /// Remove `key`; `true` when it was listed.
    pub(crate) fn remove(&self, key: &[u8; 32]) -> Result<bool, Error> {
        self.restricted()?;
        Ok(self.keys.write().remove(key))
    }

    /// Replace the whole list at once; returns the keys that are no longer listed.
    pub(crate) fn replace(
        &self,
        keys: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<Vec<[u8; 32]>, Error> {
        self.restricted()?;
        let fresh: std::collections::HashSet<[u8; 32]> = keys.into_iter().collect();
        let mut keys = self.keys.write();
        let dropped = keys
            .iter()
            .filter(|k| !fresh.contains(*k))
            .copied()
            .collect();
        *keys = fresh;
        Ok(dropped)
    }

    /// The listed keys, or `None` when the socket accepts any key.
    pub(crate) fn snapshot(&self) -> Option<Vec<[u8; 32]>> {
        (self.policy == KeyPolicy::AllowList).then(|| self.keys.read().iter().copied().collect())
    }
}

/// End every handshake in progress with `key`, failing whoever waits for it.
pub(crate) fn cancel_for_key(inner: &EngineInner, key: &[u8; 32]) {
    let with_key = |p: &Pending| {
        remote_static(&p.hs).is_some_and(|k| keys_equal(&k, key))
            || p.target.is_some_and(|k| keys_equal(&k, key))
    };
    let mut pending = inner.pending.lock();
    notify(inner.followers.lock().take(key), || Outcome::KeyMismatch);
    pending.retain(|addr, slot| {
        if addr.key().is_some_and(|k| keys_equal(&k, key)) {
            slot.fail(|| Outcome::KeyMismatch);
            return false;
        }
        if slot.initiator.as_ref().is_some_and(with_key) {
            slot.fail(|| Outcome::KeyMismatch);
            slot.initiator = None;
        }
        slot.responders.retain(|p| !with_key(p));
        !slot.is_empty()
    });
}

/// The application removed the session with `key`: end the dials of new sessions with
/// it and the waits for one, so none of them opens it again.
pub(crate) fn cancel_dials(inner: &EngineInner, key: &[u8; 32]) {
    let dials = settle_dials(&mut inner.pending.lock(), key);
    notify(dials, || Outcome::Removed);
    notify(inner.followers.lock().take(key), || Outcome::Removed);
}

/// Compare two static keys in constant time.
fn keys_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// A relayed handshake must authenticate the very key it is addressed by: the relay's
/// sender claim (responder) or the target we asked for (initiator).
fn claimed_key_ok(from: PeerAddr, key: Option<[u8; 32]>) -> bool {
    match from {
        PeerAddr::Direct(_) => true,
        PeerAddr::Relayed { key: claimed, .. } => key.is_some_and(|k| keys_equal(&k, &claimed)),
    }
}

fn into_established(
    inner: &EngineInner,
    mut pending: Pending,
    install: Install,
    finish_wire: Option<Bytes>,
) -> Result<Done, snow::Error> {
    let remote_static = remote_static(&pending.hs);
    let cipher = local_caps(inner).cipher_with(pending.remote_caps);
    let channel = SecureChannel::from_handshake(
        &mut pending.hs,
        pending.local_index,
        pending.remote_index,
        cipher,
        inner.config.key_lifetime(),
    )?;
    Ok((
        Established {
            channel: Arc::new(channel),
            remote_static,
            initiator: pending.role == Role::Initiator,
            pattern: pending.pattern,
            install,
            finish_wire,
            ik_timestamp: None,
            started: pending.started,
        },
        pending.waiter.into_iter().collect(),
    ))
}

/// Process one handshake frame from `from`.
///
/// Returns a datagram to send back and, when the handshake completed, the session to
/// install.  The caller installs the session before notifying any waiter.
pub(crate) fn on_message(
    inner: &EngineInner,
    from: PeerAddr,
    step: u8,
    version: u8,
    payload: &Bytes,
) -> StepResult {
    let Some(kp) = inner.keypair.as_ref() else {
        tracing::debug!(target: "zudp::handshake", peer = %from, "ignored — security not configured");
        return (None, None);
    };
    if version != WIRE_VERSION {
        tracing::debug!(target: "zudp::handshake", version, ours = WIRE_VERSION, "ignored — wire version mismatch");
        return (None, None);
    }
    let mut pending = inner.pending.lock();
    match step {
        STEP_INIT => respond(inner, kp, &mut pending, from, payload),
        STEP_RESPONSE | STEP_IK_RESPONSE => {
            finish_as_initiator(inner, &mut pending, from, step, payload)
        }
        STEP_FINISH => finish_as_responder(inner, &mut pending, from, payload),
        STEP_IK_INIT => respond_ik(inner, kp, &mut pending, from, payload),
        _ => (None, None),
    }
}

/// Our initiator at `from`, if it loses the simultaneous-open tie against `payload`.
/// `None` when our initiation wins: their first message is ignored, and if they are a
/// real peer they answer ours.  Otherwise our initiator stays in place either way: their
/// message is unauthenticated (XX) or names some key, and only a finished session with
/// the key we asked for settles our dial (see [`Pending::settled_by`]).
fn loses_tie(pending: &PendingMap, from: PeerAddr, payload: &[u8]) -> bool {
    pending
        .get(&from)
        .and_then(|slot| slot.initiator.as_ref())
        .is_none_or(|ours| !ours.wins_tie(payload))
}

/// A session with `key` was just established at `from` by a handshake the remote
/// started: if it settles our own dial of `from`, that dial is over and its waiter is
/// handed over.
fn settle_dial(pending: &mut PendingMap, from: PeerAddr, key: Option<[u8; 32]>) -> Waiters {
    let Some(slot) = pending.get_mut(&from) else {
        return Vec::new();
    };
    if !slot.initiator.as_ref().is_some_and(|p| p.settled_by(key)) {
        return Vec::new();
    }
    let waiter = slot.initiator.take().and_then(|mut p| p.waiter.take());
    if slot.is_empty() {
        pending.remove(&from);
    }
    waiter.into_iter().collect()
}

fn respond(
    inner: &EngineInner,
    kp: &Keypair,
    pending: &mut PendingMap,
    from: PeerAddr,
    payload: &Bytes,
) -> StepResult {
    if let Some(answered) = pending.get(&from).and_then(|slot| {
        slot.responders
            .iter()
            .find(|p| p.last_received.as_ref() == Some(payload))
    }) {
        return (Some(answered.last_sent.clone()), None);
    }
    if !loses_tie(pending, from, payload) {
        return (None, None);
    }
    if !pending_budget(inner, pending, from) {
        tracing::debug!(target: "zudp::handshake", "too many handshakes in progress — dropping msg1");
        return (None, None);
    }

    let mut hs = match build_responder(kp) {
        Ok(hs) => hs,
        Err(e) => {
            tracing::error!(target: "zudp::handshake", "build_responder: {e}");
            return (None, None);
        }
    };
    let mut buf = [0u8; MSG_BUF];
    let Some(theirs) = hs
        .read_message(payload, &mut buf)
        .ok()
        .and_then(|n| Hello::parse(&buf[..n]))
    else {
        tracing::debug!(target: "zudp::handshake", peer = %from, "invalid msg1");
        return (None, None);
    };
    let Ok(claim) = fresh_index(inner) else {
        return (None, None);
    };
    let ours = Hello {
        index: claim.index,
        caps: local_caps(inner),
    };
    let mut out = vec![0u8; MSG_BUF];
    let n = match hs.write_message(&ours.to_bytes(), &mut out) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(target: "zudp::handshake", "write msg2: {e}");
            return (None, None);
        }
    };
    out.truncate(n);
    let reply = wire(STEP_RESPONSE, out);
    let slot = pending.entry(from).or_default();
    if slot.responders.len() >= RESPONDERS_PER_ADDR {
        // The oldest answer of this address makes room; no other address is touched.
        slot.responders.remove(0);
    }
    slot.responders.push(Pending {
        hs,
        role: Role::Responder,
        pattern: Pattern::Xx,
        local_index: ours.index,
        _claim: claim,
        remote_index: theirs.index,
        remote_caps: theirs.caps,
        rekeys: 0,
        started: Instant::now(),
        last_sent: reply.clone(),
        first: None,
        last_received: Some(payload.clone()),
        our_ephemeral: None,
        target: None,
        waiter: None,
    });
    (Some(reply), None)
}

/// Answer an IK initiation: one message, after which our side of the session exists.
fn respond_ik(
    inner: &EngineInner,
    kp: &Keypair,
    pending: &mut PendingMap,
    from: PeerAddr,
    payload: &Bytes,
) -> StepResult {
    let mut hs = match build_ik_responder(kp) {
        Ok(hs) => hs,
        Err(e) => {
            tracing::error!(target: "zudp::handshake", "build_ik_responder: {e}");
            return (None, None);
        }
    };
    let mut buf = [0u8; MSG_BUF];
    // `refused` checked the MAC already; this only splits it off.
    let noise = payload
        .len()
        .checked_sub(COOKIE_LEN)
        .and_then(|at| payload.get(..at))
        .unwrap_or_default();
    let Some(theirs) = hs
        .read_message(noise, &mut buf)
        .ok()
        .and_then(|n| Initiation::parse(&buf[..n]))
    else {
        tracing::debug!(target: "zudp::handshake", peer = %from, "invalid IK initiation");
        return (None, None);
    };
    let key = remote_static(&hs);
    if !claimed_key_ok(from, key) {
        tracing::debug!(target: "zudp::security", "relayed handshake aborted — the relay's sender claim does not match the authenticated key");
        inner.dropped_forged.fetch_add(1, Ordering::Relaxed);
        return (None, None);
    }
    if !key_allowed(inner, key) {
        tracing::debug!(target: "zudp::security", "handshake aborted — remote key does not match pinned key");
        return (None, None);
    }
    let Some(key) = key else {
        return (None, None);
    };
    // A replay, or a retransmit because our reply was lost: never a second session.
    if let Some(last) = inner.initiations.lock().get(&key)
        && theirs.timestamp <= last.timestamp
    {
        if last.message == *payload {
            return (Some(last.reply.clone()), None);
        }
        tracing::debug!(target: "zudp::handshake", peer = %from, "stale IK initiation ignored");
        return (None, None);
    }
    // The table may have forgotten this key; the live session it opened has not.
    if live_ik_timestamp(inner, &key).is_some_and(|ts| theirs.timestamp <= ts) {
        tracing::debug!(target: "zudp::handshake", peer = %from, "IK initiation older than the live session ignored");
        return (None, None);
    }
    // Both ends dialing each other, at whatever addresses: the larger static key keeps
    // dialing and the other answers, so both settle on the same handshake however many
    // addresses each tries.
    let crossing = theirs.rekeys == 0 && dialing_key(pending, &key);
    if crossing {
        if kp.public > key {
            tracing::debug!(target: "zudp::handshake", peer = %from, "simultaneous open — our dial goes on");
            return (None, None);
        }
    } else if !loses_tie(pending, from, payload) {
        return (None, None);
    }
    let Ok(claim) = fresh_index(inner) else {
        return (None, None);
    };
    let waiter = settle_dial(pending, from, Some(key));
    if crossing {
        // The remote may confirm a session it opened at another of our addresses: whoever
        // waited for our dials waits for the next session with its key.
        let dials = settle_dials(pending, &key);
        inner.followers.lock().add(key, dials);
    }
    let ours = Hello {
        index: claim.index,
        caps: local_caps(inner),
    };
    let mut out = vec![0u8; MSG_BUF];
    let n = match hs.write_message(&ours.to_bytes(), &mut out) {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(target: "zudp::handshake", "write IK response: {e}");
            return (None, None);
        }
    };
    out.truncate(n);
    let reply = wire(STEP_IK_RESPONSE, out);
    remember_initiation(inner, key, theirs.timestamp, payload, &reply);
    let install = if theirs.rekeys == 0 {
        Install::Fresh
    } else {
        Install::Rekey(theirs.rekeys)
    };
    let state = Pending {
        hs,
        role: Role::Responder,
        pattern: Pattern::Ik,
        local_index: ours.index,
        _claim: claim,
        remote_index: theirs.hello.index,
        remote_caps: theirs.hello.caps,
        rekeys: 0,
        started: Instant::now(),
        last_sent: reply.clone(),
        first: None,
        last_received: Some(payload.clone()),
        our_ephemeral: None,
        target: None,
        waiter: None,
    };
    match into_established(inner, state, install, None) {
        Ok((mut established, _)) => {
            established.ik_timestamp = Some(theirs.timestamp);
            (Some(reply), Some((established, waiter)))
        }
        Err(e) => {
            tracing::error!(target: "zudp::handshake", "IK split: {e}");
            (None, None)
        }
    }
}

/// The newest IK timestamp of the live session with `key`, wherever it runs (direct or
/// relayed): a handshake with `key` from any address would replace it.
fn live_ik_timestamp(inner: &EngineInner, key: &[u8; 32]) -> Option<u64> {
    let peer = inner.by_key.get(key).map(|r| r.value().clone())?;
    peer.remote_static_key()
        .is_some_and(|k| keys_equal(&k, key))
        .then(|| peer.ik_timestamp())
        .flatten()
}

/// Record the newest IK initiation from `key` and our reply, keeping the table bounded.
///
/// A full table forgets the record made longest ago.  Timestamps are the initiators' to
/// choose, so they never decide what is forgotten; and a session's own timestamp lives on
/// with the session (see [`live_ik_timestamp`]), so forgetting a record never lets a
/// replay through to a live session.
fn remember_initiation(
    inner: &EngineInner,
    key: [u8; 32],
    timestamp: u64,
    message: &Bytes,
    reply: &Bytes,
) {
    let mut seen = inner.initiations.lock();
    let cap = inner.config.max_peers.saturating_mul(2).max(64);
    if seen.len() >= cap
        && !seen.contains_key(&key)
        && let Some(oldest) = seen.iter().min_by_key(|(_, s)| s.recorded).map(|(k, _)| *k)
    {
        seen.remove(&oldest);
    }
    seen.insert(
        key,
        SeenInitiation {
            timestamp,
            recorded: Instant::now(),
            message: message.clone(),
            reply: reply.clone(),
        },
    );
}

/// Half-open XX responder states one source network (an IPv4 address or IPv6 /64) may
/// hold: enough for a crowd behind one NAT, while filling the table takes many networks.
const HALF_OPEN_PER_NETWORK: usize = 16;

/// Room for one more half-open handshake with `from`?  Each relay gets its own budget, a
/// quarter of `max_peers`, so a relay feeding fake msg1s cannot crowd out direct handshakes
/// or another relay's; direct handshakes share the full `max_peers`, at most
/// [`HALF_OPEN_PER_NETWORK`] per source network, where one that proved its address
/// replaces the oldest.  States past the handshake timeout are
/// dropped first, so a full table frees its stale entries at once rather than at the next
/// background tick.
fn pending_budget(inner: &EngineInner, pending: &mut PendingMap, from: PeerAddr) -> bool {
    let max = inner.config.max_peers;
    let count = |pending: &PendingMap, pred: &dyn Fn(&PeerAddr) -> bool| {
        pending
            .iter()
            .filter(|(addr, _)| pred(addr))
            .map(|(_, slot)| slot.states().count())
            .sum::<usize>()
    };
    let direct = |k: &PeerAddr| !k.is_relayed();
    if matches!(from, PeerAddr::Direct(_)) && count(pending, &direct) >= max {
        expire_states(pending, inner.config.handshake_timeout);
    }
    match from {
        PeerAddr::Direct(addr) => {
            if half_open_from(pending, addr) >= HALF_OPEN_PER_NETWORK {
                // The engine only lets a first message this far from a full network when
                // it carries a valid cookie: its sender lives there, and takes the slot of
                // the oldest unfinished handshake from there.
                evict_oldest_half_open(pending, addr);
            }
            count(pending, &direct) < max
        }
        PeerAddr::Relayed { relay, .. } => {
            count(
                pending,
                &|k| matches!(k, PeerAddr::Relayed { relay: r, .. } if *r == relay),
            ) < (max / 4).max(8)
        }
    }
}

/// Dials a reply from an address nobody dialed is tried against.
const MAX_STRAY_REPLY_DIALS: usize = 16;

/// The dial `payload` answers, with the hello it carries.
///
/// Normally the dial of `from`.  A responder bound to the wildcard address answers from
/// the source its routing picks, though, which on a host with several addresses is often
/// not the one dialed: an IK reply is then tried against the direct dials of the same
/// port.  Only the holder of the dialed key can write a reply that decrypts, so the
/// address it came from is where that peer is.  Forged replies cost key exchanges here, so
/// those attempts draw on the budget of initiations.
///
/// A reply that does not decrypt leaves the handshake as it was (Noise restores its
/// state), so a forged one changes nothing and the genuine reply still completes it.
fn answered_dial(
    inner: &EngineInner,
    pending: &mut PendingMap,
    from: PeerAddr,
    expected: Pattern,
    payload: &[u8],
) -> Option<(PeerAddr, Hello)> {
    let mut buf = [0u8; MSG_BUF];
    let mut read = |slot: &mut Slot| {
        let state = slot.initiator.as_mut().filter(|p| p.pattern == expected)?;
        let n = state.hs.read_message(payload, &mut buf).ok()?;
        Hello::parse(&buf[..n])
    };
    if let Some(hello) = pending.get_mut(&from).and_then(&mut read) {
        return Some((from, hello));
    }
    let PeerAddr::Direct(source) = from else {
        return None;
    };
    if expected != Pattern::Ik {
        return None;
    }
    let same_port = |dialed: &PeerAddr| {
        *dialed != from && matches!(dialed, PeerAddr::Direct(at) if at.port() == source.port())
    };
    let mut candidates = pending
        .iter_mut()
        .filter(|(dialed, slot)| {
            same_port(dialed)
                && slot
                    .initiator
                    .as_ref()
                    .is_some_and(|p| p.pattern == Pattern::Ik)
        })
        .take(MAX_STRAY_REPLY_DIALS)
        .peekable();
    candidates.peek()?;
    if !inner.initiation_budget.lock().allow(()) {
        return None;
    }
    candidates.find_map(|(dialed, slot)| read(slot).map(|hello| (*dialed, hello)))
}

/// msg2 (XX) or msg5 (IK) arrived for our initiation.
fn finish_as_initiator(
    inner: &EngineInner,
    pending: &mut PendingMap,
    from: PeerAddr,
    step: u8,
    payload: &Bytes,
) -> StepResult {
    let expected = if step == STEP_RESPONSE {
        Pattern::Xx
    } else {
        Pattern::Ik
    };
    let Some((dialed, theirs)) = answered_dial(inner, pending, from, expected, payload) else {
        tracing::debug!(target: "zudp::handshake", peer = %from, step, "invalid handshake reply ignored");
        return (None, None);
    };
    let Some(state) = pending
        .get_mut(&dialed)
        .and_then(|slot| slot.initiator.as_mut())
    else {
        return (None, None);
    };
    let key = remote_static(&state.hs);
    if !key_allowed(inner, key) || !claimed_key_ok(from, key) || !state.settled_by(key) {
        tracing::debug!(target: "zudp::security", "handshake aborted — remote key not accepted");
        if let Some(slot) = pending.get_mut(&dialed) {
            slot.fail(|| Outcome::KeyMismatch);
            slot.initiator = None;
            if slot.is_empty() {
                pending.remove(&dialed);
            }
        }
        return (None, None);
    }
    state.remote_index = theirs.index;
    state.remote_caps = theirs.caps;
    let install = if state.rekeys == 0 {
        Install::Fresh
    } else {
        Install::Rekey(state.rekeys)
    };
    let finish = match expected {
        Pattern::Ik => None,
        Pattern::Xx => {
            let mut out = vec![0u8; MSG_BUF];
            let n = match state.hs.write_message(&[], &mut out) {
                Ok(n) => n,
                Err(e) => {
                    tracing::warn!(target: "zudp::handshake", "write msg3: {e}");
                    return (None, None);
                }
            };
            out.truncate(n);
            Some(wire(STEP_FINISH, out))
        }
    };
    // Our dial is done; the first messages from this address we answered belong to a
    // handshake the remote has given up on.
    let Some(state) = pending.remove(&dialed).and_then(|slot| slot.initiator) else {
        return (None, None);
    };
    match into_established(inner, state, install, finish.clone()) {
        Ok(done) => (finish, Some(done)),
        Err(e) => {
            tracing::error!(target: "zudp::handshake", "split: {e}");
            (None, None)
        }
    }
}

fn finish_as_responder(
    inner: &EngineInner,
    pending: &mut PendingMap,
    from: PeerAddr,
    payload: &Bytes,
) -> StepResult {
    let Some(slot) = pending.get_mut(&from) else {
        return (None, None);
    };
    let mut buf = [0u8; MSG_BUF];
    // msg3 only decrypts in the state that answered its msg1; a failed attempt leaves a
    // state untouched.
    let Some(at) = slot
        .responders
        .iter_mut()
        .position(|state| state.hs.read_message(payload, &mut buf).is_ok())
    else {
        tracing::debug!(target: "zudp::handshake", peer = %from, "invalid msg3");
        return (None, None);
    };
    let state = slot.responders.remove(at);
    if slot.is_empty() {
        pending.remove(&from);
    }
    let key = remote_static(&state.hs);
    if !claimed_key_ok(from, key) {
        tracing::debug!(target: "zudp::security", "relayed handshake aborted — the relay's sender claim does not match the authenticated key");
        inner.dropped_forged.fetch_add(1, Ordering::Relaxed);
        return (None, None);
    }
    if !key_allowed(inner, key) {
        tracing::debug!(target: "zudp::security", "handshake aborted — remote key not accepted");
        return (None, None);
    }
    let waiters = settle_dial(pending, from, key);
    match into_established(inner, state, Install::Fresh, None) {
        Ok((established, mut own)) => {
            own.extend(waiters);
            (None, Some((established, own)))
        }
        Err(e) => {
            tracing::error!(target: "zudp::handshake", "split: {e}");
            (None, None)
        }
    }
}

fn new_initiator(inner: &EngineInner, kp: &Keypair) -> Result<Pending, Error> {
    let mut hs = build_initiator(kp)?;
    let claim = fresh_index(inner)?;
    let ours = Hello {
        index: claim.index,
        caps: local_caps(inner),
    };
    let mut out = vec![0u8; MSG_BUF];
    let n = hs.write_message(&ours.to_bytes(), &mut out)?;
    out.truncate(n);
    Ok(initiator_state(hs, Pattern::Xx, claim, 0, STEP_INIT, out))
}

fn new_ik_initiator(
    inner: &EngineInner,
    kp: &Keypair,
    remote: &[u8; 32],
    rekeys: u32,
) -> Result<Pending, Error> {
    let mut hs = build_ik_initiator(kp, remote)?;
    let claim = fresh_index(inner)?;
    let ours = Initiation {
        hello: Hello {
            index: claim.index,
            caps: local_caps(inner),
        },
        timestamp: initiation_timestamp(),
        rekeys,
    };
    let mut out = vec![0u8; MSG_BUF];
    let n = hs.write_message(&ours.to_bytes(), &mut out)?;
    out.truncate(n);
    let mac1 = Mac1Key::new(remote).sign(&out);
    out.extend_from_slice(&mac1);
    let mut state = initiator_state(hs, Pattern::Ik, claim, rekeys, STEP_IK_INIT, out);
    state.target = Some(*remote);
    Ok(state)
}

fn initiator_state(
    hs: snow::HandshakeState,
    pattern: Pattern,
    claim: IndexClaim,
    rekeys: u32,
    step: u8,
    noise: Vec<u8>,
) -> Pending {
    // The first 32 bytes of either first message are the initiator's ephemeral key.
    let our_ephemeral = noise.get(..32).and_then(|e| e.try_into().ok());
    let noise = Bytes::from(noise);
    Pending {
        hs,
        role: Role::Initiator,
        pattern,
        local_index: claim.index,
        _claim: claim,
        remote_index: 0,
        remote_caps: Capabilities::default(),
        rekeys,
        started: Instant::now(),
        last_sent: wire(step, noise.clone()),
        first: Some((step, noise)),
        last_received: None,
        our_ephemeral,
        target: None,
        waiter: None,
    }
}

/// The responder at `from` is under load and sent a cookie for our initiation whose
/// ephemeral key starts with `echo`: from now on that initiation carries a MAC under the
/// cookie.  Returns it, to be sent at once.
pub(crate) fn on_cookie_reply(
    inner: &EngineInner,
    from: std::net::SocketAddr,
    echo: &[u8; COOKIE_LEN],
    cookie: &[u8; COOKIE_LEN],
) -> Option<Bytes> {
    let mut pending = inner.pending.lock();
    let state = pending
        .get_mut(&PeerAddr::Direct(from))
        .and_then(|slot| slot.initiator.as_mut())?;
    if state.our_ephemeral?.get(..COOKIE_LEN)? != echo.as_slice() {
        return None;
    }
    let (step, noise) = state.first.clone()?;
    state.last_sent = framed(step, noise.clone(), Some(mac(cookie, &noise)));
    Some(state.last_sent.clone())
}

/// Drop half-open handshakes older than the handshake timeout.
pub(crate) fn expire(inner: &EngineInner) {
    expire_states(&mut inner.pending.lock(), inner.config.handshake_timeout);
    inner.followers.lock().prune();
}

/// [`expire`] on a table already locked.
fn expire_states(pending: &mut PendingMap, timeout: Duration) {
    let live = |p: &Pending| p.started.elapsed() < timeout;
    pending.retain(|addr, slot| {
        if slot.initiator.as_ref().is_some_and(|p| !live(p)) {
            tracing::debug!(target: "zudp::handshake", peer = %addr, "dial expired");
            slot.initiator = None;
        }
        slot.responders.retain(live);
        !slot.is_empty()
    });
}

/// The relay says `peer` is unreachable: end the handshakes with it, failing whoever waits.
/// Returns `false` when no handshake with `peer` was in progress.
pub(crate) fn fail_unreachable(inner: &EngineInner, peer: PeerAddr) -> bool {
    let Some(mut slot) = inner.pending.lock().remove(&peer) else {
        return false;
    };
    tracing::debug!(target: "zudp::handshake", %peer, "relay reports the target unreachable");
    slot.fail(|| Outcome::Unreachable);
    true
}

/// Half-open XX responder states held for `from`'s source network.
fn half_open_from(pending: &PendingMap, from: std::net::SocketAddr) -> usize {
    let network = crate::rate::network_of(from.ip());
    pending
        .iter()
        .filter(|(addr, _)| {
            addr.direct()
                .is_some_and(|a| crate::rate::network_of(a.ip()) == network)
        })
        .map(|(_, slot)| slot.responders.len())
        .sum()
}

/// Drop the oldest half-open XX responder state of `from`'s source network.
fn evict_oldest_half_open(pending: &mut PendingMap, from: std::net::SocketAddr) {
    let network = crate::rate::network_of(from.ip());
    let oldest = pending
        .iter()
        .filter(|(addr, _)| {
            addr.direct()
                .is_some_and(|a| crate::rate::network_of(a.ip()) == network)
        })
        .flat_map(|(addr, slot)| {
            slot.responders
                .iter()
                .enumerate()
                .map(move |(i, p)| (p.started, *addr, i))
        })
        .min();
    let Some((_, addr, i)) = oldest else {
        return;
    };
    if let Some(slot) = pending.get_mut(&addr) {
        slot.responders.remove(i);
        if slot.is_empty() {
            pending.remove(&addr);
        }
    }
}

/// `true` when `from`'s source network holds all the half-open XX handshakes it may: a
/// further first message from there must prove its address with a cookie.
pub(crate) fn network_half_open_full(inner: &EngineInner, from: std::net::SocketAddr) -> bool {
    half_open_from(&inner.pending.lock(), from) >= HALF_OPEN_PER_NETWORK
}

/// `true` when half-open XX responder states fill at least half of what direct handshakes
/// may hold: then every XX first message must prove its address with a cookie.
pub(crate) fn half_open_crowded(inner: &EngineInner) -> bool {
    let held: usize = inner
        .pending
        .lock()
        .iter()
        .filter(|(addr, _)| !addr.is_relayed())
        .map(|(_, slot)| slot.responders.len())
        .sum();
    held >= inner.config.max_peers / 2
}

/// `true` when `index` belongs to a handshake that has not finished on our side yet.
pub(crate) fn is_pending_index(inner: &EngineInner, index: u32) -> bool {
    inner.pending_indexes.contains(index)
}

/// How to open a session with a peer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Initiate {
    /// Noise XX: learns the peer's key.
    Xx,
    /// Noise IK to this static key: one round trip.
    Ik([u8; 32]),
    /// Noise IK replacing the keys of the live session the remote indexes as `rekeys`.
    Rekey { key: [u8; 32], rekeys: u32 },
}

/// Run a full handshake with `peer` as initiator.
///
/// Returns the session once it is established on both ends: for XX, something
/// authenticated came back from the remote; for IK, its reply did.  A socket keeps one
/// session per remote key, so this is the session that already held the key when our
/// handshake finished, or the one that settled it first (another of our dials of the same
/// key, or the remote's own), wherever it runs.  Fails with [`Error::HandshakeTimeout`] or
/// [`Error::KeyMismatch`]; [`Error::NoSession`] on a socket without a keypair.
pub(crate) async fn initiate(
    engine: &Weak<EngineInner>,
    peer: PeerAddr,
    how: Initiate,
) -> Result<Arc<PeerState>, Error> {
    let (deadline, rx) = {
        let inner = engine.upgrade().ok_or_else(stopped)?;
        let Some(kp) = inner.keypair.as_ref() else {
            return Err(Error::NoSession { peer });
        };
        if let Initiate::Ik(key) | Initiate::Rekey { key, .. } = how
            && !key_allowed(&inner, Some(key))
        {
            return Err(Error::KeyMismatch);
        }
        if matches!(how, Initiate::Xx) && inner.config.handshake_mode == HandshakeMode::IkOnly {
            return Err(Error::KeyRequired { peer });
        }
        let mut pending = inner.pending.lock();
        let mut state = match how {
            Initiate::Xx => new_initiator(&inner, kp)?,
            Initiate::Ik(key) => new_ik_initiator(&inner, kp, &key, 0)?,
            Initiate::Rekey { key, rekeys } => new_ik_initiator(&inner, kp, &key, rekeys)?,
        };
        let (tx, rx) = oneshot::channel();
        state.waiter = Some(tx);
        // Registered before the first send so a fast reply always finds the initiator state.
        // A dial already in progress is replaced; its waiter sees the channel close.
        pending.entry(peer).or_default().initiator = Some(state);
        drop(pending);
        (Instant::now() + inner.config.handshake_timeout, rx)
    };

    let outcome = retransmit_until(engine, peer, deadline, rx, |inner| {
        inner
            .pending
            .lock()
            .get(&peer)
            .and_then(|slot| slot.initiator.as_ref())
            .map(|p| p.last_sent.clone())
    })
    .await;
    match outcome {
        Some(Outcome::Ready(session)) => match how {
            Initiate::Xx => confirm(engine, session, deadline).await,
            // The reply was sealed by the responder's half of the session: it is up, with
            // the key we dialed or not at all.
            Initiate::Ik(key) | Initiate::Rekey { key, .. } => {
                let inner = engine.upgrade().ok_or_else(stopped)?;
                let holds_key = inner.is_current(&session)
                    && session
                        .remote_static_key()
                        .is_some_and(|k| keys_equal(&k, &key));
                if holds_key {
                    Ok(session)
                } else {
                    Err(Error::KeyMismatch)
                }
            }
        },
        Some(Outcome::KeyMismatch) => Err(Error::KeyMismatch),
        Some(Outcome::Unreachable) => Err(Error::Unreachable {
            key: peer.key().unwrap_or_default(),
        }),
        Some(Outcome::Removed) => Err(Error::PeerRemoved { peer }),
        None => {
            if let Some(inner) = engine.upgrade() {
                let mut pending = inner.pending.lock();
                if let Some(slot) = pending.get_mut(&peer) {
                    slot.initiator = None;
                    if slot.is_empty() {
                        pending.remove(&peer);
                    }
                }
            }
            Err(Error::HandshakeTimeout { peer })
        }
    }
}

/// Wait until `deadline` for the next session with `key` without dialing: the remote is
/// opening one (an IK session it initiated waits for its first frame).  `None` when none
/// came, or the wait was ended (the key was revoked, the peer removed).
pub(crate) async fn follow(
    engine: &Weak<EngineInner>,
    key: [u8; 32],
    deadline: Instant,
) -> Option<Arc<PeerState>> {
    let (tx, rx) = oneshot::channel();
    engine.upgrade()?.followers.lock().add(key, vec![tx]);
    match tokio::time::timeout_at(deadline.into(), rx).await {
        Ok(Ok(Outcome::Ready(session))) => Some(session),
        _ => None,
    }
}

/// Resend whatever `next_wire` yields with back-off until `rx` resolves or `deadline`.
async fn retransmit_until<F>(
    engine: &Weak<EngineInner>,
    peer: PeerAddr,
    deadline: Instant,
    mut rx: oneshot::Receiver<Outcome>,
    next_wire: F,
) -> Option<Outcome>
where
    F: Fn(&EngineInner) -> Option<Bytes>,
{
    let mut delay = RETRY_MIN;
    loop {
        let wire = {
            let inner = engine.upgrade()?;
            let sock = inner.get_socket();
            next_wire(&inner)
                .and_then(|w| inner.outbound_to(peer, w))
                .map(|w| (w, sock))
        };
        if let Some(((wire, dest), sock)) = wire
            && let Err(e) = sock.send_to(&wire, dest).await
        {
            tracing::debug!(target: "zudp::handshake", %peer, "send: {e}");
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        match tokio::time::timeout(delay.min(deadline - now), &mut rx).await {
            Ok(Ok(outcome)) => return Some(outcome),
            Ok(Err(_)) => return None,
            Err(_) => delay = (delay * 2).min(RETRY_MAX),
        }
    }
}

/// Wait for the first authenticated frame of `session`, resending msg3 and a Ping meanwhile.
async fn confirm(
    engine: &Weak<EngineInner>,
    session: Arc<PeerState>,
    deadline: Instant,
) -> Result<Arc<PeerState>, Error> {
    let mut delay = RETRY_MIN;
    loop {
        let peer = session.addr();
        let inner = engine.upgrade().ok_or_else(stopped)?;
        if !inner.is_current(&session) {
            return Err(Error::HandshakeTimeout { peer });
        }
        let wait = session.confirmed_notify.notified();
        tokio::pin!(wait);
        wait.as_mut().enable();
        if session.is_confirmed() {
            session.clear_finish_wire();
            return Ok(session.clone());
        }
        let sock = inner.get_socket();
        let ping =
            crate::engine::ping_for(&inner, &session).and_then(|p| inner.outbound(&session, p));
        let finish = session
            .finish_wire()
            .and_then(|f| inner.outbound_to(peer, f));
        drop(inner);
        for (wire, dest) in [finish, ping].into_iter().flatten() {
            let _ = sock.send_to(&wire, dest).await;
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::HandshakeTimeout { peer });
        }
        let _ = tokio::time::timeout(delay.min(deadline - now), wait).await;
        delay = (delay * 2).min(RETRY_MAX);
    }
}

/// Start a rekey of `peer`'s session when its key is due: the side that initiated the key
/// rekeys after the rekey interval (or [`REKEY_AFTER_MESSAGES`] frames), the other side
/// only once a third of the remaining lifetime is gone too, in case the initiator could
/// not.  Rekeys run in the background over IK; the old key keeps working meanwhile.
pub(crate) fn rekey_if_due(inner: &Arc<EngineInner>, peer: &PeerState) {
    let (Some(key), Some(current)) = (peer.remote_static_key(), peer.sending_key()) else {
        return;
    };
    let rekey_after = inner.config.rekey_after;
    let grace = inner.config.key_lifetime().saturating_sub(rekey_after) / 3;
    let due = if current.initiated() {
        current.age() >= rekey_after || current.sent() >= REKEY_AFTER_MESSAGES
    } else {
        current.age() >= rekey_after + grace
    };
    let addr = peer.addr();
    if !due
        || inner.pending.lock().get(&addr).is_some_and(Slot::dialing)
        // A failed attempt is retried after a while, well before the key runs out.
        || !peer.begin_rehandshake(inner.config.handshake_timeout.min(grace))
    {
        return;
    }
    tracing::debug!(target: "zudp::handshake", peer = %addr, age = ?current.age(), "rekeying");
    let weak = Arc::downgrade(inner);
    let how = Initiate::Rekey {
        key,
        rekeys: current.remote_index(),
    };
    tokio::spawn(async move {
        if let Err(e) = initiate(&weak, addr, how).await {
            tracing::debug!(target: "zudp::handshake", peer = %addr, "rekey failed: {e}");
        }
    });
}

fn stopped() -> Error {
    Error::EngineStopped {
        reason: "engine stopped during handshake".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest::proptest! {
        /// Handshake payloads and initiation MACs come from anyone: no bytes panic them.
        #[test]
        fn handshake_payload_parsers_take_any_bytes(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..64),
        ) {
            let _ = Hello::parse(&data);
            if let Some(initiation) = Initiation::parse(&data) {
                proptest::prop_assert_eq!(
                    &initiation.to_bytes()[..],
                    data.get(..Initiation::LEN).unwrap_or_default()
                );
            }
            proptest::prop_assert!(Mac1Key::new(&[7; 32]).open(&data).is_none());
        }
    }

    #[test]
    fn hello_payload_roundtrip() {
        let hello = Hello {
            index: 42,
            caps: Capabilities::from_bits(1),
        };
        assert_eq!(Hello::parse(&hello.to_bytes()), Some(hello));
        assert_eq!(Hello::parse(&[1, 2, 3]), None);
        assert_eq!(
            Hello::parse(&[0, 0, 0, 0, 1]),
            None,
            "index 0 is never used"
        );
    }

    #[test]
    fn initiation_payload_roundtrip() {
        let initiation = Initiation {
            hello: Hello {
                index: 7,
                caps: Capabilities::default(),
            },
            timestamp: 1_234_567_890_123,
            rekeys: 99,
        };
        assert_eq!(Initiation::parse(&initiation.to_bytes()), Some(initiation));
        assert_eq!(Initiation::parse(&initiation.to_bytes()[..10]), None);
    }

    #[test]
    fn initiation_timestamps_always_grow() {
        let mut last = 0;
        for _ in 0..1_000 {
            let ts = initiation_timestamp();
            assert!(ts > last);
            last = ts;
        }
    }

    #[test]
    fn key_comparison() {
        let a = [7u8; 32];
        let mut b = a;
        assert!(keys_equal(&a, &b));
        b[31] ^= 1;
        assert!(!keys_equal(&a, &b));
    }
}
