use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(feature = "security")]
use std::{net::SocketAddr, sync::atomic::AtomicBool};

use tokio::sync::oneshot;

use bytes::{Bytes, BytesMut};
use parking_lot::{Mutex, RwLock};

use crate::cc::CongestionCtrl;
use crate::frame::MAX_NACK_SEQS;
#[cfg(feature = "security")]
use crate::security::SecureChannel;
use crate::{PeerAddr, event::DisconnectReason};

/// A reliable frame as sent: its payload (a slice of the message, not a copy) and what
/// follows it on the wire.
#[derive(Clone, Debug)]
pub(crate) struct SentFrame {
    pub payload: Bytes,
    pub trailer: crate::frame::ReliableTrailer,
}

impl SentFrame {
    /// Bytes of the encoded inner frame.
    pub(crate) fn len(&self) -> usize {
        self.payload.len() + self.trailer.len()
    }

    /// Append the encoded inner frame to `buf`.
    pub(crate) fn put(&self, buf: &mut BytesMut) {
        buf.extend_from_slice(&self.payload);
        self.trailer.put(buf);
    }

    /// The encoded inner frame in a buffer with room to be sealed in place.
    pub(crate) fn plain(&self) -> BytesMut {
        let mut buf = BytesMut::with_capacity(self.len() + crate::frame::DATAGRAM_OVERHEAD);
        self.put(&mut buf);
        buf
    }
}

/// A reliable frame retained for NACK-triggered retransmission.
pub(crate) struct SentPacket {
    pub frame: SentFrame,
    pub sent_at: Instant,
    /// When a NACK last had it sent again.
    pub retransmitted: Option<Instant>,
}

/// Who opened a secure session, and with which Noise pattern.
#[cfg(feature = "security")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    /// The remote did; it re-handshakes if the session is lost.
    ByRemote,
    /// We did, with Noise XX.
    Xx,
    /// We did, with Noise IK to a key we knew.
    Ik,
}

/// Send-side state for one remote peer, shared between the caller and the engine task.
pub struct PeerState {
    /// Current remote address; updated transparently on network migration.
    addr: Arc<RwLock<PeerAddr>>,
    /// Set once the peer is dropped (not merely reset).
    ending: Ending,
    /// Unique per `PeerState`; receive state tagged with another generation is stale.
    pub generation: u64,
    /// Engine instance id the remote puts in its Pings and Pongs.  A different id from the
    /// same address means the remote process restarted.
    their_session_id: Mutex<Option<u64>>,
    /// Per-stream sequence counters; each stream starts at 1 and advances independently.
    next_seqs: Mutex<HashMap<u16, u64>>,
    /// Per-stream send buffers for NACK-triggered retransmission.
    pub sent: Mutex<HashMap<u16, BTreeMap<u64, SentPacket>>>,
    /// When we last sent to / heard from the peer; written on every datagram, so a
    /// [`Stamp`] rather than a lock.
    last_sent: Stamp,
    last_seen: Stamp,
    /// RTT-based congestion controller; updated on every Pong.
    pub cc: Mutex<CongestionCtrl>,
    /// Path MTU discovered by PLPMTUD; 0 = discovery not yet complete, use config default.
    effective_mtu: AtomicU32,
    /// Pending MTU probe acks: maps `probe_id → oneshot sender` woken by the engine on `MtuAck`.
    pub probe_acks: Mutex<HashMap<u16, oneshot::Sender<()>>>,
    /// Transport keys of the session; a completed handshake installs fresh ones so
    /// reconnecting peers never silently reuse stale keys.
    #[cfg(feature = "security")]
    pub keys: RwLock<Keys>,
    /// The remote peer's X25519 static public key from the handshake that set `channel`.
    #[cfg(feature = "security")]
    remote_static_key: RwLock<Option<[u8; 32]>>,
    /// Set once an authenticated frame arrived on the current channel.
    #[cfg(feature = "security")]
    confirmed: AtomicBool,
    /// Woken (`notify_waiters`) when `confirmed` becomes true.
    #[cfg(feature = "security")]
    pub confirmed_notify: tokio::sync::Notify,
    /// Our msg3, resent until the responder confirms it has the session too.
    #[cfg(feature = "security")]
    finish_wire: Mutex<Option<Bytes>>,
    /// Who opened this session and how; the initiator re-handshakes when it is lost.
    #[cfg(feature = "security")]
    opened: Mutex<Opened>,
    /// When a re-handshake for this session was last started.
    #[cfg(feature = "security")]
    rehandshake_started: Mutex<Option<Instant>>,
    /// For a relayed peer: the punched direct address now carrying its traffic, and when
    /// an authenticated frame last arrived there.  `None` while traffic goes via the relay.
    #[cfg(feature = "security")]
    direct: Mutex<Option<(SocketAddr, Instant)>>,
    /// For a relayed peer: when we last asked the relay for an introduction.
    #[cfg(feature = "security")]
    last_intro: Mutex<Option<Instant>>,
    /// For a relayed peer: an introduction we asked for and have not received yet.
    #[cfg(feature = "security")]
    intro_open: Mutex<Option<Instant>>,
    /// For a relayed peer: a punch campaign is running.
    #[cfg(feature = "security")]
    punching: AtomicBool,
    /// For a relayed peer: outstanding path challenges per candidate address.
    #[cfg(feature = "security")]
    challenges: Mutex<HashMap<SocketAddr, Challenge>>,
    /// Total bytes received from this peer (payload bytes, not wire bytes).
    pub rx_bytes: AtomicU64,
    /// Total bytes sent to this peer (payload bytes, not wire bytes).
    pub tx_bytes: AtomicU64,
    /// Number of frames retransmitted due to NACKs from this peer.
    pub retransmit_count: AtomicU64,
    /// Streams with a tail-loss probe task running (see `engine::arm_tail_probe`).
    pub tail_probe_armed: Mutex<HashSet<u16>>,
    /// Streams this session has receive state for (written by the engine task only).
    recv_streams: AtomicUsize,
    /// Received payload bytes held for this session: out of order, waiting for the
    /// application, or part of an incomplete message (written by the engine task only).
    recv_held: AtomicUsize,
    /// Timestamp of the IK initiation that opened or last rekeyed this session; 0 for none.
    #[cfg(feature = "security")]
    ik_timestamp: AtomicU64,
    /// Whether `PeerEvent::Connected` (or `Reset`) was emitted for this state.
    announced: std::sync::atomic::AtomicBool,
}

/// Why a peer's sessions ended, once they did; shared by every state of one peer for as
/// long as it is reset rather than dropped.
pub(crate) type Ending = Arc<tokio::sync::watch::Sender<Option<DisconnectReason>>>;

/// What a [`ZudpConn`](crate::ZudpConn) follows of its peer: the address it is at now, and
/// the end of its session.  Unlike the event broadcast, the end can never be missed.
pub(crate) struct Live {
    pub addr: Arc<RwLock<PeerAddr>>,
    pub ended: tokio::sync::watch::Receiver<Option<DisconnectReason>>,
}

impl PeerState {
    #[must_use]
    pub fn new(addr: PeerAddr) -> Self {
        Self::continuing(
            Arc::new(RwLock::new(addr)),
            Arc::new(tokio::sync::watch::Sender::new(None)),
        )
    }

    /// A fresh session state that keeps tracking the same live address and end, so a
    /// [`ZudpConn`](crate::ZudpConn) survives its peer being reset.
    #[must_use]
    pub fn replacing(old: &PeerState) -> Self {
        Self::continuing(old.addr.clone(), old.ending.clone())
    }

    fn continuing(addr: Arc<RwLock<PeerAddr>>, ending: Ending) -> Self {
        Self {
            addr,
            ending,
            generation: random_u64(),
            their_session_id: Mutex::new(None),
            next_seqs: Mutex::new(HashMap::new()),
            sent: Mutex::new(HashMap::new()),
            last_sent: Stamp::now(),
            last_seen: Stamp::now(),
            cc: Mutex::new(CongestionCtrl::new()),
            effective_mtu: AtomicU32::new(0),
            probe_acks: Mutex::new(HashMap::new()),
            #[cfg(feature = "security")]
            keys: RwLock::new(Keys::default()),
            #[cfg(feature = "security")]
            remote_static_key: RwLock::new(None),
            #[cfg(feature = "security")]
            confirmed: AtomicBool::new(false),
            #[cfg(feature = "security")]
            confirmed_notify: tokio::sync::Notify::new(),
            #[cfg(feature = "security")]
            finish_wire: Mutex::new(None),
            #[cfg(feature = "security")]
            opened: Mutex::new(Opened::ByRemote),
            #[cfg(feature = "security")]
            rehandshake_started: Mutex::new(None),
            #[cfg(feature = "security")]
            direct: Mutex::new(None),
            #[cfg(feature = "security")]
            last_intro: Mutex::new(None),
            #[cfg(feature = "security")]
            intro_open: Mutex::new(None),
            #[cfg(feature = "security")]
            punching: AtomicBool::new(false),
            #[cfg(feature = "security")]
            challenges: Mutex::new(HashMap::new()),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            retransmit_count: AtomicU64::new(0),
            tail_probe_armed: Mutex::new(HashSet::new()),
            recv_streams: AtomicUsize::new(0),
            recv_held: AtomicUsize::new(0),
            #[cfg(feature = "security")]
            ik_timestamp: AtomicU64::new(0),
            announced: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Current remote address.
    pub fn addr(&self) -> PeerAddr {
        *self.addr.read()
    }

    /// The live address and end of this peer, for a [`ZudpConn`](crate::ZudpConn).
    pub(crate) fn live(&self) -> Live {
        Live {
            addr: self.addr.clone(),
            ended: self.ending.subscribe(),
        }
    }

    /// The peer is gone, for `reason`.
    pub fn end(&self, reason: DisconnectReason) {
        self.ending.send_replace(Some(reason));
    }

    /// Update the stored address after the remote migrates to a new network.
    pub fn migrate_to(&self, new_addr: PeerAddr) {
        *self.addr.write() = new_addr;
    }

    #[must_use]
    pub fn their_session_id(&self) -> Option<u64> {
        *self.their_session_id.lock()
    }

    pub fn set_their_session_id(&self, id: u64) {
        *self.their_session_id.lock() = Some(id);
    }

    /// Allocate the next sequence number for `stream_id`.  Each stream starts at 1.
    pub fn alloc_seq(&self, stream_id: u16) -> u64 {
        self.alloc_seqs(stream_id, 1)
    }

    /// Allocate `count` consecutive sequence numbers for `stream_id`; returns the first.
    pub fn alloc_seqs(&self, stream_id: u16, count: u64) -> u64 {
        let mut map = self.next_seqs.lock();
        let counter = map.entry(stream_id).or_insert(1);
        let seq = *counter;
        *counter += count;
        seq
    }

    pub(crate) fn record_sent(
        &self,
        stream_id: u16,
        seq: u64,
        frame: SentFrame,
        max_frames: usize,
    ) {
        self.record_sent_many(stream_id, [(seq, frame)], max_frames);
    }

    /// [`record_sent`](Self::record_sent) for frames sent together, under one lock.
    pub(crate) fn record_sent_many(
        &self,
        stream_id: u16,
        frames: impl IntoIterator<Item = (u64, SentFrame)>,
        max_frames: usize,
    ) {
        let sent_at = Instant::now();
        let mut bytes = 0;
        let mut map = self.sent.lock();
        let stream_buf = map.entry(stream_id).or_default();
        for (seq, frame) in frames {
            if stream_buf.len() >= max_frames
                && let Some((evicted_seq, _)) = stream_buf.pop_first()
            {
                tracing::warn!(
                    target: "zudp::peer",
                    stream_id,
                    evicted_seq,
                    cap = max_frames,
                    "sent buffer full — evicting oldest frame (NACK for it will not retransmit)"
                );
            }
            bytes += frame.len() as u64;
            stream_buf.insert(
                seq,
                SentPacket {
                    frame,
                    sent_at,
                    retransmitted: None,
                },
            );
        }
        drop(map);
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.last_sent.touch();
    }

    /// The buffered frames of `stream_id` a NACK for `seqs` asks for, each at most once per
    /// `interval`: a receiver repeats a NACK for every frame that arrives after a gap, and
    /// a duplicated or repeated NACK must not multiply what is sent.
    pub fn frames_for_retransmit(
        &self,
        stream_id: u16,
        seqs: &[u64],
        interval: Duration,
    ) -> Vec<(u64, SentFrame)> {
        let mut map = self.sent.lock();
        let Some(stream_buf) = map.get_mut(&stream_id) else {
            return vec![];
        };
        let now = Instant::now();
        let frames: Vec<(u64, SentFrame)> = seqs
            .iter()
            .filter_map(|seq| {
                let packet = stream_buf.get_mut(seq)?;
                if packet
                    .retransmitted
                    .is_some_and(|at| now.duration_since(at) < interval)
                {
                    return None;
                }
                packet.retransmitted = Some(now);
                Some((*seq, packet.frame.clone()))
            })
            .collect();
        self.retransmit_count
            .fetch_add(frames.len() as u64, Ordering::Relaxed);
        frames
    }

    /// The most recently sent frame still buffered on `stream_id`: `(seq, plain_frame, sent_at)`.
    pub(crate) fn newest_sent(&self, stream_id: u16) -> Option<(u64, SentFrame, Instant)> {
        let map = self.sent.lock();
        let (seq, packet) = map.get(&stream_id)?.last_key_value()?;
        Some((*seq, packet.frame.clone(), packet.sent_at))
    }

    pub fn prune_sent(&self, max_age: Duration) {
        if let Some(cutoff) = Instant::now().checked_sub(max_age) {
            let mut map = self.sent.lock();
            for stream_buf in map.values_mut() {
                stream_buf.retain(|_, p| p.sent_at > cutoff);
            }
        }
    }

    /// Count one more stream with receive state; `false` when `max` are counted already.
    pub fn admit_stream(&self, max: usize) -> bool {
        let streams = self.recv_streams.load(Ordering::Relaxed);
        if streams >= max {
            return false;
        }
        self.recv_streams.store(streams + 1, Ordering::Relaxed);
        true
    }

    /// Received payload bytes held for this session.
    #[must_use]
    pub fn recv_held(&self) -> usize {
        self.recv_held.load(Ordering::Relaxed)
    }

    /// A stream's held bytes went from `before` to `after`.
    pub fn track_recv_held(&self, before: usize, after: usize) {
        if before != after {
            let held = self.recv_held.load(Ordering::Relaxed);
            self.recv_held
                .store((held + after).saturating_sub(before), Ordering::Relaxed);
        }
    }

    #[cfg(feature = "security")]
    pub fn mark_seen(&self) {
        self.last_seen.touch();
    }

    /// [`mark_seen`](Self::mark_seen) with a clock reading taken once for a batch.
    pub fn mark_seen_at(&self, now: Instant) {
        self.last_seen.touch_at(now);
    }

    pub fn mark_sent(&self) {
        self.last_sent.touch();
    }

    pub fn since_sent(&self) -> Duration {
        self.last_sent.elapsed()
    }

    pub fn since_seen(&self) -> Duration {
        self.last_seen.elapsed()
    }

    /// Microseconds since the process epoch when the peer was last heard from, for
    /// ordering peers by recency.
    pub fn seen_at(&self) -> u64 {
        self.last_seen.0.load(Ordering::Relaxed)
    }

    /// `true` the first time it is called: the caller emits `PeerEvent::Connected`.
    pub fn announce(&self) -> bool {
        !self.announced.swap(true, Ordering::AcqRel)
    }

    /// Effective path MTU discovered by PLPMTUD; falls back to `default` until discovery completes.
    pub fn effective_mtu_or(&self, default: usize) -> usize {
        match self.effective_mtu.load(Ordering::Relaxed) {
            0 => default,
            v => v as usize,
        }
    }

    pub fn set_effective_mtu(&self, mtu: usize) {
        self.effective_mtu
            .store(u32::try_from(mtu).unwrap_or(u32::MAX), Ordering::Relaxed);
    }

    /// The remote peer's X25519 static public key, extracted from the Noise handshake.
    ///
    /// Returns `None` until the handshake completes.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn remote_static_key(&self) -> Option<[u8; 32]> {
        *self.remote_static_key.read()
    }

    /// Timestamp of the IK initiation that opened or last rekeyed this session.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn ik_timestamp(&self) -> Option<u64> {
        Some(self.ik_timestamp.load(Ordering::Relaxed)).filter(|&ts| ts != 0)
    }

    /// Remember the timestamp of an IK initiation this session accepted.
    #[cfg(feature = "security")]
    pub fn set_ik_timestamp(&self, timestamp: u64) {
        self.ik_timestamp.fetch_max(timestamp, Ordering::Relaxed);
    }

    /// Install a freshly negotiated channel.
    #[cfg(feature = "security")]
    pub fn set_channel(
        &self,
        channel: Arc<SecureChannel>,
        remote_static: Option<[u8; 32]>,
        finish_wire: Option<Bytes>,
        opened: Opened,
    ) {
        *self.opened.lock() = opened;
        *self.keys.write() = Keys {
            current: Some(channel),
            ..Keys::default()
        };
        *self.remote_static_key.write() = remote_static;
        *self.finish_wire.lock() = finish_wire;
        self.confirmed.store(false, Ordering::Release);
    }

    /// Every session index of ours that names this peer.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn local_indices(&self) -> Vec<u32> {
        self.keys.read().all().map(|c| c.local_index()).collect()
    }

    /// `true` when `index` is the remote's index of a key we send or recently sent with.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn uses_remote_index(&self, index: u32) -> bool {
        let keys = self.keys.read();
        [&keys.current, &keys.previous]
            .into_iter()
            .flatten()
            .any(|c| c.remote_index() == index)
    }

    /// The key frames to this peer are sealed with.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn sending_key(&self) -> Option<Arc<SecureChannel>> {
        self.keys.read().current.clone()
    }

    #[cfg(feature = "security")]
    #[must_use]
    pub fn is_initiator(&self) -> bool {
        *self.opened.lock() != Opened::ByRemote
    }

    /// `true` when we opened this session with Noise IK, knowing the remote's key.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn opened_with_ik(&self) -> bool {
        *self.opened.lock() == Opened::Ik
    }

    /// Claim the right to start a re-handshake; `false` if one started within `cooldown`.
    #[cfg(feature = "security")]
    pub fn begin_rehandshake(&self, cooldown: Duration) -> bool {
        let mut started = self.rehandshake_started.lock();
        if started.is_some_and(|t| t.elapsed() < cooldown) {
            return false;
        }
        *started = Some(Instant::now());
        true
    }

    /// The punched direct address of a relayed peer, if its traffic currently goes there.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn direct_path(&self) -> Option<SocketAddr> {
        self.direct.lock().map(|(addr, _)| addr)
    }

    /// Record an authenticated frame from the relayed peer at `addr`, which arrived
    /// outside the relay.  Returns the previous direct address when the path changed.
    #[cfg(feature = "security")]
    pub fn touch_direct(&self, addr: SocketAddr, may_switch: bool) -> Option<Option<SocketAddr>> {
        let mut direct = self.direct.lock();
        match *direct {
            Some((current, ref mut seen)) if current == addr => {
                *seen = Instant::now();
                None
            }
            previous if may_switch => {
                *direct = Some((addr, Instant::now()));
                Some(previous.map(|(old, _)| old))
            }
            _ => None,
        }
    }

    /// Drop the direct path if nothing authenticated arrived on it for `timeout`.
    /// Returns the address given up.
    #[cfg(feature = "security")]
    pub fn expire_direct(&self, timeout: Duration) -> Option<SocketAddr> {
        let mut direct = self.direct.lock();
        let (addr, seen) = (*direct)?;
        if seen.elapsed() < timeout {
            return None;
        }
        *direct = None;
        Some(addr)
    }

    /// Claim the right to ask the relay for an introduction; `false` if one was asked for
    /// within `cooldown` (pass zero to ask regardless).
    #[cfg(feature = "security")]
    pub fn begin_intro(&self, cooldown: Duration) -> bool {
        let mut last = self.last_intro.lock();
        if last.is_some_and(|t| t.elapsed() < cooldown) {
            return false;
        }
        let now = Instant::now();
        *last = Some(now);
        *self.intro_open.lock() = Some(now);
        true
    }

    /// Consume the introduction we asked for; `false` when none was asked for within
    /// `window` — an unsolicited introduction is ignored.
    #[cfg(feature = "security")]
    pub fn take_intro(&self, window: Duration) -> bool {
        self.intro_open
            .lock()
            .take()
            .is_some_and(|asked| asked.elapsed() < window)
    }

    /// Claim the single punch campaign of this peer; `false` while one is running.
    #[cfg(feature = "security")]
    pub fn begin_punch(&self) -> bool {
        !self.punching.swap(true, Ordering::AcqRel)
    }

    #[cfg(feature = "security")]
    pub fn end_punch(&self) {
        self.punching.store(false, Ordering::Release);
    }

    /// The challenge token to (re)send to the candidate address `addr`, or `None` when it
    /// went there less than `retry` ago.  A token stays the same for `lifetime`, so an
    /// answer that takes longer than `retry` (a long path) still matches; each candidate has
    /// its own challenge, so one address cannot overwrite another's.  At most
    /// [`MAX_PATH_CANDIDATES`] candidates are tracked; more are ignored until one expires.
    #[cfg(feature = "security")]
    pub fn begin_challenge(
        &self,
        addr: SocketAddr,
        retry: Duration,
        lifetime: Duration,
    ) -> Option<u64> {
        let mut challenges = self.challenges.lock();
        challenges.retain(|_, c| c.issued.elapsed() < lifetime);
        if let Some(c) = challenges.get_mut(&addr) {
            if c.sent.elapsed() < retry {
                return None;
            }
            c.sent = Instant::now();
            return Some(c.token);
        }
        if challenges.len() >= MAX_PATH_CANDIDATES {
            return None;
        }
        let now = Instant::now();
        let token = random_u64();
        challenges.insert(
            addr,
            Challenge {
                token,
                issued: now,
                sent: now,
            },
        );
        Some(token)
    }

    /// `true` (and every challenge is settled) when `token` answers the challenge sent to
    /// `addr`.
    #[cfg(feature = "security")]
    pub fn answer_challenge(&self, addr: SocketAddr, token: u64) -> bool {
        let mut challenges = self.challenges.lock();
        if challenges.get(&addr).is_some_and(|c| c.token == token) {
            challenges.clear();
            return true;
        }
        false
    }

    /// `true` once a Noise session is installed for this peer.
    #[must_use]
    #[cfg_attr(not(feature = "security"), allow(clippy::unused_self))]
    pub fn has_channel(&self) -> bool {
        #[cfg(feature = "security")]
        {
            self.keys.read().current.is_some()
        }
        #[cfg(not(feature = "security"))]
        {
            false
        }
    }

    /// Record that the remote proved it holds the current session.
    #[cfg(feature = "security")]
    pub fn mark_confirmed(&self) {
        // A plain load first: on every authenticated frame this is already true, and a
        // load leaves the cache line shared with the sending threads.
        if !self.confirmed.load(Ordering::Acquire) && !self.confirmed.swap(true, Ordering::AcqRel) {
            self.confirmed_notify.notify_waiters();
        }
    }

    #[cfg(feature = "security")]
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.confirmed.load(Ordering::Acquire)
    }

    #[cfg(feature = "security")]
    #[must_use]
    pub fn finish_wire(&self) -> Option<Bytes> {
        self.finish_wire.lock().clone()
    }

    #[cfg(feature = "security")]
    pub fn clear_finish_wire(&self) {
        self.finish_wire.lock().take();
    }
}

/// A moment as microseconds since the process epoch, readable and writable without a lock.
struct Stamp(AtomicU64);

impl Stamp {
    fn epoch() -> Instant {
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        *EPOCH.get_or_init(Instant::now)
    }

    fn micros_now() -> u64 {
        u64::try_from(Self::epoch().elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn now() -> Self {
        Self(AtomicU64::new(Self::micros_now()))
    }

    fn touch(&self) {
        self.0.store(Self::micros_now(), Ordering::Relaxed);
    }

    fn touch_at(&self, now: Instant) {
        let micros = now.saturating_duration_since(Self::epoch()).as_micros();
        self.0
            .store(u64::try_from(micros).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn elapsed(&self) -> Duration {
        Duration::from_micros(Self::micros_now().saturating_sub(self.0.load(Ordering::Relaxed)))
    }
}

/// The transport keys of one peer's session.
#[cfg(feature = "security")]
#[derive(Default)]
pub struct Keys {
    /// What frames to the peer are sealed with.
    pub current: Option<Arc<SecureChannel>>,
    /// The key `current` replaced, still accepted for frames that were in flight.
    pub previous: Option<Arc<SecureChannel>>,
    /// A key the peer negotiated that we do not send with until the peer used it.
    pub next: Option<Arc<SecureChannel>>,
}

#[cfg(feature = "security")]
impl Keys {
    pub fn all(&self) -> impl Iterator<Item = &Arc<SecureChannel>> {
        [&self.current, &self.previous, &self.next]
            .into_iter()
            .flatten()
    }

    /// We rekeyed and the peer holds the new key: send with it at once, keep accepting the
    /// old one for frames in flight.  Returns the keys that are gone.
    pub fn rotate(&mut self, new: Arc<SecureChannel>) -> Vec<Arc<SecureChannel>> {
        let retired = [self.previous.take(), self.next.take()];
        self.previous = self.current.replace(new);
        retired.into_iter().flatten().collect()
    }

    /// The peer rekeyed: accept the new key, but keep sending with the current one until a
    /// frame under the new key proves the peer has it.  Returns a staged key it replaces.
    pub fn stage(&mut self, new: Arc<SecureChannel>) -> Option<Arc<SecureChannel>> {
        self.next.replace(new)
    }

    /// A frame arrived under `channel`: when that is the staged key, it becomes the one we
    /// send with.  Returns the key that is gone.
    pub fn promote_if_next(&mut self, channel: &Arc<SecureChannel>) -> Option<Arc<SecureChannel>> {
        if !self.next.as_ref().is_some_and(|n| Arc::ptr_eq(n, channel)) {
            return None;
        }
        let retired = self.previous.take();
        self.previous = self.current.take();
        self.current = self.next.take();
        retired
    }

    /// Drop the previous and staged keys once they are past their lifetime.
    pub fn retire_expired(&mut self) -> Vec<Arc<SecureChannel>> {
        let mut retired = Vec::new();
        for slot in [&mut self.previous, &mut self.next] {
            if slot.as_ref().is_some_and(|c| c.expired()) {
                retired.extend(slot.take());
            }
        }
        retired
    }
}

/// Candidate direct addresses of one relayed peer validated at the same time.
#[cfg(feature = "security")]
pub const MAX_PATH_CANDIDATES: usize = 4;

/// An outstanding path challenge to one candidate address.
#[cfg(feature = "security")]
struct Challenge {
    token: u64,
    /// When the token was made; it is honoured for the challenge lifetime from here.
    issued: Instant,
    /// When it was last sent.
    sent: Instant,
}

/// A random `u64` from the operating system's cryptographic generator: session ids,
/// session indexes, path challenge tokens and probe ids must not be predictable.
///
/// # Panics
/// Only when the operating system has no random generator, which no supported platform
/// lacks.
#[must_use]
pub fn random_u64() -> u64 {
    getrandom::u64().expect("invariant: the OS random generator is available")
}

/// An in-order payload element delivered by [`RecvState::ingest`].
#[derive(Debug)]
pub enum Inbound {
    /// A complete reliable message payload.
    Data(Bytes),
    /// One slice of a fragmented reliable message.
    Fragment {
        msg_id: u32,
        frag_idx: u16,
        frag_total: u16,
        data: Bytes,
    },
}

impl Inbound {
    /// Payload bytes it carries.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Data(data) | Self::Fragment { data, .. } => data.len(),
        }
    }

    /// The same payload in an allocation of its own.
    #[must_use]
    fn detached(self) -> Self {
        match self {
            Self::Data(data) => Self::Data(Bytes::copy_from_slice(&data)),
            Self::Fragment {
                msg_id,
                frag_idx,
                frag_total,
                data,
            } => Self::Fragment {
                msg_id,
                frag_idx,
                frag_total,
                data: Bytes::copy_from_slice(&data),
            },
        }
    }
}

/// Per-(peer, stream) receive state, owned exclusively by the engine task.
///
/// Frames are buffered by sequence number and handed out in order through
/// [`pop_ready`](Self::pop_ready), so a frame is only consumed once the caller has
/// room to deliver it.
pub struct RecvState {
    expected_seq: u64,
    buf: BTreeMap<u64, Inbound>,
    /// Payload bytes in `buf`.
    held: usize,
    /// Frames at or beyond `expected_seq + window` are dropped: they cannot be requested back
    /// into place anyway, and accepting them would let one forged sequence number make the
    /// receiver track an unbounded gap.
    window: u64,
    /// When a sequence gap was first detected.  Used by [`prune_gap`](Self::prune_gap)
    /// to skip a hole the sender can no longer retransmit.
    gap_since: Option<Instant>,
}

impl RecvState {
    #[must_use]
    pub fn new(window: usize) -> Self {
        Self {
            expected_seq: 1,
            buf: BTreeMap::new(),
            held: 0,
            window: u64::try_from(window).unwrap_or(u64::MAX).max(1),
            gap_since: None,
        }
    }

    /// Buffer a reliable payload received at `seq`.
    ///
    /// Returns the sequence numbers still missing before `seq` (at most
    /// [`MAX_NACK_SEQS`]); already-buffered ones are not asked for again.  With
    /// `allow_reorder == false` only the next in-order frame is accepted.
    pub fn ingest(&mut self, seq: u64, payload: Inbound, allow_reorder: bool) -> Vec<u64> {
        if seq < self.expected_seq
            || seq - self.expected_seq >= self.window
            || (seq != self.expected_seq && !allow_reorder)
            || self.buf.contains_key(&seq)
        {
            return vec![];
        }
        let nack_seqs = (self.expected_seq..seq)
            .filter(|missing| !self.buf.contains_key(missing))
            .take(MAX_NACK_SEQS)
            .collect();
        // A frame that waits for others gets a copy of its own: a slice would pin the whole
        // receive buffer it arrived in for as long as the gap lasts.
        let payload = if seq == self.expected_seq {
            payload
        } else {
            payload.detached()
        };
        self.held += payload.len();
        self.buf.insert(seq, payload);
        self.refresh_gap();
        nack_seqs
    }

    /// `true` when the next in-order payload is buffered.
    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.buf.contains_key(&self.expected_seq)
    }

    /// Take the next in-order payload, if it has arrived.
    pub fn pop_ready(&mut self) -> Option<Inbound> {
        let next = self.buf.remove(&self.expected_seq)?;
        self.held -= next.len();
        self.expected_seq += 1;
        self.refresh_gap();
        Some(next)
    }

    fn refresh_gap(&mut self) {
        if self.buf.is_empty() || self.has_ready() {
            self.gap_since = None;
        } else if self.gap_since.is_none() {
            self.gap_since = Some(Instant::now());
        }
    }

    /// Payload bytes buffered.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held
    }

    /// Skip a gap that has been unresolved for longer than `max_age`.
    ///
    /// Called periodically by the engine background task.  Returns `true` when a skip
    /// occurred so the caller can emit a warning.  Only the missing sequence numbers are
    /// skipped; everything buffered after the hole is still delivered.
    pub fn prune_gap(&mut self, max_age: Duration) -> bool {
        let Some(since) = self.gap_since else {
            return false;
        };
        if since.elapsed() < max_age {
            return false;
        }
        if let Some((&first, _)) = self.buf.first_key_value() {
            self.expected_seq = first;
        }
        self.gap_since = None;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data() -> Inbound {
        Inbound::Data(Bytes::from_static(b"x"))
    }

    fn drain(recv: &mut RecvState) -> usize {
        std::iter::from_fn(|| recv.pop_ready()).count()
    }

    #[cfg(feature = "security")]
    #[test]
    fn path_challenges_survive_slow_answers_and_other_candidates() {
        let peer = PeerState::new(PeerAddr::Direct("127.0.0.1:1".parse().unwrap()));
        let (x, y): (SocketAddr, SocketAddr) = (
            "192.0.2.1:1".parse().unwrap(),
            "192.0.2.2:1".parse().unwrap(),
        );
        let retry = Duration::from_millis(10);
        let life = Duration::from_secs(5);
        let token = peer.begin_challenge(x, retry, life).unwrap();
        assert_eq!(
            peer.begin_challenge(x, retry, life),
            None,
            "resent too soon"
        );
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            peer.begin_challenge(x, retry, life),
            Some(token),
            "token rotated"
        );
        assert!(peer.begin_challenge(y, retry, life).is_some());
        assert!(
            peer.answer_challenge(x, token),
            "another candidate clobbered x"
        );
        for port in 0..10u16 {
            let candidate = SocketAddr::new(x.ip(), 1000 + port);
            let _ = peer.begin_challenge(candidate, retry, life);
        }
        assert!(peer.challenges.lock().len() <= MAX_PATH_CANDIDATES);
    }

    #[test]
    fn nack_skips_seqs_already_buffered() {
        let mut recv = RecvState::new(1024);
        assert_eq!(recv.ingest(3, data(), true), vec![1, 2]);
        assert_eq!(recv.ingest(5, data(), true), vec![1, 2, 4], "3 is buffered");
        assert!(recv.ingest(1, data(), true).is_empty());
        assert_eq!(
            drain(&mut recv),
            1,
            "2 still missing, so only 1 is delivered"
        );
    }

    #[test]
    fn huge_sequence_number_is_dropped_without_allocating() {
        let mut recv = RecvState::new(1024);
        assert!(recv.ingest(u64::MAX - 1, data(), true).is_empty());
        assert!(recv.ingest(1 << 40, data(), true).is_empty());
        assert!(recv.buf.is_empty());
        assert!(recv.ingest(1, data(), true).is_empty());
        assert_eq!(drain(&mut recv), 1);
    }

    #[test]
    fn nack_list_is_capped() {
        let mut recv = RecvState::new(4096);
        assert_eq!(recv.ingest(4000, data(), true).len(), MAX_NACK_SEQS);
    }

    #[test]
    fn undelivered_frames_stay_buffered() {
        let mut recv = RecvState::new(1024);
        recv.ingest(1, data(), true);
        recv.ingest(2, data(), true);
        assert!(recv.has_ready());
        assert!(
            recv.ingest(1, data(), true).is_empty(),
            "duplicate of a buffered frame"
        );
        assert_eq!(drain(&mut recv), 2);
        assert!(!recv.has_ready());
    }

    #[test]
    fn in_order_only_rejects_out_of_order() {
        let mut recv = RecvState::new(1024);
        assert!(recv.ingest(2, data(), false).is_empty());
        assert!(!recv.has_ready());
        recv.ingest(1, data(), false);
        assert_eq!(drain(&mut recv), 1);
    }

    #[test]
    fn gap_timeout_keeps_frames_after_the_hole() {
        let mut recv = RecvState::new(1024);
        recv.ingest(3, data(), true);
        recv.ingest(4, data(), true);
        assert!(recv.prune_gap(Duration::ZERO));
        assert_eq!(drain(&mut recv), 2);
    }
}
