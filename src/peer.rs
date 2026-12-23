use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(feature = "security")]
use std::net::SocketAddr;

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

/// A reliable frame kept until the receiver acknowledges it.
pub(crate) struct SentPacket {
    pub frame: SentFrame,
    /// When it was queued for its first transmission.
    pub sent_at: Instant,
    /// When a NACK or the retransmission timer last had it sent again.
    pub retransmitted: Option<Instant>,
    /// How long after its first transmission it was first sent again.  A frame is NACKed
    /// a round trip after it left at the earliest, so this is a round trip measured
    /// before any acknowledgement could measure one: it spaces later retransmissions of
    /// the frame when the estimate is stale.
    pub first_resend: Duration,
}

impl SentPacket {
    /// Mark it as sent again now.
    fn resend(&mut self, now: Instant) {
        if self.retransmitted.is_none() {
            self.first_resend = now.saturating_duration_since(self.sent_at);
        }
        self.retransmitted = Some(now);
    }
}

/// Window assumed until the receiver's first acknowledgement: every receiver takes at
/// least this many frames past the next one it expects.
pub(crate) const INITIAL_WINDOW: u64 = 1_024;

/// Send side of one reliable stream.
struct StreamTx {
    /// Next sequence number to hand out; streams start at 1.
    next_seq: u64,
    /// Every frame below this was acknowledged.
    acked: u64,
    /// Frames the receiver takes from `acked` on.
    window: u64,
    /// Frames sent and not yet acknowledged, and acknowledged ones not released yet: those
    /// below `acked` are released by the sender or the retransmission timer (see
    /// [`take_acked`](Self::take_acked)), never by the receive loop that reads the `Ack`.
    frames: BTreeMap<u64, SentPacket>,
    /// A retransmission timer task exists for this stream.
    probing: bool,
    /// That task waits for frames to be sent (nothing is unacknowledged).
    parked: bool,
    /// Wakes that task when frames are sent while it is parked, or when the state retires;
    /// one per stream, so a send never wakes the timers of every other stream.
    wake: Arc<tokio::sync::Notify>,
    /// Wakes senders waiting for room on this stream when an acknowledgement arrives, or
    /// when the state retires; one per stream, so acknowledgements on one stream never wake
    /// the senders of every other.
    room: Arc<tokio::sync::Notify>,
    /// When a frame was last sent or acknowledged.
    last_activity: Instant,
    /// Retransmission timeouts in a row without an acknowledgement.
    backoff: u32,
}

impl StreamTx {
    fn new(now: Instant) -> Self {
        Self {
            next_seq: 1,
            acked: 1,
            window: INITIAL_WINDOW,
            frames: BTreeMap::new(),
            probing: false,
            parked: false,
            wake: Arc::new(tokio::sync::Notify::new()),
            room: Arc::new(tokio::sync::Notify::new()),
            last_activity: now,
            backoff: 0,
        }
    }

    /// Take the acknowledged frames out, for the caller to drop once the lock is released.
    fn take_acked(&mut self) -> BTreeMap<u64, SentPacket> {
        if self
            .frames
            .first_key_value()
            .is_none_or(|(&seq, _)| seq >= self.acked)
        {
            return BTreeMap::new();
        }
        let kept = self.frames.split_off(&self.acked);
        std::mem::replace(&mut self.frames, kept)
    }

    /// Take out at most `limit` acknowledged frames, oldest first.  A sender releases a
    /// few per frame it queues: freeing message buffers one by one as new ones are made
    /// lets the allocator reuse them, where freeing a whole window at once (as an `Ack`
    /// covers it) costs several times more and stalls whoever does it.
    fn take_some_acked(&mut self, limit: usize) -> Vec<SentPacket> {
        let mut out = Vec::new();
        while out.len() < limit
            && let Some(entry) = self.frames.first_entry()
            && *entry.key() < self.acked
        {
            out.push(entry.remove());
        }
        out
    }

    /// Frames that may be queued now with at most `cap` unacknowledged.
    fn room(&self, cap: usize) -> u64 {
        let cap = u64::try_from(cap).unwrap_or(u64::MAX).max(1);
        let limit = self.acked.saturating_add(self.window.min(cap));
        limit.saturating_sub(self.next_seq)
    }
}

/// Frames handed out by [`PeerState::queue`].
pub(crate) struct Queued {
    /// Sequence numbers and frames, in order; all recorded for retransmission.
    pub frames: Vec<(u64, SentFrame)>,
    /// The stream's retransmission timer is not running: the caller starts it.
    pub arm_probe: bool,
}

/// See [`PeerState::probe`].
pub(crate) enum Probe {
    Idle,
    Wait(Duration),
    Resend(Vec<(u64, SentFrame)>),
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
    /// Send side of each reliable stream: sequence counter, unacknowledged frames and
    /// the receiver's window.
    tx: Mutex<HashMap<u16, StreamTx>>,
    /// Set once this state no longer carries its session.
    retired: AtomicBool,
    /// When we last sent to / heard from the peer; written on every datagram, so a
    /// [`Stamp`] rather than a lock.
    last_sent: Stamp,
    /// Pings sent to find out whether the path still works, and when the last one left.
    probes: Mutex<(u32, Instant)>,
    /// The extra flows its datagrams take while there are many.
    #[cfg(feature = "security")]
    pub lanes: crate::lanes::PeerLanes,
    #[cfg(feature = "security")]
    pub queue: crate::queue::PeerQueue,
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
    /// For a relayed peer: a campaign probing addresses the application named is running.
    #[cfg(feature = "security")]
    probing: AtomicBool,
    /// For a relayed peer: a punch campaign is running.
    #[cfg(feature = "security")]
    punching: AtomicBool,
    /// For a relayed peer: outstanding path challenges per candidate address.
    #[cfg(feature = "security")]
    challenges: Mutex<HashMap<SocketAddr, Challenge>>,
    /// Smoothed round trip measured by acknowledgements, in microseconds; 0 until the
    /// first sample (written under the `tx` lock).  Pings only measure the path when the
    /// session is idle, so during a transfer this is what keeps loss recovery timed by
    /// the path as it is now rather than as it was.
    ack_srtt_us: AtomicU64,
    /// Total bytes received from this peer (payload bytes, not wire bytes).
    pub rx_bytes: AtomicU64,
    /// Total bytes sent to this peer (payload bytes, not wire bytes).
    pub tx_bytes: AtomicU64,
    /// Number of frames retransmitted due to NACKs from this peer.
    pub retransmit_count: AtomicU64,
    /// Streams this session has receive state for (written by the engine task only).
    recv_streams: AtomicUsize,
    /// Memory charged for what is received from this session: out of order, waiting for
    /// the application, or part of an incomplete message (written by the engine task only).
    recv_held: AtomicUsize,
    /// Incomplete fragmented messages from this session, over all its streams (written by
    /// the engine task only).
    assemblies: AtomicUsize,
    /// Timestamp of the IK initiation that opened or last rekeyed this session; 0 for none.
    #[cfg(feature = "security")]
    ik_timestamp: AtomicU64,
    /// Whether `PeerEvent::Connected` (or `Reset`) was emitted for this state.
    announced: std::sync::atomic::AtomicBool,
    /// When this state was created: a session's state is created when it is installed.
    #[cfg(feature = "security")]
    installed: Instant,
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
            generation: next_generation(),
            their_session_id: Mutex::new(None),
            tx: Mutex::new(HashMap::new()),
            retired: AtomicBool::new(false),
            last_sent: Stamp::now(),
            probes: Mutex::new((0, Instant::now())),
            #[cfg(feature = "security")]
            lanes: crate::lanes::PeerLanes::default(),
            #[cfg(feature = "security")]
            queue: crate::queue::PeerQueue::default(),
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
            probing: AtomicBool::new(false),
            #[cfg(feature = "security")]
            punching: AtomicBool::new(false),
            #[cfg(feature = "security")]
            challenges: Mutex::new(HashMap::new()),
            ack_srtt_us: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            retransmit_count: AtomicU64::new(0),
            recv_streams: AtomicUsize::new(0),
            recv_held: AtomicUsize::new(0),
            assemblies: AtomicUsize::new(0),
            #[cfg(feature = "security")]
            ik_timestamp: AtomicU64::new(0),
            announced: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "security")]
            installed: Instant::now(),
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
        self.retire();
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

    /// Queue up to `want` reliable frames on `stream_id`, waiting while the stream has no
    /// room: at most `cap` frames (and never more than the receiver's advertised window)
    /// are unacknowledged at once.  `build` makes the frame for each sequence number
    /// handed out; every queued frame is recorded for retransmission before this returns,
    /// so a frame whose first transmission fails is still delivered by retransmission.
    ///
    /// # Errors
    /// [`Error::NoSession`](crate::Error::NoSession) once this session state is gone
    /// (ended, reset or replaced) while waiting for room.
    pub(crate) async fn queue(
        &self,
        stream_id: u16,
        want: u64,
        cap: usize,
        mut build: impl FnMut(u64) -> SentFrame,
    ) -> Result<Queued, crate::Error> {
        let notify = self
            .tx
            .lock()
            .entry(stream_id)
            .or_insert_with(|| StreamTx::new(Instant::now()))
            .room
            .clone();
        loop {
            let room = notify.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            if self.retired.load(Ordering::Acquire) {
                return Err(crate::Error::NoSession { peer: self.addr() });
            }
            let queued = self.try_queue(stream_id, want, cap, &mut build);
            if !queued.frames.is_empty() {
                return Ok(queued);
            }
            room.await;
        }
    }

    /// [`queue`](Self::queue) without waiting: queues nothing when the stream has no room.
    pub(crate) fn try_queue(
        &self,
        stream_id: u16,
        want: u64,
        cap: usize,
        mut build: impl FnMut(u64) -> SentFrame,
    ) -> Queued {
        let now = Instant::now();
        let mut streams = self.tx.lock();
        let tx = streams
            .entry(stream_id)
            .or_insert_with(|| StreamTx::new(now));
        let count = tx.room(cap).min(want);
        let acked = tx.take_some_acked(
            usize::try_from(count)
                .unwrap_or(usize::MAX)
                .saturating_mul(2),
        );
        let mut frames = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        let mut bytes = 0u64;
        for seq in tx.next_seq..tx.next_seq + count {
            let frame = build(seq);
            bytes += frame.len() as u64;
            tx.frames.insert(
                seq,
                SentPacket {
                    frame: frame.clone(),
                    sent_at: now,
                    retransmitted: None,
                    first_resend: Duration::ZERO,
                },
            );
            frames.push((seq, frame));
        }
        tx.next_seq += count;
        if count > 0 {
            tx.last_activity = now;
        }
        let arm = count > 0 && !tx.probing;
        if count > 0 && tx.probing && tx.parked {
            tx.wake.notify_one();
        }
        if arm {
            tx.probing = true;
        }
        if count > 0 {
            tx.parked = false;
        }
        drop(streams);
        drop(acked);
        if count > 0 {
            self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
            self.last_sent.touch();
        }
        Queued {
            frames,
            arm_probe: arm,
        }
    }

    /// The receiver acknowledged everything on `stream_id` below `next` and takes `window`
    /// frames from there.  Marks the acknowledged frames for release and wakes senders
    /// waiting for room.  An acknowledgement of frames never sent is ignored.
    pub(crate) fn on_ack(&self, stream_id: u16, next: u64, window: u32) {
        let mut streams = self.tx.lock();
        let Some(tx) = streams.get_mut(&stream_id) else {
            return;
        };
        if next > tx.next_seq || next < tx.acked {
            return;
        }
        if next > tx.acked {
            let now = Instant::now();
            let acked = tx.frames.range(tx.acked..next);
            // Only frames sent once time the path (Karn): the acknowledgement of a frame
            // sent again may answer either transmission.
            if acked.clone().all(|(_, p)| p.retransmitted.is_none())
                && let Some((_, newest)) = acked.last()
            {
                self.sample_ack_rtt(now.saturating_duration_since(newest.sent_at));
            }
            tx.acked = next;
            tx.backoff = 0;
            tx.last_activity = now;
        }
        tx.window = u64::from(window);
        let room = tx.room.clone();
        drop(streams);
        room.notify_waiters();
    }

    /// Fold one round trip measured by an acknowledgement into the estimate (α = 1/8).
    fn sample_ack_rtt(&self, rtt: Duration) {
        let sample = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX).max(1);
        let srtt = match self.ack_srtt_us.load(Ordering::Relaxed) {
            0 => sample,
            srtt => srtt - (srtt >> 3) + (sample >> 3),
        };
        self.ack_srtt_us.store(srtt.max(1), Ordering::Relaxed);
    }

    /// Smoothed round trip measured by acknowledgements, once one was.  It includes the
    /// receiver's acknowledgement delay, so it errs long.
    #[must_use]
    pub(crate) fn ack_rtt(&self) -> Option<Duration> {
        Some(self.ack_srtt_us.load(Ordering::Relaxed))
            .filter(|&us| us != 0)
            .map(Duration::from_micros)
    }

    /// The unacknowledged frames of `stream_id` a NACK for `seqs` asks for, each at most
    /// once per `interval`, nor sooner after its last retransmission than its first one
    /// came after it left (capped at `max`): a receiver repeats its NACKs, and a duplicated
    /// or repeated NACK must not multiply what is sent, even while the round-trip estimate
    /// is stale.  Only call it when the frames will be sent: they are marked as
    /// retransmitted now.
    pub fn frames_for_retransmit(
        &self,
        stream_id: u16,
        seqs: &[u64],
        interval: Duration,
        max: Duration,
    ) -> Vec<(u64, SentFrame)> {
        let now = Instant::now();
        let mut streams = self.tx.lock();
        let Some(tx) = streams.get_mut(&stream_id) else {
            return Vec::new();
        };
        let frames: Vec<(u64, SentFrame)> = seqs
            .iter()
            .filter(|&&seq| seq >= tx.acked)
            .filter_map(|seq| {
                let packet = tx.frames.get_mut(seq)?;
                let spacing = interval.max(packet.first_resend.min(max));
                if packet
                    .retransmitted
                    .is_some_and(|at| now.saturating_duration_since(at) < spacing)
                {
                    return None;
                }
                packet.resend(now);
                Some((*seq, packet.frame.clone()))
            })
            .collect();
        drop(streams);
        self.retransmit_count
            .fetch_add(frames.len() as u64, Ordering::Relaxed);
        frames
    }

    /// What the retransmission timer of `stream_id` does now, given the probe timeout
    /// `pto`: nothing is unacknowledged (the timer stops), wait a while longer, or resend
    /// the oldest and the newest unacknowledged frames after `pto` (doubling each time,
    /// up to `max`) without any acknowledgement.
    pub(crate) fn probe(&self, stream_id: u16, pto: Duration, max: Duration) -> Probe {
        let now = Instant::now();
        let mut streams = self.tx.lock();
        let Some(tx) = streams.get_mut(&stream_id) else {
            return Probe::Idle;
        };
        let acked = tx.take_acked();
        let (Some(&oldest), Some(&newest)) =
            (tx.frames.keys().next(), tx.frames.keys().next_back())
        else {
            // The task waits for the next send instead of ending, so sending one message
            // after another never starts a task per message.
            tx.parked = true;
            drop(streams);
            drop(acked);
            return Probe::Idle;
        };
        let wait = pto.saturating_mul(1 << tx.backoff.min(16)).min(max);
        let since = now.saturating_duration_since(tx.last_activity);
        if since < wait {
            drop(streams);
            drop(acked);
            return Probe::Wait(wait - since);
        }
        let mut frames = Vec::with_capacity(2);
        for seq in [oldest, newest] {
            if let Some(packet) = tx.frames.get_mut(&seq)
                && frames.last().is_none_or(|(last, _)| *last != seq)
            {
                packet.resend(now);
                frames.push((seq, packet.frame.clone()));
            }
        }
        tx.backoff = tx.backoff.saturating_add(1);
        tx.last_activity = now;
        drop(streams);
        drop(acked);
        self.retransmit_count
            .fetch_add(frames.len() as u64, Ordering::Relaxed);
        Probe::Resend(frames)
    }

    /// What wakes the retransmission timer of `stream_id` (see [`StreamTx::wake`]).
    pub(crate) fn probe_waker(&self, stream_id: u16) -> Option<Arc<tokio::sync::Notify>> {
        self.tx.lock().get(&stream_id).map(|tx| tx.wake.clone())
    }

    /// This state no longer carries its session (ended, reset or replaced): senders
    /// waiting for room give up and retransmission timers end.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        for tx in self.tx.lock().values() {
            tx.room.notify_waiters();
            tx.wake.notify_one();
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

    /// Incomplete fragmented messages from this session.
    #[must_use]
    pub fn assemblies(&self) -> usize {
        self.assemblies.load(Ordering::Relaxed)
    }

    /// A stream's incomplete messages went from `before` to `after`.
    pub fn track_assemblies(&self, before: usize, after: usize) {
        if before != after {
            let open = self.assemblies.load(Ordering::Relaxed);
            self.assemblies
                .store((open + after).saturating_sub(before), Ordering::Relaxed);
        }
    }

    /// `true` once this state no longer carries its session.
    #[must_use]
    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Memory charged for what is received from this session.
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

    /// Whether something was sent after the peer was last heard from.
    pub fn owes_answer(&self) -> bool {
        self.last_sent.0.load(Ordering::Relaxed) > self.last_seen.0.load(Ordering::Relaxed)
    }

    /// Path probes sent since the peer was last heard from.
    pub fn unanswered_probes(&self) -> u32 {
        let mut probes = self.probes.lock();
        if self.since_seen() < probes.1.elapsed() {
            probes.0 = 0;
        }
        probes.0
    }

    /// A path probe leaves now.
    pub fn probed(&self) {
        let mut probes = self.probes.lock();
        *probes = (probes.0 + 1, Instant::now());
        self.mark_sent();
    }

    /// The path changed: probes sent on the old one say nothing about it.
    pub fn forget_probes(&self) {
        self.probes.lock().0 = 0;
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

    /// When this state was created, which for a session is when it was installed.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn installed_at(&self) -> Instant {
        self.installed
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

    /// Claim the single probe campaign of this peer; `false` while one is running.
    #[cfg(feature = "security")]
    pub fn begin_probe(&self) -> bool {
        !self.probing.swap(true, Ordering::AcqRel)
    }

    #[cfg(feature = "security")]
    pub fn end_probe(&self) {
        self.probing.store(false, Ordering::Release);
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
        let token = random_u64().ok()?;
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

/// Microseconds on this process's own clock.
#[cfg(feature = "security")]
pub(crate) fn micros_now() -> u64 {
    Stamp::micros_now()
}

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
/// session indexes, path challenge tokens and probe ids must not be predictable.  A
/// failing generator is asked again a few times before the failure is reported.
///
/// # Errors
/// [`Error::Random`](crate::Error::Random) when the generator keeps failing.
pub fn random_u64() -> Result<u64, crate::Error> {
    (0..3)
        .find_map(|_| getrandom::u64().ok())
        .ok_or(crate::Error::Random)
}

/// A number no other [`PeerState`] of this process carries.
fn next_generation() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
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

/// What a buffered frame costs beyond its payload: the map entry and the allocation it
/// was copied into.
pub(crate) const ENTRY_COST: usize = 64;

/// What a buffered fragment costs beyond its payload: as much as it may cost once it
/// moves into its message's assembly (see [`crate::frag`]), so a receive budget checked
/// when a fragment arrives also covers the assembly it opens.
pub(crate) const FRAGMENT_COST: usize = 256;

impl Inbound {
    /// Memory it is charged for while buffered: payload and bookkeeping.
    #[must_use]
    pub fn cost(&self) -> usize {
        match self {
            Self::Data(data) => data.len() + ENTRY_COST,
            Self::Fragment { data, .. } => data.len() + FRAGMENT_COST,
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

/// What [`RecvState::ingest`] did with a frame.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Ingested {
    /// Buffered for delivery.
    pub accepted: bool,
    /// Already received (or delivered) before.
    pub duplicate: bool,
    /// Sequence numbers newly found missing before it (at most [`MAX_NACK_SEQS`]).
    pub missing: Vec<u64>,
}

/// Per-(peer, stream) receive state, owned exclusively by the engine task.
///
/// Frames are buffered by sequence number and handed out in order through
/// [`pop_ready`](Self::pop_ready), so a frame is only consumed once the caller has
/// room to deliver it.
pub struct RecvState {
    expected_seq: u64,
    /// First sequence number not received yet: everything from `expected_seq` up to it
    /// is buffered.  What an `Ack` reports.
    contig: u64,
    /// Highest sequence number received so far, or `contig - 1`.
    highest: u64,
    buf: BTreeMap<u64, Inbound>,
    /// Memory charged for `buf` (see [`Inbound::cost`]).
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
            contig: 1,
            highest: 0,
            buf: BTreeMap::new(),
            held: 0,
            window: u64::try_from(window).unwrap_or(u64::MAX).max(1),
            gap_since: None,
        }
    }

    /// Buffer a reliable payload received at `seq`.
    ///
    /// Reports the sequence numbers newly found missing before `seq`: only the gap between
    /// the highest frame received so far and `seq`, so the work is proportional to the gap,
    /// not to what is buffered.  With `allow_reorder == false` only the next in-order frame
    /// is accepted.
    pub fn ingest(&mut self, seq: u64, payload: Inbound, allow_reorder: bool) -> Ingested {
        if seq < self.expected_seq || self.buf.contains_key(&seq) {
            return Ingested {
                duplicate: true,
                ..Ingested::default()
            };
        }
        if seq - self.expected_seq >= self.window || (seq != self.expected_seq && !allow_reorder) {
            return Ingested::default();
        }
        let top = self.highest.saturating_add(1).max(self.contig);
        let missing = if seq > top {
            (top..seq).take(MAX_NACK_SEQS).collect()
        } else {
            Vec::new()
        };
        // A frame that waits for others gets a copy of its own: a slice would pin the whole
        // receive buffer it arrived in for as long as the gap lasts.
        let payload = if seq == self.expected_seq {
            payload
        } else {
            payload.detached()
        };
        self.held += payload.cost();
        self.buf.insert(seq, payload);
        self.highest = self.highest.max(seq);
        while self.buf.contains_key(&self.contig) {
            self.contig += 1;
        }
        self.refresh_gap();
        Ingested {
            accepted: true,
            duplicate: false,
            missing,
        }
    }

    /// Up to `limit` sequence numbers missing between the next undelivered frame and the
    /// highest one received, oldest first.
    #[must_use]
    pub fn missing(&self, limit: usize) -> Vec<u64> {
        let mut out = Vec::new();
        let mut cursor = self.contig;
        for &seq in self.buf.range(self.contig..).map(|(seq, _)| seq) {
            while cursor < seq && out.len() < limit {
                out.push(cursor);
                cursor += 1;
            }
            if out.len() >= limit {
                break;
            }
            cursor = seq + 1;
        }
        out
    }

    /// `true` while something before the highest received frame is missing.
    #[must_use]
    pub fn has_gap(&self) -> bool {
        self.contig <= self.highest
    }

    /// What to acknowledge: the first sequence number not received yet, and how many
    /// frames from there this receiver takes.
    #[must_use]
    pub fn ack(&self) -> (u64, u32) {
        let limit = self.expected_seq.saturating_add(self.window);
        let window = limit.saturating_sub(self.contig);
        (self.contig, u32::try_from(window).unwrap_or(u32::MAX))
    }

    /// Frames taken past the next one the application gets.
    #[must_use]
    pub fn window(&self) -> u64 {
        self.window
    }

    /// The sequence number the application gets next.
    #[must_use]
    pub fn expected(&self) -> u64 {
        self.expected_seq
    }

    /// Drop buffered frames from the highest down until `bytes` of charged memory are
    /// freed or none is left; returns what was freed.  Makes room for the frame the
    /// application needs next when frames waiting behind it fill the receive budget: they
    /// are asked for again once the stream moves on, while a hole that can never be
    /// filled would stall it for good.
    pub fn evict_newest(&mut self, bytes: usize) -> usize {
        let mut freed = 0;
        while freed < bytes {
            let Some((&seq, _)) = self.buf.last_key_value() else {
                break;
            };
            if seq < self.contig {
                // In order already: the application takes it, nothing waits for it.
                break;
            }
            if let Some(evicted) = self.buf.remove(&seq) {
                let cost = evicted.cost();
                self.held -= cost;
                freed += cost;
            }
        }
        self.highest = self
            .buf
            .last_key_value()
            .map_or(0, |(&seq, _)| seq)
            .max(self.contig - 1);
        self.refresh_gap();
        freed
    }

    /// `true` when the next in-order payload is buffered.
    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.buf.contains_key(&self.expected_seq)
    }

    /// Take the next in-order payload, if it has arrived.
    pub fn pop_ready(&mut self) -> Option<Inbound> {
        let next = self.buf.remove(&self.expected_seq)?;
        self.held -= next.cost();
        self.expected_seq += 1;
        self.contig = self.contig.max(self.expected_seq);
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

    /// Memory charged for buffered frames.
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
            self.contig = self.contig.max(first);
            while self.buf.contains_key(&self.contig) {
                self.contig += 1;
            }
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
    fn nacks_name_only_the_new_gap() {
        let mut recv = RecvState::new(1024);
        assert_eq!(recv.ingest(3, data(), true).missing, vec![1, 2]);
        assert_eq!(
            recv.ingest(5, data(), true).missing,
            vec![4],
            "1 and 2 asked already"
        );
        assert!(recv.ingest(1, data(), true).missing.is_empty());
        assert_eq!(recv.missing(10), vec![2, 4]);
        assert_eq!(recv.ack(), (2, 1023));
        assert_eq!(
            drain(&mut recv),
            1,
            "2 still missing, so only 1 is delivered"
        );
    }

    #[test]
    fn huge_sequence_number_is_dropped_without_allocating() {
        let mut recv = RecvState::new(1024);
        assert!(!recv.ingest(u64::MAX - 1, data(), true).accepted);
        assert!(!recv.ingest(1 << 40, data(), true).accepted);
        assert!(recv.buf.is_empty());
        assert!(recv.ingest(1, data(), true).missing.is_empty());
        assert_eq!(drain(&mut recv), 1);
    }

    #[test]
    fn nack_list_is_capped() {
        let mut recv = RecvState::new(4096);
        assert_eq!(recv.ingest(4000, data(), true).missing.len(), MAX_NACK_SEQS);
        assert_eq!(recv.missing(MAX_NACK_SEQS).len(), MAX_NACK_SEQS);
    }

    #[test]
    fn filling_a_long_buffered_run_costs_no_scan() {
        // Frames 2.. arrive while 1 is missing: each new one extends the run and asks
        // for nothing, however long the run already is.
        let mut recv = RecvState::new(1 << 20);
        assert_eq!(recv.ingest(2, data(), true).missing, vec![1]);
        for seq in 3..100_000 {
            assert!(recv.ingest(seq, data(), true).missing.is_empty());
        }
        assert_eq!(recv.missing(128), vec![1]);
        assert_eq!(recv.ack().0, 1);
        recv.ingest(1, data(), true);
        assert_eq!(recv.ack().0, 100_000);
    }

    #[test]
    fn undelivered_frames_stay_buffered() {
        let mut recv = RecvState::new(1024);
        recv.ingest(1, data(), true);
        recv.ingest(2, data(), true);
        assert!(recv.has_ready());
        assert!(
            recv.ingest(1, data(), true).duplicate,
            "duplicate of a buffered frame"
        );
        assert_eq!(drain(&mut recv), 2);
        assert!(!recv.has_ready());
    }

    #[test]
    fn in_order_only_rejects_out_of_order() {
        let mut recv = RecvState::new(1024);
        assert!(!recv.ingest(2, data(), false).accepted);
        assert!(!recv.has_ready());
        recv.ingest(1, data(), false);
        assert_eq!(drain(&mut recv), 1);
    }

    #[test]
    fn eviction_frees_the_newest_waiting_frames_and_asks_for_them_again() {
        let mut recv = RecvState::new(1024);
        for seq in 2..=5 {
            recv.ingest(seq, data(), true);
        }
        let cost = data().cost();
        assert_eq!(recv.evict_newest(cost + 1), 2 * cost);
        assert_eq!(recv.held(), 2 * cost);
        assert_eq!(recv.missing(10), vec![1]);
        assert_eq!(
            recv.ingest(6, data(), true).missing,
            vec![4, 5],
            "evicted frames are asked for again"
        );
        recv.ingest(1, data(), true);
        assert_eq!(drain(&mut recv), 3);
    }

    #[test]
    fn gap_timeout_keeps_frames_after_the_hole() {
        let mut recv = RecvState::new(1024);
        recv.ingest(3, data(), true);
        recv.ingest(4, data(), true);
        assert!(recv.prune_gap(Duration::ZERO));
        assert_eq!(drain(&mut recv), 2);
    }

    fn stream_frame(seq: u64) -> SentFrame {
        SentFrame {
            payload: Bytes::from_static(b"x"),
            trailer: crate::frame::ReliableTrailer::Stream { seq, stream_id: 0 },
        }
    }

    #[test]
    fn senders_stop_at_the_window_and_acks_reopen_it() {
        let peer = PeerState::new(PeerAddr::Direct("127.0.0.1:1".parse().unwrap()));
        let first = peer.try_queue(0, 10, 4, stream_frame);
        assert_eq!(first.frames.len(), 4, "cap of 4 unacknowledged frames");
        assert!(first.arm_probe);
        assert!(peer.try_queue(0, 1, 4, stream_frame).frames.is_empty());
        // The receiver got 1 and 2 and takes 10 more from 3: room for 2 more under the cap.
        peer.on_ack(0, 3, 10);
        let more = peer.try_queue(0, 10, 4, stream_frame);
        assert_eq!(more.frames.iter().map(|f| f.0).collect::<Vec<_>>(), [5, 6]);
        assert!(!more.arm_probe, "the timer still runs");
        // A window smaller than the cap wins; an ack of frames never sent is ignored.
        peer.on_ack(0, 4, 2);
        assert_eq!(peer.try_queue(0, 10, 4, stream_frame).frames.len(), 0);
        peer.on_ack(0, 99, 100);
        assert_eq!(peer.try_queue(0, 10, 4, stream_frame).frames.len(), 0);
    }

    #[test]
    fn the_retransmission_timer_resends_the_oldest_and_newest_until_acked() {
        let peer = PeerState::new(PeerAddr::Direct("127.0.0.1:1".parse().unwrap()));
        let _ = peer.try_queue(0, 5, 64, stream_frame);
        let Probe::Resend(frames) = peer.probe(0, Duration::ZERO, Duration::from_secs(1)) else {
            panic!("nothing resent");
        };
        assert_eq!(frames.iter().map(|f| f.0).collect::<Vec<_>>(), [1, 5]);
        assert!(matches!(
            peer.probe(0, Duration::from_secs(60), Duration::from_secs(60)),
            Probe::Wait(_)
        ));
        peer.on_ack(0, 6, 1024);
        assert!(matches!(
            peer.probe(0, Duration::ZERO, Duration::from_secs(1)),
            Probe::Idle
        ));
        assert!(
            !peer.try_queue(0, 1, 64, stream_frame).arm_probe,
            "a parked timer is woken, not started again"
        );
    }

    #[test]
    fn retransmissions_are_spaced_by_the_wait_before_the_first() {
        let peer = PeerState::new(PeerAddr::Direct("127.0.0.1:1".parse().unwrap()));
        let _ = peer.try_queue(0, 2, 64, stream_frame);
        let max = Duration::from_secs(1);
        std::thread::sleep(Duration::from_millis(50));
        // The NACK came 50 ms after the frame left: a repeat 0 ms later is not honoured
        // even though the stale estimate would allow it.
        assert_eq!(
            peer.frames_for_retransmit(0, &[1], Duration::ZERO, max)
                .len(),
            1
        );
        assert!(
            peer.frames_for_retransmit(0, &[1], Duration::ZERO, max)
                .is_empty()
        );
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            peer.frames_for_retransmit(0, &[1], Duration::ZERO, max)
                .len(),
            1
        );
        // A frame sent again is not timed by its acknowledgement (Karn); one sent once is.
        peer.on_ack(0, 2, 1024);
        assert_eq!(peer.ack_rtt(), None);
        peer.on_ack(0, 3, 1024);
        assert!(
            peer.ack_rtt()
                .is_some_and(|rtt| rtt >= Duration::from_millis(100))
        );
    }

    #[tokio::test]
    async fn a_send_wakes_only_the_timer_of_its_own_stream() {
        let peer = PeerState::new(PeerAddr::Direct("127.0.0.1:1".parse().unwrap()));
        for stream in [0, 1] {
            let _ = peer.try_queue(stream, 1, 64, stream_frame);
            peer.on_ack(stream, 2, 1024);
            assert!(matches!(
                peer.probe(stream, Duration::ZERO, Duration::from_secs(1)),
                Probe::Idle
            ));
        }
        let woken = |stream| {
            let wake = peer.probe_waker(stream).unwrap();
            async move {
                tokio::time::timeout(Duration::ZERO, wake.notified())
                    .await
                    .is_ok()
            }
        };
        let _ = peer.try_queue(0, 1, 64, stream_frame);
        assert!(woken(0).await);
        assert!(!woken(1).await, "another stream's parked timer was woken");
        peer.retire();
        assert!(woken(1).await, "retiring wakes every timer");
    }

    #[tokio::test]
    async fn a_waiting_sender_gives_up_when_the_state_retires() {
        let peer = Arc::new(PeerState::new(PeerAddr::Direct(
            "127.0.0.1:1".parse().unwrap(),
        )));
        let _ = peer.try_queue(0, 1, 1, stream_frame);
        let waiting = {
            let peer = peer.clone();
            tokio::spawn(async move { peer.queue(0, 1, 1, stream_frame).await.map(|_| ()) })
        };
        tokio::task::yield_now().await;
        peer.retire();
        assert!(waiting.await.unwrap().is_err());
    }
}
