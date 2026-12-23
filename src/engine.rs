use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use dashmap::DashMap;
use parking_lot::{Mutex, RwLock};
use tokio::{sync::mpsc, task::JoinSet, time};

use crate::{
    Config, PeerAddr,
    event::{DisconnectReason, PeerEvent},
    frag::FragAssembler,
    frame::Frame,
    peer::{Inbound, PeerState, RecvState},
    socket::{self, RawSocket},
};

/// Most `SessionUnknown` budgets tracked at once (relayed peers' keys are chosen by the
/// relay, so the map must not grow with them).
#[cfg(feature = "security")]
pub(crate) const MAX_HINT_KEYS: usize = 4_096;

/// Copies of a `Close` frame sent when a session ends, so one lost datagram does not
/// leave the remote waiting for its peer timeout.
#[cfg(feature = "security")]
const CLOSE_COPIES: usize = 3;

/// Maximum concurrent NACK retransmit tasks across the engine.
///
/// Each task handles one NACK batch (one peer, one burst of missing seqs).  Capping
/// prevents memory/CPU runaway when a peer floods NACKs faster than retransmits drain.
const MAX_RETRANSMIT_TASKS: usize = 32;

/// Probe timeout bounds: `2 × srtt`, clamped; [`TAIL_PROBE_DEFAULT`] before the first RTT sample.
/// Pings in a row a peer may leave unanswered before its path counts as dead; see
/// [`crate::Zudp::dead_path_after`].
pub(crate) const DEAD_PATH_PROBES: u32 = 6;
const TAIL_PROBE_MIN: Duration = Duration::from_millis(10);
const TAIL_PROBE_MAX: Duration = Duration::from_secs(1);
const TAIL_PROBE_DEFAULT: Duration = Duration::from_millis(100);

/// Capacity of the bounded inbound channel between the engine task and the socket handle.
///
/// At 1 400 B/frame 1 024 slots hold ~1.4 MB, about 1 ms at 10 Gbit/s: enough to absorb a
/// burst, small enough that an application falling behind sees datagrams dropped (and a
/// tunnelled TCP slows down) instead of a queue that adds latency to everything.  Reliable
/// streams wait for room instead of dropping.  The engine uses `try_send` so the receive
/// loop is never stalled.
const INBOUND_CAP: usize = 1_024;

/// Free inbound slots below which the receive loop stops reading the socket for a while:
/// one more receive batch may hold several hundred datagrams, and those would be decrypted
/// only to be dropped at a full queue.
const INBOUND_LOW_WATER: usize = INBOUND_CAP / 2;

/// Longest the receive loop leaves the socket unread while the application catches up.
/// The kernel buffers (and past its buffer drops, for free) what arrives meanwhile; after
/// this the loop reads again, so control frames (acks, keepalives, handshakes) keep flowing
/// even when the application stops reading altogether.
const MAX_READ_PAUSE: Duration = Duration::from_millis(1);

/// Consecutive hard receive errors before an ephemeral-port socket is replaced.
const REBIND_AFTER_ERRORS: u32 = 10;
/// Handshake frames accepted per second per source IP, separate from the data budget.
const HANDSHAKE_PPS_PER_IP: f64 = 20.0;

/// Back-off unit between retries after a hard receive error.
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(20);

/// `MtuAck`s per second per source network: binary-search probing sends one probe per
/// 200 ms timeout at most, a few at once.
pub(crate) const MTU_ACKS_PER_SEC: f64 = 10.0;

/// Peers a full table compares to pick the one to evict.
const EVICTION_SAMPLE: usize = 64;

/// Incomplete fragmented messages one peer may have open over all its streams.
const MAX_ASSEMBLIES_PER_PEER: usize = 256;

/// Smallest per-stream receive window, whatever `sent_buffer_frames` is set to.
const MIN_RECV_WINDOW: usize = 1_024;

/// Longest an acknowledgement waits for more frames to cover.
const ACK_DELAY: Duration = Duration::from_millis(5);

/// Receive side of one (peer, stream).
pub(crate) struct StreamRx {
    /// [`PeerState::generation`] this state belongs to; a mismatch means the peer was reset.
    generation: u64,
    recv: RecvState,
    frag: FragAssembler,
    timers: RxTimers,
}

impl StreamRx {
    /// Memory this stream is charged for.
    fn held(&self) -> usize {
        self.recv.held() + self.frag.held()
    }

    /// Plan the stream's acknowledgement and NACK after it changed at `now`, given the
    /// peer's probe timeout `pto`.  Returns when its timer must fire next, if at all.
    fn plan(&mut self, now: Instant, pto: Duration, duplicate: bool) -> Option<Instant> {
        let (next, window) = self.recv.ack();
        let timers = &mut self.timers;
        let ack_every = (self.recv.window() / 8).max(1);
        if (next, window) != timers.acked {
            let advanced = next.saturating_sub(timers.acked.0);
            let reopened = u64::from(timers.acked.1) < ack_every && window > timers.acked.1;
            if advanced > 0 {
                timers.nack_backoff = 0;
            }
            if reopened {
                timers.reopened = Some(now);
                timers.update_repeats = 0;
            }
            let due = if advanced >= ack_every || reopened {
                now
            } else {
                now + ACK_DELAY
            };
            timers.ack_due = Some(timers.ack_due.map_or(due, |d| d.min(due)));
        } else if duplicate {
            // The sender is probing: our last acknowledgement may be lost.
            let due = now + ACK_DELAY;
            timers.ack_due = Some(timers.ack_due.map_or(due, |d| d.min(due)));
        }
        if self.recv.has_gap() {
            // Frames keep arriving behind a hole: ask for what is missing again, at most
            // once per half probe timeout (the sender resends a frame no more often).
            let renack = if timers
                .last_nack
                .is_none_or(|at| now.saturating_duration_since(at) >= pto / 2)
            {
                now
            } else {
                timers.last_nack.unwrap_or(now) + pto
            };
            timers.nack_due = Some(timers.nack_due.map_or(renack, |d| d.min(renack)));
        } else {
            timers.nack_due = None;
            timers.nack_backoff = 0;
        }
        timers.next_due()
    }
}

/// Acknowledgement and NACK timers of one receive stream.
#[derive(Default)]
struct RxTimers {
    /// When an `Ack` is due; `None` while nothing new needs acknowledging.
    ack_due: Option<Instant>,
    /// What the last `Ack` reported: next expected sequence number and window.
    acked: (u64, u32),
    /// When the window last reopened from nearly closed and nothing has arrived since.  A
    /// sender stopped by the closed window has nothing in flight to provoke another `Ack`,
    /// so the update is repeated (backing off) until frames arrive or the peer could have
    /// timed out: losing every repeat would otherwise stall the stream for good.
    reopened: Option<Instant>,
    /// Window updates repeated since it reopened.
    update_repeats: u32,
    /// When the missing frames are asked for again; `None` without a gap.
    nack_due: Option<Instant>,
    /// NACKs in a row without progress.
    nack_backoff: u32,
    /// When the last NACK left.
    last_nack: Option<Instant>,
}

impl RxTimers {
    fn next_due(&self) -> Option<Instant> {
        match (self.ack_due, self.nack_due) {
            (Some(a), Some(n)) => Some(a.min(n)),
            (a, n) => a.or(n),
        }
    }
}

/// Receive state of every (peer, stream), and the streams whose timers are armed.
#[derive(Default)]
pub(crate) struct RecvStates {
    streams: HashMap<(PeerAddr, u16), StreamRx>,
    /// Streams with an acknowledgement or NACK due.
    timed: std::collections::HashSet<(PeerAddr, u16)>,
    /// Earliest due timer among `timed`.
    wake: Option<Instant>,
    /// Memory charged for every stream: what the socket-wide receive budget limits.
    held: usize,
}

impl RecvStates {
    /// Arm the timer of `key` for `due`.
    fn arm(&mut self, key: (PeerAddr, u16), due: Option<Instant>) {
        if let Some(due) = due {
            self.timed.insert(key);
            self.wake = Some(self.wake.map_or(due, |w| w.min(due)));
        }
    }

    /// Account for a stream whose charged memory went from `before` to `after`.
    fn track(&mut self, before: usize, after: usize) {
        self.held = (self.held + after).saturating_sub(before);
    }

    /// Keep only the streams `keep` accepts.
    fn retain(&mut self, mut keep: impl FnMut(&(PeerAddr, u16), &mut StreamRx) -> bool) {
        let held = &mut self.held;
        self.streams.retain(|key, rx| {
            let kept = keep(key, rx);
            if !kept {
                *held = held.saturating_sub(rx.held());
            }
            kept
        });
    }

    /// Move every stream of `from` to `to`, dropping whatever `to` had.
    fn rekey(&mut self, from: PeerAddr, to: PeerAddr) {
        self.retain(|(addr, _), _| *addr != to);
        let moved: Vec<u16> = self
            .streams
            .keys()
            .filter(|(a, _)| *a == from)
            .map(|(_, s)| *s)
            .collect();
        for sid in moved {
            if let Some(state) = self.streams.remove(&(from, sid)) {
                let due = state.timers.next_due();
                self.streams.insert((to, sid), state);
                self.arm((to, sid), due);
            }
        }
    }
}

/// One of our session indexes: the peer it names and the key that opens its frames.
#[cfg(feature = "security")]
#[derive(Clone)]
pub(crate) struct Session {
    pub peer: Arc<PeerState>,
    pub channel: Arc<crate::security::SecureChannel>,
}

/// A received datagram on its way through the receive loop.
pub(crate) enum Received {
    /// Not opened ahead: decoded, and opened if it is a `Secure` frame, by the loop.
    Raw(BytesMut),
    /// A `Secure` frame opened ahead by the [`BatchOpener`](crate::opener::BatchOpener).
    #[cfg(feature = "security")]
    Opened(crate::opener::Opened),
    /// A `Secure` frame of a known session that did not authenticate: dropped.
    #[cfg(feature = "security")]
    Forged,
}

/// State shared between the engine task and the [`crate::ZudpSocket`] / [`crate::ZudpConn`] handles.
pub(crate) struct EngineInner {
    /// Current socket; replaced atomically on rebind.  Use [`get_socket`] to obtain a cheap clone.
    pub socket: RwLock<RawSocket>,
    pub peers: DashMap<PeerAddr, Arc<PeerState>>,
    /// Reverse index: remote engine instance id → peer, for detecting address migrations.
    pub sessions: DashMap<u64, Arc<PeerState>>,
    /// Random id of this engine, sent in every Ping and Pong.
    pub instance_id: u64,
    /// Lifecycle notifications; see [`PeerEvent`].
    pub events: tokio::sync::broadcast::Sender<PeerEvent>,
    pub config: Arc<Config>,
    /// Noise keypair for the `security` feature; `None` when security is disabled.
    #[cfg(feature = "security")]
    pub keypair: Option<crate::security::Keypair>,
    /// Set by the engine task before it exits; callers read this to distinguish a
    /// clean shutdown from an unexpected crash (rebind failure, etc.).
    pub shutdown_reason: Mutex<Option<String>>,
    pub dropped_rate_limited: AtomicU64,
    pub dropped_peer_cap: AtomicU64,
    /// Plaintext data frames dropped because a keypair is configured.
    pub dropped_unauthenticated: AtomicU64,
    /// `MtuAck` replies per source network, whoever the source is: an ack is never sent
    /// more often than probing needs, so a forged source gets no stream of them.
    pub mtu_ack_limiter: Mutex<crate::rate::RateLimiter>,
    /// Set when a reliable stream could not deliver because the inbound channel was full;
    /// the engine then waits for capacity and drains every stream.
    pub delivery_stalled: AtomicBool,
    /// Set while some peer may owe an answer; the engine then looks for dead paths.
    pub unanswered: AtomicBool,
    /// Wakes the engine when `unanswered` gets set.
    pub sent_unanswered: tokio::sync::Notify,
    /// Handshakes in progress, keyed by remote address.
    #[cfg(feature = "security")]
    pub pending: Mutex<crate::handshake::PendingMap>,
    /// The session indexes those handshakes hold.
    #[cfg(feature = "security")]
    pub pending_indexes: Arc<crate::handshake::PendingIndexes>,
    /// Dials waiting for a session the remote opens; locked after `pending`, never before.
    #[cfg(feature = "security")]
    pub followers: Mutex<crate::handshake::Followers>,
    /// Static keys sessions may be opened with.
    #[cfg(feature = "security")]
    pub allowed_keys: crate::handshake::AllowedKeys,
    /// Newest IK initiation per initiator key, to refuse replays.
    #[cfg(feature = "security")]
    pub initiations: Mutex<crate::handshake::InitiationMap>,
    /// Checks the MAC that ends every IK initiation addressed to our key.
    #[cfg(feature = "security")]
    pub mac1: Option<crate::cookie::Mac1Key>,
    /// Secrets for the cookies handed out while handshakes arrive faster than allowed.
    #[cfg(feature = "security")]
    pub cookies: Mutex<crate::cookie::CookieJar>,
    /// Initiations answered without a cookie, across all sources.
    #[cfg(feature = "security")]
    pub initiation_budget: Mutex<crate::rate::RateLimiter<()>>,
    /// Our session index → peer and key, so Secure frames find their session from any
    /// address, and the key that opens them without touching the peer's locks.
    #[cfg(feature = "security")]
    pub by_index: DashMap<u32, Session>,
    /// Budget for `SessionUnknown` replies per source IP.
    #[cfg(feature = "security")]
    pub hint_limiter: Mutex<crate::rate::RateLimiter<PeerAddr>>,
    /// Remote static key → its session, direct or relayed: a socket keeps at most one
    /// session per remote key.  A relay node finds the client a key names here.
    #[cfg(feature = "security")]
    pub by_key: DashMap<[u8; 32], Arc<PeerState>>,
    /// IK sessions the remote has not used yet; see [`crate::unconfirmed`].
    #[cfg(feature = "security")]
    pub unconfirmed: Mutex<crate::unconfirmed::Unconfirmed>,
    /// Punched direct address → the relayed peer whose traffic now arrives from it.
    #[cfg(feature = "security")]
    /// Several relayed sessions may be punched to one address (two peers behind one NAT
    /// mapping, or one peer through two relays), so each address keeps all of them.
    pub punched: DashMap<SocketAddr, Vec<Arc<PeerState>>>,
    /// Relayed frames dropped because the relay's sender claim did not match the session.
    pub dropped_forged: AtomicU64,
    /// Noise XX initiations ignored because this socket only accepts IK.
    pub dropped_xx_initiations: AtomicU64,
    /// Relayed frames dropped because they came through a relay we never accepted.
    pub dropped_relay_unaccepted: AtomicU64,
    /// Secure frames decrypted on several threads at once, ahead of the receive loop.
    pub decrypted_in_parallel: AtomicU64,
    /// Extra local ports of busy sessions.
    #[cfg(feature = "security")]
    pub lane_sockets: crate::lanes::LaneSockets,
    /// Relays allowed to deliver new inbound relayed sessions to us.
    #[cfg(feature = "security")]
    pub inbound_relays: RwLock<std::collections::HashSet<SocketAddr>>,
    /// Static keys of relayed peers the application approved for hole punching.
    #[cfg(feature = "security")]
    pub punch_allowed: RwLock<std::collections::HashSet<[u8; 32]>>,
    /// Budget for relayed handshake initiations per relay IP.
    #[cfg(feature = "security")]
    pub relayed_hs_limiter: Mutex<crate::rate::RateLimiter>,
    /// Budget for relayed handshake initiations per relayed peer (relay and key).
    #[cfg(feature = "security")]
    pub relayed_hs_per_peer: Mutex<crate::rate::RateLimiter<PeerAddr>>,
    /// Relay node state; `Some` when built with [`crate::Zudp::relay_node`].
    #[cfg(feature = "relay")]
    pub relay: Option<crate::relay::node::RelayNode>,
}

impl EngineInner {
    /// Something was just sent to `peer`.
    pub fn sent_to(&self, peer: &PeerState) {
        peer.mark_sent();
        if self.config.dead_path_after.is_some()
            && !self.unanswered.load(Ordering::Relaxed)
            && !self.unanswered.swap(true, Ordering::AcqRel)
        {
            self.sent_unanswered.notify_one();
        }
    }

    /// Cheap handle to the current socket (clones the inner `Arc<UdpSocket>`).
    pub fn get_socket(&self) -> RawSocket {
        self.socket.read().clone()
    }

    /// `true` when a Noise keypair is configured.
    #[cfg_attr(not(feature = "security"), allow(clippy::unused_self))]
    pub fn secured(&self) -> bool {
        #[cfg(feature = "security")]
        {
            self.keypair.is_some()
        }
        #[cfg(not(feature = "security"))]
        {
            false
        }
    }

    pub fn get_or_create_peer(self: &Arc<Self>, addr: PeerAddr) -> Arc<PeerState> {
        self.peer_for_incoming(addr).0
    }

    /// Like [`get_or_create_peer`](Self::get_or_create_peer); also says whether it was created.
    pub fn peer_for_incoming(self: &Arc<Self>, addr: PeerAddr) -> (Arc<PeerState>, bool) {
        if let Some(p) = self.peers.get(&addr) {
            return (p.value().clone(), false);
        }
        self.make_room(addr);
        let mut created = false;
        let peer = self
            .peers
            .entry(addr)
            .or_insert_with(|| {
                created = true;
                Arc::new(PeerState::new(addr))
            })
            .value()
            .clone();
        (peer, created)
    }

    /// Start a new session state for `addr`, dropping everything the old one carried.
    ///
    /// Sequence counters, send buffers, receive state, fragments, congestion state, keys and
    /// the session-id index all belong to one remote incarnation; reusing them across a
    /// restart makes the new incarnation's frames look stale.
    pub fn replace_peer(&self, addr: PeerAddr) -> Arc<PeerState> {
        if !self.peers.contains_key(&addr) {
            self.make_room(addr);
        }
        let fresh = Arc::new(match self.peers.get(&addr) {
            Some(old) => PeerState::replacing(&old),
            None => PeerState::new(addr),
        });
        if let Some(old) = self.peers.insert(addr, fresh.clone()) {
            self.unindex(&old);
        }
        fresh
    }

    /// Put `peer` in the table at `addr`, unindexing whatever state it replaces.
    #[cfg(feature = "security")]
    pub fn insert_peer(&self, addr: PeerAddr, peer: Arc<PeerState>) {
        if !self.peers.contains_key(&addr) {
            self.make_room(addr);
        }
        if let Some(old) = self.peers.insert(addr, peer) {
            self.unindex(&old);
        }
    }

    /// Keep the peer table under `max_peers` before `new` is added: evict the least
    /// recently seen of a sample of peers when it is full.
    ///
    /// Below the cap this costs nothing.  At the cap it looks at [`EVICTION_SAMPLE`]
    /// peers instead of the whole table (sampled LRU), so a full table of any size costs
    /// the same per new session.  Only installed sessions are ever in the table: a session
    /// that has not proven its address cannot push anyone out.
    fn make_room(&self, new: PeerAddr) {
        if self.peers.len() < self.config.max_peers.max(1) {
            return;
        }
        // A sample of consecutive entries from a random point of the table: the table's
        // order is its keys' hash order, so any peer may be in it, and a peer that happens
        // to sit early in the table is not the only kind ever evicted.
        let len = self.peers.len();
        let start = crate::peer::random_u64()
            .ok()
            .and_then(|r| usize::try_from(r % len as u64).ok())
            .unwrap_or(0);
        let sample = |skip: usize, take: usize| -> Vec<(u64, PeerAddr)> {
            self.peers
                .iter()
                .skip(skip)
                .filter(|r| *r.key() != new)
                .take(take)
                .map(|r| (r.value().seen_at(), *r.key()))
                .collect()
        };
        let mut candidates = sample(start, EVICTION_SAMPLE);
        if candidates.len() < EVICTION_SAMPLE {
            // Wrapped around the end of the table: the rest from its start.
            candidates.extend(sample(0, EVICTION_SAMPLE - candidates.len()));
        }
        let Some((_, evict)) = candidates.into_iter().min() else {
            return;
        };
        self.evict(evict, new);
        self.dropped_peer_cap.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(feature = "security")]
    /// When at least `cap` peers match `pred`, evict the least recently seen of them to make
    /// room for `new`.  Returns `true` when a peer was evicted.  Scans the table only when
    /// it holds at least `cap` peers at all.
    pub fn evict_lru(&self, new: PeerAddr, cap: usize, pred: impl Fn(&PeerAddr) -> bool) -> bool {
        let cap = cap.max(1);
        if self.peers.len() < cap || self.peers.iter().filter(|r| pred(r.key())).count() < cap {
            return false;
        }
        let Some(evict) = self
            .peers
            .iter()
            .filter(|r| pred(r.key()) && *r.key() != new)
            .min_by_key(|r| r.value().seen_at())
            .map(|r| *r.key())
        else {
            return false;
        };
        self.evict(evict, new);
        true
    }

    fn evict(&self, evict: PeerAddr, new: PeerAddr) {
        // Counted in `dropped_peer_cap`; a stranger can cause evictions, so not a warning.
        tracing::debug!(
            target: "zudp::engine",
            "peer cap reached — evicting least-recently-seen peer"
        );
        tracing::debug!(target: "zudp::engine", evicted = %evict, %new, "eviction");
        if let Some(old) = self.forget_peer(evict) {
            self.disconnected(&old, evict, DisconnectReason::Evicted);
        }
    }

    /// Remove `addr` and every index entry pointing at it.  Returns the removed state.
    pub fn forget_peer(&self, addr: PeerAddr) -> Option<Arc<PeerState>> {
        let (_, old) = self.peers.remove(&addr)?;
        self.unindex(&old);
        Some(old)
    }

    pub fn unindex(&self, old: &Arc<PeerState>) {
        old.retire();
        #[cfg(feature = "security")]
        for index in old.local_indices() {
            self.by_index
                .remove_if(&index, |_, s| Arc::ptr_eq(&s.peer, old));
        }
        if let Some(id) = old.their_session_id() {
            self.sessions.remove_if(&id, |_, p| Arc::ptr_eq(p, old));
        }
        #[cfg(feature = "security")]
        {
            #[cfg(feature = "relay")]
            if let Some(node) = &self.relay
                && old.has_channel()
            {
                node.untrack_session(old.addr());
            }
            if let Some(key) = old.remote_static_key()
                && self
                    .by_key
                    .remove_if(&key, |_, p| Arc::ptr_eq(p, old))
                    .is_some()
            {
                #[cfg(feature = "relay")]
                if let Some(node) = &self.relay
                    && !old.addr().is_relayed()
                {
                    node.forget_client(&key);
                }
            }
            if let Some(direct) = old.direct_path() {
                self.unpunch(direct, old);
            }
        }
    }

    /// `peer`'s traffic now goes straight to `addr`.
    #[cfg(feature = "security")]
    pub fn punch(&self, addr: SocketAddr, peer: &Arc<PeerState>) {
        let mut entry = self.punched.entry(addr).or_default();
        if !entry.iter().any(|p| Arc::ptr_eq(p, peer)) {
            entry.push(peer.clone());
        }
    }

    /// `peer`'s traffic no longer goes straight to `addr`.
    #[cfg(feature = "security")]
    pub fn unpunch(&self, addr: SocketAddr, peer: &Arc<PeerState>) {
        if let Some(mut entry) = self.punched.get_mut(&addr) {
            entry.retain(|p| !Arc::ptr_eq(p, peer));
        }
        self.punched.remove_if(&addr, |_, peers| peers.is_empty());
    }

    /// `old`, at `addr`, is gone for `reason`: tell its connection and every listener.
    pub fn disconnected(&self, old: &PeerState, addr: PeerAddr, reason: DisconnectReason) {
        old.end(reason);
        self.emit(PeerEvent::Disconnected { addr, reason });
    }

    /// Publish a lifecycle event; nobody listening is fine.
    pub fn emit(&self, event: PeerEvent) {
        let _ = self.events.send(event);
    }

    /// Drop `addr` on request, telling it so when a secure session existed.  Returns
    /// `false` when there was no such peer.
    pub fn remove_peer(&self, addr: PeerAddr) -> bool {
        #[cfg(feature = "security")]
        self.pending.lock().remove(&addr);
        let Some(old) = self.forget_peer(addr) else {
            return false;
        };
        #[cfg(feature = "security")]
        {
            self.send_close(&old, crate::CloseReason::Removed);
            // The session was the only one with its key: dials of the key at other
            // addresses and sessions the remote has started would bring it back.
            if let Some(key) = old.remote_static_key() {
                crate::handshake::cancel_dials(self, &key);
                for index in self.unconfirmed.lock().remove_key(&key) {
                    self.by_index.remove(&index);
                }
            }
        }
        self.disconnected(&old, addr, DisconnectReason::Removed);
        true
    }

    /// The session with remote static key `key`, if one is installed somewhere other than
    /// `except`.
    #[cfg(feature = "security")]
    pub fn session_with_key(&self, key: &[u8; 32], except: PeerAddr) -> Option<Arc<PeerState>> {
        self.by_key
            .get(key)
            .map(|r| r.value().clone())
            .filter(|p| p.addr() != except && p.has_channel() && self.is_current(p))
    }

    /// A newer session with the same remote key took over from `old`: tell the remote
    /// ([`CloseReason::Replaced`](crate::CloseReason::Replaced)), drop its state and report
    /// it.  With `keep_live`, a [`ZudpConn`](crate::ZudpConn) following `old` moves on to
    /// the new session instead of ending.  `false` when `old` was no longer current.
    #[cfg(feature = "security")]
    pub fn supersede(&self, old: &Arc<PeerState>, keep_live: bool) -> bool {
        let addr = old.addr();
        if self
            .peers
            .remove_if(&addr, |_, p| Arc::ptr_eq(p, old))
            .is_none()
        {
            return false;
        }
        self.unindex(old);
        self.send_close(old, crate::CloseReason::Replaced);
        tracing::debug!(target: "zudp::engine", peer = %addr, "session replaced by a newer one with the same key");
        if !keep_live {
            old.end(DisconnectReason::Replaced);
        }
        self.emit(PeerEvent::Disconnected {
            addr,
            reason: DisconnectReason::Replaced,
        });
        true
    }

    /// End `peer`'s session because we no longer want it: tell the remote (`Close`,
    /// [`CloseReason::Removed`](crate::CloseReason::Removed)), drop its state and report
    /// it as removed.  `false` when `peer` was no longer the live state for its address.
    #[cfg(feature = "security")]
    pub fn end_session(&self, peer: &Arc<PeerState>) -> bool {
        let addr = peer.addr();
        if self
            .peers
            .remove_if(&addr, |_, p| Arc::ptr_eq(p, peer))
            .is_none()
        {
            return false;
        }
        self.unindex(peer);
        self.send_close(peer, crate::CloseReason::Removed);
        self.disconnected(peer, addr, DisconnectReason::Removed);
        true
    }

    /// `key` is no longer allowed: end its handshakes in progress and every session with
    /// it, direct, relayed or punched.  The caller has already taken it off the list, so
    /// a handshake finishing meanwhile is refused when it installs.
    #[cfg(feature = "security")]
    pub fn revoke_key(&self, key: &[u8; 32]) {
        crate::handshake::cancel_for_key(self, key);
        for index in self.unconfirmed.lock().remove_key(key) {
            self.by_index.remove(&index);
        }
        let holders: Vec<Arc<PeerState>> = self
            .peers
            .iter()
            .filter(|r| r.value().remote_static_key().as_ref() == Some(key))
            .map(|r| r.value().clone())
            .collect();
        for peer in holders {
            if self.end_session(&peer) {
                tracing::info!(target: "zudp::engine", "session ended — key revoked");
            }
        }
    }

    /// Tell `peer` its session is over, best effort: [`CLOSE_COPIES`] `Close` frames, each
    /// sealed under its own nonce, sent at once without waiting (this runs where nothing
    /// can be awaited, such as a socket being dropped).  Nothing is sent without a session
    /// key: a `Close` is never valid in plaintext.
    #[cfg(feature = "security")]
    pub fn send_close(&self, peer: &PeerState, reason: crate::CloseReason) {
        let sock = self.get_socket();
        for (datagram, dest) in self.close_notices(peer, reason) {
            if !sock.try_send_to(&datagram, dest) {
                tracing::debug!(target: "zudp::engine", peer = %peer.addr(), "close notice not sent");
            }
        }
    }

    /// The [`CLOSE_COPIES`] sealed `Close` datagrams that end `peer`'s session, and where
    /// they go; none without a session key, as a `Close` is never valid in plaintext.
    #[cfg(feature = "security")]
    fn close_notices(
        &self,
        peer: &PeerState,
        reason: crate::CloseReason,
    ) -> Vec<(Bytes, SocketAddr)> {
        let Some(key) = peer.sending_key() else {
            return Vec::new();
        };
        let plain = Frame::Close {
            reason: reason.code(),
        }
        .encode();
        (0..CLOSE_COPIES)
            .map_while(|_| {
                let mut buf = BytesMut::with_capacity(plain.len() + crate::frame::SEAL_OVERHEAD);
                buf.extend_from_slice(&plain);
                seal_with(&key, buf).and_then(|wire| self.outbound(peer, wire))
            })
            .collect()
    }

    /// Every session, relayed ones first: their notices travel over relay sessions that
    /// must still exist when they are sent.
    fn sessions_for_close(&self) -> Vec<Arc<PeerState>> {
        let mut peers: Vec<Arc<PeerState>> = self.peers.iter().map(|r| r.value().clone()).collect();
        peers.sort_by_key(|p| !p.addr().is_relayed());
        peers
    }

    /// End every session for `reason`: send each secure peer its `Close` notices, waiting
    /// for the socket to take every one, then drop the session and report it removed.
    pub async fn close_all(&self, reason: crate::CloseReason) {
        let sock = self.get_socket();
        for peer in self.sessions_for_close() {
            #[cfg(feature = "security")]
            for (datagram, dest) in self.close_notices(&peer, reason) {
                if let Err(e) = sock.send_to(&datagram, dest).await {
                    tracing::debug!(target: "zudp::engine", "close notice not sent: {e}");
                }
            }
            #[cfg(not(feature = "security"))]
            let _ = (&sock, reason);
            let addr = peer.addr();
            if self
                .peers
                .remove_if(&addr, |_, p| Arc::ptr_eq(p, &peer))
                .is_some()
            {
                self.unindex(&peer);
                self.disconnected(&peer, addr, DisconnectReason::Removed);
            }
        }
    }

    /// [`close_all`](Self::close_all) where nothing can be awaited: the notices of at most
    /// `limit` sessions, each sent only if the socket takes it at once.
    #[cfg(feature = "security")]
    pub fn close_all_now(&self, reason: crate::CloseReason, limit: usize) {
        for peer in self.sessions_for_close().iter().take(limit) {
            self.send_close(peer, reason);
        }
    }

    /// `true` while `peer` is still the live state for its address.
    #[cfg(feature = "security")]
    pub fn is_current(&self, peer: &Arc<PeerState>) -> bool {
        self.peers
            .get(&peer.addr())
            .is_some_and(|p| Arc::ptr_eq(p.value(), peer))
    }

    /// The datagram that carries `wire` to `peer` along its current path, and where to
    /// send it.  `None` when the path is gone (a relayed peer whose relay session ended).
    pub fn outbound(&self, peer: &PeerState, wire: Bytes) -> Option<(Bytes, SocketAddr)> {
        #[cfg(feature = "security")]
        if let Some(direct) = peer.direct_path() {
            return Some((wire, direct));
        }
        self.outbound_to(peer.addr(), wire)
    }

    /// The address `peer`'s datagrams go to when that is straight to it (a direct peer, or a
    /// relayed peer on a punched path); `None` while they go through a relay.
    pub fn direct_destination(&self, peer: &PeerState) -> Option<SocketAddr> {
        #[cfg(feature = "security")]
        if let Some(direct) = peer.direct_path() {
            return Some(direct);
        }
        peer.addr().direct()
    }

    /// Like [`outbound`](Self::outbound) for a peer that may have no state yet (handshakes).
    pub fn outbound_to(&self, to: PeerAddr, wire: Bytes) -> Option<(Bytes, SocketAddr)> {
        match to {
            PeerAddr::Direct(addr) => Some((wire, addr)),
            #[cfg(feature = "security")]
            PeerAddr::Relayed { relay, key } => crate::relay::via(self, relay, key, wire),
            #[cfg(not(feature = "security"))]
            PeerAddr::Relayed { .. } => None,
        }
    }

    /// Send `wire` to `peer` along its current path (a punched direct path included),
    /// logging a failure.
    pub async fn send_to_peer(&self, peer: &PeerState, wire: Bytes, what: &'static str) {
        let routed = self.outbound(peer, wire);
        self.send_routed(peer.addr(), routed, what).await;
    }

    /// Like [`send_to_peer`](Self::send_to_peer) for a peer that may have no state yet.
    pub async fn send_to_addr(&self, to: PeerAddr, wire: Bytes, what: &'static str) {
        let peer = self.peers.get(&to).map(|r| r.value().clone());
        match peer {
            Some(peer) => self.send_to_peer(&peer, wire, what).await,
            None => self.send_handshake(to, wire, what).await,
        }
    }

    /// Send a handshake message to `to`: always along the handle's own route (through the
    /// relay for a relayed peer), never along a punched path, which belongs to the session
    /// being replaced.
    pub async fn send_handshake(&self, to: PeerAddr, wire: Bytes, what: &'static str) {
        let routed = self.outbound_to(to, wire);
        self.send_routed(to, routed, what).await;
    }

    async fn send_routed(
        &self,
        to: PeerAddr,
        routed: Option<(Bytes, SocketAddr)>,
        what: &'static str,
    ) {
        let Some((datagram, dest)) = routed else {
            tracing::debug!(target: "zudp::engine", peer = %to, what, "no path to peer");
            return;
        };
        if let Err(e) = self.get_socket().send_to(&datagram, dest).await {
            tracing::warn!(target: "zudp::engine", what, "send failed: {e}");
        }
    }
}

/// Spawn the engine background task and return the inbound receiver.
///
/// `shutdown_rx` resolves when the caller drops the paired `oneshot::Sender`; the engine
/// then drains in-flight retransmits and exits cleanly.
///
/// Each item on the returned channel is `(payload_bytes, sender_addr, stream_id)`.
pub(crate) fn spawn(
    inner: Arc<EngineInner>,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> mpsc::Receiver<(Bytes, PeerAddr, u16)> {
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_CAP);
    tokio::spawn(run(inner, inbound_tx, shutdown_rx));
    inbound_rx
}

async fn run(
    inner: Arc<EngineInner>,
    inbound_tx: mpsc::Sender<(Bytes, PeerAddr, u16)>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) {
    // Keyed by (peer_addr, stream_id) so each stream has independent reorder + reassembly.
    let mut recv_states = RecvStates::default();
    let keepalive_interval = inner.config.keepalive_interval;
    let sent_prune_age = inner.config.sent_prune_age;

    let mut rate_limiter = crate::rate::RateLimiter::new(
        inner.config.max_pps_per_ip,
        (inner.config.max_pps_per_ip / 5.0).max(1.0),
    );

    // Bounded pool for NACK retransmit tasks.  Each task may sleep for CC pacing, so
    // they are spawned off the recv loop to avoid stalling it — but the pool is capped
    // to prevent unbounded task accumulation under heavy loss or adversarial NACKs.
    // Handshakes get their own budget so a data flood from an IP cannot starve that IP's
    // reconnect, while a handshake flood still cannot exhaust the engine.
    #[cfg(feature = "security")]
    let mut handshake_limiter = HandshakeBudget::new(inner.config.handshake_load_limit);
    #[cfg(not(feature = "security"))]
    let mut handshake_limiter = HandshakeBudget::new(0.0);

    let mut retransmit_tasks: JoinSet<()> = JoinSet::new();

    // Local recv socket; replaced in-place when the socket is rebound.
    let mut recv_sock = inner.get_socket();
    let mut recv_bufs = socket::RecvBuffers::new(inner.config.recv_buffers);
    let mut datagrams: Vec<(BytesMut, SocketAddr)> = Vec::new();
    let mut batch: Vec<(Received, SocketAddr)> = Vec::new();
    #[cfg(feature = "security")]
    let mut opener = crate::opener::BatchOpener::new(inner.config.decrypt_threads);
    let mut recv_errors: u32 = 0;

    // Often enough for keepalives and for rekeying well inside a key's lifetime.
    #[cfg(feature = "security")]
    let tick = (keepalive_interval / 4).min(inner.config.rekey_after / 8);
    #[cfg(not(feature = "security"))]
    let tick = keepalive_interval / 4;
    let mut ticker = time::interval(tick.max(Duration::from_millis(10)));

    let probe_every = inner
        .config
        .dead_path_after
        .map(|after| (after / DEAD_PATH_PROBES).max(Duration::from_millis(10)));
    let probe_sleep = time::sleep(Duration::ZERO);
    tokio::pin!(probe_sleep);
    let mut probing = false;

    // When the inbound queue ran low on room; reading pauses until it drains back above
    // `INBOUND_LOW_WATER` or `MAX_READ_PAUSE` passes, once per time it runs low.
    let mut queue_low_since: Option<time::Instant> = None;

    // One timer for every receive stream's acknowledgement and NACK deadlines, moved only
    // when the earliest deadline changes rather than set up again on every pass.
    let rx_sleep = time::sleep(Duration::ZERO);
    tokio::pin!(rx_sleep);
    let mut rx_deadline: Option<Instant> = None;

    loop {
        // Reap completed retransmit tasks without blocking.
        while retransmit_tasks.try_join_next().is_some() {}

        let read_resumes = if inbound_tx.capacity() < INBOUND_LOW_WATER {
            *queue_low_since.get_or_insert_with(time::Instant::now) + MAX_READ_PAUSE
        } else {
            queue_low_since = None;
            time::Instant::now()
        };
        // A closed channel never drains: reading on drops what arrives.
        let paused = queue_low_since.is_some()
            && time::Instant::now() < read_resumes
            && !inbound_tx.is_closed();
        if recv_states.wake != rx_deadline {
            rx_deadline = recv_states.wake;
            if let Some(at) = rx_deadline {
                rx_sleep.as_mut().reset(time::Instant::from_std(at));
            }
        }

        tokio::select! {
            biased;

            _ = &mut shutdown_rx => {
                *inner.shutdown_reason.lock() = Some("shutdown requested".into());
                tracing::info!(target: "zudp::engine", "graceful shutdown — draining retransmits");
                break;
            }

            // Room in the queue again, or the pause is over: read on.  A queue that stays
            // low past the pause is read as before, dropping what does not fit.
            _ = inbound_tx.reserve_many(INBOUND_LOW_WATER), if paused => {}
            () = time::sleep_until(read_resumes), if paused => {}

            result = recv_sock.recv_batch(&mut recv_bufs, &mut datagrams), if !paused => {
                match result {
                    Ok(()) => {
                        recv_errors = 0;
                        // One clock reading for the batch: key lifetimes and liveness.
                        let now = Instant::now();
                        batch.extend(datagrams.drain(..).map(|(data, from)| (Received::Raw(data), from)));
                        #[cfg(feature = "security")]
                        opener.open(&inner, &mut batch, now);
                        for (received, from) in batch.drain(..) {
                            match received {
                                Received::Raw(data) => {
                                    if inner.config.max_pps_per_ip > 0.0
                                        && !admit(&inner, &data, from, &mut rate_limiter)
                                    {
                                        tracing::trace!(target: "zudp::engine", %from, "rate limited");
                                        inner.dropped_rate_limited.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    handle_incoming(
                                        data, from, now, &inner, &inbound_tx,
                                        &mut recv_states,
                                        &mut retransmit_tasks,
                                        &mut handshake_limiter,
                                    ).await;
                                }
                                // Secure frames are never rate limited.
                                #[cfg(feature = "security")]
                                Received::Opened(opened) => {
                                    let Some(session) = opener.session(opened.slot).cloned() else {
                                        continue;
                                    };
                                    handle_opened(
                                        opened, session, from, now, &inner, &inbound_tx,
                                        &mut recv_states,
                                        &mut retransmit_tasks,
                                    ).await;
                                }
                                #[cfg(feature = "security")]
                                Received::Forged => {}
                            }
                        }
                    }
                    Err(e) if socket::is_transient_recv_error(&e) => {
                        tracing::debug!(target: "zudp::engine", "transient recv error ignored: {e}");
                    }
                    Err(e) => {
                        recv_errors += 1;
                        tracing::warn!(target: "zudp::engine", errors = recv_errors, "recv error: {e}");
                        if recv_errors < REBIND_AFTER_ERRORS || inner.config.port != 0 {
                            // A requested port is never given up: keep retrying the socket.
                            time::sleep(RECV_ERROR_BACKOFF * recv_errors.min(50)).await;
                            continue;
                        }
                        recv_errors = 0;
                        match rebind_socket(&inner).await {
                            Ok(new_sock) => {
                                recv_sock = new_sock;
                                // Ping all known peers so they can migrate our address.
                                ping_all_peers(&inner, &recv_sock).await;
                            }
                            Err(bind_err) => {
                                let reason = format!("socket rebind failed: {bind_err}");
                                tracing::error!(target: "zudp::engine", "{reason}");
                                *inner.shutdown_reason.lock() = Some(reason);
                                break;
                            }
                        }
                    }
                }
            }

            () = &mut rx_sleep, if rx_deadline.is_some() => {
                fire_rx_timers(&inner, &mut recv_states).await;
            }

            // On a closed channel this is ready at once and the retry drops what is held.
            permit = inbound_tx.reserve(), if inner.delivery_stalled.load(Ordering::Relaxed) => {
                drop(permit);
                inner.delivery_stalled.store(false, Ordering::Relaxed);
                drain_all_streams(&inner, &mut recv_states, &inbound_tx);
            }

            () = inner.sent_unanswered.notified(), if !probing => {
                if let Some(every) = probe_every {
                    probing = true;
                    probe_sleep.as_mut().reset(time::Instant::now() + every);
                }
            }

            () = &mut probe_sleep, if probing => {
                // Cleared before looking: what is sent meanwhile asks again.
                inner.unanswered.store(false, Ordering::Release);
                probing = false;
                if let Some(every) = probe_every
                    && probe_silent(&inner, every)
                {
                    inner.unanswered.store(true, Ordering::Release);
                    probing = true;
                    probe_sleep.as_mut().reset(time::Instant::now() + every);
                }
            }

            _ = ticker.tick() => {
                handshake_limiter.tick_prune();
                run_background(
                    &inner, &mut recv_states, &mut rate_limiter, keepalive_interval, sent_prune_age,
                );
            }
        }
    }

    // Drain in-flight retransmits before the socket closes.
    retransmit_tasks.shutdown().await;
    // Parked retransmission timers and waiting senders hold their peers: release them.
    for peer in inner.peers.iter() {
        peer.value().retire();
    }
    tracing::info!(target: "zudp::engine", "engine task exited");
}

/// Replace a failing ephemeral-port socket with a fresh one on a new ephemeral port.
///
/// On success, replaces `inner.socket` so future `send_to` calls use the new interface.
async fn rebind_socket(inner: &Arc<EngineInner>) -> Result<RawSocket, crate::Error> {
    let old_local = inner.get_socket().local_addr()?;
    let mut new_sock = RawSocket::bind(
        SocketAddr::new(old_local.ip(), 0),
        inner.config.fragmentation,
        inner.config.recv_buffers.gro(),
        inner.config.socket_hook.as_ref(),
    )
    .await?;
    new_sock.adopt_blocklist(&inner.get_socket());
    let new_addr = new_sock.local_addr()?;
    *inner.socket.write() = new_sock.clone();
    tracing::info!(target: "zudp::engine", "socket rebound");
    tracing::debug!(target: "zudp::engine", old = %old_local, new = %new_addr, "rebound addresses");
    Ok(new_sock)
}

/// Send a Ping carrying our session ID to every known peer so they update our address.
async fn ping_all_peers(inner: &Arc<EngineInner>, sock: &RawSocket) {
    let now_ms = now_micros();
    let peers: Vec<Arc<PeerState>> = inner.peers.iter().map(|r| r.value().clone()).collect();
    for peer in peers {
        let Some(ping) = secure_frame(
            inner,
            &peer,
            Frame::Ping {
                echo: now_ms,
                session_id: inner.instance_id,
            },
        ) else {
            continue;
        };
        let Some((datagram, dest)) = inner.outbound(&peer, ping) else {
            continue;
        };
        if let Err(e) = sock.send_to(&datagram, dest).await {
            tracing::warn!(target: "zudp::engine", "post-rebind ping failed: {e}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_incoming(
    data: BytesMut,
    from: SocketAddr,
    now: Instant,
    inner: &Arc<EngineInner>,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
    recv_states: &mut RecvStates,
    retransmit_tasks: &mut JoinSet<()>,
    #[cfg_attr(
        not(feature = "security"),
        expect(unused_variables, reason = "handshakes need the security feature")
    )]
    handshake_budget: &mut HandshakeBudget,
) {
    let frame = match Frame::decode(data) {
        Ok(f) => f,
        Err(e) => {
            tracing::debug!(target: "zudp::engine", "bad frame: {e}");
            return;
        }
    };

    let known_peer = inner
        .peers
        .get(&PeerAddr::Direct(from))
        .map(|r| r.value().clone());
    // On a secured socket only authenticated frames count as signs of life.
    if let Some(peer) = &known_peer
        && !inner.secured()
    {
        peer.mark_seen_at(now);
    }

    #[cfg(feature = "security")]
    {
        match frame {
            Frame::Handshake {
                step,
                version,
                payload,
                cookie_mac,
            } => {
                if crate::handshake::refused(inner, step, &payload) {
                    return;
                }
                if inner.config.max_pps_per_ip > 0.0 && !handshake_budget.allow(inner, from) {
                    tracing::trace!(target: "zudp::engine", %from, "handshake rate limited");
                    inner.dropped_rate_limited.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                if crate::handshake::is_initiation(step)
                    && !initiation_admitted(inner, from, step, &payload, cookie_mac)
                {
                    send_cookie_reply(inner, from, &payload).await;
                    return;
                }
                handle_handshake(step, version, &payload, PeerAddr::Direct(from), inner).await;
            }
            Frame::CookieReply { echo, cookie } => {
                let resend = crate::handshake::on_cookie_reply(inner, from, &echo, &cookie);
                if let Some(wire) = resend {
                    inner
                        .send_handshake(PeerAddr::Direct(from), wire, "initiation with cookie")
                        .await;
                }
            }
            Frame::Secure {
                index,
                nonce,
                ciphertext,
            } => {
                let Some((peer, addr, inner_frame)) =
                    open_secure(inner, from, now, index, nonce, ciphertext, recv_states).await
                else {
                    return;
                };
                if !deliver_secure(
                    peer,
                    addr,
                    inner_frame,
                    inner,
                    inbound_tx,
                    recv_states,
                    retransmit_tasks,
                )
                .await
                {
                    return;
                }
            }
            Frame::SessionUnknown { index } => {
                on_session_unknown(inner, PeerAddr::Direct(from), index);
            }
            frame => {
                if inner.secured() && !plaintext_allowed(&frame) {
                    tracing::trace!(target: "zudp::engine", peer = %from, "plaintext frame on a secured socket dropped");
                    inner
                        .dropped_unauthenticated
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                dispatch_frame(
                    frame,
                    PeerAddr::Direct(from),
                    known_peer
                        .as_ref()
                        .filter(|p| p.addr() == PeerAddr::Direct(from)),
                    inner,
                    inbound_tx,
                    recv_states,
                    retransmit_tasks,
                )
                .await;
            }
        }
        announce_plain_peer(inner, PeerAddr::Direct(from));
    }

    #[cfg(not(feature = "security"))]
    dispatch_frame(
        frame,
        PeerAddr::Direct(from),
        known_peer
            .as_ref()
            .filter(|p| p.addr() == PeerAddr::Direct(from)),
        inner,
        inbound_tx,
        recv_states,
        retransmit_tasks,
    )
    .await;

    #[cfg(not(feature = "security"))]
    announce_plain_peer(inner, PeerAddr::Direct(from));
}

/// Handle a `Secure` frame the [`BatchOpener`](crate::opener::BatchOpener) authenticated,
/// exactly as [`handle_incoming`] would have handled it at this point of the batch.
#[cfg(feature = "security")]
#[expect(
    clippy::too_many_arguments,
    reason = "the receive loop's state, as dispatch_frame takes it"
)]
async fn handle_opened(
    opened: crate::opener::Opened,
    session: Session,
    from: SocketAddr,
    now: Instant,
    inner: &Arc<EngineInner>,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
    recv_states: &mut RecvStates,
    retransmit_tasks: &mut JoinSet<()>,
) {
    let crate::opener::Opened {
        slot: _,
        index,
        nonce,
        plain,
    } = opened;
    // The batch was opened ahead of the frames before this one, and handling those may
    // have retired its key: answer as if it had been looked up only now.
    let current = inner
        .by_index
        .get(&index)
        .map(|r| Arc::ptr_eq(&r.value().channel, &session.channel));
    match current {
        Some(true) => {}
        Some(false) => {
            tracing::debug!(target: "zudp::engine", peer = %session.peer.addr(), "secure frame for a replaced key dropped");
            return;
        }
        None => {
            if !crate::handshake::is_pending_index(inner, index) {
                send_session_unknown(inner, PeerAddr::Direct(from), index).await;
            }
            return;
        }
    }
    if !session.channel.accept(nonce) {
        tracing::debug!(target: "zudp::engine", peer = %session.peer.addr(), "secure frame was replayed");
        return;
    }
    let Some((peer, addr, inner_frame)) =
        authenticated_secure(inner, from, now, session, nonce, plain, recv_states).await
    else {
        return;
    };
    if deliver_secure(
        peer,
        addr,
        inner_frame,
        inner,
        inbound_tx,
        recv_states,
        retransmit_tasks,
    )
    .await
    {
        announce_plain_peer(inner, PeerAddr::Direct(from));
    }
}

/// Hand the inner frame of an opened `Secure` frame on: through the relay layer, then to
/// [`dispatch_frame`].  `false` when the relay layer consumed or dropped it.
#[cfg(feature = "security")]
async fn deliver_secure(
    peer: Arc<PeerState>,
    addr: PeerAddr,
    inner_frame: Frame,
    inner: &Arc<EngineInner>,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
    recv_states: &mut RecvStates,
    retransmit_tasks: &mut JoinSet<()>,
) -> bool {
    let Some((peer, addr, inner_frame)) = crate::relay::open(inner, peer, addr, inner_frame).await
    else {
        return false;
    };
    if let Frame::Close { reason } = inner_frame {
        on_close(inner, &peer, reason.into());
        return false;
    }
    // Dispatch under the session's (possibly just migrated) address so a late datagram
    // from the old address does not split its state.
    dispatch_frame(
        inner_frame,
        addr,
        Some(&peer),
        inner,
        inbound_tx,
        recv_states,
        retransmit_tasks,
    )
    .await;
    true
}

/// Act on one frame from `from`.  `known`, when given, is the session whose address is
/// `from`: callers read the address once per frame and pass both down.
// All parameters are genuinely distinct state that the frame dispatch needs to mutate or read;
// grouping them into a context struct would add complexity without architectural benefit.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn dispatch_frame(
    frame: Frame,
    from: PeerAddr,
    known: Option<&Arc<PeerState>>,
    inner: &Arc<EngineInner>,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
    recv_states: &mut RecvStates,
    retransmit_tasks: &mut JoinSet<()>,
) {
    match frame {
        Frame::Datagram(payload) => {
            let peer = match known {
                Some(peer) => peer.clone(),
                None => data_peer(inner, from).await,
            };
            peer.rx_bytes
                .fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
            if inbound_tx.try_send((payload, from, 0)).is_err() {
                tracing::debug!(target: "zudp::engine", "inbound channel full — dropping datagram");
            }
        }

        #[cfg(feature = "security")]
        Frame::LaneDatagram(payload) => {
            let Some(peer) = known else { return };
            peer.rx_bytes
                .fetch_add(payload.len() as u64, std::sync::atomic::Ordering::Relaxed);
            if inbound_tx.try_send((payload, from, 0)).is_err() {
                tracing::debug!(target: "zudp::engine", "inbound channel full — dropping datagram");
            }
        }

        #[cfg(feature = "security")]
        Frame::QueueProbe { sent } => {
            if let Some(peer) = known {
                let reply = Frame::QueueReply {
                    sent,
                    arrived: crate::peer::micros_now(),
                    received: peer.rx_bytes.load(Ordering::Relaxed),
                };
                if let Some(wire) = secure_frame(inner, peer, reply) {
                    inner.send_to_peer(peer, wire, "queue reply").await;
                }
            }
        }

        #[cfg(feature = "security")]
        Frame::QueueReply {
            sent,
            arrived,
            received,
        } => {
            if let Some(peer) = known {
                peer.queue.replied(sent, arrived, received);
            }
        }

        #[cfg(feature = "security")]
        Frame::LaneOpen { token, lane } => {
            // Answered over the session's path, one frame for one frame: nothing ever goes
            // to an address only a lane showed.
            if let Some(peer) = known
                && let Some(ack) = secure_frame(inner, peer, Frame::LaneAck { token, lane })
            {
                inner.send_to_peer(peer, ack, "lane ack").await;
            }
        }

        #[cfg(feature = "security")]
        Frame::LaneAck { token, lane } => {
            if let Some(peer) = known {
                peer.lanes.confirmed(token, lane);
            }
        }

        Frame::Stream {
            seq,
            stream_id,
            payload,
        } => {
            let peer = data_peer(inner, from).await;
            ingest_reliable(
                inner,
                &peer,
                from,
                stream_id,
                seq,
                Inbound::Data(payload),
                recv_states,
                inbound_tx,
            )
            .await;
        }

        Frame::Nack { stream_id, seqs } => {
            let Some(peer) = inner.peers.get(&from).map(|r| r.value().clone()) else {
                return;
            };
            // Frames are only marked as resent once they will be: a NACK that finds the
            // pool full leaves them to the receiver's next NACK.
            if retransmit_tasks.len() >= MAX_RETRANSMIT_TASKS {
                tracing::debug!(
                    target: "zudp::engine", stream_id,
                    cap = MAX_RETRANSMIT_TASKS,
                    "retransmit pool full — NACK left for its repeat"
                );
                return;
            }
            let to_retransmit = peer.frames_for_retransmit(
                stream_id,
                &seqs,
                probe_timeout(&peer) / 2,
                TAIL_PROBE_MAX,
            );
            if to_retransmit.is_empty() {
                return;
            }
            // Spawn so the engine recv loop isn't stalled by CC pacing sleeps.
            let sock = inner.get_socket();
            let wires: Vec<(u64, Bytes, SocketAddr)> = to_retransmit
                .into_iter()
                .filter_map(|(seq, frame)| {
                    let (wire, dest) =
                        inner.outbound(&peer, seal_owned(inner, &peer, frame.plain())?)?;
                    Some((seq, wire, dest))
                })
                .collect();
            retransmit_tasks.spawn(async move {
                for (seq, wire, dest) in wires {
                    // Counted, not delayed: the flow-control window already bounds what is
                    // in flight, and a retransmission held back behind the debt new sends
                    // ran up would only stall the stream.
                    let _ = peer.cc.lock().consume(wire.len());
                    tracing::trace!(
                        target: "zudp::engine",
                        peer = %from, seq, stream_id,
                        "retransmit on NACK"
                    );
                    if let Err(e) = sock.send_to(&wire, dest).await {
                        tracing::debug!(target: "zudp::engine", "retransmit failed: {e}");
                    }
                }
            });
        }

        Frame::Ack {
            stream_id,
            next,
            window,
        } => {
            if let Some(peer) = known
                .cloned()
                .or_else(|| inner.peers.get(&from).map(|r| r.value().clone()))
            {
                peer.on_ack(stream_id, next, window);
            }
        }

        Frame::Ping { echo, session_id } => {
            let Some(peer) = observe_session(from, session_id, inner, recv_states, true) else {
                return;
            };
            let Some(pong) = secure_frame(
                inner,
                &peer,
                Frame::Pong {
                    echo,
                    session_id: inner.instance_id,
                },
            ) else {
                return;
            };
            inner.sent_to(&peer);
            inner.send_to_peer(&peer, pong, "pong").await;
        }

        Frame::Pong { echo, session_id } => {
            if let Some(peer) = observe_session(from, session_id, inner, recv_states, false) {
                // echo carries a µs timestamp; RTT is the round-trip in microseconds.
                let now_us = now_micros();
                if echo <= now_us {
                    let rtt_us = now_us - echo;
                    #[cfg(feature = "security")]
                    peer.queue.on_rtt(rtt_us);
                    let pacing_rate = {
                        let mut cc = peer.cc.lock();
                        cc.on_rtt_sample(rtt_us);
                        // Bounded to [10_000, 100_000_000] by the controller.
                        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                        let rate = cc.pacing_rate() as u64;
                        rate
                    };
                    tracing::debug!(
                        target: "zudp::engine",
                        peer = %from,
                        rtt_us,
                        pacing_rate,
                        "RTT sample"
                    );
                }
            }
        }

        Frame::Fragment {
            msg_id,
            frag_idx,
            frag_total,
            seq,
            stream_id,
            payload,
        } => {
            let peer = data_peer(inner, from).await;
            let inbound = Inbound::Fragment {
                msg_id,
                frag_idx,
                frag_total,
                data: payload,
            };
            ingest_reliable(
                inner,
                &peer,
                from,
                stream_id,
                seq,
                inbound,
                recv_states,
                inbound_tx,
            )
            .await;
        }

        Frame::MtuProbe { probe_id, .. } => {
            #[cfg(feature = "security")]
            if inner.config.handshake_mode == crate::HandshakeMode::IkOnly
                && !inner.peers.get(&from).is_some_and(|p| p.has_channel())
            {
                return;
            }
            if let Some(addr) = from.direct()
                && !inner
                    .mtu_ack_limiter
                    .lock()
                    .allow(crate::rate::network_of(addr.ip()))
            {
                return;
            }
            // Reflect probe_id in a tiny MtuAck — always gets through regardless of path MTU.
            // Plaintext when there is no session: the ack reveals nothing and probes precede it.
            let ack = inner
                .peers
                .get(&from)
                .and_then(|peer| secure_frame(inner, &peer, Frame::MtuAck { probe_id }))
                .unwrap_or_else(|| Frame::MtuAck { probe_id }.encode());
            inner.send_to_addr(from, ack, "mtu ack").await;
        }

        Frame::MtuAck { probe_id } => {
            if let Some(peer) = inner.peers.get(&from).map(|r| r.value().clone())
                && let Some(tx) = peer.probe_acks.lock().remove(&probe_id)
            {
                let _ = tx.send(());
            }
        }

        Frame::Probe { .. } | Frame::Beacon { .. } => {}

        // Relay frames only mean something inside a session with a direct peer, where
        // `relay::open` consumed them; plaintext ones are noise.
        // Path validation is handled where a relayed peer's direct frames are opened.
        #[cfg(feature = "security")]
        Frame::Via { .. }
        | Frame::ViaFrom { .. }
        | Frame::Unreachable { .. }
        | Frame::IntroRequest { .. }
        | Frame::Intro { .. }
        | Frame::PathChallenge { .. }
        | Frame::PathResponse { .. } => {}

        // Only means something inside the session it ends, where `deliver_secure` took it.
        #[cfg(feature = "security")]
        Frame::Close { .. } => {}

        // Handshake and Secure are handled before dispatch_frame is called.
        #[cfg(feature = "security")]
        Frame::Handshake { .. }
        | Frame::Secure { .. }
        | Frame::SessionUnknown { .. }
        | Frame::CookieReply { .. } => {}
    }
}

/// Match the engine instance id in a Ping or Pong from `from` to a peer.
///
/// Handles first contact, a familiar address, a restarted remote on the same address (its
/// state is reset), and a known remote seen from a new address (migration).  Returns
/// `None` only when `create` is false and nothing matched.
fn observe_session(
    from: PeerAddr,
    session_id: u64,
    inner: &Arc<EngineInner>,
    recv_states: &mut RecvStates,
    create: bool,
) -> Option<Arc<PeerState>> {
    if from.is_relayed() {
        // A relayed session is bounded by its handshake and never moves by instance id; the
        // same remote may well hold a direct session too, which owns its id in `sessions`.
        let peer = inner.peers.get(&from).map(|r| r.value().clone())?;
        peer.set_their_session_id(session_id);
        return Some(peer);
    }
    if let Some(peer) = inner.peers.get(&from).map(|r| r.value().clone()) {
        match peer.their_session_id() {
            Some(known) if known == session_id => return Some(peer),
            None => {
                // A state made by a data frame before the remote's id was known: if that id
                // belongs to a peer at another address, it is that peer arriving from here.
                if let Some(moved) = inner
                    .sessions
                    .get(&session_id)
                    .map(|r| r.value().clone())
                    .filter(|p| !Arc::ptr_eq(p, &peer) && p.addr() != from)
                {
                    migrate_peer(inner, &moved, from, recv_states);
                    return Some(moved);
                }
                peer.set_their_session_id(session_id);
                inner.sessions.insert(session_id, peer.clone());
                return Some(peer);
            }
            Some(_) if inner.secured() => {
                // With Noise, sessions are bounded by handshakes, not by this id.
                peer.set_their_session_id(session_id);
                inner.sessions.insert(session_id, peer.clone());
                return Some(peer);
            }
            Some(previous) => {
                tracing::info!(
                    target: "zudp::engine",
                    previous,
                    current = session_id,
                    "remote restarted — resetting its session"
                );
                let fresh = inner.replace_peer(from);
                fresh.set_their_session_id(session_id);
                fresh.announce();
                inner.emit(PeerEvent::Reset {
                    addr: from,
                    key: None,
                });
                inner.sessions.insert(session_id, fresh.clone());
                return Some(fresh);
            }
        }
    }

    if let Some(peer) = inner.sessions.get(&session_id).map(|r| r.value().clone()) {
        migrate_peer(inner, &peer, from, recv_states);
        return Some(peer);
    }

    if !create {
        return None;
    }
    let peer = inner.get_or_create_peer(from);
    peer.set_their_session_id(session_id);
    inner.sessions.insert(session_id, peer.clone());
    if let PeerAddr::Direct(addr) = from {
        spawn_mtu_probe(inner, addr);
    }
    Some(peer)
}

/// Move `peer` to `to`: re-key the peer table and its receive state, and re-probe the MTU.
///
/// Whatever state sat at `to` (a placeholder made by frames that arrived before we knew who
/// was sending) is discarded; anything it buffered is requested again on the moved state.
fn migrate_peer(
    inner: &Arc<EngineInner>,
    peer: &Arc<PeerState>,
    to: PeerAddr,
    recv_states: &mut RecvStates,
) {
    let old_addr = peer.addr();
    if old_addr == to {
        return;
    }
    tracing::info!(target: "zudp::engine", "peer address migrated");
    tracing::debug!(target: "zudp::engine", old = %old_addr, new = %to, "migration");
    peer.migrate_to(to);
    inner
        .peers
        .remove_if(&old_addr, |_, p| Arc::ptr_eq(p, peer));
    if let Some(placeholder) = inner.peers.insert(to, peer.clone())
        && !Arc::ptr_eq(&placeholder, peer)
    {
        inner.unindex(&placeholder);
    }
    // After the state that sat at `to` is gone: its untracking must not take this one's.
    #[cfg(feature = "relay")]
    if let Some(node) = &inner.relay
        && peer.has_channel()
    {
        node.untrack_session(old_addr);
        node.track_session(to);
    }
    recv_states.rekey(old_addr, to);
    peer.set_effective_mtu(0);
    if let PeerAddr::Direct(addr) = to {
        spawn_mtu_probe(inner, addr);
    }
    inner.emit(PeerEvent::Migrated { from: old_addr, to });
}

/// Fire-and-forget PLPMTUD probe toward `peer_addr`.
///
/// Spawned on first contact and on every migration so the server always knows the usable path
/// MTU — not just the client side (which probes inside `connect()`).
///
/// Only with [`Fragmentation::DontFragment`](crate::Fragmentation): when IP may fragment,
/// every probe up to the ceiling arrives in pieces and discovery would measure nothing, so
/// the configured `mtu` is used as is, like WireGuard's fixed interface MTU.
pub(crate) fn spawn_mtu_probe(inner: &Arc<EngineInner>, peer_addr: SocketAddr) {
    if inner.config.fragmentation == crate::Fragmentation::Allowed {
        return;
    }
    let weak = Arc::downgrade(inner);
    let initial_mtu = inner.config.mtu;
    let max_mtu = inner.config.max_mtu;
    let _mtu_probe = tokio::spawn(async move {
        let discovered = crate::mtu::probe(&weak, peer_addr, initial_mtu, max_mtu).await;
        let Some(inner) = weak.upgrade() else { return };
        let Some(discovered) = discovered else {
            tracing::debug!(target: "zudp::mtu", peer = %peer_addr, "no MTU probe answered — keeping configured MTU");
            return;
        };
        if let Some(p) = inner.peers.get(&PeerAddr::Direct(peer_addr)) {
            p.set_effective_mtu(discovered);
        }
        tracing::info!(
            target: "zudp::mtu",
            mtu = discovered,
            "path MTU discovered"
        );
    });
}

/// Encode `frame` and seal it for `peer`; see [`seal`].
fn secure_frame(inner: &EngineInner, peer: &PeerState, frame: Frame) -> Option<Bytes> {
    seal(inner, peer, &frame.encode())
}

/// Wrap an encoded frame for the wire.
///
/// With a Noise session it is encrypted under a fresh nonce (so retransmits never reuse
/// one).  Without a keypair it goes out as-is.  With a keypair but no session yet it returns
/// `None`: nothing but handshake traffic may leave a secured socket in plaintext.
pub(crate) fn seal(inner: &EngineInner, peer: &PeerState, plain: &Bytes) -> Option<Bytes> {
    #[cfg(feature = "security")]
    if peer.has_channel() {
        let mut buf = BytesMut::with_capacity(plain.len() + crate::frame::SEAL_OVERHEAD);
        buf.extend_from_slice(plain);
        return seal_owned(inner, peer, buf);
    }
    let _ = peer;
    (!inner.secured()).then(|| plain.clone())
}

/// [`seal`] for a plaintext frame the caller owns: encrypted in place, so a buffer with
/// [`crate::frame::SEAL_OVERHEAD`] bytes of spare capacity is never copied.
pub(crate) fn seal_owned(inner: &EngineInner, peer: &PeerState, plain: BytesMut) -> Option<Bytes> {
    #[cfg(feature = "security")]
    if let Some(channel) = peer.keys.read().current.as_ref() {
        return seal_with(channel, plain);
    }
    let _ = peer;
    (!inner.secured()).then(|| plain.freeze())
}

#[cfg(feature = "security")]
fn seal_with(channel: &crate::security::SecureChannel, mut plain: BytesMut) -> Option<Bytes> {
    let Some((nonce, tag)) = channel.seal_in_place(&mut plain) else {
        tracing::warn!(target: "zudp::engine", "session used up its nonces — frame dropped");
        return None;
    };
    plain.extend_from_slice(&tag);
    crate::frame::put_secure_trailer(&mut plain, nonce, channel.remote_index());
    Some(plain.freeze())
}

/// How the frames of one batch to a peer are sealed, decided once for the batch.
pub(crate) enum Sealer {
    /// No keypair on this socket: frames go out as they are.
    Plain,
    /// The peer's current key, with the key's lifetime checked against one clock reading
    /// for the whole batch.
    #[cfg(feature = "security")]
    Key {
        channel: Arc<crate::security::SecureChannel>,
        now: Instant,
    },
}

impl Sealer {
    /// `None` when nothing may be sent to `peer`: a secured socket without a session.
    pub(crate) fn for_peer(inner: &EngineInner, peer: &PeerState) -> Option<Self> {
        #[cfg(feature = "security")]
        if let Some(channel) = peer.sending_key() {
            return Some(Self::Key {
                channel,
                now: Instant::now(),
            });
        }
        let _ = peer;
        (!inner.secured()).then_some(Self::Plain)
    }

    /// Seal, in place, the plaintext frame that fills `buf` from `start` to its end: the
    /// ciphertext replaces it and the tag and `Secure` trailer are appended.  `false` when
    /// the key is used up or expired.
    #[cfg_attr(
        not(feature = "security"),
        allow(unused_variables, reason = "only a key uses the buffer")
    )]
    pub(crate) fn seal_tail(&self, buf: &mut BytesMut, start: usize) -> bool {
        match self {
            Self::Plain => true,
            #[cfg(feature = "security")]
            Self::Key { channel, now } => {
                let Some(plain) = buf.get_mut(start..) else {
                    return false;
                };
                let Some((nonce, tag)) = channel.seal_in_place_at(*now, plain) else {
                    tracing::warn!(target: "zudp::engine", "session key used up or expired — frame dropped");
                    return false;
                };
                buf.extend_from_slice(&tag);
                crate::frame::put_secure_trailer(buf, nonce, channel.remote_index());
                true
            }
        }
    }
}

/// Start the retransmission timer of `peer`'s `stream_id`: while frames are
/// unacknowledged, a probe timeout (`2 × srtt`, clamped) without any acknowledgement
/// resends the oldest and the newest of them, with the timeout doubling up to
/// [`TAIL_PROBE_MAX`] until something is acknowledged.  The oldest fills the hole a lost
/// frame left; the newest makes the receiver acknowledge (and NACK what is still missing),
/// so the stream recovers even when the frames after the loss, and every NACK, were lost
/// too.
///
/// Call when [`PeerState::queue`] says the timer is not running.  Once everything is
/// acknowledged it parks until the next send, and it ends with its session.
pub(crate) fn arm_retransmit(inner: &Arc<EngineInner>, peer: &Arc<PeerState>, stream_id: u16) {
    // Weak: a timer must not keep the socket bound after the engine stops.
    let weak = Arc::downgrade(inner);
    let peer = peer.clone();
    let Some(wake) = peer.probe_waker(stream_id) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if peer.is_retired() || weak.strong_count() == 0 {
                return;
            }
            match peer.probe(stream_id, probe_timeout(&peer), TAIL_PROBE_MAX) {
                // A send after the look leaves a permit, so it is never missed.
                crate::peer::Probe::Idle => wake.notified().await,
                crate::peer::Probe::Wait(wait) => tokio::time::sleep(wait).await,
                crate::peer::Probe::Resend(frames) => {
                    let Some(inner) = weak.upgrade() else {
                        return;
                    };
                    for (seq, frame) in frames {
                        send_tail_probe(&inner, &peer, &frame, stream_id, seq).await;
                    }
                }
            }
        }
    });
}

/// `2 × srtt`, clamped: the longer of the round trip pings measured and the one
/// acknowledgements measure, since pings only sample an idle session.
fn probe_timeout(peer: &PeerState) -> Duration {
    let ping = peer.cc.lock().srtt();
    ping.max(peer.ack_rtt()).map_or(TAIL_PROBE_DEFAULT, |srtt| {
        (srtt * 2).clamp(TAIL_PROBE_MIN, TAIL_PROBE_MAX)
    })
}

async fn send_tail_probe(
    inner: &Arc<EngineInner>,
    peer: &PeerState,
    frame: &crate::peer::SentFrame,
    stream_id: u16,
    seq: u64,
) {
    let Some(wire) = seal_owned(inner, peer, frame.plain()) else {
        return;
    };
    peer.cc.lock().consume(wire.len());
    tracing::debug!(target: "zudp::engine", peer = %peer.addr(), seq, stream_id, "tail loss probe");
    inner.send_to_peer(peer, wire, "tail loss probe").await;
}

/// Send a control frame of the reliability layer (`Ack`, `Nack`) to `to`: sealed in its
/// session, or in plaintext on a socket without security.
async fn send_control(inner: &Arc<EngineInner>, to: PeerAddr, frame: Frame) {
    let wire = match inner.peers.get(&to).map(|r| r.value().clone()) {
        Some(peer) => secure_frame(inner, &peer, frame),
        None => (!inner.secured()).then(|| frame.encode()),
    };
    let Some(wire) = wire else { return };
    inner.send_to_addr(to, wire, "reliability control").await;
}

#[allow(clippy::too_many_arguments)]
fn run_background(
    inner: &Arc<EngineInner>,
    recv_states: &mut RecvStates,
    rate_limiter: &mut crate::rate::RateLimiter,
    keepalive_interval: Duration,
    sent_prune_age: Duration,
) {
    let peer_timeout = inner.config.effective_peer_timeout();
    // Taken out of the table first: what follows removes and re-keys entries, which must
    // not happen under the table's own shard locks.
    let peers: Vec<Arc<PeerState>> = inner.peers.iter().map(|r| r.value().clone()).collect();
    let mut keepalives: Vec<(Bytes, SocketAddr)> = Vec::new();

    for peer in peers {
        if peer.since_seen() >= peer_timeout {
            time_out(inner, &peer);
            continue;
        }
        #[cfg(feature = "security")]
        {
            crate::relay::tick(inner, &peer);
            retire_keys(inner, &peer);
            crate::handshake::rekey_if_due(inner, &peer);
        }
        // Ping when we have been quiet, and also when they have: a peer that only receives
        // must still hear from us, and we must still hear from it, within the timeout.
        if (peer.since_sent() >= keepalive_interval || peer.since_seen() >= keepalive_interval)
            && let Some(keepalive) = ping_for(inner, &peer).and_then(|p| inner.outbound(&peer, p))
        {
            inner.sent_to(&peer);
            keepalives.push(keepalive);
        }
    }
    send_pings(inner, keepalives);

    recv_states.retain(|(addr, _), rx| {
        inner
            .peers
            .get(addr)
            .is_some_and(|p| p.generation == rx.generation)
    });
    let mut held = Vec::new();
    for ((addr, stream_id), rx) in &mut recv_states.streams {
        let before = (rx.held(), rx.frag.open());
        rx.frag.prune(sent_prune_age);
        if let Some(peer) = inner.peers.get(addr) {
            peer.track_recv_held(before.0, rx.held());
            peer.track_assemblies(before.1, rx.frag.open());
        }
        held.push((before.0, rx.held()));
        if rx.recv.prune_gap(sent_prune_age) {
            tracing::debug!(
                target: "zudp::engine",
                stream_id,
                "gap timeout — missing seq discarded, stream resyncing"
            );
        }
    }
    for (before, after) in held {
        recv_states.track(before, after);
    }

    rate_limiter.tick_prune();
    inner.mtu_ack_limiter.lock().tick_prune();

    #[cfg(feature = "relay")]
    if let Some(node) = &inner.relay {
        node.prune();
    }
    #[cfg(feature = "security")]
    {
        crate::handshake::expire(inner);
        // Long enough for an idle initiator's first keepalive to confirm the session.
        for index in inner.unconfirmed.lock().expire(peer_timeout) {
            inner.by_index.remove(&index);
        }
    }
    #[cfg(feature = "security")]
    {
        inner.hint_limiter.lock().tick_prune();
        inner.relayed_hs_limiter.lock().tick_prune();
        inner.relayed_hs_per_peer.lock().tick_prune();
    }
}

/// Drops `peer`, which has been silent for too long.
fn time_out(inner: &EngineInner, peer: &Arc<PeerState>) {
    let addr = peer.addr();
    if inner
        .peers
        .remove_if(&addr, |_, p| Arc::ptr_eq(p, peer))
        .is_some()
    {
        inner.unindex(peer);
        tracing::info!(target: "zudp::engine", "peer timed out");
        tracing::debug!(target: "zudp::engine", peer = %addr, "timed out");
        inner.disconnected(peer, addr, DisconnectReason::TimedOut);
    }
}

/// Sends `pings` in turn from one task, so a socket that is slow to take them never stalls
/// the receive loop.
fn send_pings(inner: &EngineInner, pings: Vec<(Bytes, SocketAddr)>) {
    if pings.is_empty() {
        return;
    }
    let sock = inner.get_socket();
    tokio::spawn(async move {
        for (ping, dest) in pings {
            if let Err(e) = sock.send_to(&ping, dest).await {
                tracing::warn!(target: "zudp::engine", "ping failed: {e}");
            }
        }
    });
}

/// Pings the peers that were sent something and have not answered for `every`, and gives
/// up the path of those that left [`DEAD_PATH_PROBES`] Pings in a row unanswered.  Returns
/// whether any peer still owes an answer.
fn probe_silent(inner: &Arc<EngineInner>, every: Duration) -> bool {
    let peers: Vec<Arc<PeerState>> = inner
        .peers
        .iter()
        .filter(|entry| entry.value().owes_answer())
        .map(|entry| entry.value().clone())
        .collect();
    let waiting = !peers.is_empty();
    let mut pings = Vec::new();
    for peer in peers {
        // A Ping of ours counts as sent, so a peer stays here until it is heard from.
        if peer.since_seen() < every {
            continue;
        }
        if peer.unanswered_probes() >= DEAD_PATH_PROBES {
            peer.forget_probes();
            #[cfg(feature = "security")]
            if crate::relay::leave_direct(inner, &peer, Duration::ZERO) {
                continue;
            }
            time_out(inner, &peer);
            continue;
        }
        if let Some(ping) = ping_for(inner, &peer).and_then(|ping| inner.outbound(&peer, ping)) {
            peer.probed();
            pings.push(ping);
        }
    }
    send_pings(inner, pings);
    waiting
}

fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u64, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

/// May a handshake initiation from `from` cost us a key exchange?  Yes with a valid
/// cookie MAC, or while initiations stay within the load limit.
#[cfg(feature = "security")]
fn initiation_admitted(
    inner: &EngineInner,
    from: SocketAddr,
    step: u8,
    payload: &[u8],
    cookie_mac: Option<[u8; crate::cookie::COOKIE_LEN]>,
) -> bool {
    if let Some(mac) = cookie_mac
        && inner.cookies.lock().verify(from, payload, &mac)
    {
        return true;
    }
    // An XX first message leaves half-open state behind: once that state fills half its
    // table, or what its source network may hold, only senders that prove their address
    // get more of it.
    if crate::handshake::is_xx_initiation(step)
        && (crate::handshake::half_open_crowded(inner)
            || crate::handshake::network_half_open_full(inner, from))
    {
        return false;
    }
    inner.initiation_budget.lock().allow(())
}

/// Ask the sender of an initiation we did not process to prove its address.  The reply is
/// smaller than the initiation, so it cannot amplify a spoofed flood.
#[cfg(feature = "security")]
async fn send_cookie_reply(inner: &EngineInner, to: SocketAddr, initiation: &[u8]) {
    // Every genuine first message starts with a 32-byte ephemeral key, which makes the
    // frame larger than the reply: a cookie never amplifies.
    if initiation.len() < 32 {
        return;
    }
    let Some(echo) = initiation
        .get(..crate::cookie::COOKIE_LEN)
        .and_then(|e| <[u8; 16]>::try_from(e).ok())
    else {
        return;
    };
    let cookie = inner.cookies.lock().cookie_for(to);
    tracing::debug!(target: "zudp::engine", peer = %to, "handshake load limit reached — asking for a cookie");
    let wire = Frame::CookieReply { echo, cookie }.encode();
    if let Err(e) = inner.get_socket().send_to(&wire, to).await {
        tracing::debug!(target: "zudp::engine", peer = %to, "cookie reply failed: {e}");
    }
}

/// Feed one handshake message to the driver, answer it, and install a finished session.
#[cfg(feature = "security")]
pub(crate) async fn handle_handshake(
    step: u8,
    version: u8,
    payload: &Bytes,
    from: PeerAddr,
    inner: &Arc<EngineInner>,
) {
    let (reply, done) = crate::handshake::on_message(inner, from, step, version, payload);
    let Some((established, waiters)) = done else {
        if let Some(reply) = reply {
            inner.send_handshake(from, reply, "handshake").await;
        }
        return;
    };
    // A dial of ours that finished after another session with the same key: that session
    // stays.  Nothing is ever sent under the new keys (no IK Ping, no XX msg3), so the
    // remote never takes this one up either.
    if established.initiator
        && established.install == crate::handshake::Install::Fresh
        && let Some(key) = established.remote_static
        && let Some(existing) = inner.session_with_key(&key, from)
    {
        tracing::debug!(target: "zudp::engine", peer = %from, existing = %existing.addr(), "dial finished after another session with the same key — keeping that one");
        settle_key(inner, &key, &existing, waiters);
        return;
    }
    let ik_initiator =
        established.initiator && established.pattern == crate::handshake::Pattern::Ik;
    let rekeyed = match established.install {
        crate::handshake::Install::Rekey(index) => rekey_session(inner, from, established, index),
        crate::handshake::Install::Fresh => Err(established),
    };
    let peer = match rekeyed {
        Ok(peer) => peer,
        Err(established) => match from {
            // One datagram proves nothing about where its sender lives: an IK session
            // opened toward us waits for its first frame before it becomes a peer.
            PeerAddr::Direct(addr)
                if !established.initiator
                    && established.pattern == crate::handshake::Pattern::Ik =>
            {
                hold_unconfirmed(inner, addr, established, waiters);
                if let Some(reply) = reply {
                    inner.send_handshake(from, reply, "handshake").await;
                }
                return;
            }
            _ => match install_session(inner, from, established) {
                Ok(peer) => peer,
                Err(kept) => {
                    if let Some(key) = kept.remote_static_key() {
                        settle_key(inner, &key, &kept, waiters);
                    }
                    return;
                }
            },
        },
    };
    // The key was checked when the handshake revealed it; it may have been revoked
    // since, before this session existed for the revocation to find.
    if !crate::handshake::key_allowed(inner, peer.remote_static_key()) {
        inner.end_session(&peer);
        crate::handshake::notify(waiters, || crate::handshake::Outcome::KeyMismatch);
        return;
    }
    if ik_initiator {
        // The reply proved the responder holds the keys; a first frame under them lets
        // it confirm the session (or start sending with a rekeyed key) at once.
        peer.mark_confirmed();
        if let Some(ping) = ping_for(inner, &peer) {
            peer.mark_sent();
            inner
                .send_to_peer(&peer, ping, "first ping under new keys")
                .await;
        }
    }
    match peer.remote_static_key() {
        Some(key) => settle_key(inner, &key, &peer, waiters),
        None => {
            crate::handshake::notify(waiters, || crate::handshake::Outcome::Ready(peer.clone()))
        }
    }
    if let Some(reply) = reply {
        inner.send_handshake(from, reply, "handshake").await;
    }
}

/// `peer` is the session with `key`: hand it to `waiters`, to every dial of a new session
/// with the key (wherever it goes) and to every dial waiting for the remote's session.
#[cfg(feature = "security")]
fn settle_key(
    inner: &EngineInner,
    key: &[u8; 32],
    peer: &Arc<PeerState>,
    mut waiters: crate::handshake::Waiters,
) {
    {
        let mut pending = inner.pending.lock();
        waiters.extend(crate::handshake::settle_dials(&mut pending, key));
        waiters.extend(inner.followers.lock().take(key));
    }
    crate::handshake::notify(waiters, || crate::handshake::Outcome::Ready(peer.clone()));
}

/// What a session the remote opened does to `rival`, the session we already hold with
/// the same key at another handle.
#[cfg(feature = "security")]
enum Rivalry {
    /// The remote's session takes over: the remote gave `rival` up (it restarted, or
    /// confirmed this one instead).
    Replace(Arc<PeerState>),
    /// We dialed the remote after its handshake reached us and our dial finished first:
    /// the remote's session is the stale one, and `rival` stays.
    Stale(Arc<PeerState>),
}

/// Decide between a session the remote opened with `key` (its handshake reached us at
/// `started`) and the session we already hold with the key at another handle.
#[cfg(feature = "security")]
fn rivalry(
    inner: &EngineInner,
    key: Option<[u8; 32]>,
    addr: PeerAddr,
    started: Instant,
) -> Option<Rivalry> {
    let rival = inner.session_with_key(&key?, addr)?;
    // Our dial only starts after a session the remote opens has reached us when we gave
    // up waiting for it, and then only our own session can be in use on both ends.
    if rival.is_initiator() && rival.installed_at() > started {
        Some(Rivalry::Stale(rival))
    } else {
        Some(Rivalry::Replace(rival))
    }
}

/// Tell the remote that the session `channel` keys, which it opened toward us at `to`, is
/// over: we keep another session with it.
#[cfg(feature = "security")]
fn refuse_stale(inner: &EngineInner, channel: &crate::security::SecureChannel, to: PeerAddr) {
    let plain = Frame::Close {
        reason: crate::CloseReason::Replaced.code(),
    }
    .encode();
    let sock = inner.get_socket();
    for _ in 0..CLOSE_COPIES {
        let mut buf = BytesMut::with_capacity(plain.len() + crate::frame::SEAL_OVERHEAD);
        buf.extend_from_slice(&plain);
        if let Some((datagram, dest)) =
            seal_with(channel, buf).and_then(|w| inner.outbound_to(to, w))
            && !sock.try_send_to(&datagram, dest)
        {
            tracing::debug!(target: "zudp::engine", peer = %to, "close notice not sent");
        }
    }
}

/// Install new keys for the live session our `index` names (responder) or whose remote
/// index is `index` (initiator), keeping everything else about it.  Hands `established`
/// back when there is no such session with the same remote key: it becomes a fresh one.
#[cfg(feature = "security")]
fn rekey_session(
    inner: &Arc<EngineInner>,
    from: PeerAddr,
    established: crate::handshake::Established,
    index: u32,
) -> Result<Arc<PeerState>, crate::handshake::Established> {
    let peer = if established.initiator {
        inner.peers.get(&from).map(|r| r.value().clone())
    } else {
        inner
            .by_index
            .get(&index)
            .map(|r| r.value().peer.clone())
            .filter(|p| p.addr() == from || (!from.is_relayed() && !p.addr().is_relayed()))
    };
    let Some(peer) = peer.filter(|p| {
        inner.is_current(p)
            && p.remote_static_key().is_some()
            && p.remote_static_key() == established.remote_static
    }) else {
        return Err(established);
    };
    if let Some(ts) = established.ik_timestamp {
        peer.set_ik_timestamp(ts);
    }
    let channel = established.channel;
    let retired = {
        let mut keys = peer.keys.write();
        if established.initiator {
            keys.rotate(channel.clone())
        } else {
            keys.stage(channel.clone()).into_iter().collect()
        }
    };
    for old in retired {
        inner.by_index.remove(&old.local_index());
    }
    inner.by_index.insert(
        channel.local_index(),
        Session {
            peer: peer.clone(),
            channel,
        },
    );
    tracing::debug!(target: "zudp::engine", peer = %peer.addr(), initiator = established.initiator, "session rekeyed");
    Ok(peer)
}

/// A frame authenticated under `channel`: a staged rekeyed key the peer now uses becomes
/// the one we send with.
#[cfg(feature = "security")]
pub(crate) fn on_authenticated(
    inner: &EngineInner,
    peer: &PeerState,
    channel: &Arc<crate::security::SecureChannel>,
) {
    // Nearly always nothing is staged: check under the shared lock, every frame.
    let staged = peer
        .keys
        .read()
        .next
        .as_ref()
        .is_some_and(|next| Arc::ptr_eq(next, channel));
    if !staged {
        return;
    }
    let retired = peer.keys.write().promote_if_next(channel);
    if let Some(old) = retired {
        inner.by_index.remove(&old.local_index());
    }
}

/// Forget keys of `peer` that are past their lifetime.
#[cfg(feature = "security")]
fn retire_keys(inner: &EngineInner, peer: &PeerState) {
    for old in peer.keys.write().retire_expired() {
        inner.by_index.remove(&old.local_index());
    }
}

/// Make `established` the live session for `addr`.  A session the remote opened takes
/// over from the session we held with the same key at another handle; when it is stale
/// instead (see [`rivalry`]), the remote is told so and the session that stays is the
/// error.
#[cfg(feature = "security")]
fn install_session(
    inner: &Arc<EngineInner>,
    addr: PeerAddr,
    established: crate::handshake::Established,
) -> Result<Arc<PeerState>, Arc<PeerState>> {
    let key = established.remote_static;
    let replaced = if established.initiator {
        None
    } else {
        match rivalry(inner, key, addr, established.started) {
            Some(Rivalry::Stale(rival)) => {
                refuse_stale(inner, &established.channel, addr);
                return Err(rival);
            }
            Some(Rivalry::Replace(rival)) => Some(rival),
            None => None,
        }
    };
    let had_session = inner.peers.get(&addr).is_some_and(|p| p.has_channel());
    // A new session starts on the relay; a punched path belonged to the old one.
    let was_punched = match addr {
        PeerAddr::Relayed { relay, .. } => inner
            .peers
            .get(&addr)
            .and_then(|p| p.direct_path())
            .map(|_| relay),
        PeerAddr::Direct(_) => None,
    };
    let peer = take_over(inner, addr, replaced.as_ref());
    if let Some(relay) = was_punched {
        inner.emit(PeerEvent::PathChanged {
            addr,
            path: crate::Path::Relayed(relay),
        });
    }
    let channel = established.channel;
    let opened = match (established.initiator, established.pattern) {
        (false, _) => crate::peer::Opened::ByRemote,
        (true, crate::handshake::Pattern::Xx) => crate::peer::Opened::Xx,
        (true, crate::handshake::Pattern::Ik) => crate::peer::Opened::Ik,
    };
    peer.set_channel(channel.clone(), key, established.finish_wire, opened);
    if let Some(ts) = established.ik_timestamp {
        peer.set_ik_timestamp(ts);
    }
    index_session(inner, addr, &peer, channel, key, had_session);
    tracing::debug!(target: "zudp::engine", peer = %addr, initiator = established.initiator, pattern = ?established.pattern, "Noise handshake complete");
    Ok(peer)
}

/// A fresh state for the session about to be installed at `addr`, replacing whatever was
/// there.  `replaced` is the session with the same key it takes over from at another
/// handle: it ends, and when nothing was at `addr`, a [`ZudpConn`](crate::ZudpConn) that
/// followed it follows the new session.
#[cfg(feature = "security")]
fn take_over(
    inner: &Arc<EngineInner>,
    addr: PeerAddr,
    replaced: Option<&Arc<PeerState>>,
) -> Arc<PeerState> {
    let inherit = replaced.filter(|_| !inner.peers.contains_key(&addr));
    if let Some(old) = replaced {
        inner.supersede(old, inherit.is_some());
    }
    if !inner.peers.contains_key(&addr) {
        limit_sessions(inner, addr);
    }
    let Some(old) = inherit else {
        return inner.replace_peer(addr);
    };
    let fresh = Arc::new(PeerState::replacing(old));
    fresh.migrate_to(addr);
    inner.insert_peer(addr, fresh.clone());
    fresh
}

/// Index a freshly installed session and announce it.
#[cfg(feature = "security")]
fn index_session(
    inner: &Arc<EngineInner>,
    addr: PeerAddr,
    peer: &Arc<PeerState>,
    channel: Arc<crate::security::SecureChannel>,
    key: Option<[u8; 32]>,
    had_session: bool,
) {
    inner.by_index.insert(
        channel.local_index(),
        Session {
            peer: peer.clone(),
            channel,
        },
    );
    if let Some(key) = key {
        inner.by_key.insert(key, peer.clone());
    }
    match addr {
        PeerAddr::Direct(_) => {
            #[cfg(feature = "relay")]
            if key.is_some()
                && let Some(node) = &inner.relay
            {
                node.track_session(addr);
            }
        }
        PeerAddr::Relayed { .. } => crate::relay::auto_punch(inner, peer),
    }
    peer.announce();
    // The side that did not open the session has no round-trip time yet, and its loss
    // recovery is timed by it: measure it at once.
    if !peer.is_initiator()
        && let Some(ping) = ping_for(inner, peer)
        && let Some((wire, dest)) = inner.outbound(peer, ping)
    {
        let sock = inner.get_socket();
        tokio::spawn(async move {
            let _ = sock.send_to(&wire, dest).await;
        });
    }
    inner.emit(if had_session {
        PeerEvent::Reset { addr, key }
    } else {
        PeerEvent::Connected { addr, key }
    });
}

/// Keep the session of an IK initiation from `addr` aside until its first frame arrives
/// (see [`crate::unconfirmed`]).  It opens frames from now on; it becomes `addr`'s peer,
/// replacing whatever session was there, in [`confirm_session`].
#[cfg(feature = "security")]
fn hold_unconfirmed(
    inner: &Arc<EngineInner>,
    addr: SocketAddr,
    established: crate::handshake::Established,
    waiters: crate::handshake::Waiters,
) {
    let Some(key) = established
        .remote_static
        .filter(|k| crate::handshake::key_allowed(inner, Some(*k)))
    else {
        crate::handshake::notify(waiters, || crate::handshake::Outcome::KeyMismatch);
        return;
    };
    let channel = established.channel;
    let holder = Arc::new(PeerState::new(PeerAddr::Direct(addr)));
    holder.set_channel(
        channel.clone(),
        Some(key),
        None,
        crate::peer::Opened::ByRemote,
    );
    inner.by_index.insert(
        channel.local_index(),
        Session {
            peer: holder.clone(),
            channel: channel.clone(),
        },
    );
    let entry =
        crate::unconfirmed::Entry::new(addr, channel, key, established.ik_timestamp, waiters);
    for index in inner.unconfirmed.lock().insert(entry) {
        inner.by_index.remove(&index);
    }
}

/// The remote closed a session it opened toward us before using it: forget it without
/// ever making it a peer.
#[cfg(feature = "security")]
fn drop_unconfirmed(inner: &EngineInner, channel: &crate::security::SecureChannel) {
    let index = channel.local_index();
    let entry = inner.unconfirmed.lock().take(index);
    if let Some(entry) = entry {
        inner.by_index.remove(&index);
        // Whoever waited for it waits for the session the remote keeps.
        inner.followers.lock().add(entry.key, entry.waiters);
        tracing::debug!(target: "zudp::engine", peer = %entry.addr, "unconfirmed session closed by the remote");
    }
}

/// A frame authenticated under `channel` arrived for `peer`, whose session nobody has
/// used yet: when it is an unconfirmed IK session, it now becomes the peer at the address
/// its initiation came from.  Returns the peer the frame belongs to, or `None` when the
/// frame must be dropped (its key was revoked meanwhile, or the session is stale).
#[cfg(feature = "security")]
fn confirm_session(
    inner: &Arc<EngineInner>,
    peer: Arc<PeerState>,
    channel: &Arc<crate::security::SecureChannel>,
) -> Option<Arc<PeerState>> {
    let index = channel.local_index();
    let Some(entry) = inner.unconfirmed.lock().take(index) else {
        // Already confirmed by a frame handled earlier: that frame installed the peer.
        return Some(
            inner
                .by_index
                .get(&index)
                .filter(|s| Arc::ptr_eq(&s.channel, channel))
                .map_or(peer, |s| s.peer.clone()),
        );
    };
    if !crate::handshake::key_allowed(inner, Some(entry.key)) {
        inner.by_index.remove(&index);
        return None;
    }
    let addr = PeerAddr::Direct(entry.addr);
    let replaced = match rivalry(inner, Some(entry.key), addr, entry.created()) {
        Some(Rivalry::Stale(rival)) => {
            inner.by_index.remove(&index);
            refuse_stale(inner, &entry.channel, addr);
            settle_key(inner, &entry.key, &rival, entry.waiters);
            return None;
        }
        Some(Rivalry::Replace(rival)) => Some(rival),
        None => None,
    };
    let had_session = inner.peers.get(&addr).is_some_and(|p| p.has_channel());
    let fresh = take_over(inner, addr, replaced.as_ref());
    fresh.set_channel(
        entry.channel.clone(),
        Some(entry.key),
        None,
        crate::peer::Opened::ByRemote,
    );
    if let Some(ts) = entry.timestamp {
        fresh.set_ik_timestamp(ts);
    }
    index_session(
        inner,
        addr,
        &fresh,
        entry.channel,
        Some(entry.key),
        had_session,
    );
    tracing::debug!(target: "zudp::engine", peer = %addr, "IK session confirmed by its first frame");
    settle_key(inner, &entry.key, &fresh, entry.waiters);
    Some(fresh)
}

/// Bound what one source can make us hold before a new session at `addr` is installed:
/// sessions through one relay may take at most half of `max_peers`, and a relay node keeps
/// at most `max_sessions_per_ip` sessions per source network and `max_sessions_per_prefix`
/// per IPv6 /48.  Over a bound, that source's least recently seen session makes room.  A
/// relay node whose table is full makes room in its heaviest prefix, never at the expense
/// of a lighter one, so a flood from one allocation only ever displaces itself.
#[cfg(feature = "security")]
fn limit_sessions(inner: &EngineInner, addr: PeerAddr) {
    match addr {
        PeerAddr::Relayed { relay, .. } => {
            let cap = inner.config.max_peers / 2;
            inner.evict_lru(
                addr,
                cap,
                |p| matches!(p, PeerAddr::Relayed { relay: r, .. } if *r == relay),
            );
        }
        PeerAddr::Direct(direct) => {
            #[cfg(not(feature = "relay"))]
            let _ = direct;
            #[cfg(feature = "relay")]
            if let Some(node) = &inner.relay {
                let doomed = node.sessions_to_evict(direct, inner.config.max_peers, |p| {
                    inner.peers.get(p).map(|r| r.value().seen_at())
                });
                for victim in doomed {
                    inner.evict(victim, addr);
                    node.session_evicted();
                }
            }
        }
    }
}

/// A keepalive Ping for `peer`, encrypted when a session exists.
pub(crate) fn ping_for(inner: &EngineInner, peer: &PeerState) -> Option<Bytes> {
    secure_frame(
        inner,
        peer,
        Frame::Ping {
            echo: now_micros(),
            session_id: inner.instance_id,
        },
    )
}

/// The per-source budgets: may this datagram from `from` be processed?
///
/// Only traffic nobody has authenticated is budgeted.  `Secure` frames never are: they
/// authenticate themselves, a frame for an unknown session costs one map lookup (and earns
/// at most a rate-limited `SessionUnknown`), and throttling them would cap an established
/// tunnel.  Handshakes get their own budget per network (an IPv6 /64), so a data flood
/// from an IP cannot starve that IP's reconnect and rotating addresses inside one
/// allocation buys nothing.  Anything else passes untouched once its source is an
/// established peer: a session on a secured socket, a punched path, or on a plain socket
/// a peer whose engine instance id is known.
fn admit(
    inner: &EngineInner,
    data: &[u8],
    from: SocketAddr,
    data_limiter: &mut crate::rate::RateLimiter,
) -> bool {
    if is_secure(data) {
        return true;
    }
    if is_handshake(data) {
        // Charged once decoded and past the cheap checks: see `HandshakeBudget`.
        return true;
    }
    let established = inner.peers.get(&PeerAddr::Direct(from)).is_some_and(|p| {
        if inner.secured() {
            p.has_channel()
        } else {
            p.their_session_id().is_some()
        }
    }) || is_punched(inner, from);
    established || data_limiter.allow(from.ip())
}

/// What handshake frames may cost us, per source.
///
/// Charged only for frames that decoded and passed the checks that cost nothing (an IK
/// initiation's `mac1`), so junk that merely ends in the handshake type byte costs no
/// budget, and nobody can use up a source's budget with it.  While handshake frames
/// arrive within the load budget (twice `handshake_load_limit` per second, across all
/// sources) none is charged per source, as WireGuard does: a spoofer cannot starve the
/// rekeys of a session whose address it knows.  Above it (under load), a source network
/// (an IPv4 address or IPv6 /64) gets [`HANDSHAKE_PPS_PER_IP`] frames per second, the
/// address of an installed session that budget of its own (thousands of sessions behind
/// one NAT address must not starve each other's rekeys), and initiations need a cookie.
#[cfg_attr(
    not(feature = "security"),
    expect(dead_code, reason = "handshakes need the security feature")
)]
pub(crate) struct HandshakeBudget {
    load: crate::rate::RateLimiter<()>,
    per_network: crate::rate::RateLimiter,
    per_session: crate::rate::RateLimiter<SocketAddr>,
}

#[cfg_attr(
    not(feature = "security"),
    expect(dead_code, reason = "handshakes need the security feature")
)]
impl HandshakeBudget {
    fn new(load_limit: f64) -> Self {
        let load = (load_limit * 2.0).max(0.0);
        Self {
            load: crate::rate::RateLimiter::new(load, load),
            per_network: crate::rate::RateLimiter::new(HANDSHAKE_PPS_PER_IP, HANDSHAKE_PPS_PER_IP),
            per_session: crate::rate::RateLimiter::new(HANDSHAKE_PPS_PER_IP, HANDSHAKE_PPS_PER_IP),
        }
    }

    fn allow(&mut self, inner: &EngineInner, from: SocketAddr) -> bool {
        if self.load.allow(()) {
            return true;
        }
        let session = inner.secured()
            && inner
                .peers
                .get(&PeerAddr::Direct(from))
                .is_some_and(|p| p.has_channel());
        if session {
            self.per_session.allow(from)
        } else {
            self.per_network.allow(crate::rate::network_of(from.ip()))
        }
    }

    fn tick_prune(&mut self) {
        self.per_network.tick_prune();
        self.per_session.tick_prune();
    }
}

/// `true` when the datagram is a `Secure` frame (type byte is last on the wire).
fn is_secure(data: &[u8]) -> bool {
    #[cfg(feature = "security")]
    {
        data.last() == Some(&crate::frame::TYPE_SECURE)
    }
    #[cfg(not(feature = "security"))]
    {
        let _ = data;
        false
    }
}

/// `true` when the datagram is a Noise handshake frame (type byte is last on the wire).
fn is_handshake(data: &[u8]) -> bool {
    #[cfg(feature = "security")]
    {
        data.last() == Some(&crate::frame::TYPE_HANDSHAKE)
    }
    #[cfg(not(feature = "security"))]
    {
        let _ = data;
        false
    }
}

/// Retry delivery on every stream after the application freed inbound capacity.
fn drain_all_streams(
    inner: &Arc<EngineInner>,
    recv_states: &mut RecvStates,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
) {
    let now = Instant::now();
    let mut armed = Vec::new();
    let mut held = Vec::new();
    for (&(addr, stream_id), rx) in &mut recv_states.streams {
        let Some(peer) = inner
            .peers
            .get(&addr)
            .map(|r| r.value().clone())
            .filter(|p| p.generation == rx.generation)
        else {
            continue;
        };
        let before = rx.held();
        deliver_ready(
            rx,
            &peer,
            addr,
            stream_id,
            inbound_tx,
            &inner.delivery_stalled,
        );
        // `deliver_ready` counts the assemblies it opens and completes itself.
        peer.track_recv_held(before, rx.held());
        held.push((before, rx.held()));
        armed.push(((addr, stream_id), rx.plan(now, probe_timeout(&peer), false)));
    }
    for (before, after) in held {
        recv_states.track(before, after);
    }
    for (key, due) in armed {
        recv_states.arm(key, due);
    }
}

/// Buffer one reliable frame, NACK what is missing before it, and deliver whatever is now
/// in order.
#[allow(clippy::too_many_arguments)]
async fn ingest_reliable(
    inner: &Arc<EngineInner>,
    peer: &PeerState,
    from: PeerAddr,
    stream_id: u16,
    seq: u64,
    inbound: Inbound,
    recv_states: &mut RecvStates,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
) {
    let window = inner.config.sent_buffer_frames.max(MIN_RECV_WINDOW);
    let fresh = || StreamRx {
        generation: peer.generation,
        recv: RecvState::new(window),
        frag: FragAssembler::new(),
        timers: RxTimers::default(),
    };
    let max_streams = inner.config.max_recv_streams;
    let socket_held = recv_states.held;
    let cost = inbound.cost();
    // Over the peer's or the socket's budget the frame is dropped and the sender resends
    // it once room is made.  The check uses what the frame costs held, bookkeeping
    // included, so frames without payload are not free.
    let excess = (peer.recv_held() + cost)
        .saturating_sub(inner.config.recv_buffer_bytes)
        .max((socket_held + cost).saturating_sub(inner.config.recv_buffer_total));
    let mut stale = 0;
    let rx = match recv_states.streams.entry((from, stream_id)) {
        std::collections::hash_map::Entry::Occupied(slot) => {
            let rx = slot.into_mut();
            if rx.generation != peer.generation {
                if !peer.admit_stream(max_streams) {
                    return;
                }
                stale = rx.held();
                *rx = fresh();
            }
            rx
        }
        std::collections::hash_map::Entry::Vacant(slot) => {
            if !peer.admit_stream(max_streams) {
                tracing::debug!(target: "zudp::engine", stream_id, "stream cap reached — frame dropped");
                return;
            }
            slot.insert(fresh())
        }
    };
    let before = rx.held();
    // Until a plain-mode peer's session is known, its frames may belong to a previous
    // incarnation of the remote, so only accept the very next one: nothing stale gets
    // buffered and nothing gets NACKed from a sender that is about to reset.
    let allow_reorder = inner.secured() || peer.their_session_id().is_some();
    // The frame the application needs next makes room by evicting frames buffered behind
    // it: otherwise frames waiting for a hole could fill the budget and keep the hole's
    // retransmission out forever.
    // With that frame missing, everything buffered waits behind it.
    let makes_room = seq == rx.recv.expected()
        && rx.recv.held() >= excess
        && rx.recv.evict_newest(excess) >= excess;
    let over_budget = excess > 0 && !makes_room;
    let ingested = if over_budget {
        tracing::trace!(target: "zudp::engine", stream_id, "receive budget used up — frame dropped");
        crate::peer::Ingested::default()
    } else {
        rx.recv.ingest(seq, inbound, allow_reorder)
    };
    deliver_ready(
        rx,
        peer,
        from,
        stream_id,
        inbound_tx,
        &inner.delivery_stalled,
    );
    let after = rx.held();
    // `deliver_ready` counts the assemblies it opens and completes itself.
    peer.track_recv_held(before, after);
    if ingested.accepted {
        rx.timers.reopened = None;
    }
    let now = Instant::now();
    let nack = if ingested.missing.is_empty() {
        None
    } else {
        rx.timers.last_nack = Some(now);
        Some(ingested.missing)
    };
    let due = rx.plan(now, probe_timeout(peer), ingested.duplicate);
    recv_states.track(before + stale, after);
    recv_states.arm((from, stream_id), due);
    if let Some(seqs) = nack {
        send_control(inner, from, Frame::Nack { stream_id, seqs }).await;
    }
}

/// Hand in-order payloads to the application while the inbound channel has room.
///
/// A payload is only taken out of the receive buffer once a channel slot is reserved for
/// it, so a slow application stalls the stream instead of silently losing reliable data.
fn deliver_ready(
    rx: &mut StreamRx,
    peer: &PeerState,
    from: PeerAddr,
    stream_id: u16,
    inbound_tx: &mpsc::Sender<(Bytes, PeerAddr, u16)>,
    stalled: &AtomicBool,
) {
    while rx.recv.has_ready() {
        let permit = match inbound_tx.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                tracing::trace!(target: "zudp::engine", %from, stream_id, "inbound channel full — holding stream");
                stalled.store(true, Ordering::Relaxed);
                return;
            }
            // Nobody reads this socket any more (its receiver was dropped while senders
            // live on): what arrived in order is dropped, so the stream stays acknowledged
            // and nothing waits for room that will never come.
            Err(mpsc::error::TrySendError::Closed(())) => {
                while rx.recv.pop_ready().is_some() {}
                return;
            }
        };
        let complete = match rx.recv.pop_ready() {
            Some(Inbound::Data(bytes)) => Some(bytes),
            Some(Inbound::Fragment {
                msg_id,
                frag_idx,
                frag_total,
                data,
            }) => {
                let may_open = peer.assemblies() < MAX_ASSEMBLIES_PER_PEER;
                let before = rx.frag.open();
                let done = rx.frag.insert(msg_id, frag_idx, frag_total, data, may_open);
                peer.track_assemblies(before, rx.frag.open());
                done
            }
            None => None,
        };
        if let Some(bytes) = complete {
            peer.rx_bytes
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            permit.send((bytes, from, stream_id));
        }
    }
}

/// Fire every receive-stream timer that is due: acknowledgements, and NACKs for frames
/// still missing (resent with backoff until they arrive).
async fn fire_rx_timers(inner: &Arc<EngineInner>, recv_states: &mut RecvStates) {
    let now = Instant::now();
    let repeat_for = inner.config.effective_peer_timeout();
    let mut out: Vec<(PeerAddr, Frame)> = Vec::new();
    let mut wake: Option<Instant> = None;
    let timed = std::mem::take(&mut recv_states.timed);
    let mut still = std::collections::HashSet::new();
    for key in timed {
        let (addr, stream_id) = key;
        let Some(rx) = recv_states.streams.get_mut(&key) else {
            continue;
        };
        let Some(peer) = inner
            .peers
            .get(&addr)
            .map(|r| r.value().clone())
            .filter(|p| p.generation == rx.generation)
        else {
            continue;
        };
        let pto = probe_timeout(&peer);
        let timers = &mut rx.timers;
        if timers.ack_due.is_some_and(|d| d <= now) {
            let (next, window) = rx.recv.ack();
            out.push((
                addr,
                Frame::Ack {
                    stream_id,
                    next,
                    window,
                },
            ));
            timers.acked = (next, window);
            timers.ack_due = None;
            if timers
                .reopened
                .is_some_and(|at| now.saturating_duration_since(at) < repeat_for)
            {
                let shift = timers.update_repeats.min(16);
                timers.update_repeats = timers.update_repeats.saturating_add(1);
                timers.ack_due = Some(now + pto.saturating_mul(1 << shift).min(TAIL_PROBE_MAX));
            } else {
                timers.reopened = None;
            }
        }
        if timers.nack_due.is_some_and(|d| d <= now) {
            let seqs = rx.recv.missing(crate::frame::MAX_NACK_SEQS);
            if seqs.is_empty() {
                timers.nack_due = None;
            } else {
                timers.last_nack = Some(now);
                timers.nack_backoff = timers.nack_backoff.saturating_add(1);
                let wait = pto
                    .saturating_mul(1 << timers.nack_backoff.min(16))
                    .min(TAIL_PROBE_MAX);
                timers.nack_due = Some(now + wait);
                out.push((addr, Frame::Nack { stream_id, seqs }));
            }
        }
        if let Some(due) = timers.next_due() {
            still.insert(key);
            wake = Some(wake.map_or(due, |w| w.min(due)));
        }
    }
    recv_states.timed = still;
    recv_states.wake = wake;
    for (to, frame) in out {
        send_control(inner, to, frame).await;
    }
}

/// The peer a data frame from `from` belongs to.
///
/// A peer first seen through a data frame is pinged at once so its engine instance id, and
/// with it restart and migration detection, is known within one round trip.
async fn data_peer(inner: &Arc<EngineInner>, from: PeerAddr) -> Arc<PeerState> {
    let (peer, created) = inner.peer_for_incoming(from);
    if created && let Some(ping) = ping_for(inner, &peer) {
        inner.send_to_peer(&peer, ping, "first-contact ping").await;
    }
    peer
}

/// Frames a secured socket accepts outside a Noise session: handshakes, discovery and path
/// MTU probing.  Everything else must arrive inside a `Secure` frame.
#[cfg(feature = "security")]
fn plaintext_allowed(frame: &Frame) -> bool {
    matches!(
        frame,
        Frame::Handshake { .. }
            | Frame::Secure { .. }
            | Frame::SessionUnknown { .. }
            | Frame::CookieReply { .. }
            | Frame::Probe { .. }
            | Frame::Beacon { .. }
            | Frame::MtuProbe { .. }
    )
}

/// Without security a session starts with the first frame heard from an address.
fn announce_plain_peer(inner: &EngineInner, from: PeerAddr) {
    if inner.secured() {
        return;
    }
    if let Some(peer) = inner.peers.get(&from).map(|r| r.value().clone())
        && peer.announce()
    {
        inner.emit(PeerEvent::Connected {
            addr: from,
            key: None,
        });
    }
}

/// Authenticate a Secure frame and find its session by index.
///
/// A frame that decrypts and carries a newer nonce than any before moves the session to
/// `from` (roaming).  A frame for an index we do not know earns the sender a rate-limited
/// `SessionUnknown` so it can re-handshake instead of talking into the void.
#[cfg(feature = "security")]
async fn open_secure(
    inner: &Arc<EngineInner>,
    from: SocketAddr,
    now: Instant,
    index: u32,
    nonce: u64,
    ciphertext: BytesMut,
    recv_states: &mut RecvStates,
) -> Option<(Arc<PeerState>, PeerAddr, Frame)> {
    let Some(session) = inner.by_index.get(&index).map(|r| r.value().clone()) else {
        if !crate::handshake::is_pending_index(inner, index) {
            send_session_unknown(inner, PeerAddr::Direct(from), index).await;
        }
        return None;
    };
    // A relayed session only moves onto a direct path when punching is on.
    if !inner.config.punching && session.peer.addr().is_relayed() {
        return None;
    }
    let plain = decrypt(&session.channel, &session.peer, now, nonce, ciphertext)?;
    authenticated_secure(inner, from, now, session, nonce, plain, recv_states).await
}

/// What a `Secure` frame that authenticated and passed the replay window does to its
/// session (key promotion, liveness, path migration), then its decoded inner frame.
#[cfg(feature = "security")]
async fn authenticated_secure(
    inner: &Arc<EngineInner>,
    from: SocketAddr,
    now: Instant,
    Session { peer, channel }: Session,
    nonce: u64,
    plain: BytesMut,
    recv_states: &mut RecvStates,
) -> Option<(Arc<PeerState>, PeerAddr, Frame)> {
    let (peer, frame) = inner_frame(peer, plain)?;
    let peer = if peer.is_confirmed() {
        peer
    } else if matches!(frame, Frame::Close { .. }) && inner.unconfirmed.lock().holds(&channel) {
        // The remote gave up a session it opened toward us before using it (it keeps
        // another one with us): closing it must not install it first.
        drop_unconfirmed(inner, &channel);
        return None;
    } else {
        confirm_session(inner, peer, &channel)?
    };
    // Read once: the address only changes below (a validated path), never under a frame
    // that goes on to be delivered.
    let addr = peer.addr();
    on_authenticated(inner, &peer, &channel);
    // Neither the source of a lane's frame nor its nonce, which may overtake those of the
    // session's own flow, says anything about the path.
    if matches!(frame, Frame::LaneDatagram(_) | Frame::LaneOpen { .. }) {
        peer.mark_seen_at(now);
        peer.mark_confirmed();
        return Some((peer, addr, frame));
    }
    let newest = channel.advance(nonce);
    peer.mark_seen_at(now);
    peer.mark_confirmed();
    if addr.is_relayed() {
        let (peer, frame) = crate::relay::on_direct(inner, peer, addr, from, newest, frame).await?;
        return Some((peer, addr, frame));
    }
    if addr == PeerAddr::Direct(from) {
        return match frame {
            Frame::PathChallenge { token } => {
                crate::relay::send_direct(inner, &peer, Frame::PathResponse { token }, from).await;
                None
            }
            Frame::PathResponse { .. } => None,
            frame => Some((peer, addr, frame)),
        };
    }
    let (peer, frame) = validate_path(inner, peer, from, newest, frame, recv_states).await?;
    Some((peer, addr, frame))
}

/// An authenticated frame of a direct session arrived from `from`, which is not the
/// session's address.  It is delivered, but the session only moves to `from` once a
/// challenge sent there comes back from there: a frame proves its sender holds the keys,
/// not that it lives where the datagram claims (anyone who captured or holds the session
/// can send one from a forged address).  Until then nothing but the challenge, smaller
/// than what triggered it, goes to `from`.
#[cfg(feature = "security")]
async fn validate_path(
    inner: &Arc<EngineInner>,
    peer: Arc<PeerState>,
    from: SocketAddr,
    newest: bool,
    frame: Frame,
    recv_states: &mut RecvStates,
) -> Option<(Arc<PeerState>, Frame)> {
    match frame {
        Frame::PathResponse { token } => {
            if peer.answer_challenge(from, token) {
                migrate_peer(inner, &peer, PeerAddr::Direct(from), recv_states);
            }
            None
        }
        Frame::PathChallenge { token } => {
            // Answered where it came from, as the remote asked; one frame for one frame.
            crate::relay::send_direct(inner, &peer, Frame::PathResponse { token }, from).await;
            None
        }
        frame => {
            if newest
                && let Some(token) = peer.begin_challenge(
                    from,
                    crate::relay::CHALLENGE_RETRY,
                    crate::relay::CHALLENGE_LIFETIME,
                )
            {
                crate::relay::send_direct(inner, &peer, Frame::PathChallenge { token }, from).await;
            }
            Some((peer, frame))
        }
    }
}

/// Decrypt a Secure frame in `peer`'s session, in place; `None` when it does not
/// authenticate or is a replay.
#[cfg(feature = "security")]
pub(crate) fn decrypt(
    channel: &crate::security::SecureChannel,
    peer: &PeerState,
    now: Instant,
    nonce: u64,
    mut buf: BytesMut,
) -> Option<BytesMut> {
    let Some(len) = channel.open_in_place_at(now, nonce, &mut buf) else {
        tracing::debug!(target: "zudp::engine", peer = %peer.addr(), "secure frame did not authenticate or was replayed");
        return None;
    };
    buf.truncate(len);
    Some(buf)
}

/// Decode the plaintext of a Secure frame.  Session-layer frames never travel encrypted,
/// so one found inside is dropped.
#[cfg(feature = "security")]
pub(crate) fn inner_frame(
    peer: Arc<PeerState>,
    plain: BytesMut,
) -> Option<(Arc<PeerState>, Frame)> {
    match Frame::decode(plain) {
        Ok(
            Frame::Handshake { .. }
            | Frame::Secure { .. }
            | Frame::SessionUnknown { .. }
            | Frame::CookieReply { .. },
        ) => None,
        Ok(frame) => Some((peer, frame)),
        Err(e) => {
            tracing::debug!(target: "zudp::engine", "inner frame decode failed: {e}");
            None
        }
    }
}

/// The remote closed the session `peer` belongs to: drop it with everything it held.
///
/// Only an authenticated, fresh `Close` gets here, opened by a key indexed for `peer`, so
/// it can only end the session it was sealed in: a later session with the same remote has
/// other keys and other indexes, and a replay is stopped by the anti-replay window.
#[cfg(feature = "security")]
fn on_close(inner: &EngineInner, peer: &Arc<PeerState>, reason: crate::CloseReason) {
    let addr = peer.addr();
    if inner
        .peers
        .remove_if(&addr, |_, p| Arc::ptr_eq(p, peer))
        .is_none()
    {
        return;
    }
    inner.unindex(peer);
    // A rekey or re-handshake still in flight would open the session again.
    inner.pending.lock().remove(&addr);
    tracing::info!(target: "zudp::engine", ?reason, "remote closed the session");
    inner.disconnected(peer, addr, DisconnectReason::Closed(reason));
}

/// `true` when `addr` is the punched direct path of a relayed session.
fn is_punched(inner: &EngineInner, addr: SocketAddr) -> bool {
    #[cfg(feature = "security")]
    {
        inner.punched.contains_key(&addr)
    }
    #[cfg(not(feature = "security"))]
    {
        let _ = (inner, addr);
        false
    }
}

#[cfg(feature = "security")]
pub(crate) async fn send_session_unknown(inner: &Arc<EngineInner>, to: PeerAddr, index: u32) {
    // An IK-only socket says nothing to whoever does not hold a session with it.
    if inner.config.handshake_mode == crate::HandshakeMode::IkOnly {
        return;
    }
    // Per source network (an IPv6 /64) for direct peers.  Relayed peers get their own budget each, so peers
    // behind one relay do not starve each other, under an aggregate per relay, because the
    // relay chooses the keys.  Port 0 / 1 keep the direct and the aggregate keys apart.
    {
        let mut limiter = inner.hint_limiter.lock();
        let allowed = match to {
            PeerAddr::Direct(addr) => limiter.allow(PeerAddr::Direct(SocketAddr::new(
                crate::rate::network_of(addr.ip()),
                0,
            ))),
            PeerAddr::Relayed { relay, .. } => {
                limiter.allow(PeerAddr::Direct(SocketAddr::new(relay.ip(), 1))) && limiter.allow(to)
            }
        };
        if !allowed {
            return;
        }
    }
    tracing::debug!(target: "zudp::engine", peer = %to, index, "secure frame for an unknown session");
    let wire = Frame::SessionUnknown { index }.encode();
    inner.send_to_addr(to, wire, "session-unknown").await;
}

/// The remote lost the session we initiated (it restarted): handshake again in the
/// background.  The hint is unauthenticated, so it only ever starts a handshake — the old
/// session stays until a new one replaces it.
#[cfg(feature = "security")]
pub(crate) fn on_session_unknown(inner: &Arc<EngineInner>, from: PeerAddr, index: u32) {
    // The session at `from` itself, or a relayed peer we punched through that answers from
    // the same address — both can exist at once; the index tells which one was lost.
    let direct = inner.peers.get(&from).map(|r| r.value().clone());
    let punched = from
        .direct()
        .and_then(|addr| inner.punched.get(&addr).map(|r| r.value().clone()))
        .unwrap_or_default();
    let Some(peer) = direct
        .into_iter()
        .chain(punched)
        .find(|p| p.uses_remote_index(index))
    else {
        return;
    };
    let from = peer.addr();
    if !peer.is_initiator()
        || !peer.uses_remote_index(index)
        || !peer.begin_rehandshake(inner.config.handshake_timeout)
    {
        return;
    }
    // The way the session was opened: a remote we reached by its key may only accept IK.
    let how = match peer.remote_static_key() {
        Some(key) if peer.opened_with_ik() => crate::handshake::Initiate::Ik(key),
        _ => crate::handshake::Initiate::Xx,
    };
    tracing::info!(target: "zudp::engine", "remote lost our session — re-handshaking");
    let weak = Arc::downgrade(inner);
    tokio::spawn(async move {
        if let Err(e) = crate::handshake::initiate(&weak, from, how).await {
            tracing::warn!(target: "zudp::engine", "re-handshake failed: {e}");
        }
    });
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use crate::{Zudp, ZudpSocket};

    /// A socket that replaces its own runs the application's hook on the new one too.
    #[tokio::test]
    async fn rebound_sockets_run_the_hook() {
        let ports = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let seen = Arc::clone(&ports);
        let socket: ZudpSocket<Vec<u8>> = Zudp::default()
            .bind_ip(std::net::Ipv4Addr::LOCALHOST.into())
            .configure_socket(move |socket| {
                seen.lock().push(socket.local_addr().port());
                Ok(())
            })
            .listen()
            .await
            .unwrap();
        let first = socket.local_addr().unwrap().port();
        assert_eq!(*ports.lock(), [first]);

        let rebound = super::rebind_socket(&socket.inner.engine).await.unwrap();
        let second = rebound.local_addr().unwrap().port();
        assert_ne!(first, second);
        assert_eq!(*ports.lock(), [first, second]);
        assert_eq!(socket.local_addr().unwrap().port(), second);

        let calls = AtomicUsize::new(0);
        let port = socket
            .configure_socket(|live| {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(live.local_addr().port())
            })
            .unwrap();
        assert_eq!(port, second);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
