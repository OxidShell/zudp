//! The relay node role: forward opaque inner frames between secure sessions.
//!
//! A relay node knows which static key sits on which of its sessions, because every client
//! completed a Noise handshake with it.  It never holds the keys of the sessions it relays,
//! so it cannot read, forge or replay what it forwards in a way the endpoints accept.  It
//! only ever sends to keys that hold a session with it — never to an address a client
//! names — so it cannot be used to reflect traffic at third parties.
//!
//! Anyone may run a public relay, and anyone may connect to one, so every resource a client
//! can make the node hold is bounded per client key, per source network (an IPv4 address or
//! an IPv6 /64) and in total — and full tables evict the least recently used entry of the
//! offender rather than refusing everybody.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    hash::Hash,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use parking_lot::{Mutex, RwLock};

use crate::{PeerAddr, engine::EngineInner, frame::Frame, peer::PeerState};

pub(crate) use crate::rate::network_of;

/// How long an introduction request waits for the other side's matching request.
const INTRO_WINDOW: Duration = Duration::from_secs(10);
/// Rate buckets are forgotten after this long without traffic.
const CLIENT_IDLE: Duration = Duration::from_mins(1);
/// Pending introduction requests one client may have at a time; a new one evicts its own
/// oldest.
const MAX_INTROS_PER_CLIENT: usize = 16;
/// Pending introduction requests one source network may have; a new one evicts that
/// network's oldest.
const MAX_INTROS_PER_NETWORK: usize = 64;
/// Pending introduction requests one IPv6 /48 (or IPv4 address) may have; a new one
/// evicts that prefix's oldest.
const MAX_INTROS_PER_PREFIX: usize = 256;
/// Pending introduction requests in total; when full, a new request makes room in the
/// heaviest prefix.
const MAX_PENDING_INTROS: usize = 4_096;
/// Introduction requests per second one client key may make (a client asks once per
/// relayed peer every 30 s), and its burst.
const INTROS_PER_SEC: f64 = 4.0;
const INTRO_BURST: f64 = 16.0;
/// `Unreachable` answers per second one client key gets, and their burst.
const UNREACHABLE_PER_SEC: f64 = 10.0;
const UNREACHABLE_BURST: f64 = 20.0;
/// While the node's packet budget is below this fraction of its burst, a prefix that has
/// used more than half of its own burst is shed first, so light users keep their share.
const CONGESTED: f64 = 0.25;
/// Sessions one IPv4 address counts as when a full table picks its heaviest prefix: an
/// address is commonly shared by many users behind carrier-grade NAT, while an IPv6 /48
/// is one site.
pub(crate) const IPV4_SHARE: usize = 8;

/// Decides who may reach whom through a relay node.
///
/// Called for every relayed frame and every introduction, with the static keys of the
/// sending client and of the target.  A denied frame gets the same `Unreachable` answer as
/// one for a target that is not connected, so a client cannot tell the two apart.
///
/// Any `Fn(&[u8; 32], &[u8; 32]) -> bool` is a policy.  Without a policy a relay node
/// relays nothing: an open relay (`|_, _| true`) tells anyone who knows a client's key
/// whether that client is online, so it has to be asked for explicitly.
pub trait RelayPolicy: Send + Sync {
    /// `true` when the client with key `from` may send to the client with key `to`.
    fn allow(&self, from: &[u8; 32], to: &[u8; 32]) -> bool;
}

impl<F> RelayPolicy for F
where
    F: Fn(&[u8; 32], &[u8; 32]) -> bool + Send + Sync,
{
    fn allow(&self, from: &[u8; 32], to: &[u8; 32]) -> bool {
        self(from, to)
    }
}

/// Built-in abuse limits of a relay node; see [`Zudp::relay_node`](crate::Zudp::relay_node).
///
/// Rates count relayed frames and their inner bytes.  A frame must fit the budget of its
/// client key, of the client's source network (IPv4 address or IPv6 /64) and of the node
/// as a whole.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RelayLimits {
    /// Sustained relayed frames per second per client key.
    pub packets_per_sec: f64,
    /// Frames a client key may relay in a burst.
    pub burst_packets: f64,
    /// Sustained relayed inner bytes per second per client key.
    pub bytes_per_sec: f64,
    /// Inner bytes a client key may relay in a burst.
    pub burst_bytes: f64,
    /// Sustained relayed frames per second per source network.
    pub ip_packets_per_sec: f64,
    /// Frames a source network may relay in a burst.
    pub ip_burst_packets: f64,
    /// Sustained relayed inner bytes per second per source network.
    pub ip_bytes_per_sec: f64,
    /// Inner bytes a source network may relay in a burst.
    pub ip_burst_bytes: f64,
    /// Sustained relayed frames per second per IPv6 /48 (IPv4: per address, like
    /// networks).
    pub prefix_packets_per_sec: f64,
    /// Frames an IPv6 /48 may relay in a burst.
    pub prefix_burst_packets: f64,
    /// Sustained relayed inner bytes per second per IPv6 /48.
    pub prefix_bytes_per_sec: f64,
    /// Inner bytes an IPv6 /48 may relay in a burst.
    pub prefix_burst_bytes: f64,
    /// Sustained relayed frames per second for the whole node.
    pub total_packets_per_sec: f64,
    /// Frames the whole node relays in a burst.
    pub total_burst_packets: f64,
    /// Sustained relayed inner bytes per second for the whole node.
    pub total_bytes_per_sec: f64,
    /// Inner bytes the whole node relays in a burst.
    pub total_burst_bytes: f64,
    /// Largest inner frame relayed; bigger ones are dropped.
    pub max_inner: usize,
    /// Secure sessions from one IPv6 /64; a new one evicts that network's least recently
    /// seen session.
    pub max_sessions_per_ip: usize,
    /// Secure sessions from one IPv4 address, which carrier-grade NAT shares among many
    /// users; a new one evicts that address's least recently seen session.
    pub max_sessions_per_ipv4: usize,
    /// Secure sessions from one IPv6 /48; a new one evicts that prefix's least recently
    /// seen session.  (IPv4 is accounted per address only.)
    pub max_sessions_per_prefix: usize,
}

impl Default for RelayLimits {
    /// Per key 2 000 frames/s (burst 400) and 4 MB/s (burst 1 MB); per network 4 000
    /// frames/s (burst 800) and 8 MB/s (burst 2 MB); per IPv6 /48 8 000 frames/s (burst
    /// 1 600) and 16 MB/s (burst 4 MB); in total 50 000 frames/s (burst 10 000) and
    /// 50 MB/s (burst 10 MB); 1 500 B inner frames; 64 sessions per IPv6 /64, 256 per
    /// IPv6 /48, 512 per IPv4 address.
    fn default() -> Self {
        Self {
            packets_per_sec: 2_000.0,
            burst_packets: 400.0,
            bytes_per_sec: 4_000_000.0,
            burst_bytes: 1_000_000.0,
            ip_packets_per_sec: 4_000.0,
            ip_burst_packets: 800.0,
            ip_bytes_per_sec: 8_000_000.0,
            ip_burst_bytes: 2_000_000.0,
            prefix_packets_per_sec: 8_000.0,
            prefix_burst_packets: 1_600.0,
            prefix_bytes_per_sec: 16_000_000.0,
            prefix_burst_bytes: 4_000_000.0,
            total_packets_per_sec: 50_000.0,
            total_burst_packets: 10_000.0,
            total_bytes_per_sec: 50_000_000.0,
            total_burst_bytes: 10_000_000.0,
            max_inner: crate::frame::RELAYED_INNER_MAX,
            max_sessions_per_ip: 64,
            max_sessions_per_ipv4: 512,
            max_sessions_per_prefix: 256,
        }
    }
}

impl RelayLimits {
    /// Per-client-key frame rate and burst.
    #[must_use]
    pub fn packet_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.packets_per_sec = per_sec;
        self.burst_packets = burst;
        self
    }

    /// Per-client-key inner byte rate and burst.
    #[must_use]
    pub fn byte_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.bytes_per_sec = per_sec;
        self.burst_bytes = burst;
        self
    }

    /// Per-source-network frame rate and burst.
    #[must_use]
    pub fn ip_packet_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.ip_packets_per_sec = per_sec;
        self.ip_burst_packets = burst;
        self
    }

    /// Per-source-network inner byte rate and burst.
    #[must_use]
    pub fn ip_byte_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.ip_bytes_per_sec = per_sec;
        self.ip_burst_bytes = burst;
        self
    }

    /// Per-IPv6-/48 frame rate and burst.
    #[must_use]
    pub fn prefix_packet_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.prefix_packets_per_sec = per_sec;
        self.prefix_burst_packets = burst;
        self
    }

    /// Per-IPv6-/48 inner byte rate and burst.
    #[must_use]
    pub fn prefix_byte_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.prefix_bytes_per_sec = per_sec;
        self.prefix_burst_bytes = burst;
        self
    }

    /// Whole-node frame rate and burst.
    #[must_use]
    pub fn total_packet_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.total_packets_per_sec = per_sec;
        self.total_burst_packets = burst;
        self
    }

    /// Whole-node inner byte rate and burst.
    #[must_use]
    pub fn total_byte_rate(mut self, per_sec: f64, burst: f64) -> Self {
        self.total_bytes_per_sec = per_sec;
        self.total_burst_bytes = burst;
        self
    }

    /// Largest inner frame relayed.  zudp peers never send relayed frames above 1 500 bytes
    /// (the default), whatever their MTU; a smaller value drops their full-size fragments,
    /// counted in `relay_dropped_oversize`.
    #[must_use]
    pub fn max_inner(mut self, bytes: usize) -> Self {
        self.max_inner = bytes;
        self
    }

    /// Secure sessions accepted from one IPv6 /64 and from one IPv6 /48.
    #[must_use]
    pub fn max_sessions_per_ip(mut self, per_network: usize, per_prefix: usize) -> Self {
        self.max_sessions_per_ip = per_network;
        self.max_sessions_per_prefix = per_prefix;
        self
    }

    /// Secure sessions accepted from one IPv4 address (default 512).  Carrier-grade NAT
    /// puts many users behind one address; size it for the largest crowd expected there.
    #[must_use]
    pub fn max_sessions_per_ipv4(mut self, sessions: usize) -> Self {
        self.max_sessions_per_ipv4 = sessions;
        self
    }
}

/// Test hook: sees every frame a relay node is about to forward — the claimed sender, the
/// target and the opaque inner bytes — and returns what to deliver instead, as
/// `(claimed sender, inner bytes)` pairs.  Returning the input unchanged is a no-op.
///
/// It models what a malicious relay can do (drop, duplicate, re-attribute, alter), so
/// tests can show the endpoints reject it.  Not part of the stable API.
#[doc(hidden)]
pub type RelayTap =
    Arc<dyn Fn(&[u8; 32], &[u8; 32], &Bytes) -> Vec<([u8; 32], Bytes)> + Send + Sync>;

/// Client keys whose relayed traffic a relay node counts at once (see
/// [`ZudpSocket::take_relay_key_traffic`](crate::ZudpSocket::take_relay_key_traffic)); frames
/// of further keys are only counted in `EngineStats::relay_key_traffic_untracked` until the
/// next take empties the table.
pub const RELAY_KEY_TRAFFIC_MAX: usize = 65_536;

/// What a relay node forwarded from and to one client key since the last take.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelayKeyTraffic {
    /// The client's static key.
    pub key: [u8; 32],
    /// Frames the client sent through the relay.
    pub sent_packets: u64,
    /// Inner bytes the client sent through the relay.
    pub sent_bytes: u64,
    /// Frames the relay delivered to the client.
    pub received_packets: u64,
    /// Inner bytes the relay delivered to the client.
    pub received_bytes: u64,
}

/// Relay counters, all monotonic.
#[derive(Default)]
pub(crate) struct RelayCounters {
    pub forwarded_packets: AtomicU64,
    pub forwarded_bytes: AtomicU64,
    pub dropped_rate_limited: AtomicU64,
    pub dropped_oversize: AtomicU64,
    pub unreachable: AtomicU64,
    pub denied: AtomicU64,
    pub sessions_evicted: AtomicU64,
    pub introductions: AtomicU64,
    pub key_traffic_untracked: AtomicU64,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn full(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last: now,
        }
    }

    fn take(&mut self, amount: f64, rate: f64, burst: f64, now: Instant) -> bool {
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + rate * elapsed).min(burst);
        self.last = now;
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

/// Rate and burst of a [`Budget`]: `(packets/s, packet burst, bytes/s, byte burst)`.
type Rates = (f64, f64, f64, f64);

/// A packet bucket and a byte bucket.
#[derive(Clone, Copy)]
struct Budget {
    packets: Bucket,
    bytes: Bucket,
}

impl Budget {
    fn full((_, packet_burst, _, byte_burst): Rates, now: Instant) -> Self {
        Self {
            packets: Bucket::full(packet_burst, now),
            bytes: Bucket::full(byte_burst, now),
        }
    }

    /// The budget after spending one frame of `bytes`, or `None` when over it.
    fn spend(mut self, bytes: f64, rates: Rates, now: Instant) -> Option<Self> {
        let (pps, packet_burst, bps, byte_burst) = rates;
        (self.packets.take(1.0, pps, packet_burst, now)
            && self.bytes.take(bytes, bps, byte_burst, now))
        .then_some(self)
    }
}

#[derive(Default)]
struct Budgets {
    clients: HashMap<[u8; 32], Budget>,
    networks: HashMap<IpAddr, Budget>,
    prefixes: HashMap<IpAddr, Budget>,
    total: Option<Budget>,
    /// Introduction requests per client key.
    intros: HashMap<[u8; 32], Bucket>,
    /// `Unreachable` answers per client key.
    unreachable: HashMap<[u8; 32], Bucket>,
}

/// Members grouped by scope (a client, a network, a prefix), with a view ordered by how
/// heavy each scope is, so a full table finds its heaviest scope and a scope's members
/// without scanning everything.
pub(crate) struct Scopes<S, K> {
    members: HashMap<S, HashSet<K>>,
    /// Weighted member count → scopes with it.
    by_weight: BTreeMap<usize, HashSet<S>>,
    weight: fn(&S, usize) -> usize,
}

impl<S: Copy + Eq + Hash, K: Copy + Eq + Hash> Scopes<S, K> {
    pub(crate) fn new(weight: fn(&S, usize) -> usize) -> Self {
        Self {
            members: HashMap::new(),
            by_weight: BTreeMap::new(),
            weight,
        }
    }

    fn reweigh(&mut self, scope: S, before: usize, after: usize) {
        let (before, after) = ((self.weight)(&scope, before), (self.weight)(&scope, after));
        if before == after {
            return;
        }
        if let Some(set) = self.by_weight.get_mut(&before) {
            set.remove(&scope);
            if set.is_empty() {
                self.by_weight.remove(&before);
            }
        }
        if after > 0 {
            self.by_weight.entry(after).or_default().insert(scope);
        }
    }

    pub(crate) fn insert(&mut self, scope: S, member: K) {
        let set = self.members.entry(scope).or_default();
        let before = set.len();
        if set.insert(member) {
            let after = set.len();
            self.reweigh(scope, before, after);
        }
    }

    pub(crate) fn remove(&mut self, scope: S, member: &K) {
        let Some(set) = self.members.get_mut(&scope) else {
            return;
        };
        let before = set.len();
        if set.remove(member) {
            let after = set.len();
            if after == 0 {
                self.members.remove(&scope);
            }
            self.reweigh(scope, before, after);
        }
    }

    pub(crate) fn count(&self, scope: &S) -> usize {
        self.members.get(scope).map_or(0, HashSet::len)
    }

    pub(crate) fn members(&self, scope: &S) -> impl Iterator<Item = &K> {
        self.members.get(scope).into_iter().flatten()
    }

    /// The scope a full table makes room in for a newcomer from `scope`: its own when it
    /// weighs at least as much as any other (it pays for its own growth), otherwise one
    /// of the heaviest.
    pub(crate) fn heaviest_for(&self, scope: S) -> Option<S> {
        let (&max, heaviest) = self.by_weight.last_key_value()?;
        if (self.weight)(&scope, self.count(&scope)) >= max {
            return Some(scope);
        }
        heaviest.iter().next().copied()
    }
}

/// Weight of a prefix: an IPv4 address counts [`IPV4_SHARE`] sessions as one, an IPv6
/// /48 each session.
pub(crate) fn prefix_weight(prefix: &IpAddr, count: usize) -> usize {
    match prefix {
        IpAddr::V4(_) => count.div_ceil(IPV4_SHARE),
        IpAddr::V6(_) => count,
    }
}

fn plain_weight<S>(_: &S, count: usize) -> usize {
    count
}

/// Pending introduction requests, indexed by client, network and prefix.
struct IntroTable {
    requests: HashMap<KeyPair, IntroRequest>,
    clients: Scopes<[u8; 32], KeyPair>,
    networks: Scopes<IpAddr, KeyPair>,
    prefixes: Scopes<IpAddr, KeyPair>,
}

impl Default for IntroTable {
    fn default() -> Self {
        Self {
            requests: HashMap::new(),
            clients: Scopes::new(plain_weight),
            networks: Scopes::new(plain_weight),
            prefixes: Scopes::new(plain_weight),
        }
    }
}

impl IntroTable {
    fn len(&self) -> usize {
        self.requests.len()
    }

    fn remove(&mut self, key: &KeyPair) -> Option<IntroRequest> {
        let request = self.requests.remove(key)?;
        self.clients.remove(key.0, key);
        self.networks.remove(request.network, key);
        self.prefixes.remove(request.prefix, key);
        Some(request)
    }

    fn insert(&mut self, key: KeyPair, request: IntroRequest) {
        self.clients.insert(key.0, key);
        self.networks.insert(request.network, key);
        self.prefixes.insert(request.prefix, key);
        self.requests.insert(key, request);
    }

    /// Evict the oldest request among `members`; the scopes cap them, so this looks at
    /// a few hundred requests at most.
    fn evict_oldest<'a>(&mut self, members: impl Iterator<Item = &'a KeyPair>) {
        let oldest = members
            .filter_map(|k| self.requests.get(k).map(|r| (r.asked, *k)))
            .min()
            .map(|(_, k)| k);
        if let Some(key) = oldest {
            self.remove(&key);
        }
    }

    fn retain(&mut self, mut keep: impl FnMut(&KeyPair, &IntroRequest) -> bool) {
        let doomed: Vec<KeyPair> = self
            .requests
            .iter()
            .filter(|(k, r)| !keep(k, r))
            .map(|(k, _)| *k)
            .collect();
        for key in doomed {
            self.remove(&key);
        }
    }
}

/// Two client static keys.
type KeyPair = ([u8; 32], [u8; 32]);

struct IntroRequest {
    asked: Instant,
    network: IpAddr,
    /// IPv6 /48 (or IPv4 address) of the asking client.
    prefix: IpAddr,
}

/// State of a socket built with [`Zudp::relay_node`](crate::Zudp::relay_node).
pub(crate) struct RelayNode {
    limits: RelayLimits,
    policy: RwLock<Option<Arc<dyn RelayPolicy>>>,
    tap: RwLock<Option<RelayTap>>,
    budgets: Mutex<Budgets>,
    /// Introduction requests `(from, to)` waiting for the matching `(to, from)`.
    intros: Mutex<IntroTable>,
    /// Direct client sessions by source network and by prefix, for the session caps.
    sessions: Mutex<SessionScopes>,
    pub counters: RelayCounters,
    /// Forwarded frames and bytes per client key since the last take.
    traffic: Mutex<HashMap<[u8; 32], RelayKeyTraffic>>,
}

impl fmt::Debug for RelayNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayNode")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Direct client sessions of a relay node, by source network and by prefix.
pub(crate) struct SessionScopes {
    networks: Scopes<IpAddr, PeerAddr>,
    prefixes: Scopes<IpAddr, PeerAddr>,
    total: usize,
}

impl Default for SessionScopes {
    fn default() -> Self {
        Self {
            networks: Scopes::new(plain_weight),
            prefixes: Scopes::new(prefix_weight),
            total: 0,
        }
    }
}

impl RelayNode {
    pub fn new(limits: RelayLimits, policy: Option<Arc<dyn RelayPolicy>>) -> Self {
        Self {
            limits,
            policy: RwLock::new(policy),
            tap: RwLock::new(None),
            budgets: Mutex::new(Budgets::default()),
            intros: Mutex::new(IntroTable::default()),
            sessions: Mutex::new(SessionScopes::default()),
            counters: RelayCounters::default(),
            traffic: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_policy(&self, policy: Option<Arc<dyn RelayPolicy>>) {
        *self.policy.write() = policy;
    }

    pub fn set_tap(&self, tap: Option<RelayTap>) {
        *self.tap.write() = tap;
    }

    /// Default-deny: without a policy nothing is relayed.
    fn allowed(&self, from: &[u8; 32], to: &[u8; 32]) -> bool {
        from != to
            && self
                .policy
                .read()
                .as_ref()
                .is_some_and(|p| p.allow(from, to))
    }

    /// Charge one frame of `bytes` inner bytes to `client` at `network`, and to the node;
    /// `false` when over any of those budgets.
    #[cfg(test)]
    fn charge(&self, client: [u8; 32], network: IpAddr, bytes: usize) -> bool {
        self.charge_source(client, network, bytes) && self.charge_node(network, bytes)
    }

    fn rates(&self) -> [Rates; 4] {
        let l = &self.limits;
        [
            (
                l.packets_per_sec,
                l.burst_packets,
                l.bytes_per_sec,
                l.burst_bytes,
            ),
            (
                l.ip_packets_per_sec,
                l.ip_burst_packets,
                l.ip_bytes_per_sec,
                l.ip_burst_bytes,
            ),
            (
                l.prefix_packets_per_sec,
                l.prefix_burst_packets,
                l.prefix_bytes_per_sec,
                l.prefix_burst_bytes,
            ),
            (
                l.total_packets_per_sec,
                l.total_burst_packets,
                l.total_bytes_per_sec,
                l.total_burst_bytes,
            ),
        ]
    }

    /// Charge one frame of `bytes` inner bytes to `client`, its source network and its
    /// prefix; `false` (and nothing spent) when over one of them.  Charged for every frame
    /// a client sends, whether it is relayed or refused.
    fn charge_source(&self, client: [u8; 32], network: IpAddr, bytes: usize) -> bool {
        let now = Instant::now();
        let [per_key, per_net, per_prefix, _] = self.rates();
        // Inner frames are capped at `max_inner`, far below f64's exact-integer range.
        #[allow(clippy::cast_precision_loss)]
        let bytes = bytes as f64;
        let prefix = crate::rate::prefix_of(network);
        let mut b = self.budgets.lock();
        let key_budget = *b
            .clients
            .entry(client)
            .or_insert_with(|| Budget::full(per_key, now));
        let net_budget = *b
            .networks
            .entry(network)
            .or_insert_with(|| Budget::full(per_net, now));
        let prefix_budget = *b
            .prefixes
            .entry(prefix)
            .or_insert_with(|| Budget::full(per_prefix, now));
        let (Some(k), Some(n), Some(p)) = (
            key_budget.spend(bytes, per_key, now),
            net_budget.spend(bytes, per_net, now),
            prefix_budget.spend(bytes, per_prefix, now),
        ) else {
            return false;
        };
        b.clients.insert(client, k);
        b.networks.insert(network, n);
        b.prefixes.insert(prefix, p);
        true
    }

    /// Charge one relayed frame to the node's own budget.  While that budget runs low, a
    /// prefix that has spent more than half of its own burst is turned away first, so the
    /// heavy users of the node are the ones slowed down.
    fn charge_node(&self, network: IpAddr, bytes: usize) -> bool {
        let now = Instant::now();
        let [_, _, per_prefix, total] = self.rates();
        #[allow(clippy::cast_precision_loss)]
        let bytes = bytes as f64;
        let prefix = crate::rate::prefix_of(network);
        let mut b = self.budgets.lock();
        let mut total_budget = *b.total.get_or_insert_with(|| Budget::full(total, now));
        let (_, total_burst, _, _) = total;
        let low = {
            let mut probe = total_budget.packets;
            let _ = probe.take(0.0, total.0, total_burst, now);
            probe.tokens < total_burst * CONGESTED
        };
        if low {
            let heavy = b.prefixes.get(&prefix).is_some_and(|p| {
                let mut probe = p.packets;
                let _ = probe.take(0.0, per_prefix.0, per_prefix.1, now);
                probe.tokens < per_prefix.1 / 2.0
            });
            if heavy {
                return false;
            }
        }
        let Some(t) = total_budget.spend(bytes, total, now) else {
            return false;
        };
        total_budget = t;
        b.total = Some(total_budget);
        true
    }

    /// May `client` be told `Unreachable` once more?
    fn may_answer_unreachable(&self, client: [u8; 32]) -> bool {
        let now = Instant::now();
        self.budgets
            .lock()
            .unreachable
            .entry(client)
            .or_insert_with(|| Bucket::full(UNREACHABLE_BURST, now))
            .take(1.0, UNREACHABLE_PER_SEC, UNREACHABLE_BURST, now)
    }

    /// May `client` ask for one more introduction?
    fn may_ask_intro(&self, client: [u8; 32]) -> bool {
        let now = Instant::now();
        self.budgets
            .lock()
            .intros
            .entry(client)
            .or_insert_with(|| Bucket::full(INTRO_BURST, now))
            .take(1.0, INTROS_PER_SEC, INTRO_BURST, now)
    }

    /// The live session of the client with static key `key`.
    fn session(engine: &EngineInner, key: &[u8; 32]) -> Option<Arc<PeerState>> {
        engine
            .by_key
            .get(key)
            .map(|r| r.value().clone())
            .filter(|p| {
                !p.addr().is_relayed() && p.has_channel() && engine.peers.contains_key(&p.addr())
            })
    }

    /// Relay `inner` from `client` to the client with key `to`.
    pub async fn forward(
        &self,
        engine: &Arc<EngineInner>,
        client: &Arc<PeerState>,
        to: [u8; 32],
        inner: Bytes,
    ) {
        let (Some(from), PeerAddr::Direct(client_addr)) =
            (client.remote_static_key(), client.addr())
        else {
            return;
        };
        let network = network_of(client_addr.ip());
        let c = &self.counters;
        if inner.len() > self.limits.max_inner {
            tracing::debug!(target: "zudp::relay", len = inner.len(), max = self.limits.max_inner, "oversized relay frame dropped");
            c.dropped_oversize.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if !self.charge_source(from, network, inner.len()) {
            tracing::trace!(target: "zudp::relay", client = %client_addr, "relay rate limit");
            c.dropped_rate_limited.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // Policy and target first: a frame that is not relayed costs the node nothing.
        let allowed = self.allowed(&from, &to);
        let Some(target) = Self::session(engine, &to).filter(|_| allowed) else {
            // Offline and denied look the same to the client.
            if !allowed {
                c.denied.fetch_add(1, Ordering::Relaxed);
            }
            c.unreachable.fetch_add(1, Ordering::Relaxed);
            if self.may_answer_unreachable(from)
                && let Some(wire) =
                    crate::engine::seal(engine, client, &Frame::Unreachable { to }.encode())
            {
                engine.send_to_peer(client, wire, "unreachable").await;
            }
            return;
        };
        if !self.charge_node(network, inner.len()) {
            tracing::trace!(target: "zudp::relay", client = %client_addr, "relay node budget");
            c.dropped_rate_limited.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let tap = self.tap.read().clone();
        let deliveries = match tap {
            Some(tap) => tap(&from, &to, &inner),
            None => vec![(from, inner)],
        };
        for (claimed, inner) in deliveries {
            let len = inner.len() as u64;
            let frame = Frame::ViaFrom {
                from: claimed,
                inner,
            };
            let Some(wire) = crate::engine::seal(engine, &target, &frame.encode()) else {
                return;
            };
            target.mark_sent();
            engine.send_to_peer(&target, wire, "relay forward").await;
            c.forwarded_packets.fetch_add(1, Ordering::Relaxed);
            c.forwarded_bytes.fetch_add(len, Ordering::Relaxed);
            self.count_traffic(from, to, len);
        }
    }

    /// Counts one forwarded frame of `bytes` inner bytes from `from` to `to`.
    fn count_traffic(&self, from: [u8; 32], to: [u8; 32], bytes: u64) {
        let mut traffic = self.traffic.lock();
        for (key, sent) in [(from, true), (to, false)] {
            let full = traffic.len() >= RELAY_KEY_TRAFFIC_MAX;
            let entry = match traffic.get_mut(&key) {
                Some(entry) => entry,
                None if full => {
                    self.counters
                        .key_traffic_untracked
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                None => traffic.entry(key).or_insert(RelayKeyTraffic {
                    key,
                    ..RelayKeyTraffic::default()
                }),
            };
            if sent {
                entry.sent_packets += 1;
                entry.sent_bytes += bytes;
            } else {
                entry.received_packets += 1;
                entry.received_bytes += bytes;
            }
        }
    }

    /// Forwarded traffic per client key since the last take, which empties the table.
    pub fn take_traffic(&self) -> Vec<RelayKeyTraffic> {
        let taken = std::mem::take(&mut *self.traffic.lock());
        let mut traffic: Vec<RelayKeyTraffic> = taken.into_values().collect();
        traffic.sort_unstable_by_key(|entry| entry.key);
        traffic
    }

    /// `client` asks to be introduced to the client with key `to`.  Addresses are only
    /// handed out when both sides asked for each other, so no client can look up where
    /// another one is.
    pub async fn introduce(
        &self,
        engine: &Arc<EngineInner>,
        client: &Arc<PeerState>,
        to: [u8; 32],
    ) {
        let (Some(from), PeerAddr::Direct(client_addr)) =
            (client.remote_static_key(), client.addr())
        else {
            return;
        };
        let network = network_of(client_addr.ip());
        if !self.may_ask_intro(from)
            || !self.charge_source(from, network, 0)
            || !self.allowed(&from, &to)
        {
            return;
        }
        let Some(target) = Self::session(engine, &to) else {
            return;
        };
        let PeerAddr::Direct(target_addr) = target.addr() else {
            return;
        };
        if !self.match_intro(from, to, network) {
            return;
        }
        self.counters.introductions.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(target: "zudp::relay", a = %client_addr, b = %target_addr, "introducing relay clients");
        for (peer, key, addr) in [(client, to, target_addr), (&target, from, client_addr)] {
            if let Some(wire) =
                crate::engine::seal(engine, peer, &Frame::Intro { peer: key, addr }.encode())
            {
                engine.send_to_peer(peer, wire, "intro").await;
            }
        }
    }

    /// Record that `from` asked to be introduced to `to`; `true` when `to` already asked for
    /// `from` (both requests are consumed).  Unmatched requests are bounded per client, per
    /// network and per prefix, each overflow evicting that scope's own oldest request, and
    /// in total, where a new request makes room in the heaviest prefix (its own when it is
    /// at least as heavy as any other).  Each step looks at one scope's requests only.
    fn match_intro(&self, from: [u8; 32], to: [u8; 32], network: IpAddr) -> bool {
        let mut intros = self.intros.lock();
        if intros
            .remove(&(to, from))
            .is_some_and(|i| i.asked.elapsed() < INTRO_WINDOW)
        {
            return true;
        }
        if let Some(pending) = intros.requests.get_mut(&(from, to)) {
            // Asking again only refreshes the request; it never needs a new slot.
            pending.asked = Instant::now();
            return false;
        }
        let prefix = crate::rate::prefix_of(network);
        let t = &mut *intros;
        if t.clients.count(&from) >= MAX_INTROS_PER_CLIENT {
            let members: Vec<KeyPair> = t.clients.members(&from).copied().collect();
            t.evict_oldest(members.iter());
        }
        if t.networks.count(&network) >= MAX_INTROS_PER_NETWORK {
            let members: Vec<KeyPair> = t.networks.members(&network).copied().collect();
            t.evict_oldest(members.iter());
        }
        if t.prefixes.count(&prefix) >= MAX_INTROS_PER_PREFIX {
            let members: Vec<KeyPair> = t.prefixes.members(&prefix).copied().collect();
            t.evict_oldest(members.iter());
        }
        if t.len() >= MAX_PENDING_INTROS
            && let Some(heaviest) = t.prefixes.heaviest_for(prefix)
        {
            let members: Vec<KeyPair> = t.prefixes.members(&heaviest).copied().collect();
            t.evict_oldest(members.iter());
        }
        t.insert(
            (from, to),
            IntroRequest {
                asked: Instant::now(),
                network,
                prefix,
            },
        );
        false
    }

    /// The session of the client with `key` ended: release its introduction requests.
    pub fn forget_client(&self, key: &[u8; 32]) {
        self.intros.lock().retain(|(a, b), _| a != key && b != key);
    }

    /// A direct client session now lives at `addr`.
    pub fn track_session(&self, addr: PeerAddr) {
        let Some(direct) = addr.direct() else { return };
        let mut s = self.sessions.lock();
        if !s
            .networks
            .members(&network_of(direct.ip()))
            .any(|a| *a == addr)
        {
            s.total += 1;
        }
        s.networks.insert(network_of(direct.ip()), addr);
        s.prefixes.insert(crate::rate::prefix_of(direct.ip()), addr);
    }

    /// The direct client session at `addr` is gone (or moved).
    pub fn untrack_session(&self, addr: PeerAddr) {
        let Some(direct) = addr.direct() else { return };
        let mut s = self.sessions.lock();
        let network = network_of(direct.ip());
        if s.networks.members(&network).any(|a| *a == addr) {
            s.total = s.total.saturating_sub(1);
        }
        s.networks.remove(network, &addr);
        s.prefixes
            .remove(crate::rate::prefix_of(direct.ip()), &addr);
    }

    /// Sessions to evict before a new one from `addr` is installed in a table of
    /// `max_peers`: the least recently seen of its network when the network is at its cap
    /// (IPv4 addresses have a cap of their own), of its prefix when the prefix is, and of
    /// the heaviest prefix when the table is full.  `seen` tells when a session was last
    /// heard from.  Only the scopes involved are looked at.
    pub fn sessions_to_evict(
        &self,
        addr: std::net::SocketAddr,
        max_peers: usize,
        seen: impl Fn(&PeerAddr) -> Option<u64>,
    ) -> Vec<PeerAddr> {
        let s = self.sessions.lock();
        let network = network_of(addr.ip());
        let prefix = crate::rate::prefix_of(addr.ip());
        let per_network = match addr.ip() {
            IpAddr::V4(_) => self.limits.max_sessions_per_ipv4,
            IpAddr::V6(_) => self.limits.max_sessions_per_ip,
        };
        let lru = |members: &mut dyn Iterator<Item = &PeerAddr>, skip: &[PeerAddr]| {
            members
                .filter(|m| !skip.contains(m))
                .filter_map(|m| seen(m).map(|at| (at, *m)))
                .min()
                .map(|(_, m)| m)
        };
        let mut out = Vec::new();
        if s.networks.count(&network) >= per_network.max(1)
            && let Some(victim) = lru(&mut s.networks.members(&network), &out)
        {
            out.push(victim);
        }
        if matches!(addr.ip(), IpAddr::V6(_))
            && s.prefixes.count(&prefix) >= self.limits.max_sessions_per_prefix.max(1)
            && let Some(victim) = lru(&mut s.prefixes.members(&prefix), &out)
        {
            out.push(victim);
        }
        if s.total.saturating_sub(out.len()) >= max_peers
            && let Some(heaviest) = s.prefixes.heaviest_for(prefix)
            && let Some(victim) = lru(&mut s.prefixes.members(&heaviest), &out)
        {
            out.push(victim);
        }
        out
    }

    /// Count one session evicted to keep a source within its session caps.
    pub fn session_evicted(&self) {
        self.counters
            .sessions_evicted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Forget stale introduction requests and idle rate state.
    pub fn prune(&self) {
        self.intros
            .lock()
            .retain(|_, i| i.asked.elapsed() < INTRO_WINDOW);
        let mut b = self.budgets.lock();
        b.clients
            .retain(|_, c| c.packets.last.elapsed() < CLIENT_IDLE);
        b.networks
            .retain(|_, c| c.packets.last.elapsed() < CLIENT_IDLE);
        b.prefixes
            .retain(|_, c| c.packets.last.elapsed() < CLIENT_IDLE);
        b.intros.retain(|_, c| c.last.elapsed() < CLIENT_IDLE);
        b.unreachable.retain(|_, c| c.last.elapsed() < CLIENT_IDLE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_traffic_is_bounded_and_taken_whole() {
        let node = RelayNode::new(RelayLimits::default(), None);
        node.count_traffic([1; 32], [2; 32], 100);
        node.count_traffic([2; 32], [1; 32], 40);
        {
            let mut traffic = node.traffic.lock();
            for i in 0..RELAY_KEY_TRAFFIC_MAX - 2 {
                let mut key = [0xee; 32];
                key[..8].copy_from_slice(&(i as u64).to_le_bytes());
                traffic.insert(key, RelayKeyTraffic::default());
            }
        }
        // Known keys still count; new ones do not fit.
        node.count_traffic([1; 32], [3; 32], 10);
        assert_eq!(
            node.counters.key_traffic_untracked.load(Ordering::Relaxed),
            1
        );
        let taken = node.take_traffic();
        assert_eq!(taken.len(), RELAY_KEY_TRAFFIC_MAX);
        let first = taken.iter().find(|entry| entry.key == [1; 32]).unwrap();
        assert_eq!(
            (
                first.sent_packets,
                first.sent_bytes,
                first.received_packets,
                first.received_bytes
            ),
            (2, 110, 1, 40)
        );
        assert!(node.take_traffic().is_empty());
        node.count_traffic([3; 32], [4; 32], 1);
        assert_eq!(node.take_traffic().len(), 2);
    }

    #[test]
    fn pending_introductions_are_capped_per_client() {
        let node = RelayNode::new(RelayLimits::default(), None);
        let net: IpAddr = "198.51.100.1".parse().unwrap();
        let other: IpAddr = "203.0.113.1".parse().unwrap();
        assert!(
            !node.match_intro([9; 32], [1; 32], other),
            "legit request waits"
        );
        for i in 0..200u8 {
            assert!(!node.match_intro([7; 32], [i; 32], net));
        }
        let intros = node.intros.lock();
        assert_eq!(
            intros.requests.keys().filter(|k| k.0 == [7; 32]).count(),
            MAX_INTROS_PER_CLIENT
        );
        drop(intros);
        assert!(
            node.match_intro([1; 32], [9; 32], other),
            "a flood by one client displaced another client's request"
        );
    }

    #[test]
    fn pending_introductions_never_push_out_other_networks() {
        let node = RelayNode::new(RelayLimits::default(), None);
        let legit: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(!node.match_intro([9; 32], [1; 32], legit));
        // Many clients in one network only displace each other.
        let attacker: IpAddr = "203.0.113.1".parse().unwrap();
        for i in 0..=255u8 {
            node.match_intro([i; 32], [200; 32], attacker);
        }
        assert_eq!(
            node.intros
                .lock()
                .requests
                .values()
                .filter(|i| i.network == attacker)
                .count(),
            MAX_INTROS_PER_NETWORK
        );
        // One /48 cycling through many /64s and keys stays within its prefix cap...
        for i in 0..4_096u16 {
            let net = IpAddr::from([0x2001, 0xdb8, 1, i, 0, 0, 0, 1]);
            let mut key = [0u8; 32];
            key[..2].copy_from_slice(&i.to_be_bytes());
            key[2] = 0xee;
            node.match_intro(key, [201; 32], net);
        }
        let in_prefix = node
            .intros
            .lock()
            .requests
            .values()
            .filter(|i| i.prefix == crate::rate::prefix_of("2001:db8:1::1".parse().unwrap()))
            .count();
        assert!(in_prefix <= MAX_INTROS_PER_PREFIX, "{in_prefix}");
        // ...so other requests survive, and new ones and repeats still get in.
        assert!(!node.match_intro([2; 32], [3; 32], "192.0.2.2".parse().unwrap()));
        assert!(!node.match_intro([2; 32], [3; 32], "192.0.2.2".parse().unwrap()));
        assert!(node.match_intro([3; 32], [2; 32], "192.0.2.3".parse().unwrap()));
        assert!(
            node.match_intro([1; 32], [9; 32], "192.0.2.1".parse().unwrap()),
            "another prefix's request was pushed out"
        );
    }

    #[test]
    fn a_full_intro_table_makes_room_in_the_heaviest_prefix() {
        let node = RelayNode::new(RelayLimits::default(), None);
        let legit: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(!node.match_intro([9; 32], [1; 32], legit));
        // Fill the table from 16 /48s at their per-prefix cap.
        for p in 0..16u16 {
            for i in 0..MAX_INTROS_PER_PREFIX {
                let i = u16::try_from(i).unwrap();
                let net = IpAddr::from([0x2001, p, 0, i, 0, 0, 0, 1]);
                let mut key = [0u8; 32];
                key[..2].copy_from_slice(&p.to_be_bytes());
                key[2..4].copy_from_slice(&i.to_be_bytes());
                node.match_intro(key, [201; 32], net);
            }
        }
        assert!(node.intros.lock().len() <= MAX_PENDING_INTROS);
        assert!(!node.match_intro([4; 32], [5; 32], "192.0.2.4".parse().unwrap()));
        assert!(
            node.intros
                .lock()
                .requests
                .contains_key(&([4; 32], [5; 32])),
            "a newcomer was refused by a full table"
        );
        assert!(
            node.match_intro([1; 32], [9; 32], "192.0.2.1".parse().unwrap()),
            "a light prefix paid for the heavy ones"
        );
    }

    #[test]
    fn budgets_are_per_key_per_network_and_total() {
        let limits = RelayLimits::default()
            .packet_rate(0.0, 5.0)
            .ip_packet_rate(0.0, 8.0)
            .total_packet_rate(0.0, 12.0);
        let node = RelayNode::new(limits, None);
        let net_a: IpAddr = "198.51.100.1".parse().unwrap();
        let net_b: IpAddr = "203.0.113.1".parse().unwrap();
        let ok = |key: u8, net| (0..20).filter(|_| node.charge([key; 32], net, 10)).count();
        assert_eq!(ok(1, net_a), 5, "per-key budget");
        assert_eq!(ok(2, net_a), 3, "fresh key, same network: network budget");
        assert_eq!(
            ok(3, net_b),
            4,
            "other network: only the total budget is left"
        );
    }

    /// One IPv6 /48 spread over many /64s gets its prefix budget, not the node's, and a
    /// client elsewhere keeps being relayed.
    #[test]
    fn one_prefix_cannot_take_the_node_budget() {
        let node = RelayNode::new(RelayLimits::default(), None);
        let legit_net: IpAddr = "198.51.100.7".parse().unwrap();
        let (mut attacker_ok, mut legit_ok) = (0u64, 0u32);
        let start = Instant::now();
        for i in 0..200_000u32 {
            let n = u16::try_from(i % 32).unwrap();
            let mut key = [0xbb; 32];
            key[..2].copy_from_slice(&n.to_be_bytes());
            let net = network_of(IpAddr::from([0x2a00, 0xdead, 0, n, 0, 0, 0, 1]));
            attacker_ok += u64::from(node.charge(key, net, 64));
            if i % 500 == 0 {
                legit_ok += u32::from(node.charge([0x11; 32], legit_net, 64));
            }
        }
        // Its burst plus its rate for the time the loop took; the node's alone is 10 000.
        let allowed = 1_600.0 + 8_000.0 * start.elapsed().as_secs_f64() + 50.0;
        #[allow(clippy::cast_precision_loss)]
        let got = attacker_ok as f64;
        assert!(
            got <= allowed,
            "{attacker_ok} frames for one /48 (at most {allowed})"
        );
        assert_eq!(legit_ok, 400, "the other client was starved");
    }

    /// A congested node sheds the prefixes that used most of their own burst first.
    #[test]
    fn a_congested_node_sheds_heavy_prefixes_first() {
        let limits = RelayLimits::default()
            .total_packet_rate(0.0, 100.0)
            .prefix_packet_rate(0.0, 90.0);
        let node = RelayNode::new(limits, None);
        let heavy: IpAddr = "2001:db8:1::1".parse().unwrap();
        let light: IpAddr = "198.51.100.9".parse().unwrap();
        let mut heavy_ok = 0;
        for i in 0..200u8 {
            heavy_ok += u32::from(node.charge([i; 32], network_of(heavy), 10));
        }
        // Shed once the node is down to a quarter of its burst, short of its own 90.
        assert!(heavy_ok <= 76, "{heavy_ok}");
        assert!(
            (0..10).all(|_| node.charge([0x77; 32], light, 10)),
            "a light prefix was shed"
        );
    }

    /// Introduction requests are budgeted per client, and one costs a look at a few
    /// scopes however full the table is.
    #[test]
    fn introduction_requests_are_budgeted_and_cheap() {
        let node = RelayNode::new(RelayLimits::default(), None);
        let asked = (0..100).filter(|_| node.may_ask_intro([5; 32])).count();
        assert_eq!(asked, usize::try_from(INTRO_BURST as u32).unwrap());
        let time = |node: &RelayNode, base: u32| {
            let start = Instant::now();
            for i in 0..2_000u32 {
                let mut key = [0xaa; 32];
                key[..4].copy_from_slice(&(base + i).to_be_bytes());
                let net =
                    IpAddr::from([0x2a00, 1, 0, u16::try_from(i % 4_096).unwrap(), 0, 0, 0, 1]);
                node.match_intro(key, [7; 32], net);
            }
            start.elapsed()
        };
        let empty = RelayNode::new(RelayLimits::default(), None);
        let cold = time(&empty, 0);
        for p in 0..64u16 {
            for i in 0..64u16 {
                let net = IpAddr::from([0x2001, p, 0, i, 0, 0, 0, 1]);
                let mut key = [0u8; 32];
                key[..2].copy_from_slice(&p.to_be_bytes());
                key[2..4].copy_from_slice(&i.to_be_bytes());
                node.match_intro(key, [201; 32], net);
            }
        }
        assert_eq!(node.intros.lock().len(), MAX_PENDING_INTROS);
        let full = time(&node, 1 << 20);
        assert!(full < cold * 8, "full table {full:?} vs empty {cold:?}");
    }

    /// Carrier-grade NAT: one IPv4 address holding many sessions is not the first to go
    /// when a full table makes room, and has a session cap of its own.
    #[test]
    fn an_ipv4_address_weighs_less_than_a_site() {
        let node = RelayNode::new(RelayLimits::default(), None);
        let cgnat: std::net::SocketAddr = "203.0.113.1:1".parse().unwrap();
        for port in 0..64u16 {
            node.track_session(PeerAddr::Direct(std::net::SocketAddr::new(
                cgnat.ip(),
                1000 + port,
            )));
        }
        for i in 0..16u16 {
            let a = std::net::SocketAddr::new(IpAddr::from([0x2001, 0xdb8, 9, i, 0, 0, 0, 1]), 1);
            node.track_session(PeerAddr::Direct(a));
        }
        let newcomer: std::net::SocketAddr = "198.51.100.1:5".parse().unwrap();
        let doomed = node.sessions_to_evict(newcomer, 80, |_| Some(0));
        assert_eq!(doomed.len(), 1);
        assert!(
            doomed[0].direct().is_some_and(|a| a.is_ipv6()),
            "the shared IPv4 address paid: {doomed:?}"
        );
        assert!(
            node.sessions_to_evict(cgnat, 10_000, |_| Some(0))
                .is_empty()
        );
    }
}
