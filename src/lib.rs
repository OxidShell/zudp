//! # ZUDP — Zero UDP
//!
//! A minimal, low-overhead UDP protocol with optional reliability, fragmentation,
//! keepalives, end-to-end encryption, and relayed sessions with hole punching.
//!
//! ## Quick start
//!
//! ```rust,no_run
//! use zudp::{RawBytes, Zudp};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     // Multi-peer socket — message type on the terminal call
//!     let mut socket = Zudp::default().port(5000).listen::<RawBytes>().await?;
//!     let pkt = socket.recv().await?;   // pkt.msg, pkt.from, pkt.stream
//!
//!     // Single-peer connection
//!     let mut conn = Zudp::default().port(0).connect::<RawBytes>("1.2.3.4:5000".parse()?).await?;
//!     conn.send(RawBytes(bytes::Bytes::from_static(b"ping"))).await?;
//!     let pkt = conn.recv().await?;     // pkt.msg, pkt.from (== peer), pkt.stream
//!     Ok(())
//! }
//! ```
//!
//! [`RawBytes`] moves opaque bytes without copying them; enable a codec feature (`wincode`,
//! `bitcode`, `rkyv`, `serde`) to send typed messages instead.
//!
//! ## Peers, direct and relayed
//!
//! Peers are named by [`PeerAddr`].  A direct peer is its UDP address — every method that
//! takes a peer accepts a `SocketAddr` through `impl Into<PeerAddr>`.  With the `security`
//! feature, a client connected to a relay node (a socket built with `Zudp::relay_node`,
//! `relay` feature) reaches other clients of that relay by static public key with
//! `ZudpSocket::connect_via`; the session is end-to-end encrypted, the relay only forwards
//! ciphertext, and hole punching moves it onto a direct path when NAT allows.  Such a peer
//! is a `PeerAddr::Relayed` handle that stays the same whichever path its traffic takes.

mod addr;
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench_support;
mod cc;
mod codec;
#[cfg(feature = "security")]
mod cookie;
#[cfg(feature = "security")]
mod crypto;
#[cfg(feature = "discovery")]
mod discovery;
mod engine;
mod error;
mod event;
mod frag;
mod frame;
#[cfg(feature = "security")]
mod handshake;
#[cfg(feature = "security")]
mod lanes;
mod mtu;
#[cfg(feature = "security")]
mod opener;
mod peer;
#[cfg(feature = "security")]
mod queue;
mod rate;
#[cfg(feature = "security")]
mod relay;
#[cfg(feature = "security")]
mod security;
mod socket;
#[cfg(feature = "security")]
mod unconfirmed;

/// Stream ID for the default reliable channel.  Pass to `send_stream` / `recv_stream`
/// or use `send` / `recv` which implicitly target this stream.
pub const DEFAULT_STREAM: u16 = 0;

pub use addr::{Path, PeerAddr};
#[cfg(all(feature = "wincode", not(feature = "serde"), not(feature = "rkyv")))]
pub use codec::WincodeConfig;
pub use codec::{Decode, Encode};
#[cfg(feature = "discovery")]
pub use discovery::{
    AdvertiseHandle, AppId, BEACONS_PER_SEC, DISCOVERY_PORT, DiscoveredPeer, Discovery,
    DiscoveryConfig, DiscoveryEvent, ScanStream,
};
pub use error::Error;
pub use event::{CloseReason, DisconnectReason, PeerEvent, PeerEvents};
pub use frame::WIRE_VERSION;
#[cfg(feature = "security")]
pub use handshake::{HandshakeMode, KeyPolicy};
#[cfg(feature = "relay")]
#[doc(hidden)]
pub use relay::node::RelayTap;
#[cfg(feature = "relay")]
pub use relay::node::{
    RELAY_KEY_TRAFFIC_MAX, RelayDelivery, RelayKeyTraffic, RelayLimits, RelayPolicy, RelayUplink,
};
#[cfg(feature = "security")]
pub use security::{Cipher, Keypair, ReplayWindow};
pub use socket::{Fragmentation, RecvBufferSizes, SocketHandle};

/// Raw byte passthrough codec: zudp treats the payload as opaque bytes.
///
/// Sending copies the bytes once, into the buffer the frame is sealed in; receiving hands
/// over the received buffer itself, without copying.  Use this when you own the framing,
/// e.g. to carry IP packets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawBytes(pub Bytes);

impl From<Bytes> for RawBytes {
    fn from(bytes: Bytes) -> Self {
        Self(bytes)
    }
}

impl From<RawBytes> for Bytes {
    fn from(raw: RawBytes) -> Self {
        raw.0
    }
}

impl Encode for RawBytes {
    fn encode_to_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(self.0.to_vec())
    }

    fn encode_into(&self, buf: &mut bytes::BytesMut) -> Result<(), Error> {
        buf.extend_from_slice(&self.0);
        Ok(())
    }

    fn encoded_len_hint(&self) -> usize {
        self.0.len()
    }
}

impl Decode for RawBytes {
    fn decode_from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(RawBytes(Bytes::copy_from_slice(bytes)))
    }

    fn decode_owned(bytes: Bytes) -> Result<Self, Error> {
        Ok(RawBytes(bytes))
    }
}

/// A clonable send handle for a [`ZudpSocket`].
///
/// Obtained via [`ZudpSocket::sender`]. Multiple `ZudpSender` instances share
/// the same underlying socket through an [`Arc`], so they can be passed freely
/// across tasks or threads.
#[derive(Clone)]
pub struct ZudpSender {
    inner: Arc<Inner>,
}

impl ZudpSender {
    /// Subscribe to peer lifecycle events; see [`PeerEvent`].
    #[must_use]
    pub fn events(&self) -> PeerEvents {
        self.inner.events()
    }

    /// Forget `peer` now: drop its session, buffers and receive state and emit
    /// [`PeerEvent::Disconnected`] with [`DisconnectReason::Removed`].  Returns `false` when
    /// the peer was unknown.
    ///
    /// A peer with a secure session is told (best effort, a few authenticated `Close`
    /// frames): it drops the session at once and reports
    /// [`DisconnectReason::Closed`]`(`[`CloseReason::Removed`]`)` instead of waiting for its
    /// peer timeout.
    #[must_use = "false means the peer was not known"]
    pub fn remove_peer(&self, peer: impl Into<PeerAddr>) -> bool {
        self.inner.engine.remove_peer(peer.into())
    }

    /// Send a reliable, ordered message to `peer` on stream 0; see [`ZudpSocket::send`].
    ///
    /// # Errors
    /// As [`ZudpSocket::send`].
    pub async fn send<M: Encode>(&self, msg: M, peer: impl Into<PeerAddr>) -> Result<(), Error> {
        self.inner
            .send_msg(&msg, peer.into(), true, DEFAULT_STREAM)
            .await
    }

    /// Send an unreliable datagram to `peer`; see [`ZudpSocket::send_unreliable`].
    ///
    /// With this a tunnel moves each direction in its own task: one task reads the device
    /// and sends through a `ZudpSender`, another drives `recv` and writes the device.
    ///
    /// # Errors
    /// As [`ZudpSocket::send_unreliable`].
    pub async fn send_unreliable<M: Encode>(
        &self,
        msg: M,
        peer: impl Into<PeerAddr>,
    ) -> Result<(), Error> {
        self.inner
            .send_msg(&msg, peer.into(), false, DEFAULT_STREAM)
            .await
    }

    /// Send `msgs` to `peer` as unreliable datagrams in one batch; see
    /// [`ZudpSocket::send_unreliable_many`].
    ///
    /// # Errors
    /// As [`ZudpSocket::send_unreliable_many`].
    pub async fn send_unreliable_many<M: Encode>(
        &self,
        msgs: impl IntoIterator<Item = M>,
        peer: impl Into<PeerAddr>,
    ) -> Result<(), Error> {
        self.inner.send_datagrams(msgs, peer.into(), false).await
    }

    /// Send `msgs` to `peer` as unreliable datagrams in one batch, each in one datagram
    /// whatever its size.
    ///
    /// Unlike [`send_unreliable_many`](Self::send_unreliable_many), a message above the MTU
    /// is not split into fragments, which are tracked and retransmitted: it leaves whole
    /// and IP fragments it, or it is lost where IP may not
    /// ([`Fragmentation::DontFragment`]).  For traffic that must never be retransmitted,
    /// such as what a tunnel or a relay carries.
    ///
    /// # Errors
    /// As [`ZudpSocket::send_unreliable`]; datagrams before a failure may have been sent.
    pub async fn send_unreliable_whole<M: Encode>(
        &self,
        msgs: impl IntoIterator<Item = M>,
        peer: impl Into<PeerAddr>,
    ) -> Result<(), Error> {
        self.inner.send_datagrams(msgs, peer.into(), true).await
    }

    /// Relay node: deliver `inner`, a frame another relay took from its client with key
    /// `from` and handed over (see [`RelayUplink`]), to the client here with key `to`.
    ///
    /// The policy is **not** asked: the caller answers for the relay the frame came from
    /// and for `from` being allowed to reach `to`.  The frame is charged to a budget of
    /// `from` at the per-key rate and to the node's budget, and it only ever goes to a
    /// session of this node, never to the uplink.
    #[cfg(feature = "relay")]
    pub async fn relay_deliver(&self, from: [u8; 32], to: [u8; 32], inner: Bytes) -> RelayDelivery {
        let engine = &self.inner.engine;
        match &engine.relay {
            Some(node) => node.deliver(engine, from, to, inner).await,
            None => RelayDelivery::Dropped,
        }
    }

    /// Relay node: the client with key `from` of another relay, which sees it at
    /// `observed`, asks to be introduced to the client here with key `to` (see
    /// [`RelayUplink::introduce`]).
    ///
    /// The client here learns the address only if it asked for `from` too, within 10 s
    /// of this request.  The policy is not asked, as in
    /// [`relay_deliver`](Self::relay_deliver).
    #[cfg(feature = "relay")]
    pub async fn relay_introduce(&self, from: [u8; 32], to: [u8; 32], observed: SocketAddr) {
        let engine = &self.inner.engine;
        if let Some(node) = &engine.relay {
            node.introduce_elsewhere(engine, from, to, observed).await;
        }
    }

    /// Relay node: another relay could not deliver what the client here with key `client`
    /// sent to `to` ([`RelayDelivery::Unreachable`]); the client is told, as when `to` is
    /// not connected here.
    #[cfg(feature = "relay")]
    pub async fn relay_unreachable(&self, client: [u8; 32], to: [u8; 32]) {
        let engine = &self.inner.engine;
        if let Some(node) = &engine.relay {
            node.unreachable_elsewhere(engine, client, to).await;
        }
    }

    /// Send `msgs` to `peer` as reliable, ordered messages on stream 0 in one batch; see
    /// [`ZudpSocket::send_many`].
    ///
    /// # Errors
    /// As [`ZudpSocket::send_many`].
    pub async fn send_many<M: Encode>(
        &self,
        msgs: impl IntoIterator<Item = M>,
        peer: impl Into<PeerAddr>,
    ) -> Result<(), Error> {
        self.inner
            .send_reliable_many(msgs, peer.into(), DEFAULT_STREAM)
            .await
    }

    /// Send `msg` to `peer` on `stream_id`.
    ///
    /// # Errors
    /// Returns `Err` on I/O failure or if the message is too large to fragment.
    pub async fn send_stream<M: Encode>(
        &self,
        msg: M,
        peer: impl Into<PeerAddr>,
        stream_id: u16,
    ) -> Result<(), Error> {
        self.inner
            .send_msg(&msg, peer.into(), true, stream_id)
            .await
    }

    /// Open a session with a direct peer; see [`ZudpSocket::connect`].
    ///
    /// # Errors
    /// As [`ZudpSocket::connect`].
    pub async fn connect(&self, peer: SocketAddr) -> Result<PeerAddr, Error> {
        Ok(*self.inner.connect(peer).await?.addr.read())
    }

    /// Open a session with a direct peer whose key is known; see
    /// [`ZudpSocket::connect_with_key`].
    ///
    /// # Errors
    /// As [`ZudpSocket::connect_with_key`].
    #[cfg(feature = "security")]
    pub async fn connect_with_key(
        &self,
        peer: SocketAddr,
        key: [u8; 32],
    ) -> Result<PeerAddr, Error> {
        Ok(*self.inner.connect_with_key(peer, key).await?.addr.read())
    }

    /// Open a relayed session; see [`ZudpSocket::connect_via`].
    ///
    /// # Errors
    /// As [`ZudpSocket::connect_via`].
    #[cfg(feature = "security")]
    pub async fn connect_via(
        &self,
        relay: SocketAddr,
        target: [u8; 32],
    ) -> Result<PeerAddr, Error> {
        Ok(*self.inner.connect_via(relay, target).await?.addr.read())
    }

    /// Accept new relayed sessions from `relay`; see [`Zudp::accept_relayed_from`].
    #[cfg(feature = "security")]
    pub fn accept_relayed_from(&self, relay: SocketAddr) {
        self.inner.accept_relayed_from(relay);
    }

    /// Allow sessions with `key`; see [`ZudpSocket::allow_key`].
    ///
    /// # Errors
    /// As [`ZudpSocket::allow_key`].
    #[cfg(feature = "security")]
    pub fn allow_key(&self, key: [u8; 32]) -> Result<bool, Error> {
        self.inner.allow_key(key)
    }

    /// Stop allowing `key` and end its sessions; see [`ZudpSocket::revoke_key`].
    ///
    /// # Errors
    /// As [`ZudpSocket::revoke_key`].
    #[cfg(feature = "security")]
    pub fn revoke_key(&self, key: [u8; 32]) -> Result<bool, Error> {
        self.inner.revoke_key(key)
    }

    /// Replace the allowlist; see [`ZudpSocket::set_allowed_keys`].
    ///
    /// # Errors
    /// As [`ZudpSocket::set_allowed_keys`].
    #[cfg(feature = "security")]
    pub fn set_allowed_keys(&self, keys: impl IntoIterator<Item = [u8; 32]>) -> Result<(), Error> {
        self.inner.set_allowed_keys(keys)
    }

    /// The allowed keys; see [`ZudpSocket::allowed_keys`].
    #[cfg(feature = "security")]
    #[must_use]
    pub fn allowed_keys(&self) -> Option<Vec<[u8; 32]>> {
        self.inner.engine.allowed_keys.snapshot()
    }

    /// Approve hole punching to the relayed `peer`; see [`ZudpSocket::punch`].
    ///
    /// # Errors
    /// As [`ZudpSocket::punch`].
    #[cfg(feature = "security")]
    pub fn punch(&self, peer: impl Into<PeerAddr>) -> Result<(), Error> {
        relay::punch(&self.inner.engine, peer.into())
    }

    /// The path traffic to `peer` takes now; see [`ZudpSocket::peer_path`].
    #[must_use]
    pub fn peer_path(&self, peer: impl Into<PeerAddr>) -> Option<Path> {
        self.inner.peer_path(peer.into())
    }

    /// Probe the relayed `peer` straight at `candidates`; see [`ZudpSocket::probe_paths`].
    ///
    /// # Errors
    /// As [`ZudpSocket::probe_paths`].
    #[cfg(feature = "security")]
    pub fn probe_paths(
        &self,
        peer: impl Into<PeerAddr>,
        candidates: &[SocketAddr],
    ) -> Result<(), Error> {
        relay::probe(&self.inner.engine, peer.into(), candidates)
    }

    /// Smoothed RTT to `peer` as measured by transport-level Ping/Pong.
    /// Returns `None` until the first Pong has been received.
    #[must_use]
    pub fn peer_srtt(&self, peer: impl Into<PeerAddr>) -> Option<std::time::Duration> {
        self.inner.engine.peers.get(&peer.into())?.cc.lock().srtt()
    }
}

/// Per-peer statistics snapshot.  Returned by [`ZudpSocket::peer_stats`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PeerStats {
    /// Smoothed round-trip time.  `None` until the first Pong is received.
    pub srtt: Option<Duration>,
    /// `srtt / min_rtt`: near 1.0 = clear path; >1.25 = queue building.  `None` until first RTT sample.
    pub congestion_factor: Option<f64>,
    /// Current BBR-lite pacing rate estimate in bytes/second.
    pub pacing_rate_bps: u64,
    /// Total application payload bytes received from this peer.
    pub rx_bytes: u64,
    /// Total application payload bytes sent to this peer.
    pub tx_bytes: u64,
    /// Number of frames retransmitted due to NACKs from this peer.
    pub retransmit_count: u64,
}

/// Engine-wide drop counters.  Returned by [`ZudpSocket::engine_stats`].
///
/// All counters are monotonically increasing since the socket was created.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct EngineStats {
    /// Packets dropped because the source IP exceeded the configured per-IP rate limit.
    pub dropped_rate_limited: u64,
    /// New peers rejected because the peer table was full (triggers LRU eviction).
    pub dropped_peer_cap: u64,
    /// Plaintext data frames dropped because this socket requires encryption.
    pub dropped_unauthenticated: u64,
    /// Relayed frames dropped because the relay attributed them to a peer other than the
    /// one their end-to-end session authenticates.
    pub dropped_forged: u64,
    /// Relayed frames dropped because their relay was neither accepted
    /// (`Zudp::accept_relayed_from`) nor carrying a session we opened through it.
    pub dropped_relay_unaccepted: u64,
    /// Secure frames decrypted on several threads at once because they arrived in a large
    /// batch (see `Zudp::decrypt_threads`); the rest were decrypted inline.
    pub decrypted_in_parallel: u64,
    /// Noise XX initiations ignored, unanswered, because the socket only accepts IK (see
    /// `Zudp::handshake_mode`).
    pub dropped_xx_initiations: u64,
    /// Relay node: frames forwarded between clients.
    pub relay_forwarded_packets: u64,
    /// Relay node: inner bytes forwarded between clients.
    pub relay_forwarded_bytes: u64,
    /// Relay node: frames dropped by a client's packet or byte rate limit.
    pub relay_dropped_rate_limited: u64,
    /// Relay node: frames dropped for exceeding the maximum inner size.
    pub relay_dropped_oversize: u64,
    /// Relay node: `Unreachable` answers sent (target offline or denied).
    pub relay_unreachable: u64,
    /// Relay node: of those, the ones the policy denied.
    pub relay_denied: u64,
    /// Relay node: sessions evicted to keep a source network or prefix within its session
    /// caps, or to make room in a full table at the expense of its heaviest prefix.
    pub relay_sessions_evicted: u64,
    /// Relay node: client pairs introduced to each other for hole punching.
    pub relay_introductions: u64,
    /// Relay node: frame ends (a sender or a receiver) not counted per key because the
    /// per-key table already held `RELAY_KEY_TRAFFIC_MAX` keys.
    pub relay_key_traffic_untracked: u64,
    /// Relay node: frames of clients handed to another relay (`RelayUplink`); not counted
    /// as forwarded here.
    pub relay_handed_over_packets: u64,
    /// Relay node: inner bytes of those frames.
    pub relay_handed_over_bytes: u64,
    /// Relay node: of the forwarded frames, the ones another relay handed over.
    pub relay_taken_over_packets: u64,
    /// Relay node: inner bytes of those frames.
    pub relay_taken_over_bytes: u64,
}

/// A message received from a ZUDP socket, together with its origin and stream.
///
/// Returned by [`ZudpSocket::recv`] and [`ZudpConn::recv`].
///
/// ```rust,no_run
/// # use zudp::{Zudp, Packet, RawBytes};
/// # async fn f() -> Result<(), zudp::Error> {
/// # let mut socket = Zudp::default().port(0).listen::<RawBytes>().await?;
/// // field access
/// let pkt = socket.recv().await?;
/// println!("from {} on stream {}", pkt.from, pkt.stream);
///
/// // or destructure
/// let Packet { msg, from, stream } = socket.recv().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct Packet<M> {
    /// The decoded application message.
    pub msg: M,
    /// The peer the message came from.  For a direct peer this compares equal to its
    /// `SocketAddr`; see [`PeerAddr`].
    pub from: PeerAddr,
    /// Stream the message was sent on (`0` = [`DEFAULT_STREAM`]).
    pub stream: u16,
}

/// Re-exported so users can derive `Encode`/`Decode` without a direct `bitcode` dependency.
#[cfg(feature = "bitcode")]
pub use ::bitcode;
/// Re-exported alongside `serde` for codec access without a direct `postcard` dependency.
#[cfg(feature = "serde")]
pub use ::postcard;
/// Re-exported so users can use `rkyv::Archive`, `rkyv::Serialize`, `rkyv::Deserialize` without a direct `rkyv` dependency.
#[cfg(feature = "rkyv")]
pub use ::rkyv;
/// Re-exported so users can derive `Serialize`/`Deserialize` without a direct `serde` dependency.
#[cfg(feature = "serde")]
pub use ::serde;
/// Re-exported so users can derive `SchemaWrite`/`SchemaRead` without a direct `wincode` dependency
/// (add `#[wincode(crate = "zudp::wincode")]` next to the derive).
#[cfg(feature = "wincode")]
pub use ::wincode;

use std::{
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use engine::EngineInner;
use parking_lot::RwLock;
use tokio::sync::mpsc;

use frag::fragment;
use peer::{PeerState, SentFrame};
use socket::RawSocket;

/// Protocol configuration, built via [`Zudp`].
#[derive(Clone)]
pub struct Config {
    pub(crate) port: u16,
    pub(crate) bind_ip: IpAddr,
    /// Enable NACK-based reliability for `send()` calls.
    pub(crate) reliable: bool,
    /// Interval between keepalive probes when the channel is idle.
    pub(crate) keepalive_interval: Duration,
    /// Sent-packet buffer entries older than this are assumed delivered and pruned.
    pub(crate) sent_prune_age: Duration,
    /// Application-level MTU: messages larger than this are fragmented.
    pub(crate) mtu: usize,
    /// Ceiling for path MTU discovery (see [`Zudp::max_mtu`]).
    pub(crate) max_mtu: usize,
    /// Whether IP may fragment datagrams larger than the path (see [`Zudp::fragmentation`]).
    pub(crate) fragmentation: Fragmentation,
    /// Runs on every data socket once it is bound (see [`Zudp::configure_socket`]).
    pub(crate) socket_hook: Option<socket::SocketHook>,
    /// Noise X25519 keypair; when set, all data frames are encrypted end-to-end.
    #[cfg(feature = "security")]
    pub(crate) security: Option<security::Keypair>,
    /// Whether sessions need a key from the allowlist.
    #[cfg(feature = "security")]
    pub(crate) key_policy: KeyPolicy,
    /// The allowlist the socket starts with (pinned keys).
    #[cfg(feature = "security")]
    pub(crate) pinned_keys: Vec<[u8; 32]>,
    /// Punch relayed sessions through to a direct path when NAT allows it.
    #[cfg(feature = "security")]
    pub(crate) punching: bool,
    /// Offer AES-256-GCM in handshakes when the CPU runs it in hardware.
    #[cfg(feature = "security")]
    pub(crate) aes_gcm: bool,
    /// The socket's receive buffers (see [`Zudp::recv_buffers`]).
    pub(crate) recv_buffers: RecvBufferSizes,
    /// Threads that open the Secure frames of a large receive batch (see
    /// [`Zudp::decrypt_threads`]).
    #[cfg(feature = "security")]
    pub(crate) decrypt_threads: std::num::NonZeroUsize,
    /// Relays allowed to deliver new inbound relayed sessions.
    #[cfg(feature = "security")]
    pub(crate) accept_relays: Vec<SocketAddr>,
    /// Which Noise patterns this socket runs.
    #[cfg(feature = "security")]
    pub(crate) handshake_mode: HandshakeMode,
    /// Relay node limits; `Some` makes this socket a relay node.
    #[cfg(feature = "relay")]
    pub(crate) relay: Option<RelayLimits>,
    /// Initial relay policy; `None` relays nothing.
    #[cfg(feature = "relay")]
    pub(crate) relay_policy: Option<Arc<dyn RelayPolicy>>,
    /// Maximum number of tracked peers.  New peers beyond this limit are handled
    /// ephemerally (not inserted into the peer table) to cap memory usage.
    pub(crate) max_peers: usize,
    /// Per-IP packet rate limit in packets per second (token bucket).  0 = disabled.
    pub(crate) max_pps_per_ip: f64,
    /// Per-stream sent-frame buffer cap for NACK retransmission.
    ///
    /// Each frame slot holds one UDP fragment (~MTU bytes).  At 1 400 B/frame the default
    /// of 1 024 covers ~1.4 MB per stream; raise this for high-bitrate streams (e.g. set
    /// to 8 192 for 30 fps H.264 video at 5 Mbps, which generates ~450 frags/s).
    pub(crate) sent_buffer_frames: usize,
    /// Streams one peer may have receive state for.
    pub(crate) max_recv_streams: usize,
    /// Received bytes held for one peer before more frames are dropped.
    pub(crate) recv_buffer_bytes: usize,
    pub(crate) recv_buffer_total: usize,
    /// How long a Noise handshake may take before it is abandoned.
    pub(crate) handshake_timeout: Duration,
    /// Age at which the side that negotiated a session key replaces it.
    #[cfg(feature = "security")]
    pub(crate) rekey_after: Duration,
    /// Handshake initiations per second accepted without a cookie; above it the
    /// initiator must prove its address first.
    #[cfg(feature = "security")]
    pub(crate) handshake_load_limit: f64,
    /// Silence after which a peer is dropped; `None` = 3 × keepalive interval.
    pub(crate) peer_timeout: Option<Duration>,
    /// Silence after which a path that is sent to counts as dead; `None` = only the timeouts.
    pub(crate) dead_path_after: Option<Duration>,
    /// Extra flows for busy sessions; see [`Zudp::lanes`].
    #[cfg(feature = "security")]
    pub(crate) lanes: Option<lanes::LaneConfig>,
    #[cfg(feature = "security")]
    pub(crate) fair_queue: Option<lanes::FlowOf>,
}

impl Config {
    pub(crate) fn effective_peer_timeout(&self) -> Duration {
        self.peer_timeout.unwrap_or(self.keepalive_interval * 3)
    }

    /// Age after which a session key is never used again (WireGuard's 180 s for its 120 s
    /// rekey interval): rekeying has half the interval again to succeed.
    #[cfg(feature = "security")]
    pub(crate) fn key_lifetime(&self) -> Duration {
        self.rekey_after + self.rekey_after / 2
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: 0,
            bind_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            reliable: true,
            keepalive_interval: Duration::from_secs(5),
            sent_prune_age: Duration::from_secs(10),
            mtu: 1400,
            max_mtu: mtu::DEFAULT_MTU_CEILING,
            fragmentation: Fragmentation::Allowed,
            socket_hook: None,
            #[cfg(feature = "security")]
            security: None,
            #[cfg(feature = "security")]
            key_policy: KeyPolicy::default(),
            #[cfg(feature = "security")]
            pinned_keys: Vec::new(),
            #[cfg(feature = "security")]
            punching: true,
            #[cfg(feature = "security")]
            aes_gcm: true,
            #[cfg(feature = "security")]
            decrypt_threads: default_decrypt_threads(),
            #[cfg(feature = "security")]
            accept_relays: Vec::new(),
            #[cfg(feature = "security")]
            handshake_mode: HandshakeMode::default(),
            #[cfg(feature = "relay")]
            relay: None,
            #[cfg(feature = "relay")]
            relay_policy: None,
            recv_buffers: RecvBufferSizes::default(),
            max_peers: 1_024,
            max_pps_per_ip: 1_000.0,
            sent_buffer_frames: 1_024,
            max_recv_streams: 1_024,
            recv_buffer_bytes: 16 << 20,
            recv_buffer_total: 256 << 20,
            handshake_timeout: Duration::from_secs(5),
            #[cfg(feature = "security")]
            rekey_after: Duration::from_secs(120),
            #[cfg(feature = "security")]
            handshake_load_limit: 1_000.0,
            peer_timeout: None,
            dead_path_after: None,
            #[cfg(feature = "security")]
            lanes: None,
            #[cfg(feature = "security")]
            fair_queue: None,
        }
    }
}

/// Most threads opening receive batches by default: past four, one flow rarely has the
/// datagrams per batch to keep more busy.
#[cfg(feature = "security")]
const MAX_DEFAULT_DECRYPT_THREADS: usize = 4;

/// One thread per core, up to [`MAX_DEFAULT_DECRYPT_THREADS`].
#[cfg(feature = "security")]
fn default_decrypt_threads() -> std::num::NonZeroUsize {
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    std::num::NonZeroUsize::new(cores.min(MAX_DEFAULT_DECRYPT_THREADS))
        .unwrap_or(std::num::NonZeroUsize::MIN)
}

/// Entry point for constructing a ZUDP socket.
///
/// Chain configuration methods, then call `.listen::<M>()` or `.connect::<M>(peer)`.
/// The message type `M` can also be inferred from a variable annotation:
///
/// ```rust,no_run
/// # use zudp::{Zudp, ZudpSocket};
/// # #[derive(zudp::wincode::SchemaWrite, zudp::wincode::SchemaRead)] #[wincode(crate = "zudp::wincode")] enum Msg { Hi }
/// # async fn f() -> Result<(), zudp::Error> {
/// // turbofish on the terminal call
/// let socket = Zudp::default().port(1234).listen::<Msg>().await?;
///
/// // or inferred from the type annotation
/// let socket: ZudpSocket<Msg> = Zudp::default().port(1234).listen().await?;
/// # Ok(()) }
/// ```
#[derive(Clone, Default)]
pub struct Zudp {
    config: Config,
}

impl Zudp {
    /// Bind on this port (0 = OS-assigned).
    #[must_use]
    pub fn port(mut self, port: u16) -> Self {
        self.config.port = port;
        self
    }

    /// Bind on this specific IP (default: `0.0.0.0`).
    ///
    /// `::` serves IPv4 and IPv6 from one socket; IPv4 remotes are still named by their
    /// IPv4 address, never as `::ffff:a.b.c.d`.
    #[must_use]
    pub fn bind_ip(mut self, ip: IpAddr) -> Self {
        self.config.bind_ip = ip;
        self
    }

    /// Enable or disable NACK-based reliability (default: `true`).
    ///
    /// When disabled, every `send()` call behaves like `send_unreliable()`.
    #[must_use]
    pub fn reliable(mut self, enabled: bool) -> Self {
        self.config.reliable = enabled;
        self
    }

    /// Interval between keepalive probes on an idle channel (default: 5 s).
    #[must_use]
    pub fn keepalive_interval(mut self, interval: Duration) -> Self {
        self.config.keepalive_interval = interval;
        self
    }

    /// Application-level MTU: messages above this size are fragmented
    /// at the ZUDP layer (default: 1400 bytes).
    #[must_use]
    pub fn mtu(mut self, bytes: usize) -> Self {
        self.config.mtu = bytes;
        self
    }

    /// Ceiling for path MTU discovery (default: 1472 bytes, standard
    /// non-jumbo Ethernet — see the comment on `mtu::DEFAULT_MTU_CEILING`
    /// for why that's the default and not something bigger).
    ///
    /// Discovery only runs with [`Fragmentation::DontFragment`]; with the
    /// default [`Fragmentation::Allowed`] a probe that IP fragments still
    /// arrives, so it could not measure anything, and the configured
    /// [`mtu`](Self::mtu) is used as is.
    ///
    /// Raise this only on a network you know carries jumbo frames end to
    /// end — every hop, not just the two machines talking. Probes carry the
    /// DF bit, but a middlebox that clears it can still make discovery settle
    /// on an MTU that then drops packets under real traffic; this knob doesn't
    /// change that risk, it just lets you accept it deliberately instead of
    /// discovery opting you into it silently.
    #[must_use]
    pub fn max_mtu(mut self, bytes: usize) -> Self {
        self.config.max_mtu = bytes;
        self
    }

    /// Whether IP may fragment datagrams larger than the path MTU (default:
    /// [`Fragmentation::Allowed`]).
    ///
    /// Allowed, a datagram too large for some link is split by IP and reassembled by the
    /// peer's kernel, as WireGuard and Tailscale do for their outer packets: a tunnel
    /// keeps working, at the cost of fragments, when its inner MTU is set above what the
    /// path carries.  There is no path MTU discovery then (probes would arrive in pieces
    /// and measure nothing): reliable messages are split at the configured
    /// [`mtu`](Self::mtu), as WireGuard uses its fixed interface MTU.
    /// [`Fragmentation::DontFragment`] sets the DF bit on every datagram: anything larger
    /// than the path is lost instead, and in exchange path MTU discovery
    /// ([`ZudpConn::effective_mtu`]) measures the real path MTU.
    ///
    /// Applied to the socket at bind time on Linux and Android, macOS and iOS, FreeBSD and
    /// Windows (IPv4 and IPv6), and on other Unix systems for IPv6.  Where a platform has
    /// no such option the OS default applies.
    #[must_use]
    pub fn fragmentation(mut self, fragmentation: Fragmentation) -> Self {
        self.config.fragmentation = fragmentation;
        self
    }

    /// Set socket options of your own on every data socket this builder creates: the one
    /// [`listen`](Self::listen) or [`connect`](Self::connect) binds, and each one that
    /// replaces it after the network changed under it.
    ///
    /// `hook` runs once the socket is bound and zudp's own options are set (buffer sizes,
    /// fragmentation, GRO), before any datagram is sent or received, so what it sets
    /// wins.  Its error fails the bind ([`Error::Io`]).  For a socket that already exists,
    /// see [`ZudpSocket::configure_socket`].
    ///
    /// This is how a VPN keeps its own encrypted traffic out of its tunnel: mark the
    /// socket (`SO_MARK` on Linux) or bind it to the physical interface (`IP_BOUND_IF` on
    /// macOS, `IP_UNICAST_IF` on Windows), independently of where peers are.
    ///
    /// ```rust,no_run
    /// # #[derive(zudp::wincode::SchemaWrite, zudp::wincode::SchemaRead)] #[wincode(crate = "zudp::wincode")] enum Msg { Hi }
    /// # async fn f() -> Result<(), zudp::Error> {
    /// let socket = zudp::Zudp::default()
    ///     .configure_socket(|socket| {
    ///         tracing::debug!(local = %socket.local_addr(), "data socket bound");
    ///         Ok(())
    ///     })
    ///     .listen::<Msg>()
    ///     .await?;
    /// # Ok(()) }
    /// ```
    #[must_use]
    pub fn configure_socket(
        mut self,
        hook: impl Fn(&SocketHandle<'_>) -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.config.socket_hook = Some(socket::SocketHook::new(hook));
        self
    }

    /// Enable Noise end-to-end encryption using the given X25519 keypair.
    ///
    /// When set, every frame after the handshake is sealed with AES-256-GCM or
    /// ChaCha20-Poly1305 (see [`aes_gcm`](Self::aes_gcm)) under keys from a Noise handshake
    /// (XX, or IK when the peer's key is known), and keys rotate every
    /// [`rekey_after`](Self::rekey_after).  The handshake is performed automatically on
    /// first contact.
    ///
    /// Generate a keypair with [`Keypair::generate()`].
    #[cfg(feature = "security")]
    #[must_use]
    pub fn security(mut self, keypair: Keypair) -> Self {
        self.config.security = Some(keypair);
        self
    }

    /// Only accept sessions with peers whose X25519 static key was pinned.
    ///
    /// Pass `keypair.public_key()` from the remote's [`Keypair`].  Call it once per trusted
    /// key: a relay client typically pins the relay node and every peer it reaches through
    /// it.  Without any pinned key, any peer that completes a valid Noise XX handshake is
    /// accepted (opportunistic encryption only).
    ///
    /// Pinning a key turns on [`KeyPolicy::AllowList`] with the pinned keys as the initial
    /// list, which [`ZudpSocket::allow_key`] and friends change later.  The list covers
    /// every handshake on the socket, direct and relayed alike.  As the initiator,
    /// [`connect`](Self::connect) fails with [`Error::KeyMismatch`]; as the responder, the
    /// handshake is silently aborted.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn pin_remote_key(mut self, key: [u8; 32]) -> Self {
        self.config.key_policy = KeyPolicy::AllowList;
        if !self.config.pinned_keys.contains(&key) {
            self.config.pinned_keys.push(key);
        }
        self
    }

    /// Whose static keys this socket opens sessions with (default:
    /// [`KeyPolicy::AcceptAny`], or [`KeyPolicy::AllowList`] once a key is pinned).
    ///
    /// [`KeyPolicy::AllowList`] restricts sessions to the keys in the socket's allowlist,
    /// which may start empty (nobody gets in until a key is allowed) and changes at runtime
    /// with [`ZudpSocket::allow_key`], [`ZudpSocket::revoke_key`] and
    /// [`ZudpSocket::set_allowed_keys`].  The policy itself is fixed for the socket's life,
    /// so allowing the first key never turns an accept-any socket into a restricted one:
    /// on [`KeyPolicy::AcceptAny`] those methods fail with [`Error::NoAllowlist`].
    #[cfg(feature = "security")]
    #[must_use]
    pub fn key_policy(mut self, policy: KeyPolicy) -> Self {
        self.config.key_policy = policy;
        self
    }

    /// Which Noise handshakes this socket runs (default: [`HandshakeMode::Any`]).
    ///
    /// With [`HandshakeMode::IkOnly`] it never answers a Noise XX first message: no reply,
    /// no state, only a count in [`EngineStats::dropped_xx_initiations`].  Whoever does not
    /// already hold this socket's static key cannot produce a valid IK initiation, so the
    /// socket stays silent to scanners and never hands its identity key to strangers, as a
    /// WireGuard peer.  Peers reach it with [`connect_with_key`](Self::connect_with_key),
    /// relayed [`connect_via`](Self::connect_via) and the IK rekeys every session runs
    /// anyway, and pinned keys ([`pin_remote_key`](Self::pin_remote_key)) are still
    /// checked on every initiation.  It also stays silent to everyone without a session in
    /// other ways: no `MtuAck`, and no notice that a session is unknown, so after it
    /// restarts its peers find out by their peer timeout.  Such a socket does not start XX
    /// either: [`connect`](Self::connect) without a key fails with [`Error::KeyRequired`].
    #[cfg(feature = "security")]
    #[must_use]
    pub fn handshake_mode(mut self, mode: HandshakeMode) -> Self {
        self.config.handshake_mode = mode;
        self
    }

    /// Allow hole punching for relayed sessions (default: `true`).
    ///
    /// Punching asks the relay to exchange our public address with the peer's, so it only
    /// starts for peers we trust: those whose key is pinned
    /// ([`pin_remote_key`](Self::pin_remote_key)) and those the application approved with
    /// [`ZudpSocket::punch`].  Both ends then probe each other's address with authenticated
    /// keepalives, validate the path with an encrypted challenge, and move the session onto
    /// it ([`PeerEvent::PathChanged`]).  A direct path that goes silent falls back to the
    /// relay.  Where NAT does not allow it (symmetric NAT on both sides) the session stays
    /// on the relay.  When off, traffic always goes through the relay and nothing about our
    /// address is ever requested.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn punching(mut self, enabled: bool) -> Self {
        self.config.punching = enabled;
        self
    }

    /// Replace each session's keys after this long (default: 120 s, as WireGuard).
    ///
    /// The side that negotiated a key starts a one round trip Noise IK handshake when the
    /// key reaches this age (or after 2^60 frames); the session, its streams and its state
    /// carry on and no frame is lost: the new key takes over only once both ends hold it,
    /// and the old one keeps opening frames still in flight.  A key is never used past
    /// 1.5 × this age, rekeyed or not.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn rekey_after(mut self, interval: Duration) -> Self {
        self.config.rekey_after = interval;
        self
    }

    /// Handshake initiations per second this socket answers without proof of the sender's
    /// address (default: 1 000, burst the same).
    ///
    /// Above it the socket is under load: an initiation without a valid cookie MAC gets a
    /// small `CookieReply` instead of any key exchange, and the initiator resends it with
    /// a MAC keyed by that cookie (one extra round trip, automatic).  A cookie is a MAC of
    /// the sender's address under a rotating secret, so a flood from spoofed addresses
    /// never reaches the key exchange, while real peers still connect.  `0.0` asks every
    /// initiator for a cookie.  Separately, each source network is limited to 20
    /// handshake frames per second.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn handshake_load_limit(mut self, per_second: f64) -> Self {
        self.config.handshake_load_limit = per_second;
        self
    }

    /// Offer AES-256-GCM as the transport cipher (default: `true`).
    ///
    /// A session uses AES-256-GCM when both ends offer it, which they only do on CPUs with
    /// AES and carry-less multiply instructions (x86 AES-NI + PCLMULQDQ, ARMv8 AES + PMULL);
    /// there it is several times faster than ChaCha20-Poly1305.  Otherwise, or with this
    /// off, sessions use ChaCha20-Poly1305.  Both are 256-bit AEADs keyed by the same Noise
    /// handshake.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn aes_gcm(mut self, enabled: bool) -> Self {
        self.config.aes_gcm = enabled;
        self
    }

    /// The socket's receive buffers (default: [`RecvBufferSizes::default`], 16 slots of
    /// 64 KiB with UDP GRO and 256 KiB arenas).
    ///
    /// The defaults favour throughput.  A memory-limited process (a mobile VPN extension)
    /// can pass [`RecvBufferSizes::compact`], about 40 KiB instead of about 1.3 MiB, and one
    /// decrypt thread (`decrypt_threads`), which starts no
    /// threads of its own.
    #[must_use]
    pub fn recv_buffers(mut self, sizes: RecvBufferSizes) -> Self {
        self.config.recv_buffers = sizes.clamped();
        self
    }

    /// Threads that decrypt received frames when traffic is heavy (default: one per core,
    /// at most 4).
    ///
    /// The receive loop takes datagrams in batches.  A batch whose decryption is worth
    /// sharing out (at least about 10 µs per thread, estimated from its size and cipher)
    /// is decrypted on up to this many threads at once, the receive task's own and a pool
    /// of `threads - 1` per socket (`zudp-open-N`), before the loop handles its frames one
    /// by one in arrival order, so nothing is reordered and every frame still passes the
    /// replay window exactly once.  Anything cheaper is decrypted inline with no hand-off,
    /// which is every batch at light load: with 1380-byte frames a batch is shared out
    /// from about 35 frames with ChaCha20-Poly1305 and about 95 with AES-256-GCM, which
    /// opens them three times faster.  `1` always decrypts inline and starts no threads.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn decrypt_threads(mut self, threads: std::num::NonZeroUsize) -> Self {
        self.config.decrypt_threads = threads;
        self
    }

    /// Accept new relayed sessions delivered by the relay node at `relay` (repeatable).
    ///
    /// A device that waits for peers to reach it through its relay names that relay here
    /// (or later with [`ZudpSocket::accept_relayed_from`]).  Without it, a relay may only
    /// carry sessions we opened through it with [`ZudpSocket::connect_via`]; anything else
    /// it delivers is dropped, so no direct peer can make itself our relay.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn accept_relayed_from(mut self, relay: SocketAddr) -> Self {
        let relay = reachable(relay);
        if !self.config.accept_relays.contains(&relay) {
            self.config.accept_relays.push(relay);
        }
        self
    }

    /// Make this socket a relay node with the given abuse limits and policy.
    ///
    /// A relay node forwards end-to-end encrypted frames between the clients connected to
    /// it, addressed by their static public keys (see [`ZudpSocket::connect_via`]), and
    /// introduces clients to each other for hole punching.  It never sees plaintext and
    /// never sends to an address a client names.  Requires [`security`](Self::security).
    ///
    /// `policy` decides who may reach whom.  Choose it deliberately: whoever the policy
    /// lets reach a client also learns whether that client is connected.  `|_, _| true`
    /// makes an open relay.  Replace it at runtime with [`ZudpSocket::set_relay_policy`].
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn relay_node(mut self, limits: RelayLimits, policy: impl RelayPolicy + 'static) -> Self {
        self.config.relay = Some(limits);
        self.config.relay_policy = Some(Arc::new(policy));
        self
    }

    /// Maximum number of tracked peers (default: 1 024).
    ///
    /// Peers beyond this limit are still reachable but their state is not stored,
    /// capping per-socket memory use under large fan-in.
    #[must_use]
    pub fn max_peers(mut self, n: usize) -> Self {
        self.config.max_peers = n;
        self
    }

    /// Per-IP inbound packet rate limit for unauthenticated traffic, in packets per second
    /// (default: 1 000).
    ///
    /// Uses a token-bucket algorithm with a burst of `max_pps / 5`.  It only budgets traffic
    /// nobody vouched for: `Secure` frames authenticate themselves and are never throttled,
    /// and neither is anything from an established peer (a Noise session, a punched path,
    /// or on a plain socket a peer whose Ping was seen), so a tunnel runs at line rate.
    /// Handshakes have a separate budget of 20 per second per network (an IPv6 /64).
    /// Set to `0.0` to disable both.
    #[must_use]
    pub fn rate_limit(mut self, max_pps: f64) -> Self {
        self.config.max_pps_per_ip = max_pps;
        self
    }

    /// Reliable frames one stream may have unacknowledged at once (default: 1 024), and
    /// the receive window this socket offers per stream (never below 1 024).
    ///
    /// Every reliable frame is kept until the receiver acknowledges it, so nothing is
    /// ever given up while the session lives.  A sender with this many frames in flight
    /// on a stream (or as many as the receiver's window allows, whichever is smaller)
    /// waits: `send`, `send_many` and friends are backpressured and return once the
    /// receiver made room.  Each slot holds one frame of at most an MTU.  Raise it for
    /// paths with a large bandwidth-delay product: one window per round trip is the most
    /// a stream carries (1 024 × 1 400 B per 10 ms ≈ 1.1 Gbit/s).
    #[must_use]
    pub fn sent_buffer(mut self, frames: usize) -> Self {
        self.config.sent_buffer_frames = frames;
        self
    }

    /// Most reliable streams one peer may use toward this socket (default: 1 024).  Frames
    /// on further streams are dropped, so a peer cannot make the socket keep receive
    /// state for all 65 535.
    #[must_use]
    pub fn max_recv_streams(mut self, streams: usize) -> Self {
        self.config.max_recv_streams = streams;
        self
    }

    /// Most memory held for what one peer sent (default: 16 MiB): reliable frames that
    /// arrived out of order or wait for the application to read, and the fragments of
    /// incomplete messages.  Each frame is charged its payload plus a fixed bookkeeping
    /// cost, so frames without payload are not free.  A reliable frame beyond it is
    /// dropped and recovered by the sender's retransmission once room is made, except the
    /// frame its stream delivers next, which evicts frames buffered behind it instead; a
    /// message larger than this can never be reassembled.
    #[must_use]
    pub fn recv_buffer(mut self, bytes: usize) -> Self {
        self.config.recv_buffer_bytes = bytes;
        self
    }

    /// Most memory held for what all peers together sent (default: 256 MiB), counted like
    /// [`recv_buffer`](Self::recv_buffer).  Bounds the socket however many sessions it
    /// has; a reliable frame beyond it is dropped and recovered by retransmission.
    #[must_use]
    pub fn recv_buffer_total(mut self, bytes: usize) -> Self {
        self.config.recv_buffer_total = bytes;
        self
    }

    /// Drop a peer after this long without receiving anything from it, emitting
    /// [`PeerEvent::Disconnected`] and making [`ZudpConn::recv`] fail with
    /// [`Error::PeerTimeout`].  Keepalive Pings keep live peers well inside it.
    /// Default: 3 × [`keepalive_interval`](Self::keepalive_interval) (15 s).
    #[must_use]
    pub fn peer_timeout(mut self, timeout: Duration) -> Self {
        self.config.peer_timeout = Some(timeout);
        self
    }

    /// Notice a dead path while there is traffic instead of waiting for the peer timeout:
    /// when something was sent and nothing came back, ask with a Ping six times over
    /// `after`, and give the path up when none is answered.  A relayed session on a direct
    /// path falls back to the relay; any other session ends as
    /// [`DisconnectReason::TimedOut`], so the application can dial again, by another way.
    ///
    /// An idle session costs nothing more than its keepalives.  A path that loses many
    /// packets in a row counts as dead too, so keep `after` well above the longest round
    /// trip and the outages worth sitting out.  Default: off.
    #[must_use]
    pub fn dead_path_after(mut self, after: Duration) -> Self {
        self.config.dead_path_after = Some(after);
        self
    }

    /// Keep the queue of a full link on this side of it, one per flow, so that what a busy
    /// session sends beside a large transfer does not wait behind it.
    ///
    /// `flow_of` names the flow a payload belongs to, as in [`lanes`](Self::lanes).  Flows
    /// take turns: one below its share of the link never waits, and one that keeps more
    /// waiting than the link takes loses datagrams, as in a router with a short queue.
    /// Payloads of one flow stay in order.
    ///
    /// A session is measured once it sends more than 1 Mbit/s, ten times a second, and is
    /// slowed down, by a few percent, only while the link has a queue.  Traffic from
    /// elsewhere that fills the same link cannot be helped from here: the session then
    /// sends as it would without this.  Only [`ZudpSocket::send_unreliable_many`] and its
    /// [`ZudpSender`] twin queue, and a remote that predates this changes nothing.
    /// Default: off.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn fair_queue(mut self, flow_of: impl Fn(&[u8]) -> u64 + Send + Sync + 'static) -> Self {
        self.config.fair_queue = Some(Arc::new(flow_of));
        self
    }

    /// Spread the unreliable datagrams of a busy session over up to `count` UDP flows
    /// besides its own (at most 15), for networks that cap or route each flow on its own.
    ///
    /// `flow_of` names the flow a payload belongs to, such as a hash of the addresses and
    /// ports of a tunneled packet.  Payloads of one flow stay in order on one lane, so a
    /// single flow gets no faster.  Only [`ZudpSocket::send_unreliable_many`] and its
    /// [`ZudpSender`] twin spread; everything else keeps to the session's own flow.
    ///
    /// Each lane is a local port of its own, opened once a session sends more than about
    /// 32 Mbit/s and used only while the remote confirms that it arrives.  A remote behind
    /// a NAT that admits one port, one that predates lanes, and a relayed session keep the
    /// single flow.  Only the sending end needs this, and only its direction gains.
    /// Default: off.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn lanes(
        mut self,
        count: usize,
        flow_of: impl Fn(&[u8]) -> u64 + Send + Sync + 'static,
    ) -> Self {
        let count = count.min(lanes::MAX_LANES);
        self.config.lanes = (count > 0).then(|| lanes::LaneConfig {
            count,
            flow_of: Arc::new(flow_of),
        });
        self
    }

    /// How long [`connect`](Self::connect) (and a re-handshake after the remote lost our
    /// session) keeps retransmitting before giving up with `Error::HandshakeTimeout`.
    /// Default: 5 s.  Half-open responder states are dropped after the same time.
    #[must_use]
    pub fn handshake_timeout(mut self, timeout: Duration) -> Self {
        self.config.handshake_timeout = timeout;
        self
    }

    /// Bind and start listening for packets from any peer.
    ///
    /// # Errors
    /// Returns `Err` if the OS refuses to bind the requested address/port.
    pub async fn listen<M>(self) -> Result<ZudpSocket<M>, Error> {
        ZudpSocket::new(self.config).await
    }

    /// Bind, then connect to a specific peer.
    ///
    /// All `send()` calls on the returned [`ZudpConn`] go to `peer`.
    /// `recv()` only delivers messages originating from `peer`.
    ///
    /// When the `security` feature is enabled and a keypair was configured via
    /// `.security()`, the Noise XX handshake completes before this function
    /// returns, and so does one authenticated round trip: both ends hold the session.
    /// Lost handshake datagrams are retransmitted with back-off.
    ///
    /// # Errors
    /// - [`Error::Io`] if the OS refuses to bind the requested address/port.
    /// - `Error::HandshakeTimeout` if the handshake does not finish within
    ///   [`handshake_timeout`](Self::handshake_timeout).
    /// - `Error::KeyMismatch` if a key was pinned and the remote presented another one.
    /// - `Error::KeyRequired` on an IK-only socket (`handshake_mode`),
    ///   which needs the peer's key: use `connect_with_key`.
    pub async fn connect<M>(self, peer: SocketAddr) -> Result<ZudpConn<M>, Error> {
        let socket = ZudpSocket::new(self.config).await?;
        let peer = socket.inner.connect(peer).await?;
        Ok(ZudpConn::new(socket, peer))
    }

    /// Bind, then connect to the peer at `peer` whose static public key is `key`.
    ///
    /// Like [`connect`](Self::connect), but the handshake is Noise IK: knowing the key up
    /// front (pinned, or handed out by a coordinator) saves half a round trip, and the
    /// first message is already encrypted to `key` and authenticates us.  The session is
    /// up when this returns, after one round trip.  A peer that does not hold `key` cannot
    /// read the first message and never answers, so a wrong key ends in
    /// [`Error::HandshakeTimeout`].
    ///
    /// # Errors
    /// As [`connect`](Self::connect); [`Error::KeyMismatch`] when keys are pinned and `key`
    /// is not one of them.
    #[cfg(feature = "security")]
    pub async fn connect_with_key<M>(
        self,
        peer: SocketAddr,
        key: [u8; 32],
    ) -> Result<ZudpConn<M>, Error> {
        let socket = ZudpSocket::new(self.config).await?;
        let peer = socket.inner.connect_with_key(peer, key).await?;
        Ok(ZudpConn::new(socket, peer))
    }

    /// Bind, connect to the relay node at `relay`, then open an end-to-end session through
    /// it with the peer whose static public key is `target`.
    ///
    /// The returned [`ZudpConn`] talks to `target`; see [`ZudpSocket::connect_via`] for the
    /// semantics and for reaching several peers through one relay from a single socket.
    ///
    /// # Errors
    /// Everything [`connect`](Self::connect) can return for the relay, then
    /// [`Error::Unreachable`] when the relay cannot reach `target`, and
    /// [`Error::HandshakeTimeout`] / [`Error::KeyMismatch`] for the end-to-end handshake.
    #[cfg(feature = "security")]
    pub async fn connect_via<M>(
        self,
        relay: SocketAddr,
        target: [u8; 32],
    ) -> Result<ZudpConn<M>, Error> {
        let socket = ZudpSocket::new(self.config).await?;
        socket.inner.connect(relay).await?;
        let peer = socket.inner.connect_via(relay, target).await?;
        Ok(ZudpConn::new(socket, peer))
    }
}

/// Replies to 0.0.0.0 / :: come back from a concrete loopback address, which would never
/// match the peer entry; talk to loopback explicitly instead.  So do replies to a v4-mapped
/// address: from the IPv4 one.
fn reachable(peer: SocketAddr) -> SocketAddr {
    let peer = socket::plain(peer);
    match peer.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => {
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), peer.port())
        }
        IpAddr::V6(ip) if ip.is_unspecified() => {
            SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), peer.port())
        }
        _ => peer,
    }
}

struct Inner {
    engine: Arc<EngineInner>,
    config: Arc<Config>,
    next_msg_id: AtomicU32,
    /// Dropped on `Inner::drop` to signal the engine to shut down gracefully.
    _shutdown: tokio::sync::oneshot::Sender<()>,
}

/// Sessions a socket dropped outside a tokio runtime still tells it is closing; the rest
/// find out by their peer timeout.  Bounds the work done inside `drop`.
#[cfg(feature = "security")]
const DROP_CLOSE_LIMIT: usize = 64;

impl Drop for Inner {
    /// The last handle is gone: tell every secure peer its session is over, so it does not
    /// wait for its peer timeout.  Inside a tokio runtime the notices go out from a task of
    /// their own, so dropping never waits on the socket; outside one, only the first
    /// [`DROP_CLOSE_LIMIT`] sessions are told.  [`ZudpSocket::close`] is the way to end
    /// every session for certain.
    fn drop(&mut self) {
        #[cfg(feature = "security")]
        if !self.engine.peers.is_empty() {
            let engine = self.engine.clone();
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) => {
                    runtime.spawn(async move { engine.close_all(CloseReason::Shutdown).await });
                }
                Err(_) => engine.close_all_now(CloseReason::Shutdown, DROP_CLOSE_LIMIT),
            }
        }
    }
}

impl Inner {
    async fn new(config: Config) -> Result<(Arc<Self>, mpsc::Receiver<Inbound>), Error> {
        let addr = SocketAddr::new(config.bind_ip, config.port);
        let socket = RawSocket::bind(
            addr,
            config.fragmentation,
            config.recv_buffers.gro(),
            config.socket_hook.as_ref(),
        )
        .await?;
        let config = Arc::new(config);
        let engine = Arc::new(EngineInner {
            socket: RwLock::new(socket),
            peers: DashMap::new(),
            sessions: DashMap::new(),
            instance_id: peer::random_u64()?,
            events: tokio::sync::broadcast::channel(event::EVENT_CAPACITY).0,
            config: config.clone(),
            #[cfg(feature = "security")]
            keypair: config.security.clone(),
            shutdown_reason: parking_lot::Mutex::new(None),
            dropped_rate_limited: AtomicU64::new(0),
            dropped_peer_cap: AtomicU64::new(0),
            dropped_unauthenticated: AtomicU64::new(0),
            mtu_ack_limiter: parking_lot::Mutex::new(rate::RateLimiter::new(
                engine::MTU_ACKS_PER_SEC,
                engine::MTU_ACKS_PER_SEC,
            )),
            delivery_stalled: std::sync::atomic::AtomicBool::new(false),
            unanswered: std::sync::atomic::AtomicBool::new(false),
            sent_unanswered: tokio::sync::Notify::new(),
            #[cfg(feature = "security")]
            lane_sockets: lanes::LaneSockets::default(),
            #[cfg(feature = "security")]
            pending: parking_lot::Mutex::new(std::collections::HashMap::new()),
            #[cfg(feature = "security")]
            pending_indexes: Arc::default(),
            #[cfg(feature = "security")]
            followers: parking_lot::Mutex::default(),
            #[cfg(feature = "security")]
            allowed_keys: handshake::AllowedKeys::new(
                config.key_policy,
                config.pinned_keys.iter().copied(),
            ),
            #[cfg(feature = "security")]
            initiations: parking_lot::Mutex::new(std::collections::HashMap::new()),
            #[cfg(feature = "security")]
            cookies: parking_lot::Mutex::new(cookie::CookieJar::new()?),
            #[cfg(feature = "security")]
            initiation_budget: parking_lot::Mutex::new(rate::RateLimiter::new(
                config.handshake_load_limit,
                config.handshake_load_limit,
            )),
            #[cfg(feature = "security")]
            by_index: DashMap::new(),
            #[cfg(feature = "security")]
            hint_limiter: parking_lot::Mutex::new(
                rate::RateLimiter::<PeerAddr>::new(5.0, 5.0).capped(engine::MAX_HINT_KEYS),
            ),
            #[cfg(feature = "security")]
            mac1: config
                .security
                .as_ref()
                .map(|kp| cookie::Mac1Key::new(&kp.public)),
            #[cfg(feature = "security")]
            by_key: DashMap::new(),
            #[cfg(feature = "security")]
            unconfirmed: parking_lot::Mutex::new(unconfirmed::Unconfirmed::with_capacity(
                config.max_peers,
            )),
            #[cfg(feature = "security")]
            punched: DashMap::new(),
            dropped_forged: AtomicU64::new(0),
            dropped_xx_initiations: AtomicU64::new(0),
            dropped_relay_unaccepted: AtomicU64::new(0),
            decrypted_in_parallel: AtomicU64::new(0),
            #[cfg(feature = "security")]
            inbound_relays: RwLock::new(config.accept_relays.iter().copied().collect()),
            #[cfg(feature = "security")]
            punch_allowed: RwLock::new(std::collections::HashSet::new()),
            #[cfg(feature = "security")]
            relayed_hs_limiter: parking_lot::Mutex::new(rate::RateLimiter::new(
                relay::RELAYED_HANDSHAKES_PER_SEC,
                relay::RELAYED_HANDSHAKES_PER_SEC,
            )),
            #[cfg(feature = "security")]
            relayed_hs_per_peer: parking_lot::Mutex::new(
                rate::RateLimiter::new(
                    relay::RELAYED_HANDSHAKES_PER_PEER,
                    relay::RELAYED_HANDSHAKES_PER_PEER * 2.0,
                )
                .capped(crate::engine::MAX_HINT_KEYS),
            ),
            #[cfg(feature = "relay")]
            relay: config
                .relay
                .clone()
                .map(|limits| relay::node::RelayNode::new(limits, config.relay_policy.clone())),
        });
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let rx = engine::spawn(engine.clone(), shutdown_rx);
        let inner = Arc::new(Self {
            engine,
            config,
            next_msg_id: AtomicU32::new(0),
            _shutdown: shutdown_tx,
        });
        Ok((inner, rx))
    }

    fn events(&self) -> PeerEvents {
        PeerEvents {
            rx: self.engine.events.subscribe(),
        }
    }

    /// Open a session with the direct peer at `peer`; returns its live handle.  A secure
    /// session that is already up is reused.
    ///
    /// With security on, the handshake is Noise XX: it learns the remote's key, so a pinned
    /// key that does not match fails at once with [`Error::KeyMismatch`].
    async fn connect(&self, peer: SocketAddr) -> Result<peer::Live, Error> {
        #[cfg(feature = "security")]
        if self.engine.secured() && self.config.handshake_mode == HandshakeMode::IkOnly {
            return Err(Error::KeyRequired {
                peer: PeerAddr::Direct(reachable(peer)),
            });
        }
        #[cfg(feature = "security")]
        let how = handshake::Initiate::Xx;
        #[cfg(not(feature = "security"))]
        let how = ();
        self.connect_as(peer, how).await
    }

    #[cfg(feature = "security")]
    async fn connect_with_key(&self, peer: SocketAddr, key: [u8; 32]) -> Result<peer::Live, Error> {
        let handle = PeerAddr::Direct(reachable(peer));
        if let Some(existing) = self.established(handle)
            && existing.remote_static_key() != Some(key)
        {
            return Err(Error::KeyMismatch);
        }
        if let Some(session) = self.session_with_key(key).await {
            return Ok(session.live());
        }
        self.connect_as(peer, handshake::Initiate::Ik(key)).await
    }

    /// The session with `key` when the socket holds one, wherever it runs: a socket keeps
    /// one session per remote key, so a dial of a key it already holds gets that session.
    /// While a session the remote opened with `key` waits for its first frame, the remote
    /// is about to confirm it: wait for it (up to the handshake timeout) rather than open a
    /// second one.
    #[cfg(feature = "security")]
    async fn session_with_key(&self, key: [u8; 32]) -> Option<Arc<PeerState>> {
        if !self.engine.secured() || !self.engine.allowed_keys.admits(Some(key)) {
            return None;
        }
        if let Some(session) = self.engine.by_key.get(&key).map(|r| r.value().clone())
            && self.engine.is_current(&session)
            && session.has_channel()
            && session.is_confirmed()
        {
            return Some(session);
        }
        if !self.engine.unconfirmed.lock().holds_key(&key) {
            return None;
        }
        let deadline = std::time::Instant::now() + self.config.handshake_timeout;
        handshake::follow(&Arc::downgrade(&self.engine), key, deadline)
            .await
            .filter(|p| self.engine.is_current(p))
    }

    async fn connect_as(
        &self,
        peer: SocketAddr,
        #[cfg(feature = "security")] how: handshake::Initiate,
        #[cfg(not(feature = "security"))] _how: (),
    ) -> Result<peer::Live, Error> {
        let peer = reachable(peer);
        let handle = PeerAddr::Direct(peer);
        #[cfg(feature = "security")]
        if let Some(existing) = self.established(handle) {
            return Ok(existing.live());
        }
        // Pre-create the peer entry so ZudpConn can share the live address and end.
        let peer_state = self.get_or_create_peer(handle);
        #[cfg_attr(
            not(feature = "security"),
            expect(unused_mut, reason = "only secure dials can settle elsewhere")
        )]
        let mut live = peer_state.live();
        #[cfg(feature = "security")]
        if self.engine.secured() {
            let dialed = handshake::initiate(&Arc::downgrade(&self.engine), handle, how).await;
            let session = match dialed {
                Ok(session) => session,
                Err(e) => {
                    self.forget_placeholder(&peer_state);
                    return Err(e);
                }
            };
            if !session.addr().direct().is_some_and(|a| a == peer) {
                // Another session with the same key settled the dial: the socket keeps
                // that one, wherever it runs.
                self.forget_placeholder(&peer_state);
                return Ok(session.live());
            }
            live = session.live();
        }
        if !self.engine.secured()
            && let Some(ping) = engine::ping_for(&self.engine, &peer_state)
        {
            // Announce our instance id first, so a server that still has state from a previous
            // process on this address resets it before our first data frame.
            self.engine.get_socket().send_to(&ping, peer).await?;
        }
        // Probe path MTU in background; sends use config.mtu until discovery completes.
        engine::spawn_mtu_probe(&self.engine, peer);
        Ok(live)
    }

    /// Drop the state a dial created at its address when no session was installed there.
    #[cfg(feature = "security")]
    fn forget_placeholder(&self, placeholder: &Arc<PeerState>) {
        let addr = placeholder.addr();
        if !placeholder.has_channel()
            && self
                .engine
                .peers
                .remove_if(&addr, |_, p| Arc::ptr_eq(p, placeholder))
                .is_some()
        {
            self.engine.unindex(placeholder);
        }
    }

    /// The confirmed secure session with `peer`, if there is one.
    #[cfg(feature = "security")]
    fn established(&self, peer: PeerAddr) -> Option<Arc<PeerState>> {
        self.engine
            .peers
            .get(&peer)
            .map(|p| p.value().clone())
            .filter(|p| p.has_channel() && p.is_confirmed())
    }

    /// Open an end-to-end session with `target` through the relay at `relay`.
    #[cfg(feature = "security")]
    async fn connect_via(&self, relay: SocketAddr, target: [u8; 32]) -> Result<peer::Live, Error> {
        let relay = reachable(relay);
        if !self.engine.secured() || self.established(PeerAddr::Direct(relay)).is_none() {
            return Err(Error::NoSession {
                peer: PeerAddr::Direct(relay),
            });
        }
        let handle = PeerAddr::Relayed { relay, key: target };
        if let Some(existing) = self.established(handle) {
            return Ok(existing.live());
        }
        if let Some(session) = self.session_with_key(target).await {
            return Ok(session.live());
        }
        // The target's key is the handle itself: one round trip through the relay.
        let session = handshake::initiate(
            &Arc::downgrade(&self.engine),
            handle,
            handshake::Initiate::Ik(target),
        )
        .await?;
        Ok(session.live())
    }

    #[cfg(feature = "security")]
    fn allow_key(&self, key: [u8; 32]) -> Result<bool, Error> {
        self.engine.allowed_keys.insert(key)
    }

    #[cfg(feature = "security")]
    fn revoke_key(&self, key: [u8; 32]) -> Result<bool, Error> {
        let listed = self.engine.allowed_keys.remove(&key)?;
        self.engine.revoke_key(&key);
        Ok(listed)
    }

    #[cfg(feature = "security")]
    fn set_allowed_keys(&self, keys: impl IntoIterator<Item = [u8; 32]>) -> Result<(), Error> {
        for key in self.engine.allowed_keys.replace(keys)? {
            self.engine.revoke_key(&key);
        }
        Ok(())
    }

    #[cfg(feature = "security")]
    fn accept_relayed_from(&self, relay: SocketAddr) {
        self.engine.inbound_relays.write().insert(reachable(relay));
    }

    fn peer_path(&self, peer: PeerAddr) -> Option<Path> {
        let state = self.engine.peers.get(&peer)?.value().clone();
        match peer {
            PeerAddr::Direct(addr) => Some(Path::Direct(addr)),
            PeerAddr::Relayed { relay, .. } => {
                #[cfg(feature = "security")]
                if let Some(direct) = state.direct_path() {
                    return Some(Path::Direct(direct));
                }
                let _ = state;
                Some(Path::Relayed(relay))
            }
        }
    }

    fn alloc_msg_id(&self) -> u32 {
        self.next_msg_id.fetch_add(1, Ordering::Relaxed)
    }

    fn get_or_create_peer(&self, addr: PeerAddr) -> Arc<PeerState> {
        self.engine.get_or_create_peer(addr)
    }

    /// The peer state a message to `dest` is sent through.
    fn send_peer(&self, dest: PeerAddr) -> Result<Arc<PeerState>, Error> {
        if self.engine.secured() {
            // Never create a session-less peer on a secured socket: it could only send plaintext.
            self.engine
                .peers
                .get(&dest)
                .map(|p| p.value().clone())
                .filter(|p| p.has_channel())
                .ok_or(Error::NoSession { peer: dest })
        } else if dest.is_relayed() {
            // Relayed peers need security; don't leave a state behind that can never send.
            Err(Error::NoSession { peer: dest })
        } else {
            Ok(self.get_or_create_peer(dest))
        }
    }

    /// Largest payload sent to `peer` in one frame; anything bigger is fragmented.
    fn payload_mtu(&self, peer: &PeerState) -> usize {
        if let PeerAddr::Relayed { relay, .. } = peer.addr() {
            let relay_path = self
                .engine
                .peers
                .get(&PeerAddr::Direct(relay))
                .map_or(self.config.mtu, |r| r.effective_mtu_or(self.config.mtu));
            relayed_mtu(relay_path.min(self.config.mtu))
        } else {
            peer.effective_mtu_or(self.config.mtu)
        }
    }

    /// Encode and send a message to `dest` on `stream_id`.
    ///
    /// If `reliable` is `true` and the protocol config has reliability enabled,
    /// the frame is tracked for NACK-triggered retransmission.
    async fn send_msg<M: Encode>(
        &self,
        msg: &M,
        dest: PeerAddr,
        reliable: bool,
        stream_id: u16,
    ) -> Result<(), Error> {
        let reliable = reliable && self.config.reliable;
        let peer = self.send_peer(dest)?;
        let mtu = self.payload_mtu(&peer);
        // Room for the frame trailer and the seal, so a datagram never reallocates.
        let mut payload =
            BytesMut::with_capacity(msg.encoded_len_hint() + frame::DATAGRAM_OVERHEAD);
        msg.encode_into(&mut payload)?;
        if payload.len() > mtu {
            return self
                .send_fragmented(payload.freeze(), peer, stream_id, mtu)
                .await;
        }
        if reliable {
            self.send_reliable(payload.freeze(), &peer, stream_id).await
        } else {
            self.send_datagram(payload, &peer).await
        }
    }

    /// Frame, seal and send one unreliable datagram whose payload is `buf`, in place.
    async fn send_datagram(&self, mut buf: BytesMut, peer: &PeerState) -> Result<(), Error> {
        buf.put_u8(frame::TYPE_DATAGRAM);
        let (wire, dest) = engine::seal_owned(&self.engine, peer, buf)
            .and_then(|wire| self.engine.outbound(peer, wire))
            .ok_or(Error::NoSession { peer: peer.addr() })?;
        self.engine.get_socket().send_to(&wire, dest).await?;
        self.engine.sent_to(peer);
        Ok(())
    }

    async fn send_reliable(
        &self,
        payload: Bytes,
        peer: &Arc<PeerState>,
        stream_id: u16,
    ) -> Result<(), Error> {
        // The payload is kept as it is; retransmits frame and re-encrypt it with a fresh nonce.
        let build = |seq| SentFrame {
            payload: payload.clone(),
            trailer: frame::ReliableTrailer::Stream { seq, stream_id },
        };
        let cap = self.config.sent_buffer_frames;
        // Nearly always there is room: only wait (registering for a wake-up) when there is not.
        let mut queued = peer.try_queue(stream_id, 1, cap, build);
        if queued.frames.is_empty() {
            queued = peer.queue(stream_id, 1, cap, build).await?;
        }
        if queued.arm_probe {
            engine::arm_retransmit(&self.engine, peer, stream_id);
        }
        for (_, frame) in queued.frames {
            // Queued already: should this first transmission fail, the retransmission
            // timer still delivers it.
            let (wire, dest) = routed(&self.engine, peer, frame.plain())?;
            // Track token usage; new sends are never delayed (latency budget).
            peer.cc.lock().consume(wire.len());
            self.engine.get_socket().send_to(&wire, dest).await?;
        }
        self.engine.sent_to(peer);
        Ok(())
    }

    /// Queue up to `want` frames on `stream_id`, sending what `batch` holds first when
    /// the stream has no room, so the frames the receiver must acknowledge are on their
    /// way before waiting for its acknowledgement.
    async fn queue_batched(
        &self,
        peer: &Arc<PeerState>,
        stream_id: u16,
        want: u64,
        batch: &mut DatagramBatch,
        to: SocketAddr,
        mut build: impl FnMut(u64) -> SentFrame,
    ) -> Result<crate::peer::Queued, Error> {
        let cap = self.config.sent_buffer_frames;
        let mut queued = peer.try_queue(stream_id, want, cap, &mut build);
        if queued.frames.is_empty() {
            self.flush_reliable(batch, peer, to).await?;
            queued = peer.queue(stream_id, want, cap, &mut build).await?;
        }
        if queued.arm_probe {
            engine::arm_retransmit(&self.engine, peer, stream_id);
        }
        Ok(queued)
    }

    /// Send `msgs` to `dest` as reliable frames on `stream_id`, sealed back to back into
    /// one buffer and handed to the kernel in runs of equal-sized datagrams.
    async fn send_reliable_many<M: Encode>(
        &self,
        msgs: impl IntoIterator<Item = M>,
        dest: PeerAddr,
        stream_id: u16,
    ) -> Result<(), Error> {
        if !self.config.reliable {
            return self.send_datagrams(msgs, dest, false).await;
        }
        let peer = self.send_peer(dest)?;
        let Some(to) = self.engine.direct_destination(&peer) else {
            // Through a relay every datagram is wrapped again: no batching.
            for msg in msgs {
                self.send_msg(&msg, dest, true, stream_id).await?;
            }
            return Ok(());
        };
        let mtu = self.payload_mtu(&peer);
        let sealer =
            engine::Sealer::for_peer(&self.engine, &peer).ok_or(Error::NoSession { peer: dest })?;
        let msgs = msgs.into_iter();
        let mut batch = DatagramBatch {
            buf: BytesMut::with_capacity(
                msgs.size_hint().0.clamp(1, FRAGMENTS_PER_SEND) * (mtu + FRAGMENT_OVERHEAD),
            ),
            lens: Vec::with_capacity(msgs.size_hint().0.min(FRAGMENTS_PER_SEND)),
        };
        for msg in msgs {
            let mut payload =
                BytesMut::with_capacity(msg.encoded_len_hint() + frame::DATAGRAM_OVERHEAD);
            msg.encode_into(&mut payload)?;
            if payload.len() > mtu {
                // Fragmented on its own, after what is already queued, in order.
                self.flush_reliable(&mut batch, &peer, to).await?;
                self.send_fragmented(payload.freeze(), peer.clone(), stream_id, mtu)
                    .await?;
                continue;
            }
            let payload = payload.freeze();
            let queued = self
                .queue_batched(&peer, stream_id, 1, &mut batch, to, |seq| SentFrame {
                    payload: payload.clone(),
                    trailer: frame::ReliableTrailer::Stream { seq, stream_id },
                })
                .await?;
            for (_, frame) in queued.frames {
                let start = batch.buf.len();
                frame.put(&mut batch.buf);
                if !sealer.seal_tail(&mut batch.buf, start) {
                    return Err(Error::NoSession { peer: dest });
                }
                batch.lens.push(batch.buf.len() - start);
            }
            if batch.lens.len() >= FRAGMENTS_PER_SEND {
                self.flush_reliable(&mut batch, &peer, to).await?;
            }
        }
        self.flush_reliable(&mut batch, &peer, to).await?;
        Ok(())
    }

    /// Send the reliable frames queued in `batch` (they are recorded for retransmission
    /// already).
    async fn flush_reliable(
        &self,
        batch: &mut DatagramBatch,
        peer: &PeerState,
        to: SocketAddr,
    ) -> Result<(), Error> {
        if batch.lens.is_empty() {
            return Ok(());
        }
        // Track tokens; new sends are never delayed (latency budget).
        peer.cc.lock().consume(batch.buf.len());
        batch.flush(&self.engine, to).await?;
        self.engine.sent_to(peer);
        Ok(())
    }

    /// Send `msgs` to `dest` as unreliable datagrams, sealed back to back into one buffer
    /// and handed to the kernel in runs of equal-sized datagrams, one system call per run
    /// where UDP GSO is available.  A message above the MTU is fragmented, or sent as it is
    /// when `whole`.
    async fn send_datagrams<M: Encode>(
        &self,
        msgs: impl IntoIterator<Item = M>,
        dest: PeerAddr,
        whole: bool,
    ) -> Result<(), Error> {
        let peer = self.send_peer(dest)?;
        let Some(to) = self.engine.direct_destination(&peer) else {
            // Through a relay every datagram is wrapped again: no batching.
            for msg in msgs {
                if whole {
                    let mut payload =
                        BytesMut::with_capacity(msg.encoded_len_hint() + frame::DATAGRAM_OVERHEAD);
                    msg.encode_into(&mut payload)?;
                    self.send_datagram(payload, &peer).await?;
                } else {
                    self.send_msg(&msg, dest, false, DEFAULT_STREAM).await?;
                }
            }
            return Ok(());
        };
        let mtu = self.payload_mtu(&peer);
        let sealer =
            engine::Sealer::for_peer(&self.engine, &peer).ok_or(Error::NoSession { peer: dest })?;
        #[cfg(feature = "security")]
        let queue = self
            .config
            .fair_queue
            .as_ref()
            .filter(|_| peer.queue.holds());
        #[cfg(feature = "security")]
        let spread = self
            .config
            .lanes
            .as_ref()
            .and_then(|config| Some((config, peer.lanes.live(to)?)))
            // Queued datagrams leave by the session's own flow; nothing may overtake them.
            .filter(|_| queue.is_none());
        #[cfg(feature = "security")]
        let mut lanes: Vec<DatagramBatch> = Vec::new();
        let mut bytes = 0;
        let msgs = msgs.into_iter();
        let mut batch = DatagramBatch {
            // Sized for the batch up front: growing it would copy everything sealed so far.
            buf: BytesMut::with_capacity(
                msgs.size_hint().0.max(1) * (mtu + frame::DATAGRAM_OVERHEAD),
            ),
            lens: Vec::with_capacity(msgs.size_hint().0),
        };
        for msg in msgs {
            let start = batch.buf.len();
            batch
                .buf
                .reserve(msg.encoded_len_hint() + frame::DATAGRAM_OVERHEAD);
            msg.encode_into(&mut batch.buf)?;
            if batch.buf.len() - start > mtu {
                // Sent on its own, after what is already queued, in order.
                let payload = batch.buf.split_off(start);
                batch.flush(&self.engine, to).await?;
                if whole {
                    self.send_datagram(payload, &peer).await?;
                } else {
                    self.send_fragmented(payload.freeze(), peer.clone(), DEFAULT_STREAM, mtu)
                        .await?;
                }
                continue;
            }
            bytes += batch.buf.len() - start;
            #[cfg(feature = "security")]
            if let Some(flow_of) = queue {
                let flow = flow_of(&batch.buf[start..]);
                match peer.queue.offer(flow, batch.buf.split_off(start)) {
                    Some(payload) => batch.buf.unsplit(payload),
                    None => continue,
                }
            }
            #[cfg(feature = "security")]
            if let Some((config, live)) = &spread
                && let lane = live.lane_of((config.flow_of)(&batch.buf[start..]))
                && lane > 0
            {
                if lanes.len() < lane {
                    lanes.resize_with(lane, DatagramBatch::default);
                }
                let own = &mut lanes[lane - 1];
                let own_start = own.buf.len();
                own.buf.extend_from_slice(&batch.buf[start..]);
                batch.buf.truncate(start);
                own.buf.put_u8(frame::TYPE_LANE_DATAGRAM);
                if !sealer.seal_tail(&mut own.buf, own_start) {
                    return Err(Error::NoSession { peer: dest });
                }
                own.lens.push(own.buf.len() - own_start);
                continue;
            }
            batch.buf.put_u8(frame::TYPE_DATAGRAM);
            if !sealer.seal_tail(&mut batch.buf, start) {
                return Err(Error::NoSession { peer: dest });
            }
            batch.lens.push(batch.buf.len() - start);
        }
        batch.flush(&self.engine, to).await?;
        #[cfg(feature = "security")]
        if let Some((_, live)) = &spread {
            for (lane, mut batch) in (1..).zip(lanes) {
                let Some(socket) = live.socket(lane) else {
                    continue;
                };
                if let Err(error) = batch.flush_on(socket, to).await {
                    // The session is fine: only this port is not, and it closes by itself.
                    tracing::debug!(target: "zudp::lanes", lane, "lane send failed: {error}");
                }
            }
        }
        self.engine.sent_to(&peer);
        #[cfg(feature = "security")]
        lanes::sent(&self.engine, &peer, bytes);
        #[cfg(feature = "security")]
        queue::sent(&self.engine, &peer, bytes);
        #[cfg(not(feature = "security"))]
        let _ = bytes;
        Ok(())
    }

    async fn send_fragmented(
        &self,
        payload: Bytes,
        peer: Arc<PeerState>,
        stream_id: u16,
        mtu: usize,
    ) -> Result<(), Error> {
        let chunks = fragment(&payload, mtu)?;
        let msg_id = self.alloc_msg_id();
        // fragment() guarantees chunks.len() ≤ MAX_FRAGMENTS = u16::MAX; error if not.
        let frag_total = u16::try_from(chunks.len()).map_err(|_| Error::MessageTooLarge {
            got: chunks.len(),
            max: frag::MAX_FRAGMENTS,
        })?;

        // Fragments take consecutive sequence numbers as the stream has room for them;
        // each is recorded for retransmission before it is first sent.
        let mut chunks = chunks.into_iter();
        let mut frag_idx = 0u16;
        let mut build = move |seq: u64| {
            let idx = frag_idx;
            frag_idx = frag_idx.saturating_add(1);
            let payload = chunks.next().unwrap_or_default();
            SentFrame {
                payload,
                trailer: frame::ReliableTrailer::Fragment {
                    msg_id,
                    frag_total,
                    frag_idx: idx,
                    seq,
                    stream_id,
                },
            }
        };
        let mut left = u64::from(frag_total);
        let cap = self.config.sent_buffer_frames;
        let Some(to) = self.engine.direct_destination(&peer) else {
            // Through a relay every datagram is wrapped again: one at a time.
            while left > 0 {
                let queued = peer.queue(stream_id, 1, cap, &mut build).await?;
                if queued.arm_probe {
                    engine::arm_retransmit(&self.engine, &peer, stream_id);
                }
                for (_, frame) in queued.frames {
                    left -= 1;
                    let (wire, dest) = routed(&self.engine, &peer, frame.plain())?;
                    peer.cc.lock().consume(wire.len());
                    self.engine.get_socket().send_to(&wire, dest).await?;
                }
            }
            self.engine.sent_to(&peer);
            return Ok(());
        };
        let sealer = engine::Sealer::for_peer(&self.engine, &peer)
            .ok_or(Error::NoSession { peer: peer.addr() })?;
        // Fragments are sealed back to back and leave in segmented sends, a run at a time
        // so a large message never needs one buffer for all of it.
        let mut batch = DatagramBatch {
            buf: BytesMut::with_capacity(FRAGMENTS_PER_SEND * (mtu + FRAGMENT_OVERHEAD)),
            lens: Vec::with_capacity(FRAGMENTS_PER_SEND),
        };
        while left > 0 {
            let room = u64::try_from(FRAGMENTS_PER_SEND.saturating_sub(batch.lens.len()))
                .unwrap_or(1)
                .max(1);
            let queued = self
                .queue_batched(&peer, stream_id, left.min(room), &mut batch, to, &mut build)
                .await?;
            for (_, frame) in queued.frames {
                left -= 1;
                let start = batch.buf.len();
                frame.put(&mut batch.buf);
                if !sealer.seal_tail(&mut batch.buf, start) {
                    return Err(Error::NoSession { peer: peer.addr() });
                }
                batch.lens.push(batch.buf.len() - start);
            }
            if batch.lens.len() >= FRAGMENTS_PER_SEND {
                self.flush_reliable(&mut batch, &peer, to).await?;
            }
        }
        self.flush_reliable(&mut batch, &peer, to).await?;
        Ok(())
    }
}

/// Fragments sealed into one buffer before it is sent: a few segmented sends' worth.
const FRAGMENTS_PER_SEND: usize = 128;

/// What a fragment adds to its chunk once on the wire: the `Fragment` header and type
/// byte, and the sealing overhead with `security`.
const FRAGMENT_OVERHEAD: usize = 18 + frame::DATAGRAM_OVERHEAD;

/// Sealed datagrams queued back to back for one destination.
#[derive(Default)]
struct DatagramBatch {
    buf: BytesMut,
    /// Length of each datagram in `buf`, in order.
    lens: Vec<usize>,
}

impl DatagramBatch {
    /// Send everything queued: each run of equal-sized datagrams (the last one of a run
    /// may be shorter) is one segmented send.
    async fn flush(&mut self, engine: &EngineInner, to: SocketAddr) -> Result<(), Error> {
        self.flush_on(&engine.get_socket(), to).await
    }

    /// [`flush`](Self::flush) from `socket`.
    async fn flush_on(&mut self, socket: &socket::RawSocket, to: SocketAddr) -> Result<(), Error> {
        let mut offset = 0;
        let mut i = 0;
        while i < self.lens.len() {
            let size = self.lens[i];
            let mut run = 1;
            while i + run < self.lens.len() && self.lens[i + run] == size {
                run += 1;
            }
            // A shorter datagram may close the run.
            if i + run < self.lens.len() && self.lens[i + run] < size {
                run += 1;
            }
            let bytes: usize = self.lens[i..i + run].iter().sum();
            socket
                .send_segments(&self.buf[offset..offset + bytes], size, to)
                .await?;
            offset += bytes;
            i += run;
        }
        self.buf.clear();
        self.lens.clear();
        Ok(())
    }
}

/// Seals and sends `payloads`, which waited in `peer`'s queue, along its current path.
#[cfg(feature = "security")]
async fn send_queued(engine: &Arc<EngineInner>, peer: &Arc<PeerState>, payloads: Vec<BytesMut>) {
    let sent = async {
        let Some(to) = engine.direct_destination(peer) else {
            for mut payload in payloads {
                payload.put_u8(frame::TYPE_DATAGRAM);
                let (wire, to) = routed(engine, peer, payload)?;
                engine.get_socket().send_to(&wire, to).await?;
            }
            return Ok(());
        };
        let sealer =
            engine::Sealer::for_peer(engine, peer).ok_or(Error::NoSession { peer: peer.addr() })?;
        let mut batch = DatagramBatch::default();
        for payload in payloads {
            let start = batch.buf.len();
            batch.buf.extend_from_slice(&payload);
            batch.buf.put_u8(frame::TYPE_DATAGRAM);
            if !sealer.seal_tail(&mut batch.buf, start) {
                return Err(Error::NoSession { peer: peer.addr() });
            }
            batch.lens.push(batch.buf.len() - start);
        }
        batch.flush(engine, to).await
    };
    match sent.await {
        Ok(()) => engine.sent_to(peer),
        Err(error) => tracing::debug!(target: "zudp::queue", "queued datagrams lost: {error}"),
    }
}

/// Fragment size for a relayed peer whose relay path carries `mtu`: the relay hop adds
/// [`frame::VIA_OVERHEAD`] bytes to every datagram, and the inner frame must stay within
/// [`frame::RELAYED_INNER_MAX`] (the relays' default `max_inner`), whatever MTU was
/// configured or discovered.  The path may flip between direct and relayed at any time, so
/// the relayed size applies to punched sessions too.
fn relayed_mtu(mtu: usize) -> usize {
    #[cfg(feature = "security")]
    {
        mtu.saturating_sub(frame::VIA_OVERHEAD).clamp(
            64,
            frame::RELAYED_INNER_MAX - frame::SECURE_FRAGMENT_OVERHEAD,
        )
    }
    #[cfg(not(feature = "security"))]
    {
        mtu
    }
}

/// Seal `plain` for `peer` (see [`engine::seal`]) and wrap it for the peer's current path.
fn routed(
    engine: &EngineInner,
    peer: &PeerState,
    plain: BytesMut,
) -> Result<(Bytes, SocketAddr), Error> {
    engine::seal_owned(engine, peer, plain)
        .and_then(|wire| engine.outbound(peer, wire))
        .ok_or(Error::NoSession { peer: peer.addr() })
}

/// The relay node counters of `engine`, all zero when it is not a relay node.
#[cfg_attr(not(feature = "relay"), allow(clippy::needless_pass_by_value))]
fn relay_stats(engine: &EngineInner) -> EngineStats {
    #[cfg(feature = "relay")]
    if let Some(node) = &engine.relay {
        let c = &node.counters;
        return EngineStats {
            relay_forwarded_packets: c.forwarded_packets.load(Ordering::Relaxed),
            relay_forwarded_bytes: c.forwarded_bytes.load(Ordering::Relaxed),
            relay_dropped_rate_limited: c.dropped_rate_limited.load(Ordering::Relaxed),
            relay_dropped_oversize: c.dropped_oversize.load(Ordering::Relaxed),
            relay_unreachable: c.unreachable.load(Ordering::Relaxed),
            relay_denied: c.denied.load(Ordering::Relaxed),
            relay_sessions_evicted: c.sessions_evicted.load(Ordering::Relaxed),
            relay_introductions: c.introductions.load(Ordering::Relaxed),
            relay_key_traffic_untracked: c.key_traffic_untracked.load(Ordering::Relaxed),
            relay_handed_over_packets: c.handed_over_packets.load(Ordering::Relaxed),
            relay_handed_over_bytes: c.handed_over_bytes.load(Ordering::Relaxed),
            relay_taken_over_packets: c.taken_over_packets.load(Ordering::Relaxed),
            relay_taken_over_bytes: c.taken_over_bytes.load(Ordering::Relaxed),
            ..EngineStats::default()
        };
    }
    let _ = engine;
    EngineStats::default()
}

/// A ZUDP socket that sends and receives messages from any remote peer.
///
/// Created by [`Zudp::listen`].
pub struct ZudpSocket<M> {
    inner: Arc<Inner>,
    rx: mpsc::Receiver<Inbound>,
    /// Messages taken from `rx` in one batch and not returned yet.
    ready: std::collections::VecDeque<Inbound>,
    /// Reused for every batch taken from `rx`, so receiving never allocates.
    batch: Vec<Inbound>,
    _phantom: PhantomData<fn() -> M>,
}

/// A message handed over by the engine: payload, sender, stream.
type Inbound = (Bytes, PeerAddr, u16);

/// Most messages taken from the engine per wake-up.
const RECV_BATCH: usize = 64;

impl<M> ZudpSocket<M> {
    async fn new(config: Config) -> Result<Self, Error> {
        let (inner, rx) = Inner::new(config).await?;
        Ok(Self {
            inner,
            rx,
            ready: std::collections::VecDeque::with_capacity(RECV_BATCH),
            batch: Vec::with_capacity(RECV_BATCH),
            _phantom: PhantomData,
        })
    }

    /// Wait until at least one message is ready, taking up to [`RECV_BATCH`] at once.
    async fn fill(&mut self) -> Result<(), Error> {
        if !self.ready.is_empty() {
            return Ok(());
        }
        if self.rx.recv_many(&mut self.batch, RECV_BATCH).await == 0 {
            let reason = self
                .inner
                .engine
                .shutdown_reason
                .lock()
                .clone()
                .unwrap_or_else(|| "channel closed".into());
            return Err(Error::EngineStopped { reason });
        }
        self.ready.extend(self.batch.drain(..));
        Ok(())
    }

    /// Local address this socket is bound to.
    ///
    /// # Errors
    /// Returns `Err` if the OS cannot retrieve the socket's local address.
    #[must_use = "the address is returned, not printed"]
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.inner.engine.get_socket().local_addr()
    }

    /// Run `f` on the current data socket, to set or read socket options on it.
    ///
    /// The socket can be replaced later (after the network changed under an ephemeral
    /// port); options that must hold for every socket belong in a
    /// [`Zudp::configure_socket`] hook, and this method is for changing them on the live
    /// one, such as binding it to another interface after the default route moved.  The
    /// ports of [`Zudp::lanes`] are closed and opened again through that hook.
    ///
    /// # Errors
    /// [`Error::Io`] with what `f` returned, or when the socket's address cannot be read.
    pub fn configure_socket<R>(
        &self,
        f: impl FnOnce(&SocketHandle<'_>) -> std::io::Result<R>,
    ) -> Result<R, Error> {
        let done = self.inner.engine.get_socket().configure(f)?;
        #[cfg(feature = "security")]
        self.inner.engine.lane_sockets.close();
        Ok(done)
    }

    /// Smoothed RTT to `peer`.  `None` until the first Pong from that peer.
    #[must_use]
    pub fn peer_srtt(&self, peer: impl Into<PeerAddr>) -> Option<Duration> {
        self.inner.engine.peers.get(&peer.into())?.cc.lock().srtt()
    }

    /// Congestion factor for `peer` (SRTT / `min_RTT`).
    ///
    /// Values near 1.0 mean the path is clear; above 1.25 indicates buffer bloat.
    /// `None` until at least one RTT sample has been taken.
    #[must_use]
    pub fn peer_congestion_factor(&self, peer: impl Into<PeerAddr>) -> Option<f64> {
        self.inner
            .engine
            .peers
            .get(&peer.into())?
            .cc
            .lock()
            .congestion_factor()
    }

    /// Full statistics snapshot for `peer`.  `None` if the peer is not in the table.
    #[must_use]
    pub fn peer_stats(&self, peer: impl Into<PeerAddr>) -> Option<PeerStats> {
        let p = self.inner.engine.peers.get(&peer.into())?.value().clone();
        let (srtt, congestion_factor, pacing_rate_bps) = {
            let cc = p.cc.lock();
            // pacing_rate is bounded to [10_000, 100_000_000] — cast is safe.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let rate = cc.pacing_rate() as u64;
            (cc.srtt(), cc.congestion_factor(), rate)
        };
        Some(PeerStats {
            srtt,
            congestion_factor,
            pacing_rate_bps,
            rx_bytes: p.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: p.tx_bytes.load(Ordering::Relaxed),
            retransmit_count: p.retransmit_count.load(Ordering::Relaxed),
        })
    }

    /// Engine-wide drop counters since the socket was created.
    #[must_use]
    pub fn engine_stats(&self) -> EngineStats {
        let e = &self.inner.engine;
        EngineStats {
            dropped_rate_limited: e.dropped_rate_limited.load(Ordering::Relaxed),
            dropped_peer_cap: e.dropped_peer_cap.load(Ordering::Relaxed),
            dropped_unauthenticated: e.dropped_unauthenticated.load(Ordering::Relaxed),
            dropped_forged: e.dropped_forged.load(Ordering::Relaxed),
            dropped_relay_unaccepted: e.dropped_relay_unaccepted.load(Ordering::Relaxed),
            decrypted_in_parallel: e.decrypted_in_parallel.load(Ordering::Relaxed),
            dropped_xx_initiations: e.dropped_xx_initiations.load(Ordering::Relaxed),
            ..relay_stats(e)
        }
    }

    /// Relay node: frames and inner bytes forwarded from and to each client key since the
    /// last call, which starts the counts over; empty when the socket is not a relay node.
    ///
    /// At most [`RELAY_KEY_TRAFFIC_MAX`] keys are counted between two calls; frames of
    /// further keys are counted in [`EngineStats::relay_key_traffic_untracked`] only, so
    /// callers take the counts often enough for the keys they serve.
    #[cfg(feature = "relay")]
    #[must_use]
    pub fn take_relay_key_traffic(&self) -> Vec<RelayKeyTraffic> {
        self.inner
            .engine
            .relay
            .as_ref()
            .map(crate::relay::node::RelayNode::take_traffic)
            .unwrap_or_default()
    }

    /// Return a clonable send handle that shares this socket's underlying state.
    ///
    /// The returned [`ZudpSender`] can be cheaply cloned and sent across tasks.
    #[must_use]
    pub fn sender(&self) -> ZudpSender {
        ZudpSender {
            inner: self.inner.clone(),
        }
    }

    /// Subscribe to peer lifecycle events; see [`PeerEvent`].
    #[must_use]
    pub fn events(&self) -> PeerEvents {
        self.inner.events()
    }

    /// Forget `peer` now: drop its session, buffers and receive state and emit
    /// [`PeerEvent::Disconnected`] with [`DisconnectReason::Removed`].  Returns `false` when
    /// the peer was unknown.
    ///
    /// A peer with a secure session is told (best effort, a few authenticated `Close`
    /// frames): it drops the session at once and reports
    /// [`DisconnectReason::Closed`]`(`[`CloseReason::Removed`]`)` instead of waiting for its
    /// peer timeout.
    #[must_use = "false means the peer was not known"]
    pub fn remove_peer(&self, peer: impl Into<PeerAddr>) -> bool {
        self.inner.engine.remove_peer(peer.into())
    }

    /// End every session of this socket: tell each secure peer (authenticated `Close`
    /// frames, [`CloseReason::Shutdown`], waiting for the socket to take every one), then
    /// drop its state and emit [`PeerEvent::Disconnected`] with
    /// [`DisconnectReason::Removed`].
    ///
    /// Call it before dropping a socket that should leave cleanly.  Dropping the last
    /// handle without it still tells the peers, but best effort: from a spawned task
    /// inside a tokio runtime, and only the first few sessions outside one.  The socket
    /// stays bound; new sessions may open afterwards.
    pub async fn close(&self) {
        self.inner.engine.close_all(CloseReason::Shutdown).await;
    }

    /// Open a session with the direct peer at `peer` from this socket and return its handle.
    ///
    /// Same as [`Zudp::connect`] without binding a new socket: with security on, the
    /// handshake and one authenticated round trip complete before it returns, and a session
    /// that is already up is reused.  Typically used to reach a relay node before
    /// `connect_via` (`security` feature).
    ///
    /// # Errors
    /// `Error::HandshakeTimeout` or `Error::KeyMismatch` when the handshake fails;
    /// `Error::KeyRequired` on an IK-only socket; [`Error::Io`] when the first datagram
    /// cannot be sent.
    pub async fn connect(&self, peer: SocketAddr) -> Result<PeerAddr, Error> {
        Ok(*self.inner.connect(peer).await?.addr.read())
    }

    /// Open a session with the direct peer at `peer` whose static public key is `key`; see
    /// [`Zudp::connect_with_key`].  Returns the handle of the session with `key`.
    ///
    /// A socket keeps at most one session per remote static key, direct or relayed.  So a
    /// key it already holds a session with gets that session, wherever it runs, and dials
    /// of one key at several addresses at once (a peer with several interfaces) all return
    /// the session the first answer opened; the other handshakes are dropped before
    /// anything is sent under their keys, so no message is lost to them.  When both ends
    /// dial each other at once, the larger static key's handshake goes on and the other
    /// end's dials return it.  While a session the remote opened with `key` waits for its
    /// first frame, this waits for it (up to the handshake timeout) instead of opening
    /// another.
    ///
    /// # Errors
    /// As [`Zudp::connect_with_key`]; [`Error::KeyMismatch`] as well when a session with
    /// `peer` is already up under another key, and [`Error::PeerRemoved`] when the
    /// application removed the peer meanwhile.
    #[cfg(feature = "security")]
    pub async fn connect_with_key(
        &self,
        peer: SocketAddr,
        key: [u8; 32],
    ) -> Result<PeerAddr, Error> {
        Ok(*self.inner.connect_with_key(peer, key).await?.addr.read())
    }

    /// Open an end-to-end session with the peer whose static public key is `target`,
    /// through the relay node at `relay`, and return its handle
    /// ([`PeerAddr::Relayed`]).  A socket keeps one session per remote key: when it already
    /// holds one with `target` (a direct one, say), or a dial of `target` at another
    /// address finishes first, that session's handle is returned instead (see
    /// [`connect_with_key`](Self::connect_with_key)).
    ///
    /// This socket must already hold a session with the relay (see
    /// [`connect`](Self::connect)).  The Noise IK handshake with `target` (one round trip:
    /// its key is the handle) runs through the relay; the relay forwards it, and everything
    /// after it, as opaque bytes it cannot decrypt or forge.  The session authenticates
    /// `target` itself — only the holder of `target`'s private key can answer, so a relay
    /// that delivers anything else makes this time out — and pinned keys
    /// ([`Zudp::pin_remote_key`]) apply as for direct peers (a `target` outside them fails at
    /// once with [`Error::KeyMismatch`]).  Relayed peers get the full
    /// feature set: reliable streams, fragmentation (at an MTU reduced by the relay
    /// overhead), congestion control, keepalives, timeouts and [`PeerEvent`]s.
    ///
    /// Unless [`Zudp::punching`] is off, both ends then try to punch a direct path and move
    /// the session onto it ([`PeerEvent::PathChanged`]); the handle stays the same.
    ///
    /// The other end needs no call: an incoming relayed session shows up as
    /// [`PeerEvent::Connected`] with a relayed handle, and its messages arrive in `recv`.
    ///
    /// # Errors
    /// - [`Error::NoSession`] (naming the relay) without a secure session with the relay.
    /// - [`Error::Unreachable`] when the relay cannot reach `target` — it is not connected
    ///   to the relay or the relay's policy refuses; the relay does not say which.
    /// - [`Error::HandshakeTimeout`] / [`Error::KeyMismatch`] as for [`Zudp::connect`].
    #[cfg(feature = "security")]
    pub async fn connect_via(
        &self,
        relay: SocketAddr,
        target: [u8; 32],
    ) -> Result<PeerAddr, Error> {
        Ok(*self.inner.connect_via(relay, target).await?.addr.read())
    }

    /// Allow sessions with the static key `key` from now on; `true` when it was not allowed
    /// yet.  Handshakes with it succeed from the next one on.
    ///
    /// # Errors
    /// [`Error::NoAllowlist`] on a socket that accepts any key ([`KeyPolicy::AcceptAny`]).
    #[cfg(feature = "security")]
    pub fn allow_key(&self, key: [u8; 32]) -> Result<bool, Error> {
        self.inner.allow_key(key)
    }

    /// Stop allowing `key`; `true` when it was allowed.  Every session with it ends at
    /// once, direct, relayed or punched: the peer gets an authenticated `Close`
    /// ([`CloseReason::Removed`]), its state is dropped and [`PeerEvent::Disconnected`]
    /// with [`DisconnectReason::Removed`] is emitted.  Handshakes in progress with it fail.
    ///
    /// # Errors
    /// [`Error::NoAllowlist`] on a socket that accepts any key.
    #[cfg(feature = "security")]
    pub fn revoke_key(&self, key: [u8; 32]) -> Result<bool, Error> {
        self.inner.revoke_key(key)
    }

    /// Replace the whole allowlist at once.  Sessions with keys that are no longer in it
    /// end as with [`revoke_key`](Self::revoke_key).
    ///
    /// # Errors
    /// [`Error::NoAllowlist`] on a socket that accepts any key.
    #[cfg(feature = "security")]
    pub fn set_allowed_keys(&self, keys: impl IntoIterator<Item = [u8; 32]>) -> Result<(), Error> {
        self.inner.set_allowed_keys(keys)
    }

    /// The allowed keys, in no particular order; `None` when the socket accepts any key.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn allowed_keys(&self) -> Option<Vec<[u8; 32]>> {
        self.inner.engine.allowed_keys.snapshot()
    }

    /// Flows besides its own that `peer`'s datagrams take right now; see [`Zudp::lanes`].
    #[cfg(feature = "security")]
    #[must_use]
    pub fn peer_lanes(&self, peer: impl Into<PeerAddr>) -> usize {
        self.inner
            .engine
            .peers
            .get(&peer.into())
            .map_or(0, |peer| peer.lanes.count())
    }

    /// Test hook: the local addresses of the open lanes.  Not part of the stable API.
    #[cfg(feature = "security")]
    #[doc(hidden)]
    #[must_use]
    pub fn debug_lane_addrs(&self) -> Vec<SocketAddr> {
        self.inner.engine.lane_sockets.addresses()
    }

    /// The path `peer`'s traffic takes right now: [`Path::Direct`] for direct peers and
    /// punched relayed peers, [`Path::Relayed`] for relayed peers still on their relay.
    /// `None` when the peer is unknown.
    #[must_use]
    pub fn peer_path(&self, peer: impl Into<PeerAddr>) -> Option<Path> {
        self.inner.peer_path(peer.into())
    }

    /// Accept new relayed sessions delivered by the relay at `relay`; see
    /// [`Zudp::accept_relayed_from`].
    #[cfg(feature = "security")]
    pub fn accept_relayed_from(&self, relay: SocketAddr) {
        self.inner.accept_relayed_from(relay);
    }

    /// Approve hole punching to the relayed `peer` and start it now.
    ///
    /// Punching exchanges public addresses through the relay, so it only starts on its own
    /// for pinned keys; call this once the application trusts a peer.  The approval covers
    /// later sessions with the same key as well.  The peer has to call it (or pin our key)
    /// too: the relay only introduces two clients that both asked.
    ///
    /// # Errors
    /// [`Error::NoSession`] when `peer` is not a relayed peer with an established session.
    #[cfg(feature = "security")]
    pub fn punch(&self, peer: impl Into<PeerAddr>) -> Result<(), Error> {
        relay::punch(&self.inner.engine, peer.into())
    }

    /// Probe the relayed `peer` straight at `candidates`, addresses the application learned
    /// for it by other means (its interfaces' addresses, for example).
    ///
    /// [`punch`](Self::punch) only tries the address the relay sees, which leads nowhere
    /// between two peers behind one NAT. This sends authenticated Pings of the session to
    /// up to 16 candidates for a second; the first one the peer answers a challenge from
    /// becomes the session's path ([`PeerEvent::PathChanged`]), under the same handle. One
    /// end probing is enough unless a firewall in front of the other drops what it did not
    /// ask for, so both ends should. Does nothing while the peer is on a direct path, while
    /// a campaign runs, or with [`Zudp::punching`] off.
    ///
    /// The candidates learn this socket's address; name only ones the peer reported.
    ///
    /// # Errors
    /// [`Error::NoSession`] when `peer` is not a relayed peer with an established session.
    #[cfg(feature = "security")]
    pub fn probe_paths(
        &self,
        peer: impl Into<PeerAddr>,
        candidates: &[SocketAddr],
    ) -> Result<(), Error> {
        relay::probe(&self.inner.engine, peer.into(), candidates)
    }

    /// Replace this relay node's policy at runtime; `None` relays nothing.  Does nothing on
    /// a socket that is not a relay node.
    #[cfg(feature = "relay")]
    pub fn set_relay_policy(&self, policy: Option<Arc<dyn RelayPolicy>>) {
        if let Some(node) = &self.inner.engine.relay {
            node.set_policy(policy);
        }
    }

    /// Hand frames for clients of other relay nodes to `uplink`; `None` (the default)
    /// answers them `Unreachable`.  Does nothing on a socket that is not a relay node.
    /// What other relays hand over in turn comes in through [`ZudpSender::relay_deliver`].
    #[cfg(feature = "relay")]
    pub fn set_relay_uplink(&self, uplink: Option<Arc<dyn RelayUplink>>) {
        if let Some(node) = &self.inner.engine.relay {
            node.set_uplink(uplink);
        }
    }

    /// Test hook: intercept what this relay node forwards; see [`RelayTap`].
    #[cfg(feature = "relay")]
    #[doc(hidden)]
    pub fn set_relay_tap(&self, tap: Option<RelayTap>) {
        if let Some(node) = &self.inner.engine.relay {
            node.set_tap(tap);
        }
    }

    /// Test hook: silently lose every datagram to and from `addr` (or stop doing so), as
    /// if the network path to it broke.  Not part of the stable API.
    #[doc(hidden)]
    pub fn debug_block_addr(&self, addr: SocketAddr, blocked: bool) {
        self.inner
            .engine
            .get_socket()
            .set_blocked(addr, blocked, false);
    }

    /// Test hook: delay every datagram sent to `addr` by `delay` (`None` stops it), as if
    /// the path to it were long.  Not part of the stable API.
    #[doc(hidden)]
    pub fn debug_delay_to(&self, addr: SocketAddr, delay: Option<Duration>) {
        self.inner
            .engine
            .get_socket()
            .set_fault(addr, delay.map(socket::Fault::Delayed));
    }

    /// Test hook: like [`debug_block_addr`](Self::debug_block_addr) for datagrams *from*
    /// `addr` only, as if the path to it broke in one direction.
    #[doc(hidden)]
    pub fn debug_drop_from(&self, addr: SocketAddr, dropped: bool) {
        self.inner
            .engine
            .get_socket()
            .set_blocked(addr, dropped, true);
    }

    /// The transport cipher of the session with `peer`; `None` without a session.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn peer_cipher(&self, peer: impl Into<PeerAddr>) -> Option<Cipher> {
        let peer = self.inner.engine.peers.get(&peer.into())?.value().clone();
        peer.sending_key().map(|key| key.cipher())
    }

    /// The remote peer's X25519 static public key as negotiated by the Noise
    /// handshake.  Returns `None` if the peer is unknown or the handshake has
    /// not yet completed.
    #[cfg(feature = "security")]
    #[must_use]
    pub fn peer_remote_static_key(&self, peer: impl Into<PeerAddr>) -> Option<[u8; 32]> {
        self.inner
            .engine
            .peers
            .get(&peer.into())
            .and_then(|p| p.remote_static_key())
    }

    /// Send a reliable, ordered message to `peer` on stream 0.
    ///
    /// Reliability uses NACK-based retransmission. For fire-and-forget,
    /// use [`send_unreliable`](Self::send_unreliable). To target a specific
    /// stream, use [`send_stream`](Self::send_stream).
    ///
    /// # Errors
    /// Returns `Err` on I/O failure or if the message is too large to fragment.
    pub async fn send(&self, msg: M, peer: impl Into<PeerAddr>) -> Result<(), Error>
    where
        M: Encode,
    {
        self.inner
            .send_msg(&msg, peer.into(), true, DEFAULT_STREAM)
            .await
    }

    /// Send a reliable, ordered message to `peer` on the given `stream_id`.
    ///
    /// Each stream maintains an independent sequence space, so loss on one
    /// stream never blocks delivery on another (no head-of-line blocking).
    ///
    /// # Errors
    /// Returns `Err` on I/O failure or if the message is too large to fragment.
    pub async fn send_stream(
        &self,
        msg: M,
        peer: impl Into<PeerAddr>,
        stream_id: u16,
    ) -> Result<(), Error>
    where
        M: Encode,
    {
        self.inner
            .send_msg(&msg, peer.into(), true, stream_id)
            .await
    }

    /// Send an unreliable, unordered datagram to `peer`.
    ///
    /// No retransmission. Zero overhead beyond the 1-byte frame type tag.
    ///
    /// # Errors
    /// Returns `Err` on I/O failure.
    pub async fn send_unreliable(&self, msg: M, peer: impl Into<PeerAddr>) -> Result<(), Error>
    where
        M: Encode,
    {
        self.inner
            .send_msg(&msg, peer.into(), false, DEFAULT_STREAM)
            .await
    }

    /// Send `msgs` to `peer` as unreliable datagrams in one batch.
    ///
    /// Each message becomes the same datagram [`send_unreliable`](Self::send_unreliable)
    /// would send, but they are sealed back to back into one buffer and handed to the
    /// kernel together: runs of equal-sized datagrams (what a bulk TCP flow inside a tunnel
    /// produces) go out in one system call each where UDP GSO is available.  A message
    /// above the MTU is fragmented on its own, in order.
    ///
    /// # Errors
    /// As [`send_unreliable`](Self::send_unreliable); datagrams before a failure may have
    /// been sent.
    pub async fn send_unreliable_many(
        &self,
        msgs: impl IntoIterator<Item = M>,
        peer: impl Into<PeerAddr>,
    ) -> Result<(), Error>
    where
        M: Encode,
    {
        self.inner.send_datagrams(msgs, peer.into(), false).await
    }

    /// Send `msgs` to `peer` as reliable, ordered messages on stream 0 in one batch.
    ///
    /// Each message is delivered exactly as [`send`](Self::send) would deliver it, in
    /// order, but the frames are sealed back to back into one buffer and handed to the
    /// kernel together, one system call per run of equal-sized datagrams where UDP GSO is
    /// available.  A message above the MTU is fragmented in its place in the order.
    /// Through a relay the frames go one at a time.
    ///
    /// # Errors
    /// As [`send`](Self::send); messages before a failure may have been sent.
    pub async fn send_many(
        &self,
        msgs: impl IntoIterator<Item = M>,
        peer: impl Into<PeerAddr>,
    ) -> Result<(), Error>
    where
        M: Encode,
    {
        self.inner
            .send_reliable_many(msgs, peer.into(), DEFAULT_STREAM)
            .await
    }

    /// Receive the next message from any peer on any stream.
    ///
    /// # Errors
    /// Returns `Err(Error::EngineStopped)` if the engine task has stopped, with the reason
    /// (e.g. socket rebind failure).  Returns `Err(Error::ChannelClosed)` if the internal
    /// channel closed for an unknown reason.
    pub async fn recv(&mut self) -> Result<Packet<M>, Error>
    where
        M: Decode,
    {
        loop {
            self.fill().await?;
            let Some((bytes, from, stream)) = self.ready.pop_front() else {
                continue;
            };
            match M::decode_owned(bytes) {
                Ok(msg) => return Ok(Packet { msg, from, stream }),
                Err(e) => {
                    tracing::debug!(target: "zudp", "decode failed: {e}");
                }
            }
        }
    }

    /// Receive every message that is ready, at least one, up to `limit`, appending them to
    /// `out`.  Returns how many were appended.  Moving packets in batches costs one wake-up
    /// per batch instead of one per message, which is what a tunnel wants.
    ///
    /// Messages that fail to decode are skipped, so it may append fewer than were taken.
    ///
    /// # Errors
    /// As [`recv`](Self::recv).
    pub async fn recv_many(
        &mut self,
        out: &mut Vec<Packet<M>>,
        limit: usize,
    ) -> Result<usize, Error>
    where
        M: Decode,
    {
        let before = out.len();
        while out.len() == before {
            self.fill().await?;
            while out.len() - before < limit.max(1) {
                let Some((bytes, from, stream)) =
                    self.ready.pop_front().or_else(|| self.rx.try_recv().ok())
                else {
                    break;
                };
                match M::decode_owned(bytes) {
                    Ok(msg) => out.push(Packet { msg, from, stream }),
                    Err(e) => tracing::debug!(target: "zudp", "decode failed: {e}"),
                }
            }
        }
        Ok(out.len() - before)
    }
}

/// A ZUDP socket bound to a single remote peer.
///
/// Created by [`Zudp::connect`].
/// `send()` and `recv()` target `peer` exclusively.
///
/// The peer's address is tracked dynamically: if the remote migrates to a new network interface
/// the session continues transparently — `peer()` returns the current address after migration.
pub struct ZudpConn<M> {
    socket: ZudpSocket<M>,
    /// Shared with `PeerState.addr`; updated in-place when the remote migrates.
    peer: Arc<RwLock<PeerAddr>>,
    /// Set once the peer's session ended; a reset session carries on.
    ended: tokio::sync::watch::Receiver<Option<DisconnectReason>>,
}

impl<M> ZudpConn<M> {
    /// The error `recv` ends with once the session with the peer at `addr` is over.
    fn ending(reason: DisconnectReason, addr: PeerAddr) -> Error {
        match reason {
            DisconnectReason::TimedOut => Error::PeerTimeout { peer: addr },
            DisconnectReason::Closed(reason) => Error::PeerClosed { peer: addr, reason },
            DisconnectReason::Removed | DisconnectReason::Evicted | DisconnectReason::Replaced => {
                Error::PeerRemoved { peer: addr }
            }
            // Only relayed peers become unreachable, and only with `security`.
            #[cfg(feature = "security")]
            DisconnectReason::Unreachable => match addr {
                PeerAddr::Relayed { key, .. } => Error::Unreachable { key },
                PeerAddr::Direct(_) => Error::PeerRemoved { peer: addr },
            },
            #[cfg(not(feature = "security"))]
            DisconnectReason::Unreachable => Error::PeerRemoved { peer: addr },
        }
    }

    /// Resolves once the session ended; cancel safe.
    async fn session_end(
        ended: &mut tokio::sync::watch::Receiver<Option<DisconnectReason>>,
    ) -> Option<DisconnectReason> {
        // Copy the reason out before any further await: the watch `Ref` holds a read
        // guard that is not `Send`.
        let reason = ended.wait_for(Option::is_some).await.map(|reason| *reason);
        // A closed channel means the engine went away; `recv` reports that itself.
        match reason {
            Ok(reason) => reason,
            Err(_) => std::future::pending().await,
        }
    }

    fn new(socket: ZudpSocket<M>, live: peer::Live) -> Self {
        Self {
            socket,
            peer: live.addr,
            ended: live.ended,
        }
    }

    /// The path the bound peer's traffic currently takes; see [`ZudpSocket::peer_path`].
    #[must_use]
    pub fn path(&self) -> Option<Path> {
        self.socket.peer_path(self.peer())
    }

    /// Subscribe to peer lifecycle events; see [`PeerEvent`].
    #[must_use]
    pub fn events(&self) -> PeerEvents {
        self.socket.events()
    }

    /// Current handle of the remote peer.
    ///
    /// For a direct peer it is updated automatically when the peer migrates to a new
    /// network interface; a relayed peer keeps its handle for the whole session.
    #[must_use]
    pub fn peer(&self) -> PeerAddr {
        *self.peer.read()
    }

    /// End every session of the underlying socket; see [`ZudpSocket::close`].
    pub async fn close(&self) {
        self.socket.close().await;
    }

    /// Clonable send handle that shares this connection's underlying socket.
    ///
    /// Useful for splitting the send path across tasks while the receive
    /// loop drives `recv()` exclusively.
    #[must_use]
    pub fn sender(&self) -> ZudpSender {
        self.socket.sender()
    }

    /// Local address this socket is bound to.
    ///
    /// # Errors
    /// Returns `Err` if the OS cannot retrieve the socket's local address.
    #[must_use = "the address is returned, not printed"]
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.socket.local_addr()
    }

    /// Run `f` on the current data socket; see [`ZudpSocket::configure_socket`].
    ///
    /// # Errors
    /// As [`ZudpSocket::configure_socket`].
    pub fn configure_socket<R>(
        &self,
        f: impl FnOnce(&SocketHandle<'_>) -> std::io::Result<R>,
    ) -> Result<R, Error> {
        self.socket.configure_socket(f)
    }

    /// Path MTU discovered by PLPMTUD.  `None` until the background probe completes
    /// (typically 1–2 s after `connect()`), and always with the default
    /// [`Fragmentation::Allowed`], which runs no discovery: the configured `Zudp::mtu` is
    /// used then.
    #[must_use]
    pub fn effective_mtu(&self) -> Option<usize> {
        self.socket
            .inner
            .engine
            .peers
            .get(&self.peer())
            .map(|p| p.effective_mtu_or(0))
            .filter(|&v| v != 0)
    }

    /// Smoothed RTT to the bound peer.  `None` until the first Pong is received.
    #[must_use]
    pub fn srtt(&self) -> Option<Duration> {
        self.socket.peer_srtt(self.peer())
    }

    /// Congestion factor (SRTT / `min_RTT`).
    ///
    /// Values near 1.0 mean the path is clear; above 1.25 indicates buffer bloat.
    /// `None` until at least one RTT sample has been taken.
    #[must_use]
    pub fn congestion_factor(&self) -> Option<f64> {
        self.socket.peer_congestion_factor(self.peer())
    }

    /// The transport cipher of the session with the bound peer; see
    /// [`ZudpSocket::peer_cipher`].
    #[cfg(feature = "security")]
    #[must_use]
    pub fn peer_cipher(&self) -> Option<Cipher> {
        self.socket.peer_cipher(self.peer())
    }

    /// Full statistics snapshot for the bound peer.
    #[must_use]
    pub fn peer_stats(&self) -> Option<PeerStats> {
        self.socket.peer_stats(self.peer())
    }

    /// Engine-wide drop counters since the socket was created.
    #[must_use]
    pub fn engine_stats(&self) -> EngineStats {
        self.socket.engine_stats()
    }

    /// Send a reliable, ordered message to the bound peer on stream 0.
    ///
    /// # Errors
    /// Returns `Err` on I/O failure or if the message is too large to fragment.
    pub async fn send(&self, msg: M) -> Result<(), Error>
    where
        M: Encode,
    {
        self.socket.send(msg, self.peer()).await
    }

    /// Send a reliable, ordered message to the bound peer on `stream_id`.
    ///
    /// Each stream has an independent sequence space — loss on one stream
    /// never delays delivery on another.
    ///
    /// # Errors
    /// Returns `Err` on I/O failure or if the message is too large to fragment.
    pub async fn send_stream(&self, msg: M, stream_id: u16) -> Result<(), Error>
    where
        M: Encode,
    {
        self.socket.send_stream(msg, self.peer(), stream_id).await
    }

    /// Send an unreliable datagram to the bound peer.
    ///
    /// # Errors
    /// Returns `Err` on I/O failure.
    pub async fn send_unreliable(&self, msg: M) -> Result<(), Error>
    where
        M: Encode,
    {
        self.socket.send_unreliable(msg, self.peer()).await
    }

    /// Send `msgs` to the bound peer as unreliable datagrams in one batch; see
    /// [`ZudpSocket::send_unreliable_many`].
    ///
    /// # Errors
    /// As [`ZudpSocket::send_unreliable_many`].
    pub async fn send_unreliable_many(&self, msgs: impl IntoIterator<Item = M>) -> Result<(), Error>
    where
        M: Encode,
    {
        self.socket.send_unreliable_many(msgs, self.peer()).await
    }

    /// Send `msgs` to the bound peer as reliable, ordered messages on stream 0 in one
    /// batch; see [`ZudpSocket::send_many`].
    ///
    /// # Errors
    /// As [`ZudpSocket::send_many`].
    pub async fn send_many(&self, msgs: impl IntoIterator<Item = M>) -> Result<(), Error>
    where
        M: Encode,
    {
        self.socket.send_many(msgs, self.peer()).await
    }

    /// Receive every ready message from the bound peer, at least one, up to `limit`,
    /// appending them to `out`; see [`ZudpSocket::recv_many`].  Messages from other peers
    /// are discarded.
    ///
    /// # Errors
    /// As [`recv`](Self::recv).
    pub async fn recv_many(
        &mut self,
        out: &mut Vec<Packet<M>>,
        limit: usize,
    ) -> Result<usize, Error>
    where
        M: Decode,
    {
        let before = out.len();
        loop {
            tokio::select! {
                biased;
                taken = self.socket.recv_many(out, limit) => { taken?; }
                reason = Self::session_end(&mut self.ended) => {
                    if let Some(reason) = reason {
                        return Err(Self::ending(reason, *self.peer.read()));
                    }
                    continue;
                }
            }
            let current = *self.peer.read();
            let mut kept = before;
            for i in before..out.len() {
                if out[i].from == current {
                    out.swap(kept, i);
                    kept += 1;
                }
            }
            out.truncate(kept);
            if kept > before {
                return Ok(kept - before);
            }
        }
    }

    /// Receive the next message from the bound peer on any stream.
    ///
    /// `pkt.from` reflects the peer's current address (updated after a network migration).
    /// Messages from unrelated peers are silently discarded.
    ///
    /// # Errors
    /// - [`Error::PeerTimeout`] once nothing was heard from the peer for the peer timeout
    ///   (messages that arrived before are still returned first).
    /// - [`Error::PeerClosed`] once the peer closed the session.
    /// - [`Error::PeerRemoved`] once this socket dropped the session (removed, a revoked key,
    ///   evicted).
    /// - `Error::Unreachable` once the relay reports the relayed peer unreachable and no
    ///   direct path is left.
    /// - [`Error::EngineStopped`] if the engine task has stopped.
    pub async fn recv(&mut self) -> Result<Packet<M>, Error>
    where
        M: Decode,
    {
        loop {
            let pkt = tokio::select! {
                biased;
                pkt = self.socket.recv() => pkt?,
                reason = Self::session_end(&mut self.ended) => {
                    if let Some(reason) = reason {
                        return Err(Self::ending(reason, *self.peer.read()));
                    }
                    continue;
                }
            };
            let current = *self.peer.read();
            if pkt.from == current {
                return Ok(pkt);
            }
            tracing::debug!(
                target: "zudp",
                unexpected = %pkt.from,
                expected = %current,
                "dropping message from unexpected peer"
            );
        }
    }
}
