#[cfg(feature = "security")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, Bytes, BytesMut};

use crate::Error;

/// Version of the session wire protocol, carried in every handshake message.
///
/// 2: handshake frames carry step + version; Secure frames carry the receiver's session index.
/// 3: the plaintext `Relay` frame is gone; relayed sessions travel as `Via` / `ViaFrom`
///    inside Secure frames, with `Unreachable`, `IntroRequest` and `Intro` for hole punching.
/// 4: 32-bit session indexes; handshakes negotiate the transport cipher (AES-256-GCM when
///    both ends have AES instructions, ChaCha20-Poly1305 otherwise).
/// 5: the Noise prologue binds the wire version; IK initiations end in a MAC keyed by the
///    responder's static key; path validation also guards direct sessions moving address.
/// 6: reliable streams are acknowledged (`Ack`) and flow-controlled: a sender keeps every
///    frame until it is acknowledged and never has more in flight than the receiver's
///    window, so a receiver must answer with `Ack` frames.
pub const WIRE_VERSION: u8 = 6;

/// Maximum number of sequence numbers encoded in a single Nack frame.
pub const MAX_NACK_SEQS: usize = 128;

/// Wire format overhead appended after the payload, per frame type:
///
/// ```text
/// Datagram  : [payload][0x00]                                                     (1 byte)
/// Stream    : [payload][seq: u64 BE][stream_id: u16 BE][0x01]                     (11 bytes)
/// Nack      : [seq0: u64 BE]...[stream_id: u16 BE][0x02]                          (3 + N*8 bytes)
/// Ping      : [echo: u64 BE][session_id: u64 BE][0x03]                            (17 bytes)
/// Pong      : [echo: u64 BE][session_id: u64 BE][0x04]                            (17 bytes)
/// Fragment  : [payload][msg_id: u32 BE][frag_total: u16 BE][frag_idx: u16 BE]
///                      [seq: u64 BE][stream_id: u16 BE][0x05]                     (19 bytes)
/// Probe     : [app_id: u64 BE][proto_ver: u16 BE][0x07]                           (11 bytes)
/// Beacon    : [meta bytes][instance: u64 BE][data_port: u16 BE][proto_ver: u16 BE]
///                         [app_id: u64 BE][0x08]                                  (21 + meta bytes)
/// MtuProbe  : [zeros: padding bytes][probe_id: u16 BE][0x0B]                     (3 + padding bytes)
/// MtuAck    : [probe_id: u16 BE][0x0C]                                            (3 bytes)
/// Handshake : [noise msg][mac: 16 bytes, when step & 0x80][step: u8][version: u8][0x09]
///                                                                       (3 or 19 bytes)
/// CookieReply : [echo: 16 bytes][cookie: 16 bytes][0x14]                          (33 bytes)
/// Secure    : [ciphertext][nonce: u64 BE][index: u32 BE][0x0A]                   (13 bytes)
/// SessionUnknown : [index: u32 BE][0x0D]                                          (5 bytes)
/// ```
///
/// Relay frames, only ever sent inside a `Secure` frame (a plaintext one is dropped):
///
/// ```text
/// Via          : [inner][to: 32 bytes][0x06]                                      (33 bytes)
/// ViaFrom      : [inner][from: 32 bytes][0x0E]                                    (33 bytes)
/// Unreachable  : [to: 32 bytes][0x0F]                                             (33 bytes)
/// IntroRequest : [peer: 32 bytes][0x10]                                           (33 bytes)
/// Intro(v4)    : [port: u16 BE][ip: 4 bytes][0x00][peer: 32 bytes][0x11]          (40 bytes)
/// Intro(v6)    : [port: u16 BE][ip: 16 bytes][0x01][peer: 32 bytes][0x11]         (52 bytes)
/// ```
///
/// Path validation, only ever sent inside a session whose remote showed up at a new address:
///
/// ```text
/// LaneDatagram  : [payload][0x17]
/// LaneOpen      : [token: u64 BE][lane: u8][0x18]                                 (10 bytes)
/// LaneAck       : [token: u64 BE][lane: u8][0x19]                                 (10 bytes)
/// QueueProbe    : [sent: u64 BE][0x1A]                                            (9 bytes)
/// QueueReply    : [sent: u64 BE][arrived: u64 BE][received: u64 BE][0x1B]        (25 bytes)
/// PathChallenge : [token: u64 BE][0x12]                                           (9 bytes)
/// PathResponse  : [token: u64 BE][0x13]                                           (9 bytes)
/// ```
///
/// Flow control and loss recovery on a reliable stream:
///
/// ```text
/// Ack           : [next: u64][window: u32][stream_id: u16][0x16]                    (15 bytes)
/// ```
///
/// Session teardown, only ever sent inside a `Secure` frame (a plaintext one is dropped):
///
/// ```text
/// Close         : [reason: u8][0x15]                                               (2 bytes)
/// ```
///
/// The frame type byte is always last, making parsing O(1) from the tail.
pub(crate) const TYPE_DATAGRAM: u8 = 0x00;
const TYPE_STREAM: u8 = 0x01;
const TYPE_NACK: u8 = 0x02;
const TYPE_PING: u8 = 0x03;
const TYPE_PONG: u8 = 0x04;
const TYPE_FRAGMENT: u8 = 0x05;
#[cfg(feature = "security")]
const TYPE_VIA: u8 = 0x06;
const TYPE_PROBE: u8 = 0x07;
const TYPE_BEACON: u8 = 0x08;
#[cfg(feature = "security")]
pub(crate) const TYPE_HANDSHAKE: u8 = 0x09;
#[cfg(feature = "security")]
pub(crate) const TYPE_SECURE: u8 = 0x0A;
pub(crate) const TYPE_MTU_PROBE: u8 = 0x0B;
const TYPE_MTU_ACK: u8 = 0x0C;
#[cfg(feature = "security")]
const TYPE_SESSION_UNKNOWN: u8 = 0x0D;
#[cfg(feature = "security")]
const TYPE_VIA_FROM: u8 = 0x0E;
#[cfg(feature = "security")]
const TYPE_UNREACHABLE: u8 = 0x0F;
#[cfg(feature = "security")]
const TYPE_INTRO_REQUEST: u8 = 0x10;
#[cfg(feature = "security")]
const TYPE_INTRO: u8 = 0x11;
#[cfg(feature = "security")]
const TYPE_PATH_CHALLENGE: u8 = 0x12;
#[cfg(feature = "security")]
const TYPE_PATH_RESPONSE: u8 = 0x13;
#[cfg(feature = "security")]
const TYPE_COOKIE_REPLY: u8 = 0x14;
#[cfg(feature = "security")]
const TYPE_CLOSE: u8 = 0x15;
const TYPE_ACK: u8 = 0x16;
#[cfg(feature = "security")]
pub(crate) const TYPE_LANE_DATAGRAM: u8 = 0x17;
#[cfg(feature = "security")]
const TYPE_LANE_OPEN: u8 = 0x18;
#[cfg(feature = "security")]
const TYPE_LANE_ACK: u8 = 0x19;
#[cfg(feature = "security")]
const TYPE_QUEUE_PROBE: u8 = 0x1A;
#[cfg(feature = "security")]
const TYPE_QUEUE_REPLY: u8 = 0x1B;

/// Set on a Handshake frame's step byte when a cookie MAC precedes it.
#[cfg(feature = "security")]
const STEP_HAS_MAC: u8 = 0x80;

#[cfg(feature = "security")]
const ADDR_V4: u8 = 0x00;
#[cfg(feature = "security")]
const ADDR_V6: u8 = 0x01;

/// Bytes a relayed frame carries on top of a direct one: the `Via` / `ViaFrom` header
/// (key + type) plus the relay session's `Secure` trailer and AEAD tag.
#[cfg(feature = "security")]
pub(crate) const VIA_OVERHEAD: usize = 33 + SEAL_OVERHEAD;

/// Bytes a sealed frame carries on top of its plaintext inner frame: the AEAD tag and the
/// `Secure` trailer (nonce, index, type).
#[cfg(feature = "security")]
pub(crate) const SEAL_OVERHEAD: usize = 16 + SECURE_TRAILER;

/// `[nonce: u64][index: u32][type]` after a `Secure` frame's ciphertext.
#[cfg(feature = "security")]
pub(crate) const SECURE_TRAILER: usize = 13;

/// Append the `Secure` trailer to `buf`, which holds the ciphertext and its tag.
#[cfg(feature = "security")]
pub(crate) fn put_secure_trailer(buf: &mut BytesMut, nonce: u64, index: u32) {
    buf.put_u64(nonce);
    buf.put_u32(index);
    buf.put_u8(TYPE_SECURE);
}

/// The `(index, nonce)` of a received `Secure` frame, read from its trailer; the
/// ciphertext and tag are the bytes before the last [`SECURE_TRAILER`].  `None` when the
/// datagram is not a `Secure` frame; [`Frame::decode`] then reports what is wrong with it.
#[cfg(feature = "security")]
pub(crate) fn secure_trailer(data: &[u8]) -> Option<(u32, u64)> {
    let body = data.len().checked_sub(SECURE_TRAILER)?;
    let (&kind, rest) = data.get(body..)?.split_last()?;
    if kind != TYPE_SECURE {
        return None;
    }
    let (nonce, index) = rest.split_first_chunk::<8>()?;
    let index = u32::from_be_bytes(*index.first_chunk::<4>()?);
    Some((index, u64::from_be_bytes(*nonce)))
}

/// Bytes a `Datagram` carries on top of its payload once on the wire: the type byte, plus
/// the sealing overhead when the `security` feature is on.  Send buffers reserve it up
/// front so a datagram is framed and sealed without reallocating.
#[cfg(feature = "security")]
pub(crate) const DATAGRAM_OVERHEAD: usize = 1 + SEAL_OVERHEAD;
#[cfg(not(feature = "security"))]
pub(crate) const DATAGRAM_OVERHEAD: usize = 1;

/// Largest inner frame a relayed peer ever produces, and the default `max_inner` of a relay
/// node, so default relays never drop a well-formed relayed frame.
#[cfg(feature = "security")]
pub(crate) const RELAYED_INNER_MAX: usize = 1_500;

/// What a fragment of a secure session adds to its chunk: the Fragment header (19 bytes)
/// and the Secure trailer and AEAD tag.
#[cfg(feature = "security")]
pub(crate) const SECURE_FRAGMENT_OVERHEAD: usize = 19 + SEAL_OVERHEAD;

/// What follows the payload of a reliable frame on the wire: the `Stream` or `Fragment`
/// header and the type byte.  Kept apart from the payload so a frame can be written
/// straight into a sealing buffer and re-encoded for a retransmission from its payload
/// slice, without a stored copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReliableTrailer {
    Stream {
        seq: u64,
        stream_id: u16,
    },
    Fragment {
        msg_id: u32,
        frag_total: u16,
        frag_idx: u16,
        seq: u64,
        stream_id: u16,
    },
}

impl ReliableTrailer {
    /// Bytes [`put`](Self::put) writes.
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Stream { .. } => 11,
            Self::Fragment { .. } => 19,
        }
    }

    /// Append the trailer to a buffer that already holds the payload.
    pub(crate) fn put(self, buf: &mut BytesMut) {
        match self {
            Self::Stream { seq, stream_id } => {
                buf.put_u64(seq);
                buf.put_u16(stream_id);
                buf.put_u8(TYPE_STREAM);
            }
            Self::Fragment {
                msg_id,
                frag_total,
                frag_idx,
                seq,
                stream_id,
            } => {
                buf.put_u32(msg_id);
                buf.put_u16(frag_total);
                buf.put_u16(frag_idx);
                buf.put_u64(seq);
                buf.put_u16(stream_id);
                buf.put_u8(TYPE_FRAGMENT);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum Frame {
    /// Unreliable fire-and-forget delivery.
    Datagram(Bytes),
    /// Reliably delivered, in-order payload on a specific stream.
    Stream {
        seq: u64,
        stream_id: u16,
        payload: Bytes,
    },
    /// Negative acknowledgement — request retransmission of the listed sequences on a stream.
    Nack { stream_id: u16, seqs: Vec<u64> },
    /// Cumulative acknowledgement on a stream: every sequence number below `next` arrived,
    /// and the receiver takes frames up to `next + window - 1`.
    Ack {
        stream_id: u16,
        next: u64,
        window: u32,
    },
    /// Keepalive probe.  `session_id` is the sender's own session ID so the receiver can
    /// recognise this peer if it migrates to a new address before the next Ping arrives.
    Ping { echo: u64, session_id: u64 },
    /// Keepalive reply.  `session_id` is the *replier's* session ID.
    Pong { echo: u64, session_id: u64 },
    /// One slice of a fragmented reliable message, on a specific stream.
    Fragment {
        msg_id: u32,
        frag_idx: u16,
        frag_total: u16,
        seq: u64,
        stream_id: u16,
        payload: Bytes,
    },
    /// LAN discovery broadcast — asks nodes with matching `app_id` and `proto_ver` to reply.
    Probe { app_id: u64, proto_ver: u16 },
    /// LAN discovery reply — unicast answer to a `Probe`, carrying the node's data port and metadata.
    Beacon {
        app_id: u64,
        proto_ver: u16,
        data_port: u16,
        /// Random per advertiser start; a new value from the same address means a restart.
        instance: u64,
        meta: Bytes,
    },
    /// One Noise XX handshake message (msg1, msg2, or msg3).
    #[cfg(feature = "security")]
    Handshake {
        /// Noise XX message number: 1 (initiator), 2 (responder), 3 (initiator).
        step: u8,
        /// [`WIRE_VERSION`] of the sender; peers on another version are ignored.
        version: u8,
        payload: Bytes,
        /// MAC of `payload` under the responder's cookie, proving our address.
        cookie_mac: Option<[u8; 16]>,
    },
    /// "Prove your address first": the responder is under load and wants this cookie's
    /// MAC on the initiation whose ephemeral key starts with `echo`.
    #[cfg(feature = "security")]
    CookieReply { echo: [u8; 16], cookie: [u8; 16] },
    /// Noise-encrypted data frame; `nonce` is the per-send AEAD counter.
    #[cfg(feature = "security")]
    Secure {
        /// Session index the receiver chose during the handshake; finds the session even
        /// when the sender's address changed.
        index: u32,
        nonce: u64,
        /// Ciphertext and tag, mutable so it is decrypted where it was received.
        ciphertext: BytesMut,
    },
    /// "I have no session with this index": the sender lost our session (it restarted).
    /// Unauthenticated, so it only ever prompts a re-handshake.
    #[cfg(feature = "security")]
    SessionUnknown { index: u32 },
    /// Relay request: deliver `inner` to the relay client whose static key is `to`.
    #[cfg(feature = "security")]
    Via { to: [u8; 32], inner: Bytes },
    /// Relay delivery: `inner` came from the relay client the relay says has key `from`.
    /// The claim is only trusted once `inner`'s own end-to-end session proves it.
    #[cfg(feature = "security")]
    ViaFrom { from: [u8; 32], inner: Bytes },
    /// The relay cannot deliver to `to` (offline, or not allowed — deliberately the same).
    #[cfg(feature = "security")]
    Unreachable { to: [u8; 32] },
    /// Ask the relay to introduce us to `peer` for hole punching.
    #[cfg(feature = "security")]
    IntroRequest { peer: [u8; 32] },
    /// The relay's answer to a mutual `IntroRequest`: `peer` is seen at `addr`.
    #[cfg(feature = "security")]
    Intro { peer: [u8; 32], addr: SocketAddr },
    /// "Answer me at the address this came from": sent straight to a candidate direct
    /// address of a relayed peer before any traffic moves there.
    #[cfg(feature = "security")]
    PathChallenge { token: u64 },
    /// A `Datagram` from one of the sender's lanes: where it comes from says nothing about
    /// the session's path.
    #[cfg(feature = "security")]
    LaneDatagram(Bytes),
    /// Sent from a lane: may it carry data?
    #[cfg(feature = "security")]
    LaneOpen { token: u64, lane: u8 },
    /// Echo of a `LaneOpen`, sent over the session's own path.
    #[cfg(feature = "security")]
    LaneAck { token: u64, lane: u8 },
    /// How long do datagrams take, and how many arrive?  `sent` by the sender's clock.
    #[cfg(feature = "security")]
    QueueProbe { sent: u64 },
    /// `sent` echoed, the arrival by the receiver's clock and the payload bytes it has
    /// received in this session.
    #[cfg(feature = "security")]
    QueueReply {
        sent: u64,
        arrived: u64,
        received: u64,
    },
    /// Echo of a `PathChallenge`, sent back to the address the challenge came from.
    #[cfg(feature = "security")]
    PathResponse { token: u64 },
    /// "This session is over": the sender dropped it, for `reason` (a
    /// [`CloseReason`](crate::CloseReason) code).  Only valid inside the session it ends.
    #[cfg(feature = "security")]
    Close { reason: u8 },
    /// PLPMTUD path-MTU probe.  `padding` zero bytes are prepended so the total
    /// datagram is `padding + 3` bytes — the size being probed.
    MtuProbe { probe_id: u16, padding: usize },
    /// PLPMTUD path-MTU acknowledgement.  Always 3 bytes; gets through any path.
    MtuAck { probe_id: u16 },
}

impl Frame {
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn encode(self) -> Bytes {
        match self {
            Frame::Datagram(payload) => {
                let mut buf = BytesMut::with_capacity(payload.len() + 1);
                buf.extend_from_slice(&payload);
                buf.put_u8(TYPE_DATAGRAM);
                buf.freeze()
            }
            Frame::Stream {
                seq,
                stream_id,
                payload,
            } => {
                let trailer = ReliableTrailer::Stream { seq, stream_id };
                let mut buf = BytesMut::with_capacity(payload.len() + trailer.len());
                buf.extend_from_slice(&payload);
                trailer.put(&mut buf);
                buf.freeze()
            }
            Frame::Nack { stream_id, seqs } => {
                let count = seqs.len().min(MAX_NACK_SEQS);
                let mut buf = BytesMut::with_capacity(count * 8 + 3);
                for seq in seqs.iter().take(count) {
                    buf.put_u64(*seq);
                }
                buf.put_u16(stream_id);
                buf.put_u8(TYPE_NACK);
                buf.freeze()
            }
            Frame::Ack {
                stream_id,
                next,
                window,
            } => {
                let mut buf = BytesMut::with_capacity(15);
                buf.put_u64(next);
                buf.put_u32(window);
                buf.put_u16(stream_id);
                buf.put_u8(TYPE_ACK);
                buf.freeze()
            }
            Frame::Ping { echo, session_id } => {
                let mut buf = BytesMut::with_capacity(17);
                buf.put_u64(echo);
                buf.put_u64(session_id);
                buf.put_u8(TYPE_PING);
                buf.freeze()
            }
            Frame::Pong { echo, session_id } => {
                let mut buf = BytesMut::with_capacity(17);
                buf.put_u64(echo);
                buf.put_u64(session_id);
                buf.put_u8(TYPE_PONG);
                buf.freeze()
            }
            Frame::Fragment {
                msg_id,
                frag_idx,
                frag_total,
                seq,
                stream_id,
                payload,
            } => {
                let trailer = ReliableTrailer::Fragment {
                    msg_id,
                    frag_total,
                    frag_idx,
                    seq,
                    stream_id,
                };
                let mut buf = BytesMut::with_capacity(payload.len() + trailer.len());
                buf.extend_from_slice(&payload);
                trailer.put(&mut buf);
                buf.freeze()
            }
            Frame::Probe { app_id, proto_ver } => {
                let mut buf = BytesMut::with_capacity(11);
                buf.put_u64(app_id);
                buf.put_u16(proto_ver);
                buf.put_u8(TYPE_PROBE);
                buf.freeze()
            }
            Frame::Beacon {
                app_id,
                proto_ver,
                data_port,
                instance,
                meta,
            } => {
                let mut buf = BytesMut::with_capacity(meta.len() + 21);
                buf.extend_from_slice(&meta);
                buf.put_u64(instance);
                buf.put_u16(data_port);
                buf.put_u16(proto_ver);
                buf.put_u64(app_id);
                buf.put_u8(TYPE_BEACON);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::Handshake {
                step,
                version,
                payload,
                cookie_mac,
            } => {
                let mut buf = BytesMut::with_capacity(payload.len() + 19);
                buf.extend_from_slice(&payload);
                if let Some(mac) = cookie_mac {
                    buf.extend_from_slice(&mac);
                    buf.put_u8(step | STEP_HAS_MAC);
                } else {
                    buf.put_u8(step);
                }
                buf.put_u8(version);
                buf.put_u8(TYPE_HANDSHAKE);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::CookieReply { echo, cookie } => {
                let mut buf = BytesMut::with_capacity(33);
                buf.extend_from_slice(&echo);
                buf.extend_from_slice(&cookie);
                buf.put_u8(TYPE_COOKIE_REPLY);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::Secure {
                index,
                nonce,
                ciphertext,
            } => {
                let mut buf = BytesMut::with_capacity(ciphertext.len() + SECURE_TRAILER);
                buf.extend_from_slice(&ciphertext);
                put_secure_trailer(&mut buf, nonce, index);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::SessionUnknown { index } => {
                let mut buf = BytesMut::with_capacity(5);
                buf.put_u32(index);
                buf.put_u8(TYPE_SESSION_UNKNOWN);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::Via { to, inner } => keyed(&inner, &to, TYPE_VIA),
            #[cfg(feature = "security")]
            Frame::ViaFrom { from, inner } => keyed(&inner, &from, TYPE_VIA_FROM),
            #[cfg(feature = "security")]
            Frame::Unreachable { to } => keyed(&[], &to, TYPE_UNREACHABLE),
            #[cfg(feature = "security")]
            Frame::IntroRequest { peer } => keyed(&[], &peer, TYPE_INTRO_REQUEST),
            #[cfg(feature = "security")]
            Frame::Intro { peer, addr } => {
                let mut buf = BytesMut::with_capacity(52);
                buf.put_u16(addr.port());
                match addr.ip() {
                    IpAddr::V4(ip) => {
                        buf.extend_from_slice(&ip.octets());
                        buf.put_u8(ADDR_V4);
                    }
                    IpAddr::V6(ip) => {
                        buf.extend_from_slice(&ip.octets());
                        buf.put_u8(ADDR_V6);
                    }
                }
                buf.extend_from_slice(&peer);
                buf.put_u8(TYPE_INTRO);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::PathChallenge { token } => token_frame(token, TYPE_PATH_CHALLENGE),
            #[cfg(feature = "security")]
            Frame::PathResponse { token } => token_frame(token, TYPE_PATH_RESPONSE),
            #[cfg(feature = "security")]
            Frame::LaneDatagram(payload) => {
                let mut buf = BytesMut::with_capacity(payload.len() + 1);
                buf.extend_from_slice(&payload);
                buf.put_u8(TYPE_LANE_DATAGRAM);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::LaneOpen { token, lane } => lane_frame(token, lane, TYPE_LANE_OPEN),
            #[cfg(feature = "security")]
            Frame::LaneAck { token, lane } => lane_frame(token, lane, TYPE_LANE_ACK),
            #[cfg(feature = "security")]
            Frame::QueueProbe { sent } => token_frame(sent, TYPE_QUEUE_PROBE),
            #[cfg(feature = "security")]
            Frame::QueueReply {
                sent,
                arrived,
                received,
            } => {
                let mut buf = BytesMut::with_capacity(25);
                buf.put_u64(sent);
                buf.put_u64(arrived);
                buf.put_u64(received);
                buf.put_u8(TYPE_QUEUE_REPLY);
                buf.freeze()
            }
            #[cfg(feature = "security")]
            Frame::Close { reason } => Bytes::copy_from_slice(&[reason, TYPE_CLOSE]),
            Frame::MtuProbe { probe_id, padding } => {
                let total = padding + 3;
                let mut buf = BytesMut::zeroed(total);
                let id = probe_id.to_be_bytes();
                buf[total - 3] = id[0];
                buf[total - 2] = id[1];
                buf[total - 1] = TYPE_MTU_PROBE;
                buf.freeze()
            }
            Frame::MtuAck { probe_id } => {
                let mut buf = BytesMut::with_capacity(3);
                buf.put_u16(probe_id);
                buf.put_u8(TYPE_MTU_ACK);
                buf.freeze()
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn decode(mut data: BytesMut) -> Result<Self, Error> {
        let frame_type = pop_u8(&mut data).ok_or(Error::FrameEmpty)?;

        match frame_type {
            TYPE_DATAGRAM => Ok(Frame::Datagram(data.freeze())),

            TYPE_STREAM => {
                let stream_id = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "stream",
                    field: "stream_id",
                })?;
                let seq = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "stream",
                    field: "seq",
                })?;
                Ok(Frame::Stream {
                    seq,
                    stream_id,
                    payload: data.freeze(),
                })
            }

            TYPE_NACK => {
                let stream_id = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "nack",
                    field: "stream_id",
                })?;
                if !data.len().is_multiple_of(8) || data.len() / 8 > MAX_NACK_SEQS {
                    return Err(Error::NackInvalidLength { len: data.len() });
                }
                let seqs = data
                    .chunks(8)
                    .map(|c| u64::from_be_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
                    .collect();
                Ok(Frame::Nack { stream_id, seqs })
            }

            TYPE_ACK => {
                let stream_id = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "ack",
                    field: "stream_id",
                })?;
                let window = pop_u32(&mut data).ok_or(Error::FrameTruncated {
                    frame: "ack",
                    field: "window",
                })?;
                let next = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "ack",
                    field: "next",
                })?;
                Ok(Frame::Ack {
                    stream_id,
                    next,
                    window,
                })
            }

            TYPE_PING => {
                let session_id = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "ping",
                    field: "session_id",
                })?;
                let echo = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "ping",
                    field: "echo",
                })?;
                Ok(Frame::Ping { echo, session_id })
            }

            TYPE_PONG => {
                let session_id = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "pong",
                    field: "session_id",
                })?;
                let echo = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "pong",
                    field: "echo",
                })?;
                Ok(Frame::Pong { echo, session_id })
            }

            TYPE_FRAGMENT => {
                // tail-first: stream_id(2) seq(8) frag_idx(2) frag_total(2) msg_id(4)
                let stream_id = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "fragment",
                    field: "stream_id",
                })?;
                let seq = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "fragment",
                    field: "seq",
                })?;
                let frag_idx = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "fragment",
                    field: "frag_idx",
                })?;
                let frag_total = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "fragment",
                    field: "frag_total",
                })?;
                let msg_id = pop_u32(&mut data).ok_or(Error::FrameTruncated {
                    frame: "fragment",
                    field: "msg_id",
                })?;
                Ok(Frame::Fragment {
                    msg_id,
                    frag_idx,
                    frag_total,
                    seq,
                    stream_id,
                    payload: data.freeze(),
                })
            }

            TYPE_PROBE => {
                let proto_ver = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "probe",
                    field: "proto_ver",
                })?;
                let app_id = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "probe",
                    field: "app_id",
                })?;
                Ok(Frame::Probe { app_id, proto_ver })
            }

            TYPE_BEACON => {
                let app_id = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "beacon",
                    field: "app_id",
                })?;
                let proto_ver = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "beacon",
                    field: "proto_ver",
                })?;
                let data_port = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "beacon",
                    field: "data_port",
                })?;
                let instance = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "beacon",
                    field: "instance",
                })?;
                Ok(Frame::Beacon {
                    app_id,
                    proto_ver,
                    data_port,
                    instance,
                    meta: data.freeze(),
                })
            }

            #[cfg(feature = "security")]
            TYPE_HANDSHAKE => {
                let version = pop_u8(&mut data).ok_or(Error::FrameTruncated {
                    frame: "handshake",
                    field: "version",
                })?;
                let step = pop_u8(&mut data).ok_or(Error::FrameTruncated {
                    frame: "handshake",
                    field: "step",
                })?;
                let cookie_mac = if step & STEP_HAS_MAC == 0 {
                    None
                } else {
                    Some(pop_bytes::<16>(&mut data).ok_or(Error::FrameTruncated {
                        frame: "handshake",
                        field: "cookie_mac",
                    })?)
                };
                Ok(Frame::Handshake {
                    step: step & !STEP_HAS_MAC,
                    version,
                    payload: data.freeze(),
                    cookie_mac,
                })
            }

            #[cfg(feature = "security")]
            TYPE_COOKIE_REPLY => {
                let cookie = pop_bytes::<16>(&mut data).ok_or(Error::FrameTruncated {
                    frame: "cookie_reply",
                    field: "cookie",
                })?;
                let echo = pop_bytes::<16>(&mut data).ok_or(Error::FrameTruncated {
                    frame: "cookie_reply",
                    field: "echo",
                })?;
                Ok(Frame::CookieReply { echo, cookie })
            }

            #[cfg(feature = "security")]
            TYPE_SECURE => {
                let index = pop_u32(&mut data).ok_or(Error::FrameTruncated {
                    frame: "secure",
                    field: "index",
                })?;
                let nonce = pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "secure",
                    field: "nonce",
                })?;
                Ok(Frame::Secure {
                    index,
                    nonce,
                    ciphertext: data,
                })
            }

            #[cfg(feature = "security")]
            TYPE_SESSION_UNKNOWN => {
                let index = pop_u32(&mut data).ok_or(Error::FrameTruncated {
                    frame: "session_unknown",
                    field: "index",
                })?;
                Ok(Frame::SessionUnknown { index })
            }

            #[cfg(feature = "security")]
            TYPE_VIA => {
                let to = pop_key(&mut data, "via")?;
                Ok(Frame::Via {
                    to,
                    inner: data.freeze(),
                })
            }

            #[cfg(feature = "security")]
            TYPE_VIA_FROM => {
                let from = pop_key(&mut data, "via_from")?;
                Ok(Frame::ViaFrom {
                    from,
                    inner: data.freeze(),
                })
            }

            #[cfg(feature = "security")]
            TYPE_UNREACHABLE => Ok(Frame::Unreachable {
                to: pop_key(&mut data, "unreachable")?,
            }),

            #[cfg(feature = "security")]
            TYPE_INTRO_REQUEST => Ok(Frame::IntroRequest {
                peer: pop_key(&mut data, "intro_request")?,
            }),

            #[cfg(feature = "security")]
            TYPE_INTRO => {
                let peer = pop_key(&mut data, "intro")?;
                let ip = match pop_u8(&mut data) {
                    Some(ADDR_V4) => {
                        pop_bytes::<4>(&mut data).map(|ip| IpAddr::from(Ipv4Addr::from(ip)))
                    }
                    Some(ADDR_V6) => {
                        pop_bytes::<16>(&mut data).map(|ip| IpAddr::from(Ipv6Addr::from(ip)))
                    }
                    Some(tag) => return Err(Error::UnknownAddrTag { tag }),
                    None => None,
                };
                let ip = ip.ok_or(Error::FrameTruncated {
                    frame: "intro",
                    field: "ip",
                })?;
                let port = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "intro",
                    field: "port",
                })?;
                Ok(Frame::Intro {
                    peer,
                    addr: SocketAddr::new(ip, port),
                })
            }

            #[cfg(feature = "security")]
            TYPE_PATH_CHALLENGE => Ok(Frame::PathChallenge {
                token: pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "path_challenge",
                    field: "token",
                })?,
            }),

            #[cfg(feature = "security")]
            TYPE_PATH_RESPONSE => Ok(Frame::PathResponse {
                token: pop_u64(&mut data).ok_or(Error::FrameTruncated {
                    frame: "path_response",
                    field: "token",
                })?,
            }),

            #[cfg(feature = "security")]
            TYPE_LANE_DATAGRAM => Ok(Frame::LaneDatagram(data.freeze())),

            #[cfg(feature = "security")]
            tag @ (TYPE_QUEUE_PROBE | TYPE_QUEUE_REPLY) => {
                let mut pop = |field| {
                    pop_u64(&mut data).ok_or(Error::FrameTruncated {
                        frame: "queue",
                        field,
                    })
                };
                if tag == TYPE_QUEUE_PROBE {
                    return Ok(Frame::QueueProbe { sent: pop("sent")? });
                }
                let (received, arrived) = (pop("received")?, pop("arrived")?);
                Ok(Frame::QueueReply {
                    sent: pop("sent")?,
                    arrived,
                    received,
                })
            }

            #[cfg(feature = "security")]
            tag @ (TYPE_LANE_OPEN | TYPE_LANE_ACK) => {
                let truncated = |field| Error::FrameTruncated {
                    frame: "lane",
                    field,
                };
                let lane = pop_u8(&mut data).ok_or(truncated("lane"))?;
                let token = pop_u64(&mut data).ok_or(truncated("token"))?;
                Ok(if tag == TYPE_LANE_OPEN {
                    Frame::LaneOpen { token, lane }
                } else {
                    Frame::LaneAck { token, lane }
                })
            }

            #[cfg(feature = "security")]
            TYPE_CLOSE => Ok(Frame::Close {
                reason: pop_u8(&mut data).ok_or(Error::FrameTruncated {
                    frame: "close",
                    field: "reason",
                })?,
            }),

            TYPE_MTU_PROBE => {
                let probe_id = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "mtu_probe",
                    field: "probe_id",
                })?;
                Ok(Frame::MtuProbe {
                    probe_id,
                    padding: data.len(),
                })
            }

            TYPE_MTU_ACK => {
                let probe_id = pop_u16(&mut data).ok_or(Error::FrameTruncated {
                    frame: "mtu_ack",
                    field: "probe_id",
                })?;
                Ok(Frame::MtuAck { probe_id })
            }

            tag => Err(Error::UnknownFrameType { tag }),
        }
    }
}

#[cfg(feature = "security")]
fn lane_frame(token: u64, lane: u8, tag: u8) -> Bytes {
    let mut buf = BytesMut::with_capacity(10);
    buf.put_u64(token);
    buf.put_u8(lane);
    buf.put_u8(tag);
    buf.freeze()
}

/// `[token: u64][type]`, the shape of both path validation frames.
#[cfg(feature = "security")]
fn token_frame(token: u64, frame_type: u8) -> Bytes {
    let mut buf = BytesMut::with_capacity(9);
    buf.put_u64(token);
    buf.put_u8(frame_type);
    buf.freeze()
}

/// `[body][key: 32 bytes][type]`, the shape of every relay frame but `Intro`.
#[cfg(feature = "security")]
fn keyed(body: &[u8], key: &[u8; 32], frame_type: u8) -> Bytes {
    let mut buf = BytesMut::with_capacity(body.len() + 33);
    buf.extend_from_slice(body);
    buf.extend_from_slice(key);
    buf.put_u8(frame_type);
    buf.freeze()
}

// --- tail-pop helpers (all frames are encoded tail-first for O(1) type dispatch) ---

fn pop_u8(buf: &mut BytesMut) -> Option<u8> {
    if buf.is_empty() {
        return None;
    }
    let len = buf.len();
    let v = buf[len - 1];
    buf.truncate(len - 1);
    Some(v)
}

fn pop_u16(buf: &mut BytesMut) -> Option<u16> {
    if buf.len() < 2 {
        return None;
    }
    let len = buf.len();
    let v = u16::from_be_bytes([buf[len - 2], buf[len - 1]]);
    buf.truncate(len - 2);
    Some(v)
}

fn pop_u32(buf: &mut BytesMut) -> Option<u32> {
    if buf.len() < 4 {
        return None;
    }
    let len = buf.len();
    let v = u32::from_be_bytes([buf[len - 4], buf[len - 3], buf[len - 2], buf[len - 1]]);
    buf.truncate(len - 4);
    Some(v)
}

fn pop_u64(buf: &mut BytesMut) -> Option<u64> {
    if buf.len() < 8 {
        return None;
    }
    let len = buf.len();
    let v = u64::from_be_bytes([
        buf[len - 8],
        buf[len - 7],
        buf[len - 6],
        buf[len - 5],
        buf[len - 4],
        buf[len - 3],
        buf[len - 2],
        buf[len - 1],
    ]);
    buf.truncate(len - 8);
    Some(v)
}

#[cfg(feature = "security")]
fn pop_bytes<const N: usize>(buf: &mut BytesMut) -> Option<[u8; N]> {
    let start = buf.len().checked_sub(N)?;
    let out = buf[start..].try_into().ok()?;
    buf.truncate(start);
    Some(out)
}

#[cfg(feature = "security")]
fn pop_key(buf: &mut BytesMut, frame: &'static str) -> Result<[u8; 32], Error> {
    pop_bytes::<32>(buf).ok_or(Error::FrameTruncated {
        frame,
        field: "key",
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn nack_with_more_than_max_seqs_is_rejected() {
        let mut wire = BytesMut::new();
        for seq in 0..=MAX_NACK_SEQS as u64 {
            wire.put_u64(seq);
        }
        wire.put_u16(0);
        wire.put_u8(TYPE_NACK);
        assert!(matches!(
            Frame::decode(wire),
            Err(Error::NackInvalidLength { .. })
        ));
    }

    proptest::proptest! {
        /// No byte string panics the decoder.
        #[test]
        fn arbitrary_bytes_never_panic(data in proptest::collection::vec(proptest::num::u8::ANY, 0..2_048)) {
            let _ = Frame::decode(BytesMut::from(&data[..]));
        }

        /// Nacks of up to MAX_NACK_SEQS round-trip; the tag is always Nack-shaped.
        #[test]
        fn nacks_round_trip(stream_id in proptest::num::u16::ANY, seqs in proptest::collection::vec(proptest::num::u64::ANY, 0..=MAX_NACK_SEQS)) {
            let wire = Frame::Nack { stream_id, seqs: seqs.clone() }.encode();
            match Frame::decode(BytesMut::from(&wire[..])) {
                Ok(Frame::Nack { stream_id: s, seqs: got }) => {
                    proptest::prop_assert_eq!(s, stream_id);
                    proptest::prop_assert_eq!(got, seqs);
                }
                other => proptest::prop_assert!(false, "{other:?}"),
            }
        }

        /// Any Nack body decodes to at most MAX_NACK_SEQS seqs or is rejected.
        #[test]
        fn nack_bodies_are_bounded(body in proptest::collection::vec(proptest::num::u8::ANY, 0..4_096)) {
            let mut wire = BytesMut::from(&body[..]);
            wire.put_u16(3);
            wire.put_u8(TYPE_NACK);
            if let Ok(Frame::Nack { seqs, .. }) = Frame::decode(wire) {
                proptest::prop_assert!(seqs.len() <= MAX_NACK_SEQS);
            }
        }
    }
    use super::*;

    mod fuzz {
        use super::*;
        use proptest::{collection::vec, num, prelude::*, strategy::Union};

        fn bytes(max: usize) -> impl Strategy<Value = Bytes> {
            vec(num::u8::ANY, 0..max).prop_map(Bytes::from)
        }

        /// Every frame a sender can encode, with arbitrary field values.
        fn any_frame() -> impl Strategy<Value = Frame> {
            #[cfg_attr(
                not(feature = "security"),
                expect(unused_mut, reason = "the secured frames are added with security")
            )]
            let mut kinds: Vec<BoxedStrategy<Frame>> = vec![
                bytes(64).prop_map(Frame::Datagram).boxed(),
                (num::u64::ANY, num::u16::ANY, bytes(64))
                    .prop_map(|(seq, stream_id, payload)| Frame::Stream {
                        seq,
                        stream_id,
                        payload,
                    })
                    .boxed(),
                (num::u16::ANY, vec(num::u64::ANY, 0..=MAX_NACK_SEQS))
                    .prop_map(|(stream_id, seqs)| Frame::Nack { stream_id, seqs })
                    .boxed(),
                (num::u16::ANY, num::u64::ANY, num::u32::ANY)
                    .prop_map(|(stream_id, next, window)| Frame::Ack {
                        stream_id,
                        next,
                        window,
                    })
                    .boxed(),
                (num::u64::ANY, num::u64::ANY)
                    .prop_map(|(echo, session_id)| Frame::Ping { echo, session_id })
                    .boxed(),
                (num::u64::ANY, num::u64::ANY)
                    .prop_map(|(echo, session_id)| Frame::Pong { echo, session_id })
                    .boxed(),
                (
                    num::u32::ANY,
                    num::u16::ANY,
                    num::u16::ANY,
                    num::u64::ANY,
                    num::u16::ANY,
                    bytes(64),
                )
                    .prop_map(|(msg_id, frag_idx, frag_total, seq, stream_id, payload)| {
                        Frame::Fragment {
                            msg_id,
                            frag_idx,
                            frag_total,
                            seq,
                            stream_id,
                            payload,
                        }
                    })
                    .boxed(),
                (num::u64::ANY, num::u16::ANY)
                    .prop_map(|(app_id, proto_ver)| Frame::Probe { app_id, proto_ver })
                    .boxed(),
                (
                    num::u64::ANY,
                    num::u16::ANY,
                    num::u16::ANY,
                    num::u64::ANY,
                    bytes(64),
                )
                    .prop_map(
                        |(app_id, proto_ver, data_port, instance, meta)| Frame::Beacon {
                            app_id,
                            proto_ver,
                            data_port,
                            instance,
                            meta,
                        },
                    )
                    .boxed(),
                (num::u16::ANY, 0usize..2_048)
                    .prop_map(|(probe_id, padding)| Frame::MtuProbe { probe_id, padding })
                    .boxed(),
                num::u16::ANY
                    .prop_map(|probe_id| Frame::MtuAck { probe_id })
                    .boxed(),
            ];
            #[cfg(feature = "security")]
            {
                let key = || proptest::array::uniform32(num::u8::ANY);
                kinds.extend([
                    (
                        0..STEP_HAS_MAC,
                        num::u8::ANY,
                        bytes(160),
                        proptest::option::of(proptest::array::uniform16(num::u8::ANY)),
                    )
                        .prop_map(|(step, version, payload, cookie_mac)| Frame::Handshake {
                            step,
                            version,
                            payload,
                            cookie_mac,
                        })
                        .boxed(),
                    (
                        proptest::array::uniform16(num::u8::ANY),
                        proptest::array::uniform16(num::u8::ANY),
                    )
                        .prop_map(|(echo, cookie)| Frame::CookieReply { echo, cookie })
                        .boxed(),
                    (num::u32::ANY, num::u64::ANY, bytes(64))
                        .prop_map(|(index, nonce, ciphertext)| Frame::Secure {
                            index,
                            nonce,
                            ciphertext: BytesMut::from(&ciphertext[..]),
                        })
                        .boxed(),
                    num::u32::ANY
                        .prop_map(|index| Frame::SessionUnknown { index })
                        .boxed(),
                    (key(), bytes(64))
                        .prop_map(|(to, inner)| Frame::Via { to, inner })
                        .boxed(),
                    (key(), bytes(64))
                        .prop_map(|(from, inner)| Frame::ViaFrom { from, inner })
                        .boxed(),
                    key().prop_map(|to| Frame::Unreachable { to }).boxed(),
                    key().prop_map(|peer| Frame::IntroRequest { peer }).boxed(),
                    (key(), proptest::arbitrary::any::<SocketAddr>())
                        .prop_map(|(peer, addr)| Frame::Intro { peer, addr })
                        .boxed(),
                    num::u64::ANY
                        .prop_map(|token| Frame::PathChallenge { token })
                        .boxed(),
                    bytes(64).prop_map(Frame::LaneDatagram).boxed(),
                    num::u64::ANY
                        .prop_map(|sent| Frame::QueueProbe { sent })
                        .boxed(),
                    (num::u64::ANY, num::u64::ANY, num::u64::ANY)
                        .prop_map(|(sent, arrived, received)| Frame::QueueReply {
                            sent,
                            arrived,
                            received,
                        })
                        .boxed(),
                    (num::u64::ANY, num::u8::ANY)
                        .prop_map(|(token, lane)| Frame::LaneOpen { token, lane })
                        .boxed(),
                    (num::u64::ANY, num::u8::ANY)
                        .prop_map(|(token, lane)| Frame::LaneAck { token, lane })
                        .boxed(),
                    num::u64::ANY
                        .prop_map(|token| Frame::PathResponse { token })
                        .boxed(),
                    num::u8::ANY
                        .prop_map(|reason| Frame::Close { reason })
                        .boxed(),
                ]);
            }
            Union::new(kinds)
        }

        /// An `Intro` carries a plain IP and port: flow info and scope ids do not travel.
        fn wire_addr(frame: Frame) -> Frame {
            #[cfg(feature = "security")]
            if let Frame::Intro { peer, addr } = frame {
                return Frame::Intro {
                    peer,
                    addr: SocketAddr::new(addr.ip(), addr.port()),
                };
            }
            frame
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(2_048))]

            /// Whatever a sender encodes decodes to the same frame.
            #[test]
            fn every_frame_round_trips(frame in any_frame()) {
                let wire = wire_addr(frame).encode();
                let decoded = Frame::decode(BytesMut::from(&wire[..]));
                prop_assert!(decoded.is_ok(), "{decoded:?}");
                let again = decoded.map(Frame::encode).unwrap_or_default();
                prop_assert_eq!(again, wire);
            }

            /// No body behind any type byte panics the decoder, whatever its length.
            #[test]
            fn any_body_behind_any_type_never_panics(
                body in vec(num::u8::ANY, 0..96),
                tag in num::u8::ANY,
            ) {
                let mut wire = BytesMut::from(&body[..]);
                wire.put_u8(tag);
                let _ = Frame::decode(wire);
            }

            /// A truncated frame is an error or a shorter frame, never a panic.
            #[test]
            fn truncated_frames_never_panic(frame in any_frame(), cut in num::usize::ANY) {
                let wire = wire_addr(frame).encode();
                let keep = cut % (wire.len() + 1);
                let _ = Frame::decode(BytesMut::from(&wire[wire.len() - keep..]));
                if let Some(tag) = wire.last() {
                    let mut short = BytesMut::from(&wire[wire.len() - keep..]);
                    short.put_u8(*tag);
                    let _ = Frame::decode(short);
                }
            }

            /// The Secure trailer parser takes any bytes.
            #[test]
            fn secure_trailers_never_panic(data in vec(num::u8::ANY, 0..64)) {
                #[cfg(feature = "security")]
                let _ = secure_trailer(&data);
                #[cfg(not(feature = "security"))]
                let _ = data;
            }
        }
    }

    fn roundtrip(frame: Frame) -> Frame {
        let encoded = frame.encode();
        Frame::decode(BytesMut::from(encoded.as_ref())).expect("decode failed")
    }

    #[test]
    fn datagram_roundtrip() {
        let payload = Bytes::from_static(b"hello");
        let Frame::Datagram(out) = roundtrip(Frame::Datagram(payload.clone())) else {
            panic!("wrong variant");
        };
        assert_eq!(out, payload);
    }

    #[test]
    fn stream_roundtrip() {
        let payload = Bytes::from_static(b"reliable data");
        let Frame::Stream {
            seq,
            stream_id,
            payload: out,
        } = roundtrip(Frame::Stream {
            seq: 42,
            stream_id: 3,
            payload: payload.clone(),
        })
        else {
            panic!("wrong variant");
        };
        assert_eq!(seq, 42);
        assert_eq!(stream_id, 3);
        assert_eq!(out, payload);
    }

    #[test]
    fn stream_default_stream_roundtrip() {
        let payload = Bytes::from_static(b"default stream");
        let Frame::Stream { stream_id, .. } = roundtrip(Frame::Stream {
            seq: 1,
            stream_id: 0,
            payload: payload.clone(),
        }) else {
            panic!("wrong variant");
        };
        assert_eq!(stream_id, 0);
    }

    #[test]
    fn nack_roundtrip() {
        let seqs = vec![1u64, 5, 9];
        let Frame::Nack {
            stream_id,
            seqs: out,
        } = roundtrip(Frame::Nack {
            stream_id: 2,
            seqs: seqs.clone(),
        })
        else {
            panic!("wrong variant");
        };
        assert_eq!(stream_id, 2);
        assert_eq!(out, seqs);
    }

    #[test]
    fn fragment_roundtrip() {
        let payload = Bytes::from_static(b"frag chunk");
        let Frame::Fragment {
            msg_id,
            frag_idx,
            frag_total,
            seq,
            stream_id,
            payload: out,
        } = roundtrip(Frame::Fragment {
            msg_id: 7,
            frag_idx: 2,
            frag_total: 5,
            seq: 99,
            stream_id: 1,
            payload: payload.clone(),
        })
        else {
            panic!("wrong variant");
        };
        assert_eq!(msg_id, 7);
        assert_eq!(frag_idx, 2);
        assert_eq!(frag_total, 5);
        assert_eq!(seq, 99);
        assert_eq!(stream_id, 1);
        assert_eq!(out, payload);
    }

    #[test]
    fn probe_roundtrip() {
        let Frame::Probe { app_id, proto_ver } = roundtrip(Frame::Probe {
            app_id: 0xdead_beef_cafe_babe,
            proto_ver: 1,
        }) else {
            panic!("wrong variant");
        };
        assert_eq!(app_id, 0xdead_beef_cafe_babe);
        assert_eq!(proto_ver, 1);
    }

    #[test]
    fn beacon_roundtrip() {
        let meta = Bytes::from_static(b"hello discovery");
        let Frame::Beacon {
            app_id,
            proto_ver,
            data_port,
            instance,
            meta: out_meta,
        } = roundtrip(Frame::Beacon {
            app_id: 0xdead_beef_cafe_babe,
            proto_ver: 1,
            data_port: 7700,
            instance: 42,
            meta: meta.clone(),
        })
        else {
            panic!("wrong variant");
        };
        assert_eq!(app_id, 0xdead_beef_cafe_babe);
        assert_eq!(proto_ver, 1);
        assert_eq!(data_port, 7700);
        assert_eq!(instance, 42);
        assert_eq!(out_meta, meta);
    }

    #[cfg(feature = "security")]
    #[test]
    fn handshake_roundtrip() {
        let payload = Bytes::from_static(b"noise handshake msg");
        for cookie_mac in [None, Some([7u8; 16])] {
            let Frame::Handshake {
                step,
                version,
                payload: out,
                cookie_mac: mac,
            } = roundtrip(Frame::Handshake {
                step: 4,
                version: WIRE_VERSION,
                payload: payload.clone(),
                cookie_mac,
            })
            else {
                panic!("wrong variant");
            };
            assert_eq!(
                (step, version, &out, mac),
                (4, WIRE_VERSION, &payload, cookie_mac)
            );
        }
    }

    #[cfg(feature = "security")]
    #[test]
    fn cookie_reply_roundtrip() {
        let Frame::CookieReply { echo, cookie } = roundtrip(Frame::CookieReply {
            echo: [1; 16],
            cookie: [2; 16],
        }) else {
            panic!("wrong variant");
        };
        assert_eq!((echo, cookie), ([1; 16], [2; 16]));
    }

    #[cfg(feature = "security")]
    #[test]
    fn secure_roundtrip() {
        let ciphertext = BytesMut::from(&b"encrypted data with aead tag xxxx"[..]);
        let Frame::Secure {
            index,
            nonce,
            ciphertext: out,
        } = roundtrip(Frame::Secure {
            index: 0x0102_0304,
            nonce: 0xdead_beef_0000_0001,
            ciphertext: ciphertext.clone(),
        })
        else {
            panic!("wrong variant");
        };
        assert_eq!(index, 0x0102_0304);
        assert_eq!(nonce, 0xdead_beef_0000_0001);
        assert_eq!(out, ciphertext);
    }

    #[cfg(feature = "security")]
    #[test]
    fn secure_trailer_reads_what_decode_reads() {
        let ciphertext = BytesMut::from(&b"encrypted data with aead tag xxxx"[..]);
        let wire = Frame::Secure {
            index: 0x0102_0304,
            nonce: 0xdead_beef_0000_0001,
            ciphertext: ciphertext.clone(),
        }
        .encode();
        assert_eq!(
            secure_trailer(&wire),
            Some((0x0102_0304, 0xdead_beef_0000_0001))
        );
        assert_eq!(&wire[..wire.len() - SECURE_TRAILER], &ciphertext[..]);
        assert_eq!(
            secure_trailer(&Frame::SessionUnknown { index: 7 }.encode()),
            None
        );
        assert_eq!(secure_trailer(&[TYPE_SECURE]), None);
    }

    #[cfg(feature = "security")]
    #[test]
    fn session_unknown_roundtrip() {
        let Frame::SessionUnknown { index } = roundtrip(Frame::SessionUnknown { index: 99 }) else {
            panic!("wrong variant");
        };
        assert_eq!(index, 99);
    }

    #[cfg(feature = "security")]
    #[test]
    fn relay_frames_roundtrip() {
        let inner = Bytes::from_static(b"opaque inner");
        let Frame::Via { to, inner: out } = roundtrip(Frame::Via {
            to: [7; 32],
            inner: inner.clone(),
        }) else {
            panic!("wrong variant");
        };
        assert_eq!((to, out), ([7; 32], inner.clone()));
        let Frame::ViaFrom { from, inner: out } = roundtrip(Frame::ViaFrom {
            from: [8; 32],
            inner: inner.clone(),
        }) else {
            panic!("wrong variant");
        };
        assert_eq!((from, out), ([8; 32], inner));
        let Frame::Unreachable { to } = roundtrip(Frame::Unreachable { to: [9; 32] }) else {
            panic!("wrong variant");
        };
        assert_eq!(to, [9; 32]);
        let Frame::IntroRequest { peer } = roundtrip(Frame::IntroRequest { peer: [1; 32] }) else {
            panic!("wrong variant");
        };
        assert_eq!(peer, [1; 32]);
        for addr in ["198.51.100.7:4000", "[2001:db8::1]:4001"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let Frame::Intro { peer, addr: out } = roundtrip(Frame::Intro {
                peer: [2; 32],
                addr,
            }) else {
                panic!("wrong variant");
            };
            assert_eq!((peer, out), ([2; 32], addr));
        }
        let Frame::PathChallenge { token } = roundtrip(Frame::PathChallenge { token: 77 }) else {
            panic!("wrong variant");
        };
        assert_eq!(token, 77);
        let Frame::PathResponse { token } = roundtrip(Frame::PathResponse { token: 78 }) else {
            panic!("wrong variant");
        };
        assert_eq!(token, 78);
        let mut short = BytesMut::from(&[0u8; 10][..]);
        short.put_u8(TYPE_VIA);
        assert!(matches!(
            Frame::decode(short),
            Err(Error::FrameTruncated { .. })
        ));
    }

    #[cfg(feature = "security")]
    #[test]
    fn close_roundtrip() {
        let wire = Frame::Close { reason: 2 }.encode();
        assert_eq!(&wire[..], &[2, TYPE_CLOSE]);
        let Frame::Close { reason } = roundtrip(Frame::Close { reason: 2 }) else {
            panic!("wrong variant");
        };
        assert_eq!(reason, 2);
        assert!(matches!(
            Frame::decode(BytesMut::from(&[TYPE_CLOSE][..])),
            Err(Error::FrameTruncated { frame: "close", .. })
        ));
    }

    #[test]
    fn mtu_probe_roundtrip() {
        let Frame::MtuProbe { probe_id, padding } = roundtrip(Frame::MtuProbe {
            probe_id: 0xABCD,
            padding: 1397,
        }) else {
            panic!("wrong variant");
        };
        assert_eq!(probe_id, 0xABCD);
        assert_eq!(padding, 1397);
    }

    #[test]
    fn mtu_probe_size_is_correct() {
        let padding = 1397;
        let encoded = Frame::MtuProbe {
            probe_id: 1,
            padding,
        }
        .encode();
        assert_eq!(encoded.len(), padding + 3);
    }

    #[test]
    fn mtu_ack_roundtrip() {
        let Frame::MtuAck { probe_id } = roundtrip(Frame::MtuAck { probe_id: 42 }) else {
            panic!("wrong variant");
        };
        assert_eq!(probe_id, 42);
    }
}
