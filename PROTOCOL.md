# ZUDP Protocol Specification

Wire version 6 — the wire format is not yet stable.

---

## Overview

ZUDP is a UDP-based protocol that adds optional reliability, ordered delivery, transparent fragmentation, keepalives, end-to-end relayed sessions with hole punching for NAT traversal, and LAN peer discovery on top of raw UDP datagrams.

Every packet is a single UDP datagram. Without security the protocol has no handshake. Reliable streams are acknowledged cumulatively (`Ack`, which also carries the receiver's window) and missing frames are asked for with negative acknowledgements (`Nack`).

---

## Wire format

### Framing

ZUDP frames are encoded **tail-first**: the payload (if any) is written first, fixed-size fields follow, and the **frame type byte is always the very last byte**. This makes frame dispatch O(1) — the receiver reads the last byte of the UDP datagram to determine which frame type it has received before touching any other byte.

```
[variable-length prefix] [fixed-size suffix] [type: u8]
```

All multi-byte integers are **big-endian**.

### Frame types

| Tag | Name | Total overhead |
|-----|------|---------------|
| `0x00` | Datagram | 1 B |
| `0x01` | Stream | 11 B |
| `0x02` | Nack | 3 B + N×8 B |
| `0x03` | Ping | 17 B |
| `0x04` | Pong | 17 B |
| `0x05` | Fragment | 19 B |
| `0x06` | Via *(inside Secure only)* | 33 B |
| `0x07` | Probe | 11 B |
| `0x08` | Beacon | 21 B + meta |
| `0x09` | Handshake | 3 B (19 B with a cookie MAC) + Noise message (37–145 B), + 16 B MAC on IK initiations |
| `0x0A` | Secure | 13 B + AEAD tag (16 B) |
| `0x0B` | MtuProbe | 3 B + padding |
| `0x0C` | MtuAck | 3 B |
| `0x0D` | SessionUnknown | 5 B |
| `0x0E` | ViaFrom *(inside Secure only)* | 33 B |
| `0x0F` | Unreachable *(inside Secure only)* | 33 B |
| `0x10` | IntroRequest *(inside Secure only)* | 33 B |
| `0x11` | Intro *(inside Secure only)* | 40 B (IPv4) / 52 B (IPv6) |
| `0x12` | PathChallenge *(inside Secure only)* | 9 B |
| `0x13` | PathResponse *(inside Secure only)* | 9 B |
| `0x14` | CookieReply | 33 B |
| `0x15` | Close *(inside Secure only)* | 2 B |
| `0x16` | Ack | 15 B |
| `0x17` | LaneDatagram *(inside Secure only)* | 1 B |
| `0x18` | LaneOpen *(inside Secure only)* | 10 B |
| `0x19` | LaneAck *(inside Secure only)* | 10 B |
| `0x1A` | QueueProbe *(inside Secure only)* | 9 B |
| `0x1B` | QueueReply *(inside Secure only)* | 25 B |

### Wire version

The session protocol is versioned by `WIRE_VERSION` (currently **6**), carried in every Handshake frame. A responder ignores handshakes from another version, so mismatched peers fail with `HandshakeTimeout` instead of exchanging garbage. Version 2 added the handshake `step`/`version` bytes, the session index in Secure frames and the SessionUnknown frame. Version 3 removed the plaintext `Relay` frame, added the relay frames `Via`, `ViaFrom`, `Unreachable`, `IntroRequest`, `Intro`, `PathChallenge` and `PathResponse` (all only valid inside a Secure frame), and an anti-replay window on Secure frames. Version 4 shortened session indexes to 32 bits, made the handshake negotiate the transport cipher (AES-256-GCM or ChaCha20-Poly1305), added Noise IK (steps 4 and 5) with rekeying, and cookies for handshakes under load (`CookieReply`, the cookie MAC flag on the step byte). Version 5 binds the wire version into every Noise handshake through the prologue `"zudp" ‖ WIRE_VERSION` (5 bytes), ends every IK initiation with a 16-byte `mac1` keyed by the responder's static key (see *Handshake*), and extends path validation (`PathChallenge` / `PathResponse`) to direct sessions that change address (see *Network Migration*). Version 6 adds the `Ack` frame and flow control on reliable streams (see *Reliability*): a sender keeps every frame until it is acknowledged and never has more in flight than the receiver's window, so a receiver that never acknowledged would stall it; peers of version 5 and 6 therefore must not talk. The `mac1` label keeps its `zudp/5` text: it only separates domains, and the prologue binds the version. Discovery has its own `proto_ver` (see *Discovery*).

Frames that only ever travel inside a Secure frame can be added within a wire version when ignoring them is harmless. A receiver opens the Secure frame first (authentication, replay window, liveness, roaming), then decodes the inner frame; an inner frame type it does not know fails to decode and is dropped with a log line, and nothing else changes. `Close` (`0x15`) was added this way in wire version 4: a peer that does not know it ignores the notice and notices the end of the session by its peer timeout, as before. Frames a receiver must understand, and anything that changes the handshake or the Secure framing, still need a new version.

---

## Frame definitions

### Datagram — `0x00`

Unreliable, unordered delivery. No sequence number; no retransmission.

```
[payload bytes] [0x00]
```

The unreliable fast path avoids copying the payload: on a socket without a keypair, to a direct peer, the sender uses scatter-gather I/O to write the payload and the 1-byte type tag in a single syscall.

### Stream — `0x01`

Reliable, in-order delivery on a specific stream. Each stream has an independent sequence space, so loss on one stream never delays delivery on another.

```
[payload bytes] [seq: u64] [stream_id: u16] [0x01]
```

- `stream_id`: identifies which logical stream this frame belongs to (`0` = default stream). Values 0–65 534 are available.
- `seq` starts at 1 per (peer, stream) pair (0 is reserved/unused).
- Sequence numbers are per-**sender** and per-**stream**; each side of each stream maintains its own counter independently.
- The receiver buffers out-of-order arrivals per stream and delivers them in order within each stream.
- Missing sequence numbers trigger a Nack for that stream (see below).

### Nack — `0x02`

Negative acknowledgement. Requests retransmission of one or more sequence numbers **on a specific stream**.

```
[seq_0: u64] [seq_1: u64] ... [seq_N: u64] [stream_id: u16] [0x02]
```

- `stream_id`: identifies which stream's sequence space the listed numbers belong to.
- The `seq` body must be a multiple of 8 bytes; each 8-byte group is one `u64` sequence number.
- Maximum sequences per Nack: 128 (`MAX_NACK_SEQS`). A Nack listing more is rejected whole.
- A Nack is sent at once when a frame opens a new gap (it names that gap only, so the work is proportional to the gap, not to what is buffered), again whenever frames keep arriving behind a hole (at most once per half probe timeout), and from a timer while the hole lasts: after a probe timeout (`2 × srtt`, clamped to 10 ms–1 s; 100 ms before the first RTT sample), doubling up to 1 s, and back to the probe timeout when the stream makes progress. A duplicate of a frame already received also prompts a Nack when frames are missing.
- The sender retransmits the buffered frame (the same bytes, sealed again) for each requested sequence number, each frame at most once per half probe timeout, and no sooner after its last retransmission than its first retransmission came after it left (at most 1 s; a frame is NACKed a round trip after it left at the earliest, so this spaces retransmissions by the path's round trip even before an Ack measured it), however often and however many times it is listed, so repeated Nacks never multiply what is sent. A frame is only marked as resent when it is queued for sending; a Nack that finds the retransmit pool full is left for the receiver's next one. Unacknowledged frames are never pruned: they stay until acknowledged or until the session ends.

### Ack — `0x16`

Cumulative acknowledgement and flow control on one stream.

```
[next: u64] [window: u32] [stream_id: u16] [0x16]
```

- `next`: every sequence number below it was received (delivered or buffered for delivery).
- `window`: frames the receiver takes from `next` on; the sender never has a frame at or beyond `next + window` in flight.
- Sent when `next` advances by an eighth of the receive window, or when the window reopens from below that, at once; otherwise within 5 ms (`ACK_DELAY`) of anything new to acknowledge, and within 5 ms of a duplicate (the sender is probing, so the last Ack may be lost). A window that reopens is advertised again a probe timeout later, doubling up to 1 s, until a new frame arrives or for one peer timeout: a sender the closed window stopped has nothing in flight to provoke another Ack, so losing every update would otherwise stall the stream for good.
- An Ack for frames the sender never sent, or older than one already received, is ignored. On a secured socket it only travels inside a Secure frame.

### Ping — `0x03`

Keepalive probe.  `echo` is the sender's current Unix timestamp in **microseconds**.  `session_id` is the **sender's engine instance id**: random per socket (per process run), the same towards every peer. It lets the receiver recognise this node from a new address (migration) and notice when the node at a known address restarted.

```
[echo: u64] [session_id: u64] [0x03]
```

Sent when nothing was sent to a peer, or nothing was received from it, for `keepalive_interval` (default 5 s).  The keepalive tick runs at `keepalive_interval / 4`.  A node also pings immediately when a data frame arrives from an address it has never seen, and a plain-mode `connect()` pings before returning, so instance ids are known within one round trip.

On receipt (Ping or Pong) the engine stores `session_id` in its per-peer session registry.  If it arrives from an **unknown address** but carries a **known `session_id`**, the peer's address is migrated transparently (see *Network Migration* below).  Without security, a **different** `session_id` from a **known address** means the remote restarted: every piece of per-peer state is discarded and a fresh session starts (`PeerEvent::Reset`).

### Pong — `0x04`

Reply to a Ping.  Mirrors `echo` unchanged; carries the **replier's** engine instance id.

```
[echo: u64] [session_id: u64] [0x04]
```

Receiving any frame from a peer updates `last_seen`.  Neither Ping nor Pong carry sequence numbers; they are not tracked for retransmission.

The `echo` round-trip is also used by the congestion controller: the receiver computes `rtt_us = now_us − echo` and feeds it into the per-peer RTT estimator (see *Congestion Control* below).  Using microseconds allows sub-millisecond RTT tracking on LAN paths.

### Fragment — `0x05`

One slice of a fragmented reliable message on a specific stream. Messages exceeding the configured MTU (default 1 400 B) are split into at most `u16::MAX` fragments before transmission.

```
[payload bytes] [msg_id: u32] [frag_total: u16] [frag_idx: u16] [seq: u64] [stream_id: u16] [0x05]
```

- `stream_id`: the stream on which this fragment is delivered; matches the Stream frame semantics.
- `msg_id`: monotonically increasing per-socket counter identifying the original message; wraps at `u32::MAX`.
- `frag_total`: total number of fragments for this message.
- `frag_idx`: zero-based index of this fragment within the message (0 ≤ `frag_idx` < `frag_total`).
- `seq`: each fragment occupies its own slot in the per-stream reliable sequence space, just like a Stream frame. The reassembler is triggered only after all `frag_total` sequence numbers have been delivered in order on the stream.

Reassembly keeps the pieces received so far in a map ordered by `frag_idx`, so an assembly costs what has arrived, never what its sender announced. A fragment whose `frag_total` differs from the one its message started with is dropped. Each held fragment is a copy of its own (a slice would pin the whole receive buffer it arrived in). When all slots are filled the fragments are concatenated in index order. Incomplete assemblies are pruned after `sent_prune_age`.

### Relay frames — `0x06`, `0x0E`–`0x11` *(feature: `security`)*

Relay frames are only ever sent inside a Secure frame between a relay node and one of its direct clients; a plaintext one is dropped, and one found inside a relayed (end-to-end) session is dropped too — relaying does not nest. Keys are X25519 static public keys.

```
Via          : [inner bytes] [to: 32 bytes]   [0x06]   client → relay
ViaFrom      : [inner bytes] [from: 32 bytes] [0x0E]   relay → client
Unreachable  : [to: 32 bytes]                 [0x0F]   relay → client
IntroRequest : [peer: 32 bytes]               [0x10]   client → relay
Intro        : [port: u16] [ip: 4|16 bytes] [addr tag: 0x00 v4 | 0x01 v6] [peer: 32 bytes] [0x11]   relay → client
```

- `inner` is a complete wire frame of the end-to-end session between two relay clients: a `Handshake`, a `Secure` or a `SessionUnknown` frame. The relay never decrypts it (it has no key for it).
- `Via { to }`: deliver `inner` to the client whose session with the relay authenticated static key `to`. The relay answers `Unreachable { to }` when no such client is connected, when its policy refuses the pair, or when its route cap is reached — the same answer in every case.
- `ViaFrom { from }`: `inner` came from the client with key `from`. The receiver treats this as a claim: a handshake must authenticate exactly `from`, and a Secure frame's session index must name the session with `from` through this relay; otherwise the frame is dropped (`EngineStats::dropped_forged`).
- `IntroRequest { peer }` / `Intro { peer, addr }`: hole punching (see *Relayed sessions*).

A relayed frame carries 62 bytes more than a direct one (`Via`/`ViaFrom` header 33 B, relay session Secure trailer 13 B and AEAD tag 16 B); relayed peers fragment at `min(relay path MTU, mtu) - 62`, and never above 1 452 B, so the inner frame (chunk + 19 B Fragment header + 29 B Secure overhead) stays within 1 500 B, the default `max_inner` of a relay node. A relay configured with a smaller `max_inner` drops larger fragments (`relay_dropped_oversize`). The relayed size applies even after punching, because the path can fall back to the relay at any time.

### Close — `0x15` *(feature: `security`)*

```
[reason: u8] [0x15]
```

"This session is over." Sent when the application removes the peer (`remove_peer`, reason 1 *removed*), to every secure peer when the application closes the socket (`close`) or drops its last handle (reason 2 *shutdown*), and when a newer session with the same static key takes over from this one (reason 3 *replaced*, see *One session per remote key*); any other code is reported as an unknown reason. Reason 3 needs no version change: a receiver that does not know it reports it as unknown and ends the session all the same. Only valid inside a Secure frame: a plaintext one is dropped (`dropped_unauthenticated`), and a socket without a keypair never sends one, since it has no session to end.

- Best effort, no retransmission: the sender seals 3 copies, each under its own nonce, and sends them at once along the session's current path (through the relay for a relayed peer on its relay, straight to the punched address otherwise). It has already dropped the session; if every copy is lost, the receiver notices by its peer timeout as before. When the socket goes away, relayed peers are told before direct ones, while the relay sessions that carry their notices still exist.
- The receiver accepts it like any other inner frame: authenticated under one of the session's keys (current, previous or staged), with a nonce the anti-replay window has not seen. It then drops the session and everything it held (keys, indexes, streams, buffers, any handshake in progress with that handle) and emits `PeerEvent::Disconnected { reason: Closed(reason) }`; `ZudpConn::recv` fails with `Error::PeerClosed`.
- It ends only the session it was sealed in. The key and index it is opened by belong to that session; a later session with the same peer (same address, same static key) has other keys and other indexes, so a captured `Close` replayed against it finds no session or does not authenticate. Within the session the anti-replay window drops copies already seen, and once it is accepted the session is gone. A relayed `Close` must also come through the relay the session runs through, from the key it names, like every relayed Secure frame.
- Eviction (peer table full) and peer timeouts send nothing.
- A `Close` sealed under an IK session the remote opened toward us and has not used yet (see *Unconfirmed IK sessions*) drops it without making it a peer: the remote opened it at the same time as another session with us and keeps the other one.

### Lanes — `0x17`–`0x19` *(feature: `security`)*

```
LaneDatagram : [payload]                  [0x17]
LaneOpen     : [token: u64] [lane: u8]    [0x18]
LaneAck      : [token: u64] [lane: u8]    [0x19]
```

A sender built with `lanes(count, flow_of)` spreads the unreliable datagrams of a busy session over extra local ports, so networks that cap or route each UDP flow on its own carry more of them. All go to the address the session uses; the receiver needs no setting and keeps no state.

- **Opening.** Once a session sends more than 4 MB/s (measured over 250 ms), each lane sends `LaneOpen` every 500 ms. The remote echoes it as `LaneAck` over the session's own path. A lane carries data while its last confirmation is younger than 1.6 s; flows of any other lane take the session's own port. A Ping leaves from that port with every round, so its NAT mapping and the remote's view of the path stay alive.
- **Closing.** After 10 s below that rate, or when the session ends or moves to a relay. A session that gets no confirmation for 5 s stops asking for 60 s. A changed address or socket starts over with another `token`.
- **Order.** `flow_of(payload)` picks the lane, so one flow stays on one lane and in order, except once when its lane opens or closes. Different flows may overtake each other; the replay window (8 192 nonces) covers them all.
- **Paths.** The source address of a `LaneDatagram` or `LaneOpen` never starts a path validation or migration, and nothing is ever sent to it. Lanes therefore need a remote whose NAT or firewall admits other ports of the sender's address; otherwise they are never confirmed.
- **Compatibility.** The wire version does not change. A remote that predates lanes drops the unknown frame, never confirms, and gets everything on one flow.

### Queue measurement — `0x1A`–`0x1B` *(feature: `security`)*

```
QueueProbe : [sent: u64]                                    [0x1A]
QueueReply : [sent: u64] [arrived: u64] [received: u64]     [0x1B]
```

A sender built with `fair_queue(flow_of)` measures its busy sessions to keep the queue of a full link on its own side. `sent` is its clock in microseconds, echoed; `arrived` is the receiver's clock and `received` the payload bytes it has received in the session. The clocks are not related: only changes of `arrived - sent` mean something. The receiver needs no setting.

- **When.** Above 1 Mbit/s a session sends a probe every 100 ms, and every 20 ms while it is slowed down; none after 2 s below that rate.
- **Slowing down.** A one-way delay 5 ms above the shortest of the last 30 s is a queue. The session then sends at 80–92 % of what arrives until the queue is empty, and close to what the link takes from there on. A link that was full before the first probe is recognised by a round trip above the shortest one of the path.
- **Giving way.** When slowing down does not empty the queue, costs more than 40 % of what the session had, or loses datagrams all the same, someone else fills the link: the session sends as it comes for 2 s, doubling up to 30 s.
- **Waiting datagrams.** One queue per flow, served in turns; a flow below its share does not wait. A flow that waits more than 10 ms for 100 ms loses datagrams at growing frequency (CoDel), and none waits more than 100 ms.
- **Compatibility.** The wire version does not change. A remote that predates this drops the probe; after 2 s without an answer the session is left alone for 60 s.

### Relayed sessions *(feature: `security`)*

A client with a secure session to relay node R opens a session with key `T` through R (`connect_via(R, T)`): the Noise IK handshake (the initiator knows `T`) and all subsequent Secure frames of that session travel as `inner` bytes. Each end addresses the other as `PeerAddr::Relayed { relay: R, key }`; the handle stays the same for the whole session. Reliability, fragmentation, congestion control, keepalives, timeouts and peer events work as for direct peers. Pinned keys apply to relayed handshakes exactly as to direct ones. An `Unreachable` answer fails a pending handshake with `Error::Unreachable`, and ends an established session that has no direct path with `PeerEvent::Disconnected { reason: Unreachable }`.

**Accepted relays.** A client processes `ViaFrom` only from relays it accepted for inbound sessions (`accept_relayed_from`), or for sessions it opened through that relay itself (a pending or established handshake with that handle); everything else is dropped (`dropped_relay_unaccepted`). Relayed handshake initiations (msg1) are limited to 5/s per relayed peer (relay and key, which the relay vouches for) and, for peers without a session or handshake with us, to 20/s per relay in total, so one client flooding through a relay cannot starve the others' rekeys; each relay has its own budget of half-open handshakes (`max_peers / 4`, at least 8) separate from direct ones, and established sessions through one relay may take at most `max_peers / 2` slots (the least recently seen of them is evicted). Installing any session respects `max_peers` (LRU eviction).

**Hole punching.** Punching is only started for approved peers: keys pinned with `pin_remote_key`, or keys the application approved with `punch(peer)`. For those, both ends send `IntroRequest { peer }` to R after installing the session (again every 30 s while their traffic still goes through R; `punch` asks at once). R only answers when both requests are present within 10 s and its policy allows the pair: it sends each side `Intro { peer, addr }` with the public address it observes for the other. A client accepts an `Intro` only within 10 s of its own request for that peer (once per request), runs one punch campaign per peer at a time, and refuses unspecified, multicast and broadcast addresses, `0.0.0.0/8` and `240.0.0.0/4`, port 0, and private / link-local (loopback) addresses unless the relay's own address is private (loopback). An IPv4 address embedded in an IPv6 one (IPv4-mapped, IPv4-compatible, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`) is judged as that IPv4 address, and the deprecated site-local `fec0::/10` counts as private. Each side then sends up to 10 encrypted Pings, 100 ms apart, of the end-to-end session straight to `addr`.

**Named addresses.** The relay sees two clients behind one NAT at one public address and must not name private ones, so introductions do not find a LAN path. An application that knows the peer's addresses by other means passes them to `probe_paths(peer, candidates)`: up to 16 candidates (never the relay's own address, port 0 or an address no peer can have) each get up to 10 encrypted Pings of the session, 100 ms apart, without an introduction. The path moves by the same validation as below. One campaign runs per peer at a time, and none while the peer is on a direct path.

Once punched, *everything* of the session — data, NACKs, retransmits, tail-loss probes, keepalives, Pongs, SessionUnknown hints — goes over the direct path, so the session keeps working, loss recovery included, even if the relay disappears. Handshake messages (including re-handshakes) always go through the relay. A new session with the same handle (the peer restarted) starts on the relay again and reports `PathChanged { path: Relayed(R) }` before its `Reset`.

A socket holds at most one session per remote static key, direct or relayed (see *One session per remote key*): `connect_via` to a key the socket already holds a direct session with returns that session's direct handle, and a direct dial of a key held through a relay returns the relayed handle. Relayed sessions never take part in instance-id migration.

**Path validation.** An authenticated, fresh frame of a relayed session that carries the newest nonce so far and arrives directly from an address `X` other than R and other than the current direct path makes the receiver send `PathChallenge { token }` (random u64) inside the session straight to `X`. A challenge token stays valid for 5 s and is resent unchanged (at most every 250 ms while frames keep arriving from `X`), so paths with a round trip of several seconds still validate; each candidate address has its own challenge (at most 4 at a time), so frames from one address cannot overwrite another's, and a `PathResponse` never triggers a challenge itself. The peer answers every challenge with `PathResponse { token }` sent back to the address the challenge came from. Only an authenticated `PathResponse` with the outstanding token that arrives from `X` moves the path there (`PeerEvent::PathChanged { path: Direct(X) }`); from then on everything is sent directly, and `X` is exempt from the per-IP rate limit. A frame captured and re-sent from a spoofed address therefore costs one challenge to that address and moves nothing, and a path that only works in one direction is never used: the challenge or its answer would not get through. When nothing authenticated arrives on the direct path for 3/5 of `peer_timeout`, traffic goes back through R (`PathChanged { path: Relayed(R) }`) and a Ping is sent through R at once; the session is unaffected. With `punching(false)` no introduction is requested and directly-arriving frames of relayed sessions are dropped.

```
PathChallenge : [token: u64] [0x12]
PathResponse  : [token: u64] [0x13]
```

**Relay node.** A socket built with `relay_node(limits, policy)` keeps an index from static key to session and forwards `Via` frames as `ViaFrom` frames to the session of the named key. It never sends to an address a client supplies, so it cannot reflect traffic. Without a policy (`set_relay_policy(None)`) it relays nothing. Every frame a client sends is charged to packet+byte token buckets per client key, per source network (IPv4 address or IPv6 /64) and per prefix (IPv6 /48, IPv4 address) (defaults: 2 000/s burst 400 and 4 MB/s burst 1 MB; 4 000/s burst 800 and 8 MB/s burst 2 MB; 8 000/s burst 1 600 and 16 MB/s burst 4 MB). Only a frame the policy allows to a connected target is then charged to the whole node's budget (50 000/s burst 10 000 and 50 MB/s burst 10 MB); while that budget is below a quarter of its burst, a prefix that has used more than half of its own burst is turned away first, so one allocation cannot take the node. `Unreachable` answers are limited to 10/s (burst 20) per client key. Inner frames above `max_inner` (1 500 B) are dropped. Introduction requests are limited to 4/s (burst 16) per client key; pending ones are capped at 16 per client, 64 per network and 256 per IPv6 /48 (IPv4 address), a new one evicting that scope's own oldest; a repeated request only refreshes the pending one. At 4 096 in total, room is made in the heaviest prefix (the newcomer's own when it is at least as heavy as any other). Each step looks at one scope's requests only. At most 64 secure sessions are kept per IPv6 /64, 512 per IPv4 address (`max_sessions_per_ipv4`: carrier-grade NAT puts many users behind one address) and 256 per IPv6 /48 (`max_sessions_per_ip(per_network, per_prefix)`); a new one evicts that scope's least recently seen session. When the session table (`max_peers`) is full, room is made in the heaviest prefix, an IPv4 address weighing its sessions divided by 8 (a shared address is not one site): the newcomer's own prefix when it weighs at least as much as any other, otherwise one of the heaviest. Sessions are indexed by network and prefix, so making room looks at those scopes only. A flood from one allocation therefore displaces its own sessions first. Handshakes are budgeted as on any socket (see *Per-IP rate limiting*). The relay can always end a relayed session early (`Unreachable`, forged `SessionUnknown`), which is no more than it could do by dropping traffic.

**Several relay nodes.** Relay nodes whose clients are spread over them may hand frames to each other (`set_relay_uplink`); the link between them belongs to the application and is not part of this protocol, and nothing changes on the wire between a client and its relay. A `Via` frame the policy allows for a key without a session is offered to the uplink, after charging the client's budgets and the node's; when the uplink knows no relay for the key the client gets `Unreachable`. The other relay (`relay_deliver`) sends the inner frame as `ViaFrom { from }` to the session of the named key, charged to a budget of `from` at the per-key rate and to its own node budget (below a quarter of its burst, keys that used more than half of theirs are turned away first), or reports that it has no such session, in which case the first relay answers `Unreachable` within the client's budget of such answers. A frame another relay handed over never goes to the uplink. An `IntroRequest` for a key without a session is recorded and handed over with the address observed for the client; the other relay records it under the same caps and rate as its own clients' requests. Whichever relay holds both a request of its own client and the matching one from the other relay, within the 10 s window, sends its client `Intro` with the address the other relay observed: each side is told by its own relay, and only when both asked.

### Handshake — `0x09` *(feature: `security`)*

One message of a Noise key exchange: three for XX, two for IK.

```
[noise_message bytes] [cookie_mac: 16 B, only when step & 0x80] [step: u8] [version: u8] [0x09]
```

- `step`: 1 = XX msg1, 2 = XX msg2, 3 = XX msg3, 4 = IK initiation, 5 = IK response. Bit 7 set means a cookie MAC precedes it (first messages only, see *CookieReply*).
- `version`: the sender's `WIRE_VERSION`.

Message sizes for `Noise_XX_25519_ChaChaPoly_BLAKE2s`:

| Message | Direction | Noise size | Noise payload |
|---|---|---|---|
| msg1 | initiator → responder | 37 B | initiator hello (plaintext, part of the transcript) |
| msg2 | responder → initiator | 101 B | responder hello (encrypted) |
| msg3 | initiator → responder | 64 B | — |

A hello is `[index: u32 BE][capabilities: u8]`: the session index the sender wants on Secure frames addressed to it (never 0, unique among the sender's sessions and pending handshakes) and what it offers. Capability bit 0 means "AES-256-GCM in hardware" (x86 AES-NI + PCLMULQDQ, ARMv8 AES + PMULL, and not turned off with `aes_gcm(false)`); the other bits are reserved and ignored. Tampering with msg1's plaintext hello changes the handshake hash, so msg2 fails to decrypt.

With `Noise_IK_25519_ChaChaPoly_BLAKE2s` (used when the initiator knows the responder's static key):

| Message | Direction | Noise size | Noise payload |
|---|---|---|---|
| IK initiation (step 4) | initiator → responder | 145 B | initiation (encrypted) |
| IK response (step 5) | responder → initiator | 53 B | responder hello (encrypted) |

The IK initiation frame carries `[noise message][mac1: 16 B]`: `mac1 = HMAC-SHA256("zudp/5 mac1" ‖ responder static public key, noise message)` truncated to 16 bytes (WireGuard's `mac1`). A responder checks it before anything else, cookie included: an initiation without a valid `mac1` gets no answer and costs no Diffie-Hellman, so only a party that already holds the responder's key can make it do any work or learn it is there. Every handshake (XX and IK) uses the Noise prologue `"zudp" ‖ WIRE_VERSION`.

An initiation's payload is `[hello: 5 B][timestamp: u64 BE][rekeys: u32 BE]`. `timestamp` is nanoseconds since the Unix epoch, strictly increasing per initiator process. `rekeys` is the responder's session index of the session this handshake replaces, or 0 (see *Rekeying*).

After all three XX messages, or both IK messages, the handshake is complete. Both sides take the two transport keys of the Noise split (`initiator → responder`, `responder → initiator`) and use them with the negotiated cipher: **AES-256-GCM** when both hellos set bit 0, **ChaCha20-Poly1305** otherwise. All subsequent data frames are wrapped in `Secure` frames addressed with the other side's session index.

### Secure — `0x0A` *(feature: `security`)*

A Noise-encrypted data frame. The `ciphertext` is the output of the session's AEAD (AES-256-GCM or ChaCha20-Poly1305, see *Handshake*) applied to any plain inner frame — once the channel is established, all frame types except Handshake, SessionUnknown and Probe/Beacon/MtuProbe are wrapped in Secure.

```
[ciphertext bytes] [nonce: u64] [index: u32] [0x0A]
```

- `index`: the session index the **receiver** chose in the handshake. The receiver finds the session by index, not by source address, so a session keeps working after the sender's address changes (see *Network Migration*).

- `nonce`: per-peer send-side counter, strictly increasing per sender. Provided explicitly because UDP packets may arrive out of order. The 96-bit AEAD nonce is the Noise one for the cipher: 32 zero bits, then the counter (little endian for ChaCha20-Poly1305, big endian for AES-256-GCM). Each direction has its own key, the two halves of the Noise split, so a frame is exactly what a Noise transport would produce; the implementation seals and opens frames in place without a lock.
- The AEAD tag (16 B) is appended to the ciphertext by the cipher; it is not a separate field.
- The decrypting side validates the tag before delivering the plaintext.
- NACK retransmits re-encrypt the original plaintext with a **fresh nonce** to avoid nonce reuse. The old nonce must not be reused even if the ciphertext is identical.
- Each session keeps an anti-replay window (an RFC 6479 bitmap of 8 192 bits, one 64-bit word of it slack): an authenticated frame whose nonce was already accepted, or is more than 8 128 behind the newest, is dropped — at 1 Mpps a frame may still arrive 8 ms late. Only authenticated frames advance the window. The window is wide so legitimate reordering at high frame rates is never rejected. The highest authenticated nonce per session is tracked as well, so that only a **newer** frame can move a session to a new address or path; replaying an old datagram from elsewhere cannot redirect it.

### CookieReply — `0x14` *(feature: `security`)*

```
[echo: 16 B] [cookie: 16 B] [0x14]
```

Sent in plaintext instead of processing a first handshake message (step 1 or 4) while the responder is under load: more initiations per second arrived than `handshake_load_limit` (default 1 000, burst the same, across all sources) and this one carries no valid cookie MAC. `echo` is the first 16 bytes of the initiation's ephemeral key, so the initiator matches the reply to its handshake; `cookie` is `HMAC-SHA256(secret, source IP ‖ source port)` truncated to 16 bytes, under a random secret that rotates every 120 s (cookies of the previous secret are still accepted). Only an initiation whose Noise message holds at least an ephemeral key (32 B) gets one, so the reply is always smaller than the frame that asked for it and cannot amplify a spoofed flood; it costs the responder one HMAC and no state. An IK initiation must carry a valid `mac1` to get a cookie at all.

The initiator then resends the very same Noise message with `cookie_mac = HMAC-SHA256(cookie, noise message)` truncated to 16 bytes and bit 7 set on the step byte, at once and on every retransmit. An initiation with a valid cookie MAC is processed whatever the load (it still counts against the 20/s per source network budget). An attacker spoofing source addresses never sees the cookies, so it never gets past the cookie check; a real peer pays one extra round trip. Relayed initiations carry no cookie: the relayed handshake budget (20/s per relay) bounds them instead.

### SessionUnknown — `0x0D` *(feature: `security`)*

```
[index: u32] [0x0D]
```

Sent in plaintext in reply to a Secure frame whose `index` the receiver does not know (it restarted and lost the session), rate-limited to 5 per second per source network (IPv4 address or IPv6 /64; for sessions through a relay: per relayed peer, under an aggregate budget per relay since the relay chooses the keys). At most 4 096 budgets are tracked (see *Per-IP rate limiting* for what a full table does). An IK-only socket never sends it: it tells nobody without a session anything, so an initiator whose IK-only responder restarted notices by its peer timeout. The initiator of the session named by `index` starts a new handshake in the background (at most once per handshake timeout), with the pattern it opened the session with: Noise IK to the same static key for a session it opened with IK (`connect_with_key`, `connect_via`), so a responder that only accepts IK is reached again, and XX otherwise; the old session stays in place until the new one replaces it, so a forged SessionUnknown can cost a handshake but cannot tear a session down. Responders ignore it.

### MtuProbe — `0x0B`

Path-MTU discovery probe.  The frame is padded with zero bytes so the total datagram is exactly the size being probed.  The receiver responds with MtuAck (`0x0C`) — a tiny 3-byte frame that always gets through regardless of path MTU.

```
[zeros: padding bytes] [probe_id: u16] [0x0B]
```

Total wire size: `padding + 3` bytes.

- `probe_id`: random 16-bit value, unique among the probes outstanding to that peer; the matching MtuAck carries the same value back.
- `padding`: chosen by the binary-search probe algorithm so the datagram tests a specific MTU size.
- All non-probe fields are zero to avoid probe frames being confused with real data if misdelivered.

### MtuAck — `0x0C`

Path-MTU discovery acknowledgement.  Always exactly 3 bytes.

```
[probe_id: u16] [0x0C]
```

- `probe_id`: mirrors the value from the corresponding MtuProbe.
- Receivers respond to MtuProbe with MtuAck at most 10 times per second per source network (IPv4 address or IPv6 /64), whoever the source is, so a forged source gets no stream of them. The MtuAck is wrapped in Secure when the receiver has a session with the source and plaintext otherwise. A socket with a keypair only accepts MtuAck inside a Secure frame, so nobody off path can confirm a probe; an IK-only socket answers MtuProbe only from sources with a session.

### Probe — `0x07` *(feature: `discovery`)*

LAN discovery probe. Sent to the broadcast address `255.255.255.255` on the discovery port, and by default also to `127.0.0.1` and to the directed broadcast address of every IPv4 interface; applications can add unicast or broadcast targets. The frame is the same whatever the destination. Any node that is advertising the same `app_id` and `proto_ver` must reply with a Beacon.

```
[app_id: u64] [proto_ver: u16] [0x07]
```

- `app_id`: FNV-1a 64-bit hash of the application name string.
- `proto_ver`: discovery protocol version (currently `1`).

### Beacon — `0x08` *(feature: `discovery`)*

LAN discovery reply. Sent as a unicast response to a Probe, back to the probe's source address.

```
[meta bytes] [instance: u64] [data_port: u16] [proto_ver: u16] [app_id: u64] [0x08]
```

- `data_port`: the ZUDP data port the advertising node is listening on.
- `instance`: random per `Discovery::advertise` call; a new value from the same address means the advertiser restarted.
- `meta`: application-defined metadata encoded with the active codec (may be 0 bytes).
- `app_id` and `proto_ver`: must match the incoming Probe for the beacon to be accepted by the scanner.

---

## Reliability

### Sequence space

Each (peer, stream_id) pair has an independent send-side sequence counter, starting at 1. Stream and Fragment frames on the same stream share that stream's counter. A frame with `stream_id = 0` is the default stream; higher values are additional independent streams.

The sequence number 0 is never allocated on any stream.

### Multiple streams

Up to 65 535 independent reliable streams are supported per peer pair (stream IDs 0–65 534). Each stream has its own:

- Send-side sequence counter
- Send buffer (`BTreeMap<seq, (plain_frame, sent_at)>`)
- Receive reorder buffer + `expected_seq`
- FragAssembler for large message reassembly

**No head-of-line blocking**: packet loss on stream 1 does not affect delivery on stream 0. NACKs carry the `stream_id` so retransmission is targeted to the correct stream's send buffer.

### Send buffer and flow control

The sender keeps every reliable frame of a (peer, stream) until an `Ack` covers it: the **plain** (pre-encryption) frame, so a retransmission is sealed again under a fresh nonce. A frame is recorded before it is first sent, so one whose first transmission fails (an I/O error, a key that just expired) is still delivered by retransmission and never leaves a hole in the sequence space.

At most `min(sent_buffer, window)` frames (`sent_buffer` default 1 024; `window` from the receiver's last Ack, 1 024 before the first) are unacknowledged per stream. A sender with no room waits: `send`, `send_many`, `send_stream` and friends are **backpressured** and return once the receiver made room (they fail with `Error::NoSession` if the session ends meanwhile). A batch send hands what it has sealed to the kernel before it waits, so the frames the receiver must acknowledge are on their way.

### Receive reorder buffer

The receiver keeps a `BTreeMap<seq, Inbound>` per (peer, stream), an `expected_seq` counter (starts at 1; the next frame handed to the application) and the first sequence number not received yet (`next` in its Acks):

- Frame at `seq == expected_seq`: deliver immediately, then drain consecutive buffered entries.
- Frame at `seq > expected_seq`: buffer it; when it lies past every frame received so far, NACK the new gap (at most 128 seqs).
- Frame at `seq ≥ expected_seq + window` (window = `max(sent_buffer, 1024)`): dropped, so a forged sequence number cannot make the receiver track an unbounded gap.
- In-order payloads are handed to the application only when the inbound channel has room; otherwise they stay buffered and delivery resumes as soon as the application reads again (no reliable data is dropped for backpressure). The advertised window shrinks meanwhile, which holds the sender back.
- Until a plain-mode peer's instance id is known, only the next in-order frame is accepted, so frames from a previous incarnation of the remote are neither buffered nor NACKed.
- After a gap stays unresolved for `sent_prune_age`, only the missing seqs are skipped; frames buffered after the hole are still delivered.
- Frame at `seq < expected_seq`, or already buffered: duplicate — discarded (it prompts an Ack, and a Nack while frames are missing).

### Retransmission timer

A gap is only detected when a later frame arrives, so losing the last frames of a burst, and every Nack, would otherwise stall the stream. While a stream has unacknowledged frames, a probe timeout (`2 × srtt`, clamped to 10 ms–1 s; 100 ms before the first RTT sample; `srtt` is the longer of the Ping/Pong estimate and one the sender keeps from Acks: the time from sending the newest frame an Ack covers to the Ack, taken only when none of the frames it covers was sent twice, since Pings only measure an idle session) without any acknowledgement resends the oldest and the newest unacknowledged frame, the timeout doubling up to 1 s until an Ack makes progress. The oldest fills the hole a lost frame left; the newest makes the receiver acknowledge and NACK what is still missing. The side that did not open a session pings at once when it is installed, so both ends time recovery by a measured RTT.

### Limits

| Constant | Value |
|---|---|
| `MAX_NACK_SEQS` | 128 sequence numbers per Nack frame |
| `MAX_FRAGMENTS` | 65 535 fragments per message (`u16::MAX`) |
| `MAX_FRAG_RECV` | 1 024 — `frag_total` values above this are rejected (fragment bomb mitigation) |
| `MAX_CONCURRENT_ASSEMBLIES` | 64 — max concurrent incomplete fragment assemblies per (peer, stream) |
| `MAX_ASSEMBLIES_PER_PEER` | 256 — incomplete fragment assemblies per peer over all its streams |
| `max_recv_streams` | 1 024 (configurable) — streams one peer may have receive state for; frames on further streams are dropped |
| `recv_buffer` | 16 MiB (configurable) — memory held for what one peer sent (out of order, waiting for the application, incomplete messages). Each buffered frame is charged its payload plus 64 B (a fragment 256 B, enough for the assembly it may open), so frames without payload are not free; a reliable frame beyond it is dropped and recovered by retransmission, except the frame its stream delivers next, which evicts frames buffered behind it (newest first; they are NACKed again), so frames waiting for a hole can never keep the hole's retransmission out |
| `recv_buffer_total` | 256 MiB (configurable) — the same, for all peers of the socket together |
| `sent_buffer` | 1 024 (configurable) — unacknowledged frames per stream; senders wait for room (see *Send buffer and flow control*) |
| `MAX_RETRANSMIT_TASKS` | 32 — concurrent NACK retransmit tasks; a Nack arriving while all are busy is left for its repeat, its frames not marked as resent |
| `INBOUND_CAP` | 1 024 — bounded inbound channel slots (about 1 ms at 10 Gbit/s); reliable frames wait in the reorder buffer when full, unreliable datagrams are dropped |
| Default MTU | 1 400 B |
| Default `sent_prune_age` | 10 s |
| Default `keepalive_interval` | 5 s |
| Default `max_peers` | 1 024 |
| Default `max_pps_per_ip` | 1 000 (burst: 200); handshakes have separate budgets (see *Per-IP rate limiting*); Secure frames and established peers are exempt |
| Default `handshake_timeout` | 5 s |
| Default `peer_timeout` | 3 × `keepalive_interval` |
| Default `dead_path_after` | off |
| Socket send/recv buffer | 4 MiB each |
| Recv read buffer | 64 KiB (max UDP datagram) |

---

## Fragmentation

A message larger than the configured MTU is split into `ceil(len / mtu)` chunks before sending. Each chunk becomes a Fragment frame that occupies one sequence number in the reliable stream.

Chunks are zero-copy slices (`Bytes::slice`) of the original buffer — no data is copied at the split boundary.

Reassembly completes when all `frag_total` fragments for a given `msg_id` have been delivered in sequence order. The output buffer is pre-sized to `sum(chunk.len())` to avoid reallocation during concatenation.

---

## Discovery *(feature: `discovery`)*

### AppId

The application identity is a 64-bit FNV-1a hash of a human-readable name string. Two nodes using the same name string will produce the same `AppId` and discover each other. The hash is computed inline (no external dependency) and is **not** cryptographically secure.

```
FNV-1a 64-bit:
  offset_basis = 14695981039346656037
  prime        = 1099511628211
  for each byte b: hash = (hash XOR b) * prime
```

### Protocol version

The discovery protocol version (`proto_ver`) is a separate `u16` field in both Probe and Beacon frames, currently `2` (version 2 added `instance` to Beacon). Nodes with mismatched `proto_ver` ignore each other's frames.

### Scan events

`ScanStream::next_event()` reports `DiscoveryEvent::Found` the first time a data address answers, `Updated` when its metadata or `instance` changes, and `Lost` once it has not answered for `peer_ttl` (default 3 × `probe_interval`); a lost peer that answers again is `Found` again. `ScanStream::next()` returns the peers of `Found` and `Updated`. Malformed or foreign datagrams are skipped by scanners and advertisers alike; the advertise task never exits on its own.

### Probe flow

1. Scanner binds a UDP socket on the discovery port (default `7701`) with `SO_BROADCAST` and `SO_REUSEPORT`.
2. Scanner sends a Probe to every target on `discovery_port`: `255.255.255.255`, `127.0.0.1` (advertisers on the same host, even where the OS blocks LAN broadcast), the directed broadcast of each IPv4 interface (when the route for `255.255.255.255` points elsewhere, e.g. a VPN), and any extra targets the application configured (unicast hosts on networks that drop broadcast).
3. Every advertising node listening on the same port receives a probe. A target that cannot be sent to is reported once as `ProbeFailed` and does not stop the scan.
4. Each advertiser validates `app_id` and `proto_ver`; if both match, and the probe comes from a loopback, private (RFC 1918, IPv6 ULA) or link-local address (any address with `answer_public_sources(true)`), it sends a unicast Beacon back to the probe's source address, at most `BEACONS_PER_SEC` (10) per second per source address. A beacon is larger than a probe, so an advertiser reachable from the internet would otherwise reflect traffic at forged sources.
5. The scanner receives the Beacon, decodes the meta, and records the peer, deduped by `data_addr` and by `instance`: one advertiser answering several targets from different source addresses is one peer. A beacon whose meta does not decode, or exceeds 4 KiB, records nothing; a scanner takes at most 50 beacons per second per source IP, keeps at most 16 data addresses per source IP and 1 024 peers in all, and copies what it keeps out of its receive buffer.
6. The scanner re-probes at `probe_interval` (default 5 s) to catch peers that join later.

### Advertise task

The advertiser runs a background task that loops on `recv_from`. For each received Probe matching its `app_id` and `proto_ver`, it encodes the current metadata snapshot (under a read lock) and sends a Beacon. The metadata can be hot-swapped at any time via `AdvertiseHandle::set_meta` — the next Beacon will carry the new value.

Dropping the `AdvertiseHandle` aborts the task immediately.

### Socket isolation

Each `Discovery::advertise`, `scan_stream`, and `scan_once` call binds its own socket. Because `SO_REUSEPORT` is set, multiple sockets on the same machine can coexist on the same discovery port without interfering.

---

## Security *(feature: `security`)*

### Noise pattern

`Noise_XX_25519_ChaChaPoly_BLAKE2s` — mutual authentication, X25519 DH, ChaCha20-Poly1305 AEAD, BLAKE2s hash (WireGuard uses the same primitives with the IK pattern). The transport keys of the split are then used with the negotiated cipher, AES-256-GCM or ChaCha20-Poly1305 (see *Handshake*).

- XX means both endpoints exchange their static public keys and authenticate each other.
- No pre-shared knowledge required — no certificate authorities, no PSK.
- After the 3-message handshake both sides derive independent send/recv symmetric keys.

`Noise_IK_25519_ChaChaPoly_BLAKE2s` — the WireGuard pattern — when the initiator already knows the responder's static key: `connect_with_key(addr, key)`, sessions through a relay (`connect_via` names the target by its key) and every rekey. One round trip instead of one and a half; the first message is already encrypted to the responder and authenticates the initiator. A peer that does not hold the key cannot read it and never answers, so a wrong key ends in `HandshakeTimeout` rather than `KeyMismatch`.

IK's first message can be replayed (it does not depend on anything the responder sent), so the responder keeps, per initiator static key, the newest initiation timestamp with that initiation and its response (at most `2 × max_peers` keys; a full table forgets the record made longest ago, never by timestamp, which the initiator chooses). The live session an initiation opened keeps its timestamp too, so a record the table forgot still stops a replay against that session. A byte-identical copy of the newest initiation gets the cached response again (its response was lost); anything not newer is ignored. Timestamps in the future are accepted: only the key holder can choose one, and rejecting them would lock out devices with a wrong clock. The price, as with WireGuard: a device whose clock ran ahead and was then set back is not accepted again until its clock passes the timestamp the responder holds, or the responder forgets it (its table is full of newer records, or the live session ended).

**Unconfirmed IK sessions.** One IK initiation proves its sender holds a key, not that it receives at the address it came from. So the session an IK initiation opens toward a responder (direct, not through a relay) is unconfirmed: it opens Secure frames, but it is not a peer, takes no slot of the peer table, evicts nobody and replaces no live session at that address until a frame sealed under its keys arrives, which needs the response sent to that address. Then it becomes the peer at that address (`PeerEvent::Connected`, or `Reset` over a previous session). The initiator sends an encrypted Ping right after the response, so this takes one round trip. Unconfirmed sessions are kept for up to `peer_timeout`, at most 32 per source network and `max_peers` in total, the oldest going first. A replayed or forged-source initiation therefore never opens or resets a session. A rekey of a live session (same key) is not affected.

### One session per remote key

A socket holds at most one established session per remote static key, whether it runs directly, through a relay or over a punched path. Several handshakes with one key can still complete: the application dials a multi-homed peer at several addresses at once, both ends dial each other at once, or a peer restarts and dials back from a new address. These rules keep one, the same one on both ends, and send nothing under the keys of the others:

A responder bound to the wildcard address answers from the source its routing picks, on a multi-homed host often not the address dialed. An IK reply from an address with no dial it decrypts against is therefore tried against up to 16 direct IK dials of the same port, within the budget of initiations; the one it decrypts against completes, and the session's handle names the address the reply came from.

1. **Dialing a key the socket holds.** `connect_with_key` and `connect_via` return the session the socket already holds with the key, wherever it runs. While a session the remote opened with that key waits for its first frame (an unconfirmed IK session), they wait for it, up to `handshake_timeout`, instead of opening another; when none arrives they dial.
2. **Simultaneous open.** An IK initiation from key `K` that arrives while we dial `K` fresh (not a rekey), at any address: the larger static key keeps dialing and ignores it; the smaller one answers it and ends every one of its own dials of `K` (see *Handshake flow*). Both ends compare the same two keys, so they agree however many addresses each dials.
3. **Our dial finishes second.** A handshake we initiated that completes while another session with the same key exists is dropped: no IK Ping and no XX msg3 is sent under it, so the remote never confirms it (an IK responder holds it unconfirmed until it expires; an XX responder never gets msg3). Its caller gets the existing session.
4. **One finished dial settles them all.** Installing a session with `K` ends every fresh dial of `K` still in progress, at any address, and hands all their callers that session; their late answers find no handshake and are ignored. So dials of one key at 8 addresses return one handle, the one whose answer came first, and data sent on it the moment they return is never sealed for a session that is then dropped.
5. **The remote's session takes over.** A session the remote opened with `K` (it confirms an IK session with its first frame, sends XX msg3, or opens one through a relay) is the remote's choice: it never does that while it keeps another session with us. It replaces the session we hold with `K` at another handle: that one ends with `Close` reason 3 (*replaced*), its state is dropped and `Disconnected { reason: Replaced }` is reported for its handle, then the new session is announced (`Connected`, or `Reset` when its handle held a session). A `ZudpConn` following the old session moves to the new handle. This is how a peer that restarted and dials back from a new address recovers at once instead of waiting for the old session to time out.
6. **Except when it is stale.** When the session we hold with `K` is one we initiated and was installed after the remote's handshake reached us, we dialed because the remote's session did not arrive in time (rule 1) and our dial finished first: the remote's session is stale. It is not installed, and the remote is sent `Close` reason 3 under its keys, so it keeps ours.

A session the remote opens can only end ours with an authenticated handshake from `K` itself: the replaced session belonged to `K`, nobody else can replace it. `revoke_key` ends the one session with the key and fails every dial of it and every wait for it; `remove_peer` ends the session and its handshakes, dials of the key at other addresses, waits for it and IK sessions it opened that are still unconfirmed, so nothing reopens it. Rekeys keep their session and are not affected by any of this.

### IK-only responders

A socket built with `handshake_mode(HandshakeMode::IkOnly)` ignores every XX first message (step 1), direct or relayed: no msg2, no `CookieReply`, no half-open state; it only counts it (`EngineStats::dropped_xx_initiations`). This is local policy, nothing on the wire changes, and peers need no option to talk to such a socket.

With XX a responder answers anyone's msg1 with msg2, which carries its static key encrypted only under an ephemeral DH with the sender, so any scanner learns the node's identity key, and the responder holds state until msg3 (the first message that authenticates the initiator). An IK initiation is encrypted to the responder's static key and authenticates the initiator, so only a party that already holds the responder's key can produce one that decrypts; anything else gets no answer at all, as with WireGuard. Pinned keys are checked on the initiation before any reply, as for every IK responder, and replayed initiations open nothing (see above).

Peers reach an IK-only socket with `connect_with_key`, through a relay with `connect_via` (relayed sessions always use IK), and rekeys are IK anyway. An IK-only socket does not start XX either: `connect` without a key fails at once with `Error::KeyRequired`. Beyond handshakes it stays silent to anyone without a session: no `SessionUnknown`, no `MtuAck`, and (through `mac1`) no `CookieReply`.

### Rekeying

Session keys rotate like WireGuard's. The side that initiated a key starts an IK handshake when the key is `rekey_after` old (default 120 s) or has sealed 2^60 frames; the other side starts one when the key is `rekey_after + (lifetime − rekey_after) / 3` old, in case the initiator could not. A key is never used for sealing or opening once it is `1.5 × rekey_after` old (180 s by default), nor past 2^64 − 2^13 − 1 frames. A failed rekey is retried after `min(handshake_timeout, that third)`.

A rekey replaces only the keys: streams, sequence numbers, buffers, congestion state and path stay, and no event is emitted. Nothing is lost while keys change:

- The initiator sends with the new key as soon as the response arrives (the responder already holds it) and at once sends an encrypted Ping under it; it keeps opening frames under the old key.
- The responder stages the new key and keeps sending with the old one until a frame authenticated under the new key arrives; then the new key becomes current and the old one stays as the previous key.
- Each peer holds at most three keys — current, previous and staged — all indexed for receiving; previous and staged keys are dropped when they expire, or when the next rotation replaces them.

The `rekeys` field of the IK initiation names the session being replaced; the responder only treats the handshake as a rekey when that session exists, is live and belongs to the same authenticated static key — otherwise it is a fresh session (state reset, `PeerEvent::Reset`). A rekey initiation from a new source address of a direct peer is accepted (NAT rebinding); the session moves when its frames do.

### Handshake flow

```
Initiator                              Responder
  │                                       │
  │──── Handshake(msg1) ─────────────────▶│  write_message(&[], buf)
  │                                       │  read_message(msg1)
  │                                       │  write_message(&[], buf)
  │◀─── Handshake(msg2) ─────────────────│
  │                                       │
  │  read_message(msg2)                   │
  │  write_message(&[], buf)              │
  │──── Handshake(msg3) ─────────────────▶│
  │                                       │  read_message(msg3)
  │  into_stateless_transport_mode()      │  into_stateless_transport_mode()
  │──── Secure(nonce, cipher) ───────────▶│  (all data henceforth encrypted)
```

The initiator is always the node that called `Zudp::connect()`. The responder is the node that called `Zudp::listen()`. The engine drives the handshake automatically.

`Zudp::connect()` **returns only after the handshake completed and one authenticated round trip succeeded** (an encrypted Ping answered by an encrypted Pong), so both ends hold the session. Loss is recovered by retransmission with back-off from 200 ms to 1 s, until `handshake_timeout` (default 5 s) expires with `Error::HandshakeTimeout`:

- msg1 lost: the initiator resends msg1.
- msg2 lost: the initiator resends msg1; a responder that sees a byte-identical msg1 resends its cached msg2.
- msg3 lost: the initiator resends msg3 together with the confirming Ping until the responder answers.
- A msg1 that does not match a half-open state of the responder gets a half-open state of its own (the remote restarted mid-handshake, or someone forged it); up to 4 are kept per address, the oldest making room, and msg3 completes whichever one it belongs to. Nothing unauthenticated displaces another handshake. Direct half-open states are capped at `max_peers` in total and 16 per source network (IPv4 address or IPv6 /64); an XX first message from a network holding its 16 needs a cookie, and with one it takes the place of that network's oldest half-open state, so nobody can lock a network out by filling its slots (spoofing its address or sharing it); a full table drops states past `handshake_timeout` at once rather than at the next background tick, and once half of it is taken, XX first messages need a cookie. Half-open states expire after `handshake_timeout`.
- A reply (msg2 or IK response) that does not decrypt is ignored; the initiator's state is unchanged, so a forged one costs nothing.
- If both sides initiate at once at the same address, the one whose first-message ephemeral key is larger stays initiator. The loser answers the winner's first message but keeps its own dial: only a session authenticated with the key it dialed (IK) or with a key it admits (XX) settles that dial, and `connect_with_key` returns only once a session with exactly the requested key exists.
- An IK initiation that arrives while we dial its sender's key (at any address, direct or through a relay) is a simultaneous open of that key: the side with the larger static key ignores it and keeps dialing, the other answers it and ends all its dials of that key, whose callers get the session the remote opens (see *One session per remote key*).
- IK initiation lost: resent unchanged; IK response lost: the initiator resends the same initiation and the responder resends its cached response. An IK `connect_with_key()` returns as soon as the response arrives — the response proves the responder holds the session — after sending an encrypted Ping under the new keys.

On a socket with a keypair, plaintext Datagram, Stream, Fragment, Nack, Ping, Pong and relay frames are dropped (counted in `EngineStats::dropped_unauthenticated`), and sending to a peer without a session fails with `Error::NoSession` instead of falling back to plaintext.

### Encrypted send path

1. Encode the inner frame (Stream / Fragment) as usual; a Datagram is encoded straight into the buffer it is sent from, with room for the seal.
2. Store the **plain** encoded frame in the send buffer (for NACK retransmits).
3. Seal it in place with the peer's current key under the next counter and append tag, counter, the remote's index and the type byte.
4. Send it.

### Encrypted receive path

1. Receive `Frame::Secure { nonce, index, ciphertext }`.
2. Find the key by `index` (current, previous or staged key of some peer).
3. Open it in place; reject if the tag fails, then check the anti-replay window and reject if the nonce was already seen or is too old.
4. A staged key that opened a frame becomes the current one.
5. Decode the inner frame and dispatch normally (through the reliability layer).

### What is and is not encrypted

| Frame | Encrypted when channel is open |
|---|---|
| Stream | yes |
| Fragment | yes |
| Ping / Pong | yes — keepalives carry a session ID; encrypting them prevents replay-based migration attacks |
| Nack | yes — sequence numbers reveal delivery timing; encrypting prevents traffic analysis |
| MtuAck | yes |
| Datagram (unreliable) | yes (since wire version 2) |
| Handshake | no (by definition, sent before the channel exists) |
| Probe / Beacon / MtuProbe / SessionUnknown | no (discovery and path probing are always plaintext) |
| Via / ViaFrom / Unreachable / IntroRequest / Intro | always — never valid in plaintext |
| PathChallenge / PathResponse / Close | always — never valid in plaintext |

### Nonce exhaustion

The send nonce is a monotonically increasing `u64` starting from 0. A key is never used for nonces at or past 2^64 − 2^13 − 1 (WireGuard's `REJECT_AFTER_MESSAGES`): the sender drops the frame instead of sealing it and the receiver rejects such a nonce, so a counter can never wrap and reuse a nonce. At a million messages per second that limit is ~585 000 years away.

### Remote key pinning and the key allowlist *(feature: `security`)*

An endpoint may pin one or more expected X25519 static public keys (`pin_remote_key` is repeatable; any pinned key is accepted, and the pins cover direct and relayed handshakes alike). If provided, the key is checked as soon as the remote's static key becomes available — XX: after reading msg2 on the initiator side and msg3 on the responder side; IK: before sending the initiation on the initiator side (a key outside the pins fails at once with `KeyMismatch`) and after reading it on the responder side. A mismatch aborts the handshake; no error frame is sent. The initiator learns the responder's key from msg2, so `connect()` fails immediately with `Error::KeyMismatch`. A responder that pins a key drops the handshake silently, and the initiator times out.

Pins are the initial contents of the socket's key allowlist. Its policy is chosen when the socket is built and never changes: `KeyPolicy::AcceptAny` (the default, opportunistic encryption) or `KeyPolicy::AllowList` (set by `key_policy`, or implied by pinning a key), which may start empty. At runtime the application allows a key (`allow_key`), revokes one (`revoke_key`), replaces the whole list in one step (`set_allowed_keys`) or reads it (`allowed_keys`); on an accept-any socket these fail with `Error::NoAllowlist`, so allowing a first key never silently restricts it. A key added at runtime is accepted from the next handshake on, at the same checkpoints as pins.

Revoking a key, or replacing the list without it, ends every session authenticated with it at once — direct, relayed, or relayed on a punched path: the peer is sent `Close` with reason *removed*, the state is dropped and `Disconnected { reason: Removed }` is emitted. Handshakes in progress with that key fail (`KeyMismatch` for a waiting `connect`). The list is updated before sessions are searched, and a handshake re-checks its key when its session is installed, so a handshake that completes during the revocation is torn down the same way instead of surviving it. Keys in the list are also the peers approved for hole punching, as pins were.

This is local policy: nothing on the wire changes, and peers need no option. The check runs once per handshake message that reveals a key, under a read lock held for one set lookup; Secure frames never consult it.

---

## Access control and hardening

These limits are enforced by the engine on the receiving path and require no coordination with the remote peer.

### Per-IP rate limiting

A token-bucket rate limiter is maintained per source IP address for traffic nobody has vouched for. Tokens refill at `max_pps` per second up to `burst` (default: `max_pps / 5`, minimum 1). Each accepted packet consumes one token; packets that arrive when the bucket is empty are silently dropped. The rate limiter is applied before frame parsing (it only looks at the type byte) — malformed or oversized packets are still subject to the limit.

- Default: `max_pps = 1 000`, `burst = 200`.
- `Secure` frames are never budgeted: they authenticate themselves, a frame for an unknown index costs two map lookups (installed sessions, then the indexes held by handshakes in progress) and earns at most a rate-limited `SessionUnknown`, and throttling them would cap established tunnels.
- Nothing from an established peer is budgeted either: a source with a Noise session, a punched direct path, or (on a socket without security) a peer whose Ping, and with it its engine instance id, was seen.
- Handshake frames are charged only once they decode and pass the checks that cost nothing (an IK initiation's `mac1`), so junk that merely ends in the handshake type byte costs no budget. While handshake frames arrive within the load budget (twice `handshake_load_limit` per second across all sources) none is charged per source, as with WireGuard: a spoofer that knows a session's address cannot starve its rekeys. Above it (under load), each source network (IPv4 address or IPv6 /64) gets 20 handshake frames per second, so a data flood cannot starve a reconnect and address rotation inside one allocation buys nothing.
- Above `handshake_load_limit` initiations per second in total, or while half-open XX states fill half of what direct handshakes may hold or all that the source network may hold, an initiation (an XX first message in the latter cases) must carry a cookie MAC proving its source address before any key exchange happens (see *CookieReply*), so floods from spoofed addresses across many networks cost one HMAC each.
- `max_pps = 0` disables both.
- Idle buckets (no traffic for 60 s) are pruned to bound memory. Each limiter tracks at most 65 536 sources: a full table first forgets buckets that have refilled completely (at most every 100 ms), and while it is still full, sources it cannot track share one bucket. Memory and work per packet stay bounded whatever the sources.
- Under load, the address of an installed secure session gets a handshake budget of its own (20/s) instead of its network's, so rekeys of thousands of sessions behind one NAT address never starve.

### Peer table cap

The engine tracks at most `max_peers` distinct remote addresses in its peer table. When a packet arrives from an unknown address and the table is at capacity, the **least-recently-seen** peer is evicted (LRU by `last_seen` timestamp) to make room, and the new peer is inserted normally. The `dropped_peer_cap` counter is incremented each time an eviction occurs; it is accessible via `EngineStats`.

This bounds memory usage at any load while preserving service to genuinely active peers — idle peers are displaced before active ones. A full table compares a sample of 64 consecutive peers from a random point of the table (whose order is its keys' hash order), instead of comparing all of them. Only installed sessions are in the table: an unconfirmed IK session (see *Security*) cannot push anyone out.

- Default: `max_peers = 1 024`.

### Relay abuse protection

See *Relayed sessions → Relay node*: packet and byte token buckets per client key, per source network and in total, a maximum inner frame size, caps on pending introductions per client, network and /48 that evict within the offender's own scope, session caps per network and per /48 with heaviest-prefix eviction when the table is full, handshakes rate-limited per network, and a mandatory policy (default-deny). A denied and an offline target get the same `Unreachable` answer; only clients the policy lets through can learn whether a target is connected. Introductions are only given out when both sides asked for each other, so no client can look up another's address.

---

## Congestion Control

ZUDP uses a BBR-lite congestion controller per peer.  It is RTT-based (not loss-based), so it responds to queue build-up before packet loss occurs — important for gaming where a single NACK stall is already harmful.

### RTT estimation

RTT samples come from Ping/Pong echo timestamps (`echo` is a Unix timestamp in **microseconds**).  Each Pong yields:

```
rtt_us = now_us − echo
```

The smoothed RTT (`srtt`) is an EWMA with α = 1/8:

```
srtt = 7/8 × srtt + 1/8 × rtt_sample
```

The minimum RTT (`min_rtt`) is the smallest sample observed within a rolling 10-second window.  When the window expires it resets to the current sample.

### Pacing rate

An estimated pacing rate (bytes/second) is maintained per peer:

- Initial value: 1 MB/s.
- On each RTT sample, compute `inflation = srtt / min_rtt`.
  - `inflation > 1.25` → queue bloat detected → `pacing_rate × 0.75` (multiplicative decrease, floor 10 KB/s).
  - `inflation ≤ 1.25` → path clear → `pacing_rate × 1.05` (additive increase, ceiling 100 MB/s).

### Token bucket

A per-peer token bucket controls the effective send rate.  Tokens refill at `pacing_rate` bytes/second; sending `N` bytes deducts `N` tokens.  The bucket caps at `65 535` bytes (burst allowance), which is enough to send a typical game state sync without any delay.

When the bucket is overdrawn, `consume(bytes)` returns a suggested sleep duration:

```
sleep = min(−tokens / pacing_rate, 10 ms)
```

The 10 ms cap ensures congestion never completely stalls a retransmit.

### Send-path policy

| Send type | Token tracking | Pacing delay |
|---|---|---|
| New reliable send (`send`, `send_stream`) | yes | **never** — gaming latency budget |
| Fragmented send (`send` > MTU) | yes | **never** — burst allowance covers typical sizes |
| NACK retransmit | yes | never — the flow-control window bounds what is in flight, and a retransmission held behind the debt new sends ran up would stall the stream |
| Retransmission timer probe | yes | never |
| Unreliable datagram | no | never |

Retransmissions are sent from a spawned task so the engine receive loop is never stalled.

### Exposed metrics

Implementations should expose per-peer congestion state for application use:

- `srtt(): Option<Duration>` — smoothed RTT; `None` until first Pong.
- `congestion_factor(): Option<f64>` — `srtt / min_rtt`; values near 1.0 mean path is clear.

---

## Network Migration

When a node changes network (Wi-Fi → mobile, DHCP renew, VPN toggle, NAT rebinding), the far end sees its datagrams arrive from a new address.  ZUDP keeps the session: with security by the session index in every Secure frame, without security by the engine instance id in Ping/Pong frames.  Either way the far end emits `PeerEvent::Migrated { from, to }`.

### Secure sessions (roaming)

A Secure frame is matched to its session by `index`, from any address, and delivered if it authenticates.  When it carries a nonce newer than any before and comes from an address other than the session's, the receiver sends a `PathChallenge { token }` (random u64, valid 5 s, resent at most every 250 ms, at most 4 candidate addresses at once) inside the session to that address, and keeps sending everything else to the old one.  The session moves (peer table, receive state, MTU re-probe, `PeerEvent::Migrated`) only once an authenticated `PathResponse` with that token comes back from that address.  A frame proves its sender holds the keys, not that it lives where the datagram claims: without this, anyone holding or replaying a session could aim the other side's traffic at any host.  Until the move, frames from the new address are delivered under the session's old address, and nothing but the challenge, smaller than the frame that triggered it, goes to the new address.  A peer answers every `PathChallenge` with a `PathResponse` sent back to the address the challenge came from.

### Instance ids (plain mode)

Each engine picks a random 64-bit instance id at start.  It is:

- Included in every outbound Ping and Pong.
- Stored per peer by the receiver and indexed in `sessions: HashMap<u64, PeerState>`.
- Used to detect a restarted remote: a new id from a known address resets that peer.

### Receive errors

Errors about a single remote (ICMP port unreachable surfacing as `ConnectionReset` / `ConnectionRefused`, unreachable networks, interruptions) are ignored; on Windows `SIO_UDP_CONNRESET` is switched off so they do not occur.  Other errors are retried with back-off.  Only a socket bound to an ephemeral port is replaced after 10 consecutive hard errors; a socket bound to a requested port is never moved to another port.

### Exclusive ports

Data sockets are bound without `SO_REUSEPORT` / `SO_REUSEADDR` (and with `SO_EXCLUSIVEADDRUSE` on Windows).  A second socket on the same port fails to bind instead of silently receiving part of the traffic, and background tasks hold only weak references so the port is released as soon as the last handle is dropped.

### Server-side migration detection

When a Ping arrives from an **unknown source address** `new_addr`:

1. Engine looks up `sessions[session_id]` (plain mode; secure sessions roam by index as above).
2. If found and `old_addr != new_addr`:
   - `peer.migrate_to(new_addr)` — updates the live address Arc.
   - `peers.remove(old_addr); peers.insert(new_addr, peer)` — re-keys the peer map.
   - All `recv_states[(old_addr, stream_id)]` entries are moved to `(new_addr, stream_id)`.
   - Logging: `"peer address migrated" old=… new=…`.
3. Subsequent data frames from `new_addr` are routed correctly.

### `ZudpConn` tracking

`ZudpConn.peer` is an `Arc<RwLock<PeerAddr>>` that shares storage with `PeerState.addr`.  When the remote peer migrates, `ZudpConn.peer()` automatically returns the new address and `recv()` accepts frames from it — no reconnect needed.

### Limitations

| Topology | After network change |
|---|---|
| Client (any NAT) → Server (public IP) | ✓ migration works (plain and secure) |
| Relay client (any NAT) → relay node (public IP) | ✓ migration works; its relayed sessions are unaffected |
| Relayed session on a punched direct path | ✓ the newest authenticated frame from a new address moves the path; a silent path falls back to the relay |
| P2P both behind NAT without a relay | ✗ new NAT mappings needed — use a relay node |

---

## Peer liveness and events

- A peer that sends nothing for `peer_timeout` (default 3 × `keepalive_interval` = 15 s) is dropped with all its state; with security only authenticated frames count.  Keepalive Pings keep live, idle peers well inside the timeout.
- With `dead_path_after(after)` (off by default) a node that sent something and heard nothing back for `after / 6` pings the peer every `after / 6`; six Pings in a row without an authenticated answer mean the path is dead. A relayed session on a direct path goes back to its relay, any other session ends as `TimedOut`. An end whose peer sends through the relay again, with nothing arriving directly for `after / 6`, goes back to the relay too. Nothing on the wire changes, so only the end that wants it needs it, and an idle session sends nothing beyond its keepalives.
- `ZudpConn::recv()` learns that its session ended from the peer's own state, not from the event broadcast, so it can never miss it, however many events other peers produce.
- `ZudpSocket::events()` / `ZudpConn::events()` / `ZudpSender::events()` return a `PeerEvents` subscription yielding `PeerEvent::{Connected, Reset, Migrated, PathChanged, Disconnected}`.  `PathChanged` reports a relayed session moving between its relay and a punched direct path.  `Disconnected` carries a `DisconnectReason`: `TimedOut`, `Removed` (`remove_peer`), `Evicted` (peer table full), `Unreachable` (the relay reported a relayed peer gone) or `Closed(reason)` (the remote ended the session with a `Close` frame).
- `ZudpConn::recv()` returns `Error::PeerTimeout` once its peer timed out, `Error::PeerClosed` once it closed the session, `Error::PeerRemoved` once its own socket dropped the session (removed, a revoked key, evicted) and `Error::Unreachable` once its relayed peer became unreachable with no direct path left (after any messages that were already received).
- A secure session ends at once when the remote removes us or drops its socket: it sends `Close` (see *Close*). Without security there is no close; the peer timeout is the only signal.
- When a remote restarts or re-handshakes, the old per-peer state (sequence counters, send buffers, receive and fragment state, congestion state, keys) is replaced as a whole and `PeerEvent::Reset` is emitted.

## Path MTU Discovery (PLPMTUD)

ZUDP probes the actual path MTU between two peers using a binary-search algorithm driven by `MtuProbe` / `MtuAck` frames.  The goal is to send frames as large as the path allows without IP fragmentation, which would cause the entire datagram to be lost if any fragment is dropped. Discovery runs only with `Fragmentation::DontFragment` (see below); with the default `Fragmentation::Allowed` probes would arrive in IP fragments and measure nothing, so the configured `mtu` is used as a fixed MTU, as WireGuard uses its configured interface MTU.

### When probing runs

Only on sockets built with `Fragmentation::DontFragment`, and then:

- On **first contact**: `spawn_mtu_probe()` is called when a new peer is registered (both on the server side when it first receives a Ping, and on the client side inside `connect()`).
- On **address migration**: when a peer migrates to a new address, the effective MTU is reset to zero and probing restarts for the new path.

### Algorithm

The probe starts at the configured application MTU and binary-searches downward until it finds the largest size that receives an MtuAck within the timeout.

Each probe is a `MtuProbe` frame padded so the total datagram equals the size under test (including ZUDP and UDP/IP headers).

| Parameter | Value |
|---|---|
| Per-probe timeout | 200 ms |
| Total probe cap (`connect()`) | 5 s |
| Fallback when no probe is answered | configured `mtu` (no change) |

### Don't fragment

Whether IP may fragment a datagram larger than the path is a socket option, `Zudp::fragmentation`, applied at bind time:

| `Fragmentation` | IP behaviour | Path MTU discovery |
|---|---|---|
| `Allowed` (default) | No DF bit. A datagram larger than the path is fragmented, by the sender or (IPv4) a router, and reassembled by the receiving kernel, as WireGuard and Tailscale do for their outer packets. | Off: probes would arrive in fragments and measure nothing. Reliable messages are split at the configured `mtu`, a fixed MTU like WireGuard's interface MTU. |
| `DontFragment` | DF set, no local fragmentation. A datagram larger than the local interface is dropped by the sender, one larger than a later link by that router. | Measures the real path MTU: a probe is only acked when the path carries that size unfragmented. |

Socket options: Linux and Android `IP_MTU_DISCOVER` / `IPV6_MTU_DISCOVER` (`IP_PMTUDISC_DONT` when allowed, `IP_PMTUDISC_PROBE` for don't fragment, which also ignores the kernel's cached path MTU so probes above a stale estimate still leave), `IP_DONTFRAG` on macOS, iOS and FreeBSD, `IPV6_DONTFRAG` on every Unix for IPv6, `IP_DONTFRAGMENT` / `IPV6_DONTFRAG` on Windows. They are set after the batched-I/O layer (quinn-udp) initialises the socket, which always sets don't fragment. Other platforms keep their default for IPv4.

Either way ZUDP fragments reliable messages at its own layer above the effective MTU; fragmentation by IP only concerns datagrams the application sends larger than the path, such as a tunnel whose inner MTU is above what the path carries. Losing one IP fragment loses the whole datagram.

### Effective MTU

The discovered value is stored atomically per peer (`effective_mtu: AtomicU32`).  Senders read it on every `send_msg()` call to determine whether to send a single Stream frame or fragment.  Until discovery completes (or if it times out), the configured `mtu` is used.

On MtuAck receipt, the engine wakes the probe task via a `oneshot::Sender<()>` registered per `probe_id` in `PeerState.probe_acks`.

---

## Observability

Log events at `info`, `warn` and `error` never carry peer underlay addresses (IP and port); those appear only at `debug` and `trace` (targets `zudp::*`).

The engine exposes monotonically-increasing atomic counters and per-peer snapshots that carry zero lock contention in steady state.

### Per-peer stats (`PeerStats`)

Available via `ZudpSocket::peer_stats(addr)` and `ZudpConn::peer_stats()`.

| Field | Type | Description |
|---|---|---|
| `srtt` | `Option<Duration>` | Smoothed RTT; `None` until first Pong |
| `congestion_factor` | `Option<f64>` | `srtt / min_rtt`; near 1.0 = clear path |
| `pacing_rate_bps` | `u64` | Current BBR-lite pacing rate in bytes/second |
| `rx_bytes` | `u64` | Application payload bytes received from this peer |
| `tx_bytes` | `u64` | Application payload bytes sent to this peer |
| `retransmit_count` | `u64` | Frames retransmitted due to NACKs |

### Engine-wide stats (`EngineStats`)

Available via `ZudpSocket::engine_stats()` and `ZudpConn::engine_stats()`.

| Field | Type | Description |
|---|---|---|
| `dropped_rate_limited` | `u64` | Packets dropped by the per-IP rate limiter |
| `dropped_peer_cap` | `u64` | Times the peer table was full and an LRU eviction occurred |
| `dropped_unauthenticated` | `u64` | Plaintext data frames dropped by a socket with a keypair, and IK initiations without a valid `mac1` |
| `dropped_forged` | `u64` | Relayed frames whose relay-claimed sender did not match their session |
| `dropped_xx_initiations` | `u64` | XX first messages ignored by an IK-only socket |
| `relay_forwarded_packets` / `relay_forwarded_bytes` | `u64` | Relay node: frames / inner bytes forwarded |
| `relay_dropped_rate_limited` | `u64` | Relay node: frames over a client's packet or byte budget |
| `relay_dropped_oversize` | `u64` | Relay node: inner frames above `max_inner` |
| `dropped_relay_unaccepted` | `u64` | Relayed frames from a relay that was not accepted |
| `relay_unreachable` | `u64` | Relay node: `Unreachable` answers (of which `relay_denied` by policy) |
| `relay_sessions_evicted` | `u64` | Relay node: sessions evicted to stay within the per-network / per-prefix caps or to make room in a full table |
| `relay_introductions` | `u64` | Relay node: client pairs introduced for hole punching (a pair across two relays counts once on each) |
| `relay_handed_over_packets` / `relay_handed_over_bytes` | `u64` | Relay node: frames / inner bytes of its clients handed to another relay (not in `relay_forwarded_*`) |
| `relay_taken_over_packets` / `relay_taken_over_bytes` | `u64` | Relay node: of `relay_forwarded_*`, what another relay handed over |

All counters are read with `Ordering::Relaxed`; they may lag by one instruction reorder but are never negative or wrapping in practice over a socket's lifetime.

---

## Codec layer

The application message is encoded/decoded by an interchangeable codec layer. The wire carries raw bytes; the frame protocol has no knowledge of the message schema.

| Cargo feature | Encoder | Decoder | Encode error | Decode error |
|---|---|---|---|---|
| `wincode` | `wincode::config::serialize`, bincode 2 `standard()` layout | `wincode::config::deserialize_exact`, claims capped at 4 MiB | `Box<dyn Error>` | `Box<dyn Error>` |
| `rkyv` | `rkyv::to_bytes` | `rkyv::from_bytes` (validated) | `Box<dyn Error>` | `Box<dyn Error>` |
| `bitcode` | `bitcode::encode` (infallible) | `bitcode::decode` | — | `bitcode::Error` |
| `serde` | `postcard::to_allocvec` | `postcard::from_bytes` | `postcard::Error` | `postcard::Error` |
| `serde` + any | postcard | postcard | `Box<dyn Error>` | `Box<dyn Error>` |
| none (default) | user-supplied `Encode`/`Decode` impls | same | `Box<dyn Error>` | `Box<dyn Error>` |

Priority when multiple features are active: `serde` > `rkyv` > `wincode` > `bitcode`.

Custom codecs are supported by manually implementing the `Encode` and `Decode` traits.
