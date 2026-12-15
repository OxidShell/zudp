---
name: zudp-implementer
description: >
  Implement or use the ZUDP protocol. Invoke this skill whenever the user wants to implement
  ZUDP in any language (Python, Go, C, TypeScript, C#, …), use the zudp Rust crate in their
  project, add ZUDP client or server support, build a ZUDP subsystem (frame codec, reliability,
  fragmentation, relay, LAN discovery), write tests for a ZUDP implementation, or reverse-engineer
  a ZUDP packet capture. Also invoke when the user mentions "zudp", shares PROTOCOL.md, or asks
  how to do networking with this protocol — even if they don't say "implement" explicitly.
---

# ZUDP Implementer

Two distinct use cases — determine which applies before writing any code:

- **Using the Rust crate** (`zudp` as a dependency): read `references/rust.md` first.
- **Implementing the protocol** in another language or from scratch: continue below.

The authoritative wire spec is `PROTOCOL.md` in the repository root — read it if available.
Everything below is the implementation-focused distillation: invariants, order of work,
critical gotchas, and a mandatory test checklist.

---

## Before you write any code

1. **Ask which language and runtime** if not stated. Async I/O primitives differ enormously
   (tokio, asyncio, goroutines, libuv, threads…); pick the right one early.
2. **Ask which features are needed.** ZUDP has a layered feature set.  A minimal interoperable
   client needs only Datagram + Stream + Nack.  Relay and Discovery are optional.
3. **Read `PROTOCOL.md`** if it exists on disk.  The wire format there is authoritative.
   This skill embeds only the byte layouts you need to stay fast; semantic detail lives in the spec.

---

## Implementation order

Build bottom-up and test each layer before starting the next.  Skipping ahead produces
untestable integration bugs.

```
1. Frame codec            — encode / decode every frame type; roundtrip test each
2. Raw UDP socket         — send_to, recv_from, SO_REUSEPORT, buffer sizes
3. Reliability layer      — RecvState (reorder buffer) + send buffer (retransmit map)
4. Fragmentation          — split on send, reassemble on recv
5. Engine / event loop    — background read loop, NACK dispatch, keepalive tick
6. Public API             — listen / connect / send / recv
7. Congestion control     — CongestionCtrl per peer, RTT from Pong echo, token bucket
8. Relay (optional)       — wrap/unwrap Relay frames
9. Discovery (optional)   — Probe/Beacon, SO_BROADCAST socket
```

---

## Wire format

**The type byte is always the last byte of every UDP datagram.**  Read byte `[-1]` first.
This is the ONLY entry point into the parser — never inspect the payload before you know the type.

All multi-byte integers are **big-endian**.  No exceptions.

### Frame layouts (tail-first order — fields are written left-to-right, type byte last)

```
Datagram  (0x00): [payload]                                                                  + [0x00]
Stream    (0x01): [payload] [seq:u64] [stream_id:u16]                                        + [0x01]
Nack      (0x02): [seq_0:u64] … [seq_N:u64] [stream_id:u16]                                  + [0x02]
Ping      (0x03): [echo:u64] [session_id:u64]                                                + [0x03]
Pong      (0x04): [echo:u64] [session_id:u64]                                                + [0x04]
Fragment  (0x05): [payload] [msg_id:u32] [frag_total:u16] [frag_idx:u16] [seq:u64] [stream_id:u16] + [0x05]
Via       (0x06): [inner] [to:32B]                                                          + [0x06]  ← inside Secure only
Probe     (0x07): [app_id:u64] [proto_ver:u16]                                               + [0x07]
Beacon    (0x08): [meta]   [data_port:u16] [proto_ver:u16] [app_id:u64]                      + [0x08]
Handshake (0x09): [noise_msg] [mac1:16B, IK initiation only] [cookie_mac:16B if step&0x80] [step:u8] [version:u8] + [0x09]  ← security feature (wire v5)
Secure    (0x0A): [ciphertext+tag] [nonce:u64] [index:u32]                                   + [0x0A]  ← security feature (wire v5)
MtuProbe  (0x0B): [zeros:padding_bytes] [probe_id:u16]                                       + [0x0B]  total = padding + 3 B
MtuAck    (0x0C): [probe_id:u16]                                                             + [0x0C]  always 3 B
ViaFrom   (0x0E): [inner] [from:32B]                                                        + [0x0E]  ← inside Secure only
Unreach.  (0x0F): [to:32B]                                                                  + [0x0F]  ← inside Secure only
IntroReq  (0x10): [peer:32B]                                                                + [0x10]  ← inside Secure only
PathChal. (0x12): [token:u64]                                                              + [0x12]  ← inside Secure only
PathResp. (0x13): [token:u64]                                                              + [0x13]  ← inside Secure only
Close     (0x15): [reason:u8]                                                               + [0x15]  ← inside Secure only (1 removed, 2 shutdown)
Ack       (0x16): [next:u64] [window:u32] [stream_id:u16]                                  + [0x16]
SessUnkn. (0x0D): [index:u32]                                                               + [0x0D]  ← security feature (wire v5)
Intro     (0x11): [port:u16] [ip:4B|16B] [0x00 v4|0x01 v6] [peer:32B]                       + [0x11]  ← inside Secure only
```

**Parsing is always from the tail.**  To decode a datagram:
- Pop the last byte → frame type.
- Pop fields from the new tail in the order listed above, right-to-left.
- Whatever bytes remain after all fixed fields are stripped = the payload / inner / meta.

---

## Behavioral contracts

These are the properties a correct ZUDP implementation MUST satisfy.  Violating any of them
breaks interoperability.

### Sequence numbers
- Per-sender, per-peer, **per-stream** counter.  Each (sender, peer, stream_id) triple has its own counter; they are completely independent.
- Start at **1** per stream.  Zero is never allocated.
- Stream and Fragment frames on the same stream share that stream's counter.
- The receiver tracks one `expected_seq` per (remote peer, stream_id) pair.
- `stream_id = 0` is the default stream.  Stream IDs 0–65 534 are valid.

### NACK semantics
- Send a Nack **at once** when a frame opens a new gap: it lies past every frame received so far on stream `S`; NACK the values between the highest frame received and it (at most 128).  Never rescan what is buffered: the work stays proportional to the gap.
- Repeat the missing values (first 128 holes from the next undelivered seq) whenever frames keep arriving behind a hole, at most once per half probe timeout, on a duplicate while frames are missing, and from a timer while the hole lasts: after a probe timeout (`2 × srtt`, clamped 10 ms–1 s; 100 ms without an RTT sample), doubling up to 1 s, back to the probe timeout on progress.
- A Nack body carries `stream_id: u16` (after the seq list, before the type byte), then the seq list.  The seq list must be a multiple of 8 bytes; each 8-byte group is one `u64`.
- Maximum 128 sequence numbers per Nack frame.
- On receiving a Nack for stream `S`, retransmit the listed unacknowledged frames of stream `S`, each at most once per half probe timeout.  Mark a frame as resent only when it is actually queued for sending.

### Ack and flow control (wire version 6)
- `Ack (0x16): [next:u64] [window:u32] [stream_id:u16] + [0x16]`: every seq below `next` was received; the receiver takes frames up to `next + window - 1`.
- Receiver: send one at once when `next` advanced by an eighth of the receive window or the window reopened from below that; otherwise within 5 ms of anything new and of a duplicate.  Repeat a reopened window 3 times, a probe timeout apart and doubling.
- Sender: keep every frame until an Ack covers it — never evict an unacknowledged frame.  At most `min(sent_buffer, window)` frames are unacknowledged per stream (window 1 024 before the first Ack); a sender without room **waits** (backpressure) and fails only when the session ends.
- Record a frame before its first transmission, so a failed send leaves no hole: the retransmission timer delivers it.
- Retransmission timer per stream while frames are unacknowledged: after a probe timeout without an acknowledgement, resend the oldest and the newest unacknowledged frame; double the timeout up to 1 s; reset on progress.  This recovers a lost tail and lost Nacks.
- The side that did not open a session pings at once, so both ends have an RTT sample.

### Send buffer
- Keep the plain encoded frame of every unacknowledged reliable frame, keyed by `(stream_id, seq)` in a sorted map per stream; drop entries below each Ack's `next`.
- The per-stream cap is the flow-control window above: reaching it makes the sender wait, never evicts.

### Reorder buffer
One reorder buffer per `(peer, stream_id)` pair:
```
on recv(stream_id, seq, payload):
    expected = expected_seq[stream_id]   # starts at 1
    if seq < expected:         drop (duplicate)
    if seq > expected:         buffer[seq] = payload; NACK the new gap (highest received, seq)
    if seq == expected:
        deliver payload
        expected_seq[stream_id] += 1
        while buffer[expected_seq[stream_id]] exists:
            deliver buffer.pop(expected_seq[stream_id])
            expected_seq[stream_id] += 1
```

### Fragmentation
- Split: `chunks = ceil(len / mtu)` slices.  Each slice is a Fragment frame with its own `seq`.
- `msg_id` is a per-socket monotonically increasing counter (u32, wraps).
- `frag_idx` is zero-based.  `frag_total` is the total count.
- Reassembly: pre-allocate a slot array of size `frag_total`.  Fill slots as fragments arrive
  (they arrive in order because they go through the reliability layer first).  Concatenate
  when all slots are full, in index order.
- Maximum fragments per message: 65 535 (`u16::MAX`).
- **Fragment bomb mitigation** (mandatory): reject Fragment frames where `frag_total > MAX_FRAG_RECV` (1 024) before allocating any slot array, and drop a fragment whose `frag_total` differs from the one its message started with (indexing a smaller slot array with it is a crash). Also cap concurrent incomplete assemblies per (peer, stream) at `MAX_CONCURRENT_ASSEMBLIES` (64); drop new assemblies beyond the cap. Without these limits an adversary can exhaust memory by sending Fragment frames with `frag_total = 65535` and never completing them.

### Keepalives
- Send Ping when no outbound frame has been sent for `keepalive_interval` (default 5 s).
- Ping carries `session_id` = sender's own random u64 session identifier.
- Reply to every Ping with Pong mirroring `echo`; Pong carries the **replier's** `session_id`.
- The keepalive tick fires at `keepalive_interval / 4` to avoid missing the threshold.
- On first receipt of a Ping/Pong, store the remote's `session_id` in a `sessions` map keyed by that ID; this enables migration detection (see below).

### Congestion control

Per-peer RTT-based congestion control (BBR-lite).

**RTT measurement** — on Pong receipt (`echo` is a µs Unix timestamp):
```
rtt_us = now_us − echo
srtt   = 7/8 × srtt + 1/8 × rtt_us   (EWMA, α = 1/8)
min_rtt = rolling minimum over 10-second window
```

**Pacing rate adjustment** — on each RTT sample:
```
inflation = srtt / min_rtt
if inflation > 1.25: pacing_rate *= 0.75   (floor 10 KB/s)
else:                pacing_rate *= 1.05   (ceiling 100 MB/s)
```
Initial pacing_rate: 1 MB/s.

**Token bucket** — charge `N` bytes on every reliable send:
```
tokens += pacing_rate × elapsed_seconds   (cap: 65 535 B burst allowance)
tokens -= N
if tokens < 0: suggest_sleep = min(−tokens / pacing_rate, 10 ms)
```

**Send-path policy**:
- New sends (reliable + fragment): consume tokens, **never sleep** — gaming latency budget.
- NACK retransmits: consume tokens, never sleep — the flow-control window bounds what is in flight, and a retransmission held behind the debt of unpaced new sends stalls the stream.  Run in a spawned task so the recv loop is never blocked.
- Unreliable datagrams: bypass CC entirely.

**Exposed metrics**: `srtt(): Option<Duration>`, `congestion_factor(): Option<f64>` (= srtt/min_rtt).

### Per-IP rate limiting
- One token bucket per source IP address. Tokens refill at `max_pps` per second, cap at `burst = max(max_pps / 5, 1)`.
- Charge handshake frames only after they decode and pass the free checks (`mac1`), and per source only under load (more than twice `handshake_load_limit` handshake frames per second in total): a spoofer must not be able to starve a session's rekeys.
- Charge each buffered received frame its payload plus a fixed bookkeeping cost (64 B; 256 B for a fragment, which may open an assembly) against a per-peer and a per-socket receive budget; keep an assembly's pieces in a map, never preallocate `frag_total` slots.
- Each accepted packet consumes one token.  If the bucket has fewer than one token, the packet is dropped before frame parsing.
- Prune idle buckets (no traffic for 60 s) on a background tick to prevent unbounded memory growth.
- Applied on the receive path only — no rate limiting on sends.

### Peer table cap
- Track at most `max_peers` distinct remote addresses.
- When a packet arrives from an unknown address and the table is at capacity, **evict the least-recently-seen peer** (LRU by `last_seen`, over a random sample of the table) and insert the new one.  The new peer is processed normally; the evicted peer is simply removed from the table (its in-flight NACKs will time out).  Increment a `dropped_peer_cap` counter on each eviction.
- Do **not** silently drop the new peer's packet — LRU eviction ensures active peers displace idle ones, which is the correct behaviour under a connection flood.

### NACK retransmit pool cap
- Run NACK retransmits in spawned tasks (not in the recv loop) so sends don't block receiving.
- Cap the number of concurrent retransmit tasks at `MAX_RETRANSMIT_TASKS` (32).  If the pool is full when a NACK arrives, drop the NACK batch without marking its frames as resent — the remote will re-NACK.  Without the cap, an adversary flooding NACKs can spawn unlimited tasks.

### Inbound channel backpressure
- The engine delivers decoded payloads to the application via a bounded channel (`INBOUND_CAP = 1 024` slots, about 1 ms at 10 Gbit/s; a deeper queue only adds latency under load).
- Use non-blocking send (`try_send` / `offer`) at every delivery site.  If the channel is full, log a warning and drop the frame — **never block the recv loop waiting for the application to consume**.  A slow consumer should drop frames, not stall the engine.
- Stop reading the socket while the channel is low on room (below half of it), for at most `MAX_READ_PAUSE` (1 ms) per time it runs low: the kernel holds, or drops for free, what arrives meanwhile, instead of the engine decrypting datagrams only to drop them at a full channel.  Without the pause an unpaced sender collapses goodput (measured on loopback: 34 Gbit/s offered, 0.5 Gbit/s delivered); with it the receiver delivers what the application consumes (31 Gbit/s).  Past the pause the loop reads again, so acks, keepalives and handshakes keep flowing when the application stops reading.

### Relayed sessions (wire v3, security required)
- Peers behind NAT keep a secure session with a relay node and reach each other **by static key**: the end-to-end Noise handshake and Secure frames travel as opaque `inner` bytes in `Via { to }` (client → relay) and `ViaFrom { from }` (relay → client), each sealed in that client's session with the relay.  See PROTOCOL.md *Relayed sessions*.
- Receiver rules: a relayed handshake must authenticate exactly the claimed `from`; a relayed Secure frame's index must name the session with `from` through that relay.  Otherwise drop.
- Relay node: forward only to keys that hold a session with it (never to client-supplied addresses); per-client packet + byte token buckets; cap inner size and concurrent pairs; policy hook; answer `Unreachable { to }` for offline, denied and over-cap alike.
- Receivers accept `ViaFrom` only from relays they accepted or opened the session through; bound relayed handshakes per relay.  Relay policy is mandatory (default-deny); relay budgets and tables are per key, per network and total, evicting LRU instead of refusing.
- Hole punching only for approved peers (pinned or `punch()`): both ends send `IntroRequest`; the relay answers `Intro { peer, addr }` to both only when both asked; accept an `Intro` only shortly after asking, one campaign per peer, plausible addresses only.  Probe with encrypted Pings; move the path only after a `PathChallenge` sent to the new address is answered from it; fall back to the relay when the direct path is silent.
- Secure frames carry an anti-replay window (RFC 6479 bitmap of 8 192 bits).

### Network Migration
- Secure sessions: a Secure frame finds its session by index from any address and is delivered, but the session only moves to a new address after a `PathChallenge { token }` sent there inside the session comes back as a `PathResponse { token }` from there; nothing but the challenge goes to the unvalidated address.  Answer every `PathChallenge` with a `PathResponse` to the address it came from.
- Plain sessions (no security):
- Each peer has a random `my_session_id` included in every outgoing Ping/Pong.
- Maintain `sessions: HashMap<session_id, peer>`.  On Ping/Pong, store `their_session_id`.
- On Ping from unknown address `new_addr` with known `session_id`:
  1. Look up peer via `sessions[session_id]`.
  2. `peer.addr = new_addr`.  Re-key `peers` map and `recv_states` map from `old_addr` to `new_addr`.
  3. Log: "peer address migrated old=… new=…".
- On socket recv error: rebind to same port (or port 0), then Ping all known peers to trigger migration on their side.
- Limitation: P2P both-behind-NAT requires relay or re-hole-punch after migration.

---

## Discovery (optional feature)

### AppId
```
FNV-1a 64-bit:
  h = 14695981039346656037  (offset basis)
  for each byte b: h = (h XOR b) * 1099511628211
```
Two nodes using the same app-name string produce the same AppId.  This is not
cryptographically secure — it is a stable hash for peer matching only.

### Socket requirements
- Bind to `0.0.0.0:<discovery_port>` (default `7701`).
- Set `SO_BROADCAST` and `SO_REUSEPORT` (or `SO_REUSEADDR` on platforms without REUSEPORT).
- Non-blocking / async.

### Probe flow
```
Scanner:
  1. send Probe(app_id, proto_ver=1) → broadcast 255.255.255.255:<discovery_port>
  2. receive Beacon frames; validate app_id and proto_ver match
  3. re-probe every probe_interval (default 5 s)

Advertiser:
  1. bind discovery socket
  2. loop recv_from
  3. on Probe(app_id, proto_ver) where both match, from a loopback / private / link-local
     source (unless configured to answer public ones), within a per-source budget (10/s):
       encode meta with the active codec
       send Beacon(app_id, proto_ver=1, data_port, meta) → unicast back to probe.from
```

`proto_ver` for the discovery protocol is always `1`.  Ignore frames with a mismatched version.

---

## Language-specific notes

| Concern | Python | Go | C / C++ | TypeScript/Node |
|---|---|---|---|---|
| Big-endian u64 | `struct.pack('>Q', v)` | `binary.BigEndian.PutUint64` | `htobe64` | `buf.writeBigUInt64BE` |
| Async socket | `asyncio.DatagramProtocol` | `net.UDPConn` + goroutine | `epoll` / `io_uring` | `dgram.createSocket` |
| SO_BROADCAST | `s.setsockopt(SOL_SOCKET, SO_BROADCAST, 1)` | `syscall.SetsockoptInt` | `setsockopt` | `socket.setBroadcast(true)` |
| Background loop | `asyncio.create_task` | `go func(){}()` | pthread / thread | `setImmediate` / worker |

---

## Mandatory test checklist

Do not mark the implementation done until every item passes.

### Frame codec (unit)
- [ ] Roundtrip encode→decode for every frame type: Datagram, Stream, Nack, Ping, Pong,
      Fragment, Relay/v4, Relay/v6, Probe, Beacon, MtuProbe, MtuAck.
- [ ] MtuProbe: `encoded.len() == padding + 3`; non-probe bytes are all zero.
- [ ] MtuAck: always exactly 3 bytes.
- [ ] Decode of a truncated packet returns an error, not a panic / exception.
- [ ] Nack body with length not a multiple of 8 returns an error.
- [ ] Unknown type byte (e.g. `0xFF`) returns an error.
- [ ] Beacon with empty meta (0 bytes) roundtrips correctly.

### Reliability (unit)
- [ ] In-order delivery: send seq 1, 2, 3 → receive in order, no NACK.
- [ ] Out-of-order gap: receive seq 1 then seq 3 → NACK for seq 2 emitted; seq 3 buffered;
      after seq 2 arrives, both 2 and 3 delivered in order.
- [ ] Duplicate: receive seq 1 twice → second is silently dropped.
- [ ] Retransmit: after NACK for seq 2, sender retransmits; receiver delivers.

### Fragmentation (unit)
- [ ] A message of exactly `mtu` bytes is sent as one Stream frame (no Fragment).
- [ ] A message of `mtu + 1` bytes is split into two Fragments with correct `frag_idx` and
      `frag_total`.
- [ ] All fragments reassemble to the exact original bytes.
- [ ] Out-of-order fragments (via the reliability layer) still reassemble correctly.

### Integration (two live sockets)
- [ ] Send a small reliable message from A to B; B receives it.
- [ ] Send a message larger than MTU from A to B; B reassembles it correctly.
- [ ] Kill A's send loop mid-transfer; B sends NACK; A retransmits; B reassembles.
- [ ] Keepalive: leave connection idle for `keepalive_interval`; verify Ping/Pong exchange.

### Discovery (if implemented)
- [ ] Advertiser and scanner on the same machine, same discovery port: scanner receives
      exactly one DiscoveredPeer with correct `data_addr` and decoded `meta`.
- [ ] Two advertisers: scanner receives two distinct peers.
- [ ] Mismatched `app_id`: scanner does not surface the peer.

### Security / Noise (if implemented, wire v5)
- [ ] Noise XX handshake completes (3 messages exchanged): initiator → msg1, responder → msg2, initiator → msg3; msg1/msg2 payloads are hellos `[index: u32][caps: u8]`.
- [ ] Cipher: AES-256-GCM when both hellos set capability bit 0, ChaCha20-Poly1305 otherwise; transport keys are the two halves of the Noise split, nonce = 4 zero bytes + counter (LE for ChaCha, BE for AES).
- [ ] Noise IK (steps 4 and 5) completes in one round trip when the initiator knows the responder key; the initiation carries `[hello][timestamp: u64][rekeys: u32]`; a replayed initiation opens nothing.
- [ ] Rekey: after `rekey_after` the key initiator runs IK with `rekeys` = the session's remote index; responder stages the new key and only sends with it after a frame arrives under it; no frame is lost; keys die at 1.5 × `rekey_after`.
- [ ] Every handshake uses the Noise prologue `"zudp" ‖ WIRE_VERSION` (5 bytes; `WIRE_VERSION` is 6).
- [ ] Reliable streams under 10% random loss, with a lost tail, deliver every message; a sender with a full window waits instead of evicting.
- [ ] An IK initiation ends with `mac1 = HMAC-SHA256("zudp/5 mac1" ‖ responder static key, noise msg)[..16]`; a responder drops one with a wrong `mac1` before any DH or cookie.
- [ ] Under load (initiations above the limit) the responder answers with `CookieReply` (0x14) and the initiator resends with the cookie MAC (step bit 7); only initiations whose Noise message is at least 32 B get one.
- [ ] A responder holds an IK session aside until a frame under its keys arrives; only then it becomes the peer at that address (one-way initiations evict nobody and replace no session).
- [ ] A forged handshake reply is ignored without losing the initiator's state; a second, different XX msg1 from an address gets its own half-open state; a dial is settled only by a session with the key it dialed.
- [ ] `connect()` (or equivalent) **blocks until all 3 messages complete** — the caller cannot send before encryption is active.
- [ ] After handshake, send a reliable message; it arrives decrypted on the other side.
- [ ] NACK retransmit re-encrypts with a **fresh nonce** (no nonce reuse).
- [ ] Replay detection: receiving the same `(nonce, ciphertext)` a second time is rejected.
- [ ] Ping, Pong, Nack, and MtuAck are wrapped in Secure once the channel is established.
- [ ] Key pinning (correct key): `connect()` succeeds when the pinned key matches the remote's static key.
- [ ] Key pinning (wrong key): `connect()` never returns (or times out) when the pinned key does not match.
- [ ] Key pinning (no pin): any valid peer is accepted when no key is pinned.
- [ ] Key allowlist (local policy, optional): keys can be allowed, revoked and replaced at runtime under an explicit restricted mode; revoking ends that key's sessions at once with a `Close`, and a handshake finishing during the revocation does not survive it.
- [ ] IK-only mode (local policy, optional): an XX msg1 gets no reply at all (no msg2, no cookie) and leaves no state; neither do an MtuProbe or a Secure frame for an unknown session from a source without a session; IK from a peer that knows the key still works, and pins are checked before replying.
- [ ] Close: removing a peer or closing the socket sends a few `Close` frames sealed in the session; the receiver drops the session at once. A plaintext or unauthenticated `Close` is ignored, and one captured from an old session ends nothing in a later session with the same peer. An unknown inner frame type is dropped without touching the session.

### Access control and hardening (if implemented)
- [ ] Rate limiting: sending N packets in a burst from one IP lets at most `burst` through initially; subsequent packets are dropped until tokens refill.
- [ ] Peer table cap: with `max_peers = 1`, connecting a second peer causes the first (least-recently-seen) to be evicted; the second peer's packet is processed normally.
- [ ] Relayed session: handshake + data both ways + a fragmented payload through a relay node; the relay never sees plaintext.
- [ ] Forged sender: a `ViaFrom` attributing frames to another key is dropped; replayed inner frames are delivered once.
- [ ] Relay limits: offline and denied targets both get `Unreachable`; rate limit and max inner size drop and count.
- [ ] Fragment bomb: Fragment frame with `frag_total > 1024` is rejected; no slot array is allocated.
- [ ] A Nack with more than 128 sequence numbers is rejected; a frame listed many times is resent once per half round trip.
- [ ] Per-peer receive limits: streams with receive state and bytes held (out of order, for the application, incomplete messages) are capped.
- [ ] Every per-source limiter is bounded; a full table never grows.
- [ ] Concurrent assembly cap: more than 64 incomplete assemblies per (peer, stream) causes the oldest to be dropped.
- [ ] Send buffer cap: after `MAX_SENT_FRAMES_PER_STREAM` (1024) frames on one stream, the oldest entry is evicted rather than growing unboundedly.
- [ ] `EngineStats.dropped_peer_cap` increments on each LRU eviction.
- [ ] `EngineStats.dropped_rate_limited` increments on each rate-limited packet.
- [ ] `PeerStats.rx_bytes` and `tx_bytes` grow as expected after sends and recvs.

### Congestion control (unit)
- [ ] `on_rtt_sample` with a constant RTT produces stable srtt ≈ that value.
- [ ] When `srtt > 1.25 × min_rtt`, pacing_rate decreases; when `srtt ≤ min_rtt`, it increases.
- [ ] `consume(N)` returns `None` while token bucket is positive; returns `Some(Duration ≤ 10 ms)` when overdrawn.
- [ ] Token bucket refills over time: after sleeping for `pacing_rate / N` seconds, bucket returns to positive.
- [ ] NACK retransmits are paced (sleep is honoured); new `send()` calls are never delayed.

---

## Pitfalls to avoid

- **Parsing from the head.** Several fields (payload, inner, meta) are variable-length and sit
  at the *front* of the datagram.  Their length is only known after you've stripped all the
  fixed fields from the tail.  Always parse from the tail.
- **Forgetting Fragment uses `seq`.** Fragment frames enter the reliability/reorder buffer just
  like Stream frames.  Reassembly only starts after the reliability layer has delivered all
  fragments in order.  Do not bypass the reorder buffer for Fragment.
- **Global sequence counter.** The sequence number is per-peer, per-direction, **per-stream**.
  If A sends to B on streams 0 and 1, those two streams each have their own counter.
  If A sends to B and C, B and C also each have their own per-stream counters.
- **NACK on every gap re-receipt.** The receiver should NACK only when it first detects a gap
  (when the out-of-order packet arrives).  Don't re-NACK on every subsequent receive.
- **Relay forwarding the outer frame.** The relay forwards `inner` — the already-encoded inner
  frame — not the outer Relay frame itself.
- **Discovery: not setting SO_BROADCAST.** Sending to 255.255.255.255 silently fails or raises
  a permission error on most OSes if SO_BROADCAST is not set.
- **Discovery: proto_ver mismatch.** Always validate `proto_ver == 1`.  Ignore frames with any
  other value; do not log an error for them (future versions will use higher values).
- **Nonce reuse in Secure frames.** Never reuse a nonce with the same key.  NACK retransmits must
  re-encrypt the original plaintext with a fresh nonce, not re-send the old ciphertext.
- **Using `TransportState` instead of `StatelessTransportState`.** `TransportState` tracks nonces
  internally and increments them sequentially.  UDP packets arrive out-of-order, so this breaks.
  Always use `into_stateless_transport_mode()` for ZUDP.
- **Returning from `connect()` before Noise XX completes.** If the connection handle is exposed
  before `into_stateless_transport_mode()` is called, the first `send()` will transmit plaintext.
  Block inside `connect()` (e.g. via a `Notify`) until the channel is established.
- **Leaving Ping/Pong/Nack plaintext after handshake.** Keepalives carry session IDs; NACKs expose sequence timing. Once the Noise channel is established, all frame types except Handshake and Relay/Probe/Beacon must be wrapped in Secure. Failing to do so leaks metadata even when application data is encrypted.
- **Sleeping for retransmit pacing inside the recv loop.** If the engine's main read loop sleeps
  to pace a NACK retransmit batch, it stops receiving packets for the sleep duration.  Always run
  paced retransmit batches in a spawned task.
- **Pacing new sends (latency-sensitive).** The token bucket applies only to retransmits.  New
  game sends must never block on CC — games require bounded latency on the outbound path.  The
  65 KB burst allowance is sized so typical game state syncs send without any delay.
- **Not capping the send buffer.** A fast sender over a slow or lossy path accumulates unbounded
  `BTreeMap` entries that are never pruned fast enough.  Always enforce `MAX_SENT_FRAMES_PER_STREAM`
  (1 024) by evicting the oldest entry before inserting a new one at cap.
- **Allocating a slot array before validating `frag_total`.** A Fragment frame with `frag_total = 65535`
  pre-allocates 65 535 × pointer-size bytes per incomplete assembly, and an attacker can open 64+
  assemblies simultaneously.  Validate `frag_total <= MAX_FRAG_RECV` (1 024) and reject the frame
  before any allocation; reject the assembly if `MAX_CONCURRENT_ASSEMBLIES` (64) is already reached.
- **Blocking the recv loop on inbound channel full.** If the application is slow to consume, a
  blocking send into the inbound channel stalls packet reception for all peers.  Always use
  non-blocking (`try_send`) and drop frames with a warning when the channel is full.
- **Spawning unlimited retransmit tasks.** Each NACK batch spawns a task that may sleep for pacing.
  Without a cap (`MAX_RETRANSMIT_TASKS = 32`), a NACK flood spawns tasks faster than they drain,
  exhausting the task pool.  Check pool size before spawning and drop the NACK batch if full.
