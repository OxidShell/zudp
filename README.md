# zudp

Minimal UDP protocol for real-time applications. NACK-based reliability, automatic fragmentation, RTT-based congestion control, optional end-to-end encryption, relayed sessions with hole punching for peers behind NAT, and optional LAN discovery.

## Quick start

No message codec is on by default. Pick one with a feature (`wincode`, `serde`, `bitcode` or `rkyv`), send `zudp::RawBytes`, or implement `Encode`/`Decode` yourself:

```toml
zudp = { version = "0.5", features = ["wincode"] }
```

```rust
use zudp::wincode::{SchemaRead, SchemaWrite};
use zudp::Zudp;

#[derive(SchemaWrite, SchemaRead)]
#[wincode(crate = "zudp::wincode")]
enum Msg { Ping, Pong }

// listener — accepts any peer
let mut socket = Zudp::default().port(5000).listen::<Msg>().await?;
let pkt = socket.recv().await?;   // pkt.msg, pkt.from (a PeerAddr), pkt.stream
socket.send(Msg::Pong, pkt.from).await?;

// single-peer connection
let mut conn = Zudp::default().port(0).connect::<Msg>(peer).await?;
conn.send(Msg::Ping).await?;
let pkt = conn.recv().await?;     // pkt.msg, pkt.from (== peer), pkt.stream
```

## Development

`nix develop` opens a shell with the Rust toolchain (nixpkgs stable: rustc, cargo, clippy,
rustfmt, rust-analyzer), the tunnel benchmark tools (`bench/tunnel`) and profilers (`perf`,
`samply`, `cargo flamegraph`, `inferno`, `pidstat`, `strace`). Linux only.

## Builder options

```rust
Zudp::default()
    .port(7700)                              // 0 = OS-assigned
    .bind_ip(ip)                             // default: 0.0.0.0
    .reliable(true)                          // NACK retransmission on/off
    .mtu(1400)                               // fragmentation threshold in bytes
    .fragmentation(Fragmentation::Allowed)   // IP may fragment oversized datagrams (default);
                                             // and mtu is fixed; DontFragment sets DF and turns on
                                             // path MTU discovery
    .keepalive_interval(Duration::from_secs(5))
    .security(Keypair::generate())           // enable Noise encryption (XX, or IK for known keys)
    .decrypt_threads(NonZeroUsize::new(4).unwrap()) // decrypt large receive batches on 4 threads
    .pin_remote_key(*server_keypair.public_key()) // only accept pinned keys (repeatable)
    .key_policy(KeyPolicy::AllowList)        // only keys in the runtime allowlist (may start empty)
    .handshake_mode(HandshakeMode::IkOnly)   // answer only peers that know our key (Noise IK)
    .punching(true)                          // allow punching relayed sessions (default on)
    .accept_relayed_from(relay_addr)         // accept inbound relayed sessions from this relay
    .relay_node(RelayLimits::default(), policy) // act as a relay node (`relay` feature)
    .max_peers(1024)                         // LRU-evict oldest peer at cap
    .rate_limit(1000.0)                      // per-IP token-bucket PPS (0.0 = off)
    .configure_socket(|socket| Ok(()))       // your own options on every data socket (incl. rebinds)
    .listen::<Msg>()                         // ZudpSocket<Msg>  — multi-peer
    .connect::<Msg>(peer)                    // ZudpConn<Msg>    — single-peer
    .connect_via::<Msg>(relay, peer_key)     // ZudpConn<Msg>    — single peer through a relay
```

## Addressing peers

Every API that names a peer — `send*`, `Packet::from`, `peer_stats`, `remove_peer`, `PeerEvent` — uses `PeerAddr`:

```rust
pub enum PeerAddr {
    Direct(SocketAddr),                          // reached at a UDP address
    Relayed { relay: SocketAddr, key: [u8; 32] }, // reached by static key through a relay
}
```

Direct peers keep the `SocketAddr` API: methods take `impl Into<PeerAddr>`, so `socket.send(msg, addr)` with a `SocketAddr` still works, and a `PeerAddr` compares equal to the `SocketAddr` of a direct peer (`pkt.from == addr`). A direct handle follows the peer when it migrates (`PeerEvent::Migrated`). A relayed handle is stable for the whole session, whichever path the traffic currently takes (`socket.peer_path(peer)`).

## Multiple streams

Each reliable connection supports up to 65 535 independent ordered streams. Streams have separate sequence spaces, so packet loss on one stream never delays delivery on another (no head-of-line blocking).

```rust
// server
let pkt = socket.recv().await?;
socket.send_stream(reply, pkt.from, pkt.stream).await?;  // reply on same stream

// client: send to specific stream
conn.send_stream(Msg::Command(cmd), 0).await?;           // stream 0 — commands
conn.send_stream(Msg::Snapshot(data), 1).await?;         // stream 1 — snapshots
let pkt = conn.recv().await?;                            // pkt.stream tells which
```

`DEFAULT_STREAM = 0`. `send()` / `recv()` target stream 0 — existing code continues to work unchanged.

## Tunnels and other packet pipes

For a data plane (a VPN, a game's state stream) send unreliable datagrams of `RawBytes` and
move each direction in its own task. `RawBytes` is copied once on send, into the buffer the
frame is sealed in, and handed over on receive without a copy. `send_unreliable_many` seals a
whole batch back to back and hands runs of equal-sized datagrams to the kernel in one system
call each (UDP GSO on Linux); the receive side reads with `recvmmsg` and UDP GRO, and
`recv_many` takes every ready message in one wake-up.

```rust
use zudp::{RawBytes, Zudp};

let mut conn = Zudp::default().security(keypair).connect::<RawBytes>(server).await?;
let peer = conn.peer();
let sender = conn.sender();                      // clonable, Send + Sync
tokio::spawn(async move {
    let mut packets = Vec::with_capacity(64);
    loop {
        device_read_many(&mut packets).await?;              // Vec<Bytes>, at least one
        sender.send_unreliable_many(packets.drain(..).map(RawBytes), peer).await?;
    }
    anyhow::Ok(())
});
let mut batch = Vec::with_capacity(64);
loop {
    batch.clear();
    conn.recv_many(&mut batch, 64).await?;
    for pkt in &batch {
        device_write(&pkt.msg.0)?;
    }
}
```

Each socket receives into its own buffers: by default 16 slots of 64 KiB (UDP GRO on Linux)
and 256 KiB arenas the datagrams are copied into, plus up to 3 decrypting threads
(`decrypt_threads`, one per core up to 4 including the receive task). That is about 1.3 MiB
of heap per socket, touched only as traffic fills it. A memory-limited process, such as a
mobile VPN extension, can pick `RecvBufferSizes::compact()` (4 slots of 2 KiB, 32 KiB
arenas, no GRO) and one decrypt thread, about 0.1 MiB and no extra threads, for some more
CPU per datagram under load:

```rust
use std::num::NonZeroUsize;
use zudp::{RecvBufferSizes, Zudp};

let builder = Zudp::default()
    .recv_buffers(RecvBufferSizes::compact())
    .decrypt_threads(NonZeroUsize::MIN);
```

Reliable streams are meant for control traffic next to it: TCP inside a reliable stream
stalls under loss. A large reliable message leaves the same way: its fragments are sealed
back to back and handed to the kernel a run at a time (a 1 MB message is about 20 segmented
sends instead of 740 single ones), and `send_many` does the same for a burst of reliable
messages. Retransmissions are framed again from the message's own bytes, so the send buffer
holds no second copy.

Reliable streams are acknowledged and flow-controlled: every frame is kept until the receiver
acknowledges it, and at most `sent_buffer` frames (default 1 024, and never more than the
receiver's window) are in flight per stream. A sender with no room waits, so `send`,
`send_many` and `send_stream` are backpressured: they return once the receiver made room, or
fail with `Error::NoSession` when the session ends. Losses are recovered by NACKs (sent when a
gap appears and repeated on a timer while it lasts) and by a retransmission timer that resends
the oldest and newest unacknowledged frames after a probe timeout without acknowledgement, so a
lost tail or lost NACKs never stall a stream. Through a path losing 10% of its datagrams, a
1 MB message arrives in about 0.1 s on loopback and 20 000 messages of 1.2 kB in about 0.4 s
(`tests/loss.rs`). New reliable frames are not paced; bulk transfers still belong on
unreliable datagrams with their own congestion control.

A VPN whose tunnel takes the default route has to keep its own encrypted datagrams out of
that tunnel. Do it per socket, not per destination (a host route per peer endpoint lets a
peer that reports a victim's address pull that victim's traffic out of the tunnel):
`configure_socket` runs a hook on every data socket once it is bound, rebinds included,
after zudp's own options, and `ZudpSocket::configure_socket` / `ZudpConn::configure_socket`
reach the live one. The hook gets a `SocketHandle` (`AsFd` / `AsSocket`, so
`socket2::SockRef::from(socket)` works) to set `SO_MARK` on Linux, `IP_BOUND_IF` on macOS or
`IP_UNICAST_IF` on Windows.

```rust
let socket = Zudp::default()
    .configure_socket(|socket| socket2::SockRef::from(socket).set_mark(0x6973))
    .listen::<Msg>()
    .await?;
```

### Fair queue: low latency on a full link

A download that fills a link makes everything else in the session wait in some router's queue. `fair_queue` keeps that queue on the sender, one per flow, so calls, games and shells do not wait behind transfers:

```rust
let zudp = Zudp::default()
    .security(keypair)
    .fair_queue(|packet| hash_of_addresses_and_ports(packet));
```

Only the sender sets it, and only `send_unreliable_many` queues. Between two network namespaces, a packet of 1 000 bytes every 10 ms beside bulk datagrams that exceed the link (queue of 100 ms), median wait and bulk throughput:

| Link | Without | With |
|---|---|---|
| 200 Mbit/s | 99 ms, 193 Mbit/s | 0.02 ms, 183 Mbit/s |
| 20 Mbit/s | 104 ms, 19 Mbit/s | 0.02 ms, 19 Mbit/s |
| 200 Mbit/s, 120 of them taken by others | 99 ms, 114 Mbit/s | 1 to 9 ms, 67 Mbit/s |
| 200 Mbit/s, others send 180 | 100 ms, 92 Mbit/s | 100 ms, 86 to 91 Mbit/s |
| no limit | 0.02 ms, 501 Mbit/s | 0.02 ms, 501 Mbit/s |

The 99th percentile on a full link (first two rows) is 5 to 8 ms, because the link is tried again and again for more. Traffic from outside the session that fills the link by itself cannot be helped from here (fourth row). Sending 200 Mbit/s took 3 to 4 % of a core instead of 1.3 %; without a full link the cost was the same.

### Lanes: several UDP flows for one session

Some networks cap each UDP flow, or send all of it down one of several links. `lanes` spreads the unreliable datagrams of a busy session over extra local ports:

```rust,ignore
let zudp = Zudp::default()
    .security(keypair)
    .lanes(3, |packet| hash_of_addresses_and_ports(packet));
```

The closure names the flow a payload belongs to; one flow stays in order on one lane, so many flows gain and a single one does not. Only the sender sets it, only `send_unreliable_many` spreads, and a lane is used only while the remote confirms it, so older remotes and NATs that admit one port keep the single flow.

`examples/lanes.rs` measures it. Between two network namespaces with a 200 Mbit/s limit per UDP flow and 1 500 Mbit/s offered over 64 flows: 189 Mbit/s without lanes, 670 with 3, 1 478 with 7. Without a limit 3 lanes cost about 2 % of 26 Gbit/s and 7 about 20 %, because batches get smaller: use few, and only where the network limits flows.

Lanes are about throughput. They lower latency only where a flow hits its own limit (a small packet beside 300 Mbit/s under that limit: 189 ms without lanes, 0.04 ms with 3); on a single full link they change nothing (50 ms either way), and on a free one there is nothing to gain.

## Congestion control

Built-in BBR-lite per peer — RTT-based, not loss-based, so it detects queue build-up before drops occur.

- RTT measured from Ping/Pong echo timestamps; EWMA smoothed.
- Pacing rate adjusts: backs off when `srtt > 1.25 × min_rtt`, probes up otherwise.
- 65 KB burst allowance covers typical game state syncs without any delay.
- Neither new sends nor retransmissions are delayed by pacing; the flow-control window bounds what is in flight.

```rust
// query congestion state on a conn
if let Some(rtt) = conn.srtt() {
    println!("RTT {rtt:?}");
}
if let Some(factor) = conn.congestion_factor() {
    if factor > 1.25 { /* consider reducing send rate */ }
}

// same on a multi-peer socket
if let Some(rtt) = socket.peer_srtt(peer_addr) { /* … */ }
```

## Observability

`ZudpSocket` and `ZudpConn` expose live stats with no lock contention (all atomics):

```rust
// Per-peer snapshot — None if the peer is not in the table.
if let Some(stats) = socket.peer_stats(peer_addr) {
    println!("RTT {:?}  pacing {} B/s", stats.srtt, stats.pacing_rate_bps);
    println!("rx {} B  tx {} B  retransmits {}", stats.rx_bytes, stats.tx_bytes, stats.retransmit_count);
}

// Engine-wide drop counters (monotonically increasing since socket creation).
let e = socket.engine_stats();
println!("rate-limited {} / peer-cap {} / forged {}",
    e.dropped_rate_limited, e.dropped_peer_cap, e.dropped_forged);
```

`dropped_peer_cap` increments each time the peer table is full and an LRU eviction occurs.
`dropped_forged` counts relayed frames whose relay-claimed sender did not match the session they authenticate into.
`dropped_xx_initiations` counts XX first messages an IK-only socket ignored.
`dropped_relay_unaccepted` counts relayed frames from a relay that was not accepted (see below).
A relay node also reports `relay_forwarded_packets` / `relay_forwarded_bytes`, `relay_dropped_rate_limited`, `relay_dropped_oversize`, `relay_unreachable` (of which `relay_denied`), `relay_sessions_evicted` and `relay_introductions`; one with an uplink to other relays also `relay_handed_over_packets` / `_bytes` and `relay_taken_over_packets` / `_bytes`.

## Hardening

All limits are enforced on the receive path, require no peer cooperation, and are configurable at build time:

```rust
// Per-IP rate limit for traffic nobody vouched for — token bucket, default
// 1000 pps / 200 burst.  Established peers (a Noise session, a punched path, or on
// a plain socket a peer whose Ping was seen) and Secure frames are never throttled;
// handshakes have their own budget of 20/s per network.  0.0 disables both.
Zudp::default().rate_limit(500.0) …

// Above this many handshake initiations per second (all sources), an initiator must
// first echo a cookie bound to its address (WireGuard-style), so spoofed floods never
// reach the key exchange; real peers pay one extra round trip.
Zudp::default().handshake_load_limit(1000.0) …

// Peer table cap — evicts the least recently seen of a random sample of peers when full.
// Only installed sessions count: an IK session waits aside until its first frame
// proves its address, so one-way initiations cannot push peers out.
Zudp::default().max_peers(512) …

// Per peer: streams with receive state (default 1 024) and memory held for frames out of
// order, waiting for the application or in incomplete messages (default 16 MiB); for all
// peers together (default 256 MiB).  Each frame counts its payload plus its bookkeeping.
Zudp::default().max_recv_streams(256).recv_buffer(4 << 20).recv_buffer_total(64 << 20) …

```

Every per-source limiter tracks at most 65 536 sources; beyond that, untracked sources share one budget. Handshake frames are charged only once they decode, and per source only under load; under load the address of an installed secure session has a handshake budget of its own, so rekeys of many sessions behind one NAT address never starve. A source network holds at most 16 half-open XX handshakes, and once half-open handshakes fill half their table every XX first message needs a cookie. A Nack lists at most 128 sequence numbers, and each NACKed frame is resent at most once per half round trip. `MtuAck` replies are limited to 10 per second per source network.

Logs at `info`, `warn` and `error` never carry peer addresses; those appear only at `debug` and `trace`.

Relay nodes add their own limits; see [Relay node](#relay-node).

Fragment bombs are also capped: `frag_total > 1 024` and more than 64 concurrent assemblies per (peer, stream) are rejected at the engine level before any allocation occurs.

## End-to-end encryption

Requires `features = ["security"]`. Uses Noise (XX, or IK when the peer's key is known) with X25519 DH and BLAKE2s, and ChaCha20-Poly1305 — the same cryptography as WireGuard — or AES-256-GCM when both ends run it in hardware. Mutual authentication: both sides verify each other's public key.

```rust
use zudp::{Keypair, Zudp};

// Generate a keypair once and persist it (e.g. to disk).
let keypair = Keypair::generate();

// Server — listen with security enabled.
let mut socket = Zudp::default()
    .port(7700)
    .security(keypair.clone())
    .listen::<Msg>()
    .await?;

// Client — connect; Noise XX handshake completes before connect() returns.
let mut conn = Zudp::default()
    .port(0)
    .security(Keypair::generate())
    .connect::<Msg>(server_addr)
    .await?;

// Send/recv API is identical — encryption is transparent.
conn.send(Msg::Ping).await?;
let pkt = conn.recv().await?;

// Peer key known in advance (pinned, or handed out by a coordinator): Noise IK,
// one round trip, the first message already encrypted to that key.
let conn = Zudp::default()
    .security(keypair)
    .connect_with_key::<Msg>(server_addr, server_public_key)
    .await?;
```

Keys rotate every 2 minutes like WireGuard's (`rekey_after` to change it): a one round trip IK handshake in the background replaces only the keys — streams and state carry on, no event is emitted and no frame is lost — and no key is ever used past 1.5 × that age or 2^64 − 2^13 − 1 frames.

The Noise handshake and one authenticated round trip complete inside `connect()` — both ends hold the session before the first `send()`. A multi-peer socket opens sessions with `socket.connect(addr)` the same way. Lost handshake datagrams are retransmitted; `connect()` fails with `Error::HandshakeTimeout` after `handshake_timeout` (default 5 s) and with `Error::KeyMismatch` when a pinned key does not match. Once the channel is established, **all** data — including unreliable datagrams — is wrapped in `Secure`; only handshake, discovery and MTU-probe frames travel in plaintext. A socket with a keypair drops plaintext data and returns `Error::NoSession` instead of sending in the clear. This includes Ping/Pong keepalives (which carry session IDs) and Nack frames (which expose sequence timing) — encrypting them prevents replay-based migration attacks and traffic analysis. NACK retransmits re-encrypt the original plaintext with a fresh nonce; the old ciphertext is never re-sent. Every secure session keeps an 8 192-bit anti-replay window: a replayed datagram is dropped, whatever it carries. A replayed IK initiation opens nothing: initiations carry a timestamp that must grow, and a session opened by one IK message is only installed (`Connected`, replacing any session at that address) once a frame under its keys proves the initiator receives there. `connect_with_key` returns only with a session authenticated by exactly the requested key.

The transport AEAD runs on [ring](https://crates.io/crates/ring) by default. The `aws-lc-rs` feature switches it, the cookie MAC, the random numbers and the handshakes' X25519 to [AWS-LC](https://crates.io/crates/aws-lc-rs) instead (X25519 about 2.2× faster than curve25519-dalek on x86-64, so a server completes about 80 % more handshakes per CPU second; a small-order public key, whose shared secret is all zeros, fails the handshake); it is additive (with both compiled, AWS-LC is used) and the wire format is the same, so either end can use either. Building AWS-LC needs a C compiler (clang or gcc), and CMake on targets without prebuilt support.

Under load, receive batches whose decryption is worth sharing out (about 10 µs of work per thread, estimated from size and cipher) are decrypted on several threads (`decrypt_threads`, default one per core up to 4) before the frames are handled one by one in arrival order: nothing is reordered and the replay window sees every frame exactly once. Cheaper batches are decrypted inline; with 1380-byte frames that means fewer than about 35 frames with ChaCha20-Poly1305 or about 95 with AES-256-GCM.

`pin_remote_key` may be called several times; any pinned key is accepted. Pins apply to every handshake on the socket, direct and relayed alike — a relay client pins the relay node and the peers it reaches through it.

Pins seed a key allowlist that can change while the socket runs. Build the socket with `key_policy(KeyPolicy::AllowList)` (pinning a key implies it; the list may start empty), then:

```rust
socket.allow_key(peer_key)?;                 // its next handshake succeeds
socket.revoke_key(peer_key)?;                // its sessions end now: Close sent, state dropped
socket.set_allowed_keys([key_a, key_b])?;    // replace the list atomically
let keys = socket.allowed_keys();            // Some(list), or None when any key is accepted
```

A revoked key's sessions end immediately on both sides, whatever path they take (direct, relayed, punched): the peer gets an authenticated `Close` and reports `Closed(Removed)`, the socket reports `Disconnected { reason: Removed }`, and its handshakes in progress fail. The default stays `KeyPolicy::AcceptAny`; there these methods fail with `Error::NoAllowlist` instead of silently restricting the socket. The same methods exist on `ZudpSender` (for a `ZudpConn`, use `conn.sender()`). Local policy only, nothing changes on the wire.

`handshake_mode(HandshakeMode::IkOnly)` makes a socket silent to anyone who does not already hold its static key, like a WireGuard peer. An XX first message would otherwise be answered with the responder's static key (encrypted only to the scanner's ephemeral key) and hold state until the third message; in IK-only mode it gets no answer, not even a cookie, and is only counted (`dropped_xx_initiations`); nor do `MtuProbe`s or frames for unknown sessions from anyone without a session. Peers connect with `connect_with_key` or through a relay with `connect_via`, pins are still checked on every initiation, and the socket itself fails `connect()` without a key with `Error::KeyRequired`. Nothing changes on the wire. An IK-only responder that restarted does not tell its peers (it tells strangers nothing); they find out by their peer timeout and connect again with IK.

## LAN discovery

Requires `features = ["discovery"]`.

```rust
use zudp::{Discovery, DiscoveryConfig};

#[derive(Archive, Serialize, Deserialize, Clone)]
struct GameInfo { name: String, players: u8 }

// advertise — responds to probes from scanners on the same LAN
let handle = Discovery::advertise(
    DiscoveryConfig::new("my-game", 7700)
        .meta(GameInfo { name: "Alice".into(), players: 3 })
)?;
handle.set_meta(GameInfo { name: "Alice".into(), players: 4 }); // hot-swap

// scan once — collect all peers that reply within a timeout
let peers = Discovery::scan_once::<GameInfo>(
    DiscoveryConfig::new("my-game", 0),
    Duration::from_millis(500),
).await?;

// scan continuously — yields each new peer exactly once
let mut stream = Discovery::scan_stream::<GameInfo>(
    DiscoveryConfig::new("my-game", 0),
).await?;
let peer = stream.next().await?;
// connect to peer.data_addr via Zudp::connect
```

`DiscoveryConfig` builder: `.discovery_port(u16)`, `.probe_interval(Duration)`, `.peer_ttl(Duration)`, `.probe_loopback(bool)`, `.probe_interfaces(bool)`, `.probe_targets(addrs)`, `.answer_public_sources(bool)`.

An advertiser answers only probes from loopback, private and link-local addresses unless `answer_public_sources(true)`, and at most `BEACONS_PER_SEC` (10) per second per source: a beacon is larger than a probe, so an advertiser reachable from the internet would otherwise reflect traffic.
Scans probe `255.255.255.255`, `127.0.0.1` and each interface's directed broadcast, plus any extra targets: same-host apps are found even where the OS blocks LAN broadcast (macOS Local Network privacy), and hosts on networks that drop broadcast can be asked by unicast.
`ScanStream::next_event()` yields `DiscoveryEvent::{Found, Updated, Lost, ProbeFailed}`: a peer that restarts (new `instance`) or changes its metadata is reported again, one that stops answering for `peer_ttl` is reported lost, and a probe target that cannot be sent to is reported once without ending the scan.
`AppId` is derived from the app name string via a stable FNV-1a hash.

## Relay and NAT traversal

Requires `features = ["security"]` for clients and `features = ["relay"]` for the relay node. Two peers behind NAT, both connected to a public relay node, talk through it with **end-to-end** Noise and move to a direct path when NAT allows.

```rust
// relay node — public, anyone may run one; the policy is mandatory
let relay = Zudp::default()
    .port(7800)
    .security(relay_keypair)
    .relay_node(RelayLimits::default(), |from: &[u8; 32], to: &[u8; 32]| allowed(from, to))
    .listen::<Msg>()
    .await?;

// bob — connects to the relay and accepts the sessions it delivers
let mut bob = Zudp::default()
    .security(bob_keypair)
    .accept_relayed_from(relay_addr)
    .listen::<Msg>()
    .await?;
bob.connect(relay_addr).await?;
let pkt = bob.recv().await?;              // pkt.from == PeerAddr::Relayed { relay, key: alice }
bob.send(reply, pkt.from).await?;
bob.punch(pkt.from)?;                     // bob trusts alice: allow a direct path

// alice — reaches bob by his static key
let alice = Zudp::default().security(alice_keypair).listen::<Msg>().await?;
alice.connect(relay_addr).await?;
let bob_handle = alice.connect_via(relay_addr, bob_public_key).await?;
alice.send(msg, bob_handle).await?;
alice.punch(bob_handle)?;
```

`Zudp::connect_via::<M>(relay, key)` does the same for a single-peer `ZudpConn`. See `examples/relay.rs`.

**How it works.** Alice's handshake with Bob and every frame of their session travel as opaque bytes inside Alice's and Bob's own secure sessions with the relay (`Via { to }` from Alice, `ViaFrom { from }` to Bob). The relay picks the session by static key; it cannot decrypt what it forwards. Identity comes from the Alice↔Bob handshake, not from the relay: a handshake whose authenticated key differs from the key the relay claims is aborted, and a frame whose session belongs to another peer than the one claimed is dropped (`dropped_forged`). Pinned keys apply as for direct peers. Relayed sessions get reliability, NACKs, fragmentation (at an MTU 66 bytes smaller, the relay overhead, capped so relayed frames fit the relays' default 1 500-byte `max_inner`), congestion control, keepalives, timeouts and peer events.

**Which relays may reach us.** Any direct peer could pretend to be a relay, so relayed frames are only accepted from relays we chose: a relay may always carry sessions we opened through it with `connect_via`, and may open new sessions toward us only when accepted with `accept_relayed_from(relay)` (builder or socket method). Everything else is dropped (`dropped_relay_unaccepted`). Sessions through one relay may fill at most half of `max_peers` (the least recently seen is evicted first), relayed handshake initiations are limited to 20 per second per relay, and each relay has its own budget of half-open handshakes (a quarter of `max_peers`), so a hostile relay cannot crowd out direct handshakes.

**Failing fast.** When the target is not connected to the relay, or the relay's policy refuses, the relay answers `Unreachable` at once: `connect_via` fails with `Error::Unreachable` and an established relayed session ends with `PeerEvent::Disconnected { reason: DisconnectReason::Unreachable }`. Denied and offline look exactly the same; but whoever the policy *lets* reach a client learns whether it is online, so choose the policy accordingly — there is no default, and a relay without a policy relays nothing.

**Hole punching** (allowed by default; `.punching(false)` disables it completely). Punching exchanges public addresses, so it only starts for peers the application trusts: automatically for pinned keys, otherwise once the application calls `socket.punch(peer)` (the approval then covers later sessions with that key). Both ends must approve — the relay only introduces two clients that both asked for each other, and tells each the public address it observes for the other. An introduction is only accepted within 10 s of our own request, one punch campaign runs per peer at a time, and addresses that are unspecified, multicast or broadcast are refused, as are private, link-local and loopback addresses unless the relay itself is on such a network. Both ends then send authenticated keepalives straight there. A direct path is only used after it is validated: an authenticated frame from a new address triggers an encrypted challenge sent *to* that address, and traffic moves (`PeerEvent::PathChanged { addr, path: Path::Direct(..) }`, same session and handle) only when the authenticated answer comes back *from* it — a frame replayed from a spoofed source cannot move the session, and a path that works in one direction only is never used. Once punched, everything of the session (NACKs and retransmits included) goes direct, so it survives the relay going away; a direct and a relayed session with the same peer can coexist. If the direct path goes silent for 3/5 of the peer timeout, traffic falls back to the relay (`PathChanged { path: Path::Relayed(relay) }`) without losing the session; while on the relay, approved peers retry the introduction every 30 s. Where NAT does not allow punching (symmetric NAT on both sides), the session stays on the relay, without errors.

### Relay node

A relay node is a secure socket with `.relay_node(limits, policy)`. It only ever sends to static keys that hold a session with it — never to an address a client names — so it cannot be used to reflect traffic. Budgets apply per client key, per source network (an IPv4 address or an IPv6 /64) and per prefix (IPv6 /48 or IPv4 address) for every frame a client sends; only frames the policy allows to a connected target are then charged to the whole node, and while the node's budget runs low the prefixes that used most of their own are turned away first. Sessions are capped per IPv6 /64, per IPv4 address (512 by default, for carrier-grade NAT) and per IPv6 /48, and a full session table makes room in its heaviest prefix (an IPv4 address weighs its sessions divided by 8): a newcomer whose prefix weighs at least as much as any other displaces its own prefix's least recently seen session, otherwise one of the heaviest prefixes pays. A flood from one allocation therefore displaces its own sessions first. Handshakes are budgeted as on any socket, so rotating addresses inside an allocation buys nothing. A client's pending introductions are released when its session ends.

| Limit (`RelayLimits`) | Default | When exceeded |
|---|---|---|
| `packet_rate` / `byte_rate` per client key | 2 000 frames/s (burst 400), 4 MB/s (burst 1 MB) | dropped, `relay_dropped_rate_limited` |
| `ip_packet_rate` / `ip_byte_rate` per source network | 4 000 frames/s (burst 800), 8 MB/s (burst 2 MB) | dropped, `relay_dropped_rate_limited` |
| `prefix_packet_rate` / `prefix_byte_rate` per IPv6 /48 (IPv4 address) | 8 000 frames/s (burst 1 600), 16 MB/s (burst 4 MB) | dropped, `relay_dropped_rate_limited` |
| `total_packet_rate` / `total_byte_rate` whole node | 50 000 frames/s (burst 10 000), 50 MB/s (burst 10 MB); heavy prefixes shed first below a quarter of the burst | dropped, `relay_dropped_rate_limited` |
| `max_inner(bytes)` | 1 500 | dropped, `relay_dropped_oversize` |
| `max_sessions_per_ip(per_network, per_prefix)` | 64 per IPv6 /64, 256 per IPv6 /48 | that scope's least recently seen session evicted, `relay_sessions_evicted` |
| `max_sessions_per_ipv4(sessions)` | 512 per IPv4 address | that address's least recently seen session evicted, `relay_sessions_evicted` |
| full session table (`max_peers`) | 1 024 | the heaviest prefix's least recently seen session evicted, `relay_sessions_evicted` |
| introduction requests | 4/s (burst 16) per client key; pending: 16 per client, 64 per network, 256 per IPv6 /48 (own oldest evicted), 4 096 total (heaviest prefix makes room) | ignored |
| `Unreachable` answers | 10/s (burst 20) per client key | not sent |
| `max_peers` (socket-wide) | 1 024 | LRU eviction of clients |
| relayed handshake initiations (client side) | 5/s per relayed peer; 20/s per relay for peers without a session | dropped, `dropped_rate_limited` |
| handshakes per source network (socket-wide, under load) | 20/s | dropped, `dropped_rate_limited` |

The policy (`RelayPolicy`, or any `Fn(&[u8; 32], &[u8; 32]) -> bool`) is consulted for every relayed frame and introduction and can be replaced at runtime with `socket.set_relay_policy(Some(Arc::new(policy)))`; `None` relays nothing.

### Several relay nodes

A socket keeps one session per remote key, so a client is connected to one relay node. Relay nodes that share their clients reach each other's over a link the application owns:

```rust
struct Uplink { /* a bounded queue per other relay */ }

impl zudp::RelayUplink for Uplink {
    // Allowed by the policy, within the budgets, and `to` has no session here.
    fn forward(&self, from: &[u8; 32], to: &[u8; 32], inner: Bytes) -> bool {
        self.queue_for_the_relay_serving(to, from, inner) // false: `Unreachable`
    }
    fn introduce(&self, from: &[u8; 32], to: &[u8; 32], observed: SocketAddr) { /* same */ }
}
relay.set_relay_uplink(Some(Arc::new(uplink)));

// What another relay handed over, once the application checked who sent it and the pair:
let sender = relay.sender();
if sender.relay_deliver(from, to, inner).await == RelayDelivery::Unreachable {
    // tell that relay, which calls `relay_unreachable(from, to)`
}
sender.relay_introduce(from, to, observed).await;
```

- The uplink is asked from the engine: queue and return, dropping when the queue is full. Carry frames unreliably: they are datagrams of a session with its own loss recovery. `ZudpSender::send_unreliable_whole` sends a message above the MTU in one datagram instead of retransmitted fragments.
- `relay_deliver` and `relay_introduce` do **not** ask the policy: the application answers for the relay they came from and for the pair. A delivered frame only goes to a session of this node and never to its uplink, so frames cannot loop.
- The relay a frame enters charges the client, its network, its prefix and its own node budget; the one that delivers it charges a budget of the sender's key at the per-key rate and its own node budget.
- Introductions work as within one relay: a client learns the other's address only when both asked, each through its own relay.
- Clients notice nothing: the wire is the same, and each end addresses the other through its own relay.

### Threat model

The relay **sees**: the static keys of its own clients and their public addresses; who talks to whom, when, how often and how much (frame sizes and timing); who asked to be introduced to whom.

The relay **cannot**: read anything (end-to-end AEAD under keys it never holds); forge a frame or a sender (the end-to-end handshake authenticates the peer, the claimed sender is checked against it); replay frames (anti-replay window); impersonate a peer (Noise XX / IK, plus pins); redirect a session to another address (a new direct path has to answer an encrypted challenge at that address); open sessions toward clients that did not accept it; learn a client's address for a client that did not approve punching to that peer.

The relay **can**: drop, delay or reorder traffic (a denial of service any on-path router has), and end a relayed session early — an `Unreachable` ends a session that has no direct path, and a forged `SessionUnknown` triggers a re-handshake — which is no more than dropping its traffic would do; lie in an introduction, which makes the clients send a few authenticated probes and one challenge to a plausible wrong address and then stay on the relay. A relayed session is bound to the relay it was opened through (and to that relay's address as the client sees it).

## Network migration

When a peer's address changes (Wi-Fi → mobile, DHCP renew, VPN toggle, NAT rebinding), the session follows it: secure sessions by the session index in every encrypted frame, plain sessions by the engine instance id in keepalive Pings. The other side emits `PeerEvent::Migrated` — no reconnect, no application-level handling required. A secure session only moves once the new address answered an encrypted `PathChallenge` sent to it (one round trip; frames arriving meanwhile are delivered under the old address), so nobody holding or replaying the session can aim its traffic at another host.

## Reconnects and peer lifecycle

```rust
let mut events = socket.events();
while let Ok(event) = events.recv().await {
    match event {
        zudp::PeerEvent::Connected { addr, key } => { /* new session */ }
        zudp::PeerEvent::Reset { addr, key } => { /* remote restarted: resend state */ }
        zudp::PeerEvent::Migrated { from, to } => { /* same session, new address */ }
        zudp::PeerEvent::PathChanged { addr, path } => { /* relayed session punched / fell back */ }
        zudp::PeerEvent::Disconnected { addr, reason } => { /* timed out / removed / closed */ }
        _ => {}
    }
}
```

- A peer silent for `peer_timeout` (default 3 × keepalive) is dropped; `ZudpConn::recv()` then fails with `Error::PeerTimeout`.
- A remote that restarts on the same address gets a fresh session (`Reset`) instead of having its frames discarded as stale.
- If a secure server restarts, a connected client re-handshakes automatically and emits `Reset` (an IK-only server says nothing to strangers, so its clients notice by their peer timeout instead).
- `remove_peer(addr)` drops a peer immediately, together with dials of its key still in progress.
- A secure socket keeps at most one session per remote static key, direct or relayed. Dialing a multi-homed peer at all its addresses at once (`connect_with_key` per address) returns one handle for every dial, the first path that answered, and no message is lost to the other handshakes; `connect_via` to a key already held directly returns the direct handle; when both ends dial each other at once, they settle on one session. A peer that restarts and dials back from a new address replaces its old session at once: `Disconnected { reason: Replaced }` for the old handle, `Connected` for the new one.
- Secure sessions end gracefully: `remove_peer`, `close()` and dropping the socket send the peer a few authenticated `Close` frames (best effort, no retransmission), so it drops the session at once with `DisconnectReason::Closed(CloseReason::Removed | Shutdown)` instead of waiting for `peer_timeout`, and `ZudpConn::recv()` fails with `Error::PeerClosed`. A conn whose own socket drops the session (removed, a revoked key, evicted) fails with `Error::PeerRemoved`, and one whose relayed peer becomes unreachable with `Error::Unreachable`. `ZudpSocket::close().await` (also on `ZudpConn`) ends every session and waits for the socket to take each notice, about 8 µs per session; dropping the last handle only hands the notices to a task on the current tokio runtime (outside one it tells the first 64 sessions and stops), so dropping never blocks. A `Close` is only accepted inside the session it ends: a plaintext or forged one is dropped, and one replayed against a later session with the same peer ends nothing. Plain sockets have no close. `ZudpConn::recv()` learns the end from the peer's own state, so it never misses it, however many events other peers produce.

Direct connections work for client→server topologies where the server has a public IP. Peers that are both behind NAT connect through a relay node (see [Relay and NAT traversal](#relay-and-nat-traversal)).

## Wire version 6

`WIRE_VERSION` is 6; peers on another version ignore each other's handshakes. Changes from 5:

- Reliable streams are acknowledged and flow-controlled: `Ack` (`0x16`: `[next: u64][window: u32][stream_id: u16]`) reports the first sequence number not received and how many frames the receiver takes from there. A sender keeps every frame until it is acknowledged, never has more than the window in flight, and waits for room, so a version 5 receiver, which never acknowledges, would stall it: the version changes. Without security there is no version check, so plain sockets of both versions must not be mixed. Like every plaintext frame, a plain socket's `Ack` is not authenticated: whoever can send from the peer's address can acknowledge frames that never arrived (they are lost) or close the window (the stream stalls).

Close reason 3 (*replaced*: the sender keeps another session with the same key) was added without a version change: a receiver that does not know it reports `CloseReason::Other(3)` and ends the session all the same.

Changes from 4 to 5:

- Every Noise handshake uses the prologue `"zudp" ‖ WIRE_VERSION`, so keys of two wire versions never match whatever the version byte says.
- An IK initiation ends with a 16-byte `mac1` keyed by the responder's static key (WireGuard's `mac1`): without it the responder does no Diffie-Hellman and sends nothing, not even a cookie.
- Direct sessions validate a new address with `PathChallenge` / `PathResponse` before moving to it, as relayed sessions already did.

Changes from 3 to 4:

- Session indexes are 32 bits: a `Secure` frame carries 13 bytes of trailer plus the 16-byte tag, so a sealed datagram is 30 bytes larger than its payload (WireGuard: 32).
- Handshake hellos carry a capability byte; sessions run AES-256-GCM when both ends have AES instructions and ChaCha20-Poly1305 otherwise (`Zudp::aes_gcm(false)` opts out, `peer_cipher` tells which one a session uses).
- Noise IK (handshake steps 4 and 5) for `connect_with_key`, relayed sessions (`connect_via`) and rekeys; sessions rekey every `rekey_after` (default 120 s).
- `Close` (`0x15`, inside `Secure` only) ends a session on purpose. Added without a version bump: a receiver that does not know it drops the inner frame and falls back to its peer timeout.

Changes from 2 to 3: the plaintext, socket-wide `Relay` frame is gone; relayed sessions use `Via` (`0x06`), `ViaFrom` (`0x0E`) and `Unreachable` (`0x0F`), hole punching uses `IntroRequest` (`0x10`) and `Intro` (`0x11`), direct paths are validated with `PathChallenge` (`0x12`) / `PathResponse` (`0x13`), all only inside a `Secure` frame; Secure frames are checked against an anti-replay window; peers are addressed by `PeerAddr` (see [Addressing peers](#addressing-peers)).

## License

MIT
