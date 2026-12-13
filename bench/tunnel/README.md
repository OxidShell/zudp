# Tunnel benchmark

Measures zudp as the data plane of an L3 tunnel and compares it with userspace
WireGuard (boringtun, wireguard-go) under identical conditions.

Two network namespaces are joined by a veth pair; `ztun` (this crate) forwards
packets between a TUN device and the transport under test. iperf3 (TCP, cubic,
1 and 4 streams) and ping (idle and under load) run through the tunnel.
Everything runs unprivileged inside a user namespace. Linux only.

```sh
./run.sh                                         # all modes, 3 reps, 10 s each
REPS=1 DUR=3 MODES="raw zudp-secure" SKIP_WG=1 ./run.sh
NETEM="delay 10ms loss 0.5%" ./run.sh            # WAN-like path on both veth ends
```

`nix develop` at the repository root gives a shell with every tool, the Rust
toolchain and the profilers (`perf`, `samply`, `flamegraph`, `pidstat`, `strace`).
Outside it, `run.sh` pulls the tools from nixpkgs when `nix` is available; otherwise put
`iperf3 ip tc ping nsenter unshare pkill wg boringtun-cli wireguard-go` on PATH.

| Mode | Transport |
|---|---|
| `raw` | plain UDP socket, no framing, no crypto: floor of the TUN/syscall path |
| `zudp` | zudp unreliable datagrams, no security |
| `zudp-secure` | zudp unreliable datagrams over Noise |
| `zudp-reliable`, `zudp-secure-reliable` | zudp reliable stream 0 (TCP-over-reliable; expected to collapse under loss) |
| `boringtun`, `wireguard-go` | reference WireGuard implementations |

Kernel WireGuard is not covered: creating a `wireguard` link needs the module
loaded, which an unprivileged run cannot do.

The table prints medians across reps. All tunnels share the TUN MTU (1380). The
ztun modes read and write the TUN device one packet per syscall, from
`ZTUN_QUEUES` (default 4 in `run.sh`) multi-queue file descriptors, each with
its own sending and writing task; every ztun mode gets the same queues.
`raw` sends one datagram per syscall and is the naive floor, not a ceiling: the
zudp modes batch (`send_unreliable_many` with UDP GSO, `recvmmsg` with GRO).
boringtun uses one queue; wireguard-go uses its own TUN code, which already
offloads segmentation (TSO/GRO). On the same host the ceiling is the TUN path,
not the network.

## Results

32-core host, same machine, TUN MTU 1380, medians of 3 × 10 s, AES-256-GCM
negotiated by zudp (the CPU has AES-NI; WireGuard is always ChaCha20-Poly1305):

```sh
REPS=3 DUR=10 ./run.sh
```

| impl | ping idle ms | ping load ms | TCP1 Gb/s | TCP4 Gb/s |
|---|---|---|---|---|
| raw UDP | 0.075 | 0.65 | 6.54 | 6.70 |
| zudp plain | 0.075 | 0.48 | 8.86 | 14.84 |
| **zudp secure** | 0.083 | **0.29** | **11.03** | **11.75** |
| zudp reliable | 0.084 | 0.26 | 4.84 | 5.71 |
| zudp secure reliable | 0.087 | 0.28 | 4.29 | 5.65 |
| boringtun | 0.054 | 0.88 | 3.54 | 3.38 |
| wireguard-go | 0.088 | 1.62 | 4.11 | 4.07 |

zudp secure moves 2.7× wireguard-go's and 3.1× boringtun's TCP throughput with
a third of wireguard-go's latency under load. Before this round (same host and
harness, one task per tunnel, one packet per syscall) zudp secure did 2.32 Gb/s
with 1.76 ms under load.

The same with a WAN-like path, 10 ms delay and 0.5 % loss on each veth end,
medians of 2 × 10 s:

```sh
NETEM="delay 10ms loss 0.5%" REPS=2 DUR=10 ./run.sh
```

| impl | ping idle ms | ping load ms | ping loss % | TCP1 Gb/s | TCP4 Gb/s |
|---|---|---|---|---|---|
| veth, no tunnel | 20.13 | 20.01 | 1.0 | 0.08 | 9.17 |
| raw UDP | 20.11 | 20.07 | 6.4 | 0.49 | 1.00 |
| zudp plain | 20.12 | 20.14 | 0.9 | 0.04 | 13.24 |
| **zudp secure** | 20.14 | **20.11** | 1.3 | 0.04 | **11.69** |
| zudp reliable | 20.75 | 62.83 | 81.0 | — | — |
| zudp secure reliable | 20.55 | 84.39 | 80.5 | — | — |
| boringtun | 20.09 | 20.06 | 0.9 | 0.01 | 0.99 |
| wireguard-go | 20.12 | 20.13 | 0.7 | 0.01 | 0.04 |

Read the throughput columns with care: netem drops and delays whole kernel
packets, and a UDP GSO send (zudp, and the veth baseline's TSO) is one kernel
packet for up to ~45 datagrams until the veth peer, so batched senders see far
fewer loss events per byte than one-datagram-per-syscall senders. One cubic
flow at 20 ms RTT and 0.5 % loss is loss-bound below 0.1 Gb/s whatever the
tunnel; TCP4 numbers swing widely between runs. The latency columns are the
meaningful part.

Unreliable tunnels add no latency over the path; the reliable modes run TCP
over a reliable stream and stall under loss, as expected: reliable streams are
for control traffic, not for carrying a tunnel.

### Parallel decryption and the AWS-LC backend

Same host and harness, `zudp-secure` only, medians of 5 × 10 s, AES-256-GCM, 4 TUN
queues, desktop session running (TCP1 is bimodal on this host, about 8 or 11 Gb/s per
run, whatever the build):

```sh
REPS=5 MODES=zudp-secure SKIP_WG=1 ./run.sh                          # parallel, ring
REPS=5 MODES=zudp-secure SKIP_WG=1 ZTUN_DECRYPT_THREADS=1 ./run.sh   # inline
REPS=5 MODES=zudp-secure SKIP_WG=1 ZTUN_FEATURES=aws-lc-rs ./run.sh  # parallel, AWS-LC
```

| build | ping idle ms | ping load ms | TCP1 Gb/s | TCP4 Gb/s |
|---|---|---|---|---|
| before (inline decryption, ring) | 0.086 | 0.44 | 8.51 | 11.21 |
| inline (`decrypt_threads` 1), ring | 0.090 | 0.47 | 8.56 | 11.70 |
| parallel (4 threads), ring | 0.085 | 0.44 | 8.24 | 12.41 |
| inline, AWS-LC | 0.083 | 0.72 | 8.90 | 11.35 |
| parallel (4 threads), AWS-LC | 0.081 | 0.54 | 7.92 | 12.80 |

Parallel decryption lifts the four-flow case by about 10 %; one flow is not bound by
decryption (no ztun thread is saturated during TCP1), so it does not move. AWS-LC seals
and opens AES-256-GCM about 15–20 % faster than ring (`cargo bench --features
bench-internals[,aws-lc-rs] --bench datapath`: 1380 B open 205 → 173 ns, seal 233 →
193 ns) and ChaCha20-Poly1305 at the same speed.

## Profiling

`ZTUN_WRAP` runs each ztun under a command, inside the namespaces, e.g. a profiler. With
`kernel.perf_event_paranoid=2` only user space can be sampled, call chains need
`--user-callchains`, and the locked-memory budget fits one `perf record` at a time, so a
wrapper that profiles one end and execs the other is the practical shape:

```sh
nix develop
# wrap.sh: [ "$2" = za ] || exec "$@"; exec perf record -e cycles:u -F 499 \
#   --call-graph dwarf,8192 --user-callchains -o za.data -- "$@"
ZTUN_WRAP=$PWD/wrap.sh REPS=1 MODES=zudp-secure SKIP_WG=1 ./run.sh
perf script -i za.data | inferno-collapse-perf | inferno-flamegraph > za.svg
```

### Where one TCP flow spends its time

One iperf3 flow, zudp-secure with AES-256-GCM and ring, parallel decryption on, 8 s of
TCP1 (about 8 Gb/s), per-thread CPU from `/proc` and `pidstat`:

- Receiving end: 275 % CPU, two thirds of it in the kernel.  The busiest thread (74 %,
  67 % system) is the one writing packets to the TUN device: one `write` per packet, and
  the kernel delivers each packet to the TCP socket of iperf3 inside that call.  The
  three decryption threads use 18 % each; tokio workers 30–45 % each, with 15–25 k
  wake-ups per second per thread.
- Sending end: 220 % CPU spread over five workers (35–45 % each, 40–55 k wake-ups per
  second each) and the main thread (28 %, 130–170 k wake-ups per second); one TUN `read`
  per packet.
- In user space (`cycles:u`), nothing dominates: AES-GCM is 15 % of the receiver's user
  time and 13 % of the sender's, the engine loop 25–30 %, tokio parking and waking about
  20 %, session lookups 5 %.  Under `strace -c` (10× slower, so only the mix counts) the
  receiver's calls are futex, `sched_yield` (idle rayon threads), one `write` per packet
  and `sendmsg`; the sender's are futex and one TUN `read` per packet.

No single thread is saturated, so one flow is bound by the per-packet path through the
kernel (one TUN syscall per packet each way, plus wake-ups between the stages), not by
zudp's crypto or framing.  The fix that would move it is in the tunnel, not in zudp: TUN
offloads (`IFF_VNET_HDR` with TSO/GRO, as wireguard-go and Tailscale use) to read and
write 64 KB super-packets instead of 1380-byte packets.

TCP1 stays bimodal (about 8 or about 11 Gb/s per run) with one TUN queue, with inline
decryption, and with everything pinned to one CCD of this two-CCD Ryzen 9 9950X3D, so it
does not come from the queue choice, from decryption, or from crossing CCDs alone.
Pinning does matter for several flows: with the whole benchmark pinned to one CCD
(`taskset -c 0-7,16-23 ./run.sh`) TCP4 rises to 19–20 Gb/s (V-cache CCD) and 16–18 Gb/s
(other CCD), from 12–13 Gb/s unpinned.

### Sharing out decryption only when it pays

Parallel decryption now hands a batch to other threads only when each gets at least
about 10 µs of AEAD work, estimated from the batch's bytes and cipher (1380 B frames:
from about 95 frames with AES-256-GCM, about 35 with ChaCha20-Poly1305).  Medians of
5 × 10 s; CPU is the mean user + system seconds of each ztun per run (whole run: pings,
TCP1 and TCP4), taken by a `ZTUN_WRAP` script that runs ztun under bash's `time`:

```sh
REPS=5 MODES=zudp-secure SKIP_WG=1 ZTUN_WRAP=$PWD/timewrap.sh ./run.sh             # AES-256-GCM
REPS=5 MODES=zudp-secure SKIP_WG=1 ZTUN_WRAP=$PWD/timewrap.sh ZTUN_AES=0 ./run.sh  # ChaCha20
```

| build | cipher | ping idle ms | ping load ms | TCP1 Gb/s | TCP4 Gb/s | rx CPU s | tx CPU s |
|---|---|---|---|---|---|---|---|
| every batch of 16+ shared | AES-256-GCM | 0.097 | 0.50 | 8.21 | 12.66 | 83.6 | 63.4 |
| work-based | AES-256-GCM | 0.082 | 0.65 | 8.58 | 12.69 | 75.2 | 60.9 |
| every batch of 16+ shared | ChaCha20-Poly1305 | 0.085 | 0.43 | 8.09 | 12.22 | 86.5 | 69.2 |
| work-based | ChaCha20-Poly1305 | 0.094 | 0.36 | 8.04 | 12.69 | 88.7 | 69.9 |

With AES-256-GCM the receiving end uses 10 % less CPU for the same throughput; with
ChaCha20-Poly1305 nothing changes.  Ping under load varies between 0.2 and 1.5 ms run
to run on this host in every build.

### Kernel side of one flow

With `kernel.perf_event_paranoid=-1` (`perf record -g -p <ztun and iperf3 pids>`, 5 s of
TCP1, AES-256-GCM): 59–64 % of the samples are in the kernel.  Inclusive shares: TUN
writes on the receiving end 21–26 % (of which the TCP receive path of the iperf3 socket,
`tcp_v4_rcv`, 12–18 %), iperf3's `tcp_recvmsg` 10 %, UDP sends 7–8 % (of which the
`cake` qdisc on the veth 4–5 %), scheduling 5–8 %, futex 6 %, softirq 4–5 %, TUN reads
4 %, AES-GCM 6–7 %, `recvmmsg` 2 %.

The two TCP1 levels are two receive regimes.  Fast runs (about 11 Gb/s) keep a short
queue (RTT about 0.6 ms, cwnd about 1 MB) and iperf3 is busy enough to own its socket
while packets arrive, so they go to its backlog and iperf3 runs much of the TCP receive
work (`__release_sock` 3 %).  Slow runs (about 8 Gb/s) settle with a standing queue
(RTT 1.8–3.3 ms, cwnd 2–3 MB): iperf3 waits in `sk_wait_data`, the TUN writer runs the
whole TCP receive path itself (17 % instead of 12 %) and wakes it for every packet, and
spinning on the socket lock doubles (3.5 % against 1.5 %), with 20 % more context
switches system-wide.  Which regime a run falls into does not follow the TUN queue,
the decryption mode or the CCD.
