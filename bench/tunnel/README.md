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
