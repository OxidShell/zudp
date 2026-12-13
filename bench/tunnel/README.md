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

`run.sh` pulls the tools from nixpkgs when `nix` is available; otherwise put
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

The table prints medians across reps. All tunnels share the TUN MTU (1380) and
one packet per syscall on the TUN side, so on the same host the ceiling is the
TUN path, not the network; compare against `raw` and the WireGuard rows.
