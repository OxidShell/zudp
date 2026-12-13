#!/usr/bin/env bash
# Tunnel benchmark: two network namespaces joined by a veth pair, one L3 tunnel
# on top, iperf3 + ping through it. Runs unprivileged inside a user namespace;
# use ./run.sh, which provides the tools and the namespace.
#
# Env:
#   MODES    ztun modes to run (default: all)
#   SKIP_WG  set to skip boringtun / wireguard-go
#   NETEM    netem args applied to both veth ends, e.g. "delay 10ms loss 0.5%"
#   DUR      seconds per iperf3 run (default 10)
#   OUT      results directory
#   ZTUN_WRAP command ztun runs under, e.g. a profiler: `$ZTUN_WRAP ztun <tun> ...`
set -u

# Resolve every tool now: /run is replaced by a tmpfs below (wireguard UAPI
# sockets live in /run/wireguard), which hides /run/current-system on NixOS.
need() { command -v "$1" || { echo "missing tool: $1" >&2; exit 1; }; }
IP=$(need ip); TC=$(need tc); NSE=$(need nsenter); UNS=$(need unshare)
IPERF=$(need iperf3); PING=$(need ping); PKILL=$(need pkill); SLEEP=$(need sleep)
MOUNT=$(need mount); MKDIR=$(need mkdir)
if [ -z "${SKIP_WG:-}" ]; then
  WG=$(need wg); BTUN=$(need boringtun-cli); WGGO=$(need wireguard-go)
fi
HERE=$(cd "$(dirname "$0")" && pwd)
ZTUN=$HERE/target/release/ztun
[ -x "$ZTUN" ] || { echo "build first: cargo build --release" >&2; exit 1; }
MTU=1380
DUR=${DUR:-10}
OUT=${OUT:-$HERE/results}

$MOUNT -t tmpfs none /run && $MKDIR -p /run/wireguard
$MKDIR -p "$OUT"

$UNS -n $SLEEP infinity & PA=$!
$UNS -n $SLEEP infinity & PB=$!
$SLEEP 0.3
A() { $NSE -t $PA -n "$@"; }
B() { $NSE -t $PB -n "$@"; }

A $IP link add va type veth peer name vb
A $IP link set vb netns $PB
A $IP addr add 10.0.0.1/24 dev va; A $IP link set va up; A $IP link set lo up
B $IP addr add 10.0.0.2/24 dev vb; B $IP link set vb up; B $IP link set lo up

if [ -n "${NETEM:-}" ]; then
  A $TC qdisc add dev va root netem $NETEM || echo "FAIL netem"
  B $TC qdisc add dev vb root netem $NETEM || echo "FAIL netem"
fi

cfg_if() { # ns ifname addr
  $1 $IP addr add $3/24 dev $2; $1 $IP link set $2 mtu $MTU up
}

measure() { # name dst
  local name=$1 dst=$2
  B $PING -c 300 -i 0.005 -q $dst > "$OUT/$name.ping_idle" 2>&1
  A $IPERF -s -D -1 -B $dst >/dev/null 2>&1; $SLEEP 0.3
  B $PING -c $((DUR*50)) -i 0.02 -q $dst > "$OUT/$name.ping_load" 2>&1 &
  local pp=$!
  B $IPERF -c $dst -t $DUR -C cubic -J > "$OUT/$name.tcp.json" 2>&1
  wait $pp
  A $IPERF -s -D -1 -B $dst >/dev/null 2>&1; $SLEEP 0.3
  B $IPERF -c $dst -t $DUR -P 4 -C cubic -J > "$OUT/$name.tcp4.json" 2>&1
  echo "done $name"
}

# Backgrounded shell functions run in a subshell, so `kill $!` would miss the
# tunnel process: stop tunnels by exact process name instead.
run_ztun() { # mode
  local m=$1
  A ${ZTUN_WRAP:-} $ZTUN za $m listen 5000 & local a=$!
  $SLEEP 0.3
  B ${ZTUN_WRAP:-} $ZTUN zb $m connect 10.0.0.1:5000 & local b=$!
  $SLEEP 1
  cfg_if A za 10.9.0.1; cfg_if B zb 10.9.0.2
  $SLEEP 0.5
  B $PING -c 3 -i 0.2 -q 10.9.0.1 >/dev/null 2>&1 || echo "FAIL $m unreachable"
  measure "$m" 10.9.0.1
  $PKILL -x ztun; wait $a $b; $SLEEP 0.5
}

run_wg() { # name kind
  local name=$1 kind=$2 a b
  if [ "$kind" = boringtun ]; then
    A $BTUN wga --foreground --disable-drop-privileges >/dev/null 2>&1 & a=$!
    B $BTUN wgb --foreground --disable-drop-privileges >/dev/null 2>&1 & b=$!
  else
    A $WGGO -f wga >/dev/null 2>&1 & a=$!
    B $WGGO -f wgb >/dev/null 2>&1 & b=$!
  fi
  $SLEEP 1
  local ka kb
  ka=$($WG genkey); kb=$($WG genkey)
  A $WG set wga private-key <(echo $ka) listen-port 51820 peer $(echo $kb | $WG pubkey) allowed-ips 10.9.0.2/32 endpoint 10.0.0.2:51820
  B $WG set wgb private-key <(echo $kb) listen-port 51820 peer $(echo $ka | $WG pubkey) allowed-ips 10.9.0.1/32 endpoint 10.0.0.1:51820
  cfg_if A wga 10.9.0.1; cfg_if B wgb 10.9.0.2
  B $PING -c 3 -i 0.2 -q 10.9.0.1 >/dev/null 2>&1 || echo "FAIL $name unreachable"
  measure "$name" 10.9.0.1
  $PKILL -x boringtun-cli; $PKILL -x wireguard-go; wait $a $b; $SLEEP 0.5
  rm -f /run/wireguard/*
}

measure baseline-veth 10.0.0.1
for m in ${MODES:-raw zudp zudp-secure zudp-reliable zudp-secure-reliable}; do run_ztun $m; done
if [ -z "${SKIP_WG:-}" ]; then
  run_wg boringtun boringtun
  run_wg wireguard-go wggo
fi
$PKILL -x iperf3
kill $PA $PB
