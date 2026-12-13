#!/usr/bin/env bash
# Builds ztun and runs bench.sh REPS times inside an unprivileged user+mount
# namespace, then prints the median table. Tools come from nixpkgs when `nix`
# is available; otherwise they must be on PATH.
#
#   ./run.sh                         # all modes + boringtun + wireguard-go, 3 reps
#   REPS=1 DUR=3 MODES=zudp-secure SKIP_WG=1 ./run.sh
#   NETEM="delay 10ms loss 0.5%" ./run.sh
#   ZTUN_QUEUES=1 ./run.sh           # single-queue TUN for the ztun modes
#   ZTUN_FEATURES=aws-lc-rs ./run.sh # zudp on AWS-LC instead of ring
#   ZTUN_DECRYPT_THREADS=1 ./run.sh  # decrypt every receive batch inline
#   ZTUN_AES=0 ./run.sh              # ChaCha20-Poly1305 instead of AES-256-GCM
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
REPS=${REPS:-3}
# TUN queues per ztun process (see src/main.rs); every ztun mode gets the same.
export ZTUN_QUEUES=${ZTUN_QUEUES:-4}
OUT_ROOT=${OUT_ROOT:-$HERE/results/$(date +%Y%m%d-%H%M%S)}

cargo build --release --manifest-path "$HERE/Cargo.toml" ${ZTUN_FEATURES:+--features "$ZTUN_FEATURES"}

TOOLS="iperf3 iproute2 iputils util-linux procps coreutils boringtun wireguard-tools wireguard-go"
have_tools() {
  for t in iperf3 ip tc ping nsenter unshare pkill wg boringtun-cli wireguard-go; do
    command -v "$t" >/dev/null || return 1
  done
}
run() {
  # Inside `nix develop` (or with the tools installed) everything is on PATH already.
  if command -v nix >/dev/null && ! have_tools; then
    nix shell $(printf 'nixpkgs#%s ' $TOOLS) -c "$@"
  else
    "$@"
  fi
}

for r in $(seq 1 "$REPS"); do
  run env OUT="$OUT_ROOT/r$r" unshare -Urm --propagation private bash "$HERE/bench.sh" </dev/null
done
python3 "$HERE/summarize.py" "$OUT_ROOT"
echo "raw results: $OUT_ROOT"
