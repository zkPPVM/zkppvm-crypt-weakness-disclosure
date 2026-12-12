#!/usr/bin/env bash
# End-to-end demo.
#
# Usage:
#   ./scripts/demo.sh                    # run all demos + performance measurement
#   ./scripts/demo.sh rsa-trial-division 0x1         # run the four steps of a single demo
#   ./scripts/demo.sh dsa-nonce-reuse-61bit 0x1   # 61-bit DSA demo (four steps)
#
# Each demo is four independent commands: commit -> derive -> prove -> verify.
# Default is succinct receipt; RISC0_DEV_MODE is unset, no fake receipt.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# macOS CommandLineTools has no Metal compiler; risc0-sys needs it for Rust builds.
if [ "$(uname -s)" = "Darwin" ] && ! xcrun --find metal >/dev/null 2>&1; then
  "$ROOT/scripts/macos_metal_stub.sh" >/dev/null || true
  export PATH="$ROOT/.risc0-tools:$PATH"
fi
PROVER=./target/release/prover
VERIFIER=./target/release/verifier
SEED=${2:-${SEED:-0x1}}
export RISC0_PROVER=local
unset RISC0_DEV_MODE || true

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  sed -n '2,11p' "$0"
  exit 0
fi

if [ ! -x "$PROVER" ] || [ ! -x "$VERIFIER" ]; then
  cargo build --release -q
fi

# The four steps of a single demo. The verifier derives x and its own CheckOutput and re-derives
# them during verify; it does not read the claim file written by the prover.
run_demo() {
  local demo="$1"
  local seed="$2"
  local ch="artifacts/$demo.challenge.json"
  local prefix="artifacts/$demo"
  local commit d
  mkdir -p artifacts

  echo
  echo "== $demo / ① commit =="
  commit="$("$PROVER" commit --demo "$demo")"
  echo "$commit"
  d="$(echo "$commit" | sed -n 's/^P_digest=\([^ ]*\).*/\1/p' | head -1)"
  if [ -z "$d" ]; then
    echo "$demo: cannot parse P_digest from commit output" >&2
    exit 1
  fi

  echo "== $demo / ② derive =="
  "$VERIFIER" derive --demo "$demo" --seed "$seed" --digest "$d" --out "$ch"

  echo "== $demo / ③ prove =="
  "$PROVER" prove --demo "$demo" --digest "$d" --challenge "$ch" --out "$prefix"

  echo "== $demo / ④ verify =="
  "$VERIFIER" verify --demo "$demo" --seed "$seed" --digest "$d" --proof "$prefix.proof"
}

run_all_demos() {
  local seed="$1"
  echo
  echo "== 1. attack demos (four independent steps per demo) =="
  for d in rsa-trial-division rsa-hastad-broadcast rsa-fermat-factor rsa-commonmod dsa-nonce-reuse-30bit otp-reuse chacha20-nonce-reuse md5-lengthext; do
    run_demo "$d" "$seed"
  done

  echo
  echo "== 2. 61-bit DSA demo (four steps, full succinct proof) =="
  run_demo dsa-nonce-reuse-61bit "$seed"
}

if [ "$#" -ge 1 ] && [ -n "${1:-}" ]; then
  run_demo "$1" "$SEED"
  exit 0
fi

echo "== 0. interpreter and image =="
"$PROVER" tool asm --image prover/images/rsa-trial-division.bin

run_all_demos "$SEED"

echo
echo "== 3. performance measurement (composite is for speed measurement only; not a protocol proof) =="
"$PROVER" tool bench
"$PROVER" tool loop --n 1000
"$PROVER" tool scale --sizes 16,32,64,128
"$PROVER" tool memory-footprint --words 8192
