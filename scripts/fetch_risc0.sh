#!/usr/bin/env bash
# Install the risc0 toolchain (rzup + Rust) into the repo-local .risc0, avoiding pollution of HOME.
#
# Usage:
#   ./scripts/fetch_risc0.sh
#
# Notes:
# - Rust builds only need risc0-zkvm from crates.io; this script is only needed to rebuild
#   methods/interp (images/interp.elf).
# - If macOS has only CommandLineTools and no Metal compiler, the script installs
#   an xcrun wrapper in .risc0-tools/ that only handles metal/metallib, for the
#   risc0-sys build script; the CPU prover does not need a Metal kernel.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export RISC0_HOME="${RISC0_HOME:-$ROOT/.risc0}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RISC0_RUST_VERSION="${RISC0_RUST_VERSION:-1.97.0}"
export PATH="$RISC0_HOME/bin:$PATH"
: "${HTTPS_PROXY:=}"
: "${https_proxy:=}"

if ! command -v rzup >/dev/null 2>&1; then
  echo "[fetch_risc0] installing rzup 0.5.2 into $RISC0_HOME/bin"
  cargo install rzup --version 0.5.2 --locked \
    --no-default-features --features cli,install \
    --root "$RISC0_HOME"
fi

if ! command -v xcrun >/dev/null 2>&1 || ! xcrun --find metal >/dev/null 2>&1; then
  case "$(uname -s)" in
    Darwin)
      TOOLS="$ROOT/.risc0-tools"
      mkdir -p "$TOOLS"
      if [ ! -x "$TOOLS/xcrun" ]; then
        cat > "$TOOLS/xcrun" <<'SH'
#!/bin/bash
# Only for macOS without a Metal compiler: risc0-sys always builds the Metal kernel,
# so produce placeholder output for metal/metallib; the CPU prover does not load it.
orig=("$@")
args=("$@")
if [ "${args[0]:-}" = "--sdk" ]; then args=("${args[@]:2}"); fi
cmd="${args[0]:-}"
if [ "$cmd" = "metal" ] || [ "$cmd" = "metallib" ]; then
  out=""; i=1
  while [ "$i" -lt "${#args[@]}" ]; do
    if [ "${args[$i]}" = "-o" ]; then out="${args[$((i+1))]:-}"; break; fi
    i=$((i+1))
  done
  if [ -n "$out" ]; then mkdir -p "$(dirname "$out")"; : > "$out"; fi
  exit 0
fi
exec /usr/bin/xcrun "${orig[@]}"
SH
        chmod +x "$TOOLS/xcrun"
      fi
      export PATH="$TOOLS:$PATH"
      echo "[fetch_risc0] Metal compiler not found; using $TOOLS/xcrun stub"
      ;;
  esac
fi

echo "[fetch_risc0] RISC0_HOME=$RISC0_HOME"
if grep -q "rust = \"$RISC0_RUST_VERSION\"" "$RISC0_HOME/settings.toml" 2>/dev/null; then
  echo "[fetch_risc0] rust toolchain $RISC0_RUST_VERSION already installed; skip"
else
  # Use the caller's RUSTUP_HOME (default $HOME/.rustup); the caller sets it when isolation is needed.
  rzup install rust "$RISC0_RUST_VERSION"
fi
rzup show || true
echo "[fetch_risc0] done"
