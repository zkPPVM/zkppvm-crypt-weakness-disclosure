#!/usr/bin/env bash
# Build the risc0 entry for the public interpreter (methods/interp), exporting images/interp.elf and
# images/interp.id. Only needed after changing the interpreter sources; running demos / cargo build does not need it.
#
# Usage:
#   ./scripts/build_interp.sh            # rebuild and update images/
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

if [ "$#" -ne 0 ]; then
  echo "usage: $0" >&2
  exit 2
fi

export RISC0_HOME="${RISC0_HOME:-$ROOT/.risc0}"
export RISC0_RUST_VERSION="${RISC0_RUST_VERSION:-1.97.0}"
# Default uses the standard $HOME; set RISC0_BUILD_HOME explicitly to isolate the build cache.
if [ -n "${RISC0_BUILD_HOME:-}" ]; then
  export HOME="$RISC0_BUILD_HOME"
  mkdir -p "$HOME"
fi
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
if [ -d "$CARGO_HOME" ]; then CARGO_HOME="$(cd "$CARGO_HOME" && pwd -P)"; fi
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
export PATH="$ROOT/.risc0-tools:$RISC0_HOME/bin:$PATH"
if [ -z "${HTTPS_PROXY:-}" ] && [ -n "${https_proxy:-}" ]; then
  HTTPS_PROXY="$https_proxy"
fi

if ! command -v rzup >/dev/null 2>&1 || ! grep -q "rust = \"$RISC0_RUST_VERSION\"" "$RISC0_HOME/settings.toml" 2>/dev/null; then
  "$ROOT/scripts/fetch_risc0.sh"
fi

GUEST_MANIFEST="$ROOT/methods/interp/Cargo.toml"
MANIFEST_BACKUP="$(mktemp)"
cp "$GUEST_MANIFEST" "$MANIFEST_BACKUP"
restore_manifest() { cp "$MANIFEST_BACKUP" "$GUEST_MANIFEST"; rm -f "$MANIFEST_BACKUP"; }
trap restore_manifest EXIT
python3 - "$GUEST_MANIFEST" "$ROOT" "$CARGO_HOME" "$HOME" <<'PY'
import json
import sys
from pathlib import Path
path = Path(sys.argv[1])
root = sys.argv[2]
cargo = sys.argv[3]
home = sys.argv[4]
text = path.read_text()
if "[package.metadata.risc0]" in text:
    raise SystemExit("methods/interp/Cargo.toml already has [package.metadata.risc0]")
flags = []
seen = set()
for source, target in [
    (root, "/workspace"),
    (cargo, "/cargo"),
    (f"{home}/.cargo", "/cargo"),
]:
    if source not in seen:
        seen.add(source)
        flags.append(f"--remap-path-prefix={source}={target}")
text += "\n[package.metadata.risc0]\nrustc-flags = [\n"
for flag in flags:
    text += "  " + json.dumps(flag) + ",\n"
text += "]\n"
path.write_text(text)
PY

echo "[build_interp] building methods/interp (interp)"
cargo build --release --manifest-path methods/Cargo.toml

ELF_BIN="$(find methods/target -path '*/release/interp.bin' -type f | head -1)"
METHODS_RS="$(find methods/target -path '*/build/interp-methods*/out/methods.rs' -type f -size +0c | head -1)"
if [ -z "$ELF_BIN" ] || [ -z "$METHODS_RS" ]; then
  echo "build artifacts not found: ELF_BIN='$ELF_BIN' METHODS_RS='$METHODS_RS'" >&2
  exit 1
fi

NEW_ID="$(python3 - "$METHODS_RS" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
m = re.search(r'INTERP_ID:\s*\[u32;\s*8\]\s*=\s*\[([^\]]+)\]', text)
if not m:
    raise SystemExit('INTERP_ID not found in methods.rs')
words = [int(x.strip()) for x in m.group(1).split(',') if x.strip()]
if len(words) != 8:
    raise SystemExit(f'INTERP_ID is not 8 u32 values: {words}')
print(''.join(f'{w:08x}' for w in words))
PY
)"

cp "$ELF_BIN" images/interp.elf
printf '%s\n' "$NEW_ID" > images/interp.id
echo "[build_interp] wrote images/interp.elf ($(wc -c < images/interp.elf) bytes)"
echo "[build_interp] wrote images/interp.id $NEW_ID"
