#!/usr/bin/env bash
# When macOS has only CommandLineTools and no Metal compiler, provide an xcrun wrapper
# for the risc0-sys build script that only handles metal/metallib. The CPU prover does not load the Metal kernel.
# Usage: run before cargo build/test/demo
#   ./scripts/macos_metal_stub.sh
#   export PATH="$PWD/.risc0-tools:$PATH"
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOLS="$ROOT/.risc0-tools"
mkdir -p "$TOOLS"

if command -v xcrun >/dev/null 2>&1 && xcrun --find metal >/dev/null 2>&1; then
  echo "[macos_metal_stub] Metal compiler found; nothing to do"
  exit 0
fi

cat > "$TOOLS/xcrun" <<'SH'
#!/bin/bash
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
echo "[macos_metal_stub] wrote $TOOLS/xcrun"
