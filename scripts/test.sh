#!/usr/bin/env bash
# Development / differential / proof tests.
# - By default only execution and differential tests run; the verifier uses the committed interp.elf.
# - PROOFS=1 additionally runs real succinct proof / tamper tests (slower).
# Prerequisites: ./scripts/build_oracle.sh (rv32emu oracle) and ./scripts/fetch_toolchain.sh (RISC-V GCC).
# After changing prover/programs/ sources run ./scripts/build_programs.sh first; prover/images/*.bin are not updated automatically.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# macOS CommandLineTools has no Metal compiler; risc0-sys needs it for Rust builds.
if [ "$(uname -s)" = "Darwin" ] && ! xcrun --find metal >/dev/null 2>&1; then
  "$ROOT/scripts/macos_metal_stub.sh" >/dev/null || true
  export PATH="$ROOT/.risc0-tools:$PATH"
fi

if [ ! -x target/oracle ]; then
    echo "missing target/oracle: run ./scripts/build_oracle.sh first" >&2
    exit 1
fi
if [ -z "${RISCV_GCC:-}" ] \
    && ! command -v riscv-none-elf-gcc >/dev/null 2>&1 \
    && [ ! -x "$ROOT/third_party/xpack-riscv/bin/riscv-none-elf-gcc" ] \
    && [ ! -x "$ROOT/../third_party/xpack-riscv/bin/riscv-none-elf-gcc" ]; then
    echo "missing riscv-none-elf-gcc: run ./scripts/fetch_toolchain.sh first, or set RISCV_GCC" >&2
    exit 1
fi
if [ -z "${RISCV_GCC:-}" ]; then
    if [ -x "$ROOT/third_party/xpack-riscv/bin/riscv-none-elf-gcc" ]; then
        export RISCV_GCC="$ROOT/third_party/xpack-riscv/bin/riscv-none-elf-gcc"
    else
        export RISCV_GCC="$ROOT/../third_party/xpack-riscv/bin/riscv-none-elf-gcc"
    fi
fi

./scripts/build_programs.sh --check

cargo test --release -p shared -p interp-core
cargo test --release -p tests

if [ "${PROOFS:-0}" = 1 ]; then
    # The proof / tamper tests in prove.rs are all marked #[ignore]; basic.rs has no ignored tests, so no second run is needed.
    cargo test --release -p tests --test prove -- --ignored
fi
