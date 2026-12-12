//! Public interpreter/program memory layout constants.
//!
//! This crate has no dependencies and is shared by `shared` and `program-abi`,
//! so the public-data base address has a single source of truth.

#![no_std]

/// Program address space: 1 MiB (byte addresses).
pub const PROGRAM_MEM_BYTES: u32 = 0x10_0000;

/// Base address of the private program image in the interpreter address space.
pub const IMAGE_BASE: u32 = 0;

/// Base address of the public data in the interpreter address space.
pub const PUB_PROGRAM_BASE: u32 = 0x1_0000;

/// Image limit (32-bit words): the image region [0, 0x10000) does not overlap the public data region.
pub const IMAGE_MAX_WORDS: usize = 0x4000;

/// Program stack reserve (32-bit words): the stack grows down from the top of 1 MiB.
pub const STACK_RESERVE_WORDS: usize = 0x1000;

/// Public data limit (32-bit words): the public data region is [0x10000, 1 MiB - stack reserve).
pub const PUB_MAX_WORDS: usize = 0x3B000;

/// Program stack top (byte address); the stack grows down.
pub const STACK_TOP: u32 = 0xF_FFFC;

/// Number of RISC-V argument registers (`a0..a3`) preloaded from the start of the public data.
pub const ABI_ARG_WORDS: usize = 4;

/// First RISC-V argument register (`a0` = `x10`).
pub const ABI_ARG_BASE: usize = 10;

/// At halt, a0 points to the output buffer and a1 is its length in 32-bit words.
pub const OUTPUT_PTR_REG: usize = ABI_ARG_BASE;
/// At halt, a1 is the output length in 32-bit words.
pub const OUTPUT_LEN_REG: usize = ABI_ARG_BASE + 1;

/// Marker register/value for the output ABI: a7 is the canonical exit syscall (93).
pub const OUTPUT_MARKER_REG: usize = 17;
pub const OUTPUT_MARKER: u32 = 93;

/// Upper bound on the number of 32-bit words a program may commit as output.
pub const OUTPUT_MAX_WORDS: usize = PUB_MAX_WORDS;

/// Maximum number of program instructions allowed in a single execution.
pub const MAX_STEPS: u64 = 1 << 24;
