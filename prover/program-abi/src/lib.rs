//! Program-side public-data ABI.
//!
//! This crate contains **only** the public-data window shared by programs.
//! It deliberately has no attack algorithms: the attack program `P` is private
//! to the prover and lives in each `prover/programs/<demo>` crate.
#![no_std]

/// x base address: the interpreter writes the public input committed
/// in the claim to this address.
pub const PUB_BASE: usize = layout::PUB_PROGRAM_BASE as usize;

/// Reads the `i`-th 32-bit public word.
pub fn pub_u32(i: usize) -> u32 {
    unsafe { core::ptr::read_volatile((PUB_BASE + i * 4) as *const u32) }
}

/// Reads the `i`-th 64-bit public value (little-endian: low word first).
pub fn pub_u64(i: usize) -> u64 {
    (pub_u32(2 * i) as u64) | ((pub_u32(2 * i + 1) as u64) << 32)
}

/// Commits the variable-length output via the interpreter output ABI.
///
/// At halt, `a0` points to `words` and `a1` is `words.len()`. The interpreter reads
/// `a1` 32-bit words from that address and commits them as the public output `y`.
#[cfg(target_arch = "riscv32")]
pub fn commit_output(words: &[u32]) -> ! {
    unsafe {
        core::arch::asm!(
            "ecall",
            in("a0") words.as_ptr() as u32,
            in("a1") words.len() as u32,
            in("a7") 93u32,
        );
    }
    loop {}
}

/// Stub for non-RV32IM builds, so the crate also compiles on those targets;
/// only the RV32IM branch above is used by the program.
#[cfg(not(target_arch = "riscv32"))]
pub fn commit_output(_words: &[u32]) -> ! {
    panic!("commit_output is only available in RV32IM program builds")
}
