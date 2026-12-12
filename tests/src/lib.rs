//! Integration tests and test utilities.
//!
//! This crate is **test-only**. It may depend on both `prover` and `verifier`
//! to exercise the full four-step flow; neither role depends on it, and neither
//! role shares demo-specific code with the other.

pub use prover::{
    ProofOutcome, RunOutcome, check_interp_id, digest_hex, hex32, image_digest, interp_id,
    load_challenge, load_image, parse_digest, prove, run,
};
pub use verifier::{
    CheckOutput, Expected, Instance, Rng, derive_instance, read_receipt, verify,
    verify_journal, verify_with,
};

use anyhow::Result;
use shared::JournalData;

/// Fast execution on the public interpreter, for differential tests.
pub fn run_fast(image: &[u32], x: &[u32]) -> Result<JournalData> {
    interp_core::execute(image, x).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Test helper for synthetic ISA/control-flow images: they compute four result registers, so
/// write those four words through the current generic output ABI (a0=ptr, a1=4, a7=93) before
/// halting. This is a test fixture, not a protocol output-size assumption; protocol programs use
/// `program_abi::commit_output` and may emit any length.
fn with_synthetic_output(mut img: Vec<u32>) -> Vec<u32> {
    if img.last() == Some(&ECALL) {
        img.pop();
    }
    img.extend(li(5, 0x80000));
    for (i, reg) in [10u32, 11, 12, 13].into_iter().enumerate() {
        img.push(sw(5, reg, (i * 4) as i32));
    }
    img.extend(li(10, 0x80000));
    img.push(addi(11, 0, 4));
    img.push(addi(17, 0, 93));
    img.push(ECALL);
    img
}

/// Fast execution with a four-word x test input; synthetic images use the four-word
/// output helper below. Protocol input/output are arbitrary-length.
pub fn run_synthetic_args(image: &[u32], args: [u32; 4]) -> Result<JournalData> {
    run_fast(&with_synthetic_output(image.to_vec()), &args)
}

/// Fast execution with the complete public input x.
pub fn run_x(image: &[u32], x: &[u32]) -> Result<JournalData> {
    run_fast(image, x)
}

/// Memory layout constants (single source of truth: `shared`).
pub mod layout {
    pub use shared::{
        IMAGE_BASE, IMAGE_MAX_WORDS, MAX_STEPS, PROGRAM_MEM_BYTES, PUB_MAX_WORDS, PUB_PROGRAM_BASE,
        STACK_RESERVE_WORDS, STACK_TOP,
    };
}

pub fn r_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, rs2: u32, funct7: u32) -> u32 {
    (funct7 << 25) | (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

pub fn i_type(opcode: u32, rd: u32, funct3: u32, rs1: u32, imm: i32) -> u32 {
    ((imm as u32 & 0xFFF) << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | opcode
}

pub fn s_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let imm = imm as u32;
    ((imm >> 5 & 0x7F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | ((imm & 0x1F) << 7)
        | opcode
}

pub fn b_type(opcode: u32, funct3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
    let imm = imm as u32;
    ((imm >> 12 & 1) << 31)
        | ((imm >> 5 & 0x3F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (funct3 << 12)
        | ((imm >> 1 & 0xF) << 8)
        | ((imm >> 11 & 1) << 7)
        | opcode
}

pub fn j_type(opcode: u32, rd: u32, imm: i32) -> u32 {
    let imm = imm as u32;
    ((imm >> 20 & 1) << 31)
        | ((imm >> 1 & 0x3FF) << 21)
        | ((imm >> 11 & 1) << 20)
        | ((imm >> 12 & 0xFF) << 12)
        | (rd << 7)
        | opcode
}

pub const ECALL: u32 = 0x0000_0073;

pub fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    i_type(0x13, rd, 0, rs1, imm)
}
pub fn add(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 0, rs1, rs2, 0)
}
pub fn sub(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 0, rs1, rs2, 0x20)
}
pub fn and(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 7, rs1, rs2, 0)
}
pub fn or(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 6, rs1, rs2, 0)
}
pub fn xor(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 4, rs1, rs2, 0)
}
pub fn mul(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 0, rs1, rs2, 1)
}
pub fn slli(rd: u32, rs1: u32, sh: u32) -> u32 {
    i_type(0x13, rd, 1, rs1, sh as i32)
}
pub fn srli(rd: u32, rs1: u32, sh: u32) -> u32 {
    i_type(0x13, rd, 5, rs1, sh as i32)
}
pub fn lw(rd: u32, rs1: u32, imm: i32) -> u32 {
    i_type(0x03, rd, 2, rs1, imm)
}
pub fn sw(rs1: u32, rs2: u32, imm: i32) -> u32 {
    s_type(0x23, 2, rs1, rs2, imm)
}
pub fn remu(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 7, rs1, rs2, 1)
}
pub fn divu(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, rd, 5, rs1, rs2, 1)
}
pub fn beq(rs1: u32, rs2: u32, imm: i32) -> u32 {
    b_type(0x63, 0, rs1, rs2, imm)
}
pub fn bne(rs1: u32, rs2: u32, imm: i32) -> u32 {
    b_type(0x63, 1, rs1, rs2, imm)
}
pub fn bltu(rs1: u32, rs2: u32, imm: i32) -> u32 {
    b_type(0x63, 6, rs1, rs2, imm)
}
pub fn bgeu(rs1: u32, rs2: u32, imm: i32) -> u32 {
    b_type(0x63, 7, rs1, rs2, imm)
}
pub fn blt(rs1: u32, rs2: u32, imm: i32) -> u32 {
    b_type(0x63, 4, rs1, rs2, imm)
}
pub fn jal(rd: u32, imm: i32) -> u32 {
    j_type(0x6F, rd, imm)
}
pub fn lui(rd: u32, imm20: u32) -> u32 {
    (imm20 << 12) | (rd << 7) | 0x37
}

/// `li rd, v` (two instructions: lui+addi)
pub fn li(rd: u32, v: u32) -> Vec<u32> {
    let lo = (v & 0xFFF) as i32;
    let lo_signed = if lo >= 0x800 { lo - 0x1000 } else { lo };
    let hi = (((v as i64) - (lo_signed as i64)) >> 12) as u32 & 0xFFFFF;
    vec![lui(rd, hi), addi(rd, rd, lo_signed)]
}

/// Simple deterministic PRNG (for tests, no extra dependencies)
pub struct Lcg(pub u64);
impl Lcg {
    pub fn next(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
}
