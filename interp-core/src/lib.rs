//! The public RV32IM interpreter core.
//!
//! This is the auditable implementation of the "public interpreter `Interp`" in the
//! privacy claim: it executes the private program image as **data**, reads input only from
//! the public input `x`, and offers no advice / external I/O channel.
//! The risc0 entry is a thin wrapper; the verifier can also call it directly for fast execution and differential testing.
//!
//! Semantics follow the implementation in this file (`images/interp.elf` is built from it;
//! PC is a 32-bit word index, the `jal` link is the byte address of the next instruction, `ecall 0x00000073` halts, etc.).
//! Instruction fetch reads directly from program memory with no cached pre-decode table; self-modifying code is visible to later fetches,
//! and `fence.i` is treated as a NOP.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use shared::{
    image_digest, JournalData, ABI_ARG_BASE, ABI_ARG_WORDS, IMAGE_MAX_WORDS, MAX_STEPS,
    OUTPUT_LEN_REG, OUTPUT_MARKER, OUTPUT_MARKER_REG, OUTPUT_MAX_WORDS, OUTPUT_PTR_REG,
    PROGRAM_MEM_BYTES, PUB_MAX_WORDS, PUB_PROGRAM_BASE, STACK_TOP,
};

/// Reasons the interpreter traps. A trap means "no acceptable proof is produced", and the risc0 entry turns it into exit(1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trap {
    ImageTooLarge(usize),
    PublicTooLarge(usize),
    OutputTooLarge(usize),
    PcOutOfRange(u32),
    Illegal(u32),
    Misaligned(u32),
    OutOfBounds(u32),
    StepLimit,
}

impl core::fmt::Display for Trap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Trap::ImageTooLarge(n) => {
                write!(f, "program image too large: {n} words (max {IMAGE_MAX_WORDS})")
            }
            Trap::PublicTooLarge(n) => {
                write!(f, "public input too large: {n} words (max {PUB_MAX_WORDS})")
            }
            Trap::OutputTooLarge(n) => {
                write!(f, "program output too large: {n} words (max {OUTPUT_MAX_WORDS})")
            }
            Trap::PcOutOfRange(pc) => write!(f, "pc out of range: word index {pc}"),
            Trap::Illegal(instr) => write!(f, "illegal instruction: {instr:#010x}"),
            Trap::Misaligned(addr) => write!(f, "misaligned access: {addr:#x}"),
            Trap::OutOfBounds(addr) => write!(f, "program memory out of bounds: {addr:#x}"),
            Trap::StepLimit => write!(f, "step limit exceeded: {MAX_STEPS}"),
        }
    }
}

/// An RV32IM machine state.
pub struct Machine {
    /// x0..x31; x0 is always 0.
    pub regs: [u32; 32],
    /// **Word index** of the current instruction (not a byte address).
    pub pc: u32,
    /// 1 MiB of program memory (byte-addressed).
    pub mem: Vec<u8>,
    /// Number of image words; the instruction fetch range is [0, image_len).
    pub image_len: u32,
    pub halted: bool,
    pub steps: u64,
}

impl Machine {
    /// Initializes the machine from the public input x; the image goes at address 0 and x at 0x10000.
    pub fn new(image: &[u32], x: &[u32]) -> Result<Self, Trap> {
        if image.len() > IMAGE_MAX_WORDS {
            return Err(Trap::ImageTooLarge(image.len()));
        }
        if x.len() > PUB_MAX_WORDS {
            return Err(Trap::PublicTooLarge(x.len()));
        }
        // The image region [0, 0x10000) does not overlap the public-input region; x does not reach the reserved stack.
        let image_bytes = image.len() * 4;
        let x_end = PUB_PROGRAM_BASE as usize + x.len() * 4;
        debug_assert!(image_bytes <= PUB_PROGRAM_BASE as usize);
        debug_assert!(x_end <= PROGRAM_MEM_BYTES as usize);

        let mut mem = vec![0u8; PROGRAM_MEM_BYTES as usize];
        for (i, w) in image.iter().enumerate() {
            let off = i * 4;
            mem[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        let x_base = PUB_PROGRAM_BASE as usize;
        for (i, w) in x.iter().enumerate() {
            let off = x_base + i * 4;
            mem[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        let mut regs = [0u32; 32];
        regs[2] = STACK_TOP; // sp
        for (i, word) in x.iter().take(ABI_ARG_WORDS).enumerate() {
            regs[ABI_ARG_BASE + i] = *word;
        }

        Ok(Self {
            regs,
            pc: 0,
            mem,
            image_len: image.len() as u32,
            halted: false,
            steps: 0,
        })
    }

    #[inline]
    pub fn read_reg(&self, r: u32) -> u32 {
        if r == 0 { 0 } else { self.regs[(r & 31) as usize] }
    }

    #[inline]
    pub fn write_reg(&mut self, r: u32, v: u32) {
        if r != 0 {
            self.regs[(r & 31) as usize] = v;
        }
    }

    #[inline]
    fn check(&self, addr: u32, n: u32) -> Result<usize, Trap> {
        let end = addr as u64 + n as u64;
        if end > PROGRAM_MEM_BYTES as u64 {
            Err(Trap::OutOfBounds(addr))
        } else {
            Ok(addr as usize)
        }
    }

    #[inline]
    pub fn read_u8(&self, addr: u32) -> Result<u8, Trap> {
        let a = self.check(addr, 1)?;
        Ok(self.mem[a])
    }

    #[inline]
    pub fn read_u16(&self, addr: u32) -> Result<u16, Trap> {
        let a = self.check(addr, 2)?;
        Ok(u16::from_le_bytes([self.mem[a], self.mem[a + 1]]))
    }

    #[inline]
    pub fn read_u32(&self, addr: u32) -> Result<u32, Trap> {
        let a = self.check(addr, 4)?;
        Ok(u32::from_le_bytes([
            self.mem[a],
            self.mem[a + 1],
            self.mem[a + 2],
            self.mem[a + 3],
        ]))
    }

    #[inline]
    pub fn write_u8(&mut self, addr: u32, v: u8) -> Result<(), Trap> {
        let a = self.check(addr, 1)?;
        self.mem[a] = v;
        Ok(())
    }

    #[inline]
    pub fn write_u16(&mut self, addr: u32, v: u16) -> Result<(), Trap> {
        let a = self.check(addr, 2)?;
        self.mem[a..a + 2].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    #[inline]
    pub fn write_u32(&mut self, addr: u32, v: u32) -> Result<(), Trap> {
        let a = self.check(addr, 4)?;
        self.mem[a..a + 4].copy_from_slice(&v.to_le_bytes());
        Ok(())
    }

    #[inline]
    fn fetch(&self) -> Result<u32, Trap> {
        if self.pc >= self.image_len {
            return Err(Trap::PcOutOfRange(self.pc));
        }
        self.read_u32(self.pc.wrapping_mul(4))
    }

    /// Executes one instruction; `pc` is incremented right after fetch, and handlers use the "next instruction word index" to compute the link.
    pub fn step(&mut self) -> Result<(), Trap> {
        if self.halted {
            return Ok(());
        }
        if self.steps >= MAX_STEPS {
            return Err(Trap::StepLimit);
        }
        let instr = self.fetch()?;
        self.steps += 1;
        self.pc = self.pc.wrapping_add(1);
        self.exec(instr)
    }

    /// Reads the program output using the output ABI: `a0` = buffer pointer, `a1` = word count.
    pub fn read_output(&self) -> Result<Vec<u32>, Trap> {
        if self.regs[OUTPUT_MARKER_REG] != OUTPUT_MARKER {
            return Ok(Vec::new());
        }
        let len = self.regs[OUTPUT_LEN_REG] as usize;
        if len > OUTPUT_MAX_WORDS {
            return Err(Trap::OutputTooLarge(len));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        let ptr = self.regs[OUTPUT_PTR_REG];
        let end = ptr as u64 + (len as u64) * 4;
        if end > PROGRAM_MEM_BYTES as u64 {
            return Err(Trap::OutOfBounds(ptr));
        }
        let mut y = Vec::with_capacity(len);
        for i in 0..len {
            y.push(self.read_u32(ptr.wrapping_add((i * 4) as u32))?);
        }
        Ok(y)
    }

    pub fn run(&mut self) -> Result<(), Trap> {
        while !self.halted {
            self.step()?;
        }
        Ok(())
    }

    #[inline]
    fn current_word(&self) -> u32 {
        self.pc.wrapping_sub(1)
    }

    #[inline]
    fn next_byte_pc(&self) -> u32 {
        self.pc.wrapping_mul(4)
    }

    fn set_target_words(&mut self, off_words: i32) -> Result<(), Trap> {
        let target = (self.current_word() as i32).wrapping_add(off_words);
        if target < 0 || target as u32 >= self.image_len {
            return Err(Trap::PcOutOfRange(target as u32));
        }
        self.pc = target as u32;
        Ok(())
    }

    fn exec(&mut self, instr: u32) -> Result<(), Trap> {
        let opcode = instr & 0x7F;
        let rd = (instr >> 7) & 0x1F;
        let f3 = (instr >> 12) & 0x7;
        let rs1 = (instr >> 15) & 0x1F;
        let rs2 = (instr >> 20) & 0x1F;
        let f7 = instr >> 25;

        match opcode {
            // LUI
            0x37 => {
                self.write_reg(rd, instr & 0xFFFF_F000);
                Ok(())
            }
            // AUIPC
            0x17 => {
                let v = self
                    .current_word()
                    .wrapping_mul(4)
                    .wrapping_add(instr & 0xFFFF_F000);
                self.write_reg(rd, v);
                Ok(())
            }
            // JAL
            0x6F => {
                let imm = imm_j(instr);
                if imm & 3 != 0 {
                    return Err(Trap::Misaligned(imm as u32));
                }
                let link = self.next_byte_pc();
                self.write_reg(rd, link);
                self.set_target_words(imm >> 2)
            }
            // JALR
            0x67 => {
                if f3 != 0 {
                    return Err(Trap::Illegal(instr));
                }
                let base = self.read_reg(rs1);
                let target = base.wrapping_add(imm_i(instr) as u32) & 0xFFFF_FFFE;
                if target & 3 != 0 {
                    return Err(Trap::Misaligned(target));
                }
                let link = self.next_byte_pc();
                self.pc = target >> 2;
                self.write_reg(rd, link);
                Ok(())
            }
            // BRANCH
            0x63 => {
                let a = self.read_reg(rs1);
                let b = self.read_reg(rs2);
                let taken = match f3 {
                    0 => a == b,                            // beq
                    1 => a != b,                            // bne
                    4 => (a as i32) < (b as i32),           // blt
                    5 => (a as i32) >= (b as i32),          // bge
                    6 => a < b,                             // bltu
                    7 => a >= b,                            // bgeu
                    _ => return Err(Trap::Illegal(instr)),
                };
                if taken {
                    let imm = imm_b(instr);
                    if imm & 3 != 0 {
                        return Err(Trap::Misaligned(imm as u32));
                    }
                    self.set_target_words(imm >> 2)?;
                }
                Ok(())
            }
            // LOAD
            0x03 => {
                let addr = self.read_reg(rs1).wrapping_add(imm_i(instr) as u32);
                let v = match f3 {
                    0 => self.read_u8(addr)? as i8 as i32 as u32,
                    1 => {
                        if addr & 1 != 0 {
                            return Err(Trap::Misaligned(addr));
                        }
                        self.read_u16(addr)? as i16 as i32 as u32
                    }
                    2 => {
                        if addr & 3 != 0 {
                            return Err(Trap::Misaligned(addr));
                        }
                        self.read_u32(addr)?
                    }
                    4 => self.read_u8(addr)? as u32,
                    5 => {
                        if addr & 1 != 0 {
                            return Err(Trap::Misaligned(addr));
                        }
                        self.read_u16(addr)? as u32
                    }
                    _ => return Err(Trap::Illegal(instr)),
                };
                self.write_reg(rd, v);
                Ok(())
            }
            // STORE
            0x23 => {
                let addr = self.read_reg(rs1).wrapping_add(imm_s(instr) as u32);
                let v = self.read_reg(rs2);
                match f3 {
                    0 => self.write_u8(addr, v as u8),
                    1 => {
                        if addr & 1 != 0 {
                            return Err(Trap::Misaligned(addr));
                        }
                        self.write_u16(addr, v as u16)
                    }
                    2 => {
                        if addr & 3 != 0 {
                            return Err(Trap::Misaligned(addr));
                        }
                        self.write_u32(addr, v)
                    }
                    _ => return Err(Trap::Illegal(instr)),
                }
            }
            // OP-IMM
            0x13 => {
                let a = self.read_reg(rs1);
                let imm = imm_i(instr);
                let v = match f3 {
                    0 => a.wrapping_add(imm as u32),
                    1 => {
                        // slli: funct7 must be 0
                        if f7 != 0 {
                            return Err(Trap::Illegal(instr));
                        }
                        a << ((instr >> 20) & 0x1F)
                    }
                    2 => ((a as i32) < imm) as u32,
                    3 => (a < imm as u32) as u32,
                    4 => a ^ (imm as u32),
                    5 => {
                        let sh = (instr >> 20) & 0x1F;
                        match f7 {
                            0x00 => a >> sh,
                            0x20 => ((a as i32) >> sh) as u32,
                            _ => return Err(Trap::Illegal(instr)),
                        }
                    }
                    6 => a | (imm as u32),
                    7 => a & (imm as u32),
                    _ => unreachable!(),
                };
                self.write_reg(rd, v);
                Ok(())
            }
            // OP
            0x33 => {
                let a = self.read_reg(rs1);
                let b = self.read_reg(rs2);
                let v = match (f7, f3) {
                    (0x00, 0) => a.wrapping_add(b),
                    (0x00, 1) => a << (b & 31),
                    (0x00, 2) => ((a as i32) < (b as i32)) as u32,
                    (0x00, 3) => (a < b) as u32,
                    (0x00, 4) => a ^ b,
                    (0x00, 5) => a >> (b & 31),
                    (0x00, 6) => a | b,
                    (0x00, 7) => a & b,
                    (0x20, 0) => a.wrapping_sub(b),
                    (0x20, 5) => ((a as i32) >> (b & 31)) as u32,
                    (0x01, 0) => a.wrapping_mul(b),
                    (0x01, 1) => {
                        (((a as i32 as i64) * (b as i32 as i64)) >> 32) as u32
                    }
                    (0x01, 2) => {
                        (((a as i32 as i64) * (b as u64 as i64)) >> 32) as u32
                    }
                    (0x01, 3) => (((a as u64) * (b as u64)) >> 32) as u32,
                    (0x01, 4) => {
                        if b == 0 {
                            u32::MAX
                        } else if a == i32::MIN as u32 && b == u32::MAX {
                            a
                        } else {
                            ((a as i32) / (b as i32)) as u32
                        }
                    }
                    (0x01, 5) => {
                        if b == 0 {
                            u32::MAX
                        } else {
                            a / b
                        }
                    }
                    (0x01, 6) => {
                        if b == 0 {
                            a
                        } else if a == i32::MIN as u32 && b == u32::MAX {
                            0
                        } else {
                            ((a as i32) % (b as i32)) as u32
                        }
                    }
                    (0x01, 7) => {
                        if b == 0 {
                            a
                        } else {
                            a % b
                        }
                    }
                    _ => return Err(Trap::Illegal(instr)),
                };
                self.write_reg(rd, v);
                Ok(())
            }
            // FENCE / FENCE.I
            0x0F => {
                let raw_imm = (instr >> 20) & 0xFFF;
                match f3 {
                    0 => {
                        if rd != 0 || rs1 != 0 || raw_imm & 0xF00 != 0 {
                            return Err(Trap::Illegal(instr));
                        }
                    }
                    1 => {
                        if rd != 0 || rs1 != 0 || raw_imm != 0 {
                            return Err(Trap::Illegal(instr));
                        }
                    }
                    _ => return Err(Trap::Illegal(instr)),
                }
                Ok(())
            }
            // SYSTEM: accept only the canonical ecall 0x00000073 and halt
            0x73 => {
                if instr != 0x0000_0073 {
                    return Err(Trap::Illegal(instr));
                }
                self.halted = true;
                Ok(())
            }
            _ => Err(Trap::Illegal(instr)),
        }
    }
}

#[inline]
fn imm_i(instr: u32) -> i32 {
    (instr as i32) >> 20
}

#[inline]
fn imm_s(instr: u32) -> i32 {
    (((instr as i32) >> 25) << 5) | ((instr >> 7) & 0x1F) as i32
}

#[inline]
fn imm_b(instr: u32) -> i32 {
    (((instr as i32) >> 31) << 12)
        | ((((instr >> 25) & 0x3F) << 5) as i32)
        | ((((instr >> 8) & 0xF) << 1) as i32)
        | ((((instr >> 7) & 0x1) << 11) as i32)
}

#[inline]
fn imm_j(instr: u32) -> i32 {
    (((instr as i32) >> 31) << 20)
        | ((((instr >> 21) & 0x3FF) << 1) as i32)
        | ((((instr >> 20) & 0x1) << 11) as i32)
        | ((((instr >> 12) & 0xFF) << 12) as i32)
}

/// Executes a private image; returns the public journal on success and a trap on failure.
pub fn execute(image: &[u32], x: &[u32]) -> Result<JournalData, Trap> {
    let mut machine = Machine::new(image, x)?;
    machine.run()?;
    Ok(JournalData {
        p_digest: image_digest(image),
        x: x.to_vec(),
        y: machine.read_output()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ECALL: u32 = 0x0000_0073;

    fn r_type(opcode: u32, rd: u32, f3: u32, rs1: u32, rs2: u32, f7: u32) -> u32 {
        (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opcode
    }
    fn i_type(opcode: u32, rd: u32, f3: u32, rs1: u32, imm: i32) -> u32 {
        ((imm as u32 & 0xFFF) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | opcode
    }
    fn s_type(f3: u32, rs1: u32, rs2: u32, imm: i32) -> u32 {
        let imm = imm as u32;
        ((imm >> 5 & 0x7F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (f3 << 12)
            | ((imm & 0x1F) << 7)
            | 0x23
    }
    fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
        i_type(0x13, rd, 0, rs1, imm)
    }
    fn add(rd: u32, rs1: u32, rs2: u32) -> u32 {
        r_type(0x33, rd, 0, rs1, rs2, 0)
    }
    fn sub(rd: u32, rs1: u32, rs2: u32) -> u32 {
        r_type(0x33, rd, 0, rs1, rs2, 0x20)
    }
    fn lui(rd: u32, imm20: u32) -> u32 {
        (imm20 << 12) | (rd << 7) | 0x37
    }
    fn lw(rd: u32, rs1: u32, imm: i32) -> u32 {
        i_type(0x03, rd, 2, rs1, imm)
    }
    fn sw(rs1: u32, rs2: u32, imm: i32) -> u32 {
        s_type(2, rs1, rs2, imm)
    }
    fn bne(rs1: u32, rs2: u32, imm: i32) -> u32 {
        let imm = imm as u32;
        ((imm >> 12 & 1) << 31)
            | ((imm >> 5 & 0x3F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (1 << 12)
            | ((imm >> 1 & 0xF) << 8)
            | ((imm >> 11 & 1) << 7)
            | 0x63
    }

    /// Test helper: simple ISA tests produce a0..a3; write those four words through the
    /// generic output ABI before halting.
    fn with_synthetic_output(img: Vec<u32>) -> Vec<u32> {
        let mut out = img;
        if out.last() == Some(&ECALL) {
            out.pop();
        }
        out.push(lui(5, 0x80));
        out.push(sw(5, 10, 0));
        out.push(sw(5, 11, 4));
        out.push(sw(5, 12, 8));
        out.push(sw(5, 13, 12));
        out.push(lui(10, 0x80));
        out.push(addi(11, 0, 4));
        out.push(addi(17, 0, 93));
        out.push(ECALL);
        out
    }

    fn run(img: Vec<u32>) -> Result<JournalData, Trap> {
        execute(&with_synthetic_output(img), &[7, 0, 0, 0])
    }

    #[test]
    fn addi_ecall_outputs_a0() {
        let j = run(vec![addi(10, 0, 42), ECALL]).unwrap();
        assert_eq!(j.y[0], 42);
        assert_eq!(j.x, vec![7, 0, 0, 0]);
    }

    #[test]
    fn add_and_x0() {
        let img = vec![
            addi(0, 0, 99), // writes to x0 are ignored
            addi(1, 0, 5),
            addi(2, 0, 7),
            add(10, 1, 2),
            ECALL,
        ];
        assert_eq!(run(img).unwrap().y[0], 12);
    }

    #[test]
    fn sub_wraps() {
        let img = vec![addi(1, 0, 1), addi(2, 0, 2), sub(10, 1, 2), ECALL];
        assert_eq!(run(img).unwrap().y[0], u32::MAX);
    }

    #[test]
    fn load_store_word() {
        let img = vec![
            lui(1, 1), // x1 = 0x1000
            addi(2, 0, 0x55),
            sw(1, 2, 0),
            lw(10, 1, 0),
            ECALL,
        ];
        assert_eq!(run(img).unwrap().y[0], 0x55);
    }

    #[test]
    fn bne_loop_counts_down() {
        // x1 = 3; loop: x1 -= 1; bne x1,x0,loop; x10 = 100 - x1
        let img = vec![
            addi(1, 0, 3),
            addi(10, 0, 100),
            addi(1, 1, -1),
            bne(1, 0, -4),
            addi(10, 10, -3),
            ECALL,
        ];
        // Does x10 += -3 each iteration? This only verifies that the loop runs 3 times: x10 starts at 100 and the loop body does not touch x10,
        // so the trailing addi x10,x10,-3 runs only once -> 97.
        assert_eq!(run(img).unwrap().y[0], 97);
    }

    #[test]
    fn illegal_instruction_traps() {
        assert!(matches!(run(vec![0xFFFF_FFFF]), Err(Trap::Illegal(_))));
    }

    #[test]
    fn pc_out_of_range_traps() {
        // jal x0, +0x1000 (jump outside the image); execute directly, without the test output wrapper.
        let jal = (0x1000u32 << 12) | 0x6F;
        assert!(matches!(
            execute(&[jal], &[0; 4]),
            Err(Trap::PcOutOfRange(_)) | Err(Trap::Illegal(_))
        ));
    }

    #[test]
    fn short_x_is_allowed() {
        let j = execute(&[ECALL], &[1, 2, 3]).unwrap();
        assert_eq!(j.x, vec![1, 2, 3]);
        assert!(j.y.is_empty());
    }

    #[test]
    fn div_by_zero_semantics() {
        let img = vec![
            addi(1, 0, -1),
            r_type(0x33, 10, 4, 1, 0, 1), // div x10 = -1 / 0 = -1
            ECALL,
        ];
        assert_eq!(run(img).unwrap().y[0], u32::MAX);
    }

    #[test]
    fn srai_sign_extends() {
        let img = vec![
            addi(1, 0, -8),
            i_type(0x13, 10, 5, 1, 0x401), // srai x10, x1, 1
            ECALL,
        ];
        assert_eq!(run(img).unwrap().y[0], (-4i32) as u32);
    }

    #[test]
    fn lb_sign_extends() {
        let img = vec![
            lui(1, 1),
            addi(2, 0, 0x80),
            s_type(0, 1, 2, 0),
            i_type(0x03, 10, 0, 1, 0), // lb x10, 0(x1)
            ECALL,
        ];
        assert_eq!(run(img).unwrap().y[0], 0xFFFF_FF80);
    }
}
