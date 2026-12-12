//! Instruction-by-instruction differential test: pack several operand sets into one program and compare the accumulated result with rv32emu.

use std::{path::Path, process::Command};

use tests::*;

fn gcc_ok() -> bool {
    let g = gcc();
    std::path::Path::new(&g).exists()
        || std::process::Command::new(&g)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
}

fn gcc() -> String {
    if let Ok(p) = std::env::var("RISCV_GCC") {
        return p;
    }
    let local = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/xpack-riscv/bin/riscv-none-elf-gcc");
    if local.exists() {
        return local.to_string_lossy().into_owned();
    }
    "riscv-none-elf-gcc".to_string()
}

fn oracle_path() -> String {
    format!("{}/../target/oracle", env!("CARGO_MANIFEST_DIR"))
}

fn run_oracle(elf: &str) -> Option<[u32; 4]> {
    let out = Command::new(oracle_path())
        .arg(elf)
        .arg("0,0,0,0")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().rev() {
        let v: Vec<u32> = line.split_whitespace().filter_map(|s| s.parse().ok()).collect();
        if v.len() == 4 {
            return Some([v[0], v[1], v[2], v[3]]);
        }
    }
    None
}

/// Assemble to an ELF and return the oracle's a0..a3
fn oracle_run(img: &[u32], name: &str) -> Option<[u32; 4]> {
    let mut asm = String::from(".section .text\n.globl _start\n_start:\n");
    for w in img {
        asm.push_str(&format!("  .word 0x{w:08x}\n"));
    }
    let dir = std::env::temp_dir().join("privprog-isa");
    std::fs::create_dir_all(&dir).unwrap();
    let s_path = dir.join(format!("{name}.S"));
    let elf_path = dir.join(format!("{name}.elf"));
    std::fs::write(&s_path, asm).unwrap();
    let ok = Command::new(gcc())
        .args(["-march=rv32im", "-mabi=ilp32", "-nostdlib", "-nostartfiles", "-Wl,-Ttext=0", "-Wl,--build-id=none"])
        .arg("-o").arg(&elf_path).arg(&s_path)
        .status().ok()?;
    if !ok.success() {
        return None;
    }
    run_oracle(elf_path.to_str()?)
}

fn check(name: &str, img: Vec<u32>) -> Result<(), String> {
    assert!(
        Path::new(&oracle_path()).exists(),
        "missing rv32emu oracle: run ./scripts/build_oracle.sh first"
    );
    assert!(
        gcc_ok(),
        "missing RISC-V cross compiler: set RISCV_GCC or run ./scripts/fetch_toolchain.sh"
    );
    let ours = run_synthetic_args(&img, [0; 4]).map_err(|e| format!("{name}: run failed {e}"))?.y;
    let theirs = oracle_run(&img, name).ok_or_else(|| format!("{name}: oracle failed"))?;
    if ours != theirs.to_vec() {
        return Err(format!("{name}: ours={ours:?} oracle={theirs:?}"));
    }
    Ok(())
}

/// "accumulated xor" program: each (a,b) row runs op(5,6)->7 and xors the result into x8
fn acc_program(cases: &[(u32, u32)], op: impl Fn(u32, u32) -> u32) -> Vec<u32> {
    let mut img = Vec::new();
    for &(a, b) in cases {
        img.extend(li(5, a));
        img.extend(li(6, b));
        img.push(op(5, 6));
        img.push(xor(8, 8, 7));
    }
    img.push(addi(10, 8, 0));
    img.push(ECALL);
    img
}

/// I-type: rs1=5, imm takes the low 12 bits of b (sign extension is up to the encoder)
fn acc_program_imm(cases: &[(u32, u32)], op: impl Fn(u32, i32) -> u32) -> Vec<u32> {
    let mut img = Vec::new();
    for &(a, b) in cases {
        img.extend(li(5, a));
        let imm = ((b & 0xFFF) as i32) - if b & 0x800 != 0 { 0x1000 } else { 0 };
        img.push(op(5, imm));
        img.push(xor(8, 8, 7));
    }
    img.push(addi(10, 8, 0));
    img.push(ECALL);
    img
}

fn edge_pairs() -> Vec<(u32, u32)> {
    let mut v = vec![
        (0, 0), (0, 1), (1, 0), (1, 1),
        (0x7FFF_FFFF, 1), (0x8000_0000, 1), (0xFFFF_FFFF, 1), (1, 0xFFFF_FFFF),
        (0x8000_0000, 0xFFFF_FFFF), (0xFFFF_FFFF, 0xFFFF_FFFF),
        (0x8000_0000, 0x8000_0000), (0x7FFF_FFFF, 0x7FFF_FFFF),
        (0x100, 0x20), (0x1234_5678, 0x9ABC_DEF0), (0xFFFF_FFFE, 2),
    ];
    let mut rng = Lcg(0x1234_5678_9ABC_DEF0);
    for _ in 0..30 {
        v.push((rng.next(), rng.next()));
    }
    v
}

#[test]
fn isa_matches_rv32emu() {
    let cases = edge_pairs();
    let r_ops: Vec<(&str, u32, u32)> = vec![
        ("add", 0, 0), ("sub", 0, 0x20), ("sll", 1, 0), ("slt", 2, 0), ("sltu", 3, 0),
        ("xor", 4, 0), ("srl", 5, 0), ("sra", 5, 0x20), ("or", 6, 0), ("and", 7, 0),
        ("mul", 0, 1), ("mulh", 1, 1), ("mulhsu", 2, 1), ("mulhu", 3, 1),
        ("div", 4, 1), ("divu", 5, 1), ("rem", 6, 1), ("remu", 7, 1),
    ];
    let mut failures = Vec::new();
    for (name, f3, f7) in r_ops {
        let img = acc_program(&cases, |a, b| tests::r_type(0x33, 7, f3, a, b, f7));
        if let Err(e) = check(name, img) { failures.push(e); }
    }
    // I-type
    let i_ops: Vec<(&str, u32)> = vec![
        ("addi", 0), ("slti", 2), ("sltiu", 3), ("xori", 4), ("ori", 6), ("andi", 7),
    ];
    for (name, f3) in i_ops {
        let img = acc_program_imm(&cases, |a, imm| tests::i_type(0x13, 7, f3, a, imm));
        if let Err(e) = check(name, img) { failures.push(e); }
    }
    for (name, f3, extra) in [("slli", 1u32, 0u32), ("srli", 5, 0), ("srai", 5, 0x4000_0000)] {
        let img = acc_program(&cases, |a, _| tests::i_type(0x13, 7, f3, a, 17) | extra);
        if let Err(e) = check(name, img) { failures.push(e); }
    }
    if !failures.is_empty() {
        panic!("ISA differential test failed:\n{}", failures.join("\n"));
    }
    println!("RV32IM arithmetic/logic/shift/multiply all agree with rv32emu");
}
