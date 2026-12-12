//! Differential tests for memory access and control flow (compared against rv32emu).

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

fn oracle_run(img: &[u32], name: &str) -> Option<[u32; 4]> {
    let mut asm = String::from(".section .text\n.globl _start\n_start:\n");
    for w in img {
        asm.push_str(&format!("  .word 0x{w:08x}\n"));
    }
    let dir = std::env::temp_dir().join("privprog-isa-mem");
    std::fs::create_dir_all(&dir).unwrap();
    let s_path = dir.join(format!("{name}.S"));
    let elf_path = dir.join(format!("{name}.elf"));
    std::fs::write(&s_path, asm).unwrap();
    let ok = Command::new(gcc())
        .args(["-march=rv32im", "-mabi=ilp32", "-nostdlib", "-nostartfiles", "-Wl,-Ttext=0", "-Wl,--build-id=none"])
        .arg("-o").arg(&elf_path).arg(&s_path)
        .status().ok()?;
    if !ok.success() { return None; }
    let out = Command::new(oracle_path()).arg(elf_path.to_str()?).arg("0,0,0,0").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().rev() {
        let v: Vec<u32> = line.split_whitespace().filter_map(|s| s.parse().ok()).collect();
        if v.len() == 4 { return Some([v[0], v[1], v[2], v[3]]); }
    }
    None
}

fn check(name: &str, img: Vec<u32>) -> Result<(), String> {
    assert!(Path::new(&oracle_path()).exists(), "missing oracle: run ./scripts/build_oracle.sh");
    assert!(gcc_ok(), "missing cross compiler: set RISCV_GCC or run ./scripts/fetch_toolchain.sh");
    let ours = run_synthetic_args(&img, [0; 4]).map_err(|e| format!("{name}: run failed {e}"))?.y;
    let theirs = oracle_run(&img, name).ok_or_else(|| format!("{name}: oracle failed"))?;
    if ours != theirs.to_vec() { return Err(format!("{name}: ours={ours:?} oracle={theirs:?}")); }
    Ok(())
}

#[test]
fn memory_and_control_flow_match_rv32emu() {
    let mut failures = Vec::new();
    let cases: Vec<(u32, u32)> = vec![
        // Aligned addresses only: unaligned access may trap on RV32 and rv32emu may let it
        // go untrapped; both are legal, so they cannot be used for a differential test.
        (0x0010, 0x1234_5678), (0x0100, 0xFFFF_FFFF), (0x0FFC, 0x0000_00FF),
        (0x0FF8, 0xABCD_1234), (0x2000, 0x8000_0001), (0x7FFC, 0xDEAD_BEEF),
    ];
    for (i, &(addr, val)) in cases.iter().enumerate() {
        // word memory access + offset
        let mut img = Vec::new();
        for off in [0i32, 4] {
            img.extend(li(5, val));
            img.extend(li(6, addr));
            img.push(sw(6, 5, off));
            img.push(lw(7, 6, off));
            img.push(xor(8, 8, 7));
        }
        img.push(addi(10, 8, 0));
        img.push(ECALL);
        if let Err(e) = check(&format!("word{i}"), img) { failures.push(e); }

        // byte/halfword: store the low bits, read them back at different widths
        let mut img = Vec::new();
        img.extend(li(5, val));
        img.extend(li(6, addr));
        img.push(s_type(0x23, 0, 6, 5, 0)); // sb
        img.push(tests::i_type(0x03, 7, 0, 6, 0)); // lb
        img.push(xor(8, 8, 7));
        img.push(tests::i_type(0x03, 7, 4, 6, 0)); // lbu
        img.push(xor(8, 8, 7));
        img.push(tests::i_type(0x03, 7, 1, 6, 0)); // lh
        img.push(xor(8, 8, 7));
        img.push(tests::i_type(0x03, 7, 5, 6, 0)); // lhu
        img.push(xor(8, 8, 7));
        img.push(s_type(0x23, 1, 6, 5, 2)); // sh at +2
        img.push(tests::i_type(0x03, 7, 1, 6, 2)); // lh at +2
        img.push(xor(8, 8, 7));
        img.push(addi(10, 8, 0));
        img.push(ECALL);
        if let Err(e) = check(&format!("sub{i}"), img) { failures.push(e); }
    }

    // branches: one taken and one not-taken group each
    for (i, (a, b)) in [(1u32, 2u32), (2, 1), (0, 0), (0xFFFF_FFFF, 1), (0x8000_0000, 0x7FFF_FFFF)].iter().enumerate() {
        for (nm, f3) in [("beq", 0u32), ("bne", 1), ("blt", 4), ("bge", 5), ("bltu", 6), ("bgeu", 7)] {
            let mut img = Vec::new();
            img.extend(li(5, *a));
            img.extend(li(6, *b));
            img.push(tests::b_type(0x63, f3, 5, 6, 12));
            img.push(addi(7, 0, 0));
            img.push(jal(0, 8));
            img.push(addi(7, 0, 1));
            img.push(xor(8, 8, 7));
            img.push(addi(10, 8, 0));
            img.push(ECALL);
            if let Err(e) = check(&format!("{nm}{i}"), img) { failures.push(e); }
        }
    }

    // auipc / jal / jalr link values
    let mut img = Vec::new();
    img.push(jal(0, 8));                    // -> instr 2
    img.push(addi(10, 0, 111));
    img.push(lui(0, 0));                    // instr 2
    img.push(0x0000_0517u32);               // auipc x10, 0 -> a0 = 8
    img.push(ECALL);
    if let Err(e) = check("auipc", img) { failures.push(e); }

    let mut img = Vec::new();
    img.push(0x0000_02B7u32);               // lui x5, 0 -> x5 = 0
    img.push(addi(5, 5, 16));                // x5 = 16
    img.push(addi(10, 0, 111));
    img.push(tests::i_type(0x67, 0, 0, 5, 0)); // jalr x0, 0(x5) -> instr 4
    img.push(addi(10, 0, 222));
    img.push(ECALL);
    if let Err(e) = check("jalr", img) { failures.push(e); }

    let mut img = Vec::new();
    img.push(jal(5, 8));                     // x5 = link = 4
    img.push(addi(10, 0, 111));
    img.push(addi(10, 5, 0));                // a0 = 4
    img.push(ECALL);
    if let Err(e) = check("jal-link", img) { failures.push(e); }

    if !failures.is_empty() {
        panic!("memory access / control flow differential test failed:\n{}", failures.join("\n"));
    }
    // Unaligned access: this implementation chooses to trap (allowed on RV32); asserted separately
    let mut img = Vec::new();
    img.extend(li(5, 0x1234_5678));
    img.extend(li(6, 0x1001));
    img.push(sw(6, 5, 0));
    img.push(ECALL);
    assert!(run_synthetic_args(&img, [0; 4]).is_err(), "misaligned sw must trap");

    let mut img = Vec::new();
    img.extend(li(6, 0x1002));
    img.push(lw(7, 6, 0));
    img.push(ECALL);
    assert!(run_synthetic_args(&img, [0; 4]).is_err(), "misaligned lw must trap");

    println!("memory access (lb/lbu/lh/lhu/sb/sh/sw/lw) and branches/jal/jalr/auipc all agree with rv32emu (aligned addresses)");
}

#[test]
fn large_forward_branch_and_odd_jalr() {
    // forward branch +0x800 (2048 bytes, the sign-bit boundary of the 13-bit immediate)
    let mut img = vec![0x00000513u32]; // addi a0,0,0
    img.push(b_type(0x63, 0, 0, 0, 2048)); // beq x0,x0,+2048 (use the encoder, don't hand-write it)
    for _ in 0..511 {
        img.push(0x00000013); // nop
    }
    img.push(0x07B00513); // addi a0,0,123
    img.push(ECALL);
    assert_eq!(run_synthetic_args(&img, [0; 4]).unwrap().y[0], 123);

    // jalr to an odd address: RV32 clears bit0 before aligning, so target=16 is legal
    let mut img = vec![];
    img.extend(li(5, 0x11)); // 17 -> clear bit0 -> 16
    img.push(tests::i_type(0x67, 0, 0, 5, 0)); // jalr x0,0(x5)
    img.push(0x00000013); // nop
    img.push(0x07B00513); // addi a0,0,123
    img.push(ECALL);
    assert_eq!(run_synthetic_args(&img, [0; 4]).unwrap().y[0], 123);
}
