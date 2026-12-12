//! Random-program differential test: for random instruction sequences the final state under the interpreter and under rv32emu must agree.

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
    let dir = std::env::temp_dir().join("privprog-fuzz");
    std::fs::create_dir_all(&dir).unwrap();
    let s = dir.join(format!("{name}.S"));
    let e = dir.join(format!("{name}.elf"));
    std::fs::write(&s, asm).unwrap();
    let ok = Command::new(gcc())
        .args(["-march=rv32im", "-mabi=ilp32", "-nostdlib", "-nostartfiles", "-Wl,-Ttext=0", "-Wl,--build-id=none"])
        .arg("-o").arg(&e).arg(&s)
        .status().ok()?;
    if !ok.success() { return None; }
    let out = Command::new(oracle_path()).arg(e.to_str()?).arg("0,0,0,0").output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().rev() {
        let v: Vec<u32> = line.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if v.len() == 4 { return Some([v[0], v[1], v[2], v[3]]); }
    }
    None
}

fn gen_prog(seed: u64) -> Vec<u32> {
    let mut rng = Lcg(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut img = Vec::new();
    for r in 5..10u32 {
        img.extend(li(r, rng.next()));
    }
    for _ in 0..10 {
        let rd = 5 + rng.next() % 5;
        let rs1 = 5 + rng.next() % 5;
        let rs2 = 5 + rng.next() % 5;
        let k = rng.next() % 18;
        let ins = match k {
            0 => add(rd, rs1, rs2),
            1 => sub(rd, rs1, rs2),
            2 => and(rd, rs1, rs2),
            3 => or(rd, rs1, rs2),
            4 => xor(rd, rs1, rs2),
            5 => r_type(0x33, rd, 1, rs1, rs2, 0),
            6 => r_type(0x33, rd, 5, rs1, rs2, 0),
            7 => r_type(0x33, rd, 5, rs1, rs2, 0x20),
            8 => r_type(0x33, rd, 2, rs1, rs2, 0),
            9 => r_type(0x33, rd, 3, rs1, rs2, 0),
            10 => mul(rd, rs1, rs2),
            11 => r_type(0x33, rd, 3, rs1, rs2, 1),
            12 => r_type(0x33, rd, 1, rs1, rs2, 1),
            13 => r_type(0x33, rd, 2, rs1, rs2, 1),
            14 => i_type(0x13, rd, 0, rs1, (rng.next() as i32 % 2048) - 1024),
            15 => i_type(0x13, rd, 1, rs1, (rng.next() % 32) as i32),
            16 => i_type(0x13, rd, 5, rs1, (rng.next() % 32) as i32),
            17 => i_type(0x13, rd, 4, rs1, (rng.next() % 2048) as i32),
            _ => unreachable!(),
        };
        img.push(ins);
    }
    img.push(addi(10, 5, 0));
    img.push(addi(11, 6, 0));
    img.push(addi(12, 7, 0));
    img.push(addi(13, 8, 0));
    img.push(ECALL);
    img
}

#[test]
fn random_programs_match_rv32emu() {
    assert!(Path::new(&oracle_path()).exists(), "missing oracle: run ./scripts/build_oracle.sh");
    assert!(gcc_ok(), "missing cross compiler: set RISCV_GCC or run ./scripts/fetch_toolchain.sh");
    let mut bad = Vec::new();
    for seed in 1..=120u64 {
        let img = gen_prog(seed);
        let ours = run_synthetic_args(&img, [0; 4]).expect("run").y;
        let theirs = oracle_run(&img, &format!("f{seed}")).expect("oracle");
        if ours != theirs.to_vec() {
            bad.push((seed, ours, theirs, img.clone()));
            if bad.len() >= 3 { break; }
        }
    }
    if !bad.is_empty() {
        for (seed, ours, theirs, img) in &bad {
            eprintln!("seed {seed}: ours={ours:?} oracle={theirs:?}");
            for (i, w) in img.iter().enumerate() { eprintln!("  {i:2}: {w:08x}"); }
        }
        panic!("random-program differential test failed");
    }
    println!("120 random programs agree with rv32emu");
}
