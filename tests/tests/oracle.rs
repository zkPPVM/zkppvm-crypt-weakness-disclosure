//! Differential test: the same RV32IM image must produce the same result under rv32emu (the reference emulator) and under our RISC Zero interpreter.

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

fn images() -> Vec<(&'static str, Vec<u32>)> {
    vec![
        (
            "trial-division",
            vec![
                addi(11, 0, 2),
                mul(12, 11, 11),
                bltu(10, 12, 24),
                remu(13, 10, 11),
                beq(13, 0, 12),
                addi(11, 11, 1),
                jal(0, -20),
                addi(10, 11, 0),
                ECALL,
            ],
        ),
        (
            "alu-mix",
            vec![
                addi(11, 10, 7),
                addi(12, 0, 3),
                xor(13, 11, 12),
                or(13, 13, 10),
                and(14, 13, 12),
                slli(15, 14, 2),
                srli(16, 15, 1),
                add(10, 16, 13),
                slli(16, 10, 1),
                srli(10, 16, 1),
                ECALL,
            ],
        ),
        (
            "mem-loop",
            vec![
                lui(3, 0x1),      // x3 = 0x1000
                addi(4, 0, 0),    // sum = 0
                addi(5, 0, 1),    // i = 1
                add(6, 4, 5),
                sw(3, 6, 0),
                lw(4, 3, 0),
                addi(5, 5, 1),
                addi(7, 0, 6),
                bltu(5, 7, -20),
                addi(10, 4, 0),
                ECALL,
            ],
        ),
    ]
}

fn run_oracle(elf: &str, args: [u32; 4]) -> Option<[u32; 4]> {
    let out = Command::new(oracle_path())
        .arg(elf)
        .arg(format!("{},{},{},{}", args[0], args[1], args[2], args[3]))
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().rev() {
        let vals: Vec<u32> = line.split_whitespace().filter_map(|s| s.parse().ok()).collect();
        if vals.len() == 4 {
            return Some([vals[0], vals[1], vals[2], vals[3]]);
        }
    }
    None
}

#[test]
fn interpreter_matches_rv32emu() {
    assert!(Path::new(&oracle_path()).exists(), "missing oracle: run ./scripts/build_oracle.sh");
    assert!(gcc_ok(), "missing cross compiler: set RISCV_GCC or run ./scripts/fetch_toolchain.sh");
    let cases = [(299u32), (10403), (97), (65536), (1000), (0xFFFF_FFFF)];
    for (name, img) in images() {
        let mut asm = String::from(".section .text\n.globl _start\n_start:\n");
        for w in &img {
            asm.push_str(&format!("  .word 0x{w:08x}\n"));
        }
        let dir = std::env::temp_dir().join(format!("privprog-oracle-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let s_path = dir.join("g.S");
        let elf_path = dir.join("g.elf");
        std::fs::write(&s_path, &asm).unwrap();
        let status = Command::new(gcc())
            .args(["-march=rv32im", "-mabi=ilp32", "-nostdlib", "-nostartfiles", "-Wl,-Ttext=0", "-Wl,--build-id=none"])
            .arg("-o").arg(&elf_path).arg(&s_path)
            .status()
            .expect("gcc");
        assert!(status.success(), "gcc failed for {name}");

        for n in cases {
            let args = [n, 0, 0, 0];
            let ours = run_synthetic_args(&img, args).expect("run").y;
            let theirs = run_oracle(elf_path.to_str().unwrap(), args)
                .unwrap_or_else(|| panic!("oracle failed for {name} n={n}"));
            assert_eq!(ours, theirs.to_vec(), "{name} n={n}: interpreter vs rv32emu");
        }
        println!("{name}: matches rv32emu on {:?}", cases);
    }
}
