//! Differential tests for control flow and memory access: large-offset branches, jal/jalr, aligned memory access.
//! Everything is compared against rv32emu, focusing on the sign-bit boundary of the 13-bit branch immediate.

use std::{path::Path, process::Command};

use tests::*;

fn gcc() -> String {
    if let Ok(p) = std::env::var("RISCV_GCC") { return p; }
    let local = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../third_party/xpack-riscv/bin/riscv-none-elf-gcc");
    if local.exists() { return local.to_string_lossy().into_owned(); }
    "riscv-none-elf-gcc".to_string()
}

fn oracle_run(img: &[u32], name: &str) -> [u32; 4] {
    let mut asm = String::from(".section .text\n.globl _start\n_start:\n");
    for w in img { asm.push_str(&format!("  .word 0x{w:08x}\n")); }
    let dir = std::env::temp_dir().join("privprog-fuzzcf");
    std::fs::create_dir_all(&dir).unwrap();
    let s = dir.join(format!("{name}.S"));
    let e = dir.join(format!("{name}.elf"));
    std::fs::write(&s, asm).unwrap();
    let st = Command::new(gcc())
        .args(["-march=rv32im", "-mabi=ilp32", "-nostdlib", "-nostartfiles", "-Wl,-Ttext=0", "-Wl,--build-id=none"])
        .arg("-o").arg(&e).arg(&s)
        .status().expect("gcc");
    assert!(st.success(), "gcc failed");
    let out = Command::new(format!("{}/../target/oracle", env!("CARGO_MANIFEST_DIR")))
        .arg(e.to_str().unwrap()).arg("0,0,0,0").output().expect("oracle");
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().rev() {
        let v: Vec<u32> = line.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if v.len() == 4 { return [v[0], v[1], v[2], v[3]]; }
    }
    panic!("oracle produced no output");
}

fn check(name: &str, img: Vec<u32>) {
    let ours = run_synthetic_args(&img, [0; 4]).unwrap_or_else(|e| panic!("{name}: run failed {e}")).y;
    let theirs = oracle_run(&img, name);
    assert_eq!(ours, theirs.to_vec(), "{name}: ours={ours:?} oracle={theirs:?}");
}

#[test]
fn branches_and_jumps_match_rv32emu() {
    assert!(Path::new(&format!("{}/../target/oracle", env!("CARGO_MANIFEST_DIR"))).exists());

    // Forward branch: offsets from 1 to 1023 words (covering the immediate boundary on both sides of 0x800)
    for k in [1usize, 2, 510, 511, 512, 513, 1023] {
        let mut img = vec![b_type(0x63, 0, 0, 0, (k * 4) as i32)]; // beq x0,x0,+4k
        for _ in 0..k - 1 { img.push(0x00000013); } // nop
        img.push(addi(10, 0, 1));
        img.push(ECALL);
        check(&format!("fwd{k}"), img);
    }

    // Backward branch: counted loop (bne jumps back to the preceding addi)
    for n in [1u32, 2, 7, 40] {
        let mut img = vec![addi(5, 0, n as i32)];
        img.push(addi(5, 5, -1));
        img.push(b_type(0x63, 1, 0, 5, -4));
        img.push(addi(10, 5, 0));
        img.push(ECALL);
        check(&format!("loop{n}"), img);
    }

    // jal forward + jalr back
    for k in [1usize, 2, 511, 1023] {
        let mut img = vec![jal(5, (k * 4) as i32)]; // skip k words
        for _ in 0..k { img.push(0x00000013); }
        img.push(addi(10, 0, 5));
        img.push(ECALL);
        check(&format!("jal{k}"), img);
    }
    // jalr: jump to an instruction inside the image
    let img = vec![
        addi(5, 0, 12),             // x5 = 12 (word 3)
        i_type(0x67, 0, 0, 5, 0),   // jalr x0,0(x5)
        ECALL,                      // skipped
        addi(10, 0, 7),
        ECALL,
    ];
    check("jalr_fwd", img);

    // jalr with rd == rs1: the link uses the old rs1, and the target also comes from the old rs1
    let img = vec![
        addi(5, 0, 16),             // x5 = 16 (word 4)
        i_type(0x67, 5, 0, 5, 0),   // jalr x5,0(x5)
        ECALL,                      // skipped
        ECALL,                      // skipped
        addi(10, 5, 0),             // a0 = link = 8
        ECALL,
    ];
    check("jalr_link", img);
}

#[test]
fn aligned_memory_mix_matches_rv32emu() {
    assert!(Path::new(&format!("{}/../target/oracle", env!("CARGO_MANIFEST_DIR"))).exists());
    let mut rng = Lcg(0x1234_5678);
    for case in 0..8u32 {
        let mut img = Vec::new();
        for i in 0..8u32 {
            let addr = 0x7000 + (rng.next() % 0x100) * 4;
            let val = rng.next();
            img.extend(li(5 + i % 4, val));
            img.extend(li(6, addr));
            img.push(s_type(0x23, 2, 6, 5 + i % 4, 0)); // sw
            img.push(i_type(0x03, 7, 2, 6, 0));         // lw
            img.push(r_type(0x33, 8, 4, 8, 7, 0));      // xor x8
        }
        img.push(addi(10, 8, 0));
        img.push(ECALL);
        check(&format!("mem{case}"), img);
    }
}
