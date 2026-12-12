//! Differential test for real Rust program images: each program must produce the same
//! variable-length output `y` under `interp-core` and under the independent rv32emu oracle.

use std::path::Path;
use std::process::Command;

use tests::*;

fn oracle_path() -> String {
    format!("{}/../target/oracle", env!("CARGO_MANIFEST_DIR"))
}

fn run_oracle_output(elf: &str, x: &[u32]) -> Option<Vec<u32>> {
    let args = format!(
        "{},{},{},{}",
        x[0], x[1], x[2], x[3]
    );
    let x_arg = x
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let out = Command::new(oracle_path())
        .arg(elf)
        .arg(args)
        .arg(x_arg)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines().rev() {
        let Some(rest) = line.strip_prefix("y:") else {
            continue;
        };
        return Some(
            rest.split_whitespace()
                .filter_map(|s| s.parse::<u32>().ok())
                .collect(),
        );
    }
    None
}

#[test]
fn rust_program_outputs_match_rv32emu() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let root = Path::new(manifest).parent().unwrap();
    let elf_dir = root.join("target/riscv32im-unknown-none-elf/release");

    let demos = [
        "rsa-trial-division",
        "rsa-fermat-factor",
        "rsa-commonmod",
        "otp-reuse",
        "chacha20-nonce-reuse",
        "md5-lengthext",
        "dsa-nonce-reuse-30bit",
        "rsa-hastad-broadcast",
        "dsa-nonce-reuse-61bit",
    ];

    for demo in demos {
        let img = load_image(
            root.join("prover/images")
                .join(format!("{demo}.bin"))
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let elf = elf_dir.join(format!("program-{demo}"));
        if !elf.exists() {
            eprintln!(
                "[program] missing {}; run ./scripts/build_programs.sh first",
                elf.display()
            );
            continue;
        }
        for seed in [1u64, 2, 3] {
            let inst = derive_instance(demo, seed).unwrap();
            let ours = run_x(&img, inst.x()).unwrap().y;
            assert!(
                inst.check_output().check(inst.x(), &ours),
                "{demo} seed={seed}: CheckOutput rejected y={ours:?}"
            );
            let theirs = run_oracle_output(elf.to_str().unwrap(), inst.x())
                .unwrap_or_else(|| panic!("{demo} seed={seed}: oracle failed"));
            assert_eq!(
                ours, theirs,
                "{demo} seed={seed}: interpreter and rv32emu output differ"
            );
        }
    }
    println!("Rust programs' variable-length y matches rv32emu");
}
