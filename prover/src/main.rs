//! Prover CLI.
//!
//!   prover commit --demo X                   ① publish P_digest
//!   prover prove  --demo X --digest <P_digest> --challenge challenge.json
//!   prover tool <asm|exec|loop|scale|bench|memory-footprint>
//!
//! The challenge JSON is produced by the verifier and carries only the public input and public
//! parameters. The prover computes `y` itself and never receives the verifier's CheckOutput as an
//! execution input: the interpreter is given only `image + x`.

use std::{fs, time::Instant};

use anyhow::{Context, Result, bail};
use prover::*;

fn flag(args: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    if let Some(v) = args.iter().rev().find_map(|a| a.strip_prefix(&prefix)) {
        return Some(v.to_string());
    }
    args.iter()
        .rposition(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .filter(|v| !v.starts_with("--"))
        .cloned()
}

fn flag_checked(args: &[String], name: &str) -> Result<Option<String>> {
    let prefix = format!("{name}=");
    let mut hits = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == name {
            match args.get(i + 1) {
                Some(v) if !v.starts_with("--") && !v.is_empty() => hits.push(v.clone()),
                _ => bail!("{name} needs a value"),
            }
        } else if let Some(v) = a.strip_prefix(&prefix) {
            if v.is_empty() {
                bail!("{name} has an empty value");
            }
            hits.push(v.to_string());
        }
    }
    match hits.len() {
        0 => Ok(None),
        1 => Ok(hits.pop()),
        _ => bail!("{name} specified multiple times"),
    }
}

fn value_of(args: &[String], name: &str) -> Result<Option<String>> {
    let n = args
        .iter()
        .filter(|a| *a == name || a.starts_with(&format!("{name}=")))
        .count();
    if n > 1 {
        bail!("{name} specified multiple times");
    }
    match flag(args, name) {
        Some(v) => Ok(Some(v)),
        None if n == 1 => bail!("{name} needs a value"),
        None => Ok(None),
    }
}

fn check_any_known_flags(args: &[String]) -> Result<()> {
    const KNOWN: &[&str] = &[
        "--demo",
        "--digest",
        "--challenge",
        "--out",
        "--image",
        "--n",
        "--words",
        "--sizes",
        "--receipt",
    ];
    for a in args.iter().skip(2) {
        if let Some(name) = a.split('=').next() {
            if name.starts_with("--") && !KNOWN.contains(&name) {
                bail!("unknown argument {a}");
            }
        }
    }
    Ok(())
}

fn num_flag<T: std::str::FromStr>(
    args: &[String],
    name: &str,
    default: Option<T>,
) -> Result<Option<T>> {
    if flag(args, name).is_none() && args.iter().any(|a| a == name) {
        bail!("{name} needs a value");
    }
    match flag(args, name) {
        None => Ok(default),
        Some(v) => v
            .parse::<T>()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("invalid value {v} for {name}")),
    }
}

fn take_receipt_kind(args: &[String]) -> Result<bool> {
    match value_of(args, "--receipt")?.as_deref() {
        None | Some("succinct") => Ok(true),
        Some("composite") => Ok(false),
        Some(other) => bail!("unknown --receipt {other} (choose succinct or composite)"),
    }
}

fn demo_name(args: &[String]) -> Result<String> {
    flag(args, "--demo").context("--demo is required")
}

fn demo_image(name: &str) -> Result<Vec<u32>> {
    let path = format!("prover/images/{name}.bin");
    load_image(&path).with_context(|| format!("{path}: read failed"))
}

#[derive(serde::Serialize)]
struct ClaimFile {
    demo: String,
    p_digest: String,
    x: Vec<u32>,
    y: Vec<u32>,
    image_id: String,
    receipt_kind: String,
    cycles: u64,
    prove_ms: f64,
}

fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    ((imm as u32 & 0xFFF) << 20) | (rs1 << 15) | (rd << 7) | 0x13
}
fn lui(rd: u32, imm20: u32) -> u32 {
    (imm20 << 12) | (rd << 7) | 0x37
}
fn sw(rs1: u32, rs2: u32, imm: i32) -> u32 {
    let imm = imm as u32;
    ((imm >> 5 & 0x7F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (2 << 12)
        | ((imm & 0x1F) << 7)
        | 0x23
}
const ECALL: u32 = 0x73;

fn main() -> Result<()> {
    let mut argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) == Some("tool") {
        if argv.len() < 3 {
            bail!("usage: prover tool <asm|exec|loop|scale|bench|memory-footprint>");
        }
        argv.remove(1);
    }
    let args = argv;
    check_any_known_flags(&args)?;
    let cmd = args.get(1).map(String::as_str).unwrap_or("asm");

    match cmd {
        "asm" => {
            let path =
                flag_checked(&args, "--image")?.context("asm needs --image <program image>")?;
            let img = load_image(&path)?;
            check_interp_id()?;
            println!("I_root     : {}", digest_hex(interp_id()));
            println!(
                "program image: {} words, P_digest {}",
                img.len(),
                hex32(&image_digest(&img))
            );
        }
        "bench" => {
            let trial = load_image("prover/images/rsa-trial-division.bin")?;
            let rsa = load_image("prover/images/rsa-hastad-broadcast.bin")?;
            println!(
                "{:<24} {:>10} {:>12} {:>10} {:>10} {:>8} {:>3}",
                "program", "x_pub", "cycles", "prove ms", "verify ms", "KiB", "ok"
            );
            // Bench fixtures only: 10403 = 101*103; 999983 is prime. These are data,
            // not an attack implementation.
            for (n, f) in [(10403u32, 101u32), (999_983u32, 999_983u32)] {
                let started = Instant::now();
                let out = prove(&trial, &[n, 0, 0, 0], false)?;
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                let started = Instant::now();
                let ok = out.journal.y == vec![f] && out.receipt.verify(interp_id()).is_ok();
                let vms = started.elapsed().as_secs_f64() * 1000.0;
                println!(
                    "{:<24} {:>10} {:>12} {:>10.0} {:>10.2} {:>8} {:>3}",
                    "rsa-trial-division",
                    n,
                    out.cycles,
                    ms,
                    vms,
                    bincode::serialize(&out.receipt)?.len() / 1024,
                    ok
                );
            }
            {
                // Håstad broadcast fixture: three e=3 keys, same m; known public input and y.
                let x = vec![
                    647797u32, 0, 103905, 0, 414727, 0, 218585, 0, 445999, 0, 82837, 0,
                ];
                let y = vec![125236u32, 0];
                let started = Instant::now();
                let out = prove(&rsa, &x, false)?;
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                let started = Instant::now();
                let ok = out.journal.y == y && out.receipt.verify(interp_id()).is_ok();
                let vms = started.elapsed().as_secs_f64() * 1000.0;
                println!(
                    "{:<24} {:>10} {:>12} {:>10.0} {:>10.2} {:>8} {:>3}",
                    "rsa-hastad-broadcast",
                    "m=125236",
                    out.cycles,
                    ms,
                    vms,
                    bincode::serialize(&out.receipt)?.len() / 1024,
                    ok
                );
            }
        }
        "scale" => {
            println!("n_instr,cycles,prove_ms,verify_ms,proof_kib");
            let sizes: Vec<usize> = match flag(&args, "--sizes") {
                Some(v) => v.split(',').filter_map(|s| s.parse().ok()).collect(),
                None => vec![16, 32, 64, 128, 256, 512, 1024, 2048],
            };
            for n in sizes {
                let increments = n.saturating_sub(1);
                let mut img: Vec<u32> = (0..increments).map(|_| addi(10, 10, 1)).collect();
                // Generic output ABI: write a0 to a scratch buffer, then a0=ptr, a1=1, a7=93.
                img.push(lui(5, 0x80));
                img.push(sw(5, 10, 0));
                img.push(lui(10, 0x80));
                img.push(addi(11, 0, 1));
                img.push(addi(17, 0, 93));
                img.push(ECALL);
                let started = Instant::now();
                let out = prove(&img, &[0, 0, 0, 0], false)?;
                let ms = started.elapsed().as_secs_f64() * 1000.0;
                let started = Instant::now();
                let ok = out.journal.y[0] == increments as u32
                    && out.receipt.verify(interp_id()).is_ok();
                let vms = started.elapsed().as_secs_f64() * 1000.0;
                if !ok {
                    bail!("scale n={n} failed");
                }
                println!(
                    "{n},{},{ms:.0},{vms:.2},{}",
                    out.cycles,
                    bincode::serialize(&out.receipt)?.len() / 1024
                );
            }
        }
        "loop" => {
            let n = num_flag::<u32>(&args, "--n", Some(1_000))?.unwrap();
            if n > 400_000 {
                bail!("--n limit is 400000");
            }
            let img = load_image("prover/images/loopbench.bin")?;
            let started = Instant::now();
            let out = run(&img, &[n, 0, 0, 0])?;
            let (mut a, mut b) = (0u32, 1u32);
            for _ in 0..n {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
            }
            let ok = out.journal.y[0] == a;
            println!(
                "[loopbench] n={n} fib(n)={} reference={} correct={ok} cycles={} ({:.1} cycles/iteration) exec={:?}",
                out.journal.y[0],
                a,
                out.cycles,
                out.cycles as f64 / n as f64,
                started.elapsed()
            );
            if !ok {
                bail!("loopbench mismatch");
            }
        }
        "memory-footprint" => {
            let words = num_flag::<u32>(&args, "--words", Some(65536))?.unwrap();
            if words > 65536 {
                bail!("words limit is 65536 (256 KiB)");
            }
            let img = load_image("prover/images/bigmem.bin")?;
            let cycles_of = |mode: u32| -> Result<u64> {
                let out = run(&img, &[words, mode, 0, 0])?;
                let mut sum = 0u32;
                for i in 0..words {
                    let v = i.wrapping_mul(2_654_435_761) ^ 0xA5A5_A5A5;
                    sum = sum.wrapping_add(if mode == 0 {
                        v
                    } else {
                        (words - 1).wrapping_mul(2_654_435_761) ^ 0xA5A5_A5A5
                    });
                }
                if out.journal.y[0] != sum {
                    bail!(
                        "memory-footprint mode={mode} result mismatch: {} != {sum}",
                        out.journal.y[0]
                    );
                }
                Ok(out.cycles)
            };
            let r_sparse = cycles_of(0)?;
            let r_same = cycles_of(1)?;
            println!(
                "[memory-footprint] {words} loop iterations, {} memory accesses:",
                words * 2
            );
            println!(
                "         footprint {} B (writes a different cell each round): cycles = {r_sparse}",
                words * 4
            );
            println!("         footprint 4 B (writes the same cell each round): cycles = {r_same}");
            println!(
                "         difference = {} cycles ({:.2}%): cost grows with the number of accesses, not with the footprint",
                (r_sparse as i64 - r_same as i64).abs(),
                100.0 * (r_sparse as f64 - r_same as f64).abs() / r_sparse as f64
            );
        }
        "exec" => {
            let name = demo_name(&args)?;
            let challenge_path =
                value_of(&args, "--challenge")?.context("exec needs --challenge")?;
            let ch = load_challenge(&challenge_path)?;
            if ch.demo != name {
                bail!("challenge file is for {}, not {name}", ch.demo);
            }
            let img = demo_image(&name)?;
            if parse_digest(&ch.p_digest)? != image_digest(&img) {
                bail!("P_digest in the challenge file does not match the program image");
            }
            // Only x is passed to the interpreter; the challenge has no y.
            let out = run(&img, &ch.x)?;
            println!(
                "[exec] demo={name} y={:?} cycles={} (execute only, no proof; y is computed by the program)",
                out.journal.y, out.cycles
            );
        }
        "commit" => {
            let name = demo_name(&args)?;
            let img = demo_image(&name)?;
            check_interp_id()?;
            println!("P_digest={}", hex32(&image_digest(&img)));
            println!("I_root={}", digest_hex(interp_id()));
        }
        "prove" => {
            let name = demo_name(&args)?;
            let img = demo_image(&name)?;
            let digest = image_digest(&img);
            let succinct = take_receipt_kind(&args)?;
            let h = value_of(&args, "--digest")?
                .context("prove needs --digest (the P_digest published by commit)")?;
            if parse_digest(&h)? != digest {
                bail!("P_digest does not match --digest");
            }
            let challenge_path =
                value_of(&args, "--challenge")?.context("prove needs --challenge")?;
            let ch = load_challenge(&challenge_path)?;
            if ch.demo != name {
                bail!("challenge file is for {}, not {name}", ch.demo);
            }
            if parse_digest(&ch.p_digest)? != digest {
                bail!("P_digest in the challenge file does not match --digest");
            }
            // The interpreter input is exactly image + x. The prover computes y; the
            // verifier will re-derive x and its own CheckOutput and accept or reject that y.
            let out = prove(&img, &ch.x, succinct)?;
            let proof_bytes = bincode::serialize(&out.receipt)?.len();
            println!(
                "[prove] program output y={:?} cycles={} proof_bytes={} elapsed={:?}",
                out.journal.y, out.cycles, proof_bytes, out.elapsed
            );
            if let Some(prefix) = value_of(&args, "--out")? {
                write_artifacts(&prefix, &name, &out, succinct)?;
            }
        }
        other => bail!("unknown command: {other}"),
    }
    Ok(())
}

fn write_artifacts(
    prefix: &str,
    name: &str,
    out: &prover::ProofOutcome,
    succinct: bool,
) -> Result<()> {
    if let Some(parent) = std::path::Path::new(prefix).parent() {
        fs::create_dir_all(parent)?;
    }
    let proof = bincode::serialize(&out.receipt)?;
    fs::write(format!("{prefix}.proof"), &proof)?;
    let claim = ClaimFile {
        demo: name.to_string(),
        p_digest: hex32(&out.journal.p_digest),
        x: out.journal.x.clone(),
        y: out.journal.y.clone(),
        image_id: digest_hex(interp_id()),
        receipt_kind: if succinct {
            "succinct".into()
        } else {
            "composite".into()
        },
        cycles: out.cycles,
        prove_ms: out.elapsed.as_secs_f64() * 1000.0,
    };
    fs::write(
        format!("{prefix}.claim.json"),
        format!("{}\n", serde_json::to_string_pretty(&claim)?),
    )?;
    println!(
        "wrote {prefix}.proof ({} bytes) / {prefix}.claim.json",
        proof.len()
    );
    Ok(())
}
