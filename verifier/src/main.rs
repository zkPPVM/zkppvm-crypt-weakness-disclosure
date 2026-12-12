//! Verifier CLI.
//!
//!   verifier derive --demo X --seed S --digest <P_digest> --out challenge.json
//!   verifier verify --demo X --seed S --digest <P_digest> --proof proof.bin
//!
//! The verifier knows the scheme and derives `x` plus its own public CheckOutput; it never sees the
//! private program `P`, never constructs a proof, and does not need to know `y` before the prover
//! returns it.

use std::fs;

use anyhow::{Context, Result, bail};
use verifier::*;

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
        "--seed",
        "--proof",
        "--out",
        "--allow-composite",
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

fn take_seed(args: &[String]) -> Result<u64> {
    let h = value_of(args, "--seed")?
        .context("--seed is required (the verifier's public randomness source)")?;
    let raw = h.trim();
    let (digits, radix) = if let Some(x) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
    {
        (x, 16)
    } else {
        (raw, 10)
    };
    let v = u64::from_str_radix(digits, radix)
        .map_err(|e| anyhow::anyhow!("bad --seed (decimal or 0x hex): {e}"))?;
    println!(
        "[seed] 0x{v:016x} (verifier-supplied challenge seed; must be fresh and drawn from the public randomness source after P_digest is published)"
    );
    Ok(v)
}

fn demo_name(args: &[String]) -> Result<String> {
    flag(args, "--demo").context("--demo is required")
}

fn derive_for(name: &str, seed: u64) -> Result<Instance> {
    derive_instance(name, seed)
}

fn write_challenge(path: &str, ch: &shared::Challenge) -> Result<()> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = serde_json::to_string_pretty(ch)?;
    fs::write(path, format!("{text}\n"))?;
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    check_any_known_flags(&args)?;
    let cmd = args.get(1).map(String::as_str).unwrap_or("derive");

    match cmd {
        "derive" => {
            let name = demo_name(&args)?;
            let h = value_of(&args, "--digest")?
                .context("derive needs --digest (the P_digest published by commit)")?;
            let digest = parse_digest(&h)?;
            let seed = take_seed(&args)?;
            let inst = derive_for(&name, seed)?;
            let x = inst.x().to_vec();
            let ch = shared::Challenge {
                demo: name.clone(),
                p_digest: hex32(&digest),
                seed: format!("0x{seed:016x}"),
                x,
            };
            let json = serde_json::to_string_pretty(&ch)?;
            println!("{json}");
            if let Some(path) = value_of(&args, "--out")? {
                write_challenge(&path, &ch)?;
                println!("[challenge] wrote {path}");
            }
        }
        "verify" => {
            let name = demo_name(&args)?;
            let proof_path = value_of(&args, "--proof")?.context("--proof is required")?;
            let receipt = read_receipt(&proof_path)?;
            let h = value_of(&args, "--digest")?
                .context("verify needs --digest (the P_digest published by commit)")?;
            let want = parse_digest(&h)?;
            let allow_composite = args.iter().any(|a| a == "--allow-composite");
            let seed = take_seed(&args)?;
            // Re-derive x and the CheckOutput from the verifier's own seed. The prover's challenge
            // file is not read here, so a prover-supplied CheckOutput cannot take part.
            let inst = derive_for(&name, seed)?;
            let expected = Expected::from_instance(want, inst);
            let j = verify_with(&receipt, &expected, allow_composite)?;
            let kind = match &receipt.inner {
                risc0_zkvm::InnerReceipt::Succinct(_) => "succinct",
                risc0_zkvm::InnerReceipt::Composite(_) => {
                    "composite (speed measurement; leaks execution length)"
                }
                _ => "other",
            };
            println!("verified kind={kind} x_words={} y={:?}", j.x.len(), j.y);
        }
        other => bail!("unknown command: {other}"),
    }
    Ok(())
}
