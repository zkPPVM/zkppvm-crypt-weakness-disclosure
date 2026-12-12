//! Prover-side harness.
//!
//! The prover owns the private program image `P`, computes its digest, and asks
//! the risc0 prover to prove `∃ bytes. SHA256(bytes)=P_digest ∧ Interp(bytes,x)=y`.
//! This crate contains prover-side helpers and local measurement tools.

use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use risc0_zkvm::{ExecutorEnv, ProverOpts, Receipt, default_executor, default_prover};
use shared::JournalData;

pub use common::{
    INTERP_ELF, check_interp_id, digest_hex, hex32, interp_id, parse_digest, parse_image_id,
};

/// Read a challenge JSON produced by the verifier.
///
/// The current format contains only `demo`, `p_digest`, `seed` and `x`; `x` is the complete public
/// input, and `y` is a prover output, not an input. Unknown fields are rejected, so an old challenge
/// that still carries `y`, a legacy field, or a prover-supplied `check_output` must be
/// regenerated with `verifier derive`.
pub fn load_challenge(path: &str) -> Result<shared::Challenge> {
    let text = std::fs::read_to_string(path).with_context(|| format!("{path}: read failed"))?;
    let ch: shared::Challenge = serde_json::from_str(&text).with_context(|| {
        format!("{path}: invalid challenge JSON; expected demo, p_digest, seed, x")
    })?;
    ch.validate().map_err(|e| anyhow::anyhow!("{path}: {e}"))?;
    Ok(ch)
}

/// `P_digest`: SHA-256 over the image as little-endian u32 bytes.
pub fn image_digest(words: &[u32]) -> [u8; 32] {
    shared::image_digest(words)
}

fn env_for(image: &[u32], x: &[u32]) -> Result<ExecutorEnv<'static>> {
    let env = ExecutorEnv::builder()
        .write(&image.to_vec())
        .context("write image")?
        .write(&x.to_vec())
        .context("write x")?
        .build()
        .context("build ExecutorEnv")?;
    Ok(env)
}

/// Execution result (no proof produced).
pub struct RunOutcome {
    pub journal: JournalData,
    pub cycles: u64,
}

/// Execute the public interpreter in the risc0 executor; used for measurement.
pub fn run(image: &[u32], x: &[u32]) -> Result<RunOutcome> {
    let session = default_executor()
        .execute(env_for(image, x)?, INTERP_ELF)
        .context("execute interpreter")?;
    if !session.exit_code.is_ok() {
        bail!(
            "interpreter execution failed (trap): {:?}",
            session.exit_code
        );
    }
    let journal: JournalData = session.journal.decode().context("decode journal")?;
    let cycles = session.cycles();
    Ok(RunOutcome { journal, cycles })
}

/// Proof result.
pub struct ProofOutcome {
    pub receipt: Receipt,
    pub journal: JournalData,
    pub cycles: u64,
    pub elapsed: Duration,
}

/// Generate a proof. `succinct=true` is the protocol default; `false` is
/// composite, for local speed measurement only.
pub fn prove(image: &[u32], x: &[u32], succinct: bool) -> Result<ProofOutcome> {
    let opts = if succinct {
        ProverOpts::succinct()
    } else {
        ProverOpts::composite()
    };
    let started = Instant::now();
    let info = default_prover()
        .prove_with_opts(env_for(image, x)?, INTERP_ELF, &opts)
        .context("prove interpreter execution")?;
    let elapsed = started.elapsed();
    let journal: JournalData = info.receipt.journal.decode().context("decode journal")?;
    Ok(ProofOutcome {
        receipt: info.receipt,
        journal,
        cycles: info.stats.total_cycles,
        elapsed,
    })
}

/// Read a flat memory image (little-endian bytes → u32 words).
///
/// The image is code + read-only data + any padding, not necessarily one instruction
/// per word. The build script pads the final `.bin` to a multiple of 4 bytes; a `.bin` that is not a
/// multiple of 4 bytes is rejected instead of silently zero-filling a partial word.
pub fn load_image(path: &str) -> std::io::Result<Vec<u32>> {
    let bytes = std::fs::read(path)?;
    if bytes.len() % 4 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{path}: flat image length {} is not a multiple of 4 bytes",
                bytes.len()
            ),
        ));
    }
    Ok(bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}
