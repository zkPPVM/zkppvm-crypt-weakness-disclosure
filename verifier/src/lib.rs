//! Verifier-side harness.
//!
//! The verifier derives the public instance `x` and a public [`CheckOutput`] from the scheme and
//! its trusted seed, verifies the prover's receipt, takes the prover's `y` from the journal, and
//! asks the derived checker whether that `y` is correct. It never sees the private program `P`,
//! never contains an attack implementation, and does not need to know `y` in advance.

pub mod challenge;
pub mod chacha20;
pub mod checks;
pub mod md5;

pub use challenge::{Instance, Rng, derive as derive_instance, is_prime, next_prime};
pub use checks::*;
pub use shared::CheckOutput;

use anyhow::{Context, Result, bail};
use risc0_zkvm::{InnerReceipt, Receipt};
use shared::JournalData;

pub use common::{
    INTERP_ELF, check_interp_id, digest_hex, hex32, interp_id, parse_digest, parse_image_id,
};

/// State the verifier expects for one round.
///
/// The checker is private and can only be obtained from a verifier-derived [`Instance`] through
/// [`Expected::from_instance`]; `Instance` itself has crate-private fields and a crate-private
/// constructor. This is the API-level guarantee that a CheckOutput copy supplied by the prover
/// (for example, an extra field in a challenge JSON) never takes part in acceptance: the verifier
/// reconstructs its own checker from `(demo, seed)`.
pub struct Expected {
    /// `P_digest` published in the commit step.
    pub p_digest: [u8; 32],
    /// Full public input `x` derived by the verifier from the seed.
    x: Vec<u32>,
    /// Answer checker derived by the verifier from the same seed.
    check_output: Box<dyn CheckOutput>,
}

impl Expected {
    /// Build the expected state from a verifier-derived instance.
    pub fn from_instance(p_digest: [u8; 32], instance: Instance) -> Self {
        Self {
            p_digest,
            x: instance.x,
            check_output: instance.check_output,
        }
    }

    /// Public input `x` the verifier derived.
    pub fn x(&self) -> &[u32] {
        &self.x
    }
}

/// Verify the journal against the verifier's derived public state.
///
/// This is the receipt-independent part of [`verify_with`]: it checks `P_digest` and `x`,
/// and finally calls the verifier-derived [`CheckOutput`] on the journal's `y`. The caller
/// must already have verified the receipt that produced `journal`.
pub fn verify_journal(journal: &JournalData, expected: &Expected) -> Result<()> {
    if journal.p_digest != expected.p_digest {
        bail!("P_digest in the journal does not match the value published in the commit step");
    }
    if journal.x.as_slice() != expected.x.as_slice() {
        bail!(
            "x in the journal does not match the full derived input: {:?} != {:?}",
            journal.x,
            expected.x
        );
    }
    if !expected.check_output.check(&expected.x, &journal.y) {
        bail!(
            "verifier-derived CheckOutput rejected the journal output y={:?} for x={:?}",
            journal.y,
            expected.x
        );
    }
    Ok(())
}

/// Verify a receipt and check it against the verifier's derived public state.
///
/// Only succinct receipts are accepted by default: composite exposes the rv32im seal of each
/// segment and the execution length, and is for local speed measurement only. To verify a
/// composite, use [`verify_with`] and pass `allow_composite = true` explicitly.
pub fn verify(receipt: &Receipt, expected: &Expected) -> Result<JournalData> {
    verify_with(receipt, expected, false)
}

/// Same as [`verify`], but explicitly allows composite (speed measurement only; not a protocol proof).
pub fn verify_with(
    receipt: &Receipt,
    expected: &Expected,
    allow_composite: bool,
) -> Result<JournalData> {
    match &receipt.inner {
        InnerReceipt::Succinct(_) => {}
        InnerReceipt::Composite(_) if allow_composite => {}
        InnerReceipt::Composite(_) => {
            bail!(
                "reject composite receipt: it exposes segment seals/execution length; use --allow-composite only for speed measurement"
            )
        }
        InnerReceipt::Fake(_) => bail!("reject fake/dev-mode receipt (not a real STARK)"),
        InnerReceipt::Groth16(_) => {
            bail!("reject Groth16 receipt: this protocol only accepts succinct post-quantum STARKs")
        }
        _ => bail!("reject unsupported receipt kind: only succinct (or explicitly allowed composite) is accepted"),
    }

    // I_root must be bound to the interpreter ELF shipped with the repo; otherwise verify
    // would trust a replaceable images/interp.id text, which amounts to allowing another interpreter.
    check_interp_id().context("verifier's built-in I_root does not match images/interp.elf")?;

    // Pinned interpreter ImageID + Halted(0) + journal integrity
    receipt
        .verify(interp_id())
        .context("risc0 receipt verification failed")?;

    let j: JournalData = receipt.journal.decode().context("decode journal")?;
    verify_journal(&j, expected)?;
    Ok(j)
}

/// Upper bound on the receipt file size; a succinct proof is about 220 KiB, so keep headroom but reject oversized files.
const MAX_RECEIPT_BYTES: u64 = 16 << 20;

/// Read a bincode-serialized receipt.
pub fn read_receipt(path: &str) -> Result<Receipt> {
    let meta = std::fs::metadata(path).with_context(|| format!("{path}: read failed"))?;
    if meta.len() > MAX_RECEIPT_BYTES {
        bail!(
            "{path}: receipt file too large ({} bytes > {MAX_RECEIPT_BYTES})",
            meta.len()
        );
    }
    let bytes = std::fs::read(path).with_context(|| format!("{path}: read failed"))?;
    bincode::deserialize(&bytes).with_context(|| format!("{path}: not a valid receipt"))
}
