//! Attack-irrelevant plumbing shared by the prover and verifier.
//!
//! This crate contains only the public interpreter image/ID and digest
//! formatting/parsing helpers. It contains no demo logic and no attack code.

use anyhow::{bail, Context, Result};
use risc0_zkvm::{compute_image_id, Digest};

/// risc0 ELF of the public RISC-V interpreter; prebuilt by `scripts/build_interp.sh`.
pub const INTERP_ELF: &[u8] = include_bytes!("../../images/interp.elf");

/// Interpreter ImageID (8 u32 words, 8 hex digits each).
const INTERP_ID_HEX: &str = include_str!("../../images/interp.id");

/// ImageID of the public interpreter.
pub fn interp_id() -> Digest {
    parse_image_id(INTERP_ID_HEX.trim()).expect("images/interp.id should be 8 u32 words in hex")
}

/// Format a Digest as the hex of 8 u32 words.
pub fn digest_hex(d: Digest) -> String {
    d.as_words().iter().map(|w| format!("{w:08x}")).collect()
}

/// Parse an ImageID hex string of 8 u32 words.
pub fn parse_image_id(s: &str) -> Result<Digest> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() != 64 {
        bail!("ImageID should be 64 hex characters (8 u32 words)");
    }
    let mut words = [0u32; 8];
    for (i, w) in words.iter_mut().enumerate() {
        *w = u32::from_str_radix(&s[i * 8..(i + 1) * 8], 16)
            .with_context(|| format!("ImageID word {i} is not valid hex"))?;
    }
    Ok(Digest::from(words))
}

/// Hex of a 32-byte digest.
pub fn hex32(b: &[u8; 32]) -> String {
    hex::encode(b)
}

/// Parse the hex of a 32-byte digest.
pub fn parse_digest(s: &str) -> Result<[u8; 32]> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() != 64 {
        bail!("digest should be 64 hex characters (32 bytes)");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("digest byte {i} is not valid hex"))?;
    }
    Ok(out)
}

/// Check that the embedded ELF matches `images/interp.id`.
pub fn check_interp_id() -> Result<()> {
    let want = interp_id();
    let got = compute_image_id(INTERP_ELF).context("compute_image_id")?;
    if want != got {
        bail!("images/interp.id does not match images/interp.elf");
    }
    Ok(())
}
