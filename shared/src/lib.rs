//! Constants, the journal struct, and hashing conventions shared by both protocol sides.
//!
//! The prover, verifier and interpreter must all use the definitions here, not each keep its own copy: if the byte order of
//! `p_digest`, the program memory layout, or the image/public-input limits ever diverge, the verifier and the interpreter stop agreeing.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;
#[cfg(feature = "challenge")]
use alloc::string::String;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use layout::*;

/// Public answer-checking interface.
///
/// A verifier derives an implementation together with the public input `x` from its trusted seed;
/// after the prover returns `y` in the journal, the verifier calls [`CheckOutput::check`]. The
/// prover may read this trait and any concrete implementation (they are public), but it cannot
/// inject one: the verifier always uses the implementation it derived itself.
pub trait CheckOutput {
    /// Return `true` iff `y` is an acceptable answer for the public input `x`.
    ///
    /// `x` is the complete public input, not a fixed-size prefix. The verifier binds it with
    /// the derived `x`; direct callers of `check` must use that same input.
    fn check(&self, x: &[u32], y: &[u32]) -> bool;
}

/// The data a successful execution publicly commits to the risc0 journal.
///
/// It contains public values only: `p_digest`, the full public input `x`, and the output `y`.
/// Program bytes, registers, and memory are not included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalData {
    /// SHA-256 of the private program image (computed over u32 words in little-endian byte order).
    pub p_digest: [u8; 32],
    /// The complete public input `x`.
    pub x: Vec<u32>,
    /// Public output `y`; its length is chosen by the program via the output ABI.
    pub y: Vec<u32>,
}

/// Computes SHA-256 over a sequence of 32-bit words in little-endian byte order.
///
/// Convention: the prover's `load_image` reads the flat `.bin` as a word sequence; the build script pads the
/// final `.bin` to a multiple of 4 bytes, so the hash covers exactly the flat image bytes.
pub fn sha256_words(words: &[u32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for w in words {
        hasher.update(w.to_le_bytes());
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

/// Commitment to the private program image, `P_digest`.
pub fn image_digest(words: &[u32]) -> [u8; 32] {
    sha256_words(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_empty_and_known_answer() {
        // SHA-256("") = e3b0c442...b855
        assert_eq!(
            sha256_words(&[]),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
    }

    #[test]
    fn sha256_words_is_little_endian() {
        // SHA-256(01 00 00 00) — the little-endian encoding of word 1
        let got = sha256_words(&[1]);
        let mut hasher = Sha256::new();
        hasher.update([1u8, 0, 0, 0]);
        let out = hasher.finalize();
        let mut want = [0u8; 32];
        want.copy_from_slice(&out);
        assert_eq!(got, want);
    }
}

/// Challenge JSON exchanged between the verifier and the prover.
///
/// The current format is `demo`, `p_digest`, `seed`, and `x`: `x` is the complete public input.
/// `y` is **not** part of the challenge; the prover computes it and the verifier takes it from the
/// journal. The checker is not part of the challenge either: the verifier derives it from
/// `(demo, seed)`.
///
/// Unknown fields are rejected. A challenge that still carries a `y`, a legacy field, or a prover-supplied `check_output` is not accepted; derive a fresh challenge.
#[cfg(feature = "challenge")]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub demo: String,
    pub p_digest: String,
    pub seed: String,
    pub x: Vec<u32>,
}

#[cfg(feature = "challenge")]
impl Challenge {
    /// Validate the structural invariants of the prover-facing challenge format.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.demo.is_empty() {
            return Err("demo must not be empty");
        }
        Ok(())
    }
}
