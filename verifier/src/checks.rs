//! Verifier-side [`CheckOutput`] implementations, one per attack demo.
//!
//! These implementations are public: the prover may read them, ignore them, or use them for its
//! own cross-checks. They never enter the interpreter's input. The verifier derives the instance
//! used for acceptance from its own `(demo, seed)` via [`crate::challenge::derive`]; a copy
//! supplied by the prover is not accepted anywhere.
//!
//! Each implementation keeps only the public parameters of the scheme (never the expected `y`) and
//! decides whether the `y` committed in the journal is a correct answer. For example,
//! [`RsaCommonModCheck`] retains only `n, c1, c2` and checks the exponent relations
//! `y^3 mod n == c1` and `y^5 mod n == c2`; it never stores the recovered message. The one
//! exception is `md5-lengthext`, which retains the full public message (regenerated from the seed)
//! because `x` contains only `h0` and `total_len`; that message is public input, not the
//! answer digest.

use shared::{ABI_ARG_WORDS, CheckOutput};

use crate::challenge::{mulmod, powmod};

/// `[lo, hi]` little-endian word pair to a 64-bit value.
fn pack_u64(lo: u32, hi: u32) -> u64 {
    (lo as u64) | ((hi as u64) << 32)
}

/// The verifier passes the complete public input as `x`; there is no fixed-size prefix.
fn d_matches(x: &[u32], want: &[u32]) -> bool {
    x == want
}

/// `rsa-trial-division`: `y[0]` is a non-trivial factor of `n`.
///
/// This deliberately accepts either factor, not only the smallest one: any `1 < f < n` with
/// `n % f == 0` is a valid answer to "factor this modulus".
#[derive(Clone, Copy, Debug)]
pub struct RsaTrialDivisionCheck {
    n: u32,
}

impl RsaTrialDivisionCheck {
    pub fn new(n: u32) -> Self {
        Self { n }
    }
}

impl CheckOutput for RsaTrialDivisionCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [self.n, 0, 0, 0];
        if !d_matches(x, &want) || y.len() != 1 {
            return false;
        }
        let n = self.n as u64;
        let f = y[0] as u64;
        n > 1 && f > 1 && f < n && n % f == 0
    }
}

/// `rsa-fermat-factor`: `y[0] · y[1] == n`.
#[derive(Clone, Copy, Debug)]
pub struct RsaFermatCheck {
    n: u64,
}

impl RsaFermatCheck {
    pub fn new(n: u64) -> Self {
        Self { n }
    }
}

impl CheckOutput for RsaFermatCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [self.n as u32, (self.n >> 32) as u32, 0, 0];
        if !d_matches(x, &want) || y.len() != 2 {
            return false;
        }
        let p = y[0] as u64;
        let q = y[1] as u64;
        p > 1 && q > 1 && (p as u128) * (q as u128) == self.n as u128
    }
}

/// `rsa-commonmod`: the same `m` under the same `n` with `e1 = 3` and `e2 = 5`.
///
/// The verifier keeps only the public `(n, c1, c2)`. It does not retain `m`, so this demo is the
/// protocol's "the verifier need not know `y` in advance" example: knowledge of `y` is not needed
/// to decide whether the prover's answer satisfies the RSA exponent relations.
#[derive(Clone, Copy, Debug)]
pub struct RsaCommonModCheck {
    n: u32,
    c1: u32,
    c2: u32,
}

impl RsaCommonModCheck {
    /// The two public exponents used by this demo.
    pub const E1: u32 = 3;
    pub const E2: u32 = 5;

    pub fn new(n: u32, c1: u32, c2: u32) -> Self {
        Self { n, c1, c2 }
    }
}

impl CheckOutput for RsaCommonModCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [self.n, self.c1, self.c2, 0];
        if !d_matches(x, &want) || y.len() != 1 {
            return false;
        }
        let n = self.n as u64;
        let m = y[0] as u64;
        if n < 2 || m >= n {
            return false;
        }
        powmod(m, Self::E1 as u64, n) == self.c1 as u64
            && powmod(m, Self::E2 as u64, n) == self.c2 as u64
    }
}

/// `rsa-hastad-broadcast`: `y^3 mod n_i == c_i` for all three coprime moduli, with the
/// canonical bound `y^3 < n1n2n3` (otherwise `m + t·n1n2n3` would also pass).
#[derive(Clone, Copy, Debug)]
pub struct RsaHastadBroadcastCheck {
    n: [u64; 3],
    c: [u64; 3],
}

impl RsaHastadBroadcastCheck {
    pub fn new(n: [u64; 3], c: [u64; 3]) -> Self {
        Self { n, c }
    }
}

impl CheckOutput for RsaHastadBroadcastCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [
            self.n[0] as u32,
            (self.n[0] >> 32) as u32,
            self.c[0] as u32,
            (self.c[0] >> 32) as u32,
            self.n[1] as u32,
            (self.n[1] >> 32) as u32,
            self.c[1] as u32,
            (self.c[1] >> 32) as u32,
            self.n[2] as u32,
            (self.n[2] >> 32) as u32,
            self.c[2] as u32,
            (self.c[2] >> 32) as u32,
        ];
        if !d_matches(x, &want) || y.len() != 2 {
            return false;
        }
        let m = pack_u64(y[0], y[1]);
        if m < 2 {
            return false;
        }
        // Canonical bound: the Håstad reconstruction satisfies m³ < n1n2n3. Without it,
        // m + t·(n1n2n3) would also satisfy all three cube congruences. The true m³ fits u128;
        // an oversized representative overflows and is rejected.
        let product = self.n[0] as u128 * self.n[1] as u128 * self.n[2] as u128;
        let m3 = (m as u128)
            .checked_mul(m as u128)
            .and_then(|v| v.checked_mul(m as u128));
        if m3.is_none_or(|v| v >= product) {
            return false;
        }
        for i in 0..3 {
            if self.n[i] < 2 || self.c[i] >= self.n[i] {
                return false;
            }
            if powmod(m, 3, self.n[i]) != self.c[i] {
                return false;
            }
        }
        true
    }
}

/// Verify one DSA/ECDSA signature `(r, s)` on `z` under the private key `d`.
///
/// The journal output `y` is the recovered DSA private key `d`, so the public key used in the
/// standard verification equation is `g^d mod p`.
fn dsa_verify_one(p: u64, q: u64, g: u64, r: u64, z: u64, s: u64, d: u64) -> bool {
    if p < 3 || q < 3 || r == 0 || r >= q || s == 0 || s >= q || d == 0 || d >= q {
        return false;
    }
    // q is prime in this demo, so Fermat's little theorem gives the inverse.
    let w = powmod(s, q - 2, q);
    let u1 = mulmod(z % q, w, q);
    let u2 = mulmod(r % q, w, q);
    let public_key = powmod(g, d, p);
    let v = mulmod(powmod(g, u1, p), powmod(public_key, u2, p), p) % q;
    v == r
}

/// `dsa-nonce-reuse-30bit`: `y` is the recovered DSA private key; derive `g^y mod p` and verify both signatures.
#[derive(Clone, Copy, Debug)]
pub struct DsaNonceReuseCheck {
    p: u64,
    q: u64,
    g: u64,
    r: u64,
    z1: u64,
    z2: u64,
    s1: u64,
    s2: u64,
}

impl DsaNonceReuseCheck {
    #[allow(clippy::too_many_arguments)]
    pub fn new(p: u64, q: u64, g: u64, r: u64, z1: u64, z2: u64, s1: u64, s2: u64) -> Self {
        Self {
            p,
            q,
            g,
            r,
            z1,
            z2,
            s1,
            s2,
        }
    }
}

impl CheckOutput for DsaNonceReuseCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [
            self.p as u32,
            (self.p >> 32) as u32,
            self.q as u32,
            (self.q >> 32) as u32,
            self.g as u32,
            (self.g >> 32) as u32,
            self.r as u32,
            (self.r >> 32) as u32,
            self.z1 as u32,
            (self.z1 >> 32) as u32,
            self.z2 as u32,
            (self.z2 >> 32) as u32,
            self.s1 as u32,
            (self.s1 >> 32) as u32,
            self.s2 as u32,
            (self.s2 >> 32) as u32,
        ];
        if !d_matches(x, &want) || y.len() != 2 {
            return false;
        }
        let d = pack_u64(y[0], y[1]);
        dsa_verify_one(self.p, self.q, self.g, self.r, self.z1, self.s1, d)
            && dsa_verify_one(self.p, self.q, self.g, self.r, self.z2, self.s2, d)
    }
}

/// `otp-reuse`: `y == c1 ^ c2 ^ m1` (two-time pad).
#[derive(Clone, Copy, Debug)]
pub struct OtpReuseCheck {
    c1: u32,
    c2: u32,
    m1: u32,
}

impl OtpReuseCheck {
    pub fn new(c1: u32, c2: u32, m1: u32) -> Self {
        Self { c1, c2, m1 }
    }
}

impl CheckOutput for OtpReuseCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [self.c1, self.c2, self.m1, 0];
        if !d_matches(x, &want) || y.len() != 1 {
            return false;
        }
        y[0] == self.c1 ^ self.c2 ^ self.m1
    }
}

/// `chacha20-nonce-reuse`: two messages encrypted with the same ChaCha20 key and nonce.
///
/// The verifier keeps the key/nonce it derived from the seed, the two ciphertexts and the known
/// first plaintext. The journal's `y` is the recovered second plaintext. The checker recomputes
/// the ChaCha20 block from the key/nonce, verifies that both ciphertexts use the same keystream,
/// and verifies that `y` decrypts `c2`. It does not retain `y`.
#[derive(Clone, Debug)]
pub struct ChaCha20NonceReuseCheck {
    key: [u32; 8],
    counter: u32,
    nonce: [u32; 3],
    c1: [u32; ABI_ARG_WORDS],
    c2: [u32; ABI_ARG_WORDS],
    m1: [u32; ABI_ARG_WORDS],
}

impl ChaCha20NonceReuseCheck {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        key: [u32; 8],
        counter: u32,
        nonce: [u32; 3],
        c1: [u32; ABI_ARG_WORDS],
        c2: [u32; ABI_ARG_WORDS],
        m1: [u32; ABI_ARG_WORDS],
    ) -> Self {
        Self {
            key,
            counter,
            nonce,
            c1,
            c2,
            m1,
        }
    }
}

impl CheckOutput for ChaCha20NonceReuseCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [
            self.c1[0], self.c1[1], self.c1[2], self.c1[3], self.c2[0], self.c2[1], self.c2[2],
            self.c2[3], self.m1[0], self.m1[1], self.m1[2], self.m1[3],
        ];
        if !d_matches(x, &want) || y.len() != 4 {
            return false;
        }
        let ks = crate::chacha20::block(self.key, self.counter, self.nonce);
        for i in 0..ABI_ARG_WORDS {
            if self.c1[i] ^ self.m1[i] != ks[i] {
                return false;
            }
            if self.c2[i] ^ y[i] != ks[i] {
                return false;
            }
        }
        true
    }
}

/// `md5-lengthext`: `y == MD5(full message)`.
///
/// The verifier keeps the full message (prefix, glue padding and suffix) and the public
/// `total_len`, not the expected digest.
#[derive(Clone, Debug)]
pub struct Md5LengthExtCheck {
    h0: [u32; ABI_ARG_WORDS],
    total_len: u32,
    full: Vec<u8>,
}

impl Md5LengthExtCheck {
    pub fn new(h0: [u32; ABI_ARG_WORDS], total_len: u32, full: Vec<u8>) -> Self {
        Self {
            h0,
            total_len,
            full,
        }
    }
}

impl CheckOutput for Md5LengthExtCheck {
    fn check(&self, x: &[u32], y: &[u32]) -> bool {
        let want = [
            self.h0[0],
            self.h0[1],
            self.h0[2],
            self.h0[3],
            self.total_len,
            0,
            0,
            0,
        ];
        if !d_matches(x, &want) || y.len() != 4 {
            return false;
        }
        let digest = crate::md5::md5(&self.full);
        y == digest.as_slice()
    }
}
