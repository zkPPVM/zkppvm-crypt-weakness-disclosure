//! Verifier-side challenge generation: derive `x` and a public [`CheckOutput`] from a trusted
//! random source.
//!
//! The verifier knows the **scheme**, so it can construct the public instance and an answer-check
//! implementation. It does **not** need to retain the expected output `y`: the prover computes `y`
//! and the verifier takes it from the journal, then calls [`CheckOutput::check`].
//!
//! This module must not contain the prover's attack algorithm `P`: `P` lives only in the program
//! image.

use anyhow::{Result, bail};
use shared::CheckOutput;

use crate::checks::{
    ChaCha20NonceReuseCheck, DsaNonceReuseCheck, Md5LengthExtCheck, OtpReuseCheck,
    RsaCommonModCheck, RsaFermatCheck, RsaHastadBroadcastCheck, RsaTrialDivisionCheck,
};

/// Håstad broadcast demo scale (textbook RSA, e=3, three moduli). The challenge
/// itself does not depend on these numbers; tune them to fit the prover budget.
///
/// Each prime is `RSA3_PRIME_BITS` bits, so n_i = p_i·q_i is about twice that.
/// The message is below `2^RSA3_M_BITS`. The derivation below checks the two
/// conditions the challenge needs: `m³ > n_i` and `m³ < n1n2n3`.
const RSA3_PRIME_BITS: u32 = 9; // n_i ≈ 2^18..2^20
const RSA3_M_LO_BITS: u32 = 16; // lower bound keeps m³ > n_i
const RSA3_M_BITS: u32 = 17; // m ∈ [2^16, 2^17)

/// Deterministic pseudo-random source (splitmix64 variant).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    pub fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) as u32
    }
    pub fn range(&mut self, lo: u32, hi: u32) -> u32 {
        lo + self.next_u32() % (hi - lo)
    }
}

pub fn is_prime(n: u64) -> bool {
    if n < 2 {
        return false;
    }
    if n % 2 == 0 {
        return n == 2;
    }
    let mut i = 3;
    while i * i <= n {
        if n % i == 0 {
            return false;
        }
        i += 2;
    }
    true
}

pub fn next_prime(n: u64) -> u64 {
    let mut p = if n % 2 == 0 { n + 1 } else { n };
    while !is_prime(p) {
        p += 2;
    }
    p
}

fn gcd(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

pub(crate) fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

pub(crate) fn powmod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut acc = 1u64;
    while e > 0 {
        if e & 1 == 1 {
            acc = mulmod(acc, b, m);
        }
        b = mulmod(b, b, m);
        e >>= 1;
    }
    acc
}

/// Challenge instance derived by the verifier.
///
/// It contains the public input `x` and the answer checker. It
/// deliberately has **no `y` field**: the expected output is not part of the verifier's state.
///
/// Fields are crate-private and the constructor is crate-private, so an [`Instance`] can only come
/// from [`derive`]. External code (including the prover) cannot pair arbitrary input with an
/// injected checker and hand it to the verifier.
pub struct Instance {
    pub(crate) x: Vec<u32>,
    pub(crate) check_output: Box<dyn CheckOutput>,
}

impl Instance {
    pub(crate) fn new(x: Vec<u32>, check_output: Box<dyn CheckOutput>) -> Self {
        Self { x, check_output }
    }

    /// Full public input `x`.
    pub fn x(&self) -> &[u32] {
        &self.x
    }

    /// The verifier-derived checker for this instance.
    pub fn check_output(&self) -> &dyn CheckOutput {
        self.check_output.as_ref()
    }
}

/// Derive an instance from the demo name and seed. The seed stands for the verifier's trusted random source.
pub fn derive(case: &str, seed: u64) -> Result<Instance> {
    match case {
        "rsa-trial-division" => {
            let mut rng = Rng::new(seed ^ 0x4641_4354_0000_0001);
            let p = next_prime(101 + (rng.next_u32() % 200) as u64) as u32;
            let q = next_prime(1001 + (rng.next_u32() % 2000) as u64) as u32;
            let n = p * q;
            Ok(Instance::new(
                vec![n, 0, 0, 0],
                Box::new(RsaTrialDivisionCheck::new(n)),
            ))
        }
        "rsa-hastad-broadcast" => {
            let mut rng = Rng::new(seed ^ 0x5253_4100_0000_0001);
            // Håstad broadcast: three distinct RSA keys with e=3, n_i = p_i·q_i,
            // gcd(3, φ(n_i)) = 1, and pairwise-coprime moduli.
            let prime_lo = 1u32 << RSA3_PRIME_BITS;
            let prime_hi = 1u32 << (RSA3_PRIME_BITS + 1);
            let mut keys: Vec<u64> = Vec::new();
            while keys.len() < 3 {
                let p = next_prime(rng.range(prime_lo, prime_hi) as u64);
                let q = next_prime(rng.range(prime_lo, prime_hi) as u64);
                if p == q || (p - 1) % 3 == 0 || (q - 1) % 3 == 0 {
                    continue;
                }
                let n = p * q;
                if keys.iter().any(|k| gcd(*k, n) != 1) {
                    continue;
                }
                keys.push(n);
            }
            let (n1, n2, n3) = (keys[0], keys[1], keys[2]);
            let nn = n1 as u128 * n2 as u128 * n3 as u128;
            // The program's u64 CRT requires n1n2n3 < 2^63 (addmod must not overflow).
            if nn >= (1u128 << 63) {
                bail!("rsa-hastad-broadcast: n1n2n3 must stay below 2^63; lower RSA3_PRIME_BITS");
            }
            // Same message for all three recipients. The challenge guarantees
            // both m³ > n_i (so each c_i is a genuine reduction) and
            // m³ < n1n2n3 (so CRT recovers m³ exactly).
            let m = loop {
                let m = rng.range(1 << RSA3_M_LO_BITS, 1 << RSA3_M_BITS) as u64;
                let m3 = (m as u128) * (m as u128) * (m as u128);
                if m3 > n1.max(n2).max(n3) as u128 && m3 < nn {
                    break m;
                }
            };
            let m3 = (m as u128) * (m as u128) * (m as u128);
            let c1 = (m3 % n1 as u128) as u64;
            let c2 = (m3 % n2 as u128) as u64;
            let c3 = (m3 % n3 as u128) as u64;
            // Local `m` only builds c1..c3; it is not retained in the instance.
            Ok(Instance::new(
                vec![
                    n1 as u32,
                    (n1 >> 32) as u32,
                    c1 as u32,
                    (c1 >> 32) as u32,
                    n2 as u32,
                    (n2 >> 32) as u32,
                    c2 as u32,
                    (c2 >> 32) as u32,
                    n3 as u32,
                    (n3 >> 32) as u32,
                    c3 as u32,
                    (c3 >> 32) as u32,
                ],
                Box::new(RsaHastadBroadcastCheck::new([n1, n2, n3], [c1, c2, c3])),
            ))
        }
        "rsa-fermat-factor" => {
            let mut rng = Rng::new(seed ^ 0x4645_524D_0000_0002);
            let p = next_prime(rng.range(1 << 19, 1 << 20) as u64);
            let q = next_prime(p + rng.range(2, 4096) as u64);
            let n = p * q;
            Ok(Instance::new(
                vec![n as u32, (n >> 32) as u32, 0, 0],
                Box::new(RsaFermatCheck::new(n)),
            ))
        }
        "rsa-commonmod" => {
            let mut rng = Rng::new(seed ^ 0x434F_4D4D_0000_0003);
            let p = next_prime(rng.range(1 << 14, 1 << 15) as u64);
            let q = loop {
                let q = next_prime(rng.range(1 << 14, 1 << 15) as u64);
                if q != p {
                    break q;
                }
            };
            let n = p * q;
            let mut m = rng.range(2, n as u32) as u64;
            while gcd(m, n) != 1 {
                m = rng.range(2, n as u32) as u64;
            }
            // e1 = 3 and e2 = 5. `m` is only used to build the two ciphertexts; the
            // checker retains just (n, c1, c2) and verifies the exponent relations.
            let c1 = mulmod(mulmod(m, m, n), m, n);
            let c2 = mulmod(mulmod(mulmod(m, m, n), mulmod(m, m, n), n), m, n);
            Ok(Instance::new(
                vec![n as u32, c1 as u32, c2 as u32, 0],
                Box::new(RsaCommonModCheck::new(n as u32, c1 as u32, c2 as u32)),
            ))
        }
        "dsa-nonce-reuse-30bit" => {
            // Real (toy) DSA/ECDSA group: safe prime p = 2q + 1, q prime, and a
            // generator g of the order-q subgroup. The signature is the standard
            // s_i = k^{-1}(z_i + r·d) mod q with r = (g^k mod p) mod q.
            const DSA_Q_BITS: u32 = 30;
            let mut rng = Rng::new(seed ^ 0x4453_4100_0000_0004);
            let (p, q, g) = loop {
                let q = next_prime(rng.range(1u32 << (DSA_Q_BITS - 1), 1u32 << DSA_Q_BITS) as u64);
                let p = 2 * q + 1;
                if !is_prime(p) {
                    continue;
                }
                let h = rng.range(2, 1000) as u64;
                let g = mulmod(h, h, p);
                if g != 1 {
                    break (p, q, g);
                }
            };
            let d = rng.range(1, q as u32) as u64;
            let (k, r) = loop {
                let k = rng.range(1, q as u32) as u64;
                let r = powmod(g, k, p) % q;
                if r != 0 {
                    break (k, r);
                }
            };
            let inv = powmod(k, q - 2, q);
            let (z1, z2, s1, s2) = loop {
                let z1 = rng.range(1, q as u32) as u64;
                let z2 = rng.range(1, q as u32) as u64;
                if z1 == z2 {
                    continue;
                }
                let s1 = mulmod(inv, (z1 + mulmod(r, d, q)) % q, q);
                let s2 = mulmod(inv, (z2 + mulmod(r, d, q)) % q, q);
                if s1 != 0 && s2 != 0 && s1 != s2 {
                    break (z1, z2, s1, s2);
                }
            };
            Ok(Instance::new(
                vec![
                    p as u32,
                    (p >> 32) as u32,
                    q as u32,
                    (q >> 32) as u32,
                    g as u32,
                    (g >> 32) as u32,
                    r as u32,
                    (r >> 32) as u32,
                    z1 as u32,
                    (z1 >> 32) as u32,
                    z2 as u32,
                    (z2 >> 32) as u32,
                    s1 as u32,
                    (s1 >> 32) as u32,
                    s2 as u32,
                    (s2 >> 32) as u32,
                ],
                // `d` is used only to construct the signatures; the checker treats y as the
                // recovered private key, derives g^y mod p, and verifies both signatures without
                // retaining d.
                Box::new(DsaNonceReuseCheck::new(p, q, g, r, z1, z2, s1, s2)),
            ))
        }
        "otp-reuse" => {
            let mut rng = Rng::new(seed ^ 0x0750_0000_0000_0001);
            let k = rng.next_u32();
            let m1 = rng.next_u32();
            let m2 = rng.next_u32();
            let c1 = m1 ^ k;
            let c2 = m2 ^ k;
            Ok(Instance::new(
                vec![c1, c2, m1, 0],
                Box::new(OtpReuseCheck::new(c1, c2, m1)),
            ))
        }
        "chacha20-nonce-reuse" => {
            // A real CSPRNG/stream cipher misuse: the same 256-bit key and 96-bit nonce are used
            // for two messages, so the ChaCha20 keystream is reused. The challenge exposes the
            // two ciphertexts and the first plaintext; the prover recovers the second plaintext
            // without the key. `x` is `[c1(4), c2(4), m1(4)]`.
            let mut rng = Rng::new(seed ^ 0x4348_4143_0000_0005);
            let mut key = [0u32; 8];
            for k in &mut key {
                *k = rng.next_u32();
            }
            let nonce = [rng.next_u32(), rng.next_u32(), rng.next_u32()];
            let counter = 1u32;
            let ks = crate::chacha20::block(key, counter, nonce);
            let mut m1 = [0u32; 4];
            let mut m2 = [0u32; 4];
            for i in 0..4 {
                m1[i] = rng.next_u32();
                m2[i] = rng.next_u32();
            }
            let mut c1 = [0u32; 4];
            let mut c2 = [0u32; 4];
            for i in 0..4 {
                c1[i] = m1[i] ^ ks[i];
                c2[i] = m2[i] ^ ks[i];
            }
            let mut x = Vec::with_capacity(12);
            x.extend_from_slice(&c1);
            x.extend_from_slice(&c2);
            x.extend_from_slice(&m1);
            Ok(Instance::new(
                x,
                Box::new(ChaCha20NonceReuseCheck::new(
                    key, counter, nonce, c1, c2, m1,
                )),
            ))
        }
        "md5-lengthext" => {
            let mut rng = Rng::new(seed ^ 0x0D50_0000_0000_0003);
            // The verifier builds h0 from this prefix; the program only reads h0 and total_len.
            let prefix_len = rng.range(4, 9) as usize;
            let msg_len = rng.range(4, 17) as usize;
            let mut data = Vec::with_capacity(prefix_len + msg_len);
            for _ in 0..prefix_len {
                data.push(rng.next_u32() as u8);
            }
            for _ in 0..msg_len {
                data.push(b'a' + (rng.next_u32() % 26) as u8);
            }
            let total = data.len();
            // The verifier knows prefix||msg and hashes the full message; it does not run
            // the length-extension attack, which is the prover's private program.
            let h0 = crate::md5::md5(&data);
            let mut full = data;
            full.extend_from_slice(&crate::md5::padding(total));
            full.extend_from_slice(crate::md5::SUFFIX);
            Ok(Instance::new(
                vec![h0[0], h0[1], h0[2], h0[3], total as u32, 0, 0, 0],
                Box::new(Md5LengthExtCheck::new(h0, total as u32, full)),
            ))
        }
        "dsa-nonce-reuse-61bit" => {
            // Real 61-bit DSA/ECDSA group: q is a 61-bit prime, p = 2q + 1 is a
            // 62-bit safe prime, and g = 4 has order q. The signatures use the
            // standard equation s_i = k^{-1}(z_i + r·d) mod q with
            // r = (g^k mod p) mod q; two signatures share the same k.
            //
            // The domain parameters are fixed public constants (as in DSA), so the
            // challenge only draws d, k and z_i from the verifier's seed. Miller-Rabin
            // and g^q mod p = 1 were checked when these constants were chosen.
            const P: u64 = 2_305_843_009_213_699_919;
            const Q: u64 = 1_152_921_504_606_849_959;
            const G: u64 = 4;
            let mut rng = Rng::new(seed ^ 0x4453_4100_0000_0061);
            let next_u64 = |r: &mut Rng| ((r.next_u32() as u64) << 32) | r.next_u32() as u64;
            let d = (next_u64(&mut rng) % (Q - 1)) + 1;
            let k = loop {
                let k = (next_u64(&mut rng) % (Q - 1)) + 1;
                if k != 0 {
                    break k;
                }
            };
            let r = loop {
                let r = powmod(G, k, P) % Q;
                if r != 0 {
                    break r;
                }
            };
            let inv = powmod(k, Q - 2, Q);
            let (z1, z2, s1, s2) = loop {
                let z1 = (next_u64(&mut rng) % (Q - 1)) + 1;
                let z2 = (next_u64(&mut rng) % (Q - 1)) + 1;
                if z1 == z2 {
                    continue;
                }
                let s1 = mulmod(inv, (z1 + mulmod(r, d, Q)) % Q, Q);
                let s2 = mulmod(inv, (z2 + mulmod(r, d, Q)) % Q, Q);
                if s1 != 0 && s2 != 0 && s1 != s2 {
                    break (z1, z2, s1, s2);
                }
            };
            Ok(Instance::new(
                vec![
                    P as u32,
                    (P >> 32) as u32,
                    Q as u32,
                    (Q >> 32) as u32,
                    G as u32,
                    (G >> 32) as u32,
                    r as u32,
                    (r >> 32) as u32,
                    z1 as u32,
                    (z1 >> 32) as u32,
                    z2 as u32,
                    (z2 >> 32) as u32,
                    s1 as u32,
                    (s1 >> 32) as u32,
                    s2 as u32,
                    (s2 >> 32) as u32,
                ],
                // `d` is used only to construct the signatures; the checker treats y as the
                // recovered private key, derives g^y mod p, and verifies both signatures without
                // retaining d.
                Box::new(DsaNonceReuseCheck::new(P, Q, G, r, z1, z2, s1, s2)),
            ))
        }
        other => bail!("no such instance type: {other}"),
    }
}
