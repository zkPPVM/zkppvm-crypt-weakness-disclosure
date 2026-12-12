//! RSA common-modulus attack: the private program for `rsa-commonmod`.

fn egcd(a: i64, b: i64) -> (i64, i64, i64) {
    if b == 0 {
        (a, 1, 0)
    } else {
        let (g, x, y) = egcd(b, a % b);
        (g, y, x - (a / b) * y)
    }
}

fn mulmodn(a: u64, b: u64, m: u64) -> u64 {
    let (aa, bb) = (a % m, b % m);
    // m <= 2^31 => aa*bb <= 2^62, so u64 is enough.
    (aa * bb) % m
}

fn modinv(a: u64, m: u64) -> u64 {
    let (g, x, _) = egcd(a as i64, m as i64);
    assert!(g == 1);
    let m_i = m as i64;
    (((x % m_i) + m_i) % m_i) as u64
}

/// Same `n`, coprime exponents e1=3, e2=5: `m = c1^2 * c2^{-1} mod n`.
pub fn rsa_common_modulus(n: u64, c1: u64, c2: u64) -> u64 {
    let inv = modinv(c2 % n, n);
    mulmodn(mulmodn(c1, c1, n), inv, n)
}
