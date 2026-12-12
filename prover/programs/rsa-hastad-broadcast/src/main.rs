#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn egcd(a: i64, b: i64) -> (i64, i64, i64) {
    if b == 0 {
        (a, 1, 0)
    } else {
        let (g, x, y) = egcd(b, a % b);
        (g, y, x - (a / b) * y)
    }
}

fn modinv(a: u64, m: u64) -> u64 {
    let (g, x, _) = egcd(a as i64, m as i64);
    assert!(g == 1);
    let m_i = m as i64;
    (((x % m_i) + m_i) % m_i) as u64
}

/// `a + b mod m`, assuming `a, b < m` and `m < 2^63` (so `a + b` cannot overflow).
fn addmod(a: u64, b: u64, m: u64) -> u64 {
    let s = a + b;
    if s >= m {
        s - m
    } else {
        s
    }
}

/// `a * b mod m` by double-and-add: no 128-bit division, which dominates the
/// RV32IM cycle count. Requires `m < 2^63`.
fn mulmod(mut a: u64, mut b: u64, m: u64) -> u64 {
    a %= m;
    let mut r = 0u64;
    while b > 0 {
        if b & 1 == 1 {
            r = addmod(r, a, m);
        }
        a = addmod(a, a, m);
        b >>= 1;
    }
    r
}

/// Exact integer cube root of a u64: returns `Some(r)` iff `r³ == x`.
fn icbrt_exact(x: u64) -> Option<u64> {
    if x == 0 {
        return Some(0);
    }
    let bits = 64 - x.leading_zeros();
    let mut hi = 1u64 << ((bits + 2) / 3 + 1);
    let mut lo = 0u64;
    while lo < hi {
        let mid = (lo + hi) / 2;
        let m3 = mid.checked_mul(mid).and_then(|v| v.checked_mul(mid));
        match m3 {
            Some(v) if v < x => lo = mid + 1,
            _ => hi = mid,
        }
    }
    if lo.checked_mul(lo).and_then(|v| v.checked_mul(lo)) == Some(x) {
        Some(lo)
    } else {
        None
    }
}

/// Håstad broadcast attack on textbook RSA with e=3.
///
/// The same message `m` is encrypted under three pairwise-coprime moduli
/// `n1, n2, n3`: `c_i = m³ mod n_i`. CRT reconstructs `x = m³ mod n1n2n3`;
/// because the challenge guarantees `m³ < n1n2n3`, `x` is exactly `m³` and the
/// integer cube root returns `m`. Unlike the degenerate single-modulus case,
/// each `c_i` is a genuine reduction modulo `n_i`, so one ciphertext alone
/// cannot be cube-rooted.
///
/// All arithmetic is u64: the demo scale keeps `n1n2n3 < 2^63`, so no 128-bit
/// division is needed. The modulus product is checked for overflow.
fn rsa_hastad_broadcast(n1: u64, c1: u64, n2: u64, c2: u64, n3: u64, c3: u64) -> Option<u64> {
    if n1 < 2 || n2 < 2 || n3 < 2 {
        return None;
    }
    if gcd_u64(n1, n2) != 1 || gcd_u64(n1, n3) != 1 || gcd_u64(n2, n3) != 1 {
        return None;
    }
    let nn = n1.checked_mul(n2).and_then(|v| v.checked_mul(n3))?;
    if nn >= (1u64 << 63) {
        return None; // addmod assumes m < 2^63
    }
    let m1 = n2.checked_mul(n3)?;
    let m2 = n1.checked_mul(n3)?;
    let m3 = n1.checked_mul(n2)?;
    let inv1 = modinv(m1 % n1, n1);
    let inv2 = modinv(m2 % n2, n2);
    let inv3 = modinv(m3 % n3, n3);
    let x1 = mulmod(mulmod(c1, m1, nn), inv1, nn);
    let x2 = mulmod(mulmod(c2, m2, nn), inv2, nn);
    let x3 = mulmod(mulmod(c3, m3, nn), inv3, nn);
    let x = addmod(addmod(x1, x2, nn), x3, nn);
    icbrt_exact(x)
}

/// `x` is the 12 words of `[n1, c1, n2, c2, n3, c3]` (each 64-bit
/// little-endian): the verifier encrypted the same `m` under three coprime
/// moduli. Output `a0..a1 = m`.
#[no_mangle]
pub extern "C" fn _start(_a0: u32, _a1: u32, _a2: u32, _a3: u32) -> ! {
    let n1 = program_abi::pub_u64(0);
    let c1 = program_abi::pub_u64(1);
    let n2 = program_abi::pub_u64(2);
    let c2 = program_abi::pub_u64(3);
    let n3 = program_abi::pub_u64(4);
    let c3 = program_abi::pub_u64(5);
    let m = rsa_hastad_broadcast(n1, c1, n2, c2, n3, c3).unwrap_or(0);
    program_abi::commit_output(&[m as u32, (m >> 32) as u32]);
}
