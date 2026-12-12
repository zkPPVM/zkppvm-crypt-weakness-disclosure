#![no_std]
#![no_main]
use core::panic::PanicInfo;
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

fn addmod(a: u64, b: u64, m: u64) -> u64 {
    let s = a + b;
    if s >= m { s - m } else { s }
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

fn egcd(a: i128, b: i128) -> (i128, i128, i128) {
    if b == 0 {
        (a, 1, 0)
    } else {
        let (g, x, y) = egcd(b, a % b);
        (g, y, x - (a / b) * y)
    }
}

/// Modular inverse by extended Euclid. `m < 2^61`, so the i128 coefficients
/// (bounded by `m`) cannot overflow even for the `(a/b)*y` term.
fn modinv(a: u64, m: u64) -> u64 {
    let (g, x, _) = egcd(a as i128, m as i128);
    assert!(g == 1);
    let mi = m as i128;
    (((x % mi) + mi) % mi) as u64
}

/// DSA nonce reuse with a real 61-bit toy group.
///
/// `x` is 8 little-endian u64 words: `[p, q, g, r, z1, z2, s1, s2]`,
/// where `q` is a 61-bit prime, `p = 2q+1` is a 62-bit safe prime, `g` has
/// order `q`, and `r = (g^k mod p) mod q`. Two signatures share the same nonce
/// `k`, so `d = (z1*s2 - z2*s1) / (r*(s1 - s2)) mod q`.
///
/// The program reads only `q, r, z1, z2, s1, s2`; `p` and `g` are public
/// parameters used by the verifier's signature check.
#[no_mangle]
pub extern "C" fn _start(_a0: u32, _a1: u32, _a2: u32, _a3: u32) -> ! {
    let q = program_abi::pub_u64(1);
    let r = program_abi::pub_u64(3);
    let z1 = program_abi::pub_u64(4);
    let z2 = program_abi::pub_u64(5);
    let s1 = program_abi::pub_u64(6);
    let s2 = program_abi::pub_u64(7);
    let num = (mulmod(z1, s2, q) + q - mulmod(z2, s1, q)) % q;
    let den = mulmod(r, (s1 + q - s2) % q, q);
    let d = mulmod(num, modinv(den, q), q);
    program_abi::commit_output(&[d as u32, (d >> 32) as u32]);
}
