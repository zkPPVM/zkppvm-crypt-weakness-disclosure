//! Fermat factorization: the private attack program for `rsa-fermat-factor`.

/// Floor integer square root (Newton, seeded from the bit length).
fn isqrt(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let bits = 64 - n.leading_zeros();
    let mut x = 1u64 << ((bits + 1) / 2);
    loop {
        let y = (x + n / x) / 2;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// Fermat factorization, for `n` whose prime factors are close.
pub fn fermat_factor(n: u64) -> (u32, u32) {
    if n % 2 == 0 {
        let h = n / 2;
        return if h <= u32::MAX as u64 { (2, h as u32) } else { (0, 0) };
    }
    let mut a = isqrt(n);
    if a * a < n {
        a += 1;
    }
    loop {
        let b2 = a * a - n;
        let b = isqrt(b2);
        if b * b == b2 {
            return ((a - b) as u32, (a + b) as u32);
        }
        a += 1;
    }
}
