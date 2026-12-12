//! Trial division: the private attack program for `rsa-trial-division`.

/// Returns the smallest factor of `n`; if `n` is prime, returns `n`.
pub fn factor(n: u32) -> u32 {
    if n < 4 {
        return n;
    }
    let mut f = 2u32;
    // Use n/f instead of f*f so the 32-bit multiply does not wrap at f=65536.
    while f <= n / f {
        if n % f == 0 {
            return f;
        }
        f += 1;
    }
    n
}
