//! Verifier-side MD5 reference used **only** to construct the verifier's challenge.
//!
//! This is the public MD5 scheme, not the prover's length-extension program:
//! the verifier knows the full message and can hash it directly. The attack
//! program `P` remains private to the program image.

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_compress(state: &mut [u32; 4], block: &[u8; 64]) {
    let mut m = [0u32; 16];
    for (i, chunk) in block.chunks(4).enumerate() {
        m[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    for i in 0..64 {
        let (f, g) = match i / 16 {
            0 => ((b & c) | (!b & d), i),
            1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            2 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let tmp = d;
        d = c;
        c = b;
        let sum = a.wrapping_add(f).wrapping_add(MD5_K[i]).wrapping_add(m[g]);
        b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
        a = tmp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

/// MD5 (demo only; input length < 2^32 bytes).
pub fn md5(data: &[u8]) -> [u32; 4] {
    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let mut block = [0u8; 64];
    let mut off = 0;
    while off + 64 <= data.len() {
        block.copy_from_slice(&data[off..off + 64]);
        md5_compress(&mut state, &block);
        off += 64;
    }
    let rem = data.len() - off;
    block = [0u8; 64];
    block[..rem].copy_from_slice(&data[off..]);
    block[rem] = 0x80;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    if rem < 56 {
        block[56..].copy_from_slice(&bit_len.to_le_bytes());
        md5_compress(&mut state, &block);
    } else {
        md5_compress(&mut state, &block);
        block = [0u8; 64];
        block[56..].copy_from_slice(&bit_len.to_le_bytes());
        md5_compress(&mut state, &block);
    }
    state
}

/// MD5 padding for a message of `len` bytes: 0x80, zeros to 56 mod 64, then
/// the 64-bit little-endian bit length.
pub fn padding(len: usize) -> Vec<u8> {
    let mut pad = Vec::with_capacity(72);
    pad.push(0x80);
    while (len + pad.len()) % 64 != 56 {
        pad.push(0);
    }
    pad.extend_from_slice(&((len as u64).wrapping_mul(8)).to_le_bytes());
    pad
}

/// Suffix used by the `md5-lengthext` challenge.
pub const SUFFIX: &[u8] = b"&admin=true";
