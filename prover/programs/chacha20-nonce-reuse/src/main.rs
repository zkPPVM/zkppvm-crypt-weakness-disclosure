#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

/// ChaCha20 nonce reuse (two-time pad).
///
/// The verifier encrypts two 16-byte messages under the same ChaCha20 key and nonce:
///
/// ```text
/// c1 = m1 ^ KS,  c2 = m2 ^ KS
/// ```
///
/// `x` is `[c1(4), c2(4), m1(4)]`. The attack recovers the other plaintext
/// without the key:
///
/// ```text
/// m2 = c1 ^ c2 ^ m1
/// ```
///
/// This is the keystream-reuse failure of a real CSPRNG (ChaCha20), not an OTP-only toy:
/// the verifier derives the ciphertexts with a real ChaCha20 block, and its checker verifies
/// that both ciphertexts use the same keystream and that the returned `y` decrypts `c2`.
#[no_mangle]
pub extern "C" fn _start(_a0: u32, _a1: u32, _a2: u32, _a3: u32) -> ! {
    let m2_0 = program_abi::pub_u32(0) ^ program_abi::pub_u32(4) ^ program_abi::pub_u32(8);
    let m2_1 = program_abi::pub_u32(1) ^ program_abi::pub_u32(5) ^ program_abi::pub_u32(9);
    let m2_2 = program_abi::pub_u32(2) ^ program_abi::pub_u32(6) ^ program_abi::pub_u32(10);
    let m2_3 = program_abi::pub_u32(3) ^ program_abi::pub_u32(7) ^ program_abi::pub_u32(11);
    program_abi::commit_output(&[m2_0, m2_1, m2_2, m2_3]);
}
