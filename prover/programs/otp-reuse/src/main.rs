#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

/// One-time pad reuse (two-time pad): given c1 = m1^k, c2 = m2^k, and m1,
/// recovers m2 = c1^c2^m1 without knowing the key k.
#[no_mangle]
pub extern "C" fn _start(c1: u32, c2: u32, m1: u32, _a3: u32) -> ! {
    let m2 = c1 ^ c2 ^ m1;
    program_abi::commit_output(&[m2]);
}
