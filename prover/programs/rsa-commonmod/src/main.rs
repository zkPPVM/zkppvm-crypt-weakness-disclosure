#![no_std]
#![no_main]
use core::panic::PanicInfo;

mod algo;
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

/// a0 = n, a1 = c1 (=m^3 mod n), a2 = c2 (=m^5 mod n); output a0 = m
#[no_mangle]
pub extern "C" fn _start(n: u32, c1: u32, c2: u32, _a3: u32) -> ! {
    let m = algo::rsa_common_modulus(n as u64, c1 as u64, c2 as u64);
    program_abi::commit_output(&[m as u32]);
}
