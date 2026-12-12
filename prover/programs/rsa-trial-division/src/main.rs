#![no_std]
#![no_main]

use core::panic::PanicInfo;

mod algo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

/// Entry: a0 = N; output a0 = factor(N).
#[no_mangle]
pub extern "C" fn _start(n: u32, _a1: u32, _a2: u32, _a3: u32) -> ! {
    let f = algo::factor(n);
    program_abi::commit_output(&[f]);
}
