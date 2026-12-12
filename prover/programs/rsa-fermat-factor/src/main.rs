#![no_std]
#![no_main]
use core::panic::PanicInfo;

mod algo;
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

/// a0..a1 = n (64-bit); output a0 = p, a1 = q
#[no_mangle]
pub extern "C" fn _start(n_lo: u32, n_hi: u32, _a2: u32, _a3: u32) -> ! {
    let n = (n_lo as u64) | ((n_hi as u64) << 32);
    let (p, q) = algo::fermat_factor(n);
    program_abi::commit_output(&[p, q]);
}
