#![no_std]
#![no_main]
use core::panic::PanicInfo;
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

/// Compute-throughput benchmark: the n-th Fibonacci number (a pure-ALU for loop, involving no cryptography).
/// Used to measure "the cost of each program instruction" and "the linear growth of rows with the iteration count".
/// n is given by word 0 of `x`.
///
/// `black_box` stops the compiler from folding the recurrence into a closed-form formula; otherwise the loop body would not be measured.
#[no_mangle]
pub extern "C" fn _start(_a0: u32, _a1: u32, _a2: u32, _a3: u32) -> ! {
    let n = program_abi::pub_u32(0);
    let mut a = 0u32;
    let mut b = 1u32;
    let mut i = 0u32;
    while i < n {
        let t = a.wrapping_add(b);
        a = b;
        b = t;
        i += 1;
    }
    // Hand only the final result to a place the compiler cannot see, so the whole loop is not folded away
    a = core::hint::black_box(a);
    program_abi::commit_output(&[a]);
}
