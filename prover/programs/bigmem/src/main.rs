#![no_std]
#![no_main]
use core::panic::PanicInfo;
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

/// Memory access cost experiment. `x` gives two parameters:
///   [0] words: number of loop iterations
///   [1] mode : 0 = each iteration writes a **different** cell (footprint = words cells)
///              1 = each iteration writes the **same** cell (footprint = 1 cell)
/// Both modes have exactly the same instruction sequence and memory access count; only the address stride differs.
/// Comparing the rows of the two shows whether the cost tracks the "access count" or the "number of bytes occupied".
const BASE: usize = 0x20000;

#[inline(always)]
unsafe fn st(addr: usize, v: u32) { core::ptr::write_volatile(addr as *mut u32, v); }

#[inline(always)]
unsafe fn ld(addr: usize) -> u32 { core::ptr::read_volatile(addr as *const u32) }

#[no_mangle]
pub extern "C" fn _start(_a0: u32, _a1: u32, _a2: u32, _a3: u32) -> ! {
    let words = program_abi::pub_u32(0) as usize;
    let mode = program_abi::pub_u32(1);
    // The address computation is identical in both modes (one multiply); only the stride differs:
    //   stride = 4 -> each iteration lands in a different cell (footprint words cells)
    //   stride = 0 -> each iteration lands in the same cell (footprint 1 cell)
    let stride = if mode == 0 { 4usize } else { 0usize };
    let mut sum = 0u32;
    for i in 0..words {
        let addr = BASE + i * stride;
        // Arbitrary fill value; it only has to differ on every write
        let v = (i as u32).wrapping_mul(2_654_435_761) ^ 0xA5A5_A5A5;
        unsafe { st(addr, v) };
    }
    for i in 0..words {
        let addr = BASE + i * stride;
        sum = sum.wrapping_add(unsafe { ld(addr) });
    }
    program_abi::commit_output(&[sum]);
}
