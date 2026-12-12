#![no_std]
#![no_main]
use core::panic::PanicInfo;

mod algo;
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }

/// MD5 length extension: word 5 of `x` (index 4) gives `total_len` (the byte count of prefix+msg),
/// a0..a3 are the four 32-bit words of H(prefix||msg), and the output is the extended 4-word digest.
/// The program reads only h0 and total_len.
const SUFFIX: &[u8] = algo::MD5_SUFFIX;

#[no_mangle]
pub extern "C" fn _start(h0: u32, h1: u32, h2: u32, h3: u32) -> ! {
    let total_len = program_abi::pub_u32(4) as usize; // a0..a3 are h0; the length follows them
    let st = algo::md5_length_extend([h0, h1, h2, h3], total_len, SUFFIX);
    program_abi::commit_output(&[st[0], st[1], st[2], st[3]]);
}
