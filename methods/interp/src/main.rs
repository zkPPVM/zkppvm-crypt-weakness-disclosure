//! Thin risc0 entry wrapper for the interpreter: reads the private image and the public input in, hands them to the public `interp-core` for execution,
//! commits the public journal on success, and exits with 1 on a trap (the verifier rejects any receipt that is not Halted(0)).

#![no_main]
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

fn main() {
    let image: Vec<u32> = env::read();
    let x: Vec<u32> = env::read();

    match interp_core::execute(&image, &x) {
        Ok(journal) => env::commit(&journal),
        Err(_) => env::exit(1),
    }
}
