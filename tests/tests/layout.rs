//! Regression tests for the memory layout and length limits; the single source of truth is `shared`.

use tests::layout::*;
use tests::*;

#[test]
fn layout_constants_are_consistent() {
    // the image region [0, IMAGE_MAX_WORDS*4) and the x region [PUB_PROGRAM_BASE, ...) do not overlap
    assert_eq!((IMAGE_MAX_WORDS * 4) as u32, PUB_PROGRAM_BASE);
    assert_eq!(program_abi::PUB_BASE as u32, PUB_PROGRAM_BASE);

    // end of the x region + stack reserve = 1 MiB
    assert_eq!(
        PUB_PROGRAM_BASE + (PUB_MAX_WORDS * 4) as u32,
        PROGRAM_MEM_BYTES - (STACK_RESERVE_WORDS * 4) as u32
    );
    assert!(STACK_TOP < PROGRAM_MEM_BYTES);
    assert!(MAX_STEPS > 0);
}

#[test]
fn x_lands_at_program_0x10000() {
    // lw a0,0(x5) / lw a1,4(x5), x5 = 0x10000
    let img = vec![
        lui(5, 0x10),
        i_type(0x03, 10, 2, 5, 0),
        i_type(0x03, 11, 2, 5, 4),
        ECALL,
    ];
    let j = run_synthetic_args(&img, [1, 2, 3, 4]).unwrap();
    assert_eq!([j.y[0], j.y[1]], [1, 2]);
}

#[test]
fn image_and_public_limits_are_enforced() {
    let too_big = vec![ECALL; IMAGE_MAX_WORDS + 1];
    assert!(run_x(&too_big, &[0; 4]).is_err());
    let too_much_x = vec![0u32; PUB_MAX_WORDS + 1];
    assert!(run_x(&[ECALL], &too_much_x).is_err());
}

#[test]
fn short_x_is_allowed() {
    let j = run_x(&[ECALL], &[1, 2, 3]).unwrap();
    assert_eq!(j.x, vec![1, 2, 3]);
    assert!(j.y.is_empty());
}
