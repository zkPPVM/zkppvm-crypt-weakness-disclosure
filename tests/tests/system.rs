//! Canonical encodings for SYSTEM / FENCE: 0x73 variants other than ecall must trap, and reserved fields of fence/fence.i must trap.

use tests::*;

fn run_img(img: Vec<u32>) -> Result<Vec<u32>, String> {
    run_synthetic_args(&img, [7, 0, 0, 0])
        .map(|o| o.y)
        .map_err(|e| e.to_string())
}

#[test]
fn canonical_ecall_halts() {
    assert_eq!(run_img(vec![ECALL]).unwrap(), vec![7, 0, 0, 0]);
}

#[test]
fn ebreak_traps() {
    assert!(run_img(vec![0x0010_0073]).is_err());
}

#[test]
fn other_0x73_variants_trap() {
    // mret, wfi, csrrw
    for w in [0x3020_0073u32, 0x1050_0073, 0x0000_1073] {
        assert!(run_img(vec![w]).is_err(), "0x{w:08x} should trap");
    }
}

#[test]
fn fence_and_fence_i_are_nops_when_well_formed() {
    assert_eq!(run_img(vec![0x0000_000F, ECALL]).unwrap(), vec![7, 0, 0, 0]);
    assert_eq!(run_img(vec![0x0000_100F, ECALL]).unwrap(), vec![7, 0, 0, 0]);
}

#[test]
fn reserved_fence_encodings_trap() {
    // fence rd != 0
    assert!(run_img(vec![0x0000_008F, ECALL]).is_err());
    // fence rs1 != 0
    assert!(run_img(vec![0x0000_800F, ECALL]).is_err());
    // fence.i rs1 != 0
    assert!(run_img(vec![0x0000_900F, ECALL]).is_err());
    // fence.i imm != 0
    assert!(run_img(vec![0x0010_100F, ECALL]).is_err());
    // fence fm != 0 (fence.tso is not part of RV32IM)
    assert!(run_img(vec![0x8000_000F, ECALL]).is_err());
}
