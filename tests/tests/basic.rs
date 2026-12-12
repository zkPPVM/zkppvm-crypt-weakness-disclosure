use tests::*;

#[test]
fn addi_puts_result_in_a0() {
    // a0 = a0 + 3
    let image = vec![addi(10, 10, 3), ECALL];
    let out = run_synthetic_args(&image, [7, 0, 0, 0]).expect("run");
    assert_eq!(out.y, vec![10, 0, 0, 0]);
}

#[test]
fn image_digest_is_deterministic() {
    let image = vec![addi(10, 10, 3), ECALL];
    assert_eq!(image_digest(&image), image_digest(&image));
    assert_ne!(image_digest(&image), image_digest(&[ECALL]));
    assert_eq!(hex32(&image_digest(&image)).len(), 64);
}

#[test]
fn embedded_interpreter_id_matches_elf() {
    check_interp_id().expect("images/interp.id must match images/interp.elf");
}
