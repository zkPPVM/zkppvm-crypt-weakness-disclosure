//! Public input channel: x is the complete input and the journal carries it as x.

use tests::*;

#[test]
fn public_params_are_visible_to_program() {
    // the program reads 0x10000/0x10004 and outputs them
    let img = vec![
        lui(5, 0x10),              // x5 = 0x10000 (x region)
        i_type(0x03, 10, 2, 5, 0), // lw a0, 0(x5)
        i_type(0x03, 11, 2, 5, 4), // lw a1, 4(x5)
        addi(17, 0, 93),
        ECALL,
    ];
    let d = [0x1223_3445u32, 1, 0, 0];
    let j = run_synthetic_args(&img, d).unwrap();
    assert_eq!(j.x, d.to_vec());
    assert_eq!(j.y[0], 0x1223_3445, "word 0");
    assert_eq!(j.y[1], 1, "word 1");
}

#[test]
fn public_params_do_not_disturb_normal_inputs() {
    let img = load_image(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../prover/images/rsa-hastad-broadcast.bin")
            .to_str()
            .unwrap(),
    )
    .unwrap();
    // Håstad broadcast instance: x is the twelve words of (n1,c1,n2,c2,n3,c3).
    let inst = derive_instance("rsa-hastad-broadcast", 1).unwrap();
    let a = run_x(&img, inst.x()).unwrap();
    // Adding a trailing word must not change how the program interprets x.
    let mut extended = inst.x().to_vec();
    extended.push(7);
    let b = run_x(&img, &extended).unwrap();
    assert_eq!(
        a.y, b.y,
        "adding words must not change how the interpreter runs"
    );
    assert!(inst.check_output().check(inst.x(), &a.y));
    // The extended vector is a different public input, so the verifier-derived checker rejects it.
    assert!(!inst.check_output().check(&extended, &b.y));
}
