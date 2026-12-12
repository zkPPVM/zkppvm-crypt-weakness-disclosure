//! Large-memory benchmark: public parameters control the scale. The ignored test does a small-scale
//! prove + receipt verification; `bigmem` is not one of the nine CheckOutput demos.

use tests::*;

fn reference(words: u32) -> u32 {
    let mut sum = 0u32;
    for i in 0..words {
        let v = i.wrapping_mul(2_654_435_761) ^ 0xA5A5_A5A5;
        sum = sum.wrapping_add(v);
    }
    sum
}

#[test]
fn bigmem_result_depends_on_public_words() {
    let img = load_image(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../prover/images/bigmem.bin")
            .to_str()
            .unwrap(),
    )
    .unwrap();
    for words in [1u32, 16, 64] {
        let out = run_x(&img, &[words, 0, 0, 0]).unwrap();
        assert_eq!(out.y[0], reference(words), "words={words}");
    }
}

#[test]
#[ignore = "a real succinct proof is slow; run with cargo test -- --ignored"]
fn bigmem_prove_and_verify() {
    let img = load_image(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../prover/images/bigmem.bin")
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let words = 8u32;
    let x = [words, 0, 0, 0];
    let out = prove(&img, &x, false).expect("prove");
    assert_eq!(out.journal.y[0], reference(words));
    // `bigmem` is a benchmark, not one of the nine attack demos: check the receipt itself.
    out.receipt.verify(interp_id()).expect("receipt");
}
