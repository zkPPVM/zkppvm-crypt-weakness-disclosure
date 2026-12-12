use std::time::Instant;

use tests::*;

fn trial_division_image() -> Vec<u32> {
    let mut img = vec![
        addi(11, 0, 2),
        mul(12, 11, 11),
        bltu(10, 12, 24),
        remu(13, 10, 11),
        beq(13, 0, 12),
        addi(11, 11, 1),
        jal(0, -20),
        addi(10, 11, 0),
    ];
    // Generic output ABI: write the factor to a scratch buffer, then a0=ptr, a1=len.
    img.extend(li(5, 0x80000));
    img.push(sw(5, 10, 0));
    img.extend(li(10, 0x80000));
    img.push(addi(11, 0, 1));
    img.push(addi(17, 0, 93));
    img.push(ECALL);
    img
}

#[test]
#[ignore = "a real succinct proof takes about 20s; run with cargo test -- --ignored"]
fn prove_and_verify_end_to_end() {
    let img = trial_division_image();
    // The verifier derives x and its CheckOutput; it never computes or stores y.
    let inst = derive_instance("rsa-trial-division", 0x1234).unwrap();
    let started = Instant::now();
    let out = prove(&img, inst.x(), true).expect("prove");
    let prove_ms = started.elapsed().as_secs_f64() * 1000.0;
    let n = inst.x()[0] as u64;
    let f = out.journal.y[0] as u64;
    assert!(
        n % f == 0 && f > 1 && f < n,
        "output is not a non-trivial factor"
    );

    let started = Instant::now();
    let expected = Expected::from_instance(image_digest(&img), inst);
    let j = verify(&out.receipt, &expected).expect("verify");
    let verify_ms = started.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(j.y, out.journal.y.clone());

    println!(
        "image {} words, cycles {}, prove {:.0} ms, verify {:.1} ms, proof {} bytes",
        img.len(),
        out.cycles,
        prove_ms,
        verify_ms,
        bincode::serialize(&out.receipt).unwrap().len()
    );
}

#[test]
#[ignore = "a real proof is slow; run with cargo test -- --ignored"]
fn wrong_p_digest_is_rejected() {
    let img = trial_division_image();
    let inst = derive_instance("rsa-trial-division", 0x1234).unwrap();
    let out = prove(&img, inst.x(), false).expect("prove");
    let mut expected = Expected::from_instance(image_digest(&img), inst);
    expected.p_digest = [0u8; 32];
    let err = verify_with(&out.receipt, &expected, true).expect_err("must reject");
    assert!(format!("{err}").contains("P_digest"), "{err}");
}

#[test]
#[ignore = "a real proof is slow; run with cargo test -- --ignored"]
fn tampered_receipt_is_rejected() {
    let img = trial_division_image();
    let inst = derive_instance("rsa-trial-division", 0x1234).unwrap();
    let out = prove(&img, inst.x(), false).expect("prove");
    let expected = Expected::from_instance(image_digest(&img), inst);

    let mut bad = out.receipt.clone();
    bad.journal.bytes[0] ^= 1;
    assert!(
        verify_with(&bad, &expected, true).is_err(),
        "tampering with the journal must fail"
    );
}

#[test]
#[ignore = "a real proof is slow; run with cargo test -- --ignored"]
fn wrong_image_id_is_rejected() {
    let img = trial_division_image();
    let inst = derive_instance("rsa-trial-division", 0x1234).unwrap();
    let out = prove(&img, inst.x(), false).expect("prove");
    assert_ne!(risc0_zkvm::Digest::ZERO, interp_id());
    assert!(
        out.receipt.verify(risc0_zkvm::Digest::ZERO).is_err(),
        "a receipt must not verify against the zero ImageID"
    );
}
