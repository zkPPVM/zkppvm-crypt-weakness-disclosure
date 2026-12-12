//! CheckOutput tests: success and failure, verifier-side derivation, and the fact that the
//! challenge/prover cannot inject a checker or feed `y` to the interpreter.

use std::{path::Path, path::PathBuf};

use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};
use shared::JournalData;
use tests::*;
use verifier::checks::{Md5LengthExtCheck, RsaCommonModCheck};

fn image_path(demo: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../prover/images")
        .join(format!("{demo}.bin"))
}

fn image(demo: &str) -> Vec<u32> {
    load_image(image_path(demo).to_str().unwrap()).unwrap()
}

#[test]
fn every_demo_accepts_the_correct_output_and_rejects_a_wrong_one() {
    let cases = [
        "rsa-trial-division",
        "rsa-hastad-broadcast",
        "rsa-fermat-factor",
        "rsa-commonmod",
        "dsa-nonce-reuse-30bit",
        "otp-reuse",
        "chacha20-nonce-reuse",
        "md5-lengthext",
        "dsa-nonce-reuse-61bit",
    ];
    for demo in cases {
        let inst = derive_instance(demo, 1).unwrap();
        let img = image(demo);
        let y = run_x(&img, inst.x()).unwrap().y;
        assert!(
            inst.check_output().check(inst.x(), &y),
            "{demo}: correct output must be accepted"
        );

        let mut wrong = y.clone();
        wrong[0] ^= 1;
        assert!(
            !inst.check_output().check(inst.x(), &wrong),
            "{demo}: a wrong output must be rejected"
        );

        let mut wrong_len = y;
        wrong_len.push(0);
        assert!(
            !inst.check_output().check(inst.x(), &wrong_len),
            "{demo}: a wrong output length must be rejected"
        );
    }
}

#[test]
fn hastad_check_rejects_noncanonical_representative() {
    let inst = derive_instance("rsa-hastad-broadcast", 1).unwrap();
    let d = inst.x();
    let n1 = d[0] as u64 | ((d[1] as u64) << 32);
    let n2 = d[4] as u64 | ((d[5] as u64) << 32);
    let n3 = d[8] as u64 | ((d[9] as u64) << 32);
    let product = n1 as u128 * n2 as u128 * n3 as u128;
    let img = image("rsa-hastad-broadcast");
    let y = run_x(&img, d).unwrap().y;
    assert!(
        inst.check_output().check(d, &y),
        "canonical m must be accepted"
    );

    let m = y[0] as u64 | ((y[1] as u64) << 32);
    let shifted = m as u128 + product;
    let shifted = u64::try_from(shifted).expect("seed-1 shifted representative fits u64");
    let bad = [shifted as u32, (shifted >> 32) as u32];
    assert!(
        !inst.check_output().check(d, &bad),
        "m + n1n2n3 must not be accepted"
    );
}

#[test]
fn chacha20_nonce_reuse_x_is_c1_c2_m1() {
    let inst = derive_instance("chacha20-nonce-reuse", 1).unwrap();
    let d = inst.x();
    assert_eq!(d.len(), 12, "x must be [c1(4), c2(4), m1(4)]");
    let img = image("chacha20-nonce-reuse");
    let y = run_x(&img, d).unwrap().y;
    for i in 0..4 {
        assert_eq!(
            y[i],
            d[i] ^ d[4 + i] ^ d[8 + i],
            "m2 must be c1 ^ c2 ^ m1 in word {i}"
        );
    }
    assert!(inst.check_output().check(d, &y));
    let mut wrong = y;
    wrong[0] ^= 1;
    assert!(!inst.check_output().check(d, &wrong));
}

#[test]
fn verify_journal_uses_the_check_output_not_a_precomputed_y() {
    let p_digest = [0x5Au8; 32];
    let inst = derive_instance("rsa-commonmod", 1).unwrap();
    let d = inst.x().to_vec();
    let img = image("rsa-commonmod");
    let y = run_x(&img, &d).unwrap().y;

    let journal = JournalData {
        p_digest,
        x: d.clone(),
        y,
    };
    let expected = Expected::from_instance(p_digest, inst);
    verify_journal(&journal, &expected).expect("the correct output is accepted");

    let mut wrong_y = journal.clone();
    wrong_y.y[0] = wrong_y.y[0].wrapping_add(1);
    let err = verify_journal(&wrong_y, &expected).expect_err("a wrong output must be rejected");
    assert!(format!("{err}").contains("CheckOutput"), "{err}");

    let mut bad_p_digest = journal.clone();
    bad_p_digest.p_digest[0] ^= 1;
    let err = verify_journal(&bad_p_digest, &expected).expect_err("wrong P_digest must be rejected");
    assert!(format!("{err}").contains("P_digest"), "{err}");

    let mut bad_x = journal;
    bad_x.x[0] ^= 1;
    let err = verify_journal(&bad_x, &expected).expect_err("wrong x must be rejected");
    assert!(format!("{err}").contains("x in the journal"), "{err}");
}

#[test]
fn rsa_commonmod_verifier_never_retains_y() {
    // The checker can be rebuilt from the public input alone: it stores only n, c1, c2 and
    // verifies the RSA exponent relations. `derive_instance` never hands back a `y` field.
    let inst = derive_instance("rsa-commonmod", 7).unwrap();
    let n = inst.x()[0];
    let c1 = inst.x()[1];
    let c2 = inst.x()[2];
    let x = inst.x().to_vec();
    let img = image("rsa-commonmod");
    let y = run_x(&img, inst.x()).unwrap().y;

    assert!(inst.check_output().check(&x, &y));
    let rebuilt = RsaCommonModCheck::new(n, c1, c2);
    assert!(rebuilt.check(&x, &y));
    assert!(!rebuilt.check(&x, &[0]));
}

#[test]
fn challenge_has_no_y_and_rejects_extra_fields() {
    let ch = shared::Challenge {
        demo: "rsa-trial-division".into(),
        p_digest: "00".repeat(32),
        seed: "0x0000000000000001".into(),
        x: vec![15, 0, 0, 0],
    };
    let value = serde_json::to_value(&ch).unwrap();
    assert!(value.get("y").is_none(), "challenge must not carry y");
    assert!(value.get("check_output").is_none());
    let object = value
        .as_object()
        .expect("challenge serializes to an object");
    assert_eq!(object.len(), 4, "exactly four challenge keys");
    for key in ["demo", "p_digest", "seed", "x"] {
        assert!(object.contains_key(key), "missing challenge key {key}");
    }

    // Old challenges carried `y`; the current format rejects unknown fields outright.
    let old = serde_json::json!({
        "demo": "rsa-commonmod",
        "p_digest": "00".repeat(32),
        "seed": "0x1",
        "x": [508057477u32, 77374978, 135839610, 0],
        "y": [999u32, 0, 0, 0],
    });
    let err = serde_json::from_value::<shared::Challenge>(old).expect_err("legacy fields must be rejected");
    assert!(format!("{err}").contains("unknown field"), "{err}");

    let forged = serde_json::json!({
        "demo": "rsa-commonmod",
        "p_digest": "00".repeat(32),
        "seed": "0x1",
        "x": [508057477u32, 77374978, 135839610, 0],
        "check_output": "always-true",
    });
    let err = serde_json::from_value::<shared::Challenge>(forged)
        .expect_err("check_output must be rejected");
    assert!(format!("{err}").contains("unknown field"), "{err}");

    let versioned = serde_json::json!({
        "version": 2,
        "demo": "rsa-commonmod",
        "p_digest": "00".repeat(32),
        "seed": "0x1",
        "x": [508057477u32, 77374978, 135839610, 0],
    });
    let err = serde_json::from_value::<shared::Challenge>(versioned)
        .expect_err("version must be rejected");
    assert!(format!("{err}").contains("unknown field"), "{err}");
}

fn valid_challenge() -> shared::Challenge {
    shared::Challenge {
        demo: "rsa-trial-division".into(),
        p_digest: "00".repeat(32),
        seed: "0x0000000000000001".into(),
        x: vec![15, 0, 0, 0],
    }
}

#[test]
fn challenge_validate_rejects_empty_demo() {
    let mut ch = valid_challenge();
    ch.demo.clear();
    assert!(ch.validate().unwrap_err().contains("demo"));
}

#[test]
fn only_x_reaches_execution() {
    // A current-format challenge: no y, no truncated x, no checker.
    let current = serde_json::json!({
        "demo": "rsa-commonmod",
        "p_digest": "00".repeat(32),
        "seed": "0x1",
        "x": [508057477u32, 77374978, 135839610, 0],
    });
    let path = std::env::temp_dir().join(format!(
        "zkvm-challenge-current-{}-{}.json",
        std::process::id(),
        1
    ));
    std::fs::write(&path, serde_json::to_vec_pretty(&current).unwrap()).unwrap();
    let ch = load_challenge(path.to_str().unwrap()).expect("current challenge parses");
    let _ = std::fs::remove_file(&path);
    ch.validate().unwrap();

    // Execution receives exactly image + x. The verifier's own CheckOutput decides.
    let img = image("rsa-commonmod");
    let y = run_x(&img, &ch.x).unwrap().y;
    let inst = derive_instance(&ch.demo, 1).unwrap();
    assert!(inst.check_output().check(&ch.x, &y));
    assert!(!inst.check_output().check(&ch.x, &[123]));
}

#[test]
fn verify_rejects_fake_receipt_before_journal_checks() {
    let inst = derive_instance("rsa-trial-division", 1).unwrap();
    let expected = Expected::from_instance([0u8; 32], inst);
    let claim = ReceiptClaim::ok(interp_id(), Vec::<u8>::new());
    let receipt = Receipt::new(InnerReceipt::Fake(FakeReceipt::new(claim)), Vec::new());
    let err = verify(&receipt, &expected).expect_err("fake receipts must be rejected");
    assert!(format!("{err}").contains("fake"), "{err}");
}

#[test]
fn md5_check_rejects_a_different_full_message() {
    let full = b"public message".to_vec();
    let h0 = verifier::md5::md5(&full);
    let total_len = full.len() as u32;
    let check = Md5LengthExtCheck::new(h0, total_len, full.clone());
    let x = [h0[0], h0[1], h0[2], h0[3], total_len, 0, 0, 0];
    assert!(check.check(&x, &verifier::md5::md5(&full)));

    let mut other = full;
    other.push(b'!');
    assert!(!check.check(&x, &verifier::md5::md5(&other)));
}
