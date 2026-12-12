//! Instance derivation: the verifier derives the public input `x` plus a public CheckOutput, and
//! never stores `y`. The prover reads only `x` from the challenge; `y` is computed by the
//! program.

use std::{path::Path, path::PathBuf};

use tests::*;

const CASES: [&str; 9] = [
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

fn image_path(demo: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../prover/images")
        .join(format!("{demo}.bin"))
}

fn image(demo: &str) -> Vec<u32> {
    load_image(image_path(demo).to_str().unwrap()).unwrap()
}

#[test]
fn derive_is_deterministic() {
    for case in CASES {
        let a = derive_instance(case, 0x1234).unwrap();
        let b = derive_instance(case, 0x1234).unwrap();
        assert_eq!(a.x(), b.x(), "{case}: x must be reproducible");
        let c = derive_instance(case, 0x5678).unwrap();
        assert!(
            a.x() != c.x(),
            "{case}: changing the seed should change the instance"
        );
    }
}

#[test]
fn check_output_is_bound_to_the_seed() {
    for case in CASES {
        let a = derive_instance(case, 1).unwrap();
        let b = derive_instance(case, 2).unwrap();
        let img = image(case);
        let ya = run_x(&img, a.x()).unwrap().y;
        let yb = run_x(&img, b.x()).unwrap().y;

        assert!(
            a.check_output().check(a.x(), &ya),
            "{case}: derived CheckOutput must accept the program output"
        );
        assert!(
            b.check_output().check(b.x(), &yb),
            "{case}: second seed's CheckOutput must accept its own output"
        );
        assert!(
            !a.check_output().check(b.x(), &yb),
            "{case}: seed-1 CheckOutput must not accept seed-2's instance"
        );
    }
}

#[test]
fn rsa_hastad_broadcast_derives_a_complete_hastad_instance() {
    let img = image("rsa-hastad-broadcast");
    for seed in 0..32u64 {
        let inst = derive_instance("rsa-hastad-broadcast", seed).unwrap();
        assert_eq!(
            inst.x().len(),
            12,
            "x must be the twelve words of (n1,c1,n2,c2,n3,c3)"
        );
        let y = run_x(&img, inst.x()).unwrap().y;
        assert!(
            inst.check_output().check(inst.x(), &y),
            "seed={seed}: CheckOutput rejected the program output"
        );
        let mut n = [0u64; 3];
        let mut c = [0u64; 3];
        for i in 0..3 {
            n[i] = inst.x()[4 * i] as u64 | ((inst.x()[4 * i + 1] as u64) << 32);
            c[i] = inst.x()[4 * i + 2] as u64 | ((inst.x()[4 * i + 3] as u64) << 32);
            assert!(c[i] < n[i], "seed={seed}: c{i} must be reduced modulo n{i}");
        }
        let m = y[0] as u64 | ((y[1] as u64) << 32);
        let m3 = (m as u128) * (m as u128) * (m as u128);
        for i in 0..3 {
            assert!(
                m3 > n[i] as u128,
                "seed={seed}: m³ must exceed n{i}, otherwise c{i} is not a real reduction"
            );
            assert_eq!(m3 % n[i] as u128, c[i] as u128, "seed={seed}: c{i}");
        }
        assert!(
            m3 < n[0] as u128 * n[1] as u128 * n[2] as u128,
            "seed={seed}: m³ must stay below n1n2n3 so CRT recovers it exactly"
        );
        // c_i is a genuine reduction (m³ > n_i), so a single ciphertext is not m³.
        assert!(c[0] < n[0] && (c[0] as u128) != m3);
    }
}
