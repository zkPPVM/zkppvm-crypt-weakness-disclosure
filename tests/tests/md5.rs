//! Known-vector tests for the verifier's MD5 reference and the program's
//! length-extension program. Reference values were generated with Python hashlib.

use tests::*;

/// Standard hexadecimal representation of an MD5 digest: each state word is emitted as little-endian bytes.
fn hex4(d: [u32; 4]) -> String {
    d.iter().flat_map(|w| w.to_le_bytes()).map(|b| format!("{b:02x}")).collect()
}

#[test]
fn md5_known_vectors() {
    assert_eq!(hex4(verifier::md5::md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(hex4(verifier::md5::md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(hex4(verifier::md5::md5(b"secretuser=1")), "3279cffc1c560946044bae8c3045c5fe");
    // one full 64-byte block
    let block = [b'a'; 64];
    assert_eq!(hex4(verifier::md5::md5(&block)), "014842d480b571495a4a0363793f7367");
}

#[test]
fn full_message_matches_length_extension_reference() {
    // Python hashlib: md5(b"secretuser=1" + md5-pad(12) + b"&admin=true")
    let mut full = b"secretuser=1".to_vec();
    full.extend_from_slice(&verifier::md5::padding(12));
    full.extend_from_slice(verifier::md5::SUFFIX);
    assert_eq!(hex4(verifier::md5::md5(&full)), "255d7105b2db93aeacfcfd38bb745cd1");
}

#[test]
fn lengthext_program_matches_full_message() {
    let img = load_image(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../prover/images/md5-lengthext.bin")
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let h0 = verifier::md5::md5(b"secretuser=1");
    let blob = [h0[0], h0[1], h0[2], h0[3], 12];
    let out = run_x(&img, &blob).unwrap().y;
    let mut full = b"secretuser=1".to_vec();
    full.extend_from_slice(&verifier::md5::padding(12));
    full.extend_from_slice(verifier::md5::SUFFIX);
    assert_eq!(out, verifier::md5::md5(&full).to_vec());
}
