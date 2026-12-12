//! Role separation: the verifier must not know the prover's program `P`,
//! and neither role may share demo-specific code with the other.
//!
//! `P` lives only in `prover/programs/<demo>/src/{algo.rs,main.rs}`. The only
//! shared crates are the RISC-V interpreter (`interp-core`), protocol data
//! (`shared`), memory layout constants (`layout`), interpreter plumbing (`common`), and this
//! test-only crate.

use std::{fs, path::Path};

fn rust_files(dir: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("rs"))
        .collect()
}

fn check_role(role: &str, forbidden_dep: &str) {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join(role);
    let cargo = fs::read_to_string(manifest.join("Cargo.toml")).unwrap();
    for needle in ["program-", "programs/", forbidden_dep] {
        assert!(
            !cargo.contains(needle),
            "{role}/Cargo.toml must not depend on {needle:?}"
        );
    }
    let mut files = 0;
    for path in rust_files(&manifest.join("src")) {
        let text = fs::read_to_string(&path).unwrap();
        for needle in [
            "md5_length_extend",
            "fn factor",
            "fermat_factor",
            "rsa_common_modulus",
            "dsa_nonce_reuse",
        ] {
            assert!(
                !text.contains(needle),
                "{} contains attack-code marker {needle:?}",
                path.display()
            );
        }
        files += 1;
    }
    assert!(files > 0, "{role}/src has no Rust files");
}

#[test]
fn prover_and_verifier_are_separate() {
    check_role("prover", "verifier");
    check_role("verifier", "prover");
}
