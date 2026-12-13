# Zero-Knowledge Disclosure of Cryptographic Weaknesses

We propose a **zero-knowledge Private Program Virtual Machine (zkPPVM)** to disclose cryptographic weaknesses without revealing the attack method.

**English** | [中文](README.zh.md)

## Motivation

<p align="center">
  <img src="docs/images/motivation.png" alt="The disclosure dilemma" width="900">
</p>

The comic has three panels. Each panel shows one approach that does not work.

1. **A bare claim.** Nobody is convinced without evidence.
2. **Authority endorsement.** There is no genuine authority. People have conflicting interests and may lie, so an authoritative-sounding endorsement does not create belief.
3. **Publishing the attack code.** The method spreads and the damage is irreversible.

## Problem statement

The core question is the following.

> How can someone prove that a hard cryptographic problem is no longer hard, **without revealing the attack method**, and without relying on an authority?

The protocol must satisfy five requirements.

1. Prove there is a working attack method for a hard cryptographic problem.
2. Eliminate collusion and cheating.
3. Do not reveal the attack method.
4. Do not damage real systems during the proof process.
5. Do not rely on endorsement by an authority.

## Threat model

The threat model has two roles.

- **Prover.** A prover may have a real attack method but keep it private for the public good. A prover may also spread false claims. A malicious prover tries to claim a successful attack without having one.
- **Verifier.** A verifier does not trust authorities and has access to a public randomness beacon. One example is the hash of a recent Bitcoin block header at a height fixed in advance. A malicious verifier may try to extract the attack method or use the proof process to damage a real system.

Either role may be corrupted.

## From a zkVM to zkPPVM

A zero-knowledge virtual machine (zkVM) with the zero-knowledge property proves a relation of the following form.[^zkvm]

```text
y_pub = P(x_pub, x_priv)
```

- Public values are the program `P`, the public output `y_pub`, and the public input `x_pub`.
- Private values are the private input `x_priv` and all intermediate computation.

A zkVM does **not** hide the program. The verifier knows `P`.

We propose a **zero-knowledge Private Program Virtual Machine (zkPPVM)**. It uses a different statement.

```text
I have P such that:
    y_pub = P(x_pub)
and H(P) = P_digest
```

- Public values are `P_digest`, `y_pub`, and `x_pub`.
- Private values are the program `P` and all intermediate computation.

## Protocol

The protocol has five steps.

1. **Prover commits.** The prover computes `P_digest = H(P)` and publishes `P_digest`.
2. **Verifier derives the challenge.** The verifier samples `x_pub` and a public predicate `φ(x_pub, y_pub)` from a trusted random source.
3. **Prover proves.** The prover generates a proof `π` for the relation below and publishes `π`.
   ```text
   y_pub = P(x_pub)  and  H(P) = P_digest
   ```
4. **Verifier checks.** The verifier verifies `π` with `P_digest`, `x_pub`, and `y_pub`, and checks `φ(x_pub, y_pub)`.
5. **Repeat.** Steps 2 to 4 can be repeated with fresh randomness.

An example is integer factorization.

- `P` is a factorization program.
- `x_pub = N`, with `N = p · q`.
- `y_pub = (p, q)`.

The protocol satisfies the five requirements as follows.

1. **The attack works.** The zkVM is complete and sound. A valid `π` means the claimed program-output relation really holds.
2. **No collusion.** The prover commits to `P` before the challenge seed is drawn. zkPPVM has no `x_priv`, so even if the prover sees the correct answer they cannot change `P`'s output.[^collusion]
3. **The attack method stays private.** `P` and the intermediate state stay private because the proof is zero-knowledge.
4. **The verifier cannot make the prover attack a real system.** The verifier uses a public randomness beacon and a public predicate, so the verifier cannot manipulate a challenge to turn proving into an attack on a production system.
5. **The protocol does not rely on an authority.** Completeness and soundness replace institutional endorsement.

## Implementation

The shortest path to a working demo is as follows.

- Use an existing zkVM as the base.
- Write a **public interpreter** `P` for the private attack program.
- Prove that the interpreter ran the private program correctly.

In this repository, that interpreter is the public RV32IM interpreter. The private program is a flat memory image executed by it.

- `P_digest` is the SHA-256 of a flat RV32IM program image.
- The public interpreter is `images/interp.elf`, with ImageID `I_root`.
- The prover's private program `P` is the program image.
- `x` is the complete public input.
- `y` is the public output.
- The public data contains exactly `P_digest`, `x`, and `y`.

The attack programs in this repository are public examples. Anyone can run them as the prover. The privacy property applies to a real prover's `P`, not to these examples.

We use RISC Zero as the underlying zkVM to implement the interpreter-based version of zkPPVM. RISC Zero is a general-purpose zkVM that executes a RISC-V program and produces a receipt that a verifier can check. We selected RISC Zero because of the following properties.

- **Zero-knowledge.** RISC Zero is one of the few zkVMs that provide zero-knowledge. It hides the rv32im trace inside the recursive witness, so the proof remains zero-knowledge.
- **Post-quantum-friendly proof system.** RISC Zero's default succinct receipts use zk-STARKs. They are transparent, hash-based, and need no trusted setup or elliptic-curve and pairing assumptions. Groth16 receipts exist but are not post-quantum, and this repository's verifier rejects them.
- **A practical RISC-V and Rust toolchain.** The guest is an ordinary Rust `no_std` program built with `risc0-build`. The host prover is a Rust crate. This makes a public interpreter and a local CPU prover practical for a reproducible demo.

The repository pins `risc0-zkvm` 3.1.0 and uses succinct receipts by default.

## Demo requirements

### Hardware

- A 64-bit Linux or macOS machine. We measured on an Apple M6 with 12 cores and 16 GB RAM, running macOS arm64.
- **16 GB RAM** is enough for all nine succinct demos. The 61-bit DSA demo peaks at about **10.0 GiB**. Other demos are smaller.
- The demo needs no GPU and uses the **local CPU prover**.
- Allow several GB of disk for Rust build artifacts, proof artifacts, and target directories.
- Proving takes about **10 s to 185 s per succinct demo** on the test machine, depending on the demo.

### Software

- Rust and Cargo, stable toolchain. The current version is **1.100.1**.
- `git`, with submodules.
- Helper scripts use Python 3.
- A C toolchain for native dependencies. On macOS, Xcode CommandLineTools provide clang. On Linux, gcc or clang works.
- Demos need neither the RISC Zero toolchain nor the RISC-V cross toolchain. The repository already includes `images/interp.elf`, `images/interp.id` and `prover/images/*.bin`.
- To rebuild the interpreter, install the RISC Zero toolchain with `./scripts/fetch_risc0.sh`, then run `./scripts/build_interp.sh`.
- To rebuild the attack programs, run `rustup target add riscv32im-unknown-none-elf`, install RISC-V GCC and objcopy with `./scripts/fetch_toolchain.sh`, then run `./scripts/build_programs.sh`.
- For differential tests, build the rv32emu oracle with `./scripts/build_oracle.sh`.

If macOS has only CommandLineTools and not full Xcode, the `risc0-sys` Metal kernel build may fail. Run the commands below.

```bash
./scripts/macos_metal_stub.sh
export PATH="$PWD/.risc0-tools:$PATH"
```

`scripts/demo.sh` and `scripts/test.sh` do this automatically. The CPU prover does not need a Metal kernel.

## Quick start

```bash
git clone --recursive <repo-url>
cd zkvm-based-crypto-attack-disclosure
cargo build --release

# Run all demos
./scripts/demo.sh

# Run one demo
./scripts/demo.sh md5-lengthext 0x1
```

The repository provides the following demos.

`chacha20-nonce-reuse`, `dsa-nonce-reuse-30bit`, `dsa-nonce-reuse-61bit`,
`md5-lengthext`, `otp-reuse`, `rsa-commonmod`, `rsa-fermat-factor`,
`rsa-hastad-broadcast`, `rsa-trial-division`

`demo.sh` chains the four protocol steps.

```text
commit → derive → prove → verify
```

In the example, `0x1` is the verifier's demo seed. The seed is the random challenge input from which `derive` generates `x` and the checker. In production the verifier must sample a fresh seed from a public randomness beacon after `P_digest` is published.

## Manual steps

The commands below use the binaries produced by `cargo build --release`.

```bash
# 1. Prover publishes P_digest
./target/release/prover commit --demo md5-lengthext

# 2. Verifier derives x and its checker from the trusted seed
./target/release/verifier derive --demo md5-lengthext \
    --seed 0x1 --digest <P_digest> \
    --out artifacts/md5-lengthext.challenge.json

# 3. Prover proves on x from the challenge
./target/release/prover prove --demo md5-lengthext \
    --digest <P_digest> \
    --challenge artifacts/md5-lengthext.challenge.json \
    --out artifacts/md5-lengthext

# 4. Verifier re-derives x and the checker, then verifies
./target/release/verifier verify --demo md5-lengthext \
    --seed 0x1 --digest <P_digest> \
    --proof artifacts/md5-lengthext.proof
```

## Future work

- **Efficiency and scale.** The current demo supports only toy-level attack programs. Its interpreter-based proving cost is far below what is needed to adjudicate current debates about cryptographic hardness. A better approach is a **native zkPPVM**, not the interpreter-based architecture used by this demo.
- **Seed provenance.** The current demo takes the seed as a command-line argument and does not check its source. Both the prover and every verifier must verify the public randomness beacon. The prover verifies it to prevent a malicious verifier from choosing a seed that turns the proof process into an attack on a real system. Verifiers verify it to prevent the prover and a colluding verifier from selecting a favorable seed.

## License

This project is licensed under the GNU General Public License v3.0. See [LICENSE](LICENSE).

[^zkvm]: Quite a lot of zkVMs do not have the zero-knowledge property, even though they are called *zero-knowledge* virtual machines.

[^collusion]: Take integer factorization as an example. A verifier publicly chooses primes `p` and `q`, publishes `x_pub = N = p q` and `y_pub = (p, q)`. If zkPPVM provided an `x_priv`, the prover could set `x_priv = y_pub` after seeing them, and `P` can be programmed *in advance* to output `x_priv`. The proof would show no factoring ability. With no `x_priv`, `y_pub` is fixed by `P` and `x_pub`, so the prover cannot manipulate the output without being detected.
