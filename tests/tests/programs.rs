use tests::*;

/// Trial division: when the smallest factor f is found a0 = f; if f*f>N (no factor) a0 stays = N.
fn trial_division_image() -> Vec<u32> {
    vec![
        addi(11, 0, 2),   // 0: a1 = 2
        mul(12, 11, 11),  // 1: a2 = f*f
        bltu(10, 12, 24), // 2: N < f*f  -> byte 32 (prime branch, a0 stays N)
        remu(13, 10, 11), // 3: a3 = N % f
        beq(13, 0, 12),   // 4: a3 == 0  -> byte 28 (factor found)
        addi(11, 11, 1),  // 5: f++
        jal(0, -20),      // 6: -> byte 4
        addi(10, 11, 0),  // 7: a0 = f
        ECALL,            // 8
    ]
}

#[test]
fn trial_division_program() {
    let img = trial_division_image();
    for (n, expect) in [(299u32, 13u32), (65536, 2), (91, 7), (97, 97), (1, 1), (1000, 2)] {
        let out = run_synthetic_args(&img, [n, 0, 0, 0]).expect("run");
        assert_eq!(out.y[0], expect, "N={n}");
    }
}

#[test]
fn arithmetic_and_memory() {
    // x3 = 0x1000 (program addr); sw a0 -> [x3]; lw a1 <- [x3]; a0 = a1 + 5
    let img = vec![
        lui(3, 0x1),                    // x3 = 0x1000
        sw(3, 10, 0),                   // mem[0x1000] = a0
        lw(11, 3, 0),                   // a1 = mem[0x1000]
        addi(10, 11, 5),                // a0 = a1 + 5
        ECALL,
    ];
    let out = run_synthetic_args(&img, [37, 0, 0, 0]).expect("run");
    assert_eq!(out.y[0], 42);
}

#[test]
fn out_of_bounds_store_traps() {
    // x3 = 0x100000 (exactly the 1 MiB limit, out of bounds); sw -> must fail
    let img = vec![
        lui(3, 0x100),
        sw(3, 10, 0),
        ECALL,
    ];
    let err = run_synthetic_args(&img, [1, 0, 0, 0]).expect_err("must trap");
    assert!(!format!("{err}").is_empty(), "{err}");
}

#[test]
fn illegal_opcode_traps() {
    let img = vec![0xFFFF_FFFF, ECALL];
    let err = run_synthetic_args(&img, [0, 0, 0, 0]).expect_err("must trap");
    assert!(!format!("{err}").is_empty(), "{err}");
}
