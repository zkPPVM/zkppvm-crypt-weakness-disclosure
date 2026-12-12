//! The output ABI must support arbitrary lengths, not just four words.

use tests::*;

#[test]
fn variable_length_output_is_committed() {
    let base = 0x80000u32;
    let values = [0x1111_1111u32, 0x2222_2222, 0x3333_3333, 0x4444_4444, 0x5555_5555, 0x6666_6666];

    let mut img = li(5, base);
    for (i, value) in values.iter().enumerate() {
        img.extend(li(6, *value));
        img.push(sw(5, 6, (i * 4) as i32));
    }
    img.extend(li(10, base));
    img.push(addi(11, 0, values.len() as i32));
    img.push(addi(17, 0, 93));
    img.push(ECALL);

    let j = run_x(&img, &[0; 4]).unwrap();
    assert_eq!(j.y, values.to_vec());
    assert_eq!(j.y.len(), 6);
}
