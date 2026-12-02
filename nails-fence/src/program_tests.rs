// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn jump(code: u8, reg: u8, imm: i32, to: Label) -> Op {
    Op::Jump { code, reg, imm, to }
}

#[test]
fn instructions_pack_their_registers_as_the_kernel_reads_them() {
    let i = insn(LDX_W, 2, 1, 4, 0);
    assert_eq!(i.regs, 0x12, "source in the high nibble");
    assert_eq!(insn(MOV64_K, 0x1f, 0, 0, 1).regs, 0x0f);
    assert_eq!(std::mem::size_of::<Insn>(), 8);
}

#[test]
fn jumps_land_on_their_labels_forward_and_back() {
    let ops = [
        Op::Insn(insn(LDX_W, 2, 1, 0, 0)),
        jump(JNE_K, 2, 1, Label::Char),
        jump(JA, 0, 0, Label::Allow),
        Op::Here(Label::Char),
        jump(JEQ_K, 3, 21, Label::Deny),
        Op::Here(Label::Allow),
        Op::Insn(insn(MOV64_K, 0, 0, 0, 1)),
        Op::Insn(insn(EXIT, 0, 0, 0, 0)),
        Op::Here(Label::Deny),
        Op::Insn(insn(MOV64_K, 0, 0, 0, 0)),
        Op::Insn(insn(EXIT, 0, 0, 0, 0)),
    ];
    let prog = assemble(&ops).unwrap();
    assert_eq!(prog.len(), 8);
    assert_eq!((prog[1].code, prog[1].off, prog[1].imm), (JNE_K, 1, 1));
    assert_eq!((prog[2].code, prog[2].off), (JA, 1));
    assert_eq!((prog[3].code, prog[3].off, prog[3].imm), (JEQ_K, 2, 21));
    // A label placed before the jump gives a negative offset.
    let back = assemble(&[
        Op::Here(Label::Allow),
        Op::Insn(insn(MOV64_K, 0, 0, 0, 1)),
        jump(JA, 0, 0, Label::Allow),
    ])
    .unwrap();
    assert_eq!(back[1].off, -2);
}

#[test]
fn a_jump_too_far_or_to_nowhere_is_an_error() {
    let mut ops = vec![jump(JA, 0, 0, Label::Deny)];
    ops.extend((0..i16::MAX as usize + 1).map(|_| Op::Insn(insn(MOV64_K, 0, 0, 0, 0))));
    ops.push(Op::Here(Label::Deny));
    ops.push(Op::Insn(insn(EXIT, 0, 0, 0, 0)));
    assert!(assemble(&ops).unwrap_err().to_string().contains("i16"));
    ops.remove(1);
    assert!(assemble(&ops).is_ok(), "exactly i16::MAX is in reach");
    let nowhere = assemble(&[jump(JA, 0, 0, Label::Char)]).unwrap_err();
    assert!(nowhere.to_string().contains("Char"), "{nowhere}");
}

#[test]
fn an_immediate_never_changes_a_device_number() {
    for value in [0, 1, 7, 259, (1 << 20) - 1, i32::MAX as u32] {
        assert_eq!(imm(value).unwrap() as u32, value);
    }
    assert!(imm(1 << 31).is_err());
    assert!(imm(u32::MAX).is_err());
}

#[test]
fn the_name_fits_the_kernel_s_sixteen_bytes() {
    assert!(PROGRAM_NAME.len() < 16);
    assert!(!String::from_utf8_lossy(PROGRAM_NAME).contains("nails"));
}
