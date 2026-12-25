// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runs a device program the way the kernel would, for the tests and the
//! Kani proofs of `program.rs`.

use super::*;

/// What `prog` answers for one access: an interpreter of the seven opcodes
/// [`program`] emits. It walks the program once from the front, which is
/// every step a program without a backward jump can take. Panics on any
/// other opcode, on a load from outside the context, on a jump backwards or
/// out of the program, on a run past its end and on an answer other than 0
/// and 1.
pub(super) fn run(prog: &[Insn], dev_type: u32, access: u32, major: u32, minor: u32) -> Verdict {
    let ctx = [(access << 16) | dev_type, major, minor];
    let mut regs = [0u64; 11];
    let mut pc = 0usize;
    for (at, i) in prog.iter().enumerate() {
        if at != pc {
            continue;
        }
        let dst = usize::from(i.regs & 0x0f);
        let imm = i64::from(i.imm) as u64;
        let taken = match i.code {
            LDX_W => {
                assert!(i.regs >> 4 == 1, "loads come from the context");
                let word = match i.off {
                    0 => ctx[0],
                    4 => ctx[1],
                    8 => ctx[2],
                    _ => panic!("a load from outside the context's words"),
                };
                regs[dst] = u64::from(word);
                false
            }
            AND_K => {
                regs[dst] &= imm & 0xffff_ffff;
                false
            }
            MOV64_K => {
                regs[dst] = imm;
                false
            }
            JEQ_K => regs[dst] == imm,
            JNE_K => regs[dst] != imm,
            JA => true,
            EXIT => {
                assert!(regs[0] <= 1, "an answer other than 0 and 1");
                return if regs[0] == 1 { Verdict::Allow } else { Verdict::Deny };
            }
            _ => panic!("an opcode the program never uses"),
        };
        let off = if taken { usize::try_from(i.off).expect("a backward jump") } else { 0 };
        pc = at + 1 + off;
        assert!(pc < prog.len(), "a jump out of the program");
    }
    panic!("the program does not end");
}
