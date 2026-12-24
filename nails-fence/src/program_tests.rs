// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::devices::tests::{FAMILIES, fixture};
use proptest::prelude::*;

const MKNOD: u32 = 1;
const READ: u32 = 2;
const WRITE: u32 = 4;

/// Run `prog` the way the kernel would for one access: an interpreter of
/// the seven opcodes [`program`] emits. Panics on anything else, on a load
/// from outside the context, on a jump out of the program and on a run that
/// does not end.
fn run(prog: &[Insn], dev_type: u32, access: u32, major: u32, minor: u32) -> u64 {
    let ctx = [(access << 16) | dev_type, major, minor];
    let mut regs = [0u64; 11];
    let mut pc = 0usize;
    for _ in 0..10_000 {
        let i = prog[pc];
        let dst = usize::from(i.regs & 0x0f);
        let imm = i64::from(i.imm) as u64;
        let jump = |taken: bool| {
            let to = if taken { i64::from(i.off) } else { 0 };
            usize::try_from(pc as i64 + 1 + to).expect("a jump before the start")
        };
        pc = match i.code {
            LDX_W => {
                assert_eq!(i.regs >> 4, 1, "loads come from the context");
                regs[dst] = u64::from(ctx[usize::try_from(i.off).unwrap() / 4]);
                pc + 1
            }
            AND_K => {
                regs[dst] &= imm & 0xffff_ffff;
                pc + 1
            }
            MOV64_K => {
                regs[dst] = imm;
                pc + 1
            }
            JEQ_K => jump(regs[dst] == imm),
            JNE_K => jump(regs[dst] != imm),
            JA => jump(true),
            EXIT => return regs[0],
            other => panic!("unexpected opcode {other:#x}"),
        };
        assert!(pc < prog.len(), "a jump out of the program");
    }
    panic!("the program does not end");
}

/// Every instruction is reached by some path, as the verifier demands,
/// every jump lands inside the program, no path runs off its end, and
/// every path ends at an `EXIT` (no jump leads backwards).
fn assert_well_formed(prog: &[Insn]) {
    let mut seen = vec![false; prog.len()];
    let mut todo = vec![0usize];
    while let Some(at) = todo.pop() {
        if std::mem::replace(&mut seen[at], true) {
            continue;
        }
        let i = prog[at];
        let next = |off: i16| {
            assert!(off >= 0, "a backward jump at {at}");
            let to = at + 1 + off as usize;
            assert!(to < prog.len(), "a jump out of the program at {at}");
            to
        };
        match i.code {
            EXIT => {}
            JA => todo.push(next(i.off)),
            JEQ_K | JNE_K => todo.extend([next(0), next(i.off)]),
            _ => todo.push(next(0)),
        }
    }
    assert!(seen.iter().all(|&s| s), "an instruction no path reaches");
}

fn verdict_of(result: u64) -> Verdict {
    match result {
        1 => Verdict::Allow,
        0 => Verdict::Deny,
        other => panic!("r0 = {other}"),
    }
}

fn verdict() -> impl Strategy<Value = Verdict> {
    prop_oneof![Just(Verdict::Allow), Just(Verdict::Deny)]
}

fn rules() -> impl Strategy<Value = Vec<Rule>> {
    let rule = (0u32..8, proptest::option::of(0u32..4), verdict());
    proptest::collection::vec(
        rule.prop_map(|(major, minor, verdict)| Rule(major, minor, verdict)),
        0..10,
    )
}

fn policy() -> impl Strategy<Value = Policy> {
    (rules(), verdict(), rules(), verdict()).prop_map(
        |(block, block_default, char, char_default)| Policy {
            block,
            block_default,
            char,
            char_default,
        },
    )
}

proptest! {
    /// The program answers as the reference does, for random policies and
    /// random accesses, other device types denied.
    #[test]
    fn the_program_answers_as_the_policy_does(
        policy in policy(),
        dev_type in 0u32..4,
        access in 1u32..8,
        major in 0u32..10,
        minor in prop_oneof![0u32..6, Just((1 << 20) - 1)],
    ) {
        let prog = program(&policy).unwrap();
        assert_well_formed(&prog);
        let want = policy.verdict(dev_type, major, minor);
        prop_assert_eq!(verdict_of(run(&prog, dev_type, access, major, minor)), want);
    }
}

/// The session's own root in the sweeps.
const OWN: DevNum = DevNum { major: 252, minor: 3 };

/// The denials of the hidden session's table, written out apart from the
/// code: every block device but loop (7), the majors named zram and the
/// session's own root; the character majors 21 (sg), 90 (mtd) and those
/// named below; and eight character devices by number.
fn table_denies(majors: &Majors, block: bool, major: u32, minor: u32) -> bool {
    if block {
        return !(major == 7
            || majors.block_named("zram").contains(&major)
            || (major, minor) == (OWN.major, OWN.minor));
    }
    let names = [
        "sg",
        "bsg",
        "nvme",
        "nvme-generic",
        "tpm",
        "mtd",
        "vfio",
        "vfio-dev",
        "uio",
        "rpmb",
        "firewire",
        "dax",
    ];
    major == 21
        || major == 90
        || names.iter().any(|name| majors.char_named(name).contains(&major))
        || [(1, 1), (1, 4), (10, 144), (10, 224), (10, 236)].contains(&(major, minor))
        || (major == 10 && (220..=222).contains(&minor))
}

#[test]
fn the_sweep_denies_exactly_the_table_on_every_family_s_kernel() {
    for family in FAMILIES {
        for name in ["proc-devices-boot", "proc-devices-providers"] {
            let majors = crate::devices::parse(&fixture(family, name)).unwrap();
            let prog = program(&hidden_session(&majors, &[OWN], &[])).unwrap();
            assert_well_formed(&prog);
            assert!(prog.len() < 100, "{family}: {} instructions", prog.len());
            for major in 0..=511 {
                for minor in [0, 1, 219, 220, 221, 222, 223, 255, 256, (1 << 20) - 1] {
                    for (dev_type, block) in [(DEV_BLOCK, true), (DEV_CHAR, false)] {
                        let want = table_denies(&majors, block, major, minor);
                        for access in [READ, WRITE, MKNOD, READ | WRITE] {
                            let denied = run(&prog, dev_type, access, major, minor) == 0;
                            assert_eq!(
                                denied, want,
                                "{family} {name}: {dev_type} {major}:{minor} {access}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn the_hidden_session_denies_the_named_devices_of_a_real_kernel() {
    let majors = crate::devices::parse(&fixture("debian-13", "proc-devices-providers")).unwrap();
    let prog = program(&hidden_session(&majors, &[OWN], &[])).unwrap();
    let denied = |dev_type, major, minor| run(&prog, dev_type, READ, major, minor) == 0;
    // The decoy's disks, its partitions on blkext, d0 and the lower layers.
    for (major, minor) in [(8, 0), (8, 1), (259, 0), (252, 0), (252, 2), (179, 0), (9, 0)] {
        assert!(denied(DEV_BLOCK, major, minor), "block {major}:{minor}");
    }
    for (major, minor) in [(7, 0), (7, 9), (OWN.major, OWN.minor)] {
        assert!(!denied(DEV_BLOCK, major, minor), "block {major}:{minor}");
    }
    // sg, nvme, nvme-generic, tpm, the TPM resource manager, rpmb, vfio, uio,
    // bsg, mtd, dax, /dev/mem, /dev/port, /dev/nvram, the three Fusion-MPT
    // controllers' nodes, /dev/tpm0, dm control.
    for (major, minor) in [
        (21, 0),
        (244, 0),
        (243, 1),
        (253, 0),
        (253, 65536),
        (240, 0),
        (242, 0),
        (241, 0),
        (246, 0),
        (90, 0),
        (252, 0),
        (1, 1),
        (1, 4),
        (10, 144),
        (10, 220),
        (10, 221),
        (10, 222),
        (10, 224),
        (10, 236),
    ] {
        assert!(denied(DEV_CHAR, major, minor), "char {major}:{minor}");
    }
    // /dev/null, /dev/zero, a tty, the console, input, DRM, uinput and tun.
    for (major, minor) in [(1, 3), (1, 5), (4, 1), (5, 1), (13, 64), (226, 0), (10, 223), (10, 200)]
    {
        assert!(!denied(DEV_CHAR, major, minor), "char {major}:{minor}");
    }
}

#[test]
fn a_policy_that_never_allows_has_no_allow_block() {
    let deny = Policy {
        block: vec![Rule(8, None, Verdict::Deny)],
        block_default: Verdict::Deny,
        char: Vec::new(),
        char_default: Verdict::Deny,
    };
    let prog = program(&deny).unwrap();
    assert_well_formed(&prog);
    assert_eq!(prog.iter().filter(|i| i.code == EXIT).count(), 1);
    assert_eq!(run(&prog, DEV_CHAR, READ, 1, 3), 0);
}

#[test]
fn a_rule_whose_number_cannot_be_an_immediate_is_refused() {
    let mut policy = Policy {
        block: Vec::new(),
        block_default: Verdict::Deny,
        char: vec![Rule(1 << 31, None, Verdict::Deny)],
        char_default: Verdict::Allow,
    };
    assert!(program(&policy).is_err());
    policy.char = vec![Rule(1, Some(u32::MAX), Verdict::Deny)];
    assert!(program(&policy).is_err());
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
        Op::Jump(JNE_K, 2, 1, Label::Char),
        Op::Jump(JA, 0, 0, Label::Allow),
        Op::Here(Label::Char),
        Op::Jump(JEQ_K, 3, 21, Label::Deny),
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
    let back = assemble(&[
        Op::Here(Label::Allow),
        Op::Insn(insn(MOV64_K, 0, 0, 0, 1)),
        Op::Jump(JA, 0, 0, Label::Allow),
    ])
    .unwrap();
    assert_eq!(back[1].off, -2, "a label placed before the jump");
}

#[test]
fn a_jump_too_far_or_to_nowhere_is_an_error() {
    let mut ops = vec![Op::Jump(JA, 0, 0, Label::Deny)];
    ops.extend((0..i16::MAX as usize + 1).map(|_| Op::Insn(insn(MOV64_K, 0, 0, 0, 0))));
    ops.push(Op::Here(Label::Deny));
    ops.push(Op::Insn(insn(EXIT, 0, 0, 0, 0)));
    assert!(assemble(&ops).unwrap_err().to_string().contains("i16"));
    ops.remove(1);
    assert!(assemble(&ops).is_ok(), "exactly i16::MAX is in reach");
    let nowhere = assemble(&[Op::Jump(JA, 0, 0, Label::Char)]).unwrap_err();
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
fn the_name_is_nul_terminated_within_the_kernel_s_sixteen_bytes() {
    assert_eq!(PROGRAM_NAME[15], 0);
    assert!(!String::from_utf8_lossy(&PROGRAM_NAME).contains("nails"));
}

#[test]
fn both_tpm_nodes_of_an_intel_ptt_stay_denied() {
    // The NUC10's fTPM: /dev/tpm0 is the misc minor 10:224, and the major
    // /proc/devices names "tpm" (253) is the resource manager's, tpmrm0.
    let majors = crate::devices::parse(
        "Character devices:\n  1 mem\n 10 misc\n253 tpm\n\nBlock devices:\n  7 loop\n",
    )
    .unwrap();
    assert_eq!(majors.char_named("tpm"), [253]);
    let prog = program(&hidden_session(&majors, &[OWN], &[])).unwrap();
    let denied = |major, minor| run(&prog, DEV_CHAR, READ, major, minor) == 0;
    assert!(denied(10, 224), "/dev/tpm0");
    assert!(denied(253, 65536), "/dev/tpmrm0");
    assert!(!denied(10, 223), "uinput stays allowed");
}

#[test]
fn the_tpm_devices_sysfs_names_are_denied_by_number() {
    // A tpm0 that is not on the misc minor 224, and a resource manager
    // whose major is not named "tpm": both found only through sysfs.
    let majors = crate::devices::parse(
        "Character devices:\n  1 mem\n 10 misc\n\nBlock devices:\n  7 loop\n",
    )
    .unwrap();
    let tpm = [DevNum { major: 254, minor: 0 }, DevNum { major: 252, minor: 65536 }];
    let prog = program(&hidden_session(&majors, &[OWN], &tpm)).unwrap();
    let denied = |major, minor| run(&prog, DEV_CHAR, READ, major, minor) == 0;
    assert!(denied(254, 0));
    assert!(denied(252, 65536));
    assert!(!denied(254, 1));
    assert!(!denied(252, 0));
}

/// A FireWire node sends a disk's commands past the block layer: its major,
/// a dynamic one, is denied wherever its core registered it.
#[test]
fn a_firewire_node_is_denied() {
    let majors =
        crate::devices::parse("Character devices:\n236 firewire\n237 x\n\nBlock devices:\n");
    let prog = program(&hidden_session(&majors.unwrap(), &[OWN], &[])).unwrap();
    assert_eq!(run(&prog, DEV_CHAR, READ, 236, 3), 0);
    assert_eq!(run(&prog, DEV_CHAR, READ, 237, 3), 1);
}
