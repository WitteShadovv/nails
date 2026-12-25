// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The device program: a `BPF_PROG_TYPE_CGROUP_DEVICE` program, which the
//! kernel runs at every open and `mknod` of a device node and at every
//! in-kernel open a process asks for (a mount, a swap area, a device-mapper
//! table), for every process of a cgroup whose effective programs include
//! it. Attached to the root of the cgroup2 hierarchy with
//! `BPF_F_ALLOW_MULTI`, it is one of every process's effective programs, and
//! the programs systemd attaches below still attach and run beside it.
//!
//! The program is a handful of instructions, assembled here as systemd
//! assembles its own: no helper call, no map, no BTF, so every kernel with
//! `CONFIG_CGROUP_BPF` loads it. It compiles a [`Policy`], whose
//! [`Policy::verdict`] is the reference the tests hold the program to. The
//! hidden session's policy ([`hidden_session`]) denies every block device but
//! loop, zram and the session's own root, and allows every character device
//! but the passthrough, firmware-store and memory devices.

use crate::devices::Majors;
use crate::invalid;
pub use crate::sys::{
    attach_device_program as attach, attached_device_programs as attached,
    device_program_by_id as by_id, load_device_program as load, replace_device_program as replace,
};
use crate::sysfs::DevNum;
use std::io;

/// One BPF instruction, as `struct bpf_insn` lays it out.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    /// The opcode.
    pub code: u8,
    /// Destination register (low nibble) and source register (high nibble).
    pub regs: u8,
    /// The jump offset, or the field offset of a load.
    pub off: i16,
    /// The immediate.
    pub imm: i32,
}

/// `BPF_LDX | BPF_W | BPF_MEM`: load a 32-bit word.
pub const LDX_W: u8 = 0x61;
/// `BPF_ALU | BPF_AND | BPF_K`.
pub const AND_K: u8 = 0x54;
/// `BPF_JMP | BPF_JEQ | BPF_K`.
pub const JEQ_K: u8 = 0x15;
/// `BPF_JMP | BPF_JNE | BPF_K`.
pub const JNE_K: u8 = 0x55;
/// `BPF_JMP | BPF_JA`.
pub const JA: u8 = 0x05;
/// `BPF_ALU64 | BPF_MOV | BPF_K`.
pub const MOV64_K: u8 = 0xb7;
/// `BPF_JMP | BPF_EXIT`.
pub const EXIT: u8 = 0x95;

/// `BPF_DEVCG_DEV_BLOCK`.
pub const DEV_BLOCK: u32 = 1;
/// `BPF_DEVCG_DEV_CHAR`.
pub const DEV_CHAR: u32 = 2;

/// The program's name, NUL-padded: the one systemd gives its device
/// programs.
pub const PROGRAM_NAME: [u8; 16] = *b"sd_devices\0\0\0\0\0\0";

/// The character devices denied by name, every minor of every major so
/// named: SCSI generic, block SCSI generic and NVMe passthrough (a read-only
/// descriptor suffices), the TPM's dynamic major, MTD (SPI flash) and eMMC
/// RPMB stores, which outlive a power-off, VFIO and UIO, which hand a
/// device to userspace, FireWire, whose nodes send a disk's commands past the
/// block layer, and DAX, which maps persistent memory. `vfio-dev` registers in the same module init as
/// `vfio`, where the kernel has it at all.
///
/// The name `tpm` does not cover `/dev/tpm0`: every mainline kernel puts
/// the first TPM on the misc minor 224 (10:224), and the major named `tpm`
/// holds `tpm1` and up and every resource manager (`/dev/tpmrmN`). [`DENIED_PAIRS`] holds
/// 10:224, and [`hidden_session`] also denies every number sysfs lists under
/// `class/tpm` and `class/tpmrm` ([`crate::sysfs::Sysfs::tpm_devices`]).
///
/// A RAID controller's own node with a dynamic major (`megaraid_sas_ioctl`,
/// `megadev_legacy`, `aac`, `twa`, `twe`, `twl`) is not here: its name
/// registers only when the controller's driver loads, which would have to
/// happen before the program is built, on the disks it guards. Root in the
/// session can send such a controller's disks a command, a self-test for one.
pub const DENIED_NAMES: &str =
    "sg bsg nvme nvme-generic tpm mtd vfio vfio-dev uio rpmb firewire dax";

/// The character devices denied by number: `/dev/mem`, `/dev/port`,
/// `/dev/nvram`, the Fusion-MPT controllers' `/dev/mptctl`, `/dev/mpt2ctl`
/// and `/dev/mpt3ctl`, `/dev/tpm0` and `/dev/mapper/control`.
pub const DENIED_PAIRS: [(u32, u32); 8] =
    [(1, 1), (1, 4), (10, 144), (10, 220), (10, 221), (10, 222), (10, 224), (10, 236)];

/// The static majors of loop (block), SCSI generic and MTD (character).
const LOOP: u32 = 7;
const SG: u32 = 21;
const MTD: u32 = 90;

/// What the program answers for an access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Return 1.
    Allow,
    /// Return 0: the open, `mknod` or in-kernel open fails with `EPERM`.
    Deny,
}

/// One rule: the major, the minor or `None` for every minor, and the
/// answer when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule(pub u32, pub Option<u32>, pub Verdict);

/// Per device type, rules in order, the first that matches deciding, and
/// the answer when none matches. Any other device type is denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The block-device rules.
    pub block: Vec<Rule>,
    /// The answer for a block device no rule matches.
    pub block_default: Verdict,
    /// The character-device rules.
    pub char: Vec<Rule>,
    /// The answer for a character device no rule matches.
    pub char_default: Verdict,
}

impl Policy {
    /// The reference answer for an access to `major:minor` of `dev_type`
    /// ([`DEV_BLOCK`] or [`DEV_CHAR`]; any other type is denied).
    pub fn verdict(&self, dev_type: u32, major: u32, minor: u32) -> Verdict {
        let (rules, default) = match dev_type {
            DEV_BLOCK => (&self.block, self.block_default),
            DEV_CHAR => (&self.char, self.char_default),
            _ => return Verdict::Deny,
        };
        let mut matching = rules.iter().filter(|rule| rule.0 == major);
        let rule = matching.find(|rule| rule.1.is_none_or(|m| m == minor));
        rule.map_or(default, |rule| rule.2)
    }
}

/// The hidden session's policy, for the majors registered now (after
/// every provider of a denied name was loaded), the session's own block
/// devices `own` (its root) and the TPM character devices sysfs lists
/// (`tpm`).
pub fn hidden_session(majors: &Majors, own: &[DevNum], tpm: &[DevNum]) -> Policy {
    let (allow, deny) = (Verdict::Allow, Verdict::Deny);
    let mut block = vec![Rule(LOOP, None, allow)];
    for major in majors.block_named("zram") {
        block.push(Rule(major, None, allow));
    }
    block.extend(own.iter().map(|d| Rule(d.major, Some(d.minor), allow)));
    let mut char = vec![Rule(SG, None, deny), Rule(MTD, None, deny)];
    for major in DENIED_NAMES.split(' ').flat_map(|name| majors.char_named(name)) {
        char.push(Rule(major, None, deny));
    }
    for (major, minor) in DENIED_PAIRS {
        char.push(Rule(major, Some(minor), deny));
    }
    char.extend(tpm.iter().map(|d| Rule(d.major, Some(d.minor), deny)));
    Policy { block, block_default: deny, char, char_default: allow }
}

/// The instruction `code dst, src, off, imm`.
pub const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    Insn { code, regs: (src << 4) | (dst & 0x0f), off, imm }
}

/// A jump target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// The character-device rules.
    Char,
    /// `r0 = 1; exit`.
    Allow,
    /// `r0 = 0; exit`.
    Deny,
}

/// One step of a program before its jumps are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// An instruction as it stands.
    Insn(Insn),
    /// `JEQ_K`, `JNE_K` or `JA` of a register and an immediate, to a label.
    Jump(u8, u8, i32, Label),
    /// Places the label at the next instruction.
    Here(Label),
}

/// `value` as an immediate. Device numbers have at most 20 bits; the kernel
/// compares the register, zero-extended from the 32-bit load, with the
/// immediate sign-extended, so a value above `i32::MAX` could never match.
pub fn imm(value: u32) -> io::Result<i32> {
    i32::try_from(value).map_err(|_| invalid(format!("immediate {value}")))
}

/// The instructions of `ops`, every jump resolved to its label.
pub fn assemble(ops: &[Op]) -> io::Result<Vec<Insn>> {
    let mut places: Vec<(Label, usize)> = Vec::new();
    let mut at = 0usize;
    for op in ops {
        match op {
            Op::Here(label) => places.push((*label, at)),
            Op::Insn(_) | Op::Jump(..) => at += 1,
        }
    }
    let mut out = Vec::with_capacity(at);
    for op in ops {
        match *op {
            Op::Here(_) => {}
            Op::Insn(one) => out.push(one),
            Op::Jump(code, reg, imm, to) => {
                let place = places.iter().find(|(label, _)| *label == to);
                let (_, target) = place.ok_or_else(|| invalid(format!("{to:?} never placed")))?;
                let far = |_| invalid("a jump further than an i16 reaches");
                let off =
                    i64::try_from(*target).map_err(far)? - i64::try_from(out.len()).map_err(far)?;
                out.push(insn(code, reg, 0, i16::try_from(off - 1).map_err(far)?, imm));
            }
        }
    }
    Ok(out)
}

/// The jumps of the rules of one type, r3 holding the major and r4 the
/// minor, then the jump to the default.
fn rules(ops: &mut Vec<Op>, rules: &[Rule], default: Verdict) -> io::Result<()> {
    let label = |verdict| match verdict {
        Verdict::Allow => Label::Allow,
        Verdict::Deny => Label::Deny,
    };
    for &Rule(major, minor, verdict) in rules {
        if let Some(minor) = minor {
            ops.push(Op::Insn(insn(JNE_K, 3, 0, 1, imm(major)?)));
            ops.push(Op::Jump(JEQ_K, 4, imm(minor)?, label(verdict)));
        } else {
            ops.push(Op::Jump(JEQ_K, 3, imm(major)?, label(verdict)));
        }
    }
    ops.push(Op::Jump(JA, 0, 0, label(default)));
    Ok(())
}

/// The program for `policy`.
///
/// ```text
/// r2 = ctx->access_type & 0xffff     ; the device type
/// r3 = ctx->major; r4 = ctx->minor
/// if r2 != BLOCK goto char
///   (each block rule)  if r3 == major goto verdict
///                   or if r3 != major goto +1; if r4 == minor goto verdict
///   goto block_default
/// char: if r2 != CHAR goto deny
///   (each character rule, as above)
///   goto char_default
/// allow: r0 = 1; exit                ; only when a jump leads here
/// deny:  r0 = 0; exit
/// ```
pub fn program(policy: &Policy) -> io::Result<Vec<Insn>> {
    let mut ops = vec![
        Op::Insn(insn(LDX_W, 2, 1, 0, 0)),
        Op::Insn(insn(AND_K, 2, 0, 0, 0xffff)),
        Op::Insn(insn(LDX_W, 3, 1, 4, 0)),
        Op::Insn(insn(LDX_W, 4, 1, 8, 0)),
        Op::Jump(JNE_K, 2, imm(DEV_BLOCK)?, Label::Char),
    ];
    rules(&mut ops, &policy.block, policy.block_default)?;
    ops.push(Op::Here(Label::Char));
    ops.push(Op::Jump(JNE_K, 2, imm(DEV_CHAR)?, Label::Deny));
    rules(&mut ops, &policy.char, policy.char_default)?;
    let exit = |label, r0| {
        let set = Op::Insn(insn(MOV64_K, 0, 0, 0, r0));
        [Op::Here(label), set, Op::Insn(insn(EXIT, 0, 0, 0, 0))]
    };
    // The verifier refuses an instruction no path reaches.
    if ops.iter().any(|op| matches!(op, Op::Jump(.., Label::Allow))) {
        ops.extend(exit(Label::Allow, 1));
    }
    ops.extend(exit(Label::Deny, 0));
    assemble(&ops)
}

#[cfg(kani)]
#[path = "program_proofs.rs"]
mod proofs;

#[cfg(kani)]
#[path = "program_run_tests.rs"]
mod run;

#[cfg(test)]
#[path = "program_run_tests.rs"]
mod run;

#[cfg(test)]
#[path = "program_tests.rs"]
mod tests;
