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
//! `CONFIG_CGROUP_BPF` loads it.

use crate::invalid;
use crate::sys;
use rustix::fd::{AsFd, OwnedFd};
use std::io;
use std::path::Path;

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

/// The program's name: the one systemd gives its device programs.
pub const PROGRAM_NAME: &[u8] = b"sd_devices";

/// `BPF_PROG_TYPE_CGROUP_DEVICE`.
const PROG_TYPE_CGROUP_DEVICE: u32 = 15;
/// `BPF_CGROUP_DEVICE`.
const ATTACH_CGROUP_DEVICE: u32 = 6;
/// `BPF_F_ALLOW_MULTI`.
const F_ALLOW_MULTI: u32 = 1 << 1;

/// The instruction `code dst, src, off, imm`.
pub const fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Insn {
    Insn {
        code,
        regs: (src << 4) | (dst & 0x0f),
        off,
        imm,
    }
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
    /// `code reg, imm` jumping to `to`.
    Jump {
        /// `JEQ_K`, `JNE_K` or `JA`.
        code: u8,
        /// The register compared.
        reg: u8,
        /// The immediate compared with.
        imm: i32,
        /// Where the jump lands when taken.
        to: Label,
    },
    /// Places `Label` at the next instruction.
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
            Op::Insn(_) | Op::Jump { .. } => at += 1,
        }
    }
    let mut out = Vec::with_capacity(at);
    for op in ops {
        match *op {
            Op::Here(_) => {}
            Op::Insn(one) => out.push(one),
            Op::Jump { code, reg, imm, to } => {
                let target = places
                    .iter()
                    .find(|(label, _)| *label == to)
                    .map(|(_, at)| *at)
                    .ok_or_else(|| invalid(format!("a jump to {to:?}, never placed")))?;
                let far = |_| invalid("a jump further than an i16 reaches");
                let off =
                    i64::try_from(target).map_err(far)? - i64::try_from(out.len()).map_err(far)?;
                let off = i16::try_from(off - 1).map_err(far)?;
                out.push(insn(code, reg, 0, off, imm));
            }
        }
    }
    Ok(out)
}

/// Load `insns` as a device program.
pub fn load(insns: &[Insn]) -> io::Result<OwnedFd> {
    let mut name = [0u8; 16];
    for (to, from) in name.iter_mut().zip(PROGRAM_NAME) {
        *to = *from;
    }
    sys::bpf_prog_load(PROG_TYPE_CGROUP_DEVICE, insns, name)
}

/// A program attached to a cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// The program's id.
    pub id: u32,
    /// The program's tag, the hash of its instructions the kernel reports.
    pub tag: [u8; 8],
}

/// Attach the loaded program `prog` to the root of the cgroup2 hierarchy
/// mounted at `cgroup_root`, with `BPF_F_ALLOW_MULTI`.
pub fn attach(prog: &OwnedFd, cgroup_root: &Path) -> io::Result<Attached> {
    let cgroup = rustix::fs::open(
        cgroup_root,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    sys::bpf_prog_attach(
        cgroup.as_fd(),
        prog.as_fd(),
        ATTACH_CGROUP_DEVICE,
        F_ALLOW_MULTI,
    )?;
    let info = sys::bpf_prog_info(prog.as_fd())?;
    if info.prog_type != PROG_TYPE_CGROUP_DEVICE {
        return Err(io::Error::other(
            "the attached descriptor is no device program",
        ));
    }
    Ok(Attached {
        id: info.id,
        tag: info.tag,
    })
}

#[cfg(test)]
#[path = "program_tests.rs"]
mod tests;
