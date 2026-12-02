// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The crate's only `unsafe` code: the device-mapper, block and bpf system
//! calls, each in one function with one scoped `#[allow(unsafe_code)]` and
//! the argument that makes it sound, and the layout of `struct dm_ioctl`.
//! Everything above this file is safe Rust.

use crate::program::Insn;
use rustix::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use rustix::ioctl::{Getter, Setter, ioctl, opcode};
use std::ffi::CStr;
use std::io;
use std::mem::{offset_of, size_of};

/// `struct dm_ioctl` of `include/uapi/linux/dm-ioctl.h`: the header of every
/// device-mapper request and reply. Integers and byte arrays only, with no
/// padding, so every bit pattern is a valid value.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DmIoctl {
    pub version: [u32; 3],
    pub data_size: u32,
    pub data_start: u32,
    pub target_count: u32,
    pub open_count: i32,
    pub flags: u32,
    pub event_nr: u32,
    pub padding: u32,
    pub dev: u64,
    pub name: [u8; 128],
    pub uuid: [u8; 129],
    pub data: [u8; 7],
}

const _: () = assert!(size_of::<DmIoctl>() == 312);
const _: () = assert!(offset_of!(DmIoctl, version) == 0);
const _: () = assert!(offset_of!(DmIoctl, data_size) == 12);
const _: () = assert!(offset_of!(DmIoctl, data_start) == 16);
const _: () = assert!(offset_of!(DmIoctl, target_count) == 20);
const _: () = assert!(offset_of!(DmIoctl, flags) == 28);
const _: () = assert!(offset_of!(DmIoctl, dev) == 40);
const _: () = assert!(offset_of!(DmIoctl, name) == 48);
const _: () = assert!(offset_of!(DmIoctl, uuid) == 176);

/// `sizeof(struct dm_ioctl)`, where a request's data starts.
pub const DM_HEADER: usize = size_of::<DmIoctl>();
/// The room for a request's or reply's data.
pub const DM_DATA: usize = 16 * 1024;

/// A device-mapper request, which the reply replaces: the header and its
/// data. Its data is zeroed when it is dropped, since a table load carries
/// keys.
#[repr(C)]
pub struct DmBuf {
    /// The header.
    pub header: DmIoctl,
    /// The data, from `header.data_start - DM_HEADER` on.
    pub data: [u8; DM_DATA],
}

impl DmBuf {
    /// An empty request of interface version 4.0.0.
    #[allow(unsafe_code)]
    pub fn new() -> Box<Self> {
        // SAFETY: every field of a `DmBuf` is an integer or an array of
        // integers, for which all zero bytes are a valid value.
        let mut buf = unsafe { Box::<Self>::new_zeroed().assume_init() };
        buf.header.version = [4, 0, 0];
        buf.header.data_start = DM_HEADER as u32;
        buf
    }
}

impl Drop for DmBuf {
    fn drop(&mut self) {
        zero(&mut self.data);
    }
}

/// Overwrite `bytes` with zeros by volatile writes, which the compiler may
/// not leave out because nothing reads them later.
#[allow(unsafe_code)]
pub fn zero(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Run the device-mapper command `nr` (a `DM_*_CMD`) on the control node
/// `ctl` with the request in `buf`, which the reply replaces.
#[allow(unsafe_code)]
pub fn dm_ioctl(ctl: BorrowedFd<'_>, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
    buf.header.data_size = size_of::<DmBuf>() as u32;
    let request = opcode::read_write::<DmIoctl>(0xfd, nr);
    // SAFETY: `buf` is a `struct dm_ioctl` followed by its data, and its
    // `data_size` is the size of `buf`, so the kernel reads and writes inside
    // `buf`, which outlives the call.
    let ret = unsafe { libc::ioctl(ctl.as_raw_fd(), request as _, std::ptr::from_mut(buf)) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The ioctl group of the block layer's own commands.
const BLK: u8 = 0x12;

/// `BLKROSET`: make the block device open as `dev` read-only, or writable.
#[allow(unsafe_code)]
pub fn blk_set_ro(dev: BorrowedFd<'_>, read_only: bool) -> io::Result<()> {
    // SAFETY: BLKROSET (`_IO(0x12, 93)`) reads one `int` through the pointer
    // the Setter passes.
    unsafe {
        let set = Setter::<{ opcode::none(BLK, 93) }, libc::c_int>::new(i32::from(read_only));
        ioctl(dev, set)
    }
    .map_err(io::Error::from)
}

/// `BLKROGET`: whether the block device open as `dev` is read-only.
#[allow(unsafe_code)]
pub fn blk_ro(dev: BorrowedFd<'_>) -> io::Result<bool> {
    // SAFETY: BLKROGET (`_IO(0x12, 94)`) writes one `int` through the pointer
    // the Getter passes.
    let ro = unsafe { ioctl(dev, Getter::<{ opcode::none(BLK, 94) }, libc::c_int>::new()) }?;
    Ok(ro != 0)
}

/// `BLKGETSIZE64`: the size in bytes of the block device open as `dev`.
#[allow(unsafe_code)]
pub fn blk_size(dev: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: BLKGETSIZE64 (`_IOR(0x12, 114, size_t)`) writes one `u64`
    // through the pointer the Getter passes.
    let size = unsafe { ioctl(dev, Getter::<{ opcode::read::<u64>(BLK, 114) }, u64>::new()) }?;
    Ok(size)
}

/// A `#[repr(C)]` prefix of `union bpf_attr` for one `bpf(2)` command. Only
/// the private types below implement it, and only the functions of this file
/// make them, with every pointer field pointing at memory borrowed for the
/// whole call.
trait BpfAttr {
    const CMD: libc::c_int;
}

/// `BPF_PROG_LOAD`'s attributes.
#[repr(C, align(8))]
struct ProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
}

/// `BPF_PROG_ATTACH`'s attributes.
#[repr(C, align(8))]
struct ProgAttach {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
}

/// `BPF_OBJ_GET_INFO_BY_FD`'s attributes.
#[repr(C, align(8))]
struct InfoByFd {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// The leading part of `struct bpf_prog_info`.
#[repr(C, align(8))]
#[derive(Debug, Default)]
pub struct ProgInfo {
    /// The program type.
    pub prog_type: u32,
    /// The program's id.
    pub id: u32,
    /// The hash of its instructions.
    pub tag: [u8; 8],
}

const _: () = assert!(offset_of!(ProgLoad, insns) == 8);
const _: () = assert!(offset_of!(ProgLoad, license) == 16);
const _: () = assert!(offset_of!(ProgLoad, log_buf) == 32);
const _: () = assert!(offset_of!(ProgLoad, prog_name) == 48);
const _: () = assert!(offset_of!(ProgAttach, attach_flags) == 12);
const _: () = assert!(offset_of!(InfoByFd, info) == 8);
const _: () = assert!(offset_of!(ProgInfo, tag) == 8);
const _: () = assert!(size_of::<Insn>() == 8);

impl BpfAttr for ProgLoad {
    const CMD: libc::c_int = 5;
}
impl BpfAttr for ProgAttach {
    const CMD: libc::c_int = 8;
}
impl BpfAttr for InfoByFd {
    const CMD: libc::c_int = 15;
}

/// `bpf(A::CMD, attr, sizeof(A))`: its non-negative result.
#[allow(unsafe_code)]
fn bpf<A: BpfAttr>(attr: &mut A) -> io::Result<libc::c_long> {
    // SAFETY: `A` is a `#[repr(C)]` prefix of `union bpf_attr` for `A::CMD`,
    // valid for the size passed. The kernel reads and writes only within it
    // and through its pointer fields, which point at memory the caller
    // borrows for the whole call (`BpfAttr`).
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            A::CMD,
            std::ptr::from_mut(attr).cast::<libc::c_void>(),
            size_of::<A>(),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret)
}

fn fd_u32(fd: BorrowedFd<'_>) -> io::Result<u32> {
    u32::try_from(fd.as_raw_fd()).map_err(io::Error::other)
}

/// `BPF_PROG_LOAD`: load `insns` as a program of `prog_type`, licensed GPL,
/// named `name`.
#[allow(unsafe_code)]
pub fn bpf_prog_load(prog_type: u32, insns: &[Insn], name: [u8; 16]) -> io::Result<OwnedFd> {
    let license: &CStr = c"GPL";
    let ret = bpf(&mut ProgLoad {
        prog_type,
        insn_cnt: u32::try_from(insns.len()).map_err(io::Error::other)?,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name: name,
    })?;
    let fd = i32::try_from(ret).map_err(io::Error::other)?;
    // SAFETY: BPF_PROG_LOAD just returned this new descriptor to this
    // process, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `BPF_PROG_ATTACH`: attach `prog` to `target` as `attach_type`.
pub fn bpf_prog_attach(
    target: BorrowedFd<'_>,
    prog: BorrowedFd<'_>,
    attach_type: u32,
    flags: u32,
) -> io::Result<()> {
    bpf(&mut ProgAttach {
        target_fd: fd_u32(target)?,
        attach_bpf_fd: fd_u32(prog)?,
        attach_type,
        attach_flags: flags,
    })
    .map(drop)
}

/// `BPF_OBJ_GET_INFO_BY_FD`: the leading part of `prog`'s info.
pub fn bpf_prog_info(prog: BorrowedFd<'_>) -> io::Result<ProgInfo> {
    let mut info = ProgInfo::default();
    bpf(&mut InfoByFd {
        bpf_fd: fd_u32(prog)?,
        info_len: u32::try_from(size_of::<ProgInfo>()).map_err(io::Error::other)?,
        info: std::ptr::from_mut(&mut info) as u64,
    })?;
    Ok(info)
}

#[cfg(test)]
#[path = "sys_tests.rs"]
mod tests;
