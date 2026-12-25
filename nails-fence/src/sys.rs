// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The crate's only `unsafe` code: the device-mapper, block, bpf and
//! hardware clock system calls, each in one function with one scoped
//! `#[allow(unsafe_code)]` and the argument that makes it sound, and the
//! layout of `struct dm_ioctl`.
//! It also holds the crate's other calls into the kernel that tests cannot
//! make (the opens of the control node, a cgroup and a probed node) and the
//! zeroing of secrets, so that every other module is pure: the tests reach
//! all of it, and the root kernel tests and the VMs reach this file.

use crate::dm::Control;
use crate::program::{Insn, PROGRAM_NAME};
use crate::rtc::RtcTime;
use rustix::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use rustix::fs::{Mode, OFlags};
use rustix::ioctl::{Getter, NoArg, Setter, ioctl, opcode};
use std::ffi::CStr;
use std::io;
use std::mem::{offset_of, size_of};
use std::path::Path;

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

/// Bytes that must not outlive their use, such as a table line with a key:
/// zeroed when dropped, and never printed, cloned or compared.
pub struct Secret(pub(crate) Vec<u8>);

impl Secret {
    /// Keep `bytes`, which must not grow afterwards.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        zero(&mut self.0);
    }
}

/// Open the kernel's device-mapper control node, `/dev/mapper/control`.
pub fn open_control() -> io::Result<OwnedFd> {
    Ok(rustix::fs::open("/dev/mapper/control", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?)
}

/// The kernel's control node, open.
impl Control for OwnedFd {
    fn ioctl(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        dm_ioctl(self.as_fd(), nr, buf)
    }
}

/// Open a probed device node read-only, without blocking, without making it
/// the controlling terminal and closed on exec.
pub fn open_probe(node: &Path) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    rustix::fs::open(node, flags, Mode::empty())
}

/// A system call's result `ret`, or the error `errno` holds when it is
/// negative.
fn checked<T: Default + PartialOrd>(ret: T) -> io::Result<T> {
    (ret >= T::default()).then_some(ret).ok_or_else(io::Error::last_os_error)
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
    checked(unsafe { libc::ioctl(ctl.as_raw_fd(), request as _, std::ptr::from_mut(buf)) })?;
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

/// `BLKRRPART`: read the partition table of the whole disk open as `dev`
/// again, so that sysfs shows every partition the disk holds once it
/// returns. It reads the disk and writes nothing to it.
#[allow(unsafe_code)]
pub fn blk_rescan(dev: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: BLKRRPART (`_IO(0x12, 95)`) passes no argument.
    unsafe { ioctl(dev, NoArg::<{ opcode::none(BLK, 95) }>::new()) }.map_err(io::Error::from)
}

/// `BLKGETSIZE64`: the size in bytes of the block device open as `dev`.
#[allow(unsafe_code)]
pub fn blk_size(dev: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: BLKGETSIZE64 (`_IOR(0x12, 114, size_t)`) writes one `u64`
    // through the pointer the Getter passes.
    let size = unsafe { ioctl(dev, Getter::<{ opcode::read::<u64>(BLK, 114) }, u64>::new()) }?;
    Ok(size)
}

const _: () = assert!(size_of::<RtcTime>() == 36);

/// `RTC_RD_TIME` (`_IOR('p', 0x09, struct rtc_time)`).
const RTC_RD_TIME: rustix::ioctl::Opcode = opcode::read::<RtcTime>(b'p', 0x09);

/// `RTC_RD_TIME`: the broken-down time of the hardware clock open as `rtc`.
/// The kernel answers `EINVAL` for a time its `rtc_valid_tm` refuses.
#[allow(unsafe_code)]
pub fn rtc_read_time(rtc: BorrowedFd<'_>) -> io::Result<RtcTime> {
    // SAFETY: RTC_RD_TIME writes one `struct rtc_time`, which `RtcTime` lays
    // out, through the pointer the Getter passes.
    let time = unsafe { ioctl(rtc, Getter::<RTC_RD_TIME, RtcTime>::new()) }?;
    Ok(time)
}

/// `CDS_NO_DISC`: [`cdrom_drive_status`]'s answer for a drive with no disc.
pub const CDS_NO_DISC: i32 = 1;

/// `CDROM_DRIVE_STATUS` with `CDSL_CURRENT`: the medium status (a `CDS_*`
/// value) of the optical drive open as `dev`.
#[allow(unsafe_code)]
pub fn cdrom_drive_status(dev: BorrowedFd<'_>) -> io::Result<i32> {
    // SAFETY: CDROM_DRIVE_STATUS (0x5326) takes its slot number by value
    // (`CDSL_CURRENT`, `INT_MAX`) and writes through no pointer.
    checked(unsafe { libc::ioctl(dev.as_raw_fd(), 0x5326 as _, libc::c_int::MAX) })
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
#[derive(Default)]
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
    replace_bpf_fd: u32,
    relative_fd: u32,
}

/// `BPF_PROG_QUERY`'s attributes.
#[repr(C, align(8))]
#[derive(Default)]
struct ProgQuery {
    target_fd: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u32,
    pad: u32,
}

/// `BPF_PROG_GET_FD_BY_ID`'s attributes.
#[repr(C, align(8))]
#[derive(Default)]
struct ProgById {
    prog_id: u32,
    next_id: u32,
    open_flags: u32,
    pad: u32,
}

impl BpfAttr for ProgLoad {
    const CMD: libc::c_int = 5;
}
impl BpfAttr for ProgAttach {
    const CMD: libc::c_int = 8;
}
impl BpfAttr for ProgQuery {
    const CMD: libc::c_int = 16;
}
impl BpfAttr for ProgById {
    const CMD: libc::c_int = 13;
}

/// `bpf(A::CMD, attr, sizeof(A))`: its non-negative result.
#[allow(unsafe_code)]
fn bpf<A: BpfAttr>(attr: &mut A) -> io::Result<libc::c_long> {
    let attr = std::ptr::from_mut(attr).cast::<libc::c_void>();
    // SAFETY: `A` is a `#[repr(C)]` prefix of `union bpf_attr` for `A::CMD`,
    // valid for the size passed. The kernel reads and writes only within it
    // and through its pointer fields, which point at memory the caller
    // borrows for the whole call (`BpfAttr`).
    checked(unsafe { libc::syscall(libc::SYS_bpf, A::CMD, attr, size_of::<A>()) })
}

/// `struct nvme_passthru_cmd` of `include/uapi/linux/nvme_ioctl.h`, an
/// admin command and its reply.
#[repr(C)]
#[derive(Default)]
struct NvmeAdmin {
    opcode: u8,
    flags: u8,
    rsvd1: u16,
    nsid: u32,
    cdw2: u32,
    cdw3: u32,
    metadata: u64,
    addr: u64,
    metadata_len: u32,
    data_len: u32,
    cdw10: [u32; 6],
    timeout_ms: u32,
    result: u32,
}

const _: () = assert!(size_of::<NvmeAdmin>() == 72);

/// Identify, the only NVMe admin command this crate sends: it reads what a
/// controller says of itself, and opens no log the drive would count.
pub const NVME_IDENTIFY: u8 = 0x06;

/// Identify with CNS 01h on the NVMe controller open as `ctrl`
/// (`NVME_IOCTL_ADMIN_CMD`): the controller's 4,096-byte data structure.
#[allow(unsafe_code)]
pub fn nvme_identify_controller(ctrl: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    let mut page = vec![0u8; 4096];
    let mut cmd = NvmeAdmin {
        opcode: NVME_IDENTIFY,
        addr: page.as_mut_ptr() as u64,
        data_len: 4096,
        cdw10: [1, 0, 0, 0, 0, 0],
        ..NvmeAdmin::default()
    };
    let request = opcode::read_write::<NvmeAdmin>(b'N', 0x41);
    // SAFETY: `cmd` is a `struct nvme_passthru_cmd` whose `addr` and
    // `data_len` name `page`, 4,096 bytes this function owns for the whole
    // call, into which the controller's reply is written, and nothing else.
    let ret = unsafe { libc::ioctl(ctrl.as_raw_fd(), request as _, std::ptr::from_mut(&mut cmd)) };
    match ret {
        0 => Ok(page),
        n if n < 0 => Err(io::Error::last_os_error()),
        status => Err(io::Error::other(format!("NVMe status {status:#x}"))),
    }
}

/// `syslog(SYSLOG_ACTION_CLEAR)`: empty the kernel's ring buffer, so that a
/// crash report made later carries none of the lines logged before.
#[allow(unsafe_code)]
pub fn clear_kernel_log() -> io::Result<()> {
    // SAFETY: SYSLOG_ACTION_CLEAR (5) is given no buffer and length 0, and
    // reads or writes no memory of this process.
    checked(unsafe { libc::klogctl(5, std::ptr::null_mut(), 0) }).map(drop)
}

/// `kexec_file_load(2)`: load the kernel open as `kernel` with the initrd
/// open as `initrd` and the command line `cmdline`, for a later kexec.
/// `None` passes -1, which only a probe wants: the kernel checks whether
/// the caller may load before it reads a descriptor, so a probe fails with
/// EPERM where kexec is disabled and with EBADF where it is not.
#[allow(unsafe_code)]
pub fn kexec_file_load(
    kernel: Option<BorrowedFd<'_>>,
    initrd: Option<BorrowedFd<'_>>,
    cmdline: &CStr,
    flags: libc::c_ulong,
) -> io::Result<()> {
    let fd = |fd: Option<BorrowedFd<'_>>| fd.map_or(-1, |fd| fd.as_raw_fd());
    let cmdline = cmdline.to_bytes_with_nul();
    let (kernel, initrd, len, at) = (fd(kernel), fd(initrd), cmdline.len(), cmdline.as_ptr());
    // SAFETY: the kernel reads `len` bytes at `at`, which the caller borrows
    // for the whole call, and no other memory of this process.
    let ret = unsafe { libc::syscall(libc::SYS_kexec_file_load, kernel, initrd, len, at, flags) };
    checked(ret).map(drop)
}

/// `BPF_PROG_TYPE_CGROUP_DEVICE`, `BPF_CGROUP_DEVICE` and
/// `BPF_F_ALLOW_MULTI`.
const DEVICE_PROGRAM: u32 = 15;
const CGROUP_DEVICE: u32 = 6;
const ALLOW_MULTI: u32 = 1 << 1;
/// `BPF_F_REPLACE`.
const REPLACE: u32 = 1 << 2;

/// `BPF_PROG_LOAD`: load `insns` as a device program, licensed GPL and
/// named [`PROGRAM_NAME`].
#[allow(unsafe_code)]
pub fn load_device_program(insns: &[Insn]) -> io::Result<OwnedFd> {
    let license: &CStr = c"GPL";
    let ret = bpf(&mut ProgLoad {
        prog_type: DEVICE_PROGRAM,
        insn_cnt: u32::try_from(insns.len()).map_err(io::Error::other)?,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        prog_name: PROGRAM_NAME,
        ..ProgLoad::default()
    })?;
    let fd = i32::try_from(ret).map_err(io::Error::other)?;
    // SAFETY: BPF_PROG_LOAD just returned this new descriptor to this
    // process, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `BPF_PROG_ATTACH`: attach the loaded device program `prog` to the root
/// of the cgroup2 hierarchy mounted at `cgroup_root`, with
/// `BPF_F_ALLOW_MULTI`.
pub fn attach_device_program(prog: &OwnedFd, cgroup_root: &Path) -> io::Result<()> {
    attach_with(prog, None, cgroup_root)
}

/// `BPF_PROG_ATTACH` with `BPF_F_REPLACE`: put the loaded device program
/// `prog` in the place of the attached program `old` at the root of the
/// cgroup2 hierarchy mounted at `cgroup_root`, in one step. On any error
/// `old` stays attached.
pub fn replace_device_program(prog: &OwnedFd, old: &OwnedFd, cgroup_root: &Path) -> io::Result<()> {
    attach_with(prog, Some(old), cgroup_root)
}

/// A descriptor's number as a `bpf_attr` field.
fn raw(fd: BorrowedFd<'_>) -> io::Result<u32> {
    u32::try_from(fd.as_raw_fd()).map_err(io::Error::other)
}

/// The cgroup2 root mounted at `cgroup_root`, opened.
fn cgroup(cgroup_root: &Path) -> io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::open(cgroup_root, flags, Mode::empty())?)
}

/// `BPF_PROG_ATTACH` of `prog`, replacing `old` when given.
fn attach_with(prog: &OwnedFd, old: Option<&OwnedFd>, cgroup_root: &Path) -> io::Result<()> {
    let cgroup = cgroup(cgroup_root)?;
    let attr = &mut ProgAttach {
        target_fd: raw(cgroup.as_fd())?,
        attach_bpf_fd: raw(prog.as_fd())?,
        attach_type: CGROUP_DEVICE,
        attach_flags: if old.is_some() { ALLOW_MULTI | REPLACE } else { ALLOW_MULTI },
        replace_bpf_fd: old.map_or(Ok(0), |old| raw(old.as_fd()))?,
        relative_fd: 0,
    };
    bpf(attr).map(drop)
}

/// `BPF_PROG_QUERY`: the identifiers of the device programs attached
/// directly to the root of the cgroup2 hierarchy mounted at `cgroup_root`
/// (not the effective ones), at most 64.
pub fn attached_device_programs(cgroup_root: &Path) -> io::Result<Vec<u32>> {
    let cgroup = cgroup(cgroup_root)?;
    let mut ids = [0u32; 64];
    let attr = &mut ProgQuery {
        target_fd: raw(cgroup.as_fd())?,
        attach_type: CGROUP_DEVICE,
        prog_ids: ids.as_mut_ptr() as u64,
        prog_cnt: 64,
        ..ProgQuery::default()
    };
    bpf(attr)?;
    let count = usize::try_from(attr.prog_cnt).map_err(io::Error::other)?;
    ids.get(..count).map(<[u32]>::to_vec).ok_or_else(|| io::Error::other("too many programs"))
}

/// `BPF_PROG_GET_FD_BY_ID`: a descriptor of the program `id`.
#[allow(unsafe_code)]
pub fn device_program_by_id(id: u32) -> io::Result<OwnedFd> {
    let ret = bpf(&mut ProgById { prog_id: id, ..ProgById::default() })?;
    let fd = i32::try_from(ret).map_err(io::Error::other)?;
    // SAFETY: BPF_PROG_GET_FD_BY_ID just returned this new descriptor to
    // this process, and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Ignore every signal that can be ignored, in every thread and for good: a
/// signal that only one thread blocks still ends the process through another.
/// The kernel refuses SIGKILL and SIGSTOP. SIGCHLD ends nothing, and ignored
/// it would hide the end of a program this process still waits for.
#[allow(unsafe_code)]
pub fn ignore_signals() {
    for signal in (1..=64).filter(|&signal| signal != libc::SIGCHLD) {
        // SAFETY: `signal(2)` with SIG_IGN installs no handler and touches
        // no memory of this process; it only sets the signal's disposition.
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
}

/// Block SIGTERM on the calling thread, so that [`wait_term`] takes it.
/// Threads started later inherit the mask.
#[allow(unsafe_code)]
pub fn block_term() -> io::Result<()> {
    // SAFETY: the set is a plain value made empty and given SIGTERM before
    // pthread_sigmask reads it; no old mask is written.
    let ret = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut())
    };
    match ret {
        0 => Ok(()),
        errno => Err(io::Error::from_raw_os_error(errno)),
    }
}

/// Wait up to `time` for a SIGTERM that [`block_term`] blocked: whether it
/// came. Another signal that wakes the wait counts as none.
#[allow(unsafe_code)]
pub fn wait_term(time: std::time::Duration) -> io::Result<bool> {
    let tv_sec = libc::time_t::try_from(time.as_secs()).map_err(io::Error::other)?;
    let tv_nsec = libc::c_long::from(time.subsec_nanos());
    let timeout = libc::timespec { tv_sec, tv_nsec };
    // SAFETY: the set is made as in block_term, the timeout is a plain
    // value, and no siginfo is written.
    let ret = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigtimedwait(&set, std::ptr::null_mut(), &timeout)
    };
    if ret == libc::SIGTERM {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EAGAIN | libc::EINTR) => Ok(false),
        _ => Err(error),
    }
}

#[cfg(test)]
#[path = "sys_tests.rs"]
mod tests;
