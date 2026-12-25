// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-fence
//!
//! The kernel interfaces of the kexec entry, shared by the entry on the decoy
//! and by `nails-init`, the PID 1 of the RAM disk the entry boots: the
//! device-mapper, block and bpf calls, the device program, the hidden
//! kernel's command line, the hardware clock's reading, the limits of a
//! power-off and the configuration format the two hand over.
//!
//! What a session keeps off the decoy's disks is in `docs/threat-model.md`.
//! Nothing here is a claim about it.
//!
//! ## Rules
//!
//! `nails-core/tests/core_crate_rules.rs` holds every rule of this crate as a
//! test: it depends on `rustix` and `libc` only, defines no cargo feature,
//! keeps every `unsafe` block in one pinned file, holds no fail-open shape
//! (`unwrap_or(`, `.ok()?` and the like) and no distribution name, and stays
//! within its code-line budget. Outside its tests it denies `unwrap`,
//! `expect`, `panic!`, indexing and slicing, `todo!` and an ignored
//! `#[must_use]` value.
//!
//! ## Interface ledger
//!
//! Every interface of the kernel and of other programs this crate relies
//! on, and how stable it is. A change that adds one adds its row here, with
//! the reason.
//!
//! | Interface | Used by | Stability |
//! |---|---|---|
//! | `struct dm_ioctl` (version 4) on `/dev/mapper/control`: `DM_LIST_DEVICES`, `DM_DEV_CREATE`, `DM_TABLE_LOAD` with `DM_SECURE_DATA_FLAG`, `DM_DEV_SUSPEND` (resume), `DM_DEV_REMOVE`, `DM_TABLE_STATUS` with `DM_STATUS_TABLE_FLAG` | [`dm`] | stable ABI (`include/uapi/linux/dm-ioctl.h`). The replies' layout is tested on replies captured from Linux 6.12 |
//! | `BLKROSET`, `BLKROGET`, `BLKGETSIZE64`, `BLKRRPART` | [`sys`] | stable ABI. `BLKROSET` only warns at the bio layer since about 5.18, so it is a belt, never the fence |
//! | `bpf(2)`: `BPF_PROG_LOAD` of a `BPF_PROG_TYPE_CGROUP_DEVICE` program, `BPF_PROG_ATTACH` with `BPF_F_ALLOW_MULTI`, and with `BPF_F_REPLACE` (Linux 5.6), `BPF_PROG_QUERY` and `BPF_PROG_GET_FD_BY_ID` for the session's one change of the program (`nails-kexec unfence`) | [`program`] | stable ABI (`include/uapi/linux/bpf.h`) |
//! | `NVME_IOCTL_ADMIN_CMD` with Identify (06h, CNS 01h) on an NVMe controller, the only admin command sent | [`sys`] | stable ABI (`include/uapi/linux/nvme_ioctl.h`); the Identify Controller layout is the NVMe base specification's |
//! | `syslog(2)` with `SYSLOG_ACTION_CLEAR` | [`sys`] | stable ABI (`include/linux/syslog.h`) |
//! | `RTC_RD_TIME` on an RTC's character device: `struct rtc_time`, checked by the kernel's `rtc_valid_tm` | [`sys`], [`rtc`] | stable ABI (`include/uapi/linux/rtc.h`, rtc(4)); the node opens once at a time (`EBUSY`) |
//! | `kexec_file_load(2)`, whose permission check (`kexec_load_disabled`, `CAP_SYS_BOOT`) comes before it reads a descriptor | [`sys`] | stable ABI; the order of the checks is `kernel/kexec_file.c`'s and is tested by the root kernel facts |
//! | the kernel command-line words of [`cmdline::HIDDEN`] and `/proc/cmdline` | [`cmdline`] | documented in `Documentation/admin-guide/kernel-parameters.txt`; `luks=`, `fstab=`, `systemd.gpt_auto=` and `systemd.restore_state=` in systemd's manuals |
//! | `/proc/devices`: the two sections, `<major> <name>` per line | [`devices`] | stable for decades; tested on captures of the five families' kernels |
//! | `modules.builtin` and `modules.dep` of the hidden kernel's module tree | [`providers`] | depmod's formats, documented in depmod(8) and modules.dep(5), unchanged for decades; tested on excerpts of the five families' kernels |
//! | `open(2)` of a device node failing with `EPERM` where the device program denies it, `mknod(2)` in a tmpfs | [`probe`] | stable ABI: the device cgroup's answer since cgroup v1 |
//! | `/sys/dev/block/<major>:<minor>` and `/sys/class/block`: `dev`, `ro`, `size`, `start`, `partition`, `device` | [`sysfs`] | stable ABI (`Documentation/ABI/stable/sysfs-block`) |
//! | `b` in `/proc/sysrq-trigger`, `mlockall(2)` | [`limit`] | documented in `Documentation/admin-guide/sysrq.rst`; that the file asks neither `kernel.sysrq` nor lockdown was read in the source of Linux 6.12 and 6.19 |

#![cfg_attr(test, allow(unsafe_code))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::let_underscore_must_use,
        clippy::let_underscore_untyped,
        clippy::todo
    )
)]

pub mod cmdline;
pub mod conf;
pub mod devices;
pub mod dm;
pub mod limit;
pub mod probe;
pub mod program;
pub mod providers;
pub mod range;
pub mod rtc;
pub mod sys;
pub mod sysfs;

use std::fmt;
use std::io;

/// An `InvalidData` error naming what was unexpected.
pub(crate) fn invalid(what: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("unexpected: {what}"))
}

/// The error of [`invalid`] when `bad`.
pub(crate) fn refuse(bad: bool, what: impl fmt::Display) -> io::Result<()> {
    if bad { Err(invalid(what)) } else { Ok(()) }
}
