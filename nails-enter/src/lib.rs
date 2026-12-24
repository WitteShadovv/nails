// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-enter
//!
//! The decoy side of the kexec entry: what `nails-kexec activate` does to
//! the machine before the decoy shuts down. It runs from a copy of itself in
//! RAM, chooses the kernel in the volume's own system and the modules that
//! kernel needs, builds the RAM disk `nails-init` boots from, closes the
//! volume and loads the kernel.
//!
//! The crate is an unreleased preview: no release contains it, and nothing
//! here is a claim about what a session keeps off the decoy's disks.
//!
//! ## Rules
//!
//! `nails-core/tests/core_crate_rules.rs` holds the crate's rules as tests:
//! its dependencies are `nails-fence`, `nails-sys` (the leaf modules
//! it reads), `rustix`, `libc` and `serde_json`; it defines no cargo feature;
//! its production code holds no fail-open shape and no distribution name;
//! and it stays within its code-line budget. Outside its tests it denies
//! `unwrap`, `expect`, `panic!`, indexing and slicing, `todo!` and an
//! ignored `#[must_use]` value.
//!
//! Every text a [`Refusal`] carries is printed on the decoy, so none names
//! what the volume holds or what the entry is for.
//!
//! ## Interface ledger
//!
//! Every interface of the kernel and of other programs this crate relies
//! on, and how stable it is. A change that adds one adds its row here, with
//! the reason.
//!
//! | Interface | Used by | Stability |
//! |---|---|---|
//! | `memfd_create(2)` with `MFD_ALLOW_SEALING`, `F_ADD_SEALS`, `execve(2)` of `/proc/self/fd/<n>`, the `/memfd:` name of `/proc/self/exe` | [`memfd`] | stable ABI since Linux 3.17; the link's name is the kernel's for an anonymous file |
//! | `mlockall(2)`, `PR_SET_DUMPABLE`, `RLIMIT_CORE` | [`memfd`] | stable ABI |
//! | `openat2(2)` with `RESOLVE_IN_ROOT`: absolute links resolved inside the volume | [`kernel`] | stable ABI since Linux 5.6 |
//! | a Nix system profile: `nix/var/nix/profiles/system/kernel` and `kernel-modules/lib/modules/<release>` | [`kernel`] | the layout `nixos-rebuild` has kept for a decade |
//! | a volume without a Nix profile: `usr/lib/modules/<release>/modules.dep`, the image at `usr/lib/modules/<release>/vmlinuz` or `boot/vmlinuz-<release>`, the init `/usr/lib/systemd/systemd` and the power-off hook in `/usr/lib/systemd/system-shutdown`, the only directory upstream systemd-shutdown runs (NixOS patches it to `/etc/systemd/system-shutdown`) | [`kernel`] | the FHS layout Debian, Ubuntu, Fedora and Arch install (kernel-install(8), Debian's `linux-image` packages); `openat2(2)`'s `RESOLVE_NO_XDEV` keeps every read on the volume's own mount |
//! | the x86 boot protocol's header: `HdrS` at 0x202, `kernel_version` at 0x20E | [`kernel`] | `Documentation/arch/x86/boot.rst`, unchanged since protocol 2.00 |
//! | `/sys/kernel/security/lockdown`: the active mode in brackets | [`kernel`] | `Documentation/ABI/testing/sysfs-kernel-security`-style text since Linux 5.4 |
//! | `/boot` under lockdown: `openat(2)` with `O_PATH|O_NOFOLLOW` (which mounts no automount), `fstatfs(2)`'s `AUTOFS_SUPER_MAGIC` refused, then `openat2(2)` with `RESOLVE_BENEATH|RESOLVE_NO_XDEV`; `statfs(2)` of `/sys/kernel/security` for `SECURITYFS_MAGIC` | [`kernel`] | stable ABI; automount triggering on the last component is `follow_automount`'s rule since Linux 2.6.38, measured on 6.12 and 5.15 |
//! | `/proc/version` (`Linux version <release> (<by>@<host>) (<compiler>, <linker>) <version>`) against the header's `<release> (<by>@<host>) <version>`, `uname(2)`'s release and version (the header's version must equal it) | [`kernel`] | `init/version.c`'s `linux_proc_banner` and the boot header's `kernel_version`, both built from `UTS_RELEASE`, `LINUX_COMPILE_BY`, `LINUX_COMPILE_HOST` and `UTS_VERSION` since Linux 2.6 |
//! | depmod's `modules.dep`, `modules.alias`, `modules.softdep`, `modules.builtin` and `modules.builtin.modinfo` | [`modules`] | depmod(8) and modules.dep(5); resolved as kmod's modprobe resolves them, checked against kmod 31 on the harness's two kernels |
//! | the `driver/module` link of a device in `/sys/devices` and the `initstate` of the module it names | [`modules`] | stable ABI (`Documentation/ABI/stable/sysfs-module`); `/sys/module/*/initstate` is in `Documentation/ABI/testing/sysfs-module` (since 2.6.19) |
//! | `DM_TABLE_STATUS` with the key flag (through nails-fence); `dm/name`, `partition`, `start` and `size` under `/sys/dev/block` | [`stack`] | stable ABI; a crypt table's text is `dm-crypt.c`'s `crypt_status`, in the same order since Linux 2.6 |
//! | an NVMe namespace's `device` link to its controller (or to its subsystem, whose `nvme<n>` entries are its controllers), the controller's `dev`; Identify Controller's SN, MN and LPA bit 4 | [`drive`] | stable ABI (`Documentation/ABI/testing/sysfs-class-nvme`); the Identify layout is the NVMe base specification's |
//! | a block device's `removable` and `size`, a device's `removable` (`removable`, `fixed`, `unknown`), an MMC card's `type`, a SCSI device's `type`, `/sys/bus/thunderbolt/devices/domain<n>`, and `CDROM_DRIVE_STATUS` (through nails-fence) on an optical drive opened `O_NONBLOCK` | [`attached`] | stable ABI (`Documentation/ABI/testing/sysfs-block`, `sysfs-devices-removable`, `sysfs-bus-thunderbolt`, `Documentation/driver-api/mmc/mmc-dev-attrs.rst`, `Documentation/userspace-api/ioctl/cdrom.rst`) |
//! | `/sys/bus/pci/devices/<address>/class` and `driver`, a driver's `unbind` | [`netdma`] | stable ABI (`Documentation/ABI/testing/sysfs-bus-pci`) |
//! | `RTC_RD_TIME` on `/dev/rtc0` (through nails-fence), the `driver` and `driver/module` links of `/sys/class/rtc/rtc0/device` | [`clock`] | stable ABI (`include/uapi/linux/rtc.h`, rtc(4); the links as for [`modules`]); the node opens once at a time, so another program that holds it open refuses the entry |
//! | `/sys/bus/pci/devices/<address>/vendor`, `device` and `class`; `/sys/class/drm/card<n>-<connector>/status` and `card<n>/device` | [`gpu`] | stable ABI (`Documentation/ABI/testing/sysfs-bus-pci`); the connector entries and their `status` (`connected`, `disconnected`, `unknown`) are DRM's since Linux 2.6.31 |
//! | `kexec_file_load(2)` (through nails-fence) with `KEXEC_FILE_UNLOAD`, and `/sys/kernel/kexec_loaded` | [`load`] | stable ABI; the flag is `kernel/ksysfs.c`'s since Linux 2.6 |
//! | `umount(2)`, `DM_DEV_REMOVE` (through nails-fence), `O_DIRECT` reads aligned to `queue/logical_block_size` | [`close`] | stable ABI |
//! | pstore's superblock through `fspick(2)`, `fsopen(2)` and `fsconfig(2)` with `kmsg_bytes`; `/sys/module/pstore/parameters/{kmsg_bytes,backend}`, `efi_pstore`'s `pstore_disable`, `ramoops`' `console_size`, `/sys/firmware/acpi/tables/ERST` and `/proc/cmdline` (through nails-sys's `crash_store`); `/proc/sys/kernel/tainted` | [`crashlog`] | stable ABI; `kmsg_bytes` is pstore's mount option since Linux 3.5 |
//! | logind's `RebootWithFlags` with `SD_LOGIND_REBOOT_VIA_KEXEC` (2), `PreparingForShutdown` and `ListInhibitors`, through `busctl --json=short` | [`logind`], [`guard`] | logind's D-Bus API (`org.freedesktop.login1(5)`); `RebootWithFlags` since systemd 254 |
//! | logind's `ListSessions` and its properties `PreparingForSleep`, `KillUserProcesses`, `KillOnlyUsers` and `KillExcludeUsers`, through `busctl --json=short` | [`logind`] | logind's D-Bus API (`org.freedesktop.login1(5)`); the rule the three settings feed is `manager_shall_kill` in `logind-core.c`, the same from systemd 255 to 262, but an empty `KillExcludeUsers=` lets root be only before 259.11, 260.7, 261.5 and 262.2 (`config_parse_kill_exclude_users`) |
//! | the initramfs format: "newc" cpio archives, one after another, unpacked by the kernel into its root file system | [`cpio`], [`initrd`] | `Documentation/driver-api/early-userspace/buffer-format.rst`, unchanged since Linux 2.6 |
//! | `finit_module(2)` with `MODULE_INIT_COMPRESSED_FILE`, which nails-init passes for a compressed module | [`initrd`] | stable ABI since Linux 5.17, with `CONFIG_MODULE_DECOMPRESS` |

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

pub mod attached;
pub mod clock;
pub mod close;
pub mod cpio;
pub mod crashlog;
pub mod drive;
pub mod gpu;
pub mod guard;
pub mod initrd;
pub mod iommu;
pub mod kernel;
pub mod load;
pub mod logind;
pub mod memfd;
pub mod modules;
pub mod netdma;
pub mod stack;

#[cfg(test)]
mod tests_deadline;
#[cfg(test)]
mod tests_newc;

use std::fmt;

/// Why the entry stops while the volume is still open: an identifier the
/// tests pin, and a sentence for the operator that names what to do. No
/// refusal carries a key or the text of a table line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The identifier, stable across versions.
    pub id: &'static str,
    /// What is wrong, and what to do about it.
    pub text: String,
}

impl Refusal {
    /// A refusal `id` saying `text`.
    pub fn new(id: &'static str, text: impl Into<String>) -> Self {
        Self { id, text: text.into() }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.text, self.id)
    }
}

impl std::error::Error for Refusal {}
