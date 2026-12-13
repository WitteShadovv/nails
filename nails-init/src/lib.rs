// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-init
//!
//! The PID 1 of the RAM disk the kexec entry boots. It is an unreleased
//! preview: no release contains it, and nothing here is a claim about what a
//! session keeps off the decoy's disks.
//!
//! The library holds every decision. Each act on a device or on the
//! kernel's state (a mount, a module load, a device node, a block or
//! device-mapper ioctl, the device program, `kexec_file_load`, the hardware
//! clock's read, a sync, the power-off, the switch) goes through the
//! [`exit::Kernel`] seam, which the binary implements with the kernel itself
//! and the tests with a fake that records the acts. Plain file reads and
//! writes do not: the library makes them itself, each below the seam's root
//! ([`exit::Kernel::root`]), which the tests point at a directory of their
//! own. It writes only the RAM disk's own files (the configuration's unlink,
//! the mount points of the specials and of `/sysroot`, the files the switch
//! removes), the posture in the tmpfs `/run`, the counters and the
//! self-test's directory in the tmpfs `/run/nails`, the mount points the
//! specials move to in the hidden root, and one sysfs attribute, the hidden
//! disk's `queue/iostats`, which it turns on. `main.rs` lists the
//! invariants the crate keeps.
//!
//! `nails-core/tests/core_crate_rules.rs` holds the rules of this crate as
//! tests: it depends on `nails-fence`, `rustix` and `libc` only, defines no
//! cargo feature, has no `unsafe` code (every system call that needs one goes
//! through `nails-fence`), holds no fail-open shape and no distribution name,
//! and stays within its code-line budget.

#![cfg_attr(test, allow(unsafe_code))]
// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]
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

pub mod clock;
pub mod disk;
pub mod exit;
pub mod fence;
pub mod guard;
pub mod hook;
pub mod modules;
pub mod mounts;
pub mod posture;
pub mod steps;
pub mod switch;
pub use nails_tripwire as tripwire;
pub mod zone;

use exit::Kernel;
use nails_fence::devices::{self, Majors};
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;
use std::path::PathBuf;

/// `path`, absolute in the RAM disk, below the kernel's root.
pub(crate) fn at(k: &impl Kernel, path: &str) -> PathBuf {
    k.root().join(path.trim_start_matches('/'))
}

/// The majors the kernel has registered now, by `/proc/devices`.
pub(crate) fn majors(k: &impl Kernel) -> io::Result<Majors> {
    devices::parse(&std::fs::read_to_string(at(k, "/proc/devices"))?)
}

/// The kernel's sysfs.
pub(crate) fn sysfs(k: &impl Kernel) -> Sysfs {
    Sysfs { root: at(k, "/sys") }
}

/// nails-init's node of the block (or character) device `dev`, in
/// `/run/nails`, made the first time it is asked for.
pub(crate) fn node(k: &impl Kernel, block: bool, dev: DevNum) -> io::Result<PathBuf> {
    let dir = at(k, mounts::NAILS);
    let name = format!("{}{dev}", if block { 'b' } else { 'c' });
    let path = dir.join(&name);
    // `/run/nails` is nails-init's own tmpfs, which holds no automount point.
    #[allow(clippy::disallowed_methods)]
    let there = path.try_exists()?;
    if there {
        return Ok(path);
    }
    k.node(&dir, &name, block, dev)
}

#[cfg(test)]
mod tests_fake;
