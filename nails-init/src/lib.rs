// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-init
//!
//! The PID 1 of the RAM disk the kexec entry boots. It is an unreleased
//! preview: no release contains it, and nothing here is a claim about what a
//! session keeps off the decoy's disks.
//!
//! The library holds every decision and no system call: each act on the
//! kernel goes through the [`exit::Kernel`] seam, which the binary
//! implements with the kernel itself and the tests with a fake that records
//! the acts. `main.rs` lists the invariants the crate keeps.
//!
//! `nails-core/tests/core_crate_rules.rs` holds the rules of this crate as
//! tests: it depends on `nails-fence`, `rustix` and `libc` only, defines no
//! cargo feature, has no `unsafe` code (every system call that needs one goes
//! through `nails-fence`), holds no fail-open shape and no distribution name,
//! and stays within its code-line budget.

#![forbid(unsafe_code)]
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

pub mod exit;
pub mod guard;
pub mod modules;
pub mod mounts;

use exit::Kernel;
use nails_fence::devices::{self, Majors};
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

#[cfg(test)]
mod tests_fake;
