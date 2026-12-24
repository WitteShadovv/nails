// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-sys
//!
//! The leaf modules that both the whole-root session (nails-teardown) and the
//! kexec entry's decoy side read: the mount table parser, the process, shell
//! and cgroup readers, the lookups that never fire an automount, the
//! access-time rule, the crash stores, the bounded tool runner, systemd's
//! unit names and how a hidden session ends.
//!
//! The crate depends on `rustix`, `libc` and `serde` only, as nails-teardown
//! does, so the emergency path that runs these modules stays reviewable as
//! the two crates and their four dependencies.

// Unsafe code is denied workspace-wide (see the root Cargo.toml). Test code
// may use it freely; production code opts in per site with a scoped allow.
#![cfg_attr(test, allow(unsafe_code))]
// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod cgroup;
pub mod crash_store;
pub mod decoy;
pub mod mountinfo;
pub mod noatime;
pub mod nomount;
pub mod proc;
pub mod session_end;
pub mod shells;
pub mod tools;
pub mod unit_file;
pub mod unit_name;

// Writing or copying a program a test then runs, shared with the test code of
// the crates above. Test-only; never in a shipped binary.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
