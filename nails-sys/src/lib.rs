// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-sys
//!
//! The leaf modules that the kexec entry's decoy side and the library crates
//! read the system with: the mount table parser, the process, shell and
//! cgroup readers, the lookups that never fire an automount, the lookups
//! inside another root, the access-time rule, the loop driver's record, the
//! crash stores, the bounded tool runner, systemd's unit names and how to add
//! words to the kernel command line.
//!
//! The crate depends on `rustix`, `libc` and `serde` only, so it stays
//! reviewable as one crate and its four dependencies.

// Unsafe code is denied workspace-wide (see the root Cargo.toml). Test code
// may use it freely; production code opts in per site with a scoped allow.
#![cfg_attr(test, allow(unsafe_code))]
// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod audit;
pub mod boot_words;
pub mod cgroup;
pub mod crash_store;
pub mod decoy;
pub mod in_root;
pub mod link_address;
pub mod loop_device;
pub mod mountinfo;
pub mod noatime;
pub mod nomount;
pub mod proc;
pub mod ram_tree;
pub mod shells;
pub mod tools;
pub mod unit_file;
pub mod unit_name;

// Writing or copying a program a test then runs, shared with the test code of
// the crates above. Test-only; never in a shipped binary.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
