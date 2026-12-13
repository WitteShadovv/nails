// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-teardown
//!
//! The whole-root session's mechanics that must run without the rest of the
//! tool: the session plan in RAM, the next root, the transition step systemd
//! runs on each soft-reboot, the return scrub of `/run`, and the emergency
//! path that leaves the hidden root (see [`whole_root`]).
//!
//! The crate depends on `rustix`, `libc` and `serde` only. It has no
//! configuration, no state file, no logging and no process runner, so the CLI
//! can run the emergency path and the transition before it initialises any of
//! those, and a review of the panic path is a review of this crate.

// Unsafe code is denied workspace-wide (see the root Cargo.toml). Test code
// may use it freely; production code opts in per site with a scoped allow.
#![cfg_attr(test, allow(unsafe_code))]
// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod cgroup;
pub mod crash_store;
pub mod loop_device;
pub mod mountinfo;
pub mod netlink;
pub mod noatime;
pub mod nomount;
pub mod proc;
pub mod shells;
pub mod whole_root;

// Writing or copying a program a test then runs, shared with the test code of
// the crates above. Test-only; never in a shipped binary.
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
