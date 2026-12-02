// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-fence
//!
//! The kernel interfaces of the kexec entry, shared by the entry on the decoy
//! and by `nails-init`, the PID 1 of the RAM disk the entry boots: the
//! device-mapper, block and bpf calls, the device program, the hidden
//! kernel's command line and the configuration format the two hand over.
//!
//! The crate is an unreleased preview: no release contains it, and nothing
//! here is a claim about what a session keeps off the decoy's disks.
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
