// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # nails-init
//!
//! The PID 1 of the RAM disk the kexec entry boots. It is an unreleased
//! preview: no release contains it, and nothing here is a claim about what a
//! session keeps off the decoy's disks.
//!
//! `nails-core/tests/core_crate_rules.rs` holds the rules of this crate as
//! tests: it depends on `nails-fence`, `rustix` and `libc` only, defines no
//! cargo feature, has no `unsafe` code (every system call it needs goes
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
