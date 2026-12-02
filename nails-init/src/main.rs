// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `nails-init`, the PID 1 of the kexec entry's RAM disk. Until its steps
//! land it does nothing: it exits with status 2, as it will whenever it is
//! not started as PID 1 of a RAM disk.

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

fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(2)
}
