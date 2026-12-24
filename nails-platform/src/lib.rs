// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # NAILS platform library
//!
//! Everything host-specific: detection of the running distribution, the
//! `Platform` backends (NixOS, FHS, refused hosts) and the check that a
//! NixOS decoy's own configuration names nothing hidden.
//!
//! It builds on `nails-base` only, so the session, the verification and the
//! orchestration in `nails-core` all consult one platform seam. The
//! dependency direction is pinned by `nails-core/tests/crate_graph.rs`.

// Unsafe code is denied workspace-wide (see the root Cargo.toml). Test code
// may use it freely; production code opts in per site with a scoped allow.
#![cfg_attr(test, allow(unsafe_code))]

// This crate's unit tests never reach the host, like the base crate's own.
nails_base::unit_test_mode!();

// The foundation modules the code below reaches through `crate::` paths.
use nails_base::{Filesystem, NailsError, Result};
#[cfg(test)]
use nails_base::{RealFilesystem, kernel_fixtures};
use nails_base::{artifacts, constants, error, filesystem, hidden_root, process};

// Platform seam: host detection and per-platform behaviour (NixOS / FHS / refused).
pub mod platform;

// The scan of a NixOS decoy's own configuration.
pub mod nixos;

// The pre-flight check over that scan.
pub mod preflight;

pub use nixos::{verify_base_config_clean, verify_base_config_clean_placed};
pub use platform::{
    HostProfile, Platform, PlatformKind, SelinuxMode, SelinuxStatus, Selinuxfs, detect,
    detect_platform, platform_for,
};
pub use preflight::SuspiciousNailsReferenceCheck;

#[cfg(test)]
mod tests {
    #[test]
    fn unit_tests_never_reach_the_host() {
        // `unit_test_mode!` marks this binary before the first test, so the
        // base crate's host switches answer as they do in its own unit tests.
        assert!(nails_base::runtime_safety::in_unit_tests());
        assert!(nails_base::runtime_safety::should_skip_host_interaction());
    }
}
