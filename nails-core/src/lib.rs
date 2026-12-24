// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # NAILS Core Library
//!
//! The pre-flight checks the kexec entry keeps (`nails_kexec::checks`), the
//! engine facade the CLI's own commands use (the configuration and
//! `verify`), and the re-exports of the library crates below it, so a front
//! end talks to one library:
//!
//! - `nails-base`: errors, the filesystem and process seams, configuration,
//!   state, the artifact registry, output, the pre-flight framework;
//! - `nails-platform`: host detection, the platform backends;
//! - `nails-forensics`: verification and the residue catalog.
//!
//! The dependency direction is pinned by `tests/crate_graph.rs`.
//!
//! The core library is designed to be reusable by different interfaces:
//! - CLI (nails-cli)
//! - GUI (future: nails-gui)
//! - Daemon (future: nails-daemon)
//!
//! # Architecture
//!
//! The core library follows a strict separation of concerns:
//! - No CLI-specific code
//! - No direct user interaction
//! - Pure business logic with clear error handling
//! - Well-defined traits for extensibility

// Unsafe code is denied workspace-wide (see the root Cargo.toml). Test code
// may use it freely; production code opts in per site with a scoped allow.
#![cfg_attr(test, allow(unsafe_code))]
// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

// This crate's unit tests never reach the host, like the base crate's own.
nails_base::unit_test_mode!();

// The foundation: errors, the filesystem and process seams, configuration,
// state, the artifact registry, logging, output and the pre-flight framework.
// Re-exported so `nails_core::<module>` paths keep working for the CLI.
pub(crate) use nails_base::runtime_safety;
pub use nails_base::{
    artifacts, blockdev, cancel, catalog, constants, crypttab, error, filesystem, fstab,
    hidden_root, naming, next_step, notification, output, own_program, packages, process, reporter,
    runtime_env, state, target_user, time, timing, verbosity,
};

// Configuration module: the base crate's, plus the manager-building test
// fixture that needs the whole stack.
pub use nails_base::config;

pub use nails_sys::nomount;

// Verification, the forensic readers and the residue catalog.
pub use nails_forensics::{forensic, residue_catalog, verify};

// The engine facade the CLI's own commands use.
pub mod app;

// Pre-flight validation system: the framework from nails-base and the checks.
pub mod preflight;

// Host detection and the platform backends.
pub use nails_platform::{nixos, platform};

// Real-kernel test support and the captured kernel fixtures. Test-only.
#[cfg(any(test, feature = "test-support"))]
pub use nails_base::{kernel_fixtures, test_path, test_support};

// Property-based parser tests (`just fuzz` runs them with many more cases).
#[cfg(test)]
mod fuzz;

pub use config::{CliOverrides, Config, ConfigBuilder, LoadedConfig, ValueSource};
pub use error::{IoResultExt, NailsError, Result};
pub use filesystem::{Filesystem, RealFilesystem};
#[cfg(any(test, feature = "test-support"))]
pub use filesystem::{MockFilesystem, PathKind};
pub use hidden_root::{AttachState, HiddenRoot, ensure_state_dir_attached};
pub use output::{Mark, Stream, Style, Tone, format_error, format_info, format_warn, info, warn};
pub use platform::{HostProfile, Platform, PlatformKind, detect, detect_platform};
pub use preflight::{CheckResult, HiddenVolumeCheck, PreFlightCheck, PreFlightRegistry, SwapCheck};
pub use runtime_env::RuntimeEnv;
pub use state::{StateFile, SystemState};
pub use target_user::TargetUser;
pub use verbosity::Verbosity;
pub use verify::{
    ExaminerFinding, ExaminerGroup, ExaminerOptions, ExaminerReport, Finding, ScanDepth, Severity,
    StateFileStatus, Verifier, VerifyResult, VerifyStatus,
};

#[cfg(test)]
mod tests {
    #[test]
    fn test_library_compiles() {
        // Smoke test to verify core library compiles
        // Test body removed - compilation success is sufficient
    }

    #[test]
    fn unit_tests_never_reach_the_host() {
        // `unit_test_mode!` marks this binary before the first test, so the
        // base crate's host switches answer as they do in its own unit tests.
        assert!(crate::runtime_safety::in_unit_tests());
        assert!(crate::runtime_safety::should_skip_host_interaction());
    }

    #[test]
    fn test_workspace_version_exists() {
        // Verify workspace version is accessible
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(version, "0.4.0-rc.1");
    }
}
