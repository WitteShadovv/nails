// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pre-flight check implementations
//!
//! This module contains all concrete pre-flight check implementations.
//! Each check validates a specific aspect of the system before activation.

pub mod backend_detect;
pub mod backend_entries;
pub mod binary_location;
pub mod decoy_posture;
pub mod dma_protection;
pub mod hidden_volume;
pub mod incremental_history_flush;
pub mod journald_storage;
pub mod kernel_cmdline;
pub mod locate_database;
pub mod systemd_conf;
pub mod upgrade_run;

// An unmounted automount point on a mock decoy, for the checks' tests.
#[cfg(test)]
pub(crate) mod automount_fixture;
// No check of the registry looks up a path behind one.
#[cfg(test)]
mod automount_registry_tests;

// Re-exports for convenient access
pub use backend_detect::BackendDetectCheck;
pub use backend_detect::BackendPartitionTypeCheck;
pub use backend_detect::OuterVolumeCheck;
pub use backend_entries::BackendEntriesCheck;
pub use binary_location::BinaryLocationCheck;
pub use decoy_posture::{DecoyPersistenceCheck, InstallAtShutdown, PersistenceFinding};
pub use decoy_posture::{SudoRecords, Who, sudo_records};
pub use dma_protection::DmaProtectionCheck;
pub use hidden_volume::HiddenVolumeCheck;
pub use incremental_history_flush::{IncrementalHistoryFlushCheck, InspectedShell, ShellOrigin};
pub use journald_storage::{JournaldStorage, parse_journald_storage};
pub use kernel_cmdline::BoolSpellings;
pub use locate_database::LocateDatabaseCheck;
pub use upgrade_run::UpgradeRunCheck;

// The NixOS configuration layer's checks live with the layer.
pub use nails_platform::preflight::SuspiciousNailsReferenceCheck;

// The residue catalog's check lives with the catalog.
pub use nails_forensics::preflight::ResidueCatalogCheck;
