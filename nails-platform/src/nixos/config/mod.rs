// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the decoy's own NixOS configuration is clean.
//!
//! The base `/etc/nixos` must hold no trace of the hidden environment: it
//! has to read as any other installation's. The scan of it finds each line
//! that names the hidden volume, its devices or NAILS.

mod verify;

pub use verify::{
    BaseConfigReference, BaseConfigScan, PLACED_DEVICE_REMEDY, ReferenceKind,
    verify_base_config_clean, verify_base_config_clean_placed,
};
