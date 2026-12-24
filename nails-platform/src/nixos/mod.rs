// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! NixOS: the scan of the decoy's own configuration ([`config`]).

pub mod config;

pub use config::{verify_base_config_clean, verify_base_config_clean_placed};
