// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `[session_mounts]` configuration: disks beside the session's own.
//!
//! The releases before 0.4 could make every disk the hidden session did not
//! use read-only for the session. `nails verify` still reads whether they
//! did, to tell that session's udev rule from a trace, where the session left
//! no plan that says so.

use serde::{Deserialize, Serialize};

/// `[session_mounts]` configuration table.
///
/// Every key is optional and unknown keys are rejected, like the other tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionMountsConfig {
    /// Whether every disk the hidden session did not use was read-only at the
    /// block layer. Defaults to `false`.
    #[serde(default)]
    pub read_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_table_fills_the_default_and_unknown_keys_are_refused() {
        let config: SessionMountsConfig = toml::from_str("").unwrap();
        assert_eq!(config, SessionMountsConfig::default());
        assert!(!config.read_only);
        let config: SessionMountsConfig = toml::from_str("read_only = true\n").unwrap();
        assert!(config.read_only);
        assert!(toml::from_str::<SessionMountsConfig>("readonly = true\n").is_err());
    }
}
