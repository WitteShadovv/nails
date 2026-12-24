// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Core configuration type definitions

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::session_mounts::SessionMountsConfig;
use super::window::WindowConfig;

/// Neutral placeholder hidden volume root path (single source of truth).
///
/// Production code should use the `Config::hidden_volume_root` field, which is
/// auto-derived from the binary location or set in `nails.toml`; this constant
/// is only the last-resort default and the value tests build paths from.
///
/// The value is deliberately neutral: a default that read as "hidden" would end
/// up in the leftover mount-point directory, in generated mount unit names and in
/// journal lines, so it must reveal nothing. `HiddenVolumeCheck` warns when a
/// configured root, mapper name or label hints at hidden storage; the default
/// must never trip that warning.
pub const DEFAULT_HIDDEN_VOLUME_ROOT: &str = "/mnt/data";

/// Get the default hidden volume root path.
pub fn get_default_hidden_volume_root() -> String {
    DEFAULT_HIDDEN_VOLUME_ROOT.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_default_hidden_volume_root_returns_nonempty_string() {
        let root = get_default_hidden_volume_root();
        assert!(!root.is_empty());
    }
}

/// Application configuration
///
/// Loaded from `nails.toml` (see [`Config::load`]). Every key is optional and
/// unknown keys are rejected, so a misspelt key fails loudly instead of being
/// silently replaced by a default. Use `ConfigBuilder` for programmatic
/// construction.
///
/// # Example
///
/// ```rust
/// use nails_base::config::Config;
/// use std::path::PathBuf;
///
/// // Use default for tests
/// let config = Config::default();
///
/// // Or create custom config
/// let config = Config {
///     hidden_volume_root: PathBuf::from("/mnt/data"),
///     state_file_path: PathBuf::from("/mnt/data").join("state.json"),
///     ..Config::default()
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Root of hidden volume
    ///
    /// Derived from the binary location when the config file does not set it.
    /// Priority: config file value > binary-derived > `DEFAULT_HIDDEN_VOLUME_ROOT`
    /// (a neutral placeholder; a real deployment should set or derive a name
    /// that does not hint at hidden storage)
    #[serde(default = "super::defaults::default_hidden_volume_root")]
    pub hidden_volume_root: PathBuf,

    /// Path to state file (on hidden volume)
    ///
    /// Derived as `{hidden_volume_root}/state.json` when the config file does
    /// not set it.
    #[serde(default = "super::defaults::default_state_file_path")]
    pub state_file_path: PathBuf,

    /// Path to log file directory
    ///
    /// Derived as `{hidden_volume_root}/logs` when the config file does not
    /// set it.
    #[serde(default = "super::defaults::default_log_path")]
    pub log_path: PathBuf,

    /// Resolved config file path currently backing this config, if any.
    ///
    /// Runtime-only metadata: this is never read from or written to user config.
    #[serde(skip, default)]
    pub loaded_config_path: Option<PathBuf>,

    /// Whether a session of a release before 0.4 kept the disks it did not
    /// use read-only, which `verify` reads. See [`SessionMountsConfig`].
    #[serde(default)]
    pub session_mounts: SessionMountsConfig,

    /// What the window does in a hidden session: how its Emergency control
    /// ends the session. Only the window reads it: the hot path of `nails
    /// emergency` acts before any configuration is read. See
    /// [`WindowConfig`].
    #[serde(default)]
    pub window: WindowConfig,
}

/// Every top-level key `nails.toml` accepts, in the order they are documented
/// and displayed.
///
/// Kept in sync with the fields of [`Config`] by a unit test.
pub const CONFIG_KEYS: &[&str] = &[
    "hidden_volume_root",
    "state_file_path",
    "log_path",
    "session_mounts",
    "window",
];
