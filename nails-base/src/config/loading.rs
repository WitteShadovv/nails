// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Configuration loading and discovery

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use toml::de::{DeTable, DeValue};

use super::defaults::root_of_program;
use super::effective::LoadedConfig;
use super::types::{Config, DEFAULT_HIDDEN_VOLUME_ROOT};
use crate::error::{NailsError, Result};

// The configuration directory and file names live in the artifact registry, the
// single source of what NAILS writes. Re-exported here so existing callers keep
// using `config::CONFIG_FILE_NAME` without the literal being repeated.
pub use crate::artifacts::{CONFIG_DIR_NAME, CONFIG_FILE_NAME};

/// The configuration file of the program file `program`, its links resolved:
/// `config/nails.toml` beneath [`root_of_program`]. `None` for a path with no
/// parent.
pub fn config_path_of_program(program: &Path) -> Option<PathBuf> {
    root_of_program(program).map(|root| root.join(CONFIG_DIR_NAME).join(CONFIG_FILE_NAME))
}

/// Discover the configuration file path
///
/// Resolution order:
/// 1. `--config <PATH>` (any TOML file; highest priority)
/// 2. `{root}/config/nails.toml`, where `root` is what [`root_of_program`]
///    gives for the running executable after symlinks are resolved: the
///    directory it lies in, or the volume above where `init` puts it
/// 3. `{current_dir}/config/nails.toml`, only when the executable path cannot
///    be determined
///
/// Resolving symlinks first means a `/usr/local/bin/nails` link to
/// `/mnt/hidden-volume/nails` reads `/mnt/hidden-volume/config/nails.toml`:
/// the configuration always travels with the binary on the hidden volume.
/// After `init` the binary is `/mnt/hidden-volume/usr/local/sbin/nails` and the
/// file stays where it was.
///
/// This function only computes the path; it never checks that the file
/// exists. A missing file at the discovered location means "use defaults",
/// while a missing file named by `--config` is an error (see the CLI).
///
/// # Example
///
/// ```rust
/// use nails_base::config::discover_config_path;
/// use std::path::PathBuf;
///
/// // With CLI override
/// let path = discover_config_path(Some(&PathBuf::from("/custom/config.toml")));
/// assert_eq!(path, PathBuf::from("/custom/config.toml"));
///
/// // Binary-relative (most common case)
/// let path = discover_config_path(None);
/// assert!(path.ends_with("config/nails.toml"));
/// ```
pub fn discover_config_path(config_override: Option<&Path>) -> PathBuf {
    if let Some(override_path) = config_override {
        return override_path.to_path_buf();
    }

    let relative = Path::new(CONFIG_DIR_NAME).join(CONFIG_FILE_NAME);

    if let Ok(exe_path) = std::env::current_exe()
        && let Ok(resolved_path) = exe_path.canonicalize()
        && let Some(path) = config_path_of_program(&resolved_path)
    {
        return path;
    }

    tracing::warn!(
        "Failed to determine binary location for config discovery, trying current working directory"
    );

    match std::env::current_dir() {
        Ok(dir) => dir.join(relative),
        Err(e) => {
            tracing::error!(
                "Failed to determine current directory for config discovery: {}. Using fallback ./{}",
                e,
                relative.display()
            );
            Path::new(".").join(relative)
        }
    }
}

/// A strictly parsed config file: the resolved config and the keys the file
/// set explicitly, each top-level key and each key of a table, written
/// `table.key`.
pub(super) struct ParsedFile {
    pub(super) config: Config,
    pub(super) keys: BTreeSet<String>,
    /// The keys it has that nothing reads any more.
    pub(super) retired: Vec<String>,
}

/// Parse `contents` (read from `path`) strictly.
///
/// Unknown keys at any level, wrong types and TOML syntax errors are all
/// rejected with a one-line message that names the file, the line and column,
/// and for a misspelt key the closest valid key. Paths the file leaves unset
/// (`state_file_path`, `log_path`) are derived from `hidden_volume_root`, and
/// then every path is checked by [`Config::validate_paths`]. A key that
/// nothing reads any more is no error, whatever its value: it is left out
/// and named in [`ParsedFile::retired`].
pub(super) fn parse_config_file(path: &Path, contents: &str) -> Result<ParsedFile> {
    let invalid = |e: toml::de::Error| invalid_config(path, contents, &e);
    let mut table = DeTable::parse(contents).map_err(invalid)?;
    let retired = super::retired::take(table.get_mut());
    let mut keys = BTreeSet::new();
    // A table the file holds may set some of its keys and leave the others
    // at their defaults, or be an empty header that an unset left.
    for (name, value) in table.get_ref() {
        let name = name.get_ref();
        keys.insert(name.to_string());
        if let DeValue::Table(inner) = value.get_ref() {
            keys.extend(inner.keys().map(|key| format!("{name}.{}", key.get_ref())));
        }
    }
    let mut config = Config::deserialize(toml::Deserializer::from(table)).map_err(invalid)?;

    if config.hidden_volume_root.as_os_str().is_empty() {
        return Err(NailsError::ConfigError(format!(
            "invalid config {}: hidden_volume_root is empty (remove the key to derive it from the binary location)",
            path.display()
        )));
    }

    if !keys.contains("state_file_path") {
        config.state_file_path = config.hidden_volume_root.join("state.json");
    }
    if !keys.contains("log_path") {
        config.log_path = config.hidden_volume_root.join("logs");
    }
    config.loaded_config_path = Some(path.to_path_buf());
    config.validate_paths()?;

    Ok(ParsedFile {
        config,
        keys,
        retired,
    })
}

fn invalid_config(path: &Path, contents: &str, error: &toml::de::Error) -> NailsError {
    let detail = super::suggest::describe(error.message());
    let message = match error.span() {
        Some(span) => {
            let (line, column) = line_and_column(contents, span.start);
            format!(
                "invalid config {}: line {line}, column {column}: {detail}",
                path.display()
            )
        }
        None => format!("invalid config {}: {detail}", path.display()),
    };
    NailsError::ConfigError(message)
}

/// 1-based line and column of byte `offset` in `text`.
fn line_and_column(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..floor_char_boundary(text, offset)];
    let line = before.matches('\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let column = before[line_start..].chars().count() + 1;
    (line, column)
}

fn floor_char_boundary(text: &str, offset: usize) -> usize {
    let mut offset = offset.min(text.len());
    while !text.is_char_boundary(offset) {
        offset -= 1;
    }
    offset
}

impl Config {
    /// Load configuration from a TOML file, strictly
    ///
    /// # Errors
    ///
    /// - `NailsError::ConfigNotFound` if the file does not exist.
    /// - `NailsError::IoError` if the file cannot be read (permission denied,
    ///   a directory, an I/O error), carrying the error's kind.
    /// - `NailsError::ConfigError` if the file is not valid TOML, contains an
    ///   unknown key at any level, or has a value of the wrong type. The
    ///   message is one line and names the line and column; for a misspelt
    ///   key it suggests the closest valid key.
    /// - `NailsError::UnsafeConfigPath` if a path breaks a rule of
    ///   [`Config::validate_paths`].
    ///
    /// # Example
    ///
    /// ```rust
    /// use nails_base::config::Config;
    ///
    /// # use std::io::Write;
    /// # use tempfile::NamedTempFile;
    /// # let mut file = NamedTempFile::new().unwrap();
    /// # writeln!(file, "hidden_volume_root = \"/mnt/data\"").unwrap();
    /// let config = Config::load(file.path()).expect("Failed to load config");
    /// assert_eq!(config.state_file_path.to_str(), Some("/mnt/data/state.json"));
    /// ```
    pub fn load(path: &Path) -> Result<Self> {
        LoadedConfig::load(path).map(LoadedConfig::into_config)
    }

    /// Load configuration from file, or return defaults if the file doesn't exist
    ///
    /// Any other error (unreadable file, invalid TOML, unknown key) is still
    /// returned.
    pub fn load_or_default(path: &Path) -> Result<Self> {
        LoadedConfig::load_or_default(path).map(LoadedConfig::into_config)
    }

    /// Commented example configuration listing every key
    ///
    /// Every assignment is commented out, so the example is also a valid
    /// (empty) configuration. Printed by `nails config show --example`.
    pub fn example_config() -> String {
        render_template(
            Path::new(DEFAULT_HIDDEN_VOLUME_ROOT),
            "# Example nails configuration (nails.toml).",
        )
    }

    /// Starter configuration written by `nails init`
    ///
    /// Same content as [`Config::example_config`], with example paths under
    /// `hidden_root`. `hidden_volume_root` stays commented out so the root is
    /// derived from the binary location and survives the volume being mounted
    /// somewhere else.
    pub fn init_template(hidden_root: &Path) -> String {
        render_template(
            hidden_root,
            "# nails configuration, generated by `nails init`.",
        )
    }
}

/// Render the commented configuration template with example paths under `root`.
fn render_template(root: &Path, title: &str) -> String {
    let quote = |path: PathBuf| toml::Value::String(path.to_string_lossy().into_owned());
    let root_value = quote(root.to_path_buf());
    let state_value = quote(root.join("state.json"));
    let log_value = quote(root.join("logs"));

    format!(
        r##"{title}
#
# Every key is optional and unknown keys are rejected. Paths must be absolute,
# without `.`, `..` or symlinks. Check this file with `nails config validate`;
# show the effective values with `nails config show`. docs/configuration.md in
# the nails source describes every key and every path rule.

# Root of the hidden volume. Unset: derived from the location of the nails
# binary, which keeps working when the volume is mounted somewhere else.
# hidden_volume_root = {root_value}

# State file and log directory, inside hidden_volume_root. Unset: placed
# directly under it.
# state_file_path = {state_value}
# log_path = {log_value}

# Whether a session of a release before 0.4 kept the disks it did not use
# read-only. `nails verify` reads it to tell that session's udev rule from a
# trace.
# [session_mounts]
# read_only = false

# How the window's Emergency control ends a hidden session. It acts on one
# gesture and asks nothing then, so its ending is chosen here, in advance.
# A hidden session never goes back to the decoy.
#   "poweroff" (default): power off, as `nails emergency`. RAM decays.
#   "reboot": a full reboot. RAM is not cleared.
# An older file that says "return" powers off.
# Where the window cannot reach NAILS in time or read this setting, it powers
# off. `nails emergency` does not read it: it always powers off.
# [window]
# emergency = "poweroff"
"##
    )
}
