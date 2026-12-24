// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared configuration resolution for the facade.
//!
//! One place turns the optional `--config` path into a [`LoadedConfig`], so no
//! operation and no front end can disagree on where the configuration came from
//! or treat a broken file as if it were the built-in defaults.

use std::path::{Path, PathBuf};

use crate::{LoadedConfig, NailsError};

/// Resolve and load the configuration strictly.
///
/// * `config_override` is `Some` (`--config`): the file must exist.
/// * `config_override` is `None`: the binary-relative file is optional and
///   built-in defaults apply when it is missing.
///
/// Either way an unreadable or invalid file is an error. `loaded_config_path`
/// is set to the consulted path so cleanup preserves it.
pub fn resolve_config(config_override: Option<&Path>) -> Result<LoadedConfig, NailsError> {
    let path = crate::config::discover_config_path(config_override);
    let mut loaded = if config_override.is_some() {
        LoadedConfig::load(&path)?
    } else {
        LoadedConfig::load_or_default(&path)?
    };
    loaded.config.loaded_config_path = Some(path);
    Ok(loaded)
}

/// One-line description of a configuration load failure.
pub fn config_error_line(error: &NailsError) -> String {
    match error {
        NailsError::ConfigNotFound { path } => format!(
            "config file not found: {} (`{}` prints one to start from, or pass --config)",
            path.display(),
            crate::next_step::sudo_line(crate::next_step::NextStep::ConfigExample)
        ),
        NailsError::ConfigError(message) => message.clone(),
        NailsError::IoError { path, source } => {
            format!("cannot read config {}: {source}", path.display())
        }
        other => other.to_string(),
    }
}

/// Resolve the configuration, or fall back to the built-in defaults derived from
/// the binary location.
///
/// For a command that must never refuse: on any problem this logs a single
/// warning and continues with built-in defaults, whose hidden volume root is
/// derived from the binary location.
pub fn load_config_or_defaults(config_override: Option<&Path>) -> LoadedConfig {
    resolve_config(config_override).unwrap_or_else(|error| {
        let path: PathBuf = crate::config::discover_config_path(config_override);
        tracing::warn!(
            "{}; continuing with defaults derived from the binary location",
            config_error_line(&error)
        );
        let mut loaded = LoadedConfig::defaults(&path);
        loaded.config.loaded_config_path = Some(path);
        loaded
    })
}

#[cfg(test)]
mod tests {
    use super::config_error_line;
    use crate::NailsError;

    #[test]
    fn an_unreadable_config_names_the_file() {
        let error = NailsError::io(
            "/mnt/data/config/nails.toml",
            std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        );
        assert!(
            config_error_line(&error)
                .starts_with("cannot read config /mnt/data/config/nails.toml: "),
            "{}",
            config_error_line(&error)
        );
    }
}
