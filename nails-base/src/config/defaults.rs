// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Default value functions and derivation logic

use std::path::{Path, PathBuf};

use super::types::{Config, DEFAULT_HIDDEN_VOLUME_ROOT, get_default_hidden_volume_root};

/// Where `init` puts the program on the volume, for a NixOS system and for a
/// copy alike; `<volume>/nails` is then a link to `nails` in it.
const INSTALLED_DIR: &str = "usr/local/sbin";

/// The volume's root for the program file `program`, its links resolved: the
/// directory [`INSTALLED_DIR`] lies in, or else the program's own directory.
/// A program installed on the running system itself (in a session, or on a
/// decoy) has no volume above it but `/`, which is no volume's root to name, so
/// its own directory is given there too. `None` for a path with no parent.
///
/// The one rule for where a program's volume is, for the readers of the
/// settings and for the command that changes them.
pub fn root_of_program(program: &Path) -> Option<&Path> {
    let parent = program.parent()?;
    let above = parent
        .ancestors()
        .nth(Path::new(INSTALLED_DIR).components().count());
    let volume = above.filter(|above| parent.ends_with(INSTALLED_DIR) && above.parent().is_some());
    Some(volume.unwrap_or(parent))
}

/// Derive hidden volume root from binary location
///
/// Automatically determines the hidden volume root from where the nails binary
/// lies (after symlink resolution). This enables zero-config operation where
/// users can simply place the binary on the hidden volume and everything "just
/// works" without explicit configuration.
///
/// # Returns
///
/// What [`root_of_program`] gives for the resolved binary.
/// Falls back to `DEFAULT_HIDDEN_VOLUME_ROOT` if binary path cannot be determined.
///
/// # Algorithm
///
/// 1. Call `std::env::current_exe()` to get binary path
/// 2. Call `.canonicalize()` to resolve all symlinks
/// 3. Take the volume above the place `init` gives the program, or else the
///    parent directory ([`root_of_program`])
/// 4. Return it, or fallback to `DEFAULT_HIDDEN_VOLUME_ROOT` on any error
///
/// # Logging
///
/// - DEBUG: Logs detected binary path and canonical path
/// - INFO: Logs successfully derived path when successful
/// - WARN: Logs fallback when `current_exe()` fails
/// - WARN: Logs fallback when `canonicalize()` fails (uses original path)
/// - WARN: Logs fallback when `parent()` returns None (binary at root)
///
/// # Example
///
/// Binary at `/mnt/hidden-volume/nails` → returns `/mnt/hidden-volume`
/// Binary at `/mnt/data/usr/local/sbin/nails`, where `/mnt/data/nails` leads
/// after `init` → returns `/mnt/data`
/// Binary at `/custom/nails` → returns `/custom`
/// Symlink at `/usr/local/bin/nails` → `/mnt/hidden-volume/nails` → returns `/mnt/hidden-volume`
///
/// # Errors
///
/// Does not return `Result`. All errors handled internally with fallback.
/// This design ensures config loading never fails due to binary path resolution.
///
/// # Priority Order
///
/// This function provides the middle-priority default:
/// 1. Config file value (explicit user intent - highest priority)
/// 2. **Binary-derived default (smart inference - this function)**
/// 3. `DEFAULT_HIDDEN_VOLUME_ROOT` constant (hardcoded fallback - lowest priority)
pub fn derive_hidden_volume_root() -> PathBuf {
    match crate::own_program::path() {
        Ok(exe_path) => {
            tracing::debug!("Binary path detected: {}", exe_path.display());

            // Resolve symlinks
            let canonical_path = exe_path.canonicalize().unwrap_or_else(|e| {
                tracing::warn!(
                    "Failed to canonicalize binary path {:?}: {}. Using original path.",
                    exe_path,
                    e
                );
                exe_path.clone()
            });

            tracing::debug!("Canonical binary path: {}", canonical_path.display());

            match root_of_program(&canonical_path) {
                Some(root) => {
                    // Writes are guarded at runtime by the hidden-volume attach
                    // check, so no other path is judged by its looks: an operator
                    // who installs the binary under an unusual path (including one
                    // that merely looks like a build directory) still gets a
                    // usable default.
                    let parent_path = root.to_path_buf();
                    tracing::debug!(
                        "Derived hidden volume root from binary location: {}",
                        parent_path.display()
                    );
                    parent_path
                }
                None => {
                    let fallback = get_default_hidden_volume_root();
                    tracing::warn!(
                        "Binary at root directory (no parent): {}. Falling back to {}",
                        canonical_path.display(),
                        fallback
                    );
                    PathBuf::from(fallback)
                }
            }
        }
        Err(e) => {
            let fallback = get_default_hidden_volume_root();
            tracing::warn!(
                "Failed to determine binary location: {}. Falling back to {}",
                e,
                fallback
            );
            PathBuf::from(fallback)
        }
    }
}

// Serde default functions
pub(super) fn default_hidden_volume_root() -> PathBuf {
    derive_hidden_volume_root()
}

pub(super) fn default_state_file_path() -> PathBuf {
    // Replaced by `{hidden_volume_root}/state.json` when a config file omits it
    PathBuf::from(DEFAULT_HIDDEN_VOLUME_ROOT).join("state.json")
}

pub(super) fn default_log_path() -> PathBuf {
    // Replaced by `{hidden_volume_root}/logs` when a config file omits it
    PathBuf::from(DEFAULT_HIDDEN_VOLUME_ROOT).join("logs")
}

impl Default for Config {
    /// Create default configuration with sensible test defaults
    ///
    /// Uses binary-derived hidden volume root for zero-config operation.
    fn default() -> Self {
        // Derive the hidden volume root from the binary location
        let hidden_root = derive_hidden_volume_root();

        Self {
            hidden_volume_root: hidden_root.clone(),
            state_file_path: hidden_root.join("state.json"),
            log_path: hidden_root.join("logs"), // Derived from hidden_volume_root
            loaded_config_path: None,
            session_mounts: super::session_mounts::SessionMountsConfig::default(),
            window: super::window::WindowConfig::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The volume is found from both places the program has on it: the top,
    /// before `init`, and where `init` puts it. Nothing else is taken apart.
    #[test]
    fn the_root_is_the_volume_before_and_after_init() {
        for (program, root) in [
            ("/mnt/data/nails", "/mnt/data"),
            ("/mnt/data/usr/local/sbin/nails", "/mnt/data"),
            (
                "/run/media/op/my disk/usr/local/sbin/nails",
                "/run/media/op/my disk",
            ),
            ("/usr/local/sbin/nails", "/usr/local/sbin"),
            ("/usr/local/bin/nails", "/usr/local/bin"),
            ("/mnt/data/local/sbin/nails", "/mnt/data/local/sbin"),
            (
                "/mnt/data/xusr/local/sbin/nails",
                "/mnt/data/xusr/local/sbin",
            ),
            ("/nails", "/"),
        ] {
            assert_eq!(
                root_of_program(Path::new(program)),
                Some(Path::new(root)),
                "{program}"
            );
        }
        assert_eq!(root_of_program(Path::new("/")), None);
    }
}
