// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Nix with NAILS' own settings only, never the decoy's.
//!
//! Nix reads its settings from `$NIX_CONF_DIR/nix.conf` (`/etc/nix` when
//! unset), from every file in `NIX_USER_CONF_FILES` (when unset: `nix/nix.conf`
//! under `XDG_CONFIG_HOME` and under every `XDG_CONFIG_DIRS` entry, which is
//! `/etc/xdg` when unset) and from `NIX_CONFIG`. On a decoy those are the
//! decoy's: a `post-build-hook`, `builders`, `substituters` with a
//! `netrc-file`, `plugin-files` and the like would see, log or upload the
//! hidden system's store paths. `$NIX_CONF_DIR` also holds the default
//! `machines` (remote builders), `netrc` and flake `registry.json`.
//!
//! So every Nix run for the hidden system gets [`ProcessCommand::nix_settings`]:
//! `NIX_CONF_DIR` is a directory on the hidden volume holding only the
//! [`NIX_CONF`] NAILS writes there ([`write`]), and `NIX_USER_CONF_FILES` names
//! that same file, so no other file is read. `NIX_CONFIG` never reaches the
//! child: the runner starts it from a cleared environment.
//!
//! The settings are Nix's defaults but for two: no remote builders, even
//! should the default `machines` file appear, and as many build jobs as cores.

use super::ProcessCommand;
use std::io;
use std::path::{Path, PathBuf};

/// The settings file's name in its directory.
pub const FILE: &str = "nix.conf";

/// The settings NAILS gives Nix for the hidden system.
pub const NIX_CONF: &str = "# Written by NAILS for the hidden system: Nix reads no other settings.\n\
                            builders =\n\
                            max-jobs = auto\n";

/// The settings file in `dir`.
pub fn file(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// Make `dir` and write [`NIX_CONF`] into it, through a new file renamed over
/// the old one, so whatever was there before is replaced whole.
///
/// # Errors
///
/// Any error making the directory or writing the file: the caller must not
/// run Nix then.
pub fn write(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let new = dir.join(format!("{FILE}.new"));
    std::fs::write(&new, NIX_CONF)?;
    std::fs::rename(&new, file(dir))
}

/// The variables that point Nix at the settings in `dir` and nothing else.
pub fn env(dir: &Path) -> [(&'static str, PathBuf); 2] {
    [
        ("NIX_CONF_DIR", dir.to_path_buf()),
        ("NIX_USER_CONF_FILES", file(dir)),
    ]
}

impl ProcessCommand {
    /// Runs Nix with the settings in `dir` only (see the
    /// [module docs](self)); `dir` should hold what [`write`] put there.
    pub fn nix_settings(self, dir: &Path) -> Self {
        env(dir)
            .into_iter()
            .fold(self, |command, (key, value)| command.set_env(key, value))
    }
}

#[cfg(test)]
#[path = "nix_settings_tests.rs"]
mod tests;
