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
//! The settings are Nix's defaults but for three: no remote builders, even
//! should the default `machines` file appear, no global flake registry (it
//! would be fetched from channels.nixos.org; the `flakes` feature is on so
//! Nix knows that setting, and the hidden builds turn it on anyway), and as
//! many build jobs as cores.
//!
//! A flake-built decoy sets `NIX_PATH=nixpkgs=flake:nixpkgs`. Such an entry
//! needs the `flakes` feature and the decoy's registry, which these settings
//! do not give Nix. [`resolve_nix_path`] turns each `name=flake:<id>` entry
//! into `name=<path>` first, with the path the decoy's own registry
//! ([`DECOY_REGISTRIES`]) pins the id to, as the decoy's Nix would resolve it.
//! An id the registries do not pin to a local path refuses: Nix would fetch
//! it from the network.

use super::ProcessCommand;
use std::io;
use std::path::{Path, PathBuf};

/// The settings file's name in its directory.
pub const FILE: &str = "nix.conf";

/// The settings NAILS gives Nix for the hidden system.
pub const NIX_CONF: &str = "# Written by NAILS for the hidden system: Nix reads no other settings.\n\
                            builders =\n\
                            extra-experimental-features = flakes\n\
                            flake-registry =\n\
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

/// The flake registries the decoy's Nix reads as root, the user registry
/// first, as Nix orders them.
pub const DECOY_REGISTRIES: &[&str] =
    &["/root/.config/nix/registry.json", "/etc/nix/registry.json"];

/// The local path the first of `files` that knows the flake id `id` pins it
/// to. A missing file is skipped; an unreadable one, an entry that names no
/// absolute local path, or no entry at all refuses with the reason.
pub fn registry_path(files: &[&Path], id: &str) -> Result<PathBuf, String> {
    for file in files {
        let text = match nails_sys::decoy::read_text(file) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot read {}: {e}", file.display())),
        };
        let registry: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        let flakes = registry.get("flakes").and_then(|f| f.as_array());
        let entry = flakes.into_iter().flatten().find(|entry| {
            let from = &entry["from"];
            from["type"] == "indirect" && from["id"] == id && from.get("ref").is_none()
        });
        let Some(entry) = entry else { continue };
        let to = &entry["to"];
        return match (to["type"].as_str(), to["path"].as_str()) {
            (Some("path"), Some(path)) if path.starts_with('/') => Ok(PathBuf::from(path)),
            _ => Err(format!(
                "{} pins flake:{id} to no local path, and Nix would fetch it",
                file.display()
            )),
        };
    }
    Err(format!("no flake registry pins flake:{id} to a local path"))
}

/// Split `NIX_PATH` the way Nix does: at `:`, but not inside a `flake:` or
/// `channel:` value or after an `http`/`https` scheme.
fn nix_path_entries(nix_path: &str) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    let mut joining = false;
    for piece in nix_path.split(':') {
        match entries.last_mut() {
            Some(last) if joining => {
                last.push(':');
                last.push_str(piece);
            }
            _ => entries.push(piece.to_string()),
        }
        let value = entries
            .last()
            .map_or("", |e| e.rsplit_once('=').map_or(e.as_str(), |(_, v)| v));
        joining = matches!(value, "flake" | "channel" | "http" | "https");
    }
    entries
}

/// `nix_path` with each `name=flake:<id>` entry replaced by `name=<path>`, the
/// path `lookup` gives for `<id>`. A `flake:` entry without a name, or one
/// whose value is not a plain id, refuses.
pub fn resolve_nix_path(
    nix_path: &str,
    lookup: impl Fn(&str) -> Result<PathBuf, String>,
) -> Result<String, String> {
    let mut resolved = Vec::new();
    for entry in nix_path_entries(nix_path) {
        let (name, value) = entry.split_once('=').unwrap_or(("", entry.as_str()));
        let Some(id) = value.strip_prefix("flake:") else {
            resolved.push(entry);
            continue;
        };
        let plain = !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b));
        if name.is_empty() || !plain {
            return Err(format!(
                "NIX_PATH entry {entry} names a flake NAILS cannot resolve locally; \
                 give it as name=/nix/store/... instead"
            ));
        }
        resolved.push(format!("{name}={}", lookup(id)?.display()));
    }
    Ok(resolved.join(":"))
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
