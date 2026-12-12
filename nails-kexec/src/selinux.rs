// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The SELinux labels of a system copied onto the volume.
//!
//! A copy keeps the labels its files had where they came from, and files
//! made on the volume have none. The system's own policy labels them before
//! its first start: `setfiles -F -r <root> <spec> <root>`, run from the
//! running system, with the file contexts of the policy the copy's
//! `etc/selinux/config` names. `setfiles` stays on the volume's file system
//! and leaves mounts below the root alone.
//!
//! The rule is a fact of the copy, and it fails closed:
//! - no `etc/selinux` in the copy: no SELinux, nothing to label;
//! - `SELINUX=disabled`: nothing to label;
//! - `enforcing` or `permissive`: label with the policy's file contexts,
//!   which must be a regular file;
//! - anything else refuses: a directory without its `config`, a `config`
//!   that is no regular file or cannot be read, a mode or a policy name it
//!   does not know, a key given twice.
//!
//! As libselinux does, a missing `SELINUXTYPE` means `targeted`, and the
//! values are read without regard to case.

use crate::Refusal;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

/// What the copy's configuration asks for at its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Enforcing,
    Permissive,
    Disabled,
}

/// The copy's SELinux configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub policy: String,
}

/// The policy libselinux uses when the configuration names none.
pub const DEFAULT_POLICY: &str = "targeted";

/// The configuration `text` of `etc/selinux/config`, or what is wrong.
pub fn parse(text: &str) -> Result<Config, String> {
    let mut mode = None;
    let mut policy = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("a line without a value: {line:?}"));
        };
        let value = value.trim();
        match key.trim() {
            "SELINUX" => {
                let read = match value.to_ascii_lowercase().as_str() {
                    "enforcing" => Mode::Enforcing,
                    "permissive" => Mode::Permissive,
                    "disabled" => Mode::Disabled,
                    _ => return Err(format!("an unknown mode {value:?}")),
                };
                if mode.replace(read).is_some() {
                    return Err("SELINUX given twice".into());
                }
            }
            "SELINUXTYPE" => {
                if !is_name(value) {
                    return Err(format!("a policy name it does not take: {value:?}"));
                }
                if policy.replace(value.to_string()).is_some() {
                    return Err("SELINUXTYPE given twice".into());
                }
            }
            _ => {}
        }
    }
    let mode = mode.ok_or("no SELINUX line")?;
    Ok(Config { mode, policy: policy.unwrap_or_else(|| DEFAULT_POLICY.into()) })
}

/// A policy name that is one plain path component.
fn is_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    !name.is_empty() && name != "." && name != ".." && name.chars().all(plain)
}

/// The file contexts of `policy`, relative to the copy's root.
pub fn spec_path(policy: &str) -> PathBuf {
    Path::new("etc/selinux").join(policy).join("contexts/files/file_contexts")
}

/// The arguments of `setfiles` that label the copy at `root` with `spec`.
pub fn setfiles_args(root: &Path, spec: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-F".into(), "-r".into()];
    args.extend([root.into(), spec.into(), root.into()]);
    args
}

fn refused(text: String) -> Refusal {
    Refusal::new("selinux", text)
}

/// Whether `path` is a regular file; `Ok(None)` when it does not exist.
fn regular(path: &Path) -> Result<Option<()>, Refusal> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(Some(())),
        Ok(_) => Err(refused(format!("{} is no regular file", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(refused(format!("cannot read {}: {e}", path.display()))),
    }
}

/// The file contexts to label the copy at `root` with, or `None` when the
/// copy has no SELinux or turns it off.
pub fn relabel_spec(root: &Path) -> Result<Option<PathBuf>, Refusal> {
    let dir = root.join("etc/selinux");
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Err(refused(format!("{} is no directory", dir.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refused(format!("cannot read {}: {e}", dir.display()))),
    }
    let file = dir.join("config");
    if regular(&file)?.is_none() {
        return Err(refused(format!("{} is missing", file.display())));
    }
    let text = std::fs::read_to_string(&file)
        .map_err(|e| refused(format!("cannot read {}: {e}", file.display())))?;
    let config = parse(&text).map_err(|why| refused(format!("{}: {why}", file.display())))?;
    if config.mode == Mode::Disabled {
        return Ok(None);
    }
    let spec = root.join(spec_path(&config.policy));
    match regular(&spec)? {
        Some(()) => Ok(Some(spec)),
        None => Err(refused(format!("{} is missing", spec.display()))),
    }
}

#[cfg(test)]
#[path = "selinux_tests.rs"]
mod tests;
