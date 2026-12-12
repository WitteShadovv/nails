// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's platform posture, checked on the volume before the entry.
//!
//! - The command line keeps `firmware_attributes_class` and `gsmi` from
//!   loading, so no driver can change firmware settings (BIOS settings over
//!   WMI, coreboot's SMI variables) in the session. A word on the command
//!   line keeps out only a module: a kernel that builds either in is refused
//!   ([`check_built_in`]).
//! - Services the volume's system starts that reach other machines (sync
//!   and backup clients, remote access, device management and endpoint
//!   agents) are named before the entry and by `status` ([`reaching`]). The
//!   posture masks scheduled jobs, not these; the operator decides.

use crate::Refusal;
use std::io;
use std::path::Path;

/// The modules the command line keeps out, which the entered kernel must
/// not build in.
pub const KEPT_OUT: [&str; 2] = ["firmware_attributes_class", "gsmi"];

/// The modules of [`KEPT_OUT`] that `modules_builtin`, the text of a
/// kernel's `modules.builtin`, lists. Names compare with `-` as `_`.
pub fn built_in(modules_builtin: &str) -> Vec<&'static str> {
    let names: Vec<String> = modules_builtin
        .lines()
        .filter_map(|line| line.trim().rsplit('/').next())
        .map(|file| file.trim_end_matches(".ko").replace('-', "_"))
        .collect();
    KEPT_OUT.into_iter().filter(|kept| names.iter().any(|name| name == kept)).collect()
}

/// Refuse a kernel that builds in a module of [`KEPT_OUT`], or whose
/// `modules.builtin` is missing (`None`): then nothing tells.
pub fn check_built_in(modules_builtin: Option<&str>) -> Result<(), Refusal> {
    let text = modules_builtin.ok_or_else(|| {
        Refusal::new(
            "platform",
            "the kernel lists no modules.builtin, so its built-in drivers are unknown",
        )
    })?;
    match built_in(text).as_slice() {
        [] => Ok(()),
        names => Err(Refusal::new(
            "platform",
            format!(
                "the kernel builds in {}, which change firmware settings; use a kernel that builds them as modules",
                names.join(" and ")
            ),
        )),
    }
}

/// Words in a unit's or an autostart entry's name that mark a client that
/// reaches other machines.
pub const REACHING: [&str; 24] = [
    "syncthing",
    "nextcloud",
    "owncloud",
    "dropbox",
    "onedrive",
    "insync",
    "megasync",
    "rclone",
    "restic",
    "borg",
    "duplicati",
    "duplicity",
    "deja-dup",
    "backintime",
    "falcon",
    "sentinel",
    "intune",
    "mdatp",
    "jamf",
    "osquery",
    "wazuh",
    "teamviewer",
    "anydesk",
    "tailscale",
];

/// The directories whose entries start something: the system's and the
/// users' `*.wants` links and the desktop's autostart entries.
const STARTERS: [&str; 3] = ["etc/systemd/system", "etc/systemd/user", "etc/xdg/autostart"];

/// The names under `root` (the volume's root) of what the system starts
/// that matches [`REACHING`], sorted and once each.
pub fn reaching(root: &Path) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    for dir in STARTERS {
        let dir = root.join(dir);
        let entries = match std::fs::read_dir(&dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let mut names = vec![name.clone()];
            if name.ends_with(".wants") && entry.file_type()?.is_dir() {
                for wanted in std::fs::read_dir(entry.path())? {
                    names.push(wanted?.file_name().to_string_lossy().into_owned());
                }
            }
            let lower = names.iter().map(|n| n.to_lowercase());
            found.extend(lower.filter(|n| REACHING.iter().any(|word| n.contains(word))));
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// The line `status` and `activate` say for `names`, if any.
pub fn about_reaching(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| {
        format!("these start in the session and may reach other machines: {}", names.join(", "))
    })
}

#[cfg(test)]
#[path = "platform_tests.rs"]
mod tests;
