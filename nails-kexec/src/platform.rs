// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's platform posture, checked on the volume before the entry.
//!
//! - The command line keeps `firmware_attributes_class` and `gsmi` from
//!   loading, so no driver writes firmware settings through the
//!   firmware-attributes class or coreboot's SMI variables in the session.
//!   Drivers that write settings by other means (`dell_laptop`'s SMBIOS
//!   tokens, asus-wmi's older attributes) are not kept out by this. A word on
//!   the command line keeps out only a module: a kernel that builds either
//!   in is refused ([`check_built_in`]).
//! - Services the volume's system starts that reach other machines (sync
//!   and backup clients, remote access, device management and endpoint
//!   agents) are named before the entry and by `status` ([`reaching`]). The
//!   posture masks scheduled jobs, not these; the operator decides. Every
//!   name is looked up inside the volume's root, as the journal's are, and
//!   printed escaped. Only the system's directories are read: a home's
//!   `~/.config/autostart` and `~/.config/systemd/user` and the vendor
//!   units' own wants links are not, and a client whose name holds none of
//!   [`REACHING`]'s words is not named.

use crate::Refusal;
use nails_tripwire::{RULE_DIRS, RULE_WORDS};
use rustix::fd::{BorrowedFd, OwnedFd};
use rustix::fs::{Dir, FileType, OFlags};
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
pub const REACHING: [&str; 25] = [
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
    "dejadup",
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

pub use nails_tripwire::PROFILE_ETC;

/// The `/etc` of the system the volume boots: [`PROFILE_ETC`] on a volume
/// with a NixOS system profile, else `etc`.
pub fn system_etc(root: BorrowedFd<'_>) -> io::Result<&'static str> {
    match open_dir(root, PROFILE_ETC) {
        Ok(_) => Ok(PROFILE_ETC),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok("etc"),
        Err(error) => Err(error),
    }
}

/// The directories whose entries start something, below the system's
/// `/etc` ([`system_etc`]): the system's and the users' `*.wants` links and
/// the desktop's autostart entries; on NixOS also the system profile's
/// packages' autostart entries.
const STARTERS: [&str; 4] = [
    "{etc}/systemd/system",
    "{etc}/systemd/user",
    "{etc}/xdg/autostart",
    "nix/var/nix/profiles/system/sw/etc/xdg/autostart",
];

/// The directory `path` below the volume's root `root`, looked up as if
/// `root` were `/`, so no link on the volume, absolute or not, leads out
/// of it.
fn open_dir(root: BorrowedFd<'_>, path: &str) -> io::Result<OwnedFd> {
    nails_enter::kernel::open_in(root, path, OFlags::RDONLY | OFlags::DIRECTORY)
}

/// The names in the directory `dir`, each with whether it is a directory
/// itself (by its entry, never through a link).
fn entries(dir: &OwnedFd) -> io::Result<Vec<(String, bool)>> {
    let mut found = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            found.push((name, entry.file_type() == FileType::Directory));
        }
    }
    Ok(found)
}

/// The names below the volume's root `root` of what its system starts that
/// matches [`REACHING`], sorted and once each.
pub fn reaching(root: BorrowedFd<'_>) -> io::Result<Vec<String>> {
    let (etc, mut found) = (system_etc(root)?, Vec::new());
    for dir in STARTERS.map(|dir| dir.replace("{etc}", etc)) {
        let dir = dir.as_str();
        let fd = match open_dir(root, dir) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            fd => fd?,
        };
        for (name, is_dir) in entries(&fd)? {
            let mut names = vec![name.clone()];
            if name.ends_with(".wants") && is_dir {
                let wants = open_dir(root, &format!("{dir}/{name}"))?;
                names.extend(entries(&wants)?.into_iter().map(|(wanted, _)| wanted));
            }
            let reaches = |n: &String| REACHING.iter().any(|word| n.to_lowercase().contains(word));
            found.extend(names.into_iter().filter(reaches));
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// The names in the directory `path` below the volume's root, or `None`
/// when it does not exist.
fn names_at(root: BorrowedFd<'_>, path: &str) -> io::Result<Option<Vec<String>>> {
    match open_dir(root, path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        dir => Ok(Some(entries(&dir?)?.into_iter().map(|(name, _)| name).collect())),
    }
}

/// Refuse before the volume closes what the session's posture would stop
/// at after it: a vendor daemon's udev rule in the `/etc/udev/rules.d` of
/// the system that boots ([`system_etc`]), which the posture's masks in `/run` cannot outrank
/// (on NixOS every rule is there), a system with none of the udev rules
/// directories, anything at a path of [`nails_tripwire::overrides`], which on
/// NixOS are looked up below the `/etc` of the system profile too, and a wake
/// alarm at `wakealarm` that cannot be read.
pub fn check_posture(root: BorrowedFd<'_>, wakealarm: &Path) -> Result<(), Refusal> {
    check_posture_at(root, Path::new("/"), wakealarm)
}

/// [`check_posture`] for a volume mounted at `mount`, whose files the text
/// names by their full path: a path of the volume's own system reads like one
/// of the running system's.
pub fn check_posture_at(
    root: BorrowedFd<'_>,
    mount: &Path,
    wakealarm: &Path,
) -> Result<(), Refusal> {
    let refuse = |text: String| Refusal::new("platform", text);
    let unread =
        |what: &str, e: io::Error| refuse(format!("cannot read {what} on the volume: {e}"));
    let etc = system_etc(root).map_err(|e| unread(PROFILE_ETC, e))?;
    let mut found = false;
    for rank in RULE_DIRS {
        let dir =
            rank.strip_prefix("etc/").map_or(rank.to_string(), |rest| format!("{etc}/{rest}"));
        let Some(names) = names_at(root, &dir).map_err(|e| unread(&dir, e))? else { continue };
        found = true;
        let vendor = names.iter().find(|n| RULE_WORDS.iter().any(|w| n.to_lowercase().contains(w)));
        if let Some(name) = vendor.filter(|_| rank.starts_with("etc/")) {
            let (dir, name) = (mount.join(&dir), name.escape_debug());
            return Err(refuse(format!(
                "the volume's system has the udev rule {}/{name} of a daemon that writes \
                 settings the firmware keeps: on NixOS turn that service off in the volume's \
                 configuration (services.tlp.enable = false for TLP, or the nixos-hardware \
                 option that enables it) and run `init` with it again; in a copied system \
                 delete that file on the mounted volume. A rebuild of this system changes \
                 nothing on the volume",
                dir.display()
            )));
        }
    }
    if !found {
        return Err(refuse("the volume's system has no udev rules directory".into()));
    }
    let paths = nails_tripwire::overrides();
    let booted = paths.iter().filter(|_| etc != "etc").filter_map(|path| path.strip_prefix("etc/"));
    let booted: Vec<String> = booted.map(|rest| format!("{etc}/{rest}")).collect();
    // What the configuration holds first: a link of the last boot in the
    // volume's own /etc can lead to the same entry.
    for path in booted.iter().chain(&paths) {
        match nails_enter::kernel::open_in(root, path, OFlags::PATH | OFlags::NOFOLLOW) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(unread(path, error)),
            Ok(_) => {
                let advice = if booted.contains(path) {
                    "Take it out of the volume's configuration and run `init` with it again"
                } else {
                    "Delete it on the mounted volume"
                };
                return Err(refuse(format!(
                    "the volume's system has {}, which would change units the session \
                     relies on. {advice}",
                    mount.join(path).display()
                )));
            }
        }
    }
    match std::fs::read(wakealarm) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(refuse(format!("cannot read {}: {e}", wakealarm.display())))
        }
        Ok(_) | Err(_) => Ok(()),
    }
}

/// The line `status` and `activate` say for `names`, if any.
pub fn about_reaching(names: &[String]) -> Option<String> {
    (!names.is_empty()).then(|| {
        let names: Vec<String> = names.iter().map(|n| n.escape_debug().to_string()).collect();
        format!("these start in the session and may reach other machines: {}", names.join(", "))
    })
}

#[cfg(test)]
#[path = "platform_tests.rs"]
mod tests;
