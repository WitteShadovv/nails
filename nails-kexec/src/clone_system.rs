// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The clone's facts of the copied system: its password hash method, the
//! time of its `/usr`, and the marks of an image-based system it refuses.

use super::refused;
use crate::Refusal;
use std::io;
use std::path::Path;

/// The hash methods taken from the copy's `login.defs`.
const METHODS: [&str; 3] = ["YESCRYPT", "SHA512", "SHA256"];

/// The `ENCRYPT_METHOD` of the copy's `login.defs` `text`: one of
/// [`METHODS`], or what is wrong. Without the line shadow-utils falls back
/// to DES, so a missing line refuses like a weak method or a repeat.
pub fn encrypt_method(text: &str) -> Result<&'static str, String> {
    let mut found = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("ENCRYPT_METHOD") {
            continue;
        }
        let value = words.next().unwrap_or_default();
        let Some(method) = METHODS.iter().find(|m| **m == value) else {
            return Err(format!("ENCRYPT_METHOD {value} is not one of {}", METHODS.join(", ")));
        };
        if words.next().is_some() || found.replace(*method).is_some() {
            return Err("ENCRYPT_METHOD is not one plain line".into());
        }
    }
    found.ok_or_else(|| "no ENCRYPT_METHOD line".into())
}

/// Give the copy's `usr` (`to`) the modification time of this system's
/// (`from`), which the copy's writes changed. systemd compares it with the
/// `.updated` stamps of `/etc` and `/var`: a newer `/usr` runs the update
/// units (hwdb, journal catalog, ldconfig) at the copy's first start, which
/// this system had already run.
pub fn same_usr_time(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, UTIME_OMIT};
    let stat = rustix::fs::lstat(from)?;
    let times = Timestamps {
        last_access: Timespec { tv_sec: 0, tv_nsec: UTIME_OMIT },
        last_modification: Timespec { tv_sec: stat.st_mtime, tv_nsec: stat.st_mtime_nsec as _ },
    };
    rustix::fs::utimensat(CWD, to, &times, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(())
}

/// The marks of an image-based system (ostree: Silverblue, Kinoite, CoreOS,
/// bootc images), whose `/home`, `/root`, `/opt` and `/srv` are links into
/// `/var`: a copy of it would be partial, so the clone refuses it, as NAILS
/// refuses those systems elsewhere (docs/decoy-requirements.md).
pub const IMAGE_BASED: [&str; 2] = ["run/ostree-booted", "sysroot/ostree"];

/// Why an image-based system is refused.
const OSTREE: &str = "an image-based (ostree) system, which the clone does not copy";

/// Refuse the clone of an image-based system at `root` ([`IMAGE_BASED`]);
/// a mark that cannot be looked at refuses too.
pub fn image_based(root: &Path) -> Result<(), Refusal> {
    for mark in IMAGE_BASED {
        let why = format!("/{mark}: {OSTREE}");
        match nails_teardown::nomount::file_type(&root.join(mark), false) {
            Ok(None) => {}
            Ok(Some(_)) => return Err(Refusal::new("clone-image-based", why)),
            Err(e) => return Err(refused("clone-image-based")(e)),
        }
    }
    Ok(())
}
