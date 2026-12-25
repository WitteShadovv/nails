// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! In a session: lay a checked release ready on the volume, with a copy of the
//! programs it replaces. Nothing that is in place changes, and a volume
//! without the space says so here. The rename to [`READY`] is the one point
//! from which the next start takes the new version.

use super::place::{Step, clean, set_aside};
use super::{DIR, GONE, INIT, NEW, OLD, PLACING, PREVIOUS, READY, Version, WINDOW, kept};
use crate::Refusal;
use crate::init_nixos::PROGRAM;
use crate::volume_files::{Lock, Top};
use rustix::fd::{AsFd, AsRawFd};
use std::fs::File;
use std::io::{self, Seek};
use std::process::{Command, Stdio};

/// The end of the name of an archive's one folder.
const TARGET: &str = "x86_64-unknown-linux-musl";

/// The one folder of the archive of `version`, which is also the archive's
/// name without its ending.
pub(super) fn folder(version: Version) -> String {
    format!("{PROGRAM}-{version}-{TARGET}")
}

fn failed(e: io::Error) -> Refusal {
    Refusal::new("update-write", format!("cannot lay the update ready on the volume: {e}"))
}

/// Lay `version`, whose checked archive is `archive`, ready on `volume`, where
/// `own` is in place. It takes the place of a version that waits there.
pub fn stage(volume: &Top, archive: &File, version: Version, own: Version) -> Result<(), Refusal> {
    let _lock = lock(volume)?;
    let updates = volume.dir_with_mode(DIR, 0o700).and_then(|dir| Top::of(dir.as_fd()));
    let updates = updates.map_err(failed)?;
    let window = volume.has(WINDOW).map_err(failed)?;
    let fill = |new: &Top| unpack(archive, version, window, new);
    let laid = lay(volume, &updates, (version, own), &fill, &mut || volume.sync());
    if laid.is_err() {
        // Left where even this fails: the next update starts with it.
        drop(updates.remove_tree(NEW));
    }
    laid.map_err(failed)
}

/// Take the volume for this run alone, as `init` does.
pub(super) fn lock(volume: &Top) -> Result<Lock, Refusal> {
    let lock = volume.lock().map_err(|e| {
        Refusal::new("update-busy", format!("cannot take the volume for this run alone: {e}"))
    })?;
    lock.ok_or_else(|| Refusal::new("update-busy", "another run is at work on this volume"))
}

/// [`stage`] with the archive's files from `fill`.
pub(super) fn lay(
    volume: &Top,
    updates: &Top,
    (version, own): (Version, Version),
    fill: &dyn Fn(&Top) -> io::Result<()>,
    done: Step<'_>,
) -> io::Result<()> {
    if updates.has(PLACING)? {
        let text = "the last one is not finished yet, which the next `check` or `activate` does";
        return Err(io::Error::other(text));
    }
    for left in [GONE, NEW] {
        updates.remove_tree(left)?;
    }
    let new = Top::of(updates.dir_with_mode(NEW, 0o700)?.as_fd())?;
    fill(&new)?;
    done()?;
    let old = Top::of(new.dir_with_mode(OLD, 0o700)?.as_fd())?;
    kept::complete(volume, (&new, version), (&old, own))?;
    done()?;
    // The version before may wait here, after `--undo`: it stays kept.
    if updates.has(READY)? && !updates.has(&[READY, OLD].join("/"))? && !updates.has(PREVIOUS)? {
        updates.rename(READY, PREVIOUS)?;
    } else {
        set_aside(updates, READY)?;
    }
    done()?;
    updates.rename(NEW, READY)?;
    done()?;
    clean(updates);
    Ok(())
}

/// Unpack both programs of `version`, and the `window` where the volume has
/// one, from `archive` into the folder `into`.
fn unpack(mut archive: &File, version: Version, window: bool, into: &Top) -> io::Result<()> {
    let tar = nails_sys::tools::find(None, "tar").ok_or_else(|| io::Error::other("no tar"))?;
    let top = folder(version);
    let names = [PROGRAM, INIT, WINDOW].map(|name| format!("{top}/{name}"));
    archive.rewind()?;
    let status = Command::new(tar)
        .args(["-x", "-z", "-p", "--no-same-owner", "--strip-components=1", "-f", "-", "--"])
        .args(names.iter().take(if window { 3 } else { 2 }))
        // tar runs gzip by its name and must not take options from the caller.
        .env_clear()
        .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin")
        .env("LC_ALL", "C")
        .current_dir(format!("/proc/self/fd/{}", into.fd().as_raw_fd()))
        .stdin(Stdio::from(archive.try_clone()?))
        .status()?;
    if status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!("tar ended with {status}")))
}

#[cfg(test)]
#[path = "stage_tests.rs"]
pub(super) mod tests;
