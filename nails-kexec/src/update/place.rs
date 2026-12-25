// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! On the decoy, before a start: put the version that waits in place. Only
//! the mounted volume is written, no file of the decoy is read and no tool
//! runs.
//!
//! Everything is read and checked before the first installed file changes.
//! Then every step is one rename. The power can go after any of them, so each
//! can run twice, and the name [`PLACING`] stays until all are done: the next
//! start goes on from there, and `update --undo` goes back.

use super::kept::{Kept, PROGRAMS};
use super::stage::lock;
use super::{DIR, GONE, NEW, OLD, PLACING, PREVIOUS, READY, Version, WINDOW};
use crate::Refusal;
use crate::volume_files::Top;
use rustix::io::Errno;
use std::io;

/// Called after each step to make it last ([`Top::sync`]). A test counts the
/// steps with it and stops there, as a power cut would.
pub(super) type Step<'a> = &'a mut dyn FnMut() -> io::Result<()>;

/// The update's folder on `volume`. A link or a file in its way is not one
/// that `update` made: it writes through no link.
fn folder(volume: &Top) -> io::Result<Option<Top>> {
    volume.below(DIR).or_else(|e| match Errno::from_io_error(&e) {
        Some(Errno::LOOP | Errno::NOTDIR) => Ok(None),
        _ => Err(e),
    })
}

/// The version that waits for the next start, if any, and whether a start
/// began to put it in place.
pub(super) fn waiting(volume: &Top) -> io::Result<Option<(Version, bool)>> {
    let Some(updates) = folder(volume)? else { return Ok(None) };
    for name in [READY, PLACING] {
        if updates.has(name)? {
            let begun = updates.has(PLACING)?;
            return Ok(Some((Kept::read(&updates, name)?.version, begun)));
        }
    }
    Ok(None)
}

fn unfinished(e: io::Error) -> Refusal {
    let text = format!("the version that waits on the volume could not be put in place: {e}");
    Refusal::new("update-unfinished", text)
}

/// Whether a version waits, or an earlier start did not finish one.
fn waits(updates: &Top) -> Result<bool, Refusal> {
    let either = || Ok(updates.has(READY)? || updates.has(PLACING)?);
    either().map_err(unfinished)
}

/// What a swap ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    /// The version in place now.
    pub new: Version,
    /// The one that `update --undo` goes back to.
    pub before: Option<Version>,
}

impl Placed {
    /// What the operator is told.
    pub fn say(&self) -> String {
        let Self { new, before } = self;
        let back = before.map(|before| format!(" `update --undo` goes back to {before}."));
        format!("Version {new} is now in place.{}", back.unwrap_or_default())
    }
}

/// Put the version that waits on `volume` in place, or finish what an earlier
/// start began. `None` where nothing waits, or where the running program is
/// not the `installed` one. The lock comes before the first look, since
/// another run may be at the same.
pub fn place(volume: &Top, installed: impl Fn() -> bool) -> Result<Option<Placed>, Refusal> {
    let Some(updates) = folder(volume).map_err(unfinished)? else { return Ok(None) };
    let _lock = lock(volume)?;
    if !waits(&updates)? {
        clean(&updates);
        return Ok(None);
    }
    if !installed() {
        return Ok(None);
    }
    finish(volume, &updates).map(Some)
}

fn finish(volume: &Top, updates: &Top) -> Result<Placed, Refusal> {
    steps(volume, updates, &mut || volume.sync()).map_err(unfinished)
}

/// Remove what nobody needs any more. It only takes space, so what cannot be
/// removed is left for the next run.
pub(super) fn clean(updates: &Top) {
    for left in [GONE, NEW] {
        drop(updates.remove_tree(left));
    }
}

/// Give what `name` of `updates` holds the name [`GONE`], where it means
/// nothing any more and is removed in the end.
pub(super) fn set_aside(updates: &Top, name: &str) -> io::Result<()> {
    if !updates.has(name)? {
        return Ok(());
    }
    updates.remove_tree(GONE)?;
    updates.rename(name, GONE)
}

pub(super) fn steps(volume: &Top, updates: &Top, done: Step<'_>) -> io::Result<Placed> {
    let (ready, replaced) = (updates.has(READY)?, [READY, OLD].join("/"));
    let kept = Kept::whole(volume, updates, if ready { READY } else { PLACING })?;
    if ready {
        if updates.has(PLACING)? {
            // `--undo` took a begun one back. It goes along until the end: some
            // of it is in place, and only this says so.
            updates.rename(PLACING, &[READY, GONE].join("/"))?;
            done()?;
        } else if updates.has(&replaced)?
            && !Kept::whole(volume, updates, &replaced)?.is_in_place(volume)?
        {
            return Err(io::Error::other("other programs were installed since it was laid ready"));
        }
        updates.rename(READY, PLACING)?;
        done()?;
    }
    swap_window(volume, updates, done)?;
    for (program, _) in PROGRAMS {
        kept.put(volume, updates, PLACING, program)?;
        done()?;
    }
    let old = [PLACING, OLD].join("/");
    if updates.has(&old)? {
        set_aside(updates, PREVIOUS)?;
        done()?;
        updates.rename(&old, PREVIOUS)?;
        done()?;
    }
    set_aside(updates, PLACING)?;
    done()?;
    clean(updates);
    let before = Kept::whole(volume, updates, PREVIOUS).ok().map(|kept| kept.version);
    Ok(Placed { new: kept.version, before })
}

/// Swap the window at the volume's top for the new one, where the new version
/// has one. The old one stays with its version, where that is kept.
fn swap_window(volume: &Top, updates: &Top, done: Step<'_>) -> io::Result<()> {
    let new = [PLACING, WINDOW].join("/");
    if !updates.has(&new)? {
        return Ok(());
    }
    let below = |name: &str| format!("{DIR}/{name}");
    if volume.has(WINDOW)? {
        let old = [PLACING, OLD].join("/");
        if updates.has(&old)? {
            volume.rename(WINDOW, &below(&format!("{old}/{WINDOW}")))?;
        } else {
            updates.remove_tree(GONE)?;
            volume.rename(WINDOW, &below(GONE))?;
        }
        done()?;
    }
    volume.rename(&below(&new), WINDOW)?;
    done()
}

/// Whether all that [`PLACING`] held was put in place.
fn emptied(updates: &Top) -> io::Result<bool> {
    for (name, _) in PROGRAMS.into_iter().chain([(WINDOW, "")]) {
        if updates.has(&[PLACING, name].join("/"))? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What `update --undo` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undone {
    /// The version that waited does not any more.
    Dropped,
    /// This version, the one before, waits now.
    Ready(Version),
    /// This version, the one before, waited already. Nothing changed: no
    /// other is kept.
    Waits(Version),
}

/// Drop the version that waits, or make the one before wait.
pub fn undo(volume: &Top) -> Result<Undone, Refusal> {
    let _lock = lock(volume)?;
    undo_locked(volume)
}

fn undo_locked(volume: &Top) -> Result<Undone, Refusal> {
    let undone = folder(volume).and_then(|updates| match updates {
        Some(updates) => undo_steps(volume, &updates, &mut || volume.sync()),
        None => Ok(None),
    });
    undone
        .map_err(|e| Refusal::new("update-undo", format!("the update could not be undone: {e}")))?
        .ok_or_else(|| {
            Refusal::new("update-nothing", "no update waits, and no earlier version is kept")
        })
}

/// The steps of [`undo`]. They never go back to a version that is not whole.
pub(super) fn undo_steps(
    volume: &Top,
    updates: &Top,
    done: Step<'_>,
) -> io::Result<Option<Undone>> {
    let whole = |name: &str| Kept::whole(volume, updates, name);
    if updates.has(READY)? {
        // The version before waits without one it replaces. Dropping it would
        // leave no way back, unless it is damaged and is none itself.
        if !updates.has(&[READY, OLD].join("/"))?
            && let Ok(kept) = whole(READY)
        {
            return Ok(Some(Undone::Waits(kept.version)));
        }
        let begun = [READY, GONE].join("/");
        if updates.has(&begun)? {
            updates.rename(&begun, PLACING)?;
            done()?;
        }
        set_aside(updates, READY)?;
        done()?;
        clean(updates);
        return Ok(Some(Undone::Dropped));
    }
    let old = [PLACING, OLD].join("/");
    let begun = updates.has(PLACING)?;
    let (name, kept) = if !begun {
        if !updates.has(PREVIOUS)? {
            return Ok(None);
        }
        whole(PREVIOUS).map(|kept| (PREVIOUS, kept))?
    } else if let Ok(kept) = whole(&old) {
        (old.as_str(), kept)
    } else if let Ok(new) = whole(PLACING) {
        if updates.has(&old)? {
            return Err(io::Error::other(format!(
                "the copy of the version before is damaged. The next `check` or `activate` finishes version {}",
                new.version
            )));
        }
        // An earlier `--undo` that a start began, or an update whose last
        // renames are missing. Only the second can be taken back.
        let all = !updates.has(&[PLACING, WINDOW].join("/"))? && new.is_in_place(volume)?;
        match whole(PREVIOUS) {
            Ok(kept) if all => (PREVIOUS, kept),
            _ => return Ok(Some(Undone::Waits(new.version))),
        }
    } else if emptied(updates)? {
        // Its version does not read, but all of it is in place.
        set_aside(updates, PLACING)?;
        done()?;
        clean(updates);
        return Ok(Some(Undone::Dropped));
    } else {
        // Neither of the two is whole. The one before them may still be.
        let kept = whole(PREVIOUS).map_err(|_| {
            io::Error::other(
                "no version that `update` kept is whole, and no command can repair that. Copy the programs from a release archive by hand, as docs/kexec-install.md says",
            )
        })?;
        (PREVIOUS, kept)
    };
    updates.rename(name, READY)?;
    done()?;
    Ok(Some(Undone::Ready(kept.version)))
}

/// [`undo`] on the decoy, where the version before can take its place at
/// once: what to tell the operator, `own` being the running version.
pub fn undo_in_place(volume: &Top, own: Version) -> Result<String, Refusal> {
    let _lock = lock(volume)?;
    let undone = undo_locked(volume)?;
    let updates = folder(volume).map_err(unfinished)?;
    let updates = updates.ok_or_else(|| unfinished(io::ErrorKind::NotFound.into()))?;
    // An update that a start began still waits where a damaged way back was
    // dropped. It can only be finished.
    if undone == Undone::Dropped && !waits(&updates)? {
        return Ok(dropped(own));
    }
    finish(volume, &updates).map(|placed| placed.say())
}

/// What is said when the version that waited is dropped.
pub fn dropped(own: Version) -> String {
    format!("The update that waited is gone. This stays version {own}.")
}

#[cfg(test)]
#[path = "place_tests.rs"]
pub(super) mod tests;
