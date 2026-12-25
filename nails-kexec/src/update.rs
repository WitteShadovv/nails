// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `update`: a newer release of this program for the volume.
//!
//! In a session, `update` checks a release archive ([`signed`]) and lays its
//! programs ready on the volume ([`stage`], [`kept`]). The next `check` or
//! `activate` on the decoy puts them in place ([`place`]) and runs the new
//! program. It never happens in the session: the hook and the tripwire of a
//! session must be the `nails-init` that booted, and its units run this
//! program by path.
//!
//! An archive counts only with a minisign signature of a key compiled in
//! ([`KEYS`]). The signature's own comment is signed too, and names the
//! version. The file's name is not trusted.

mod download;
mod kept;
mod place;
mod stage;

pub use place::{Placed, Undone, place, undo_in_place};

use crate::Refusal;
use crate::init_nixos::PROGRAM;
use crate::volume_files::Top;
use minisign_verify::{PublicKey, Signature};
use rustix::fd::BorrowedFd;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::Path;

/// The update's folder on the volume, for root only. Each version in it is a
/// folder ([`kept`]) and is only ever made whole under [`NEW`], then renamed.
/// Every later version of this program must keep what these names mean, since
/// it may finish what this one began.
const DIR: &str = "etc/nails/update";
/// A version that is not whole yet.
const NEW: &str = "new";
/// A whole version that waits for the next start.
const READY: &str = "ready";
/// The version the decoy is putting in place. Once this name is there, it
/// must be finished or undone before anything else starts.
const PLACING: &str = "placing";
/// In [`READY`] and [`PLACING`]: the version it replaces. The version before
/// that `--undo` lays ready has none.
const OLD: &str = "old";
/// The version before the one in place.
const PREVIOUS: &str = "previous";
/// What nobody needs any more, until it is removed.
const GONE: &str = "gone";
/// The file that names a version.
const VERSION: &str = "version";
/// The start program's file, beside this program's in a version and in place.
const INIT: &str = "nails-init";
/// The window's folder, in a version and at the volume's top.
const WINDOW: &str = "gui";

/// The keys a release may be signed with, one a line, `#` before a comment.
pub const KEYS: &str = include_str!("release-keys.txt");

/// How far a version is, in the order they come.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    /// `-dev`, between two releases.
    Dev,
    /// `-rc.N`.
    Candidate(u32),
    Final,
}

/// A version as a release has it: `X.Y.Z`, `X.Y.Z-rc.N` or `X.Y.Z-dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u32; 3], Stage);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self([major, minor, patch], stage) = self;
        write!(f, "{major}.{minor}.{patch}")?;
        match stage {
            Stage::Dev => f.write_str("-dev"),
            Stage::Candidate(n) => write!(f, "-rc.{n}"),
            Stage::Final => Ok(()),
        }
    }
}

impl Version {
    /// The version `text` names, in its one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        let (numbers, stage) = match text.split_once('-') {
            None => (text, Stage::Final),
            Some((numbers, "dev")) => (numbers, Stage::Dev),
            Some((numbers, rest)) => {
                (numbers, Stage::Candidate(rest.strip_prefix("rc.")?.parse().ok()?))
            }
        };
        let mut parts = numbers.split('.').map(|part| part.parse().ok());
        let version = Self([parts.next()??, parts.next()??, parts.next()??], stage);
        // No `+1`, no leading zero and no fourth number.
        (version.to_string() == text).then_some(version)
    }

    /// This program's own.
    pub fn own() -> Result<Self, Refusal> {
        Self::parse(env!("CARGO_PKG_VERSION"))
            .ok_or_else(|| Refusal::new("unreadable", "this program's own version does not read"))
    }
}

/// What the comment of the signature `text` says it is for. Nobody has
/// checked it yet: only [`signed`] does.
pub fn claimed(text: &str) -> Option<Version> {
    let signature = Signature::decode(text).ok()?;
    let (name, version) = signature.trusted_comment().split_once(' ')?;
    if name == PROGRAM { Version::parse(version) } else { None }
}

fn refused(text: &str) -> Refusal {
    Refusal::new("update-signature", text)
}

/// The keys of the text `keys` ([`KEYS`]), at least one.
fn read_keys(keys: &str) -> Result<Vec<PublicKey>, Refusal> {
    let keys: Vec<PublicKey> = keys
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(PublicKey::from_base64)
        .collect::<Result<_, _>>()
        .map_err(|_| refused("a release key of this program does not read"))?;
    if keys.is_empty() {
        return Err(refused(
            "this build of the program holds no release key, so it takes no archive",
        ));
    }
    Ok(keys)
}

/// The version that `archive` is, by the signature `text` of one of `keys`
/// ([`KEYS`]) over all its bytes and over the comment that names it.
pub fn signed(archive: &File, text: &str, keys: &str) -> Result<Version, Refusal> {
    let keys = read_keys(keys)?;
    let signature =
        Signature::decode(text).map_err(|_| refused("the signature file is no signature"))?;
    for key in &keys {
        // It refuses another key's signature, and the kind over the bare file.
        let Ok(mut check) = key.verify_stream(&signature) else { continue };
        let (mut part, mut at) = (vec![0; 1 << 16], 0);
        loop {
            let n = archive.read_at(&mut part, at).map_err(cannot_read("the archive"))?;
            if n == 0 {
                break;
            }
            check.update(part.get(..n).unwrap_or_default());
            at += n as u64;
        }
        if check.finalize().is_ok() {
            return claimed(text).ok_or_else(|| refused("the signature names no version"));
        }
    }
    Err(refused("no release key signed this archive as it is"))
}

fn cannot_read(what: &str) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| Refusal::new("unreadable", format!("cannot read {what}: {e}"))
}

/// The most an archive may hold. That of 0.4.0-rc.1, which has the window,
/// holds 18 MB.
const ARCHIVE_MAX: u64 = 128 << 20;

/// All that `from` reads, up to `most` bytes, once in memory and sealed: what
/// is checked is what is unpacked.
fn held(from: impl Read, most: u64) -> io::Result<File> {
    let file = nails_enter::memfd::copy(&mut from.take(most + 1))?;
    if file.metadata()?.len() > most {
        return Err(io::Error::other(format!("it is larger than {} MB", most >> 20)));
    }
    Ok(file)
}

/// Refuse `found` unless it is newer than `own`.
pub fn newer(found: Version, own: Version) -> Result<(), Refusal> {
    if found > own {
        return Ok(());
    }
    let text =
        format!("the archive is version {found} and this is {own}. Only a newer one is taken");
    Err(Refusal::new("update-older", text))
}

/// Check `archive` with its signature `text` and lay it ready on `volume`:
/// what to tell the operator.
fn take(
    volume: &Top,
    own: Version,
    keys: &str,
    (archive, text): (&File, &str),
) -> Result<Vec<String>, Refusal> {
    let found = signed(archive, text, keys)?;
    newer(found, own)?;
    stage::stage(volume, archive, found, own)?;
    Ok(vec![
        format!("Version {found}, signed with a release key."),
        ready(found, own),
        format!("This session stays on {own}."),
    ])
}

/// What is said of `version`, which waits while `own` is in place.
fn ready(version: Version, own: Version) -> String {
    format!(
        "{version} is ready on the volume. The next `check` or `activate` puts it in place of {own}."
    )
}

/// `update --from <file>`: no connection is made.
pub fn from_file(volume: &Top, file: &Path) -> Result<Vec<String>, Refusal> {
    let read = |file: &Path| {
        File::open(file)
            .and_then(|open| held(open, ARCHIVE_MAX))
            .map_err(cannot_read(&file.display().to_string()))
    };
    let mut signature = file.as_os_str().to_os_string();
    signature.push(".minisig");
    let mut text = String::new();
    read(Path::new(&signature))?
        .read_to_string(&mut text)
        .map_err(|_| refused("the signature file is no signature"))?;
    take(volume, Version::own()?, KEYS, (&read(file)?, &text))
}

/// `update`: ask, download and lay ready. `mode` is the session's network
/// mode, in which root's programs reach no network.
pub fn from_network(
    volume: &Top,
    mode: Option<&str>,
    confirm: impl FnOnce(&[&str]) -> Result<(), Refusal>,
) -> Result<Vec<String>, Refusal> {
    from_network_by(volume, (Version::own()?, KEYS), mode, confirm, &download::fetch)
}

fn from_network_by(
    volume: &Top,
    (own, keys): (Version, &str),
    mode: Option<&str>,
    confirm: impl FnOnce(&[&str]) -> Result<(), Refusal>,
    fetch: download::Fetch<'_>,
) -> Result<Vec<String>, Refusal> {
    // Before anything is asked or sent.
    read_keys(keys)?;
    if mode.is_some() {
        return Err(Refusal::new(
            "update-download",
            "this session's network mode lets no program of root's reach the network",
        ));
    }
    confirm(&download::ASK)?;
    match download::newest(own, fetch)? {
        Some(files) => take(volume, own, keys, (&files.archive, &files.signature)),
        None => Ok(vec![format!("You have {own}. This source shows nothing newer.")]),
    }
}

/// `update --undo` in a session, where the next start does the rest.
pub fn undo_in_session(volume: &Top) -> Result<String, Refusal> {
    let own = Version::own()?;
    match place::undo(volume)? {
        Undone::Dropped => Ok(place::dropped(own)),
        Undone::Ready(version) => Ok(ready(version, own)),
        Undone::Waits(version) => Err(Refusal::new(
            "update-nothing",
            format!(
                "the next start already goes back to version {version}. No other version is kept, so dropping it would leave no way back"
            ),
        )),
    }
}

/// What `status` says of the versions on the volume whose top is `root`. An
/// update that does not read takes nothing else from `status`.
pub fn status(root: BorrowedFd<'_>) -> Result<Vec<String>, Refusal> {
    let own = Version::own()?;
    let mut lines = vec![format!("This is version {own}.")];
    lines.extend(match Top::of(root).and_then(|volume| place::waiting(&volume)) {
        Ok(None) => None,
        Ok(Some((version, false))) => Some(ready(version, own)),
        Ok(Some((version, true))) => Some(format!(
            "Version {version} is not all in place yet. The next `check` or `activate` finishes it."
        )),
        Err(e) => Some(format!("An update on the volume does not read: {e}.")),
    });
    Ok(lines)
}

#[cfg(test)]
#[path = "update_tests.rs"]
mod tests;
