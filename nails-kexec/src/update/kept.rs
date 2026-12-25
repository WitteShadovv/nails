// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A version in its folder on the volume: its programs, the window where the
//! volume has one, and [`VERSION`], which names the version and the SHA-256 of
//! each program. The folder is written in a session. On the decoy each program
//! is compared with its sum and then moved to its place by a rename, which
//! needs no space.

use super::{INIT, PLACING, VERSION, Version, WINDOW};
use crate::activate::NAILS_INIT;
use crate::init_nixos::{LINK_TARGET, PROGRAM};
use crate::selinux::LABEL;
use crate::volume_files::{Attributes, Top, label_of};
use nails_enter::kernel::{FHS_HOOK, open_in};
use nails_fence::conf::INIT_MARKER;
use rustix::fd::AsFd;
use rustix::fs::OFlags;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};

/// A copied system's power-off hook in a version's folder: a second copy of
/// the start program. A NixOS system's hook is a link in its own store.
const HOOK: &str = "power-off";

/// The programs of a version and where the volume's system holds each, in the
/// order they are put there. This program comes last: the file that is typed
/// stays the old one until the rest is done.
pub(super) const PROGRAMS: [(&str, &str); 3] =
    [(HOOK, FHS_HOOK), (INIT, NAILS_INIT), (PROGRAM, LINK_TARGET)];

/// What [`VERSION`] says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Kept {
    pub version: Version,
    /// The SHA-256 of each of its programs, by [`PROGRAMS`]' names.
    sums: Vec<(String, String)>,
}

fn wrong(text: String) -> io::Error {
    io::Error::other(text)
}

fn sum(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The file in place at `path` of the volume, `None` where there is none. A
/// link on the way is followed inside the volume (Fedora's `/usr/local/sbin`
/// is one), and the file itself must be none.
fn in_place(volume: &Top, path: &str) -> io::Result<Option<File>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = match open_in(volume.fd(), path, flags) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => File::from(file?),
    };
    if file.metadata()?.is_file() {
        Ok(Some(file))
    } else {
        Err(wrong(format!("{path} is no file")))
    }
}

fn sum_in_place(volume: &Top, path: &str) -> io::Result<Option<String>> {
    let Some(mut file) = in_place(volume, path)? else { return Ok(None) };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(sum(&bytes)))
}

/// Whether `file` lies where a rename from the folder `dir` can reach.
fn beside(dir: &Top, file: impl AsFd) -> io::Result<bool> {
    Ok(rustix::fs::fstat(dir.fd())?.st_dev == rustix::fs::fstat(file)?.st_dev)
}

/// Make the folder `new` of `version` whole, which holds its
/// [`PROGRAM`], its [`INIT`] and its [`WINDOW`] where the volume has one, and
/// copy the version in place, `own`, into `old`.
pub(super) fn complete(
    volume: &Top,
    (new, version): (&Top, Version),
    (old, own): (&Top, Version),
) -> io::Result<()> {
    // Both programs hold the start program's marker, whose first two words are
    // its name and its version.
    let (start, _) = INIT_MARKER.split_once(' ').unwrap_or_default();
    let marker = format!("{start} {version} ");
    for name in [PROGRAM, INIT] {
        let bytes = new.read(name)?;
        if !bytes.windows(marker.len()).any(|window| window == marker.as_bytes()) {
            return Err(wrong(format!("{name} in the archive is not of version {version}")));
        }
    }
    for (name, path) in PROGRAMS {
        let Some(mut file) = in_place(volume, path)? else {
            if name == HOOK {
                continue;
            }
            return Err(wrong(format!("the volume holds no {path}")));
        };
        if !beside(new, &file)? {
            return Err(wrong(format!("{path} is on another part of the volume than /etc")));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let with = Attributes::of(&file)?;
        old.write_as("", name, &bytes, &with)?;
        if name == HOOK {
            new.write_as("", name, &new.read(INIT)?, &with)?;
        } else {
            with.give(&new.file(name)?)?;
        }
    }
    if new.has(WINDOW)? {
        let now = open_in(volume.fd(), WINDOW, OFlags::RDONLY | OFlags::DIRECTORY)?;
        if let Some(label) = label_of(now)? {
            // Unpacked here, it has the label of the update's folder.
            new.label_tree(WINDOW, LABEL, &label)?;
        }
    }
    name(new, version)?;
    name(old, own)
}

/// Write [`VERSION`] of `version` into its folder `dir`.
pub(super) fn name(dir: &Top, version: Version) -> io::Result<()> {
    let mut text = format!("{version}\n");
    for (name, _) in PROGRAMS {
        if dir.has(name)? {
            text += &format!("{}  {name}\n", sum(&dir.read(name)?));
        }
    }
    dir.write("", VERSION, text.as_bytes(), 0o600)
}

impl Kept {
    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let version = Version::parse(lines.next()?)?;
        let sums: Vec<(String, String)> = lines
            .map(|line| line.split_once("  ").map(|(sum, name)| (name.into(), sum.into())))
            .collect::<Option<_>>()?;
        let kept = Self { version, sums };
        let known =
            kept.sums.iter().all(|(name, _)| PROGRAMS.iter().any(|(known, _)| known == name));
        (known && kept.sum(INIT).is_some() && kept.sum(PROGRAM).is_some()).then_some(kept)
    }

    /// The version in the folder `name` of `updates`.
    pub fn read(updates: &Top, name: &str) -> io::Result<Self> {
        let text = updates.read(&format!("{name}/{VERSION}"))?;
        std::str::from_utf8(&text)
            .ok()
            .and_then(Self::parse)
            .ok_or_else(|| wrong(format!("{name}/{VERSION} names no version")))
    }

    fn sum(&self, name: &str) -> Option<&str> {
        self.sums.iter().find(|(known, _)| known == name).map(|(_, sum)| sum.as_str())
    }

    /// Its programs, each with its place and its sum.
    fn programs(&self) -> impl Iterator<Item = (&'static str, &'static str, &str)> {
        PROGRAMS.into_iter().filter_map(|(name, path)| Some((name, path, self.sum(name)?)))
    }

    /// Whether the volume's system holds all its programs.
    pub fn is_in_place(&self, volume: &Top) -> io::Result<bool> {
        for (_, path, sum) in self.programs() {
            if sum_in_place(volume, path)?.as_deref() != Some(sum) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The version in the folder `name` of `updates`, when it is whole
    /// ([`Self::check`]).
    pub fn whole(volume: &Top, updates: &Top, name: &str) -> io::Result<Self> {
        let kept = Self::read(updates, name)?;
        kept.check(volume, updates, name)?;
        Ok(kept)
    }

    /// Refuse unless each program is whole in the folder `name` of `updates`,
    /// or in [`PLACING`] was put in place already, and everything can be put
    /// in place from there.
    fn check(&self, volume: &Top, updates: &Top, name: &str) -> io::Result<()> {
        for (program, path) in PROGRAMS {
            let (in_place, wanted) = (in_place(volume, path)?, self.sum(program));
            let Some(wanted) = wanted else {
                if in_place.is_some() {
                    return Err(wrong(format!("{name} lacks {program}")));
                }
                continue;
            };
            let Some(in_place) = in_place else {
                return Err(wrong(format!("the volume holds no {path}")));
            };
            if !beside(updates, &in_place)? {
                return Err(wrong(format!("{path} is on another part of the volume")));
            }
            let staged = format!("{name}/{program}");
            let is = if updates.has(&staged)? {
                Some(sum(&updates.read(&staged)?))
            } else if name == PLACING {
                sum_in_place(volume, path)?
            } else {
                None
            };
            if is.as_deref() != Some(wanted) {
                return Err(wrong(format!("{staged} is missing or damaged")));
            }
        }
        let window = format!("{name}/{WINDOW}");
        if updates.has(&window)? {
            updates.below(&window)?;
        }
        Ok(())
    }

    /// Move `program` from the folder `name` of `updates` to its place, with
    /// the owner, mode and label of the file there. Nothing where it is there
    /// already.
    pub fn put(&self, volume: &Top, updates: &Top, name: &str, program: &str) -> io::Result<()> {
        let Some((_, path, _)) = self.programs().find(|(known, _, _)| *known == program) else {
            return Ok(());
        };
        let staged = format!("{name}/{program}");
        if !updates.has(&staged)? {
            return Ok(());
        }
        let old = in_place(volume, path)?.ok_or(io::ErrorKind::NotFound)?;
        Attributes::of(old)?.give(&updates.file(&staged)?)?;
        let (dir, file) = path.rsplit_once('/').unwrap_or((".", path));
        let dir = open_in(volume.fd(), dir, OFlags::PATH | OFlags::DIRECTORY)?;
        let from = updates.below(name)?.ok_or(io::ErrorKind::NotFound)?;
        Ok(rustix::fs::renameat(from.fd(), program, dir, file)?)
    }
}
