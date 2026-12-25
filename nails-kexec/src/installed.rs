// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What `init` put in place on the volume, looked at again: that it finished,
//! that the program the session's units run is the one that runs now, and
//! what a copied or an interrupted `init` left at the volume's top.

use crate::Refusal;
use crate::init_nixos::{LINK, LINK_TARGET, OLD_TARGET, PROGRAM, SBIN, TEXTS, WRAPPER};
use crate::volume_files::Top;
use nails_enter::kernel::{executable, open_in};
use nails_enter::memfd::same_bytes;
use rustix::fd::BorrowedFd;
use rustix::fs::{AtFlags, FileType, OFlags};
use rustix::io::Errno;
use std::fs::File;
use std::io;
use std::path::Path;

/// Refuse, while the volume is still open, a volume whose system does not
/// hold the running program (the file `running`) at its one place,
/// executable. The session's units run it there: on a volume that an earlier
/// preview set up, or that holds another build, the chord, the lid and the
/// closing of removed disks would fail in the session or behave as another
/// version's.
pub fn check_program(root: BorrowedFd<'_>, running: &Path) -> Result<(), Refusal> {
    let same = || -> io::Result<bool> {
        if !executable(root, LINK_TARGET)? {
            return Ok(false);
        }
        let mut installed = File::from(open_in(root, LINK_TARGET, OFlags::RDONLY)?);
        same_bytes(&mut installed, &mut File::open(running)?)
    };
    if matches!(same(), Ok(true)) {
        return Ok(());
    }
    Err(Refusal::new(
        "kernel-hook",
        "the volume's system does not hold an executable copy of this program where its units run it",
    ))
}

/// Whether the volume's system was built from the modules this version
/// carries, or is no system that `init` builds.
pub fn built_by_this(volume: &Top) -> bool {
    let same = |(name, text): (&str, &str)| {
        volume.read(&format!("{WRAPPER}/{name}")).is_ok_and(|held| held == text.as_bytes())
    };
    matches!(volume.has(WRAPPER), Ok(false)) || TEXTS.into_iter().all(same)
}

/// Refuse a volume whose set-up did not finish: `init` makes the link at the
/// volume's top last, once every other step is done and a copy is checked. The link of an earlier preview passes here, since
/// [`check_program`] then says what that volume lacks.
pub fn check_finished(root: BorrowedFd<'_>) -> Result<(), Refusal> {
    let text = rustix::fs::readlinkat(root, LINK, Vec::new());
    let made = [LINK_TARGET, OLD_TARGET].map(str::as_bytes);
    if text.is_ok_and(|text| made.contains(&text.as_bytes())) {
        return Ok(());
    }
    // The text names no link: refusals reach the decoy's terminal.
    Err(Refusal::new(
        "init-unfinished",
        "the volume's top lacks what the last step of setting it up puts there: that was \
         stopped before its end, or something was copied over it since",
    ))
}

/// Remove what is left at the volume's top once both programs are in place:
/// a start program that is the installed one, byte for byte (the file looked
/// at is the file removed), and what an `init` that was killed in the middle
/// of its swap left under a new link's name ([`left_by_a_swap`]): a link of
/// `init`'s own, or a copy of the installed program. Anything else stays,
/// under such a name too.
pub fn tidy(volume: &Top) -> io::Result<()> {
    remove_copy(volume, "nails-init", "nails-init")?;
    let top = open_in(volume.fd(), ".", OFlags::RDONLY | OFlags::DIRECTORY)?;
    let mut left = Vec::new();
    for entry in rustix::fs::Dir::read_from(&top)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if left_by_a_swap(&name) {
            left.push(name);
        }
    }
    for name in left {
        volume.drop_link("", &name, LINK_TARGET)?;
        volume.drop_link("", &name, OLD_TARGET)?;
        remove_copy(volume, &name, PROGRAM)?;
    }
    Ok(())
}

/// Remove the regular file `name` at the top when it holds what the
/// installed `program` holds.
fn remove_copy(volume: &Top, name: &str, program: &str) -> io::Result<()> {
    let Some(copy) = regular(volume.fd(), name)? else { return Ok(()) };
    let installed = open_in(volume.fd(), &[SBIN, program].join("/"), OFlags::RDONLY)?;
    if same_bytes(&mut &copy, &mut File::from(installed))? {
        remove_file(volume.fd(), name, &copy)?;
    }
    Ok(())
}

/// Whether `name` is one a swap of the program's link makes for itself:
/// `.nails.<process>-<number>.new`.
fn left_by_a_swap(name: &str) -> bool {
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    name.strip_prefix('.')
        .and_then(|rest| rest.strip_prefix(LINK))
        .and_then(|rest| rest.strip_prefix('.'))
        .and_then(|rest| rest.strip_suffix(".new"))
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(process, number)| digits(process) && digits(number))
}

/// The regular file `name` in `dir`, open for reading; `None` where there is
/// nothing or anything else, which is never opened for reading.
fn regular(dir: BorrowedFd<'_>, name: &str) -> io::Result<Option<File>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {}
        Ok(_) | Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    Ok(Some(File::from(open_in(dir, name, flags)?)))
}

/// Remove `name` from `dir` while it still is the open `file`.
fn remove_file(dir: BorrowedFd<'_>, name: &str, file: &File) -> io::Result<()> {
    let open = rustix::fs::fstat(file)?;
    let now = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if (open.st_dev, open.st_ino) == (now.st_dev, now.st_ino) {
        rustix::fs::unlinkat(dir, name, AtFlags::empty())?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "installed_tests.rs"]
mod tests;
