// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel the entry boots, taken from the volume's own system: on a
//! volume that holds a Nix system profile, the profile's `kernel` and its
//! one module tree, `kernel-modules/lib/modules/<release>`. Every path is
//! resolved inside the volume's root (`RESOLVE_IN_ROOT`), so the profile's
//! absolute links never reach a file of the decoy.
//!
//! The image is checked by its own header: an x86 boot image (`HdrS` at
//! 0x202) whose version string, which the `kernel_version` field at 0x20E
//! points to 0x200 bytes further on, starts with the release of the module
//! tree, and with the release `--kernel` names when it is given. The image
//! is read into a sealed memory file, which stays loadable once the volume
//! is closed.
//!
//! A decoy kernel under lockdown loads only an image it trusts. Reading the
//! decoy's own image for that case is not built, so a decoy in lockdown is
//! refused here; without the lockdown file the dry-run load still decides.

use crate::{Refusal, memfd};
use rustix::fd::{BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

/// The system profile, relative to the volume's root.
pub const PROFILE: &str = "nix/var/nix/profiles/system";

/// The header bytes read: the boot sector and the furthest version string.
const HEAD: usize = 0x200 + 0x1_0000 + 256;

/// The kernel to boot.
pub struct Kernel {
    /// The image, in a sealed memory file.
    pub image: File,
    /// Its release, the first word of its version string.
    pub release: String,
    /// Its module tree, relative to the volume's root.
    pub modules: String,
}

/// Open `path` below the directory `root` as if `root` were `/`.
pub fn open_in(root: BorrowedFd<'_>, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    Ok(rustix::fs::openat2(root, path, flags | OFlags::CLOEXEC, Mode::empty(), resolve)?)
}

/// The names in the directory `path` below `root`, but `.` and `..`.
pub fn names_in(root: BorrowedFd<'_>, path: &str) -> io::Result<Vec<String>> {
    let dir = open_in(root, path, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// The release an x86 boot image's header names, `None` for no such header.
pub fn release_of(head: &[u8]) -> Option<String> {
    if head.get(0x202..0x206)? != b"HdrS" {
        return None;
    }
    let field = head.get(0x20e..0x210)?;
    let pointer = u16::from_le_bytes([*field.first()?, *field.get(1)?]);
    let at = usize::from(pointer).checked_add(0x200).filter(|_| pointer != 0)?;
    let text = head.get(at..)?;
    let text = text.split(|byte| *byte == 0).next()?;
    let Ok(text) = std::str::from_utf8(text) else { return None };
    text.split_ascii_whitespace().next().map(String::from)
}

/// The active mode of `/sys/kernel/security/lockdown`'s text: the word in
/// brackets.
pub fn lockdown_mode(text: &str) -> Option<&str> {
    text.split_ascii_whitespace().find_map(|word| word.strip_prefix('[')?.strip_suffix(']'))
}

/// Refuse a decoy in lockdown, by the text of its lockdown file, if it has
/// one.
pub fn check_lockdown(text: Option<&str>) -> Result<(), Refusal> {
    match text.map(lockdown_mode) {
        None | Some(Some("none")) => Ok(()),
        Some(_) => Err(Refusal::new(
            "kernel-lockdown",
            "the running kernel is in lockdown, which this version cannot load a kernel under",
        )),
    }
}

fn unreadable(what: &str, error: &io::Error) -> Refusal {
    Refusal::new("kernel-unreadable", format!("cannot read {what} in the volume: {error}"))
}

/// The kernel of the system profile in the volume open as `root`: its
/// image, checked and copied into a memory file, and its module tree.
/// `wanted` is the release `--kernel` names.
pub fn profile_kernel(root: BorrowedFd<'_>, wanted: Option<&str>) -> Result<Kernel, Refusal> {
    let tree = format!("{PROFILE}/kernel-modules/lib/modules");
    let releases = names_in(root, &tree).map_err(|e| unreadable(&tree, &e))?;
    let [release] = releases.as_slice() else {
        let text = format!("{tree} holds {} module trees, not one", releases.len());
        return Err(Refusal::new("kernel-modules", text));
    };
    let path = format!("{PROFILE}/kernel");
    let image = open_in(root, &path, OFlags::RDONLY).map_err(|e| unreadable(&path, &e))?;
    let image = memfd::copy(&mut File::from(image)).map_err(|e| unreadable(&path, &e))?;
    let mut head = vec![0; HEAD];
    let read = read_head(&image, &mut head).map_err(|e| unreadable(&path, &e))?;
    head.truncate(read);
    if release_of(&head).as_deref() != Some(release) {
        let text = format!("{path} is no x86 boot image of release {release}");
        return Err(Refusal::new("kernel-header", text));
    }
    if wanted.is_some_and(|wanted| wanted != release) {
        let text = format!("the volume's kernel is release {release}, not the one asked for");
        return Err(Refusal::new("kernel-release", text));
    }
    Ok(Kernel { image, release: release.clone(), modules: format!("{tree}/{release}") })
}

/// Read the start of `file` into `buf`: how much of it there was.
fn read_head(file: &File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match file.read_at(rest, filled as u64)? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// The volume's root, open as a directory to resolve paths below.
pub fn open_root(path: &std::path::Path) -> io::Result<OwnedFd> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod tests;
