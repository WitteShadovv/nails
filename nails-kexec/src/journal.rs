// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry journal: one line per event of an entry, in a file of the
//! volume. `activate` writes `attempted` with the entry's key before it
//! closes the volume; the session's tripwire writes `arrived` (with whether
//! a display and a Wi-Fi driver bound) or `no-arrival`, and before either
//! `update` when the volume's system started into an offline update or an
//! SELinux relabel, where nobody logs in. A line `attempted`
//! with nothing after it is an entry that never reached the session, or
//! one whose session could not write (a hang, a crash, a reset). Where the
//! volume could not be unmounted, `activate` writes `stopped`, and the
//! attempt counts as none: no kernel was at fault.
//!
//! The key is what decides whether an entry can come back: the running
//! kernel's release, the entered kernel's release and the firmware's
//! version. An entry on a key no earlier entry arrived with is a trial.
//! A graphics firmware version is not in the key: the kernel shows it only
//! in debugfs, which the entry does not mount.
//!
//! The next `activate` reads the journal and says, in one sentence each,
//! what the last entry did and, after one that did not arrive, which
//! kernel arrived last; when that is not the kernel it would boot and no
//! `--kernel` was given, it offers that kernel once. `status` shows the
//! last entry, and in a session its own.
//!
//! Every name is looked up through the volume's root with `RESOLVE_IN_ROOT`,
//! so no link on the volume leads a read or the write onto another disk.
//! A volume mounted read-only or full cannot take the attempt: [`room`] says
//! so before the question, and [`write_attempt`] when it changed since.

use nails_sys::in_root::open_scoped;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{Mode, OFlags, ResolveFlags, StatVfs, StatVfsMountFlags};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

use crate::Refusal;
use crate::volume::Volume;
use nails_fence::sysfs::DevNum;

/// The journal, relative to the volume's root.
pub const PATH: &str = "var/lib/entry/journal";

/// The key of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The running kernel's release.
    pub running: String,
    /// The entered kernel's release.
    pub entered: String,
    /// The firmware's version.
    pub firmware: String,
}

impl Key {
    /// The key's words in a journal line. A value holds no blank: each blank
    /// becomes `_`, an empty value `-`.
    pub fn words(&self) -> String {
        format!(
            "running={} entered={} firmware={}",
            word(&self.running),
            word(&self.entered),
            word(&self.firmware)
        )
    }
}

/// A value's word in a journal line: each blank becomes `_`, an empty
/// value `-`.
fn word(value: &str) -> String {
    match value.trim() {
        "" => "-".to_string(),
        value => value.split_whitespace().collect::<Vec<_>>().join("_"),
    }
}

/// What became of the last entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Last {
    /// No entry yet.
    None,
    /// It arrived; the rest of its line (`display=… wifi=…`).
    Arrived(String),
    /// The session said it did not arrive.
    NoArrival,
    /// It started into an offline update or an SELinux relabel and nothing
    /// came after: their own restart, a held power button or a crash.
    Update,
    /// It started into one, which the tripwire cut off at its limit. The
    /// kernel ran for all that time, so it is not to blame.
    CutOff,
    /// Nothing after `attempted`.
    Unknown,
}

/// The attempted lines' keys, each with whether the entry arrived, oldest
/// first.
fn entries(text: &str) -> Vec<(String, Last)> {
    let mut found: Vec<(String, Last)> = Vec::new();
    let open = |last: &Last| matches!(last, Last::Unknown | Last::Update);
    for line in text.lines() {
        match line.split_once(' ').unwrap_or((line, "")) {
            ("attempted", key) => found.push((key.to_string(), Last::Unknown)),
            ("arrived", rest) => {
                if let Some(entry) = found.last_mut().filter(|e| open(&e.1)) {
                    entry.1 = Last::Arrived(rest.to_string());
                }
            }
            ("no-arrival", _) => {
                if let Some(entry) = found.last_mut().filter(|e| open(&e.1)) {
                    let update = entry.1 == Last::Update;
                    entry.1 = if update { Last::CutOff } else { Last::NoArrival };
                }
            }
            ("update", "") => {
                if let Some(entry) = found.last_mut().filter(|e| e.1 == Last::Unknown) {
                    entry.1 = Last::Update;
                }
            }
            // The close failed: this start never left the decoy.
            ("stopped", _) => drop(found.pop_if(|entry| entry.1 == Last::Unknown)),
            _ => {}
        }
    }
    found
}

/// What became of the last entry in `text`.
pub fn last(text: &str) -> Last {
    entries(text).pop().map_or(Last::None, |(_, last)| last)
}

/// The entered release of the last entry that arrived, if any.
pub fn last_arrived_kernel(text: &str) -> Option<String> {
    entries(text).into_iter().rev().find_map(|(key, last)| match last {
        Last::Arrived(_) => entered_of(&key),
        _ => None,
    })
}

fn entered_of(key: &str) -> Option<String> {
    key.split_whitespace().find_map(|word| word.strip_prefix("entered=")).map(String::from)
}

/// Whether the newest entry with the kernel `release` did not arrive. One
/// into an offline update is no failure of its kernel, cut off or not.
pub fn failed(text: &str, release: &str) -> bool {
    let release = word(release);
    let newest =
        entries(text).into_iter().rev().find(|(key, _)| entered_of(key) == Some(release.clone()));
    matches!(newest, Some((_, Last::NoArrival | Last::Unknown)))
}

/// Whether any entry, arrived or not, had the key `key`.
pub fn seen(text: &str, key: &Key) -> bool {
    let words = key.words();
    entries(text).iter().any(|(k, _)| *k == words)
}

/// Whether an entry on `key` arrived before.
pub fn known(text: &str, key: &Key) -> bool {
    let words = key.words();
    entries(text).iter().any(|(k, last)| *k == words && matches!(last, Last::Arrived(_)))
}

/// The sentence after a start into an offline update or an SELinux relabel:
/// the journal cannot tell which, nor whether it finished.
pub const UPDATED: &str =
    "The last start was for an update or an SELinux relabel of this volume's system.";

/// The sentence after an update or a relabel that ran into its limit
/// ([`nails_tripwire::effects::UPDATE`]).
pub const CUT_OFF: &str = "The last start was for an update or an SELinux relabel of this volume's system. It did not finish within two hours and was cut off.";

/// The sentence for the last entry, if it needs one.
pub fn about_last(text: &str) -> Option<String> {
    match last(text) {
        Last::None | Last::Arrived(_) => None,
        Last::Update => Some(UPDATED.to_string()),
        Last::CutOff => Some(CUT_OFF.to_string()),
        _ => Some(match last_arrived_kernel(text) {
            Some(release) => {
                let release = release.escape_debug();
                format!("The last start did not finish. Kernel {release} worked before.")
            }
            None => "The last start did not finish.".to_string(),
        }),
    }
}

/// The release to offer when the newest entry with `picked`, the kernel
/// this entry would boot, did not arrive: the newest other kernel that
/// arrived (U27).
pub fn offer(text: &str, picked: &str) -> Option<String> {
    if !failed(text, picked) {
        return None;
    }
    let picked = word(picked);
    entries(text).into_iter().rev().find_map(|(key, last)| match last {
        Last::Arrived(_) => entered_of(&key).filter(|release| *release != picked),
        _ => None,
    })
}

/// The sentence for a picked kernel whose last start did not finish.
pub fn about_picked(picked: &str) -> String {
    format!("The last start with kernel {} did not finish.", picked.escape_debug())
}

/// The question for the offer of `release` instead of `picked`.
pub fn offer_question(picked: &str, release: &str) -> String {
    format!(
        "{} Start with kernel {}, which worked before? [Y/n]",
        about_picked(picked),
        release.escape_debug()
    )
}

/// The same offer where nobody can answer it: how to take it.
pub fn offer_told(picked: &str, release: &str) -> String {
    let release = release.escape_debug();
    format!(
        "{} Kernel {release} worked before. To start it instead, name it as the kernel release (--kernel {release}).",
        about_picked(picked)
    )
}

/// Whether `answer` takes the offer: empty, `y` or `yes`, in any case.
pub fn accepts(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "" | "y" | "yes")
}

/// The sentence for an entry on a new key.
pub const TRIAL: &str = "First start with this kernel and firmware. If the screen stays dark, wait: the computer turns off by itself within about ten minutes. Do not hold the power button before that.";

/// [`TRIAL`] when an update waits: how long to wait then is in
/// [`crate::waiting::UPDATE_NOTE`], which `activate` and `check` say as well.
pub const TRIAL_UPDATE: &str = "First start with this kernel and firmware.";

/// What `status` says: the last entry, and whether a kernel is loaded. The
/// journal's own text is escaped, so no byte of it reaches the terminal as
/// a control.
pub fn status(text: &str, loaded: bool) -> Vec<String> {
    let entry = match last(text) {
        Last::None => "No start yet.".to_string(),
        Last::Arrived(rest) => format!("The last start finished ({}).", rest.escape_debug()),
        Last::NoArrival | Last::Update | Last::CutOff | Last::Unknown => {
            about_last(text).unwrap_or_default()
        }
    };
    let kernel = if loaded {
        "A kernel is loaded: save your work, then activate --cancel unloads it and turns the computer off at once."
    } else {
        "No kernel is loaded."
    };
    vec![entry, kernel.to_string()]
}

/// What `status` says in a session of its own start, the newest entry in
/// `text`. The session writes `arrived` only once a user has logged in, so
/// until then the entry reads as one that did not finish, which is not so.
pub fn about_this_start(text: &str) -> String {
    match last(text) {
        Last::Arrived(rest) => format!("This session's start finished ({}).", rest.escape_debug()),
        Last::CutOff => "This session's start was for an update or an SELinux relabel. It has run into its limit of two hours.".to_string(),
        Last::None | Last::NoArrival | Last::Update | Last::Unknown => {
            "This session's start is not recorded as finished yet.".to_string()
        }
    }
}

/// Open `path` below the directory `root` as if `root` were `/`, so a link
/// on the volume, absolute or not, never leads out of it, and never through
/// a link at the last component.
fn open(root: BorrowedFd<'_>, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
    // Non-blocking, so a FIFO in the journal's place opens at once and is
    // then refused as no regular file, instead of waiting for a writer.
    // openat2 takes no other flag beside O_PATH.
    let wait = if flags.contains(OFlags::PATH) { OFlags::empty() } else { OFlags::NONBLOCK };
    let flags = flags | OFlags::NOFOLLOW | wait;
    Ok(open_scoped(root, path, flags, resolve)?)
}

/// `file`, when it is a regular file.
fn regular(file: OwnedFd) -> io::Result<File> {
    let file = File::from(file);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("the entry journal is not a regular file"));
    }
    Ok(file)
}

/// The journal under the volume's root `root`: its lines that are text,
/// and how many lines were skipped as no text (a byte a crash or a disk
/// damaged). Empty when there is none.
pub fn read(root: BorrowedFd<'_>) -> io::Result<(String, usize)> {
    let file = match open(root, PATH, OFlags::RDONLY) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((String::new(), 0)),
        file => regular(file?)?,
    };
    let mut bytes = Vec::new();
    (&file).read_to_end(&mut bytes)?;
    let (mut text, mut skipped) = (String::new(), 0);
    for line in bytes.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        match std::str::from_utf8(line) {
            Ok(line) => text.extend([line, "\n"]),
            Err(_) => skipped += 1,
        }
    }
    Ok((text, skipped))
}

/// The sentence for lines [`read`] skipped, if any.
pub fn about_skipped(skipped: usize) -> Option<String> {
    (skipped > 0)
        .then(|| format!("{skipped} line(s) of the entry journal are no text and were skipped"))
}

/// Take the attempt back after the close of `volume` failed with `refusal`,
/// which is returned. Written only while the volume is still mounted: once it
/// is not, the same path is a folder of the decoy.
pub fn take_back(volume: &Volume, refusal: Refusal) -> Refusal {
    let write = || -> io::Result<()> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root = rustix::fs::open(&volume.root, flags, Mode::empty())?;
        let dev = rustix::fs::fstat(&root)?.st_dev;
        let dev = DevNum { major: rustix::fs::major(dev), minor: rustix::fs::minor(dev) };
        if dev != volume.dev {
            return Ok(());
        }
        // Never created: the attempt before it made the file.
        let mut file = regular(open(root.as_fd(), PATH, OFlags::RDWR | OFlags::APPEND)?)?;
        file.write_all(b"stopped\n")?;
        file.sync_all()
    };
    // Without the line, the next start only says that this one did not finish.
    drop(write());
    refusal
}

/// Append `attempted` with `key` to the journal under `root`, and sync it.
/// A last line a crash cut short is ended first, so the attempt stands on a
/// line of its own. Only the journal's own directory is closed to others:
/// the ones above it hold the state of every service of the volume's system.
pub fn attempt(root: BorrowedFd<'_>, key: &Key) -> io::Result<()> {
    let (dirs, _) = PATH.rsplit_once('/').ok_or_else(|| io::Error::other("no directory"))?;
    let mut made = String::new();
    for dir in dirs.split('/') {
        made = if made.is_empty() { dir.to_string() } else { format!("{made}/{dir}") };
        let (parent, name) = made.rsplit_once('/').unwrap_or((".", &made));
        let parent = open(root, parent, OFlags::PATH | OFlags::DIRECTORY)?;
        let mode = if made == dirs { 0o700 } else { 0o755 };
        match crate::volume_files::make_dir(parent.as_fd(), name, mode) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    let flags = OFlags::RDWR | OFlags::APPEND | OFlags::CREATE;
    let mut file = regular(open(root, PATH, flags)?)?;
    let mut last = *b"\n";
    if let Some(at) = file.metadata()?.len().checked_sub(1) {
        file.read_exact_at(&mut last, at)?;
    }
    let start = if last == *b"\n" { "" } else { "\n" };
    file.write_all(format!("{start}attempted {}\n", key.words()).as_bytes())?;
    file.sync_all()
}

/// What the attempt needs free on the volume: far more than its line, its
/// file and their directories take.
const BYTES: u64 = 64 * 1024;
const INODES: u64 = 8;
/// What ext4 keeps back even from root and still counts as free: a fiftieth
/// of its blocks, and never more than this many (`s_resv_clusters`).
const KEPT_BACK: u64 = 4096;

/// The refusal of a volume with no room left.
fn full(text: String) -> Refusal {
    Refusal::new("volume-full", text)
}

/// Refuse a volume mounted at `root` that would not take the attempt, by what
/// statvfs(2) says of it: nothing is written.
pub fn room(root: &Path) -> Result<(), Refusal> {
    let stat = rustix::fs::statvfs(root).map_err(|e| {
        Refusal::new("unreadable", format!("cannot read the volume's free space: {e}"))
    })?;
    judge_room(&stat)
}

/// [`room`]'s judgment. Root may use the blocks a file system reserves for
/// it, so what is free counts, less what ext4 keeps back ([`KEPT_BACK`]):
/// taken off on every file system, since 16 MiB is little anywhere. A file system that counts no inodes (btrfs) has
/// none to run out of.
fn judge_room(stat: &StatVfs) -> Result<(), Refusal> {
    if stat.f_flag.contains(StatVfsMountFlags::RDONLY) {
        let text = "the volume is mounted read-only, and the entry writes its journal there";
        return Err(Refusal::new("journal-write", text));
    }
    let kept_back = KEPT_BACK.min(stat.f_blocks / 50);
    let free = stat.f_bfree.saturating_sub(kept_back).saturating_mul(stat.f_frsize);
    if free < BYTES {
        return Err(full(format!(
            "the volume is full ({free} bytes left to write), and the entry writes its journal there"
        )));
    }
    if stat.f_files > 0 && stat.f_ffree < INODES {
        return Err(full(format!(
            "the volume can hold no more files ({} free), and the entry writes its journal there",
            stat.f_ffree
        )));
    }
    Ok(())
}

/// [`attempt`], refused when the volume does not take it.
pub fn write_attempt(root: BorrowedFd<'_>, key: &Key) -> Result<(), Refusal> {
    attempt(root, key).map_err(|e| {
        let text = format!("cannot write the entry journal on the volume: {e}");
        match e.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => full(text),
            _ => Refusal::new("journal-write", text),
        }
    })
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
