// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The programs the engine runs as root, or hands the root helper's pipe
//! to, opened and judged by [`nails_api::trust::judge`].
//!
//! The file is opened without following a link. It and each directory above
//! it are read without following a link and without firing an automount.
//! A program that runs as root runs from that open file
//! ([`Trusted::command`]), so the file judged is the file that runs. The
//! window's program drops to the operator before its exec, and a process that
//! did that can no longer reach its own `/proc/self/fd`, so it is judged and
//! then started by its path. Once the judgement holds, only root can swap
//! the file between the two.

use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use nails_api::trust::{Facts, judge};
use nix::fcntl::{AT_FDCWD, AtFlags, OFlag, open};
use nix::sys::stat::{FileStat, Mode, fstat, fstatat};

/// How the program is opened: the file itself (a link is not followed),
/// for its facts and its exec, never for its bytes.
pub(crate) const OPEN: OFlag = OFlag::O_PATH
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// How each directory above it is read: never through a link, never firing
/// an automount.
pub(crate) const LOOK: AtFlags = AtFlags::AT_SYMLINK_NOFOLLOW.union(AtFlags::AT_NO_AUTOMOUNT);

fn facts(stat: &FileStat) -> Facts {
    Facts::of_stat(stat.st_mode, stat.st_uid)
}

/// A program opened and judged.
#[derive(Debug)]
pub(crate) struct Trusted {
    /// Its path, absolute and with no link in it.
    pub(crate) path: PathBuf,
    /// The open file.
    fd: OwnedFd,
    /// Its mode bits.
    mode: u32,
}

impl Trusted {
    /// Open `path` (absolute, every link already resolved) and judge it and
    /// every directory above it, `owner` owning them all (root, 0, outside
    /// tests).
    pub(crate) fn open(path: &Path, owner: u32) -> Result<Self, String> {
        let shown = path.display().to_string();
        if !path.is_absolute() {
            return Err(format!("{shown} is not an absolute path"));
        }
        let fd = open(path, OPEN, Mode::empty())
            .map_err(|e| format!("{shown} cannot be opened: {e}"))?;
        let file = fstat(&fd).map_err(|e| format!("{shown} cannot be read: {e}"))?;
        let mut dirs = Vec::new();
        for dir in path.ancestors().skip(1) {
            let stat = fstatat(AT_FDCWD, dir, LOOK)
                .map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
            dirs.push((dir.display().to_string(), facts(&stat)));
        }
        judge(&shown, facts(&file), &dirs, owner)?;
        Ok(Self {
            path: path.to_path_buf(),
            fd,
            mode: file.st_mode,
        })
    }

    /// Refuse a program that anyone but its owner can read. The kernel makes
    /// a process not dumpable at the `exec` itself when the account that runs
    /// it cannot read the program (`would_dump` in `fs/exec.c`), and then no
    /// other process of that account can attach to it or take its
    /// descriptors, from its first instruction on. Were the program readable,
    /// the process would be dumpable until it said otherwise, and what
    /// attached in between could stay in it unseen. The group bits are the
    /// mask of an access control list too, so a list grants no read either.
    pub(crate) fn unreadable_by_others(&self) -> Result<(), String> {
        const READABLE: u32 = 0o044;
        if self.mode & READABLE == 0 {
            return Ok(());
        }
        let path = nails_core::next_step::shell_word(self.path.as_os_str());
        Err(format!(
            "your account can read {}, so another program of yours could attach to the \
             window as it starts and use its root helper. Run: sudo chmod go-r {path}",
            self.path.display()
        ))
    }

    /// The open file.
    pub(crate) fn file(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.fd)
    }

    /// Its permission bits.
    pub(crate) fn permissions(&self) -> u32 {
        self.mode & 0o777
    }

    /// `path` opened as [`Trusted::open`] opens it, unjudged: a test's own.
    #[cfg(test)]
    pub(crate) fn unjudged(path: &Path) -> Self {
        let fd = open(path, OPEN.difference(OFlag::O_NOFOLLOW), Mode::empty())
            .unwrap_or_else(|e| panic!("cannot open {}: {e}", path.display()));
        let mode = fstat(&fd).unwrap_or_else(|e| panic!("{e}")).st_mode;
        Self {
            path: path.to_path_buf(),
            fd,
            mode,
        }
    }

    /// The command that runs this very file: by its open file
    /// (`/proc/self/fd/<n>`, which the child resolves before its exec closes
    /// the descriptor), named by its path. The [`Launch`] owns the
    /// descriptor, so it stays open until the command has started.
    pub(crate) fn into_command(self) -> Launch {
        let mut command = Command::new(format!("/proc/self/fd/{}", self.fd.as_raw_fd()));
        command.arg0(&self.path);
        Launch {
            command,
            _fd: Some(self.fd),
        }
    }

    /// [`Trusted::into_command`] from a sealed copy of the file in RAM
    /// ([`nails_kexec::memfd`]), so that the program keeps nothing of the
    /// volume the file lies on. The copy is compared with the judged file
    /// before anything can run it, and nothing can change it afterwards.
    pub(crate) fn into_ram_command(self) -> Result<Launch, String> {
        let shown = self.path.display();
        let failed = |e: std::io::Error| format!("{shown} cannot be copied to memory: {e}");
        let read = || nails_sys::ram_tree::reading(&self.fd).map_err(failed);
        let mut copy = nails_kexec::memfd::copy(&mut read()?).map_err(failed)?;
        if !nails_kexec::memfd::same_bytes(&mut copy, &mut read()?).map_err(failed)? {
            return Err(format!("{shown} changed while it was copied to memory"));
        }
        let mut command = Command::new(format!("/proc/self/fd/{}", copy.as_raw_fd()));
        command.arg0(&self.path);
        Ok(Launch {
            command,
            _fd: Some(copy.into()),
        })
    }
}

/// Where this process runs from a copy in RAM, find the file it is a copy
/// of, for everything that starts from the program's own place
/// ([`nails_core::own_program`]). Only the window's launcher starts one
/// ([`Trusted::into_ram_command`]), and names the file as the program's name
/// (`arg0`). The name is believed only when the file holds this program's own
/// bytes and, for root, when it is judged as any program root runs is. A
/// process that is no copy keeps the file it runs from, whatever its name.
///
/// # Errors
///
/// Why the name is not believed. Nothing may run then.
pub fn find_own_file(arg0: &std::ffi::OsStr) -> Result<(), String> {
    use nails_kexec::memfd;
    let unread = |e: std::io::Error| format!("this program's own file cannot be read: {e}");
    if !memfd::running_from_memfd().map_err(unread)? {
        return Ok(());
    }
    // The kernel named it after the descriptor it started from, a number. A
    // process list and process accounting show this name.
    nix::sys::prctl::set_name(c"nails").map_err(|e| unread(e.into()))?;
    let own = memfd::origin(Path::new(arg0), Path::new(memfd::SELF_EXE)).map_err(unread)?;
    if nix::unistd::geteuid().is_root() {
        Trusted::open(&own, 0)?;
    }
    nails_core::own_program::set(own);
    Ok(())
}

/// A command that runs a judged file, with the descriptor it runs from.
#[derive(Debug)]
pub(crate) struct Launch {
    /// The command; it runs only while this [`Launch`] lives.
    pub(crate) command: Command,
    _fd: Option<OwnedFd>,
}

impl Launch {
    /// The command, and the descriptor to keep until it has started.
    pub(crate) fn into_parts(self) -> (Command, Option<OwnedFd>) {
        (self.command, self._fd)
    }
}

#[cfg(test)]
impl From<Command> for Launch {
    fn from(command: Command) -> Self {
        Self { command, _fd: None }
    }
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
