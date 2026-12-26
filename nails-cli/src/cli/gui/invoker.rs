// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The desktop and session type of the terminal the launcher was typed in,
//! where the privilege tool did not pass them on.
//!
//! sudo keeps `XDG_CURRENT_DESKTOP` where its built-in list or the
//! distribution's sudoers keeps it (NixOS, Debian), and drops it where the
//! sudoers' own `env_keep` list leaves it out (Fedora), and Debian's drops
//! `XDG_SESSION_TYPE`. Where either is missing, the gate reads both from the
//! process that started the privilege tool: up from the launcher's
//! parent, past the privilege tool's own processes (whose effective uid is
//! root), to the first process that runs as the operator alone, real and
//! effective uid both the operator's, which is the operator's shell. It reads
//! that process's environment as it was started, once, and keeps it only when
//! the process's start time, read before its uid, is the same afterwards, so a
//! process id that ended and was used again in between does not count.
//!
//! Every read is of procfs, which keeps nothing on a disk, and none is a bus
//! call. Anything it cannot read, a process it does not find, a value that is
//! missing or not UTF-8, reads as not set: the gate's refusal then says so. The value stays the operator's, as the
//! one in the launcher's own environment is: a value they set only changes
//! what the gate tells them.

//!
//! A shell can be older than the desktop it types on: a tmux server of an
//! earlier login still hands out that login's values. The session's type is
//! therefore the one logind knows of the operator's session at the seat, and
//! a desktop whose session name there is another's refuses ([`live`],
//! [`contradicts`]). logind knows no `XDG_CURRENT_DESKTOP`, and no name at
//! all of some sessions.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;

/// Where logind keeps one file per session, in RAM.
pub(super) const SESSIONS: &str = "/run/systemd/sessions";

/// What logind knows of the operator's session at the seat.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Live {
    /// Its type, `wayland` or `x11`.
    pub(super) session_type: Option<String>,
    /// Its `XDG_SESSION_DESKTOP`, where the login manager set one.
    pub(super) desktop: Option<String>,
}

impl Live {
    /// What counts beside the shell's `desktop` and `session_type`: the
    /// session's own type before the shell's, and the session's desktop where
    /// the shell names another one.
    pub(super) fn over(
        self,
        desktop: Option<&str>,
        session_type: Option<String>,
    ) -> (Option<String>, Option<String>) {
        let other = self
            .desktop
            .filter(|live| desktop.is_some_and(|desktop| contradicts(desktop, live)));
        (self.session_type.or(session_type), other)
    }
}

/// `uid`'s active session at a seat, from logind's files in `sessions`;
/// nothing where there is none, or more than one.
pub(super) fn live(sessions: &Path, uid: u32) -> Live {
    let Ok(entries) = std::fs::read_dir(sessions) else {
        return Live::default();
    };
    let mut found = entries
        .flatten()
        .filter_map(|entry| regular(&entry.path()))
        .filter_map(|session| {
            let is = |name: &str| field(&session, name).filter(|value| !value.is_empty());
            let theirs = is("UID=")?.parse() == Ok(uid)
                && is("CLASS=")?.starts_with("user")
                && is("ACTIVE=")? == "1"
                && is("SEAT=").is_some();
            theirs.then(|| Live {
                session_type: is("TYPE=").map(str::to_string),
                desktop: is("DESKTOP=").map(str::to_string),
            })
        });
    match (found.next(), found.next()) {
        (Some(one), None) => one,
        _ => Live::default(),
    }
}

/// The text of the regular file at `path`; `None` for anything else, and for
/// a file that is gone.
///
/// logind before systemd 258 keeps a FIFO (`<session>.ref`) beside each
/// session's file, and a read of one never returns. The type is judged on the
/// open file, so nothing can take its place in between.
fn regular(path: &Path) -> Option<String> {
    let flags = OFlag::O_RDONLY | OFlag::O_NONBLOCK | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mut file = File::from(open(path, flags, Mode::empty()).ok()?);
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.read_to_string(&mut text).ok()?;
    Some(text)
}

/// Whether the session name `live` (`gnome`, `gnome-wayland`, `KDE`,
/// `plasma`) is of another desktop than every one `desktop`, an
/// `XDG_CURRENT_DESKTOP`, names.
fn contradicts(desktop: &str, live: &str) -> bool {
    let live = live.to_ascii_lowercase();
    !desktop.split(':').any(|name| {
        let name = name.to_ascii_lowercase();
        !name.is_empty()
            && (live.starts_with(&name) || (name == "kde" && live.starts_with("plasma")))
    })
}

/// How far up the gate looks: the launcher's parent, sudo and its monitor
/// process (`use_pty`), the operator's shell, with room to spare.
const MAX_ANCESTORS: usize = 8;

/// What the operator's shell holds of the session.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct SessionVars {
    /// `XDG_CURRENT_DESKTOP`.
    pub(super) desktop: Option<String>,
    /// `XDG_SESSION_TYPE`.
    pub(super) session_type: Option<String>,
}

/// The session variables of the first process up from `start` (under the
/// procfs at `proc`) that runs as `operator_uid` alone, or none.
pub(super) fn session_vars(proc: &Path, start: u32, operator_uid: u32) -> SessionVars {
    environ(proc, start, operator_uid)
        .map(|environ| SessionVars {
            desktop: value(&environ, b"XDG_CURRENT_DESKTOP"),
            session_type: value(&environ, b"XDG_SESSION_TYPE"),
        })
        .unwrap_or_default()
}

/// `XDG_CURRENT_DESKTOP` of that process, or `None`.
#[cfg(test)]
fn desktop(proc: &Path, start: u32, operator_uid: u32) -> Option<String> {
    session_vars(proc, start, operator_uid).desktop
}

/// The environment, as it was started, of the first process up from `start`
/// that runs as `operator_uid` alone. The process's start time is read
/// before its `status` and again after its environment: a process id that
/// ended and was taken again in between reads as none.
fn environ(proc: &Path, start: u32, operator_uid: u32) -> Option<Vec<u8>> {
    let mut pid = start;
    for _ in 0..MAX_ANCESTORS {
        let dir = proc.join(pid.to_string());
        let started = start_time(&std::fs::read_to_string(dir.join("stat")).ok()?)?;
        let status = std::fs::read_to_string(dir.join("status")).ok()?;
        if uids(&status)? == (operator_uid, operator_uid) {
            let environ = std::fs::read(dir.join("environ")).ok()?;
            let again = start_time(&std::fs::read_to_string(dir.join("stat")).ok()?)?;
            return (again == started).then_some(environ);
        }
        let parent = field(&status, "PPid:")?.trim().parse::<u32>().ok()?;
        if parent == 0 {
            return None;
        }
        pid = parent;
    }
    None
}

/// The value of `key` in a NUL-separated environment, when it is set to
/// valid, non-empty UTF-8.
fn value(environ: &[u8], key: &[u8]) -> Option<String> {
    environ.split(|byte| *byte == 0).find_map(|entry| {
        let rest = entry.strip_prefix(key)?.strip_prefix(b"=")?;
        let text = std::str::from_utf8(rest).ok()?;
        (!text.is_empty()).then(|| text.to_string())
    })
}

/// The first field of the `status` line named `name`.
fn field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status.lines().find_map(|line| line.strip_prefix(name))
}

/// The real and effective uid of a `status` file.
fn uids(status: &str) -> Option<(u32, u32)> {
    let mut ids = field(status, "Uid:")?.split_whitespace();
    let real = ids.next()?.parse().ok()?;
    let effective = ids.next()?.parse().ok()?;
    Some((real, effective))
}

/// The start time of a `stat` file: its 22nd field, counted after the
/// command name, which may hold spaces and parentheses itself.
fn start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // `rest` starts with field 3 (the state).
    rest.split_whitespace().nth(19)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;

    #[test]
    fn the_live_session_at_the_seat_names_its_type_and_desktop() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let session = |name: &str, text: &str| {
            fs::write(dir.path().join(name), text).expect("a session file");
        };
        assert_eq!(live(&dir.path().join("none"), 1000), Live::default());
        // The user's manager and an ssh login have no seat, a greeter is
        // another account's, and a session behind another is not active.
        session("2", "UID=1000\nACTIVE=1\nTYPE=unspecified\nCLASS=manager\n");
        session("3", "UID=1000\nACTIVE=1\nTYPE=tty\nCLASS=user\n");
        session("4", "UID=120\nACTIVE=1\nTYPE=x11\nCLASS=user\nSEAT=seat0\n");
        session(
            "5",
            "UID=1000\nACTIVE=0\nTYPE=x11\nCLASS=user\nSEAT=seat0\n",
        );
        assert_eq!(live(dir.path(), 1000), Live::default());
        session(
            "1",
            "# This is private data.\nUID=1000\nACTIVE=1\nTYPE=wayland\n\
             ORIGINAL_TYPE=tty\nCLASS=user\nSEAT=seat0\nDESKTOP=gnome\n",
        );
        // The session's FIFO, as Debian 13 has it. Its writer is open, so a
        // read of it would never end.
        let fifo = dir.path().join("1.ref");
        nix::unistd::mkfifo(&fifo, Mode::S_IRWXU).expect("a FIFO");
        let _writer = fs::File::options()
            .read(true)
            .write(true)
            .open(&fifo)
            .expect("open");
        let (send, done) = std::sync::mpsc::channel();
        let sessions = dir.path().to_path_buf();
        std::thread::spawn(move || send.send(live(&sessions, 1000)));
        let one = done
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the look read the FIFO");
        // The controls: the FIFO opens, and only a regular file is read.
        assert!(fifo.exists());
        assert_eq!(regular(&fifo), None);
        assert_eq!(regular(&dir.path().join("gone")), None);
        assert!(regular(&dir.path().join("1")).is_some());
        assert_eq!(one.session_type.as_deref(), Some("wayland"));
        assert_eq!(one.desktop.as_deref(), Some("gnome"));
        session(
            "6",
            "UID=1000\nACTIVE=1\nTYPE=x11\nCLASS=user\nSEAT=seat1\n",
        );
        assert_eq!(live(dir.path(), 1000), Live::default());
    }

    #[test]
    fn a_session_of_another_desktop_contradicts_an_old_shells_name() {
        for (desktop, live) in [
            ("GNOME", "gnome"),
            ("GNOME", "gnome-wayland"),
            ("ubuntu:GNOME", "ubuntu"),
            ("KDE", "KDE"),
            ("KDE", "plasma"),
        ] {
            assert!(!contradicts(desktop, live), "{desktop} {live}");
        }
        for (desktop, live) in [
            ("GNOME", "KDE"),
            ("GNOME", "plasma"),
            ("KDE", "gnome"),
            ("", "x"),
        ] {
            assert!(contradicts(desktop, live), "{desktop} {live}");
        }
    }

    #[test]
    fn the_session_at_the_seat_counts_before_the_shell() {
        let some = |text: &str| Some(text.to_string());
        let live = |kind: &str, desktop: &str| Live {
            session_type: some(kind),
            desktop: some(desktop),
        };
        let old = live("x11", "plasma").over(Some("GNOME"), some("wayland"));
        assert_eq!(old, (some("x11"), some("plasma")));
        let same = live("wayland", "gnome").over(Some("GNOME"), None);
        assert_eq!(same, (some("wayland"), None));
        let unknown = Live::default().over(Some("GNOME"), some("wayland"));
        assert_eq!(unknown, (some("wayland"), None), "logind knows no session");
    }

    /// A fake procfs with one process per `(pid, ppid, real, effective, environ)`.
    fn proc_tree(processes: &[(u32, u32, u32, u32, &[u8])]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a temporary directory");
        for &(pid, ppid, real, effective, environ) in processes {
            let dir = root.path().join(pid.to_string());
            fs::create_dir(&dir).expect("a process directory");
            fs::write(
                dir.join("status"),
                format!(
                    "Name:\tx\nPPid:\t{ppid}\nUid:\t{real}\t{effective}\t{effective}\t{effective}\n"
                ),
            )
            .expect("status");
            fs::write(
                dir.join("stat"),
                format!("{pid} (a (b) c) S {ppid} 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 4242 0 0\n"),
            )
            .expect("stat");
            fs::write(dir.join("environ"), environ).expect("environ");
        }
        root
    }

    #[test]
    fn the_operators_shell_above_sudo_and_its_monitor_names_the_desktop() {
        let tree = proc_tree(&[
            // sudo's monitor, sudo (setuid: real uid the operator's), the shell.
            (30, 20, 0, 0, b"PATH=/bin\0"),
            (20, 10, 1000, 0, b"XDG_CURRENT_DESKTOP=WRONG\0"),
            (
                10,
                1,
                1000,
                1000,
                b"HOME=/home/a\0XDG_CURRENT_DESKTOP=KDE\0LANG=C\0",
            ),
        ]);
        assert_eq!(desktop(tree.path(), 30, 1000).as_deref(), Some("KDE"));
    }

    #[test]
    fn the_session_type_comes_from_the_same_shell() {
        let tree = proc_tree(&[
            (20, 10, 1000, 0, b"XDG_SESSION_TYPE=x11\0"),
            (
                10,
                1,
                1000,
                1000,
                b"XDG_CURRENT_DESKTOP=GNOME\0XDG_SESSION_TYPE=wayland\0",
            ),
        ]);
        let vars = session_vars(tree.path(), 20, 1000);
        assert_eq!(vars.desktop.as_deref(), Some("GNOME"));
        assert_eq!(vars.session_type.as_deref(), Some("wayland"));
    }

    #[test]
    fn another_accounts_process_is_passed_by_and_none_found_is_none() {
        let tree = proc_tree(&[
            (30, 20, 0, 0, b""),
            (20, 1, 1001, 1001, b"XDG_CURRENT_DESKTOP=GNOME\0"),
        ]);
        assert_eq!(desktop(tree.path(), 30, 1000), None);
    }

    #[test]
    fn a_missing_empty_or_invalid_value_and_an_unreadable_process_are_none() {
        for environ in [
            &b"HOME=/x\0"[..],
            b"XDG_CURRENT_DESKTOP=\0",
            b"XDG_CURRENT_DESKTOP=\xff\0",
        ] {
            let tree = proc_tree(&[(10, 1, 1000, 1000, environ)]);
            assert_eq!(desktop(tree.path(), 10, 1000), None, "{environ:?}");
        }
        let tree = proc_tree(&[(10, 1, 1000, 1000, b"XDG_CURRENT_DESKTOP=KDE\0")]);
        assert_eq!(desktop(tree.path(), 11, 1000), None);
        fs::remove_file(tree.path().join("10/environ")).expect("remove");
        assert_eq!(desktop(tree.path(), 10, 1000), None);
    }

    #[test]
    fn a_key_that_only_starts_with_the_name_does_not_count() {
        let tree = proc_tree(&[(10, 1, 1000, 1000, b"XDG_CURRENT_DESKTOP_X=KDE\0")]);
        assert_eq!(desktop(tree.path(), 10, 1000), None);
    }

    #[test]
    fn the_start_time_is_read_after_the_command_name() {
        assert_eq!(
            start_time("7 (a) b) c) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99 0\n"),
            Some(99)
        );
        assert_eq!(start_time("7 (a) S 1"), None);
    }

    #[test]
    fn the_walk_ends_at_the_top_and_after_its_bound() {
        // A chain longer than the bound, all root.
        let chain: Vec<(u32, u32, u32, u32, &[u8])> =
            (2..20).map(|pid| (pid, pid - 1, 0, 0, &b""[..])).collect();
        let tree = proc_tree(&chain);
        assert_eq!(desktop(tree.path(), 19, 1000), None);
        let tree = proc_tree(&[(5, 0, 0, 0, b"")]);
        assert_eq!(desktop(tree.path(), 5, 1000), None);
    }
}
