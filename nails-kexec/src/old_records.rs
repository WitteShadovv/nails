// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the system's loggers kept on a disk before they were turned off.
//!
//! `log-journal`, `log-syslog` and `log-audit` refuse a logger that writes
//! now. Turned off, it leaves its files where they are, and with them each
//! command that ran under sudo while it wrote, the unlock and the mount of the
//! volume among them. The records of a program such as sysstat
//! ([`crate::activity`]) stay as well, and can date each time it was open.
//! `check` names those files. Their names alone are read, through the reader
//! that changes no access time: whether one names the volume is not looked
//! at, and the note says so.

use nails_sys::decoy;
use nails_sys::mountinfo::{self, MountEntry};
use nails_sys::nomount;
use rustix::fs::{CWD, FileType, StatxFlags};
use std::io;
use std::path::{Path, PathBuf};

/// Where the loggers keep their files, below the root.
const LOG_DIR: &str = "var/log";
/// The files right in [`LOG_DIR`] that a syslog daemon writes by the rules it
/// is installed with, each up to its first `.` or `-` (so `auth` is `auth.log`
/// and `auth.log.2.gz`): rsyslog's of Debian, Ubuntu and Fedora, syslog-ng's
/// of Debian and Arch, and NixOS's syslogd and rsyslogd. The kernel's lines
/// (`kern.log`) date each mount of the volume. Left out is Fedora's
/// `boot.log`, which plymouth writes on every desktop, without rsyslog too.
const SYSLOG_FILES: [&str; 25] = [
    "acpid",
    "auth",
    "cron",
    "crond",
    "daemon",
    "debug",
    "dhcpd",
    "error",
    "errors",
    "everything",
    "iptables",
    "kern",
    "kernel",
    "lpr",
    "mail",
    "maillog",
    "messages",
    "news",
    "ppp",
    "secure",
    "spooler",
    "syslog",
    "user",
    "uucp",
    "warn",
];
/// The audit daemon's.
const AUDIT_FILE: &str = "audit.log";

/// Whether `name` is `log`, with an ending or rotated.
fn is_log(name: &str, log: &str) -> bool {
    name.split(['.', '-']).next() == Some(log)
}

/// Whether `path` is a directory (syslog-ng keeps one of its name). What
/// cannot be told is none, and stays named.
fn is_dir(path: &Path) -> bool {
    decoy::look_kept(path, false, StatxFlags::TYPE)
        .unwrap_or_else(|| rustix::fs::statx(CWD, path, nomount::flags(false), StatxFlags::TYPE))
        .is_ok_and(|stat| FileType::from_raw_mode(stat.stx_mode.into()) == FileType::Directory)
}

/// The names in `dir`, none when it does not exist or is on a file system of
/// `mounts` that keeps nothing past a power-off.
pub(crate) fn names(mounts: &[MountEntry], dir: &Path) -> io::Result<Vec<String>> {
    let on = dir.ancestors().find_map(|at| mountinfo::top_mount_at(mounts, at));
    if on.is_some_and(|mount| crate::pre_entry::VOLATILE.contains(&mount.fstype.as_str())) {
        return Ok(Vec::new());
    }
    match decoy::names(dir) {
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => {
            Ok(Vec::new())
        }
        names => Ok(names?.iter().map(|name| name.to_string_lossy().into_owned()).collect()),
    }
}

/// The logs below `log` ([`LOG_DIR`]) that are on a disk: the journal's
/// directory when it holds a journal file, and each file of a syslog or audit
/// daemon.
fn found(mounts: &[MountEntry], log: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let journal = log.join("journal");
    let is_journal = |name: &String| name.ends_with(".journal") || name.ends_with(".journal~");
    for name in names(mounts, &journal)? {
        if is_journal(&name) || names(mounts, &journal.join(&name))?.iter().any(is_journal) {
            found.push(journal.clone());
            break;
        }
    }
    let syslog = |name: &String| SYSLOG_FILES.iter().any(|log| is_log(name, log));
    let named = names(mounts, log)?;
    let files = named.iter().filter(|name| syslog(name)).map(|name| log.join(name));
    found.extend(files.filter(|path| !is_dir(path)));
    let audit = log.join("audit");
    if names(mounts, &audit)?.iter().any(|name| name.starts_with(AUDIT_FILE)) {
        found.push(audit);
    }
    Ok(found)
}

/// The note about the logs `found`, none without one.
fn note(found: &[PathBuf]) -> Option<String> {
    let shown: Vec<String> =
        found.iter().map(|path| path.to_string_lossy().escape_debug().to_string()).collect();
    (!shown.is_empty()).then(|| {
        format!(
            "logs from before are on this system's disk: {}. This check did not read them. If \
             you ever unlocked the volume or ran this program while that logging was on, they can \
             show when, and most hold those commands with the volume's path. Turning the logging \
             off does not remove them. Once it is off, delete them (sudo rm -r, with those \
             paths). On an SSD, or on a file system with snapshots, deleted data can stay readable",
            shown.join(", ")
        )
    })
}

/// Every logger's and collector's files below `root` that are on a disk.
fn all(mounts: &[MountEntry], root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut logs = found(mounts, &root.join(LOG_DIR))?;
    logs.extend(crate::activity::kept(mounts, root)?);
    Ok(logs)
}

/// What to say about the logs this system kept before, none when it has none
/// on a disk.
pub fn check() -> Option<String> {
    mountinfo::read_mountinfo().and_then(|mounts| all(&mounts, Path::new("/"))).map_or_else(
        |e| Some(format!("cannot look for logs from before on this system: {e}")),
        |found| note(&found),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str) {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
        std::fs::write(path, b"x").expect("write");
    }

    #[test]
    fn every_loggers_files_are_named_and_no_other() {
        let dir = tempfile::tempdir().expect("a directory");
        let log = dir.path();
        assert_eq!(note(&found(&[], log).expect("read")), None);
        for name in [
            "dpkg.log",
            "syslogs",
            "authority",
            "boot.log",
            "journal/ab/notes",
            "audit/other",
            "syslog-ng/notes",
        ] {
            write(log, name);
        }
        assert_eq!(note(&found(&[], log).expect("read")), None, "none is a log of these");
        let logs = [
            "auth.log",
            "auth.log.2.gz",
            "everything.log",
            "kern.log",
            "kern.log.1",
            "mail.err",
            "messages",
            "secure-20261201",
            "syslog.1",
            "warn",
        ];
        logs.iter().for_each(|name| write(log, name));
        write(log, "journal/ab/system.journal");
        write(log, "audit/audit.log.1");
        let found = found(&[], log).expect("read");
        let mut wanted = vec![log.join("journal")];
        wanted.extend(logs.map(|name| log.join(name)));
        wanted.push(log.join("audit"));
        assert_eq!(found, wanted);
        let note = note(&found).expect("a note");
        assert!(note.contains("auth.log.2.gz") && note.contains("sudo rm -r"), "{note}");
        assert!(note.contains("SSD"), "{note}");
    }

    #[test]
    fn the_samples_of_a_collector_that_is_off_are_named_too() {
        let dir = tempfile::tempdir().expect("a directory");
        write(dir.path(), "var/log/auth.log");
        write(dir.path(), "var/log/sysstat/sa25");
        let note = note(&all(&[], dir.path()).expect("read")).expect("a note");
        for log in ["var/log/auth.log", "var/log/sysstat"] {
            assert!(note.contains(&dir.path().join(log).display().to_string()), "{log}: {note}");
        }
    }

    /// The command that deletes them in the guide takes the same files.
    #[test]
    fn the_guides_command_names_the_same_files() {
        let guide = include_str!("../../docs/kexec-refusals.md");
        let names = SYSLOG_FILES.join("|");
        assert!(guide.contains(&format!("-regex '/var/log/({names})([.-].*)?'")), "{names}");
    }

    #[test]
    fn logs_in_ram_are_none() {
        let dir = tempfile::tempdir().expect("a directory");
        write(dir.path(), "auth.log");
        let table = |fstype: &str| {
            let line = format!("1 0 0:1 / / rw - {fstype} none rw\n");
            mountinfo::parse_mountinfo(line.as_bytes())
        };
        assert_eq!(found(&table("tmpfs"), dir.path()).expect("read"), Vec::<PathBuf>::new());
        assert_eq!(found(&table("ext4"), dir.path()).expect("read").len(), 1);
    }

    #[test]
    fn a_directory_that_does_not_read_is_an_error_and_not_a_clean_answer() {
        let dir = tempfile::tempdir().expect("a directory");
        std::os::unix::fs::symlink("journal", dir.path().join("journal")).expect("a loop");
        assert!(found(&[], dir.path()).is_err());
    }

    /// The names are read without an access time of the directories.
    #[test]
    fn the_look_dates_nothing() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().expect("a directory");
        write(dir.path(), "journal/ab/system.journal");
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
        let dirs = [dir.path().to_path_buf(), dir.path().join("journal")];
        for at in &dirs {
            let times = std::fs::FileTimes::new().set_accessed(old);
            std::fs::File::open(at).expect("open").set_times(times).expect("times");
        }
        assert_eq!(found(&[], dir.path()).expect("read").len(), 1);
        for at in &dirs {
            assert_eq!(std::fs::metadata(at).expect("stat").atime(), 1000, "{}", at.display());
        }
    }
}
