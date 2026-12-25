// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The checks of the window before the entry that read what runs now, not
//! what a unit's name or a setting promises. Each refusal comes while the
//! volume is still open, says what it found and what to do, and has an
//! identifier of its own:
//!
//! - `log-journal`: the journal daemon, the holder of the journal's own
//!   socket, holds a file open for writing on a file system that is no RAM
//!   file system ([`VOLATILE`]): a persistent journal records the entry and
//!   the shutdown.
//! - `log-syslog`: a syslog daemon runs. Its fact is one of: a process holds
//!   the socket the journal forwards to (`/run/systemd/journal/syslog`,
//!   systemd's own listener counts, since the daemon starts on the first
//!   message); a process other than the journal and systemd holds the
//!   `/dev/log` socket; or a process other than the journal reads a journal
//!   file while it holds a file open for writing on a disk (rsyslog's
//!   `imjournal`).
//! - `log-audit`: a process other than the journal and systemd holds an
//!   audit netlink socket and a file open for writing on a disk.
//! - `log-accounting`: BSD process accounting is on: the kernel writes a
//!   dated record of every program that ends, `activate`'s and `cryptsetup`'s
//!   among them, and no process holds that file. Its fact is an active unit
//!   that switches it on ([`ACCOUNTING_UNITS`]), or an accounting file
//!   ([`ACCOUNTING_FILES`]) that grew while a program this check started
//!   ended. Or `atop` runs as a daemon and holds its raw log open on a disk:
//!   it writes the running programs with their command lines there, a last
//!   time as the decoy shuts down. `atopacctd` alone keeps its files in
//!   `/run`, and refuses only when it holds one open for writing on a disk.
//! - `watch-mark`: an inotify or fanotify mark on the volume's file system:
//!   on one of its files, on the file system, or on a mount of it. A file
//!   manager's window, an indexer, `clamonacc` and EDR agents each hold one,
//!   and each would read the volume's names or files into the decoy's
//!   memory and its logs.
//! - `fapolicyd`: fapolicyd runs, or systemd starts it at boot. It sees
//!   every file opened after the unlock and may log it, so it must be off
//!   for good before the unlock: stopping it after the mount comes too late.
//! - `smartd-log`: smartd keeps a log of the drive's counters (attribute
//!   files `attrlog.*` in [`SMARTD_DIR`], or a running smartd that names
//!   one with `-A`): the decoy's next start appends a row whose written-data
//!   counter moved by what no decoy record explains. Its saved state counts
//!   the same (state files `*.state` and their previous copies `*.state~`
//!   in [`SMARTD_DIR`], or a running smartd that names a prefix with `-s`):
//!   each holds the drive's counters, power-on hours among them, as of a
//!   time its write dates, so the drive's hours since then measure what no
//!   decoy record explains. So does the JSON state of a smartd after 7.5
//!   (`-j`), where a running one names a place for it or has a default one.
//!   A running smartd that names no place still writes where its build has a
//!   default one (Debian's and Ubuntu's do, for `-A` and `-s`; Fedora's,
//!   Arch's and NixOS's have none), at the latest when it stops: its
//!   program's own help text tells ([`smartd_defaults`]).
//! - `secret-store`: a saved passphrase in a user's keyring: GNOME's
//!   keyring files hold the attribute name of gvfs's LUKS passwords
//!   (`gvfs-luks-uuid`, of the schema `org.gnome.GVfs.Luks.Password`) in
//!   clear, and KWallet's files the MD5 of each folder's name (the folder
//!   `SolidLuks`). A home's keyring is looked into with `O_NOATIME`,
//!   never across a mount, and a home on an idle automount refuses.
//!
//! - `mount-elsewhere`: run in a mount namespace of its own (the daily
//!   line of docs/kexec-preview.md), the volume is also mounted in the
//!   system's first namespace, as a desktop's automount does. This
//!   namespace's own mount table does not show that mount. `activate` asks
//!   once more after the question, right before the close.
//!
//! What these checks do not see: a logger in a network namespace of its
//! own (the sockets are read from this one's), a daemon that closes its
//! log file between writes and holds none of the inputs above, keyrings
//! of other formats (libsecret's own file, KeePassXC), and a mark held by
//! a process that ended between the reading and the close.

use crate::Refusal;
use nails_fence::sysfs::DevNum;
use nails_sys::decoy;
use nails_sys::mountinfo::{self, MountEntry};
use nails_sys::noatime::with_noatime;
use nails_sys::tools;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The journal's own socket: its holder, other than systemd, is the journal.
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
/// The socket the journal forwards to a syslog daemon.
pub const SYSLOG_SOCKET: &str = "/run/systemd/journal/syslog";
/// The syslog sockets programs write to.
pub const DEV_LOG: [&str; 2] = ["/dev/log", "/run/systemd/journal/dev-log"];
/// `NETLINK_AUDIT`.
pub const NETLINK_AUDIT: u32 = 9;
/// The file systems that keep nothing past a power-off.
pub const VOLATILE: [&str; 17] = [
    "tmpfs",
    "ramfs",
    "devtmpfs",
    "proc",
    "sysfs",
    "devpts",
    "mqueue",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "bpf",
    "configfs",
    "hugetlbfs",
    "fusectl",
    "binfmt_misc",
];
/// The units that switch process accounting on: Debian's and Ubuntu's, and
/// Fedora's.
pub const ACCOUNTING_UNITS: [&str; 2] = ["acct.service", "psacct.service"];
/// Where those units, and `accton`'s own default, have the kernel write its
/// accounting records.
pub const ACCOUNTING_FILES: [&str; 3] =
    ["/var/log/account/pacct", "/var/account/pacct", "/var/log/pacct"];
/// The daemons that keep dated lists of programs in files of their own.
const ATOP: [&str; 2] = ["atop", "atopacctd"];
/// Where smartd keeps its attribute logs and its saved state.
pub const SMARTD_DIR: &str = "/var/lib/smartmontools";
/// The attribute name of gvfs's LUKS passwords in a GNOME keyring file.
pub const GVFS_LUKS: &[u8] = b"gvfs-luks-uuid";
/// The MD5 of `SolidLuks`, the KWallet folder of saved LUKS passwords.
pub const SOLID_LUKS_MD5: [u8; 16] = [
    0x1c, 0x72, 0x08, 0x7d, 0xc1, 0x21, 0x6c, 0x1a, 0xc8, 0x0a, 0x98, 0xa5, 0xb0, 0x76, 0x2b, 0x58,
];
/// `AUTOFS_SUPER_MAGIC`.
const AUTOFS: rustix::fs::FsWord = 0x0187;
/// The largest keyring file read.
const KEYRING_MAX: u64 = 64 << 20;

const LATER: &str = "then restart this computer, and unlock the volume only after that";

/// A refusal's text with its remedy.
fn with_fix(text: String, fix: &str) -> String {
    format!("{text}; {fix}")
}

/// What is watched: a file system by its device, or a mount by its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum On {
    /// A file of the file system, or the whole of it.
    Device(DevNum),
    /// A mount, by its id in the holder's mount table.
    Mount(i32),
}

/// A mark, as its holder's `fdinfo` shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    /// `inotify` or `fanotify`.
    pub kind: &'static str,
    /// What it marks.
    pub on: On,
    /// The inode it marks, for a mark on one file (`ino:`).
    pub ino: Option<u64>,
}

/// The volume the marks are judged for: its device, and the inode of its
/// mount's root directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// The device it is mounted from.
    pub dev: DevNum,
    /// The inode of the directory at its mount point.
    pub root_ino: u64,
}

/// An open file of a process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fd {
    /// The link's target.
    pub target: String,
    /// The open flags (`fdinfo`'s `flags`).
    pub flags: u32,
    /// The mount it is on (`fdinfo`'s `mnt_id`).
    pub mnt_id: Option<i32>,
    /// Its marks, for an inotify or fanotify descriptor.
    pub marks: Vec<Mark>,
}

/// A process, as `/proc` shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Process {
    /// Its pid.
    pub pid: u32,
    /// Its program's file name, or its `comm` for a kernel thread.
    pub name: String,
    /// Its arguments.
    pub cmdline: Vec<String>,
    /// Its open files.
    pub fds: Vec<Fd>,
    /// Its mount table by id: the file system type and the device, read only
    /// for a process the checks judge.
    pub mounts: BTreeMap<i32, (String, DevNum)>,
    /// For smartd, the kinds of record its build writes with no option
    /// ([`smartd_defaults`]).
    pub defaults: Vec<&'static str>,
}

/// The sockets that carry logs, by inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    /// Unix sockets bound to a log path, with the path.
    pub unix: BTreeMap<u64, String>,
    /// Audit netlink sockets.
    pub audit: BTreeSet<u64>,
}

impl Inputs {
    /// The log paths `process` holds the sockets of.
    fn paths(&self, process: &Process) -> BTreeSet<&str> {
        process
            .fds
            .iter()
            .filter_map(|fd| socket_inode(&fd.target))
            .filter_map(|inode| self.unix.get(&inode).map(String::as_str))
            .collect()
    }

    /// Whether `process` holds an audit socket.
    fn audit(&self, process: &Process) -> bool {
        let mut inodes = process.fds.iter().filter_map(|fd| socket_inode(&fd.target));
        inodes.any(|inode| self.audit.contains(&inode))
    }
}

/// The inode of a socket's link target, `socket:[<inode>]`.
pub fn socket_inode(target: &str) -> Option<u64> {
    target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// The log sockets in `unix` (the text of `/proc/net/unix`) and `netlink`
/// (of `/proc/net/netlink`).
pub fn inputs(unix: &str, netlink: &str) -> Inputs {
    let mut found = Inputs::default();
    for line in unix.lines().skip(1) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let (Some(inode), Some(path)) = (fields.get(6), fields.get(7)) else { continue };
        let logs = DEV_LOG.contains(path) || [JOURNAL_SOCKET, SYSLOG_SOCKET].contains(path);
        if let (true, Ok(inode)) = (logs, inode.parse()) {
            found.unix.insert(inode, (*path).to_owned());
        }
    }
    for line in netlink.lines().skip(1) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let audit = fields.get(1).and_then(|eth| eth.parse::<u32>().ok()) == Some(NETLINK_AUDIT);
        if let (true, Some(Ok(inode))) = (audit, fields.last().map(|i| i.parse())) {
            found.audit.insert(inode);
        }
    }
    found
}

/// The kernel's device number in `fdinfo` (`MAJOR << 20 | MINOR`), in hex.
fn kernel_dev(hex: &str) -> Option<DevNum> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(DevNum { major: raw >> 20, minor: raw & 0xf_ffff })
}

/// The value of `key:` among the words of `line`.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_ascii_whitespace().find_map(|word| word.strip_prefix(key)?.strip_prefix(':'))
}

/// The value of the line `key:` of an `fdinfo` text.
fn general<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| Some(line.strip_prefix(key)?.strip_prefix(':')?.trim()))
}

/// The flags, the mount and the marks of an `fdinfo` text. Flags that do not
/// parse count as a file open for writing, and a mark line that does not
/// parse as a mark on an unknown mount (`-1`): both refuse.
pub fn fdinfo(text: &str) -> (u32, Option<i32>, Vec<Mark>) {
    let flags = general(text, "flags").and_then(|v| u32::from_str_radix(v, 8).ok());
    let flags = flags.unwrap_or(0o2);
    let mnt_id = general(text, "mnt_id").and_then(|v| v.parse().ok());
    let mut marks = Vec::new();
    for line in text.lines() {
        let kind = match line.split_ascii_whitespace().next() {
            Some("inotify") => "inotify",
            Some("fanotify") => "fanotify",
            _ => continue,
        };
        let device = field(line, "sdev").and_then(kernel_dev).map(On::Device);
        let mount = field(line, "mnt_id").and_then(|id| i32::from_str_radix(id, 16).ok());
        let on = device.or(mount.map(On::Mount)).unwrap_or(On::Mount(-1));
        if kind == "fanotify" && field(line, "flags").is_some() {
            // The group's own line (`flags:`, `event-flags:`).
            continue;
        }
        let ino = field(line, "ino").and_then(|ino| u64::from_str_radix(ino, 16).ok());
        marks.push(Mark { kind, on, ino });
    }
    (flags, mnt_id, marks)
}

/// The mount table of a `mountinfo` text, by id.
pub fn mounts(entries: &[MountEntry]) -> BTreeMap<i32, (String, DevNum)> {
    let parse = |entry: &MountEntry| {
        Some((entry.mount_id, (entry.fstype.clone(), DevNum::parse(&entry.dev).ok()?)))
    };
    entries.iter().filter_map(parse).collect()
}

/// The files `process` holds open for writing on a file system that keeps
/// them past a power-off; a file on a mount not in its table counts.
fn disk_files(process: &Process) -> Vec<&str> {
    let on_disk = |fd: &&Fd| {
        let volatile = fd.mnt_id.and_then(|id| process.mounts.get(&id));
        let volatile = volatile.is_some_and(|(fstype, _)| VOLATILE.contains(&fstype.as_str()));
        fd.target.starts_with('/')
            && !fd.target.starts_with("/memfd:")
            && fd.flags & 0o3 != 0
            && !volatile
    };
    process.fds.iter().filter(on_disk).map(|fd| fd.target.as_str()).collect()
}

/// Whether `process` reads a journal file.
fn reads_journal(process: &Process) -> bool {
    process.fds.iter().any(|fd| {
        let target = fd.target.trim_end_matches(" (deleted)");
        target.ends_with(".journal") || target.ends_with(".journal~")
    })
}

/// Why `process` keeps a log on a disk, by the log sockets it holds
/// (`inputs`): an identifier and a text.
fn logger(process: &Process, inputs: &Inputs) -> Option<(&'static str, String)> {
    let held = inputs.paths(process);
    let files = disk_files(process);
    let who = format!("{} (process {})", process.name.escape_debug(), process.pid);
    let first = files.first().map(|file| file.escape_debug());
    if held.contains(SYSLOG_SOCKET) {
        let text = format!("{who} takes the messages the journal forwards to a syslog daemon");
        return Some(("log-syslog", text));
    }
    // systemd holds the journal's sockets for the journal.
    if process.pid == 1 {
        return None;
    }
    if held.contains(JOURNAL_SOCKET) {
        return first
            .map(|file| ("log-journal", format!("{who} keeps the journal on a disk ({file})")));
    }
    if DEV_LOG.iter().any(|path| held.contains(path)) {
        return Some(("log-syslog", format!("{who} takes the messages sent to /dev/log")));
    }
    let file = first?;
    if reads_journal(process) {
        return Some((
            "log-syslog",
            format!("{who} reads the journal and writes to a disk ({file})"),
        ));
    }
    inputs.audit(process).then(|| {
        ("log-audit", format!("{who} reads the audit records and writes to a disk ({file})"))
    })
}

/// The loggers among `processes` that keep a record on a disk.
pub fn judge_logs(processes: &[Process], inputs: &Inputs) -> Vec<Refusal> {
    // What each wrote before stays on the disk when it is off.
    let fix = |off: &str, kept: &str| {
        format!(
            "{off}, then restart this computer, delete what it kept so far ({kept}), since that \
             holds the commands you ran with sudo, the volume's path among them, and unlock the \
             volume only after that; on an SSD deleted data can stay readable"
        )
    };
    let journal_fix = fix(
        "set Storage=volatile in journald's settings (journald.conf or a drop-in)",
        "sudo rm -r /var/log/journal",
    );
    let syslog_fix = fix(
        "stop and disable that program and its socket",
        "its files in /var/log, the rotated ones too: auth.log, syslog, kern.log, messages, secure \
         and the others that `check` names",
    );
    let audit_fix = fix("stop and disable the audit daemon", "sudo rm -r /var/log/audit");
    let mut refused = Vec::new();
    for (id, text) in processes.iter().filter_map(|process| logger(process, inputs)) {
        refused.push(match id {
            "log-journal" => Refusal::new("log-journal", with_fix(text, &journal_fix)),
            "log-audit" => Refusal::new("log-audit", with_fix(text, &audit_fix)),
            _ => Refusal::new("log-syslog", with_fix(text, &syslog_fix)),
        });
    }
    refused
}

/// The marks among `processes` on the file system of the volume `target`.
///
/// One mark passes: an inotify watch on the directory at the volume's mount
/// point itself. A desktop's trash monitor (gvfsd-trash) puts one on the
/// root of every mount it may read, which reports only a change of the
/// names right in that directory, and the entry changes none. A watch on
/// anything inside the volume, a fanotify mark of any kind and a mark on
/// a mount that cannot be told all refuse.
pub fn judge_marks(processes: &[Process], target: Target) -> Vec<Refusal> {
    const FIX: &str = "close that window, end that program or stop it from watching the volume \
                       (a file manager, an indexer, a scanner); the daily line in a private \
                       mount namespace keeps the desktop from seeing the mount; then try again";
    let mut refused = Vec::new();
    for process in processes {
        let on_volume = |mark: &&Mark| match mark.on {
            On::Device(dev) if dev != target.dev => false,
            On::Device(_) => !(mark.kind == "inotify" && mark.ino == Some(target.root_ino)),
            On::Mount(id) => process.mounts.get(&id).is_none_or(|(_, dev)| *dev == target.dev),
        };
        let mut marks = process.fds.iter().flat_map(|fd| &fd.marks);
        if let Some(mark) = marks.find(on_volume) {
            let text = format!(
                "{} (process {}) watches the volume's file system (an {} mark)",
                process.name.escape_debug(),
                process.pid,
                mark.kind
            );
            refused.push(Refusal::new("watch-mark", with_fix(text, FIX)));
        }
    }
    refused
}

/// fapolicyd among `processes`, or `unit_state` (its unit's
/// `UnitFileState`, `None` when systemd did not answer) other than off.
pub fn judge_fapolicyd(processes: &[Process], unit_state: Option<&str>) -> Option<Refusal> {
    let fix = format!("turn it off for good (systemctl disable --now fapolicyd), {LATER}");
    let off = |state: &str| matches!(state.trim(), "" | "disabled" | "masked" | "masked-runtime");
    let text = if let Some(p) = processes.iter().find(|p| p.name == "fapolicyd") {
        format!("fapolicyd (process {}) runs and sees every file opened", p.pid)
    } else {
        match unit_state {
            Some(state) if off(state) => return None,
            Some(state) => format!("systemd starts fapolicyd at boot ({})", state.trim()),
            None => "systemd does not say whether it starts fapolicyd".to_owned(),
        }
    };
    Some(Refusal::new("fapolicyd", with_fix(text, &fix)))
}

/// The value of a smartd option, its short form `short` (`-A`) or its long
/// form `long` (`--attributelog`), on the command line `cmdline`.
fn smartd_option<'a>(cmdline: &'a [String], short: &str, long: &str) -> Option<&'a str> {
    let mut words = cmdline.iter().skip(1).map(String::as_str);
    while let Some(word) = words.next() {
        if let Some(value) = word.strip_prefix(long).and_then(|v| v.strip_prefix('=')) {
            return Some(value);
        }
        if word == short || word == long {
            return words.next();
        }
        if let Some(value) = word.strip_prefix(short).filter(|v| !v.is_empty()) {
            return Some(value);
        }
    }
    None
}

/// The attribute log prefix of a smartd command line, `-A` or
/// `--attributelog`.
pub fn attribute_log(cmdline: &[String]) -> Option<&str> {
    smartd_option(cmdline, "-A", "--attributelog")
}

/// The saved state prefix of a smartd command line, `-s` or
/// `--savestates`.
pub fn saved_state(cmdline: &[String]) -> Option<&str> {
    smartd_option(cmdline, "-s", "--savestates")
}

/// The JSON state prefix of a smartd command line, `-j` or `--jsonstate`,
/// which smartd has in no release up to 7.5.
pub fn json_state(cmdline: &[String]) -> Option<&str> {
    smartd_option(cmdline, "-j", "--jsonstate")
}

/// smartd's kinds of record, by the ending of their files.
const SMARTD_KINDS: [&str; 3] = ["csv", "state", "json"];
/// The kinds a smartd whose program does not read counts as writing: those
/// every release has the options for.
const SMARTD_UNREAD: [&str; 2] = ["csv", "state"];

/// The kinds of record a smartd whose program holds `program` writes with no
/// option: its help text ends the line of each default place with
/// `MODEL-SERIAL.TYPE.<kind>]`, and has no such line for a kind without one.
pub fn smartd_defaults(program: &[u8]) -> Vec<&'static str> {
    let shown = |kind: &&str| holds(program, format!("MODEL-SERIAL.TYPE.{kind}]").as_bytes());
    SMARTD_KINDS.into_iter().filter(shown).collect()
}

/// The largest program file read as a smartd's: every build is far below it.
/// Any account can run a file of any size under that name.
const SMARTD_MAX: u64 = 64 << 20;

/// [`smartd_defaults`] of the program file `exe` (`/proc/<pid>/exe`), read
/// with `O_NOATIME`; [`SMARTD_UNREAD`] when it does not read or is larger
/// than [`SMARTD_MAX`].
fn defaults_of(exe: &Path) -> Vec<&'static str> {
    let read = || -> io::Result<Vec<u8>> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC;
        let fd = with_noatime(|more| rustix::fs::open(exe, flags | more, Mode::empty()))?;
        let mut bytes = Vec::new();
        std::fs::File::from(fd).take(SMARTD_MAX + 1).read_to_end(&mut bytes)?;
        if !u64::try_from(bytes.len()).is_ok_and(|read| read <= SMARTD_MAX) {
            return Err(io::Error::other("larger than a smartd"));
        }
        Ok(bytes)
    };
    read().map_or_else(|_| SMARTD_UNREAD.to_vec(), |bytes| smartd_defaults(&bytes))
}

/// smartd's record of the drive's counters: a running smartd that names a
/// place for one or writes one by its build's default, or the files
/// `attrlogs` and `states` in [`SMARTD_DIR`] unless every running
/// smartd turns that kind off with `-`. A JSON state counts where a running
/// smartd names a place for it or has a default one. smartd stops at an
/// option it does not know, so the remedy names `-j` only where a running
/// smartd was started with it or shows it in its program.
pub fn judge_smartd(
    processes: &[Process],
    attrlogs: &[String],
    states: &[String],
) -> Option<Refusal> {
    let smartd: Vec<&Process> = processes.iter().filter(|p| p.name == "smartd").collect();
    let found = |option: fn(&[String]) -> Option<&str>, kind: &str, files: &[String]| {
        let named = smartd.iter().find_map(|p| option(&p.cmdline).filter(|v| *v != "-"));
        let off = !smartd.is_empty() && smartd.iter().all(|p| option(&p.cmdline) == Some("-"));
        let built_in =
            smartd.iter().any(|p| option(&p.cmdline).is_none() && p.defaults.contains(&kind));
        match (named, files.first()) {
            (Some(prefix), _) => Some(format!("{}*", prefix.escape_debug())),
            (None, Some(file)) if !off => Some(format!("{SMARTD_DIR}/{}", file.escape_debug())),
            _ if built_in => Some("in its default place".to_owned()),
            _ => None,
        }
    };
    let (verb, place) = found(attribute_log, "csv", attrlogs)
        .map(|place| ("keeps a log of", place))
        .or_else(|| found(saved_state, "state", states).map(|place| ("saves", place)))
        .or_else(|| found(json_state, "json", &[]).map(|place| ("saves", place)))?;
    let knows_json =
        smartd.iter().any(|p| json_state(&p.cmdline).is_some() || p.defaults.contains(&"json"));
    let (options, files) = if knows_json {
        ("-A -, -s - and -j -", "attrlog, state and json")
    } else {
        ("-A - and -s -", "attrlog and state")
    };
    let fix = format!(
        "turn smartd's attribute log and saved state off (its options {options}) and remove \
         the {files} files in {SMARTD_DIR}, {LATER}"
    );
    let text = format!("smartd {verb} the drive's counters ({place})");
    Some(Refusal::new("smartd-log", with_fix(text, &fix)))
}

/// Process accounting that is on: a unit of [`ACCOUNTING_UNITS`] in `units`
/// is active, a file in `grown` took a record while a program ended, or an
/// atop daemon holds its log open on a disk.
pub fn judge_accounting(
    processes: &[Process],
    units: &[&str],
    grown: &[PathBuf],
) -> Option<Refusal> {
    let atop = || {
        processes.iter().filter(|p| is_atop(p)).find_map(|p| {
            let files = disk_files(p);
            let (name, file) = (p.name.escape_debug(), files.first()?.escape_debug());
            Some(format!(
                "{name} (process {}) keeps a dated list of the programs that ran on a disk ({file})",
                p.pid
            ))
        })
    };
    let kernel = |by: &str| format!("the kernel records every program that ends ({by})");
    let text = units
        .first()
        .map(|unit| kernel(unit))
        .or_else(|| grown.first().map(|file| kernel(&file.display().to_string())))
        .or_else(atop)?;
    let fix = format!(
        "turn it off for good (systemctl mask --now, with the one that runs here: acct.service on \
         Debian and Ubuntu, psacct.service on Fedora, atop.service or atopacct.service for atop; \
         on NixOS programs.atop.enable = false), then delete what it kept, since those records \
         date the programs that ran, this one too (the accounting files in /var/log/account or \
         /var/account, the atop files in /var/log/atop), {LATER}"
    );
    Some(Refusal::new("log-accounting", with_fix(text, &fix)))
}

/// Whether `process` is atop or its accounting daemon, wrapped as NixOS
/// wraps programs or not.
fn is_atop(process: &Process) -> bool {
    let name = process.name.trim_start_matches('.').trim_end_matches("-wrapped");
    ATOP.contains(&name)
}

/// The sizes of the accounting files `files` that exist, asked without
/// mounting an automount.
fn sizes(files: &[PathBuf]) -> Result<BTreeMap<PathBuf, u64>, Refusal> {
    use rustix::fs::{AtFlags, StatxFlags};
    let mut found = BTreeMap::new();
    for file in files {
        let want = StatxFlags::SIZE;
        // Through the entry's quiet copy: a link on the way keeps its time.
        let stat = nails_sys::decoy::look_kept(file, true, want).unwrap_or_else(|| {
            rustix::fs::statx(rustix::fs::CWD, file, AtFlags::NO_AUTOMOUNT, want)
        });
        match stat {
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {}
            stat => {
                let stat = stat.map_err(io::Error::from).map_err(unreadable(file.display()))?;
                found.insert(file.clone(), stat.stx_size);
            }
        }
    }
    Ok(found)
}

/// The active units of [`ACCOUNTING_UNITS`], and the files of `files` that
/// grew while `systemctl` was asked for them: the kernel writes a program's
/// record as it ends, before its end is reported.
fn accounting(
    systemctl: Option<&Path>,
    files: &[PathBuf],
) -> Result<(Vec<&'static str>, Vec<PathBuf>), Refusal> {
    let before = sizes(files)?;
    let on = |unit: &&str| systemctl.is_some_and(|tool| crate::checks::active(tool, unit));
    let units = ACCOUNTING_UNITS.into_iter().filter(on).collect();
    let grew = |(file, size): &(PathBuf, u64)| *size > before.get(file).copied().unwrap_or(0);
    let grown = sizes(files)?.into_iter().filter(grew).map(|(file, _)| file).collect();
    Ok((units, grown))
}

/// The refusal of the keyring files `saved`, which hold a saved passphrase.
pub fn judge_secrets(saved: &[PathBuf]) -> Option<Refusal> {
    let first = saved.first()?;
    let shown = first.to_string_lossy();
    let text = format!(
        "a keyring holds a saved passphrase of an encrypted disk ({})",
        shown.escape_debug()
    );
    let fix = "remove it in the keyring's manager (Passwords and Keys, or KWallet), and do not \
               let the desktop remember this volume's passphrase, then try again";
    Some(Refusal::new("secret-store", with_fix(text, fix)))
}

fn unreadable(what: impl std::fmt::Display) -> impl Fn(io::Error) -> Refusal {
    move |e| {
        let text =
            format!("cannot read {what}: {e}; try again, and if it repeats, find what holds it");
        Refusal::new("unreadable", text)
    }
}

/// Whether `e` says the file or the process is gone.
fn gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

/// The flag of a task that the kernel is ending. It is set before the task's
/// files and mounts are let go, so alone it does not say that they are.
const PF_EXITING: u64 = 0x4;

/// How far a task has ended.
#[derive(Debug, PartialEq, Eq)]
enum Life {
    Runs,
    /// The kernel is ending it. Its state is still the one of a task that
    /// runs, also after its mounts are gone.
    Leaves,
    /// A zombie, or dead.
    Ended,
}

/// How far the task in `dir` has ended, by its `stat`; `None` where that
/// `stat` is gone. Only the state and the flags are read: the kernel prints
/// -1 for the group and the session of a task it is just taking away, which
/// [`nails_sys::proc::parse_stat`] takes for no `stat`.
fn life(dir: &Path) -> io::Result<Option<Life>> {
    let stat = match std::fs::read(dir.join("stat")) {
        Err(e) if gone(&e) => return Ok(None),
        stat => stat?,
    };
    let stat = String::from_utf8_lossy(&stat);
    let mut fields = stat.rsplit_once(')').map_or("", |(_, rest)| rest).split_ascii_whitespace();
    let (state, flags) = (fields.next(), fields.nth(5).and_then(|flags| flags.parse::<u64>().ok()));
    Ok(Some(match state {
        Some("Z" | "X" | "x") => Life::Ended,
        _ if flags.is_some_and(|flags| flags & PF_EXITING != 0) => Life::Leaves,
        _ => Life::Runs,
    }))
}

/// The mount table of the one task in `dir`, read with `read`; `None` when it
/// has none any more. The kernel answers `EINVAL` for a task that let its
/// mounts go, which only an ending one does: from a task that runs it stays a
/// refusal.
fn task_table(
    dir: &Path,
    read: impl Fn(&Path) -> io::Result<Vec<MountEntry>>,
) -> Result<Option<Vec<MountEntry>>, Refusal> {
    let at = dir.join("mountinfo");
    match read(&at) {
        Err(e) if gone(&e) => Ok(None),
        Err(e)
            if e.raw_os_error() == Some(libc::EINVAL)
                && life(dir).map_err(unreadable(dir.join("stat").display()))?
                    != Some(Life::Runs) =>
        {
            Ok(None)
        }
        entries => entries.map(Some).map_err(unreadable(at.display())),
    }
}

/// The mount table of the process in `dir` (`/proc/<pid>`), read with
/// `read`; `None` when the process ended. A leader can end (`pthread_exit`)
/// while another thread of it runs on and holds the mounts: then it is that
/// thread's table.
fn table(
    dir: &Path,
    read: impl Fn(&Path) -> io::Result<Vec<MountEntry>>,
) -> Result<Option<Vec<MountEntry>>, Refusal> {
    if let Some(entries) = task_table(dir, &read)? {
        return Ok(Some(entries));
    }
    let tasks = match std::fs::read_dir(dir.join("task")) {
        Err(e) if gone(&e) => return Ok(None),
        tasks => tasks.map_err(unreadable(dir.join("task").display()))?,
    };
    for task in tasks {
        let task = task.map_err(unreadable(dir.join("task").display()))?.path();
        if let Some(entries) = task_table(&task, &read)? {
            return Ok(Some(entries));
        }
    }
    Ok(None)
}

/// The open files of every task of the process in `dir` (`/proc/<pid>`),
/// each once; `None` when the process ended. Fd tables are per task: once
/// the leader ended, `dir/fd` lists nothing while a thread still holds its
/// files, and a thread that unshared its table holds files the leader's
/// list lacks.
fn task_fds(dir: &Path) -> Result<Option<Vec<Fd>>, Refusal> {
    let tasks = match std::fs::read_dir(dir.join("task")) {
        Err(e) if gone(&e) => return Ok(None),
        tasks => tasks.map_err(unreadable(dir.join("task").display()))?,
    };
    let mut seen = HashSet::new();
    let mut fds = Vec::new();
    for task in tasks {
        let task = task.map_err(unreadable(dir.join("task").display()))?.path();
        let entries = match std::fs::read_dir(task.join("fd")) {
            Err(e) if gone(&e) => continue,
            // An ended task released its files when it exited, and the
            // kernel shows its fd list to root alone, if at all.
            Err(_)
                if matches!(
                    life(&task).map_err(unreadable(task.display()))?,
                    None | Some(Life::Ended)
                ) =>
            {
                continue;
            }
            entries => entries.map_err(unreadable(task.join("fd").display()))?,
        };
        for entry in entries {
            let entry = entry.map_err(unreadable(task.join("fd").display()))?;
            let target = match std::fs::read_link(entry.path()) {
                Err(e) if gone(&e) => continue,
                link => link.map_err(unreadable(entry.path().display()))?,
            };
            let target = target.as_os_str().to_string_lossy().into_owned();
            let info_path = task.join("fdinfo").join(entry.file_name());
            let info = match std::fs::read_to_string(&info_path) {
                Err(e) if gone(&e) => continue,
                text => text.map_err(unreadable(info_path.display()))?,
            };
            let (flags, mnt_id, marks) = fdinfo(&info);
            if seen.insert((entry.file_name(), target.clone(), info)) {
                fds.push(Fd { target, flags, mnt_id, marks });
            }
        }
    }
    Ok(Some(fds))
}

/// A process from `proc` (`/proc`), `None` when it ended while read; with
/// its mount table when `wanted` says so of what it holds.
fn process(
    proc: &Path,
    pid: u32,
    wanted: impl Fn(&Process) -> bool,
) -> Result<Option<Process>, Refusal> {
    let dir = proc.join(pid.to_string());
    let read = |name: &str| match std::fs::read(dir.join(name)) {
        Err(e) if gone(&e) => Ok(None),
        bytes => bytes.map(Some).map_err(unreadable(dir.join(name).display())),
    };
    let Some(comm) = read("comm")? else { return Ok(None) };
    // Only its start: any account's process can make it as long as it likes.
    let cmdline = match nails_sys::proc::read_cmdline(&dir.join("cmdline")) {
        Err(e) if gone(&e) => return Ok(None),
        bytes => bytes.map_err(unreadable(dir.join("cmdline").display()))?,
    };
    let exe = match std::fs::read_link(dir.join("exe")) {
        Ok(link) => link.file_name().map(|n| n.to_string_lossy().into_owned()),
        Err(_) => None,
    };
    let name = exe.map_or_else(
        || String::from_utf8_lossy(&comm).trim().to_owned(),
        |n| n.trim_end_matches(" (deleted)").to_owned(),
    );
    let cmdline = cmdline
        .split(|b| *b == 0)
        .filter(|w| !w.is_empty())
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect();
    let Some(fds) = task_fds(&dir)? else { return Ok(None) };
    let defaults = if name == "smartd" { defaults_of(&dir.join("exe")) } else { Vec::new() };
    let mut process = Process { pid, name, cmdline, fds, mounts: BTreeMap::new(), defaults };
    if wanted(&process) {
        let read_table = mountinfo::read_mountinfo_at;
        match table(&dir, read_table)? {
            None => return Ok(None),
            Some(entries) => process.mounts = mounts(&entries),
        }
        // systemd opens a service's standard files before the service gets
        // mounts of its own, so `/dev/null` can lie on a mount of systemd's
        // that is not in the service's table. Mount ids are the kernel's, one
        // for every mount of every namespace.
        for (id, mount) in mounts(&table(&proc.join("1"), read_table)?.unwrap_or_default()) {
            process.mounts.entry(id).or_insert(mount);
        }
    }
    Ok(Some(process))
}

/// Every process under `proc`, the kernel's threads and this one left out.
pub fn processes(proc: &Path, inputs: &Inputs) -> Result<Vec<Process>, Refusal> {
    let own = std::process::id();
    let entries = std::fs::read_dir(proc).map_err(unreadable(proc.display()))?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unreadable(proc.display()))?;
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid == own {
            continue;
        }
        let wanted = |p: &Process| {
            p.fds.iter().any(|fd| !fd.marks.is_empty())
                || !inputs.paths(p).is_empty()
                || inputs.audit(p)
                || reads_journal(p)
                || is_atop(p)
        };
        found.extend(process(proc, pid, wanted)?);
    }
    Ok(found)
}

/// `openat2` beneath `dir`, never across a mount or through a link, with
/// `O_NOATIME`.
fn beneath(dir: impl AsFd, path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::BENEATH
        | ResolveFlags::NO_XDEV
        | ResolveFlags::NO_MAGICLINKS
        | ResolveFlags::NO_SYMLINKS;
    let dir = dir.as_fd();
    let open = |more: OFlags| {
        let flags = flags | more | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        rustix::fs::openat2(dir, path, flags, Mode::empty(), resolve)
    };
    with_noatime(open).map_err(io::Error::from)
}

/// The names in the directory `dir` that `keep` keeps; none when it does not
/// exist.
fn names(
    dir: impl AsFd,
    path: &Path,
    keep: impl Fn(&[u8]) -> bool,
) -> io::Result<Vec<std::ffi::OsString>> {
    let fd = match beneath(dir, path, OFlags::RDONLY | OFlags::DIRECTORY) {
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(Vec::new()),
        fd => fd?,
    };
    let mut found = Vec::new();
    for entry in rustix::fs::Dir::new(fd)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if keep(name) {
            found.push(OsStr::from_bytes(name).to_owned());
        }
    }
    Ok(found)
}

/// The files in `dir` ([`SMARTD_DIR`]) whose names `keep` selects.
fn smartd_files(dir: &Path, keep: impl Fn(&[u8]) -> bool) -> Result<Vec<String>, Refusal> {
    let root = match decoy::open(dir, OFlags::PATH) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        root => root.map_err(unreadable(dir.display()))?,
    };
    let found = names(&root, Path::new("."), keep).map_err(unreadable(dir.display()))?;
    Ok(found.into_iter().map(|n| n.to_string_lossy().into_owned()).collect())
}

/// The attribute log files in `dir` ([`SMARTD_DIR`]).
pub fn attrlogs(dir: &Path) -> Result<Vec<String>, Refusal> {
    smartd_files(dir, |name| name.starts_with(b"attrlog."))
}

/// The saved state files in `dir` ([`SMARTD_DIR`]): `*.state`, and the
/// previous copy `*.state~` that smartd keeps beside each.
pub fn states(dir: &Path) -> Result<Vec<String>, Refusal> {
    smartd_files(dir, |name| name.ends_with(b".state") || name.ends_with(b".state~"))
}

/// Where each keyring kind keeps its files under a home, the files' ending,
/// and what a saved passphrase leaves in them in clear.
const KEYRINGS: [(&str, &str, &[u8]); 2] = [
    (".local/share/keyrings", ".keyring", GVFS_LUKS),
    (".local/share/kwalletd", ".kwl", &SOLID_LUKS_MD5),
];

/// Whether `haystack` holds `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// The refusal of a home whose keyrings cannot be looked into.
fn unlooked(home: &Path) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| {
        let text = format!(
            "cannot look into the keyrings of {} ({e}): no link and no mount on the way is \
             followed; replace the link by its directory, or have root read it, then try again",
            home.display()
        );
        Refusal::new("secret-store", text)
    }
}

/// The automount point that a lookup of `path` would mount something on: the
/// mount of `mounts` it ends in, when that is an automount's.
fn idle_automount<'a>(mounts: &'a [MountEntry], path: &Path) -> Option<&'a Path> {
    let covers = path.ancestors().find_map(|at| mountinfo::top_mount_at(mounts, at))?;
    (covers.fstype == "autofs").then_some(covers.mount_point.as_path())
}

/// The refusal of a home at the automount `point`, with nothing mounted.
fn unmounted(home: &Path, point: &Path) -> Refusal {
    let text = format!(
        "{} is on the automount {}, where nothing is mounted now, so the keyrings there \
         cannot be read; open the folder {} once, then try again",
        home.display(),
        point.display(),
        home.display()
    );
    Refusal::new("secret-store", text)
}

/// The keyring files with a saved passphrase in the home `home`, below the
/// mounts `mounts`. A home on an automount is told by the mount table alone:
/// a lookup would mount it, and none does in a copy of the mounts.
fn saved_in(home: &Path, mounts: &[MountEntry]) -> Result<Vec<PathBuf>, Refusal> {
    if let Some(point) = idle_automount(mounts, home) {
        return Err(unmounted(home, point));
    }
    let refuse = unlooked(home);
    let fd = match decoy::open(home, OFlags::PATH | OFlags::NOFOLLOW) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return Ok(Vec::new());
        }
        fd => fd.map_err(&refuse)?,
    };
    let kind = rustix::fs::fstat(&fd).map_err(io::Error::from).map_err(&refuse)?;
    match rustix::fs::FileType::from_raw_mode(kind.st_mode) {
        rustix::fs::FileType::Directory => {}
        rustix::fs::FileType::Symlink => {
            return Err(refuse(io::Error::from_raw_os_error(libc::ELOOP)));
        }
        _ => return Ok(Vec::new()),
    }
    let fs = rustix::fs::fstatfs(&fd).map_err(io::Error::from).map_err(&refuse)?;
    if fs.f_type == AUTOFS {
        return Err(unmounted(home, home));
    }
    let mut found = Vec::new();
    for (dir, ending, needle) in KEYRINGS {
        let files = names(&fd, Path::new(dir), |name| name.ends_with(ending.as_bytes()));
        let files = match files {
            Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => continue,
            files => files.map_err(&refuse)?,
        };
        for file in files {
            let path = Path::new(dir).join(&file);
            // Never a wait for a writer: any user can put a FIFO there.
            let file = beneath(&fd, &path, OFlags::RDONLY | OFlags::NONBLOCK).map_err(&refuse)?;
            let stat = rustix::fs::fstat(&file).map_err(io::Error::from).map_err(&refuse)?;
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                != rustix::fs::FileType::RegularFile
            {
                continue;
            }
            let mut bytes = Vec::new();
            std::fs::File::from(file).take(KEYRING_MAX).read_to_end(&mut bytes).map_err(&refuse)?;
            if holds(&bytes, needle) {
                found.push(home.join(path));
            }
        }
    }
    Ok(found)
}

/// The keyring files with a saved passphrase in the homes `passwd` (the
/// text of `/etc/passwd`) names for root and for the users (uid 1000 and
/// up). The system accounts have no keyrings, and their homes (`/bin`,
/// `/sbin`) are often links.
pub fn saved_passphrases(passwd: &str) -> Result<Vec<PathBuf>, Refusal> {
    let person = |line: &&str| {
        let uid = line.split(':').nth(2).and_then(|uid| uid.parse::<u32>().ok());
        uid.is_some_and(|uid| uid == 0 || uid >= 1000)
    };
    let homes: BTreeSet<&str> = passwd
        .lines()
        .filter(person)
        .filter_map(|line| line.split(':').nth(5))
        .filter(|home| home.starts_with('/') && *home != "/")
        .collect();
    let mounts = mountinfo::read_mountinfo().map_err(unreadable(mountinfo::SELF_MOUNTINFO))?;
    let mut found = Vec::new();
    for home in homes {
        found.extend(saved_in(Path::new(home), &mounts)?);
    }
    Ok(found)
}

/// The state of fapolicyd's unit file, `None` when it is not known.
fn fapolicyd_state(systemctl: Option<&Path>) -> Option<String> {
    crate::checks::file_state(systemctl?, "fapolicyd.service")
}

/// Where the checks read the system: `/proc`, `/etc/passwd`, [`SMARTD_DIR`]
/// and [`ACCOUNTING_FILES`], with the `systemctl` to ask.
#[derive(Debug, Clone)]
pub struct Places {
    /// The proc file system.
    pub proc: PathBuf,
    /// The password database.
    pub passwd: PathBuf,
    /// smartd's directory.
    pub smartd: PathBuf,
    /// The kernel's accounting files.
    pub accounting: Vec<PathBuf>,
    /// systemctl, when found.
    pub systemctl: Option<PathBuf>,
}

impl Places {
    /// This system's.
    pub fn real() -> Self {
        Self {
            proc: PathBuf::from("/proc"),
            passwd: PathBuf::from("/etc/passwd"),
            smartd: PathBuf::from(SMARTD_DIR),
            accounting: ACCOUNTING_FILES.map(PathBuf::from).into(),
            systemctl: tools::find(None, "systemctl"),
        }
    }
}

/// The volume mounted at `root` from the device `dev`, as the marks are
/// judged for it.
pub fn target(root: &Path, dev: DevNum) -> Result<Target, Refusal> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::open(root, flags, Mode::empty())
        .and_then(rustix::fs::fstat)
        .map_err(io::Error::from)
        .map_err(unreadable(root.display()))?;
    Ok(Target { dev, root_ino: fd.st_ino })
}

/// What can come up while the operator reads the question: the marks on the
/// volume `target`, its mount in the first namespace and the programs that
/// hold it, read now under `places`. The mount first: the desktop's own holds
/// the volume too, and its fix is the one that helps.
pub fn marks_at(places: &Places, target: Target) -> Result<Vec<Refusal>, Refusal> {
    let processes = processes(&places.proc, &Inputs::default())?;
    let mut refused = judge_marks(&processes, target);
    refused.extend(elsewhere(&places.proc, target.dev)?);
    refused.extend(crate::holders::check(&places.proc, &processes, target.dev));
    Ok(refused)
}

/// [`marks_at`] of this system.
pub fn marks(target: Target) -> Result<Vec<Refusal>, Refusal> {
    marks_at(&Places::real(), target)
}

/// The mount of the device `dev` in `pid1_mounts` (the first mount
/// namespace's table), when this program runs in another (`own_ns` and
/// `pid1_ns`, the links `ns/mnt`): a desktop that automounts mounts the
/// volume there, out of sight of this namespace's own checks.
pub fn judge_elsewhere(
    own_ns: &str,
    pid1_ns: &str,
    pid1_mounts: &[MountEntry],
    dev: DevNum,
) -> Option<Refusal> {
    if own_ns == pid1_ns {
        return None;
    }
    let mount = pid1_mounts.iter().find(|m| DevNum::parse(&m.dev).is_ok_and(|d| d == dev))?;
    let text = format!(
        "the volume is mounted at {} in the system's first mount namespace too, where the \
         desktop and its indexers reach its files",
        mount.mount_point.display().to_string().escape_debug()
    );
    let fix = "unmount it there (udisksctl unmount), then try again; turn the desktop's \
               automount of encrypted and removable disks off long before the next entry, not \
               now, since the change leaves a date";
    Some(Refusal::new("mount-elsewhere", with_fix(text, fix)))
}

/// [`judge_elsewhere`] for the volume of `dev`, read under `proc`.
fn elsewhere(proc: &Path, dev: DevNum) -> Result<Option<Refusal>, Refusal> {
    let link = |path: PathBuf| {
        std::fs::read_link(&path)
            .map(|link| link.to_string_lossy().into_owned())
            .map_err(unreadable(path.display()))
    };
    let own = link(proc.join("self/ns/mnt"))?;
    let first = link(proc.join("1/ns/mnt"))?;
    if own == first {
        return Ok(None);
    }
    let at = proc.join("1/mountinfo");
    let mounts = mountinfo::read_mountinfo_at(&at).map_err(unreadable(at.display()))?;
    Ok(judge_elsewhere(&own, &first, &mounts, dev))
}

/// Every refusal of this module for the volume `target`, read under
/// `places`.
pub fn check_at(places: &Places, target: Target) -> Result<Vec<Refusal>, Refusal> {
    let read = |path: &Path| decoy::read_text(path).map_err(unreadable(path.display()));
    let net = places.proc.join("self/net");
    let inputs = inputs(&read(&net.join("unix"))?, &read(&net.join("netlink"))?);
    let processes = processes(&places.proc, &inputs)?;
    let mut refused = judge_logs(&processes, &inputs);
    refused.extend(judge_marks(&processes, target));
    let state = fapolicyd_state(places.systemctl.as_deref());
    refused.extend(judge_fapolicyd(&processes, state.as_deref()));
    let (units, grown) = accounting(places.systemctl.as_deref(), &places.accounting)?;
    refused.extend(judge_accounting(&processes, &units, &grown));
    let (logs, saved) = (attrlogs(&places.smartd)?, states(&places.smartd)?);
    refused.extend(judge_smartd(&processes, &logs, &saved));
    refused.extend(judge_secrets(&saved_passphrases(&read(&places.passwd)?)?));
    refused.extend(elsewhere(&places.proc, target.dev)?);
    refused.extend(crate::holders::check(&places.proc, &processes, target.dev));
    Ok(refused)
}

/// Every refusal of this module for the volume `target`.
pub fn check(target: Target) -> Result<Vec<Refusal>, Refusal> {
    check_at(&Places::real(), target)
}

#[cfg(test)]
#[path = "pre_entry_tests.rs"]
mod tests;
