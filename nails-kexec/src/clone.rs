// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init --clone [--with <dir>]...`: copy the running system, one that is
//! not NixOS (Debian, Ubuntu, Fedora), onto the volume as its hidden
//! system, once, before the first `activate`.
//!
//! The volume is prepared as for `init` with a configuration: dm-crypt over
//! a partition or a whole disk, unlocked, an empty ext4 file system mounted,
//! this program and `nails-init` on it, run from there as root. In this
//! order:
//! 1. refusals: no access-time-free namespace, a volume that is not
//!    dm-crypt or not empty, a package manager at work (a lock of dpkg's
//!    held, read from `/proc/locks`);
//! 2. the copy: the decoy's GNU tar reads an allowlist and writes it into
//!    the volume, both in a mount namespace whose mounts keep no access time
//!    ([`spawn_without_access_times`]), with RD31's flags (`--xattrs
//!    --xattrs-include='*' --acls --sparse --one-file-system
//!    --numeric-owner`, no `--selinux`). Copied: `/usr` (without
//!    `/usr/local`), `/etc` (without `fstab` and `crypttab`), `/boot`
//!    (without `grub` and `efi`, which disarms every boot loader script),
//!    the merged-usr links, and from `/var/lib` a closed list of state
//!    directories ([`VAR_LIB`]). `/opt`, `/usr/local` and `/var/lib/sss`
//!    only with `--with`. Every other directory of `/`, `/var` and
//!    `/var/lib` is created empty with its owner and mode, so a program that
//!    misses its state fails visibly;
//! 3. the homes: each account's home under `/home` (and root's) empty but
//!    for `/etc/skel`;
//! 4. the passwords: every password hash the copy holds is removed (the
//!    decoy's passwords never open the hidden system), and one new password,
//!    asked twice, is set for root and every normal account with the copy's
//!    `chpasswd --root`, with the copy's `ENCRYPT_METHOD`;
//! 5. this program and `nails-init` into the volume, and `nails-init` as the
//!    power-off hook where the copy's systemd-shutdown runs it;
//! 6. the labels: a copy that uses SELinux is labelled by its own policy
//!    with this system's `setfiles` ([`crate::selinux`]), so the files made
//!    on the volume carry labels too;
//! 7. the check `activate` makes: a kernel with its module index, systemd as
//!    the init, the hook.
//!
//! The clock and the time zone are the decoy's, copied with `/etc`
//! (`adjtime`, `localtime`). No `fstab` or `crypttab` is written: the
//! hidden command line holds `fstab=no luks=no`.

use crate::Refusal;
use crate::activate::say;
use nails_enter::kernel;
use nails_teardown::noatime::spawn_without_access_times;
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The state directories of `/var/lib` the copy keeps: the package
/// databases, the network, Bluetooth pairings, accounts, display managers,
/// flatpak, snapd and systemd's (whose random seed, coredumps and pstore
/// files are left out, [`EXCLUDED`]).
pub const VAR_LIB: [&str; 14] = [
    "dpkg",
    "apt",
    "ucf",
    "NetworkManager",
    "bluetooth",
    "AccountsService",
    "gdm3",
    "lightdm",
    "sddm",
    "flatpak",
    "snapd",
    "systemd",
    "polkit-1",
    "colord",
];

/// What `--with` may add.
pub const OPTIONAL: [&str; 3] = ["/opt", "/usr/local", "/var/lib/sss"];

/// What the copy leaves out, as tar matches it from `/`.
pub const EXCLUDED: [&str; 7] = [
    "etc/fstab",
    "etc/crypttab",
    "boot/grub",
    "boot/efi",
    "var/lib/systemd/random-seed",
    "var/lib/systemd/coredump",
    "var/lib/systemd/pstore",
];

/// RD31's flags, the same on both sides.
pub const TAR_FLAGS: [&str; 5] =
    ["--xattrs", "--xattrs-include=*", "--acls", "--one-file-system", "--numeric-owner"];

/// The lock files a package manager at work holds: dpkg's, and rpm's
/// transaction lock under both of its places (`/var/lib/rpm` is a link to
/// `/usr/lib/sysimage/rpm` on Fedora).
pub const LOCKS: [&str; 4] = [
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/usr/lib/sysimage/rpm/.rpm.lock",
    "/var/lib/rpm/.rpm.lock",
];

/// Files whose mere presence says the system is busy: pacman's lock (a file
/// it creates, not a held lock) and a pending offline update.
pub const MARKERS: [&str; 2] = ["/var/lib/pacman/db.lck", "/system-update"];

/// The volume's directories a clone writes, which must not exist yet.
const WRITTEN: [&str; 4] = ["etc", "usr/lib", "var", "boot"];

/// An entry of a directory of the decoy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A directory (not followed).
    Dir,
    /// A symbolic link.
    Link,
    /// Anything else.
    Other,
}

/// What tar copies: whole trees, and entries copied alone (an empty
/// directory with its owner and mode, or a link).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Copied with everything below.
    pub trees: Vec<String>,
    /// Copied alone.
    pub alone: Vec<String>,
}

/// The plan for the listings of `/`, `/var` and `/var/lib` (each entry's
/// name and kind) and the `--with` directories `with`.
pub fn plan(
    root: &[(String, Kind)],
    var: &[(String, Kind)],
    var_lib: &[(String, Kind)],
    with: &[String],
) -> Plan {
    let wanted = |path: &str| with.iter().any(|dir| dir.trim_start_matches('/') == path);
    let mut out = Plan::default();
    // A name tar would read as an option is not copied.
    let plain = |name: &String| !name.starts_with('-');
    let root = root.iter().filter(|(name, _)| plain(name));
    let var = var.iter().filter(|(name, _)| plain(name));
    let var_lib = var_lib.iter().filter(|(name, _)| plain(name));
    for (name, kind) in root {
        match (name.as_str(), kind) {
            ("usr" | "etc" | "boot", Kind::Dir) => out.trees.push(name.clone()),
            ("opt", Kind::Dir) if wanted("opt") => out.trees.push(name.clone()),
            (_, Kind::Link) if name.starts_with("bin") || name.starts_with("sbin") => {
                out.alone.push(name.clone());
            }
            (_, Kind::Link) if name.starts_with("lib") => out.alone.push(name.clone()),
            (_, Kind::Dir) => out.alone.push(name.clone()),
            _ => {}
        }
    }
    for (name, kind) in var {
        // `.updated` is systemd's stamp that `/var` is up to date with
        // `/usr`: without it the copy's first start runs the update units
        // (hwdb, journal catalog) again.
        if matches!(kind, Kind::Dir | Kind::Link) || (name == ".updated" && *kind == Kind::Other) {
            out.alone.push(format!("var/{name}"));
        }
    }
    for (name, kind) in var_lib {
        let path = format!("var/lib/{name}");
        let kept = VAR_LIB.contains(&name.as_str()) || wanted(&path);
        match kind {
            Kind::Dir if kept => out.trees.push(path),
            Kind::Dir | Kind::Link => out.alone.push(path),
            Kind::Other => {}
        }
    }
    if wanted("usr/local") {
        out.trees.push("usr/local".into());
    }
    out
}

/// The arguments of the reading tar for `plan`, run in `/`: the trees with
/// RD31's flags and [`EXCLUDED`] (and `usr/local` unless it is a tree of
/// its own), then the single entries without recursion.
pub fn create_args(plan: &Plan) -> Vec<String> {
    let mut args: Vec<String> =
        ["-c", "-f", "-", "--sparse", "--anchored", "--warning=no-file-changed"]
            .map(String::from)
            .into();
    args.extend(TAR_FLAGS.map(String::from));
    args.extend(EXCLUDED.iter().map(|path| format!("--exclude={path}")));
    if !plan.trees.iter().any(|tree| tree == "usr/local") {
        args.push("--exclude=usr/local".into());
    }
    args.extend(plan.trees.iter().cloned());
    if !plan.alone.is_empty() {
        args.push("--no-recursion".into());
        args.extend(plan.alone.iter().cloned());
    }
    args
}

/// The arguments of the writing tar, which keeps modes and owners.
pub fn extract_args(into: &Path) -> Vec<String> {
    let mut args: Vec<String> = ["-x", "-f", "-", "--same-permissions"].map(String::from).into();
    args.extend(TAR_FLAGS.map(String::from));
    args.push("-C".into());
    args.push(into.to_string_lossy().into_owned());
    args
}

/// The device numbers and inodes `/proc/locks` lists as locked.
pub fn locked(proc_locks: &str) -> BTreeSet<(u32, u32, u64)> {
    let parse = |field: &str| -> Option<(u32, u32, u64)> {
        let mut parts = field.split(':');
        let major = u32::from_str_radix(parts.next()?, 16).ok()?;
        let minor = u32::from_str_radix(parts.next()?, 16).ok()?;
        let inode = parts.next()?.parse().ok()?;
        Some((major, minor, inode))
    };
    proc_locks
        .lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_ascii_whitespace().collect();
            // `1: POSIX  ADVISORY  WRITE 1234 08:01:131090 0 EOF`, and a
            // `->` before the waiting ones.
            let at = words.iter().position(|word| word.matches(':').count() == 2)?;
            parse(words.get(at)?)
        })
        .collect()
}

/// The copy's shadow file with every password hash removed: a field that
/// holds one becomes `!`, a locked or empty marker (`*`, `!`, `!*`) stays.
pub fn without_hashes(shadow: &str) -> String {
    let mut out = String::new();
    for line in shadow.lines() {
        let mut fields: Vec<&str> = line.split(':').collect();
        if let Some(hash) = fields.get_mut(1)
            && !matches!(*hash, "*" | "!" | "!*" | "!!")
        {
            *hash = "!";
        }
        out.push_str(&fields.join(":"));
        out.push('\n');
    }
    out
}

/// The accounts a password is set for, from the copy's passwd file: root,
/// and every account from `UID_MIN` (1000) below 60000 with a login shell
/// and its home. Each with its uid, gid and home.
pub fn accounts(passwd: &str) -> Vec<(String, u32, u32, String)> {
    passwd
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            let [name, _, uid, gid, _, home, shell] = fields.as_slice() else { return None };
            let (uid, gid) = (uid.parse::<u32>().ok()?, gid.parse::<u32>().ok()?);
            let login = !shell.ends_with("nologin") && !shell.ends_with("false");
            let normal = (1000..60000).contains(&uid) && login;
            (uid == 0 || normal).then(|| (name.to_string(), uid, gid, home.to_string()))
        })
        .collect()
}

fn refused(id: &'static str) -> impl Fn(io::Error) -> Refusal {
    move |e| {
        let text = format!("the clone failed: {e}");
        Refusal::new(id, text)
    }
}

/// The entries of the decoy's directory `path`, read without changing its
/// access time (`O_NOATIME`, root's), and each one's kind by `lstat`.
fn listing(path: &str) -> io::Result<Vec<(String, Kind)>> {
    use rustix::fs::{Mode, OFlags};
    if automount(path)? {
        return Err(io::Error::other(format!("{path} is an automount point")));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = nails_teardown::noatime::with_noatime(|extra| {
        rustix::fs::open(path, flags | extra, Mode::empty())
    })?;
    let mut out = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        // An entry that cannot be looked at refuses: it is not left out.
        let meta = std::fs::symlink_metadata(Path::new(path).join(&name))?;
        let kind = if meta.file_type().is_symlink() {
            Kind::Link
        } else if meta.is_dir() {
            Kind::Dir
        } else {
            Kind::Other
        };
        out.push((name, kind));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Whether `path` of the decoy is an automount point, looked at without
/// mounting it (`O_PATH|O_NOFOLLOW`, no `O_DIRECTORY`).
fn automount(path: &str) -> io::Result<bool> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::open(path, flags, Mode::empty())?;
    #[allow(clippy::useless_conversion)]
    let f_type = i64::from(rustix::fs::fstatfs(&fd)?.f_type);
    Ok(kernel::is_automount(f_type))
}

/// Refuse unless the decoy holds what the copy needs to start (systemd,
/// and its running kernel's image and module index), looked at before
/// anything is written. A tree tar would read through an automount point
/// is refused too, since tar would mount it.
fn check_source(from: &Path, release: &str, plan: &Plan) -> Result<(), Refusal> {
    let at = |path: &str| from.join(path.trim_start_matches('/'));
    for tree in &plan.trees {
        match automount(&at(tree).to_string_lossy()) {
            Ok(false) => {}
            Ok(true) => {
                let text = format!("/{tree} is an automount point: mount it, then run this again");
                return Err(Refusal::new("clone-source", text));
            }
            Err(e) => return Err(refused("clone-source")(e)),
        }
    }
    let executable = |path: &str| matches!(std::fs::metadata(at(path)), Ok(meta) if meta.is_file() && meta.mode() & 0o111 != 0);
    let file = |path: &str| matches!(std::fs::metadata(at(path)), Ok(meta) if meta.is_file());
    let image = [format!("/boot/vmlinuz-{release}"), format!("/usr/lib/modules/{release}/vmlinuz")];
    if !executable(kernel::FHS_INIT)
        || !file(&format!("/usr/lib/modules/{release}/modules.dep"))
        || !image.iter().any(|path| file(path))
    {
        let text = format!(
            "this system has no systemd at {} or no image and module index of its running kernel {release}",
            kernel::FHS_INIT
        );
        return Err(Refusal::new("clone-source", text));
    }
    Ok(())
}

/// Run the reading tar in `from` (`/`) and the writing tar into `into`, piped, both
/// without access times. The reading side may end with 1 (a file changed
/// while it was read, which a running system does), the writing side only
/// with 0.
fn copy(tar: &Path, args: &[String], from: &Path, into: &Path) -> io::Result<()> {
    let mut read = Command::new(tar);
    read.args(args).current_dir(from).stdout(Stdio::piped()).stdin(Stdio::null());
    spawn_without_access_times(&mut read);
    let mut reader = read.spawn()?;
    let pipe = reader.stdout.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let mut write = Command::new(tar);
    write.args(extract_args(into)).stdin(Stdio::from(pipe));
    spawn_without_access_times(&mut write);
    let stored = write.status()?;
    let read = reader.wait()?;
    let fine = read.code().is_some_and(|code| code <= 1) && stored.success();
    if fine { Ok(()) } else { Err(io::Error::other(format!("tar ended with {read} and {stored}"))) }
}

/// Fill each account's empty home in the volume at `root` from the copy's
/// `/etc/skel`, owned by the account.
fn homes(tar: &Path, root: &Path, accounts: &[(String, u32, u32, String)]) -> io::Result<()> {
    for (_, uid, gid, home) in accounts {
        let Some(rel) = home.strip_prefix('/').filter(|rel| !rel.is_empty()) else { continue };
        if !(rel == "root" || rel.starts_with("home/")) {
            continue;
        }
        let at = root.join(rel);
        std::fs::create_dir_all(&at)?;
        let skel = root.join("etc/skel");
        let mut args: Vec<String> = ["-c", "-f", "-", "-C"].map(String::from).into();
        args.push(skel.to_string_lossy().into_owned());
        args.extend([format!("--owner=+{uid}"), format!("--group=+{gid}"), ".".into()]);
        copy_from(tar, &args, &at)?;
        // After the copy: tar gives `.` skel's own owner and mode.
        std::os::unix::fs::chown(&at, Some(*uid), Some(*gid))?;
        std::fs::set_permissions(&at, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }
    Ok(())
}

/// Like [`copy`], from a tree in the volume.
fn copy_from(tar: &Path, args: &[String], into: &Path) -> io::Result<()> {
    let mut read = Command::new(tar);
    read.args(args).stdout(Stdio::piped()).stdin(Stdio::null());
    spawn_without_access_times(&mut read);
    let mut reader = read.spawn()?;
    let pipe = reader.stdout.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let mut write = Command::new(tar);
    write.args(extract_args(into)).stdin(Stdio::from(pipe));
    spawn_without_access_times(&mut write);
    let stored = write.status()?;
    let read = reader.wait()?;
    if read.success() && stored.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("tar ended with {read} and {stored}")))
    }
}

/// One line from standard input, without echo where it is a terminal: the
/// operator's new password. Wiped by the caller.
fn ask(prompt: &str) -> io::Result<String> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = io::stdin();
    // A terminal whose echo cannot be turned off refuses: the password
    // would show.
    let saved = if rustix::termios::isatty(&stdin) { Some(tcgetattr(&stdin)?) } else { None };
    if let Some(saved) = &saved {
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&stdin, OptionalActions::Flush, &quiet)?;
    }
    eprint!("{prompt}");
    let mut line = String::new();
    let read = stdin.read_line(&mut line);
    if let Some(saved) = &saved {
        tcsetattr(&stdin, OptionalActions::Flush, saved)?;
        eprintln!();
    }
    read?;
    let text = line.trim_end_matches(['\n', '\r']).to_string();
    wipe(&mut line);
    Ok(text)
}

/// Overwrite `text`'s bytes in place (its buffer is not reallocated),
/// then empty it.
fn wipe(text: &mut String) {
    let len = text.len();
    text.clear();
    text.extend(std::iter::repeat_n('\0', len));
    text.clear();
}

/// The hash methods taken from the copy's `login.defs`.
const METHODS: [&str; 3] = ["YESCRYPT", "SHA512", "SHA256"];

/// The `ENCRYPT_METHOD` of the copy's `login.defs` `text`: one of
/// [`METHODS`], or what is wrong. Without the line shadow-utils falls back
/// to DES, so a missing line refuses like a weak method or a repeat.
pub fn encrypt_method(text: &str) -> Result<&'static str, String> {
    let mut found = None;
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("ENCRYPT_METHOD") {
            continue;
        }
        let value = words.next().unwrap_or_default();
        let Some(method) = METHODS.iter().find(|m| **m == value) else {
            return Err(format!("ENCRYPT_METHOD {value} is not one of {}", METHODS.join(", ")));
        };
        if words.next().is_some() || found.replace(*method).is_some() {
            return Err("ENCRYPT_METHOD is not one plain line".into());
        }
    }
    found.ok_or_else(|| "no ENCRYPT_METHOD line".into())
}

/// Set `password` for `names` in the copy at `root` with `chpasswd
/// --root`, hashed with the copy's `login.defs` method. `-c` keeps PAM out:
/// Fedora 45's PAM stack fails in a `--root` copy ("Authentication token
/// manipulation error", also permissive), and the copy's hash method is
/// all PAM would add here.
fn set_passwords(root: &Path, names: &[String], password: &str) -> io::Result<()> {
    let defs = std::fs::read_to_string(root.join("etc/login.defs"))?;
    let method = encrypt_method(&defs).map_err(io::Error::other)?;
    let chpasswd = nails_teardown::whole_root::tools::find(None, "chpasswd")
        .ok_or_else(|| io::Error::other("no chpasswd"))?;
    let mut command = Command::new(chpasswd);
    command
        .arg("-c")
        .arg(method)
        .arg("--root")
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null());
    spawn_without_access_times(&mut command);
    crate::selinux::same_domain(&mut command)?;
    let mut child = command.spawn()?;
    let mut input = child.stdin.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let mut lines = String::new();
    for name in names {
        lines.push_str(&format!("{name}:{password}\n"));
    }
    let written = input.write_all(lines.as_bytes());
    wipe(&mut lines);
    drop(input);
    let status = child.wait()?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("chpasswd ended with {status}")))
    }
}

/// Refuse unless no lock file of [`LOCKS`] is locked.
fn check_idle() -> Result<(), Refusal> {
    let mut text = String::new();
    std::fs::File::open("/proc/locks")
        .and_then(|mut file| file.read_to_string(&mut text))
        .map_err(refused("clone-busy"))?;
    check_idle_in(&text, &LOCKS.map(PathBuf::from))?;
    check_no_markers_in(&MARKERS.map(PathBuf::from))
}

/// Refuse when any file of `paths` exists, even as a dangling link.
fn check_no_markers_in(paths: &[PathBuf]) -> Result<(), Refusal> {
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(Refusal::new(
                    "clone-busy",
                    format!(
                        "{} exists: a package manager is at work or an offline update is \
                         pending; wait until it is done",
                        path.display()
                    ),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(refused("clone-busy")(e)),
        }
    }
    Ok(())
}

/// Refuse unless no file of `paths` is locked by `/proc/locks`' `text`.
fn check_idle_in(text: &str, paths: &[PathBuf]) -> Result<(), Refusal> {
    let held = locked(text);
    for path in paths {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(refused("clone-busy")(e)),
        };
        let dev = meta.dev();
        let key = (rustix::fs::major(dev), rustix::fs::minor(dev), meta.ino());
        if held.contains(&key) {
            return Err(Refusal::new(
                "clone-busy",
                "a package manager is at work: wait until it is done",
            ));
        }
    }
    Ok(())
}

/// `init --clone` for this program at `origin`, with the `--with`
/// directories `with`.
pub fn init(origin: &Path, with: &[String]) -> Result<(), Refusal> {
    if let Some(dir) = with.iter().find(|dir| !OPTIONAL.contains(&dir.as_str())) {
        return Err(Refusal::new(
            "init-option",
            format!("--with takes /opt, /usr/local or /var/lib/sss, not {dir}"),
        ));
    }
    crate::init_nixos::harden()
        .map_err(|e| Refusal::new("memory", format!("cannot lock this program's memory: {e}")))?;
    if !nails_teardown::noatime::may_spawn_without_access_times() {
        return Err(Refusal::new(
            "init-namespace",
            "run this as root in the system's own user namespace",
        ));
    }
    let volume = crate::volume::of_program(origin)?;
    crate::init_nixos::crypt_only(volume.dev)?;
    let root = volume.root.clone();
    check_empty(&root)?;
    check_idle()?;
    let init = crate::volume::init_beside(origin)?;
    let tar = nails_teardown::whole_root::tools::find(None, "tar")
        .ok_or_else(|| Refusal::new("tools", "no tar"))?;
    let list = |path: &str| listing(path).map_err(refused("clone-copy"));
    let plan = plan(&list("/")?, &list("/var")?, &list("/var/lib")?, with);
    let release = rustix::system::uname().release().to_string_lossy().into_owned();
    check_source(Path::new("/"), &release, &plan)?;
    say("copying this system onto the volume");
    copy(&tar, &create_args(&plan), Path::new("/"), &root).map_err(refused("clone-copy"))?;
    let read = |path: &str| std::fs::read_to_string(root.join(path)).map_err(refused("clone-copy"));
    let accounts = accounts(&read("etc/passwd")?);
    homes(&tar, &root, &accounts).map_err(refused("clone-copy"))?;
    lock_and_set(&root, &accounts)?;
    install(&root, origin, &init)?;
    crate::selinux::relabel(&root)?;
    check(&root, &init)?;
    say("done: the volume holds a copy of this system");
    Ok(())
}

/// Refuse unless the volume at `root` holds none of what a clone writes.
fn check_empty(root: &Path) -> Result<(), Refusal> {
    for dir in WRITTEN {
        match root.join(dir).symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                let text =
                    format!("the volume already holds {dir}: clone onto an empty file system");
                return Err(Refusal::new("clone-not-empty", text));
            }
            Err(e) => return Err(refused("clone-not-empty")(e)),
        }
    }
    Ok(())
}

/// Remove every hash from the copy's shadow file, then ask for the new
/// password and set it.
fn lock_and_set(root: &Path, accounts: &[(String, u32, u32, String)]) -> Result<(), Refusal> {
    let shadow = root.join("etc/shadow");
    let text = std::fs::read_to_string(&shadow).map_err(refused("clone-password"))?;
    std::fs::write(&shadow, without_hashes(&text)).map_err(refused("clone-password"))?;
    let mut first = ask("password for the copy's accounts: ").map_err(refused("clone-password"))?;
    let mut again = ask("the same again: ").map_err(refused("clone-password"))?;
    let result = same_password(&first, &again).and_then(|()| {
        let names: Vec<String> = accounts.iter().map(|account| account.0.clone()).collect();
        set_passwords(root, &names, &first).map_err(refused("clone-password"))
    });
    wipe(&mut first);
    wipe(&mut again);
    result
}

/// Refuse an empty password, or two answers that differ.
fn same_password(first: &str, again: &str) -> Result<(), Refusal> {
    if first.is_empty() {
        Err(Refusal::new("clone-password", "an empty password"))
    } else if first != again {
        Err(Refusal::new("clone-password", "the two passwords differ"))
    } else {
        Ok(())
    }
}

/// This program, `nails-init` (bytes `init`) and the hook into the copy.
fn install(root: &Path, origin: &Path, init: &[u8]) -> Result<(), Refusal> {
    let write = refused("init-install");
    let program = std::fs::read(origin).map_err(&write)?;
    let sbin = root.join(crate::init_nixos::SBIN);
    std::fs::create_dir_all(&sbin).map_err(&write)?;
    crate::init_nixos::put_program(&sbin.join("nails-kexec"), &program).map_err(&write)?;
    crate::init_nixos::put_program(&sbin.join("nails-init"), init).map_err(&write)?;
    let hook = PathBuf::from(kernel::FHS_HOOK.trim_start_matches('/'));
    let hook = root.join(hook);
    std::fs::create_dir_all(hook.parent().unwrap_or(root)).map_err(&write)?;
    crate::init_nixos::put_program(&hook, init).map_err(&write)?;
    crate::init_nixos::put_link(&root.join("nails"), "usr/local/sbin/nails-kexec").map_err(&write)
}

/// What `activate` will ask of the copy.
fn check(root: &Path, init: &[u8]) -> Result<(), Refusal> {
    let dir = std::fs::File::from(kernel::open_root(root).map_err(refused("clone-check"))?);
    use rustix::fd::AsFd;
    let (_, start) = kernel::volume_kernel(dir.as_fd(), None)?;
    crate::activate::check_hook(dir.as_fd(), init, kernel::hook_of(&start))
}

#[cfg(test)]
#[path = "clone_tests.rs"]
mod tests;
