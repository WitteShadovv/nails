// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init --clone [--with <dir>]...`: copy the running system, one that is
//! not NixOS (Debian, Ubuntu), onto the volume as its hidden system, once,
//! before the first `activate`.
//!
//! The volume is prepared as for `init` with a configuration: dm-crypt over
//! a partition or a whole disk, unlocked, an empty ext4 file system mounted,
//! this program and `nails-init` on it, run from there as root. In this
//! order:
//! 1. refusals: no access-time-free namespace, a volume that is not
//!    dm-crypt or not empty, a package manager at work (a lock of dpkg's,
//!    rpm's or snapd's held, asked of the kernel; pacman's lock file there) or a pending
//!    offline update (`/system-update`, `/etc/system-update`), an automount
//!    point anywhere the copy would read;
//! 2. the copy: a walk lists every entry ([`walk`]: no automount point is
//!    entered, another file system is not), and the decoy's GNU tar reads
//!    exactly those, without recursion, and writes them into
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
//! 4. the passwords: every hash of the copy's shadow and gshadow files and
//!    their backups is removed and `security/opasswd` emptied (the decoy's
//!    passwords never open the hidden system), and one new password, asked
//!    twice into one fixed buffer, is set for root and every normal account
//!    with `chpasswd -c YESCRYPT --root` (no PAM, so no audit record);
//! 5. this program and `nails-init` into the volume, and `nails-init` as the
//!    power-off hook where the copy's systemd-shutdown runs it;
//! 6. the check `activate` makes: a kernel with its module index, systemd as
//!    the init, the hook.
//!
//! The clock and the time zone are the decoy's, copied with `/etc`
//! (`adjtime`, `localtime`). No `fstab` or `crypttab` is written: the
//! hidden command line holds `fstab=no luks=no`.

use crate::Refusal;
use crate::activate::say;
use nails_enter::kernel;
use nails_teardown::noatime::spawn_without_access_times;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The state directories of `/var/lib` the copy keeps: the package
/// databases, the network, Bluetooth pairings, accounts, display managers,
/// flatpak, snapd, cloud-init's (whose instance state keeps it from running
/// again as on a new machine, with new SSH host keys) and systemd's (whose
/// random seed, coredumps and pstore files are left out, [`EXCLUDED`]).
pub const VAR_LIB: [&str; 15] = [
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
    "cloud",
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

/// The lock files of a package manager at work, each with what the refusal
/// says: dpkg's (apt takes the frontend lock) and rpm's, at both of its
/// places (Fedora 44 has only `/usr/lib/sysimage/rpm`). Each is asked for a
/// lock another open file holds ([`lock_held`]). snapd holds a flock on its
/// state for as long as it runs (measured on Ubuntu 24.04 and 26.04), so a copy
/// taken then could hold a snap change half done.
pub const LOCKS: [(&str, &str); 5] = [
    ("/var/lib/dpkg/lock-frontend", BUSY),
    ("/var/lib/dpkg/lock", BUSY),
    ("/var/lib/rpm/.rpm.lock", BUSY),
    ("/usr/lib/sysimage/rpm/.rpm.lock", BUSY),
    (
        "/var/lib/snapd/state.lock",
        "snapd runs: stop it for the copy (systemctl stop snapd.socket snapd.service)",
    ),
];

/// Files whose existence (a dangling link included) refuses, with what the
/// refusal says: pacman's database lock, and the links that start the next
/// boot into an offline update (systemd 259 takes either), which the copy
/// would start into too.
pub const MARKERS: [(&str, &str); 3] =
    [("/var/lib/pacman/db.lck", BUSY), ("/system-update", UPDATE), ("/etc/system-update", UPDATE)];

const BUSY: &str = "a package manager is at work: wait until it is done";
const UPDATE: &str =
    "an offline update is pending: let it run at a boot of this system, then copy it";

/// The volume's entries a clone writes, which must not exist yet.
const WRITTEN: [&str; 14] = [
    "etc",
    "usr/lib",
    "usr/bin",
    "usr/sbin",
    "usr/share",
    "var",
    "boot",
    "bin",
    "sbin",
    "lib",
    "home",
    "root",
    "opt",
    "srv",
];

/// GNU tar and chpasswd, by their merged-usr paths: never through the
/// root's `bin` link, whose lookup would change its access time.
pub const TAR: &str = "/usr/bin/tar";
/// See [`TAR`].
pub const CHPASSWD: &str = "/usr/sbin/chpasswd";

/// The longest password taken, in bytes.
pub const PASSWORD_MAX: usize = 512;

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
        if matches!(kind, Kind::Dir | Kind::Link) {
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

/// The arguments of the reading tar: it reads, without recursion, exactly
/// the entries [`walk`] lists on its standard input (NUL-separated, each
/// a name, never an option), so it never enters a directory of its own
/// accord and never meets an automount point the walk did not refuse.
pub fn create_args() -> Vec<String> {
    let mut args: Vec<String> = [
        "-c",
        "-f",
        "-",
        "--sparse",
        "--warning=no-file-changed",
        "--no-recursion",
        "--null",
        "--verbatim-files-from",
        "--files-from=-",
    ]
    .map(String::from)
    .into();
    args.extend(TAR_FLAGS.map(String::from));
    args
}

/// Whether `rel` (relative to `/`) is left out of the copy: [`EXCLUDED`]
/// and what lies below, and `usr/local` unless `--with` asked for it.
pub fn excluded(rel: &str, with_usr_local: bool) -> bool {
    let under = |path: &str| rel == path || rel.starts_with(&format!("{path}/"));
    EXCLUDED.iter().any(|path| under(path)) || (!with_usr_local && under("usr/local"))
}

/// Every entry the copy reads below `from` (`/`), as tar reads them, NUL
/// after each: the trees of `plan` entry by entry and its single entries.
/// A directory is opened only after `O_PATH|O_NOFOLLOW` and `fstatfs` show
/// it is no automount point; any automount point on the way refuses, idle
/// or not. A directory on another file system than its tree's is listed
/// alone, as tar's `--one-file-system` would. Directories are read with
/// `O_NOATIME`.
pub fn walk(from: &Path, plan: &Plan) -> io::Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    let with_usr_local = plan.trees.iter().any(|tree| tree == "usr/local");
    let mut out = Vec::new();
    let mut push = |rel: &Path| {
        out.extend_from_slice(rel.as_os_str().as_bytes());
        out.push(0);
    };
    for single in &plan.alone {
        let at = from.join(single);
        if std::fs::symlink_metadata(&at)?.is_dir() && automount(&at)? {
            return Err(io::Error::other(format!("/{single} is an automount point")));
        }
        push(Path::new(single));
    }
    for tree in &plan.trees {
        let root = from.join(tree);
        if automount(&root)? {
            return Err(io::Error::other(format!("/{tree} is an automount point")));
        }
        let dev = std::fs::symlink_metadata(&root)?.dev();
        let mut stack = vec![PathBuf::from(tree)];
        while let Some(rel) = stack.pop() {
            push(&rel);
            for (name, meta) in entries(&from.join(&rel))? {
                let child = rel.join(&name);
                let other_tree = plan.trees.iter().any(|tree| Path::new(tree) == child);
                if other_tree || excluded(&child.to_string_lossy(), with_usr_local) {
                    continue;
                }
                if meta.is_dir() {
                    if automount(&from.join(&child))? {
                        let text = format!("/{} is an automount point", child.display());
                        return Err(io::Error::other(text));
                    }
                    if meta.dev() == dev {
                        stack.push(child);
                        continue;
                    }
                }
                push(&child);
            }
        }
    }
    Ok(out)
}

/// The entries of the directory at `path` and their `lstat`, the directory
/// read with `O_NOATIME`.
fn entries(path: &Path) -> io::Result<Vec<(std::ffi::OsString, std::fs::Metadata)>> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStrExt;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = nails_teardown::noatime::with_noatime(|extra| {
        rustix::fs::open(path, flags | extra, Mode::empty())
    })?;
    let mut out = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let entry = entry?;
        let name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_os_string();
        if name == "." || name == ".." {
            continue;
        }
        let meta = std::fs::symlink_metadata(path.join(&name))?;
        out.push((name, meta));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// The arguments of the writing tar, which keeps modes and owners.
pub fn extract_args(into: &Path) -> Vec<String> {
    let mut args: Vec<String> = ["-x", "-f", "-", "--same-permissions"].map(String::from).into();
    args.extend(TAR_FLAGS.map(String::from));
    args.push("-C".into());
    args.push(into.to_string_lossy().into_owned());
    args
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
    if automount(Path::new(path))? {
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
fn automount(path: &Path) -> io::Result<bool> {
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
        match automount(&at(tree)) {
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

/// A command with a clean environment: tar and chpasswd must not take
/// options from the caller's (`TAR_OPTIONS`).
fn clean(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C");
    command
}

/// Run the reading tar in `from` (`/`) on the entries of `list` and the
/// writing tar into `into`, piped, both without access times. The reading
/// side may end with 1 (a file changed while it was read, which a running
/// system does), the writing side only with 0.
fn copy(tar: &str, list: &[u8], from: &Path, into: &Path) -> io::Result<()> {
    let mut read = clean(tar);
    read.args(create_args()).current_dir(from).stdout(Stdio::piped()).stdin(Stdio::piped());
    spawn_without_access_times(&mut read);
    let mut reader = read.spawn()?;
    let pipe = reader.stdout.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let mut names = reader.stdin.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let mut write = clean(tar);
    write.args(extract_args(into)).stdin(Stdio::from(pipe));
    spawn_without_access_times(&mut write);
    let mut writer = write.spawn()?;
    let fed = names.write_all(list);
    drop(names);
    let stored = writer.wait()?;
    let read = reader.wait()?;
    fed?;
    let fine = read.code().is_some_and(|code| code <= 1) && stored.success();
    if fine { Ok(()) } else { Err(io::Error::other(format!("tar ended with {read} and {stored}"))) }
}

/// Fill each account's empty home in the volume at `root` from the copy's
/// `/etc/skel`, owned by the account.
fn homes(tar: &str, root: &Path, accounts: &[(String, u32, u32, String)]) -> io::Result<()> {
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
fn copy_from(tar: &str, args: &[String], into: &Path) -> io::Result<()> {
    let mut read = clean(tar);
    read.args(args).stdout(Stdio::piped()).stdin(Stdio::null());
    spawn_without_access_times(&mut read);
    let mut reader = read.spawn()?;
    let pipe = reader.stdout.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let mut write = clean(tar);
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

/// A password in clear text: one fixed buffer, never grown or copied,
/// in this program's locked memory, zeroed when dropped.
pub struct Clear {
    buf: [u8; PASSWORD_MAX],
    len: usize,
}

impl Clear {
    fn new() -> Self {
        Self { buf: [0; PASSWORD_MAX], len: 0 }
    }

    /// Its bytes.
    pub fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    /// Add one byte; false when the buffer is full.
    fn push(&mut self, byte: u8) -> bool {
        match self.buf.get_mut(self.len) {
            Some(slot) => {
                *slot = byte;
                self.len += 1;
                true
            }
            None => false,
        }
    }
}

impl Drop for Clear {
    fn drop(&mut self) {
        self.buf.fill(0);
        std::hint::black_box(&self.buf);
        self.len = 0;
    }
}

/// Read one line from `fd` into a [`Clear`], a byte at a time (no buffer of
/// the standard library holds it): up to the newline, which is not kept.
/// Ctrl+C (with `ISIG` off, the byte 3) or the end of input refuses.
pub fn read_password(fd: rustix::fd::BorrowedFd<'_>) -> io::Result<Clear> {
    let mut clear = Clear::new();
    let mut byte = [0u8; 1];
    loop {
        match rustix::io::read(fd, &mut byte)? {
            0 => return Err(io::Error::other("no password given")),
            _ => match byte[0] {
                b'\n' | b'\r' => break,
                3 => return Err(io::Error::other("cancelled")),
                value => {
                    if !clear.push(value) {
                        return Err(io::Error::other("the password is too long"));
                    }
                }
            },
        }
    }
    byte[0] = 0;
    std::hint::black_box(&byte);
    Ok(clear)
}

/// Ask for a password on standard input: on a terminal without echo and
/// with Ctrl+C read as a byte (`ISIG` off), the terminal set back after.
fn ask(prompt: &str) -> io::Result<Clear> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    let stdin = rustix::stdio::stdin();
    // A terminal whose echo cannot be turned off refuses: the password
    // would show.
    let saved = if rustix::termios::isatty(stdin) { Some(tcgetattr(stdin)?) } else { None };
    if let Some(saved) = &saved {
        let mut quiet = saved.clone();
        quiet.local_modes.remove(LocalModes::ECHO | LocalModes::ISIG);
        tcsetattr(stdin, OptionalActions::Flush, &quiet)?;
    }
    eprint!("{prompt}");
    let read = read_password(stdin);
    if let Some(saved) = &saved {
        tcsetattr(stdin, OptionalActions::Flush, saved)?;
        eprintln!();
    }
    read
}

/// Set `password` for `names` in the copy at `root` with `chpasswd
/// --root`, which hashes it with yescrypt itself (`-c YESCRYPT`, no PAM,
/// so no audit record of a password change reaches the decoy). Each line
/// goes to its input straight from the names and the one buffer.
fn set_passwords(root: &Path, names: &[String], password: &Clear) -> io::Result<()> {
    let mut command = clean(CHPASSWD);
    command.args(["-c", "YESCRYPT", "--root"]).arg(root);
    command.stdin(Stdio::piped()).stdout(Stdio::null());
    spawn_without_access_times(&mut command);
    let mut child = command.spawn()?;
    let mut input = child.stdin.take().ok_or_else(|| io::Error::other("no pipe"))?;
    let written = names.iter().try_for_each(|name| {
        input.write_all(name.as_bytes())?;
        input.write_all(b":")?;
        input.write_all(password.bytes())?;
        input.write_all(b"\n")
    });
    drop(input);
    let status = child.wait()?;
    written?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("chpasswd ended with {status}")))
    }
}

/// Refuse while a package manager is at work or an update is pending on
/// the system at `root` (`/`): no file of [`LOCKS`] locked, none of
/// [`MARKERS`] there.
fn check_idle(root: &Path) -> Result<(), Refusal> {
    let at = |path: &str| root.join(path.trim_start_matches('/'));
    check_idle_in(&LOCKS.map(|(path, text)| (at(path), text)))?;
    for (path, text) in MARKERS {
        match std::fs::symlink_metadata(at(path)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(Refusal::new("clone-busy", text)),
            Err(e) => return Err(refused("clone-busy")(e)),
        }
    }
    Ok(())
}

/// Refuse unless no file of `paths` is locked by another open file, saying
/// the text paired with a held one: each is opened read-only (without
/// changing its access time) and the kernel asked. A missing file is no
/// lock; any other error refuses.
fn check_idle_in(paths: &[(PathBuf, &str)]) -> Result<(), Refusal> {
    use rustix::fs::{Mode, OFlags};
    for (path, busy) in paths {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let opened = nails_teardown::noatime::with_noatime(|extra| {
            rustix::fs::open(path, flags | extra, Mode::empty())
        });
        let fd = match opened {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(e) => return Err(refused("clone-busy")(e.into())),
        };
        if lock_held(&fd).map_err(refused("clone-busy"))? {
            return Err(Refusal::new("clone-busy", *busy));
        }
    }
    Ok(())
}

/// Whether another open file holds a lock on the file open as `fd`: an
/// fcntl lock (`F_OFD_GETLK` for a write lock on all of it, which also
/// reports other processes' locks; dpkg's and rpm's) or a flock (a
/// non-blocking try, given back at once; snapd's).
#[allow(unsafe_code)]
pub fn lock_held(fd: &rustix::fd::OwnedFd) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    // SAFETY: `flock` is plain data; zero is a valid value of every field.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as libc::c_short;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: a valid descriptor and a pointer to a `flock` this call fills.
    let done = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_OFD_GETLK, &mut lock) };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    if lock.l_type != libc::F_UNLCK as libc::c_short {
        return Ok(true);
    }
    use rustix::fs::{FlockOperation, flock};
    match flock(fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            flock(fd, FlockOperation::Unlock)?;
            Ok(false)
        }
        Err(rustix::io::Errno::WOULDBLOCK) => Ok(true),
        Err(e) => Err(e.into()),
    }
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
    check_idle(Path::new("/"))?;
    let init = crate::volume::init_beside(origin)?;
    let tar = TAR;
    let list = |path: &str| listing(path).map_err(refused("clone-copy"));
    let plan = plan(&list("/")?, &list("/var")?, &list("/var/lib")?, with);
    let release = rustix::system::uname().release().to_string_lossy().into_owned();
    check_source(Path::new("/"), &release, &plan)?;
    say("copying this system onto the volume");
    let list = walk(Path::new("/"), &plan).map_err(refused("clone-source"))?;
    copy(tar, &list, Path::new("/"), &root).map_err(refused("clone-copy"))?;
    let read = |path: &str| std::fs::read_to_string(root.join(path)).map_err(refused("clone-copy"));
    let accounts = accounts(&read("etc/passwd")?);
    homes(tar, &root, &accounts).map_err(refused("clone-copy"))?;
    lock_and_set(&root, &accounts)?;
    install(&root, origin, &init)?;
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

/// The copy's files that hold password hashes, in shadow's format: the
/// hash in the second field.
pub const HASH_FILES: [&str; 4] = ["etc/shadow", "etc/shadow-", "etc/gshadow", "etc/gshadow-"];

/// Remove every hash from the copy's shadow and gshadow files and their
/// backups, empty `security/opasswd` (old hashes), then ask for the new
/// password and set it.
fn lock_and_set(root: &Path, accounts: &[(String, u32, u32, String)]) -> Result<(), Refusal> {
    strip_hashes(root).map_err(refused("clone-password"))?;
    let first = ask("password for the copy's accounts: ").map_err(refused("clone-password"))?;
    let again = ask("the same again: ").map_err(refused("clone-password"))?;
    same_password(first.bytes(), again.bytes())?;
    drop(again);
    let names: Vec<String> = accounts.iter().map(|account| account.0.clone()).collect();
    set_passwords(root, &names, &first).map_err(refused("clone-password"))
}

/// Remove every hash the copy at `root` holds (see [`lock_and_set`]).
pub fn strip_hashes(root: &Path) -> io::Result<()> {
    for file in HASH_FILES {
        let path = root.join(file);
        match std::fs::read_to_string(&path) {
            Ok(text) => std::fs::write(&path, without_hashes(&text))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let opasswd = root.join("etc/security/opasswd");
    match std::fs::OpenOptions::new().write(true).truncate(true).open(&opasswd) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Refuse an empty password, or two answers that differ.
fn same_password(first: &[u8], again: &[u8]) -> Result<(), Refusal> {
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
    // Root's own modes whatever the caller's umask: a directory others may
    // write would let them replace the hook or add one systemd-shutdown runs.
    for dir in ["usr/local", crate::init_nixos::SBIN] {
        open_mode(&root.join(dir)).map_err(&write)?;
    }
    crate::init_nixos::put_program(&sbin.join("nails-kexec"), &program).map_err(&write)?;
    crate::init_nixos::put_program(&sbin.join("nails-init"), init).map_err(&write)?;
    let hook = PathBuf::from(kernel::FHS_HOOK.trim_start_matches('/'));
    let hook = root.join(hook);
    let hooks = hook.parent().unwrap_or(root);
    std::fs::create_dir_all(hooks).map_err(&write)?;
    open_mode(hooks).map_err(&write)?;
    crate::init_nixos::put_program(&hook, init).map_err(&write)?;
    crate::init_nixos::put_link(&root.join("nails"), "usr/local/sbin/nails-kexec").map_err(&write)
}

/// Give the directory at `path` mode 0755.
fn open_mode(path: &Path) -> io::Result<()> {
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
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
