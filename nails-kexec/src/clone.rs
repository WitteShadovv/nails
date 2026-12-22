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
//!    dm-crypt or not empty, a swap on a disk (the `swap` check `activate`
//!    makes: the password must not be paged out), an automount point
//!    anywhere the copy would read;
//! 2. the copy: a walk lists every entry ([`walk`]: no automount point is
//!    entered, another file system is not); then a package manager at work
//!    (a lock of dpkg's or rpm's held, asked of the kernel; pacman's lock
//!    file there) or a pending offline update (`/system-update`,
//!    `/etc/system-update`) refuses ([`check_idle`], whose paths' directories
//!    are looked at as the walk looks); and the decoy's GNU tar reads
//!    exactly those, without recursion, and writes them into
//!    the volume, both in a mount namespace whose mounts keep no access time
//!    ([`spawn_without_access_times`]), with RD31's flags (`--xattrs
//!    --xattrs-include='*' --acls --sparse --one-file-system
//!    --numeric-owner`, no `--selinux`). Copied: `/usr` (without
//!    `/usr/local`), `/etc` (without `fstab` and `crypttab`), `/boot`
//!    (without `grub`, Fedora's `grub2` and `loader` entries, and `efi`, which
//!    disarms every boot loader script),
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
//!    with `chpasswd -c <the copy's ENCRYPT_METHOD> --root` (no PAM, so no
//!    audit record);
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
use std::io::{self, Write};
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
pub const EXCLUDED: [&str; 9] = [
    "etc/fstab",
    "etc/crypttab",
    "boot/grub",
    "boot/grub2",
    "boot/loader",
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
/// lock another open file holds ([`lock_held`]).
pub const LOCKS: [(&str, &str); 4] = [
    ("/var/lib/dpkg/lock-frontend", BUSY),
    ("/var/lib/dpkg/lock", BUSY),
    ("/var/lib/rpm/.rpm.lock", BUSY),
    ("/usr/lib/sysimage/rpm/.rpm.lock", BUSY),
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
        if look(&at, false)?.dir && automount(&at)? {
            return Err(io::Error::other(format!(
                "/{single} is an idle automount point: mount it, then run this again"
            )));
        }
        push(Path::new(single));
    }
    for tree in &plan.trees {
        let root = from.join(tree);
        if automount(&root)? {
            return Err(io::Error::other(format!(
                "/{tree} is an idle automount point: mount it, then run this again"
            )));
        }
        let dev = look(&root, false)?.dev;
        let mut stack = vec![PathBuf::from(tree)];
        while let Some(rel) = stack.pop() {
            push(&rel);
            for (name, meta) in entries(&from.join(&rel))? {
                let child = rel.join(&name);
                let other_tree = plan.trees.iter().any(|tree| Path::new(tree) == child);
                if other_tree || excluded(&child.to_string_lossy(), with_usr_local) {
                    continue;
                }
                if meta.dir {
                    if automount(&from.join(&child))? {
                        let text = format!(
                            "/{} is an idle automount point: mount it, then run this again",
                            child.display()
                        );
                        return Err(io::Error::other(text));
                    }
                    if meta.dev == dev {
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

/// What `statx` says of a decoy path, asked with `AT_NO_AUTOMOUNT`: glibc's
/// `stat` and `lstat` (and so `std::fs::metadata`) ask without it, which
/// mounts an idle automount point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    /// A directory.
    pub dir: bool,
    /// A symbolic link (only where the link is not followed).
    pub link: bool,
    /// A regular file.
    pub file: bool,
    /// The permission bits.
    pub mode: u32,
    /// The device it lies on.
    pub dev: (u32, u32),
}

/// [`Look`] at `path`, its last link followed where `follow`.
pub fn look(path: &Path, follow: bool) -> io::Result<Look> {
    use rustix::fs::{AtFlags, StatxFlags};
    let mut flags = AtFlags::NO_AUTOMOUNT;
    if !follow {
        flags |= AtFlags::SYMLINK_NOFOLLOW;
    }
    let want = StatxFlags::TYPE | StatxFlags::MODE;
    let stat = rustix::fs::statx(rustix::fs::CWD, path, flags, want)?;
    let kind = u32::from(stat.stx_mode) & libc::S_IFMT;
    Ok(Look {
        dir: kind == libc::S_IFDIR,
        link: kind == libc::S_IFLNK,
        file: kind == libc::S_IFREG,
        mode: u32::from(stat.stx_mode) & 0o7777,
        dev: (stat.stx_dev_major, stat.stx_dev_minor),
    })
}

/// The entries of the directory at `path` and what [`look`] says of each,
/// the directory read with `O_NOATIME`.
fn entries(path: &Path) -> io::Result<Vec<(std::ffi::OsString, Look)>> {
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
        let meta = look(&path.join(&name), false)?;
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
        let meta = look(&Path::new(path).join(&name), false)?;
        let kind = if meta.link {
            Kind::Link
        } else if meta.dir {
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
    let executable = |path: &str| matches!(look(&at(path), true), Ok(meta) if meta.file && meta.mode & 0o111 != 0);
    let file = |path: &str| matches!(look(&at(path), true), Ok(meta) if meta.file);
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
    let copy = InRoot::open(root)?;
    for (_, uid, gid, home) in accounts {
        let Some(rel) = home.strip_prefix('/').filter(|rel| !rel.is_empty()) else { continue };
        if !(rel == "root" || rel.starts_with("home/")) {
            continue;
        }
        let dir = copy.dir(rel)?;
        let at = copy.checked(rel, &dir)?;
        let skel = root.join("etc/skel");
        copy.checked("etc/skel", &copy.dir("etc/skel")?)?;
        let mut args: Vec<String> = ["-c", "-f", "-", "-C"].map(String::from).into();
        args.push(skel.to_string_lossy().into_owned());
        args.extend([format!("--owner=+{uid}"), format!("--group=+{gid}"), ".".into()]);
        copy_from(tar, &args, &at)?;
        // After the copy: tar gives `.` skel's own owner and mode.
        std::os::unix::fs::fchown(&dir, Some(*uid), Some(*gid))?;
        rustix::fs::fchmod(&dir, rustix::fs::Mode::from_raw_mode(0o700))?;
    }
    Ok(())
}

/// The copy on the volume, for the writes after the copy: every path is
/// resolved inside it (`RESOLVE_IN_ROOT`), so a link the copy holds, such
/// as an absolute `/usr/local/sbin`, never leads a write onto the system
/// the copy was taken from.
pub struct InRoot {
    root: rustix::fd::OwnedFd,
    path: PathBuf,
}

impl InRoot {
    /// The copy whose root directory is `root`.
    pub fn open(root: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(Self { root: rustix::fs::open(root, flags, Mode::empty())?, path: root.to_path_buf() })
    }

    fn resolve() -> rustix::fs::ResolveFlags {
        use rustix::fs::ResolveFlags;
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
    }

    fn at(&self, rel: &str, flags: rustix::fs::OFlags) -> io::Result<rustix::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        let rel = if rel.is_empty() { "." } else { rel };
        let flags = flags | OFlags::CLOEXEC;
        Ok(rustix::fs::openat2(&self.root, rel, flags, Mode::empty(), Self::resolve())?)
    }

    /// The directory `rel`, made with mode 0755 (and its parents) where
    /// missing, open for reading.
    pub fn dir(&self, rel: &str) -> io::Result<rustix::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        let mut done = String::new();
        for part in rel.split('/').filter(|part| !part.is_empty()) {
            let next = if done.is_empty() { part.to_string() } else { format!("{done}/{part}") };
            match self.at(&next, OFlags::PATH | OFlags::DIRECTORY) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let parent = self.at(&done, OFlags::PATH | OFlags::DIRECTORY)?;
                    match rustix::fs::mkdirat(&parent, part, Mode::from_raw_mode(0o755)) {
                        Ok(()) => {}
                        // A name there that does not resolve inside the copy:
                        // a link that leads out of it, which is refused.
                        Err(rustix::io::Errno::EXIST) => {
                            return Err(io::Error::other(format!(
                                "{next} in the copy is a link that leads out of it"
                            )));
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) => return Err(e),
            }
            done = next;
        }
        self.at(&done, OFlags::RDONLY | OFlags::DIRECTORY)
    }

    /// The file `rel`'s bytes, `None` where it does not exist.
    pub fn read(&self, rel: &str) -> io::Result<Option<Vec<u8>>> {
        use rustix::fs::OFlags;
        match self.at(rel, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK) {
            Ok(fd) => {
                let mut bytes = Vec::new();
                std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut bytes)?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Write `bytes` to `rel` through a new name renamed over it, with
    /// `mode`, or with the old file's owner and mode where `keep` and it
    /// existed.
    pub fn write(&self, rel: &str, bytes: &[u8], mode: u32, keep: bool) -> io::Result<()> {
        use rustix::fs::{AtFlags, Mode, OFlags};
        let (parent, name) = rel.rsplit_once('/').unwrap_or(("", rel));
        let dir = self.dir(parent)?;
        let old = match rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if keep => Some(stat),
            Ok(_) => None,
            Err(rustix::io::Errno::NOENT) => None,
            Err(e) => return Err(e.into()),
        };
        let new = format!(".{name}.new");
        match rustix::fs::unlinkat(&dir, new.as_str(), AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = rustix::fs::openat(&dir, new.as_str(), flags, Mode::from_raw_mode(0o600))?;
        let file = std::fs::File::from(file);
        std::io::Write::write_all(&mut &file, bytes)?;
        match old {
            Some(stat) => {
                std::os::unix::fs::fchown(&file, Some(stat.st_uid), Some(stat.st_gid))?;
                rustix::fs::fchmod(&file, Mode::from_raw_mode(stat.st_mode & 0o7777))?;
            }
            None => rustix::fs::fchmod(&file, Mode::from_raw_mode(mode))?,
        }
        rustix::fs::renameat(&dir, new.as_str(), &dir, name)?;
        Ok(())
    }

    /// Make `name` in the copy's root a link to `target`.
    pub fn link(&self, name: &str, target: &str) -> io::Result<()> {
        use rustix::fs::AtFlags;
        match rustix::fs::unlinkat(&self.root, name, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        Ok(rustix::fs::symlinkat(target, &self.root, name)?)
    }

    /// The path a tool given `rel` by name reaches, refused unless it is the
    /// directory `dir` resolved inside the copy (no link leads it out).
    pub fn checked(&self, rel: &str, dir: &rustix::fd::OwnedFd) -> io::Result<PathBuf> {
        let inside = rustix::fs::fstat(dir)?;
        let path = self.path.join(rel);
        let reached = std::fs::metadata(&path)?;
        if (reached.dev(), reached.ino()) == (inside.st_dev, inside.st_ino) {
            Ok(path)
        } else {
            Err(io::Error::other(format!("{rel} in the copy leads out of it")))
        }
    }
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

impl Default for Clear {
    fn default() -> Self {
        Self::new()
    }
}

impl Clear {
    /// An empty buffer.
    pub fn new() -> Self {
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

/// Read one line from `fd` into the caller's `clear`, a byte at a time (no
/// buffer of the standard library holds it, and the password is never
/// moved, so no copy of it stays behind): up to the newline, which is not
/// kept. Ctrl+C (with `ISIG` off, the byte 3), Ctrl+\\ (28) or Ctrl+Z (26) or the end of input refuses.
pub fn read_password(fd: rustix::fd::BorrowedFd<'_>, clear: &mut Clear) -> io::Result<()> {
    let mut byte = [0u8; 1];
    loop {
        match rustix::io::read(fd, &mut byte)? {
            0 => return Err(io::Error::other("no password given")),
            _ => match byte[0] {
                b'\n' | b'\r' => break,
                3 | 26 | 28 => return Err(io::Error::other("cancelled")),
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
    Ok(())
}

/// Ask for a password on standard input: on a terminal without echo and
/// with Ctrl+C read as a byte (`ISIG` off), the terminal set back after.
fn ask(prompt: &str, clear: &mut Clear) -> io::Result<()> {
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
    let read = read_password(stdin, clear);
    if let Some(saved) = &saved {
        tcsetattr(stdin, OptionalActions::Flush, saved)?;
        eprintln!();
    }
    read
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
/// --root`, which hashes it itself with the copy's `ENCRYPT_METHOD`
/// ([`encrypt_method`]), the way that distribution's own tools hash (`-c`:
/// no PAM, so no audit record of a password change reaches the decoy; and
/// Fedora 45's PAM fails in a `--root` copy). Each line goes to its input
/// straight from the names and the one buffer.
fn set_passwords(root: &Path, names: &[String], password: &Clear) -> io::Result<()> {
    let defs = InRoot::open(root)?.read("etc/login.defs")?;
    let defs = defs.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no etc/login.defs"))?;
    let defs = String::from_utf8(defs).map_err(io::Error::other)?;
    let method = encrypt_method(&defs).map_err(io::Error::other)?;
    let mut command = clean(CHPASSWD);
    command.args(["-c", method, "--root"]).arg(root);
    command.stdin(Stdio::piped()).stdout(Stdio::null());
    spawn_without_access_times(&mut command);
    crate::selinux::same_domain(&mut command)?;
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
/// [`MARKERS`] there. A directory on the way to one that is an idle
/// automount point refuses, unmounted ([`way_in`]).
pub fn check_idle(root: &Path) -> Result<(), Refusal> {
    let at = |path: &str| root.join(path.trim_start_matches('/'));
    let mut locks = Vec::new();
    for (path, text) in LOCKS {
        if way_in(root, path)? {
            locks.push((at(path), text));
        }
    }
    check_idle_in(&locks)?;
    for (path, text) in MARKERS {
        if !way_in(root, path)? {
            continue;
        }
        match look(&at(path), false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(Refusal::new("clone-busy", text)),
            Err(e) => return Err(refused("clone-busy")(e)),
        }
    }
    Ok(())
}

/// Whether every directory on the way to `path` below `root` is there
/// (`false` when one is missing, and so is `path`), each looked at
/// without mounting it: an idle automount point among them refuses, since
/// opening `path` would mount it.
pub fn way_in(root: &Path, path: &str) -> Result<bool, Refusal> {
    let mut dir = root.to_path_buf();
    let mut parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    parts.pop(); // the file itself
    for part in parts {
        dir.push(part);
        match look(&dir, false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(refused("clone-busy")(e)),
            Ok(seen) if !seen.dir || !automount(&dir).map_err(refused("clone-busy"))? => {}
            Ok(_) => {
                let shown = dir.strip_prefix(root).unwrap_or(&dir).display();
                let text =
                    format!("/{shown} is an idle automount point: mount it, then run this again");
                return Err(Refusal::new("clone-source", text));
            }
        }
    }
    Ok(true)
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
/// non-blocking try, given back at once; some tools take one).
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
    image_based(Path::new("/"))?;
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
    // A disk swap could take the pages that hold the new password (here and
    // in chpasswd): refused as activate refuses it, before anything is written.
    crate::checks::swap_on(&nails_core::RealFilesystem)?;
    let init = crate::volume::init_beside(origin)?;
    let tar = TAR;
    let list = |path: &str| listing(path).map_err(refused("clone-copy"));
    let plan = plan(&list("/")?, &list("/var")?, &list("/var/lib")?, with);
    let release = rustix::system::uname().release().to_string_lossy().into_owned();
    check_source(Path::new("/"), &release, &plan)?;
    say("copying this system onto the volume");
    let list = walk(Path::new("/"), &plan).map_err(refused("clone-source"))?;
    // After the walk, which refuses an automount point the copy would read;
    // the busy check looks at its own paths' directories the same way.
    check_idle(Path::new("/"))?;
    copy(tar, &list, Path::new("/"), &root).map_err(refused("clone-copy"))?;
    let read = |path: &str| std::fs::read_to_string(root.join(path)).map_err(refused("clone-copy"));
    let accounts = accounts(&read("etc/passwd")?);
    homes(tar, &root, &accounts).map_err(refused("clone-copy"))?;
    lock_and_set(&root, &accounts)?;
    install(&root, origin, &init)?;
    same_usr_time(Path::new("/usr"), &root.join("usr")).map_err(refused("clone-copy"))?;
    crate::selinux::relabel(&root)?;
    check(&root, &init)?;
    say("done: the volume holds a copy of this system");
    Ok(())
}

/// Give the copy's `usr` (`to`) the modification time of this system's
/// (`from`), which the copy's writes changed. systemd compares it with the
/// `.updated` stamps of `/etc` and `/var`: a newer `/usr` runs the update
/// units (hwdb, journal catalog, ldconfig) at the copy's first start, which
/// this system had already run.
pub fn same_usr_time(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, UTIME_OMIT};
    let stat = rustix::fs::lstat(from)?;
    let times = Timestamps {
        last_access: Timespec { tv_sec: 0, tv_nsec: UTIME_OMIT },
        last_modification: Timespec { tv_sec: stat.st_mtime, tv_nsec: stat.st_mtime_nsec as _ },
    };
    rustix::fs::utimensat(CWD, to, &times, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(())
}

/// The marks of an image-based system (ostree: Silverblue, Kinoite, CoreOS,
/// bootc images), whose `/home`, `/root`, `/opt` and `/srv` are links into
/// `/var`: a copy of it would be partial, so the clone refuses it, as NAILS
/// refuses those systems elsewhere (docs/decoy-requirements.md).
pub const IMAGE_BASED: [&str; 2] = ["run/ostree-booted", "sysroot/ostree"];

/// Why an image-based system is refused.
const OSTREE: &str = "an image-based (ostree) system, which the clone does not copy";

/// Refuse the clone of an image-based system at `root` ([`IMAGE_BASED`]);
/// a mark that cannot be looked at refuses too.
pub fn image_based(root: &Path) -> Result<(), Refusal> {
    for mark in IMAGE_BASED {
        match std::fs::symlink_metadata(root.join(mark)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => return Err(Refusal::new("clone-image-based", format!("/{mark}: {OSTREE}"))),
            Err(e) => return Err(refused("clone-image-based")(e)),
        }
    }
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
    // Boxed before a byte is read: the buffers stay where they are until
    // they are wiped.
    let mut first = Box::new(Clear::new());
    let mut again = Box::new(Clear::new());
    ask("password for the copy's accounts: ", &mut first).map_err(refused("clone-password"))?;
    ask("the same again: ", &mut again).map_err(refused("clone-password"))?;
    same_password(first.bytes(), again.bytes())?;
    drop(again);
    let names: Vec<String> = accounts.iter().map(|account| account.0.clone()).collect();
    set_passwords(root, &names, &first).map_err(refused("clone-password"))
}

/// Remove every hash the copy at `root` holds (see [`lock_and_set`]).
pub fn strip_hashes(root: &Path) -> io::Result<()> {
    let copy = InRoot::open(root)?;
    for file in HASH_FILES {
        if let Some(bytes) = copy.read(file)? {
            let text = String::from_utf8(bytes).map_err(|_| io::Error::other("not text"))?;
            copy.write(file, without_hashes(&text).as_bytes(), 0o600, true)?;
        }
    }
    if copy.read("etc/security/opasswd")?.is_some() {
        copy.write("etc/security/opasswd", b"", 0o600, true)?;
    }
    Ok(())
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
    let copy = InRoot::open(root).map_err(&write)?;
    // Root's own modes whatever the caller's umask: a directory others may
    // write would let them replace the hook or add one systemd-shutdown runs.
    let hooks =
        kernel::FHS_HOOK.trim_start_matches('/').rsplit_once('/').map_or("", |(dir, _)| dir);
    for dir in ["usr/local", crate::init_nixos::SBIN, hooks] {
        let fd = copy.dir(dir).map_err(&write)?;
        rustix::fs::fchmod(&fd, rustix::fs::Mode::from_raw_mode(0o755))
            .map_err(|e| write(e.into()))?;
    }
    let sbin = crate::init_nixos::SBIN;
    copy.write(&[sbin, "nails-kexec"].join("/"), &program, 0o755, false).map_err(&write)?;
    copy.write(&[sbin, "nails-init"].join("/"), init, 0o755, false).map_err(&write)?;
    copy.write(kernel::FHS_HOOK.trim_start_matches('/'), init, 0o755, false).map_err(&write)?;
    copy.link("nails", "usr/local/sbin/nails-kexec").map_err(&write)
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
