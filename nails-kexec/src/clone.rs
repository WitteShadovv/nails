// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `init --clone [--with <dir>]...`: copy the running system, one that is
//! not NixOS (Debian, Ubuntu, Fedora, Arch), onto the volume as its hidden
//! system, once, before the first `activate`.
//!
//! The volume is prepared as for `init` with a configuration: dm-crypt over
//! a partition or a whole disk, unlocked, an empty ext4 file system mounted,
//! this program and `nails-init` on it, run from there as root. In this
//! order:
//! 1. refusals: no access-time-free namespace, a volume that is not
//!    dm-crypt, not empty or a file system of the decoy's own (mounted at a
//!    system place, or by a line of its fstab), a swap on a disk (the `swap` check `activate`
//!    makes: the password must not be paged out), an automount point
//!    anywhere the copy would read;
//!    a system whose kernels a copy could not start, a volume without the room
//!    ([`ahead`]); then the questions, also before anything is copied: whether
//!    the volume's visible header is accepted, and the copy's new password,
//!    twice and refused when it opens an account of the decoy. It stays in one
//!    fixed buffer in this program's locked, undumpable memory until step 4
//!    sets it, and is wiped on every way out, a signal's too;
//! 2. the copy: a walk lists every entry ([`walk`]: no automount point is
//!    entered, another file system is not); then a package manager at work
//!    (a lock of dpkg's, rpm's or snapd's held, asked of the kernel;
//!    pacman's lock file there) or a pending offline update (`/system-update`,
//!    `/etc/system-update`) refuses ([`check_idle`], whose paths' directories
//!    are looked at as the walk looks), as does one that ran by the end of
//!    the copy ([`busy::unchanged`]); and the decoy's GNU tar reads
//!    exactly those, without recursion, and writes them into
//!    the volume, both in a mount namespace whose mounts keep no access time
//!    ([`spawn_without_access_times`]), with RD31's flags (`--xattrs
//!    --xattrs-include='*' --acls --sparse --one-file-system
//!    --numeric-owner`, no `--selinux`). Copied: `/usr` (without
//!    `/usr/local`), `/etc` (without `fstab` and the tables of device
//!    mappings: `crypttab`, `crypttab.initramfs`, `clonetab`, `veritytab` and
//!    `integritytab`), `/boot`
//!    (without `grub`, Fedora's `grub2` and `loader` entries, and `efi`, which
//!    disarms every boot loader script),
//!    the merged-usr links, and from `/var/lib` a closed list of state
//!    directories ([`VAR_LIB`]). `/opt`, `/usr/local` and `/var/lib/sss`
//!    only with `--with`. Every other directory of `/`, `/var` and
//!    `/var/lib` is created empty with its owner and mode, so a program that
//!    misses its state fails visibly;
//! 3. the homes: each account's home under `/home` (and root's) empty but
//!    for `/etc/skel`; then the session marker ([`crate::marker`]): where the
//!    copy has GNOME or KDE Plasma, a locked dark teal pattern on its desktop
//!    and lock screen (GNOME's login screen shows a small tile), written only inside the copy;
//! 4. the passwords: every hash of the copy's shadow and gshadow files and
//!    their backups is removed and `security/opasswd` emptied (the decoy's
//!    passwords never open the hidden system), and the new password is set
//!    for root and every normal account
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
//! (`adjtime`, `localtime`), and carried again at every entry
//! (`nails-init`'s clock step). No `fstab` and no table of device
//! mappings is written, or the session could set up the decoy's devices: a
//! `clonetab` line would copy over one of its drives. The hidden command line
//! holds `fstab=no luks=no` as well. Nor is an initrd made:
//! `nails-init` is the RAM disk, so no mkinitcpio or dracut is needed. The
//! clone boots with `lockdown=integrity` ([`nails_fence::cmdline::LOCKDOWN`]),
//! so only modules signed with the kernel's build key load in it.

use crate::Refusal;
use crate::accepts::Accepts;
use crate::activate::say;
use crate::password::{self, Decoy};
use nails_enter::kernel;
use nails_sys::noatime::spawn_without_access_times;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The state directories of `/var/lib` the copy keeps: the package
/// databases (dpkg's and apt's, pacman's), the network (NetworkManager's,
/// iwd's Wi-Fi networks, dhcpcd's DUID), Bluetooth pairings, accounts,
/// display managers (`gdm3` is Debian's name, `gdm` Arch's), flatpak,
/// snapd, the modules an update of the SELinux policy is built from,
/// cloud-init's (whose instance state keeps it from running again as
/// on a new machine, with new SSH host keys) and systemd's (whose random
/// seed, coredumps and pstore files are left out, [`EXCLUDED`]).
pub const VAR_LIB: [&str; 20] = [
    "dpkg",
    "apt",
    "pacman",
    "ucf",
    "NetworkManager",
    "iwd",
    "dhcpcd",
    "bluetooth",
    "AccountsService",
    "gdm3",
    "gdm",
    "lightdm",
    "sddm",
    "flatpak",
    "snapd",
    "cloud",
    "systemd",
    "polkit-1",
    "colord",
    "selinux",
];

/// What `--with` may add.
pub const OPTIONAL: [&str; 3] = ["/opt", "/usr/local", "/var/lib/sss"];

/// What the copy leaves out, as tar matches it from `/`.
pub const EXCLUDED: [&str; 13] = [
    "etc/fstab",
    "etc/crypttab",
    "etc/crypttab.initramfs",
    "etc/clonetab",
    "etc/veritytab",
    "etc/integritytab",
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

/// The longest password taken, in bytes: chpasswd refuses a longer one, only
/// after the whole copy ([`crate::password::MAX`]).
pub const PASSWORD_MAX: usize = crate::password::MAX;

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

/// Whether `rel` is what sssd keeps of a domain's passwords: each domain's
/// cache (`db/cache_<domain>.ldb`, with the salted hash of every password it
/// saw), its secrets and its memory cache. `--with /var/lib/sss` copies none
/// of them, so a domain account logs in to the copy only after its domain
/// answered there. The directories `secrets` and `mc` themselves are copied,
/// empty, with their owner, mode and label: sssd does not make them.
fn domain_secret(rel: &str) -> bool {
    let Some(rel) = rel.strip_prefix("var/lib/sss/") else { return false };
    ["db/cache_", "secrets/", "mc/"].iter().any(|left| rel.starts_with(left))
}

/// Whether `rel` (relative to `/`) is left out of the copy: [`EXCLUDED`]
/// and what lies below, a [`domain_secret`], and `usr/local` unless `--with` asked for it.
pub fn excluded(rel: &str, with_usr_local: bool) -> bool {
    let under = |path: &str| rel == path || rel.starts_with(&format!("{path}/"));
    EXCLUDED.iter().any(|path| under(path))
        || domain_secret(rel)
        || (!with_usr_local && under("usr/local"))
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
    let stat = nails_sys::nomount::look(path, follow)?;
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
    use rustix::fs::OFlags;
    use std::os::unix::ffi::OsStrExt;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = nails_sys::decoy::open(Path::new(path), flags)?;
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

/// [`refused`] for a step after the copy began, with what that leaves.
fn broken(id: &'static str) -> impl Fn(io::Error) -> Refusal {
    move |e| Refusal::new(id, format!("the clone failed: {e}; {PARTIAL}"))
}

/// The entries of the decoy's directory `path`, read without changing its
/// access time (`O_NOATIME`, root's), and each one's kind by `lstat`.
fn listing(path: &str) -> io::Result<Vec<(String, Kind)>> {
    use rustix::fs::OFlags;
    if automount(Path::new(path))? {
        return Err(io::Error::other(format!("{path} is an automount point")));
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = nails_sys::decoy::open(Path::new(path), flags)?;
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
    use rustix::fs::OFlags;
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = nails_sys::decoy::open(path, flags)?;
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
    let nixos = nails_sys::nomount::file_type(&at("/etc/NIXOS"), false);
    if nixos.map_err(refused("clone-source"))?.is_some() {
        let text = "this is NixOS, which is not copied: install a configuration of its own with \
                    `init <flake directory>#<configuration>`";
        return Err(Refusal::new("clone-source", text));
    }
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

/// A command with a clean environment: tar, chpasswd and cryptsetup must not
/// take options from the caller's (`TAR_OPTIONS`).
pub(crate) fn clean(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C");
    command
}

/// Run the reading tar in `from` (`/`) on the entries of `list` and the
/// writing tar into `into`, piped, both without access times. The reading
/// side may end with 1 (a file changed while it was read, which a running
/// system does), the writing side only with 0.
fn copy(
    tar: &str,
    list: &[u8],
    from: &Path,
    into: &Path,
    cancel: &crate::Cancel,
) -> io::Result<()> {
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
    // The list is longer than a pipe holds, so it is fed beside the wait,
    // which a signal ends: both tars are killed, and the feed with them.
    let (stored, read, fed) = std::thread::scope(|scope| {
        let feed = scope.spawn(move || names.write_all(list));
        let stored = loop {
            if cancel.is_set() {
                for child in [&mut writer, &mut reader] {
                    match child.kill() {
                        Ok(()) | Err(_) => {}
                    }
                }
            }
            match writer.try_wait() {
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
                Ok(Some(status)) => break Ok(status),
                Err(e) => break Err(e),
            }
        };
        let read = reader.wait();
        let fed = feed.join().map_err(|_| io::Error::other("the list was not given to tar"));
        (stored, read, fed)
    });
    let (stored, read) = (stored?, read?);
    fed??;
    let fine = read.code().is_some_and(|code| code <= 1) && stored.success();
    if fine { Ok(()) } else { Err(io::Error::other(format!("tar ended with {read} and {stored}"))) }
}

/// The arguments of the tar that reads `skel` with every entry owned by
/// `uid` and `gid`. `:ID`, not `+ID`: GNU tar 1.35 takes `+ID` without a
/// word and keeps each file's own owner, root's.
fn skel_args(skel: &Path, uid: u32, gid: u32) -> Vec<String> {
    let mut args: Vec<String> = ["-c", "-f", "-", "-C"].map(String::from).into();
    args.push(skel.to_string_lossy().into_owned());
    args.extend([format!("--owner=:{uid}"), format!("--group=:{gid}")]);
    // No name of the decoy's accounts is looked up.
    args.extend(["--numeric-owner".into(), ".".into()]);
    args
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
        copy_from(tar, &skel_args(&skel, *uid, *gid), &at)?;
        // After the copy: tar gives `.` skel's own mode.
        std::os::unix::fs::fchown(&dir, Some(*uid), Some(*gid))?;
        rustix::fs::fchmod(&dir, rustix::fs::Mode::from_raw_mode(0o700))?;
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

impl Default for Clear {
    fn default() -> Self {
        Self::new()
    }
}

impl Clear {
    /// An empty buffer.
    pub fn new() -> Self {
        Self { buf: [u8::default(); PASSWORD_MAX], len: 0 }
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
/// kept. Ctrl+C (with `ISIG` off, the byte 3), Ctrl+\\ (28), Ctrl+Z (26),
/// a NUL byte or the end of input refuses.
pub fn read_password(fd: rustix::fd::BorrowedFd<'_>, clear: &mut Clear) -> io::Result<()> {
    let mut byte = [0u8; 1];
    loop {
        match rustix::io::read(fd, &mut byte)? {
            0 => return Err(io::Error::other("no password given")),
            _ => match byte[0] {
                b'\n' | b'\r' => break,
                3 | 26 | 28 => return Err(io::Error::other("cancelled")),
                0 => return Err(io::Error::other(password::NUL_BYTE)),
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

/// `modes` without the terminal's echo and without its signal keys.
fn silenced(mut modes: rustix::termios::LocalModes) -> rustix::termios::LocalModes {
    use rustix::termios::LocalModes;
    modes.remove(LocalModes::ECHO | LocalModes::ISIG);
    modes
}

/// Ask for a password on standard input: on a terminal without echo and
/// with Ctrl+C read as a byte (`ISIG` off), the terminal set back after.
fn ask(prompt: &str, clear: &mut Clear) -> io::Result<()> {
    use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};
    let stdin = rustix::stdio::stdin();
    // A terminal whose echo cannot be turned off refuses: the password
    // would show.
    let saved = if rustix::termios::isatty(stdin) { Some(tcgetattr(stdin)?) } else { None };
    if let Some(saved) = &saved {
        let mut quiet = saved.clone();
        quiet.local_modes = silenced(quiet.local_modes);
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

/// Set `password` for `names` in the copy at `root` with `chpasswd
/// --root`, which hashes it itself with the copy's `ENCRYPT_METHOD`
/// ([`encrypt_method`]), the way that distribution's own tools hash (`-c`:
/// no PAM, so no audit record of a password change reaches the decoy; and
/// Fedora 45's PAM fails in a `--root` copy). Each line goes to its input
/// straight from the names and the one buffer.
fn set_passwords(
    chpasswd: &str,
    root: &Path,
    names: &[String],
    password: &Clear,
) -> io::Result<()> {
    let defs = InRoot::open(root)?.read("etc/login.defs")?;
    let defs = defs.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no etc/login.defs"))?;
    let defs = String::from_utf8(defs).map_err(io::Error::other)?;
    let method = encrypt_method(&defs).map_err(io::Error::other)?;
    let mut command = clean(chpasswd);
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

/// `init --clone` for this program at `origin`, with the `--with`
/// directories `with`.
pub fn init(origin: &Path, with: &[String]) -> Result<(), Refusal> {
    let may_isolate = nails_sys::noatime::may_spawn_without_access_times;
    init_by(origin, with, crate::init_nixos::harden, may_isolate)
}

/// [`init`], locking its memory with `harden` and asking `may_isolate`
/// whether it may copy without access times.
fn init_by(
    origin: &Path,
    with: &[String],
    harden: impl FnOnce() -> io::Result<()>,
    may_isolate: impl FnOnce() -> bool,
) -> Result<(), Refusal> {
    if let Some(dir) = with.iter().find(|dir| !OPTIONAL.contains(&dir.as_str())) {
        return Err(Refusal::new(
            "init-option",
            format!("--with takes /opt, /usr/local or /var/lib/sss, not {dir}"),
        ));
    }
    image_based(Path::new("/"))?;
    harden()
        .map_err(|e| Refusal::new("memory", format!("cannot lock this program's memory: {e}")))?;
    if !may_isolate() {
        return Err(Refusal::new(
            "init-namespace",
            "run this as root in the system's own user namespace",
        ));
    }
    let volume = crate::volume::to_set_up(origin)?;
    let disk = crate::init_nixos::crypt_only(volume.dev)?;
    let root = volume.root.clone();
    // An encrypted file system of this system's own is no volume.
    crate::checks::not_this_systems(&nails_core::RealFilesystem, &root)?;
    crate::checks::systemd_here()?;
    let top = crate::volume_files::Top::open(&root).map_err(refused("init-install"))?;
    // Before the look: another run's half copy is no reason for a new file system.
    let _only = crate::init_nixos::only_run(&top)?;
    check_empty(&root)?;
    // Before anything is copied or asked: the clone never replaces the
    // engine, or anything else, at the volume's `nails` (init-link-taken).
    let program = crate::init_nixos::program_id(origin)?;
    crate::init_nixos::link_slot(&top, program)?;
    // A disk swap could take the pages that hold the new password (here and
    // in chpasswd): refused as activate refuses it, before anything is written.
    crate::checks::swap_on(&nails_core::RealFilesystem)?;
    let init = crate::volume::init_beside(origin)?;
    let tar = TAR;
    let list = |path: &str| listing(path).map_err(refused("clone-copy"));
    let plan = plan(&list("/")?, &list("/var")?, &list("/var/lib")?, with);
    ahead::with_there(Path::new("/"), &plan, with)?;
    let release = rustix::system::uname().release().to_string_lossy().into_owned();
    check_source(Path::new("/"), &release, &plan)?;
    // Whatever can be known or asked is, before anything is copied: a copy
    // takes many minutes, and one that fails needs a new file system.
    ahead::finishable()?;
    let passwd = nails_sys::decoy::read(Path::new("/etc/passwd"));
    ahead::someone(&String::from_utf8_lossy(&passwd.map_err(refused("clone-source"))?), with)?;
    let shadow = password::read_shadow(Path::new("/etc/shadow")).map_err(for_clone)?;
    password::comparable(&shadow).map_err(for_clone)?;
    // A warning only: a drive that does not answer now stops `activate`, not
    // the copy. The header has a question of its own below.
    if let Err(refusal) = crate::init_nixos::warn_to_accept(disk, &root, Accepts::without_header) {
        say(&format!("warning: `activate` would refuse now: {refusal}"));
    }
    say("looking at what to copy");
    let found = walk(Path::new("/"), &plan).map_err(refused("clone-source"))?;
    // After the walk, which refuses an automount point the copy would read;
    // the busy check looks at its own paths' directories the same way.
    check_idle(Path::new("/"))?;
    let need = ahead::fits(&root, &found)?;
    drop(found);
    let kind = ahead::header_of(volume.dev)?;
    let person = io::IsTerminal::is_terminal(&io::stdin());
    let accept = ahead::header_question(kind, person, say, crate::activate::answer)?;
    // From here on a password is held, in the memory locked above: a signal
    // ends the run through its own way out, which wipes it.
    let cancel = crate::Cancel::install_for_a_secret()
        .map_err(|e| Refusal::new("signals", format!("cannot handle signals: {e}")))?;
    let password = new_password(&shadow, ask)?;
    stopped(&cancel, "nothing was copied")?;
    say(&format!(
        "copying this system onto the volume, about {}: this can take many minutes",
        crate::init_nixos::size(need)
    ));
    // Looked at again: the questions may have waited for long. The package
    // databases first, so the list and the copy are of the system they tell.
    let databases = busy::databases(Path::new("/"))?;
    let list = walk(Path::new("/"), &plan).map_err(refused("clone-source"))?;
    stopped(&cancel, "nothing was copied")?;
    crate::init_nixos::forget_link(&top, program)?;
    check_idle(Path::new("/"))?;
    let copied = ahead::with_progress(&root, crate::init_nixos::EVERY, || {
        copy(tar, &list, Path::new("/"), &root, &cancel)
    });
    stopped(&cancel, PARTIAL)?;
    copied.map_err(broken("clone-copy"))?;
    busy::unchanged(Path::new("/"), &databases).map_err(partial)?;
    let read = |path: &str| std::fs::read_to_string(root.join(path)).map_err(broken("clone-copy"));
    let accounts = accounts(&read("etc/passwd")?);
    homes(tar, &root, &accounts).map_err(broken("clone-copy"))?;
    crate::marker::apply(&root, crate::marker::DCONF, say).map_err(broken("clone-copy"))?;
    lock_and_set(&root, &accounts, CHPASSWD, &password).map_err(partial)?;
    drop(password);
    stopped(&cancel, PARTIAL)?;
    if accept {
        ahead::accept_header(&root).map_err(broken("clone-copy"))?;
    }
    install(&root, origin, &init)?;
    same_usr_time(Path::new("/usr"), &root.join("usr")).map_err(broken("clone-copy"))?;
    crate::selinux::relabel(&root).map_err(partial)?;
    check(&root, &init)?;
    settle(&root, &top, program).map_err(partial)?;
    say("done: the volume holds a copy of this system");
    if kind.is_some() && !accept {
        crate::terminal::say(crate::terminal::terminal!(
            "next: add the line accept-visible-header to etc/nails/kexec.conf on the volume, if you accept its visible header"
        ));
    }
    say(&format!("next: run {}", crate::init_nixos::check_line(&root)));
    Ok(())
}

/// Refuse unless the volume at `root` holds none of what a clone writes.
fn check_empty(root: &Path) -> Result<(), Refusal> {
    for dir in WRITTEN {
        match nails_sys::nomount::file_type(&root.join(dir), false) {
            Ok(None) => {}
            Ok(Some(_)) => {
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

/// What a copy that stopped or failed leaves, and the way on.
const PARTIAL: &str = "the copy is not complete: make a new file system on the volume, which \
                       erases everything on it, put this program and its start program back, then \
                       run this again";

/// `refusal` of a step after the copy began, with what that leaves.
fn partial(refusal: Refusal) -> Refusal {
    Refusal::new(refusal.id, format!("{}; {PARTIAL}", refusal.text))
}

/// Refuse once a signal came, saying what the run `left`.
fn stopped(cancel: &crate::Cancel, left: &str) -> Result<(), Refusal> {
    if cancel.is_set() {
        return Err(Refusal::new("cancelled", format!("stopped by a signal; {left}")));
    }
    Ok(())
}

/// Ask for the copy's new password until two answers agree and open no
/// account of the decoy's `shadow`, [`password::TRIES`] times at most. It is
/// asked before the copy, so a refused one costs nothing.
fn new_password(
    shadow: &str,
    mut ask: impl FnMut(&str, &mut Clear) -> io::Result<()>,
) -> Result<Box<Clear>, Refusal> {
    let mut tries = 0;
    loop {
        // Boxed before a byte is read: the buffers stay where they are until
        // they are wiped.
        let mut first = Box::new(Clear::new());
        let mut again = Box::new(Clear::new());
        ask("new password for the copy's accounts: ", &mut first)
            .map_err(refused("clone-password"))?;
        ask("the same again: ", &mut again).map_err(refused("clone-password"))?;
        tries += 1;
        match answered(first.bytes(), again.bytes(), shadow) {
            Ok(()) => return Ok(first),
            Err(refusal) if tries < password::TRIES => say(&refusal.text),
            Err(refusal) => return Err(refusal),
        }
    }
}

/// Remove every hash from the copy's shadow and gshadow files and their
/// backups, empty `security/opasswd` (old hashes), then set `password` for
/// `accounts`.
fn lock_and_set(
    root: &Path,
    accounts: &[(String, u32, u32, String)],
    chpasswd: &str,
    password: &Clear,
) -> Result<(), Refusal> {
    strip_hashes(root).map_err(refused("clone-password"))?;
    let names: Vec<String> = accounts.iter().map(|account| account.0.clone()).collect();
    set_passwords(chpasswd, root, &names, password).map_err(refused("clone-password"))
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

/// Refuse an empty answer, two that differ, and one that opens an account
/// of the decoy's `shadow` ([`password::against_decoy`]). No refusal says
/// anything of what was typed, nor which account it opens.
fn answered(first: &[u8], again: &[u8], shadow: &str) -> Result<(), Refusal> {
    let text = if first.is_empty() {
        "an empty password"
    } else if first != again {
        "the two passwords differ"
    } else {
        match password::against_decoy(first, shadow) {
            Ok(()) => return Ok(()),
            Err(Decoy::Opens(_)) => {
                "the password opens an account of this computer: choose another"
            }
            Err(Decoy::Unchecked(_)) => "a password hash of this computer cannot be compared with",
        }
    };
    Err(Refusal::new("clone-password", text))
}

/// The refusal of the decoy's `shadow`, under the clone's id.
fn for_clone(refusal: Refusal) -> Refusal {
    Refusal::new("clone-password", refusal.text)
}

/// This program, `nails-init` (bytes `init`) and the hook into the copy,
/// each root's.
fn install(root: &Path, origin: &Path, init: &[u8]) -> Result<(), Refusal> {
    install_as(root, origin, init, (0, 0))
}

/// [`install`] with `owner` (`(uid, gid)`) in root's place, which a test
/// without root can give.
///
/// The directories it writes into (`usr/local`, `usr/local/sbin` and the
/// hook's) are made `owner`'s with mode 0755 whatever they were, a
/// `--with /usr/local` copied from an account's own directory included:
/// another account that may write one could replace the programs root runs
/// at the next `activate`, or add a hook systemd-shutdown runs. Every
/// directory above them, the copy's root included, is refused unless it is
/// `owner`'s and neither its group nor others may write it, since its owner
/// could move the whole way aside. Nothing is written before both.
fn install_as(
    root: &Path,
    origin: &Path,
    init: &[u8],
    (uid, gid): (u32, u32),
) -> Result<(), Refusal> {
    let write = broken("init-install");
    let program = std::fs::read(origin).map_err(&write)?;
    let copy = InRoot::open(root).map_err(&write)?;
    let hooks =
        kernel::FHS_HOOK.trim_start_matches('/').rsplit_once('/').map_or("", |(dir, _)| dir);
    let ours = ["usr/local", crate::init_nixos::SBIN, hooks];
    let mut above = vec![String::new()];
    for dir in ours {
        let parts: Vec<&str> = dir.split('/').collect();
        above.extend((1..parts.len()).filter_map(|n| parts.get(..n)).map(|way| way.join("/")));
    }
    above.sort();
    above.dedup();
    // A link on the way leads only to a directory beside it, whose owner
    // the checks below then see (init-install).
    for rel in above.iter().map(String::as_str).chain(ours).filter(|rel| !rel.is_empty()) {
        copy.plain_way(rel).map_err(&write)?;
    }
    for rel in above.iter().filter(|rel| !ours.contains(&rel.as_str())) {
        let stat =
            rustix::fs::fstat(copy.dir(rel).map_err(&write)?).map_err(|e| write(e.into()))?;
        if stat.st_uid != uid || stat.st_mode & 0o022 != 0 {
            let shown = format!("/{rel}");
            return Err(Refusal::new(
                "init-install",
                format!(
                    "{shown} in the copy belongs to another account or others may write it, \
                     so they could replace the programs root runs from below it: make it \
                     root's with mode 0755 (chown root:root, chmod 0755) on this system, or \
                     on the volume's top for /, then empty the volume and run init --clone again"
                ),
            ));
        }
    }
    // Root's own owner and modes whatever the copy held and the caller's umask.
    for dir in ours {
        let fd = copy.dir(dir).map_err(&write)?;
        std::os::unix::fs::fchown(&fd, Some(uid), Some(gid)).map_err(&write)?;
        rustix::fs::fchmod(&fd, rustix::fs::Mode::from_raw_mode(0o755))
            .map_err(|e| write(e.into()))?;
    }
    let sbin = crate::init_nixos::SBIN;
    let owner = (uid, gid);
    copy.write_owned(crate::init_nixos::LINK_TARGET, &program, 0o755, owner).map_err(&write)?;
    copy.write_owned(&[sbin, "nails-init"].join("/"), init, 0o755, owner).map_err(&write)?;
    let hook = kernel::FHS_HOOK.trim_start_matches('/');
    copy.write_owned(hook, init, 0o755, owner).map_err(&write)
}

/// The clone's last step, once every check of the copy has passed: the link
/// at the volume's top takes the program's name, and the start program beside
/// it goes, since both lie in the copy now. Before it, a clone that refuses
/// leaves both where the operator put them. `activate` takes the link for the
/// word that the volume is set up ([`crate::installed::check_finished`]), so
/// a clone stopped anywhere before is refused there. The link is made after
/// the copy was labelled, so it is labelled here, before it gets its name. It
/// never replaces anything but init's own link and the running program
/// (init-link-taken).
fn settle(
    root: &Path,
    top: &crate::volume_files::Top,
    program: crate::init_nixos::FileId,
) -> Result<(), Refusal> {
    crate::init_nixos::put_nails_link(top, program, |new| crate::selinux::relabel_one(root, new))
}

/// What `activate` will ask of the copy, its kernel's lockdown module
/// ([`crate::kconfig`]) too.
fn check(root: &Path, init: &[u8]) -> Result<(), Refusal> {
    let dir = std::fs::File::from(kernel::open_root(root).map_err(broken("clone-check"))?);
    use rustix::fd::AsFd;
    let (k, start) = kernel::volume_kernel(dir.as_fd(), None).map_err(partial)?;
    crate::kconfig::check(dir.as_fd(), &k).map_err(|refusal| {
        let text = format!(
            "{}; the copy is complete but cannot be entered: fix its kernel, empty the volume and run init --clone again",
            refusal.text
        );
        Refusal::new(refusal.id, text)
    })?;
    crate::activate::check_hook(dir.as_fd(), init, kernel::hook_of(&start)).map_err(partial)
}

#[path = "clone_busy.rs"]
mod busy;
pub use busy::{check_idle, lock_held, way_in};
#[cfg(test)]
use busy::{check_idle_asking, check_idle_by, check_idle_in, way_in_by};

#[path = "clone_ahead.rs"]
mod ahead;

#[path = "clone_inroot.rs"]
mod inroot;
pub use inroot::InRoot;

#[path = "clone_system.rs"]
mod system;
pub use system::{IMAGE_BASED, encrypt_method, image_based, same_usr_time};

#[cfg(test)]
#[path = "clone_tests.rs"]
mod tests;
