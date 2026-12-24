// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel the entry boots, taken from the volume's own system: on a
//! volume that holds a Nix system profile, the profile's `kernel` and its
//! one module tree, `kernel-modules/lib/modules/<release>`; on any other
//! volume, a release under `usr/lib/modules` and its image there or in
//! `boot`. Every path is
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
//! A decoy kernel under lockdown loads only an image it trusts, so then the
//! entry boots the decoy's own running kernel, read through a detached
//! `noatime` view and matched to `/proc/version` and `uname`; the volume's
//! system keeps its own init and must have that release's modules. A
//! separate `/boot` is read, an automount point there is refused, never
//! mounted. Without the lockdown file the kernel has no lockdown only where
//! securityfs is mounted; a kernel without securityfs is refused
//! (`kernel-lockdown`), since nothing tells.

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

/// Open `path` below the directory `root` as if `root` were `/`, never
/// crossing into another mount (a decoy `/boot` mounted below the volume).
pub fn open_in(root: BorrowedFd<'_>, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
    Ok(nails_sys::in_root::open_scoped(root, path, flags, resolve)?)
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
    version_of(head)?.split_ascii_whitespace().next().map(String::from)
}

/// The whole version string an x86 boot image's header points at.
pub fn version_of(head: &[u8]) -> Option<String> {
    if head.get(0x202..0x206)? != b"HdrS" {
        return None;
    }
    let field = head.get(0x20e..0x210)?;
    let pointer = u16::from_le_bytes([*field.first()?, *field.get(1)?]);
    let at = usize::from(pointer).checked_add(0x200).filter(|_| pointer != 0)?;
    let text = head.get(at..)?;
    let text = text.split(|byte| *byte == 0).next()?;
    std::str::from_utf8(text).ok().map(String::from)
}

/// The active mode of `/sys/kernel/security/lockdown`'s text: the word in
/// brackets.
pub fn lockdown_mode(text: &str) -> Option<&str> {
    text.split_ascii_whitespace().find_map(|word| word.strip_prefix('[')?.strip_suffix(']'))
}

/// Whether the running kernel is in lockdown (integrity or
/// confidentiality), by the text of its lockdown file (`None` where there
/// is none) and whether securityfs is mounted at `/sys/kernel/security`.
/// Then it loads only an image it trusts, so the entry boots the decoy's
/// own running kernel ([`decoy_kernel`]) instead of the volume's. A missing
/// file means no lockdown only where securityfs is mounted (a kernel built
/// without the lockdown module); without securityfs nothing tells, so it
/// refuses.
pub fn lockdown_on(text: Option<&str>, securityfs: bool) -> Result<bool, Refusal> {
    match text.map(lockdown_mode) {
        None if securityfs => Ok(false),
        None => Err(Refusal::new(
            "kernel-lockdown",
            "cannot tell whether the running kernel is in lockdown: securityfs is not mounted at /sys/kernel/security",
        )),
        Some(Some("none")) => Ok(false),
        Some(Some("integrity" | "confidentiality")) => Ok(true),
        Some(_) => {
            Err(Refusal::new("kernel-lockdown", "the running kernel's lockdown mode is unknown"))
        }
    }
}

/// Whether the version string of an image's header, `<release> (<by>@<host>)
/// <version>`, names the running build: its release is `release`, its
/// version is `version` exactly (`uname`'s), and `/proc/version` (`proc`)
/// reads `Linux version <release> (<by>@<host>) (<compiler>, <linker>)
/// <version>` with the same builder.
pub fn same_build(header: &str, release: &str, version: &str, proc: &str) -> bool {
    let Some(rest) = header.strip_prefix(release).and_then(|rest| rest.strip_prefix(" (")) else {
        return false;
    };
    let Some((by, own)) = rest.split_once(") ") else { return false };
    let proc = proc.trim_end();
    let head = format!("Linux version {release} ({by}) (");
    own == version
        && proc.starts_with(&head)
        && proc.strip_suffix(version).is_some_and(|before| before.ends_with(") "))
}

/// Whether a file system type is an automount point's (autofs), which a
/// lookup into it would mount.
pub fn is_automount(f_type: i64) -> bool {
    f_type == i64::from(libc::AUTOFS_SUPER_MAGIC as u32)
}

/// Open `boot/<name>` below `view`, crossing into a separate `/boot` but
/// never through an automount: `boot` itself is opened as a path only
/// (which mounts nothing), refused when it is an automount point, and the
/// image is opened beneath it on its own mount.
pub fn open_boot(view: BorrowedFd<'_>, name: &str, flags: OFlags) -> io::Result<OwnedFd> {
    // No O_DIRECTORY: it makes the lookup of `boot` a directory lookup,
    // which fires an idle automount (measured on 6.12: 40 requests).
    let path = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let boot = rustix::fs::openat(view, "boot", path, Mode::empty())?;
    #[allow(clippy::useless_conversion)]
    let f_type = i64::from(rustix::fs::fstatfs(&boot)?.f_type);
    if is_automount(f_type) {
        return Err(io::Error::other("/boot is an automount point, which this does not mount"));
    }
    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV;
    Ok(nails_sys::in_root::open_scoped(&boot, name, flags, resolve)?)
}

/// The decoy's running kernel of release `release` and version `version`
/// (`uname`'s), read through `view`, a detached copy of the decoy's mounts
/// at `/` and below, each `noatime`, opened read-only, so no lookup changes
/// an access time: `boot/vmlinuz-<R>` (on a separate `/boot` too, never
/// through an automount, [`open_boot`]), else `usr/lib/modules/<R>/vmlinuz`,
/// never the root's `vmlinuz` link. Its header must name the running build
/// ([`same_build`]), and its module tree `usr/lib/modules/<R>` must have an
/// index.
pub fn decoy_kernel(
    view: BorrowedFd<'_>,
    release: &str,
    version: &str,
    proc: &str,
) -> Result<Kernel, Refusal> {
    let tree = format!("{MODULE_TREES}/{release}");
    let index = format!("{tree}/modules.dep");
    if !matches!(regular(view, &index), Ok(true)) {
        let text = format!("the running kernel {release} has no module index in {tree}");
        return Err(Refusal::new("kernel-none", text));
    }
    let flags = OFlags::RDONLY | OFlags::NONBLOCK;
    let boot = format!("vmlinuz-{release}");
    let (path, file) = match open_boot(view, &boot, flags) {
        Ok(file) => (format!("boot/{boot}"), file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let path = format!("{tree}/vmlinuz");
            match open_in(view, &path, flags) {
                Ok(file) => (path, file),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let text =
                        format!("the running kernel {release} has no image in boot or {tree}");
                    return Err(Refusal::new("kernel-none", text));
                }
                Err(e) => return Err(unreadable_running(&path, &e)),
            }
        }
        Err(e) => return Err(unreadable_running(&format!("boot/{boot}"), &e)),
    };
    let image = load_fd(file, &path, release, unreadable_running)?;
    let mut head = vec![0; HEAD];
    let read = read_head(&image, &mut head).map_err(|e| unreadable_running(&path, &e))?;
    head.truncate(read);
    if !version_of(&head).is_some_and(|header| same_build(&header, release, version, proc)) {
        let text = format!("{path} is not the build of the running kernel");
        return Err(Refusal::new("kernel-header", text));
    }
    Ok(Kernel { image, release: release.into(), modules: tree })
}

/// What the volume's system needs to run on the decoy's running kernel of
/// release `release`: its module tree for that release (a Nix profile's one
/// tree must be it) and its init, which this returns.
pub fn volume_fits(root: BorrowedFd<'_>, release: &str) -> Result<String, Refusal> {
    let missing = || {
        let text = format!(
            "the volume's system has no modules for the running kernel {release}: install that kernel in it"
        );
        Refusal::new("kernel-modules", text)
    };
    if has_profile(root)? {
        let tree = format!("{PROFILE}/kernel-modules/lib/modules");
        let releases = names_in(root, &tree).map_err(|e| unreadable(&tree, &e))?;
        if releases != [release] {
            return Err(missing());
        }
        return match executable(root, PROFILE_INIT) {
            Ok(true) => Ok(PROFILE_INIT.into()),
            Ok(false) | Err(_) => {
                Err(Refusal::new("kernel-init", "the volume has no init to start with its kernel"))
            }
        };
    }
    if !matches!(regular(root, &format!("{MODULE_TREES}/{release}/modules.dep")), Ok(true)) {
        module_trees(root)?;
        return Err(missing());
    }
    volume_init(root)
}

/// The names in [`MODULE_TREES`] of the volume. Without that directory no
/// system was installed on the volume yet.
fn module_trees(root: BorrowedFd<'_>) -> Result<Vec<String>, Refusal> {
    names_in(root, MODULE_TREES).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => {
            let text = format!("the volume holds no system yet: it has no {MODULE_TREES}");
            Refusal::new("kernel-none", text)
        }
        _ => unreadable(MODULE_TREES, &e),
    })
}

fn unreadable(what: &str, error: &io::Error) -> Refusal {
    Refusal::new("kernel-unreadable", format!("cannot read {what} in the volume: {error}"))
}

fn unreadable_running(what: &str, error: &io::Error) -> Refusal {
    let text = format!("cannot read the running kernel's {what}: {error}");
    Refusal::new("kernel-unreadable", text)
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
    let image = load_checked(root, &path, release)?;
    if wanted.is_some_and(|wanted| wanted != release) {
        let text = format!("the volume's kernel is release {release}, not the one asked for");
        return Err(Refusal::new("kernel-release", text));
    }
    Ok(Kernel { image, release: release.clone(), modules: format!("{tree}/{release}") })
}

/// Where a volume without a Nix profile keeps its module trees, as Debian
/// and Ubuntu do. Always `usr/lib`, never the merged-usr `lib` link.
pub const MODULE_TREES: &str = "usr/lib/modules";

/// The init of a Nix system profile, as the hidden system starts it.
pub const PROFILE_INIT: &str = nails_fence::cmdline::PROFILE_INIT;

/// The power-off hook of a Nix profile's system: NixOS's systemd-shutdown
/// runs the executables of `/etc/systemd/system-shutdown`.
pub const PROFILE_HOOK: &str = "/etc/systemd/system-shutdown/nails-power-off";

/// The power-off hook of any other system: upstream systemd-shutdown runs
/// only `/usr/lib/systemd/system-shutdown` (systemd 257 on Debian 13), so a
/// hook in `/etc` would never run there.
pub const FHS_HOOK: &str = "/usr/lib/systemd/system-shutdown/nails-power-off";

/// The power-off hook the system that `init` starts runs.
pub fn hook_of(init: &str) -> &'static str {
    if init == PROFILE_INIT { PROFILE_HOOK } else { FHS_HOOK }
}

/// The init a volume without a Nix profile starts: systemd itself, since
/// only its systemd-shutdown runs the power-off hook. `/sbin/init` is not
/// read: on another init a reboot in the session would reach the decoy.
pub const FHS_INIT: &str = "/usr/lib/systemd/systemd";

/// The kernel of the volume open as `root`, and the init the hidden system
/// starts with it. A volume with a Nix profile entry (even a broken one)
/// boots the profile's kernel and init. Any other volume boots the newest
/// release under `usr/lib/modules`, or the one `--kernel` names, that has a
/// module index and an image (`usr/lib/modules/<R>/vmlinuz`, else
/// `boot/vmlinuz-<R>`), and starts [`FHS_INIT`], which must be an
/// executable file. The root's `vmlinuz` link is never read. "Newest" is [`newer`]'s
/// order, so a flavour or release candidate is chosen by name only with
/// `--kernel`.
pub fn volume_kernel(
    root: BorrowedFd<'_>,
    wanted: Option<&str>,
) -> Result<(Kernel, String), Refusal> {
    if has_profile(root)? {
        return Ok((profile_kernel(root, wanted)?, PROFILE_INIT.into()));
    }
    let file = |path: &str| matches!(regular(root, path), Ok(true));
    let image_of = |release: &str| {
        [format!("{MODULE_TREES}/{release}/vmlinuz"), format!("boot/vmlinuz-{release}")]
            .into_iter()
            .find(|path| file(path))
    };
    let releases = module_trees(root)?;
    let mut found: Vec<(String, String)> = releases
        .into_iter()
        .filter(|release| file(&format!("{MODULE_TREES}/{release}/modules.dep")))
        .filter_map(|release| image_of(&release).map(|image| (release, image)))
        .collect();
    found.sort_by(|a, b| newer(&a.0, &b.0));
    let chosen = match wanted {
        Some(wanted) => {
            found.into_iter().find(|(release, _)| release == wanted).ok_or_else(|| {
                Refusal::new("kernel-release", "the volume has no kernel of the release asked for")
            })?
        }
        None => found.pop().ok_or_else(|| {
            let text = format!("no release in {MODULE_TREES} has both a module index and an image");
            Refusal::new("kernel-none", text)
        })?,
    };
    let init = volume_init(root)?;
    let (release, path) = chosen;
    let image = load_checked(root, &path, &release)?;
    Ok((Kernel { image, modules: format!("{MODULE_TREES}/{release}"), release }, init))
}

/// Whether the volume has a Nix profile entry, even a broken one; any error
/// but its absence refuses.
fn has_profile(root: BorrowedFd<'_>) -> Result<bool, Refusal> {
    match open_in(root, PROFILE, OFlags::PATH | OFlags::NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(unreadable(PROFILE, &error)),
    }
}

/// The init the volume's system starts with: the Nix profile's, else
/// [`FHS_INIT`], which must be an executable file.
pub fn volume_init(root: BorrowedFd<'_>) -> Result<String, Refusal> {
    if has_profile(root)? {
        return Ok(PROFILE_INIT.into());
    }
    match executable(root, FHS_INIT) {
        Ok(true) => Ok(FHS_INIT.into()),
        Ok(false) | Err(_) => {
            Err(Refusal::new("kernel-init", "the volume has no init to start with its kernel"))
        }
    }
}

/// Whether `path` below `root` is a regular file, its links followed
/// inside the volume.
pub fn regular(root: BorrowedFd<'_>, path: &str) -> io::Result<bool> {
    let fd = open_in(root, path, OFlags::PATH)?;
    Ok(rustix::fs::fstat(&fd)?.st_mode & libc::S_IFMT == libc::S_IFREG)
}

/// Whether `path` below `root` is a regular file with an execute bit, its
/// links followed inside the volume.
pub fn executable(root: BorrowedFd<'_>, path: &str) -> io::Result<bool> {
    let fd = open_in(root, path, OFlags::PATH)?;
    let mode = rustix::fs::fstat(&fd)?.st_mode;
    Ok(mode & libc::S_IFMT == libc::S_IFREG && mode & 0o111 != 0)
}

/// The order of two releases: cut into runs of digits and of other bytes,
/// runs of digits compare as numbers (leading zeros off, then length, then
/// digits, so any length works), other runs as bytes, a release that is a
/// prefix of another first, and equal ones by their bytes. A total order:
/// `6.8.0-47` < `6.8.0-155` < `6.9` < `6.10`; a release candidate
/// (`6.13-rc7`) sorts after its release (`6.13-amd64`) and flavours of one
/// version by name (`-amd64` < `-cloud-amd64` < `-rt-amd64`).
pub fn newer(a: &str, b: &str) -> std::cmp::Ordering {
    let (ra, rb) = (runs(a), runs(b));
    for (x, y) in ra.iter().zip(&rb) {
        let digits = |run: &str| run.bytes().all(|byte| byte.is_ascii_digit());
        let order = if digits(x) && digits(y) {
            let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
            x.len().cmp(&y.len()).then_with(|| x.cmp(y))
        } else {
            x.cmp(y)
        };
        if order.is_ne() {
            return order;
        }
    }
    ra.len().cmp(&rb.len()).then_with(|| a.cmp(b))
}

/// `text` cut where it changes between digits and other characters.
fn runs(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let digit = |at: usize| text.as_bytes().get(at).is_some_and(u8::is_ascii_digit);
    for at in 1..=text.len() {
        if at == text.len() || digit(at) != digit(start) {
            out.extend(text.get(start..at));
            start = at;
        }
    }
    out
}

/// The image at `path` below `root`, copied into a sealed memory file and
/// checked to be an x86 boot image of `release`. Anything but a regular
/// file is refused before it is read, so a FIFO cannot hold the entry.
fn load_checked(root: BorrowedFd<'_>, path: &str, release: &str) -> Result<File, Refusal> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK;
    let image = open_in(root, path, flags).map_err(|e| unreadable(path, &e))?;
    load_fd(image, path, release, unreadable)
}

/// [`load_checked`] for the image open as `image`.
fn load_fd(
    image: OwnedFd,
    path: &str,
    release: &str,
    unreadable: fn(&str, &io::Error) -> Refusal,
) -> Result<File, Refusal> {
    let stat = rustix::fs::fstat(&image).map_err(|e| unreadable(path, &e.into()))?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        let error = io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
        return Err(unreadable(path, &error));
    }
    let image = memfd::copy(&mut File::from(image)).map_err(|e| unreadable(path, &e))?;
    let mut head = vec![0; HEAD];
    let read = read_head(&image, &mut head).map_err(|e| unreadable(path, &e))?;
    head.truncate(read);
    if release_of(&head).as_deref() != Some(release) {
        let text = format!("{path} is no x86 boot image of release {release}");
        return Err(Refusal::new("kernel-header", text));
    }
    Ok(image)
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
