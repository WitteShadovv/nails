// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The SELinux labels of a system copied onto the volume.
//!
//! A copy keeps the labels its files had where they came from, and files
//! made on the volume have none. The system's own policy labels them before
//! its first start: `setfiles -F -r <root> <spec> <root>`, run from the
//! running system, with the file contexts of the policy the copy's
//! `etc/selinux/config` names. `setfiles` stays on the volume's file system
//! and leaves mounts below the root alone. Beside the named spec it also
//! reads `file_contexts.bin` (in its place when present) and the `.local`,
//! `.subs`, `.subs_dist` and `.homedirs` files with their `.bin` forms.
//!
//! `root` must be the mount point of the copy itself, a directory and no
//! link: given a link, `setfiles` labels the link and nothing in the copy,
//! and still ends with success. Every file the rule reads or `setfiles`
//! reads from the policy directory is looked up below `root` without
//! following any link ([`open`]), so the labels come from the copy's own
//! policy only.
//!
//! The rule is a fact of the copy, and it fails closed:
//! - no `etc/selinux` in the copy, or one with no `config` and no policy
//!   directory (as Ubuntu's, which holds only `semanage.conf`): no SELinux,
//!   nothing to label, as libselinux reads a missing `config` as disabled;
//! - `SELINUX=disabled`: nothing to label;
//! - `enforcing` or `permissive`: label with the policy's file contexts,
//!   which must be a regular file, and the files beside it regular or
//!   absent;
//! - anything else refuses: a policy directory without `config`, a path
//!   with a link or a file that is no directory, a `config` that is no
//!   regular file or cannot be read, a line longer than libselinux reads at
//!   once, a mode or a policy name it does not know, a key given twice, a
//!   key written in a form libselinux would read differently.
//!
//! The forms taken are the ones libselinux 3.11 reads, and no more:
//! `SELINUX=` at the start of a line, with no space before `=`, and
//! `SELINUXTYPE=` after any leading white space, the key without regard to
//! case. The value is read without regard to case and without its trailing
//! white space; a missing `SELINUXTYPE` means `targeted`. Where libselinux
//! takes the first `SELINUX=` and the last `SELINUXTYPE=`, a repeat refuses
//! here.

use crate::Refusal;
use rustix::fs::{AtFlags, FileType, Mode as Perm, OFlags, ResolveFlags};
use std::ffi::OsString;
use std::io::{self, Read};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

/// What the copy's configuration asks for at its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Enforcing,
    Permissive,
    Disabled,
}

/// The copy's SELinux configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub policy: String,
}

/// The policy libselinux uses when the configuration names none.
pub const DEFAULT_POLICY: &str = "targeted";

/// The longest line libselinux reads at once (its buffer, less the end).
pub const MAX_LINE: usize = 4095;

/// The configuration `text` of `etc/selinux/config`, or what is wrong.
pub fn parse(text: &str) -> Result<Config, String> {
    let mut mode = None;
    let mut policy = None;
    for raw in text.split('\n') {
        if raw.len() > MAX_LINE {
            return Err("a line longer than libselinux reads at once".into());
        }
        let line = raw.trim_start_matches(is_c_space);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(value) = raw.strip_prefix("SELINUX=") {
            let read = match value.trim_end_matches(is_c_space).to_ascii_lowercase().as_str() {
                "enforcing" => Mode::Enforcing,
                "permissive" => Mode::Permissive,
                "disabled" => Mode::Disabled,
                _ => return Err(format!("an unknown mode {value:?}")),
            };
            if mode.replace(read).is_some() {
                return Err("SELINUX given twice".into());
            }
        } else if line.len() >= TYPE.len()
            && line.is_char_boundary(TYPE.len())
            && line[..TYPE.len()].eq_ignore_ascii_case(TYPE)
        {
            let value = line[TYPE.len()..].trim_end_matches(is_c_space);
            if !is_name(value) {
                return Err(format!("a policy name it does not take: {value:?}"));
            }
            if policy.replace(value.to_string()).is_some() {
                return Err("SELINUXTYPE given twice".into());
            }
        } else {
            let key = line.split('=').next().unwrap_or_default().trim_matches(is_c_space);
            if key.eq_ignore_ascii_case("SELINUX") || key.eq_ignore_ascii_case("SELINUXTYPE") {
                return Err(format!("a line libselinux reads otherwise: {line:?}"));
            }
        }
    }
    let mode = mode.ok_or("no SELINUX line")?;
    Ok(Config { mode, policy: policy.unwrap_or_else(|| DEFAULT_POLICY.into()) })
}

/// The white space of C's `isspace` in the C locale, which libselinux
/// strips; no other (no NBSP, EM SPACE or NEL).
fn is_c_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// The key of the policy line, as libselinux spells it.
const TYPE: &str = "SELINUXTYPE=";

/// A policy name that is one plain path component.
fn is_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    !name.is_empty() && name != "." && name != ".." && name.chars().all(plain)
}

/// The file contexts of `policy`, relative to the copy's root.
pub fn spec_path(policy: &str) -> PathBuf {
    Path::new("etc/selinux").join(policy).join("contexts/files/file_contexts")
}

/// The arguments of `setfiles` that label `what`, the copy at `root` or an
/// entry in it, with `spec`.
pub fn setfiles_args(root: &Path, spec: &Path, what: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-F".into(), "-r".into()];
    args.extend([root.into(), spec.into(), what.into()]);
    args
}

fn refused(text: String) -> Refusal {
    Refusal::new("selinux", text)
}

/// The files `setfiles` reads beside the named spec, each regular or absent.
pub const BESIDE: [&str; 9] = [
    "file_contexts.bin",
    "file_contexts.local",
    "file_contexts.local.bin",
    "file_contexts.subs",
    "file_contexts.subs_dist",
    "file_contexts.homedirs",
    "file_contexts.homedirs.bin",
    "file_contexts.subs.bin",
    "file_contexts.subs_dist.bin",
];

/// Open `path` below `root` as if `root` were `/`, following no link on
/// the way; `Ok(None)` when it does not exist, any other error refuses.
pub fn open(root: &OwnedFd, path: &Path, flags: OFlags) -> Result<Option<OwnedFd>, Refusal> {
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS;
    match rustix::fs::openat2(
        root,
        path,
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Perm::empty(),
        resolve,
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(refused(format!("cannot open {}: {e}", path.display()))),
    }
}

/// Whether `path` below `root` is a regular file; `Ok(None)` when it does
/// not exist.
fn regular(root: &OwnedFd, path: &Path) -> Result<Option<()>, Refusal> {
    let Some(fd) = open(root, path, OFlags::PATH)? else { return Ok(None) };
    let stat = rustix::fs::fstat(&fd)
        .map_err(|e| refused(format!("cannot read {}: {e}", path.display())))?;
    if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
        Ok(Some(()))
    } else {
        Err(refused(format!("{} is no regular file", path.display())))
    }
}

/// The names in the directory `fd`, but `.` and `..`, each with whether it
/// is a directory (not following links).
fn entries(fd: &OwnedFd, path: &Path) -> Result<Vec<(String, bool)>, Refusal> {
    let fail = |e: rustix::io::Errno| refused(format!("cannot list {}: {e}", path.display()));
    let dir = rustix::fs::openat(
        fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Perm::empty(),
    )
    .map_err(fail)?;
    let mut out = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        let stat =
            rustix::fs::statat(&dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW).map_err(fail)?;
        out.push((name, FileType::from_raw_mode(stat.st_mode) == FileType::Directory));
    }
    Ok(out)
}

/// The files that say whether SELinux runs, what this process's domain is
/// and which domain its next program starts in.
const ENFORCE: &str = "/sys/fs/selinux/enforce";
const CURRENT: &str = "/proc/thread-self/attr/current";
const EXEC: &str = "/proc/thread-self/attr/exec";

/// Start `command`'s program in this process's own SELinux domain, where
/// SELinux runs: as `runcon` with the current context. The policy moves
/// `chpasswd` into `passwd_t`, which may not search the copy's root, still
/// unlabelled (`unlabeled_t`) until the relabel: `chpasswd --root` ends
/// "unable to chroot ... Permission denied" (Fedora 44, enforcing; a
/// dontaudit rule keeps it out of the audit log). On a copy whose `shadow`
/// carries another label it can fail on the write instead, with a denial
/// in the decoy's audit log. The copy's passwords are this program's own
/// work, done by root. Without SELinux nothing changes; an error refuses. It says
/// whether the domain was set.
pub fn same_domain(command: &mut std::process::Command) -> io::Result<bool> {
    same_domain_with(Path::new(ENFORCE), Path::new(CURRENT), Path::new(EXEC), command)
}

fn same_domain_with(
    enforce: &Path,
    current: &Path,
    exec: &Path,
    command: &mut std::process::Command,
) -> io::Result<bool> {
    use std::os::unix::process::CommandExt;
    if nails_sys::nomount::file_type(enforce, false)?.is_none() {
        return Ok(false);
    }
    let context = std::fs::read(current)?;
    let context: Vec<u8> = context.strip_suffix(b"\0").unwrap_or(&context).to_vec();
    let context = context.strip_suffix(b"\n").unwrap_or(&context).to_vec();
    if context.is_empty() || context.contains(&0) {
        return Err(io::Error::other("no SELinux context for this process"));
    }
    let exec = std::ffi::CString::new(exec.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::other("a path with a NUL"))?;
    // SAFETY: the closure runs in the child between fork and exec. It calls
    // only open(2), write(2) and close(2) on values made before the fork,
    // all async-signal-safe, with no allocation.
    #[allow(unsafe_code)]
    unsafe {
        command.pre_exec(move || {
            let fd = libc::open(exec.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let wrote = libc::write(fd, context.as_ptr().cast(), context.len());
            let error = io::Error::last_os_error();
            libc::close(fd);
            if wrote != context.len() as isize {
                return Err(error);
            }
            Ok(())
        });
    }
    Ok(true)
}

/// The extended attribute that holds a file's label.
const LABEL: &str = "security.selinux";

/// Where SELinux runs, give the open `file` the label `like` has: systemd's
/// domain may not run a memory file with the label it gets from a user's
/// shell (`user_tmp_t` on Fedora), and may run the system's own programs. The
/// label is the kernel's alone, in memory as the file is. It says whether the
/// label was set.
pub fn label_as(file: BorrowedFd<'_>, like: &Path) -> io::Result<bool> {
    label_as_with(Path::new(ENFORCE), LABEL, file, like)
}

fn label_as_with(
    enforce: &Path,
    name: &str,
    file: BorrowedFd<'_>,
    like: &Path,
) -> io::Result<bool> {
    if nails_sys::nomount::file_type(enforce, false)?.is_none() {
        return Ok(false);
    }
    let mut label = [0u8; 4096];
    let size = rustix::fs::getxattr(like, name, &mut label)?;
    let label = label.get(..size).filter(|label| !label.is_empty());
    let label = label.ok_or_else(|| io::Error::other("a program without a label"))?;
    rustix::fs::fsetxattr(file, name, label, rustix::fs::XattrFlags::empty())?;
    Ok(true)
}

/// Refuse before a copy the running system, open as `top`, that [`relabel`]
/// would refuse in the copy: its SELinux configuration is the copy's, and its
/// `setfiles` labels it.
pub fn before_copy(top: &OwnedFd) -> Result<(), Refusal> {
    before_copy_with(top, || nails_sys::tools::find(None, "setfiles"))
}

fn before_copy_with(top: &OwnedFd, find: impl FnOnce() -> Option<PathBuf>) -> Result<(), Refusal> {
    let labelled = spec_in(top).and_then(|spec| spec.map(|_| setfiles(find)).transpose());
    let early = |refusal: Refusal| refused(format!("{}; nothing was copied", refusal.text));
    labelled.map(drop).map_err(early)
}

/// The `setfiles` that `find` names, for a copy that needs labels.
fn setfiles(find: impl FnOnce() -> Option<PathBuf>) -> Result<PathBuf, Refusal> {
    let text = "the copy uses SELinux and this system has no setfiles: install policycoreutils";
    find().ok_or_else(|| refused(text.into()))
}

/// Label the copy at `root` before its first start, as its own policy
/// says, with this system's `setfiles`; nothing when the copy has no
/// SELinux or turns it off.
pub fn relabel(root: &Path) -> Result<(), Refusal> {
    relabel_with(root, root, || nails_sys::tools::find(None, "setfiles"))
}

/// [`relabel`] for the one entry `name` at the top of the copy, made after
/// the copy was labelled. A link is labelled itself, not what it leads to.
pub fn relabel_one(root: &Path, name: &str) -> Result<(), Refusal> {
    relabel_with(root, &root.join(name), || nails_sys::tools::find(None, "setfiles"))
}

/// [`relabel`] of `what` in the copy with the `setfiles` that `find` names, looked for only when
/// the copy needs labels. It runs without access times, as the copy's `tar`
/// does, and anything but its success refuses.
fn relabel_with(
    root: &Path,
    what: &Path,
    find: impl FnOnce() -> Option<PathBuf>,
) -> Result<(), Refusal> {
    let Some(spec) = relabel_spec(root)? else { return Ok(()) };
    let setfiles = setfiles(find)?;
    let mut command = std::process::Command::new(&setfiles);
    command.args(setfiles_args(root, &spec, what)).stdin(std::process::Stdio::null()).env_clear();
    nails_sys::noatime::spawn_without_access_times(&mut command);
    let status =
        command.status().map_err(|e| refused(format!("cannot run {}: {e}", setfiles.display())))?;
    if status.success() {
        Ok(())
    } else {
        Err(refused(format!("setfiles ended with {status}: the copy is not labelled")))
    }
}

/// The file contexts to label the copy at `root` with, or `None` when the
/// copy has no SELinux or turns it off.
pub fn relabel_spec(root: &Path) -> Result<Option<PathBuf>, Refusal> {
    match nails_core::nomount::file_type(root, false) {
        Ok(Some(FileType::Directory)) => {}
        Ok(None) => return Err(refused(format!("cannot read {}: not found", root.display()))),
        Ok(_) => return Err(refused(format!("{} is no directory", root.display()))),
        Err(e) => return Err(refused(format!("cannot read {}: {e}", root.display()))),
    }
    let top = rustix::fs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Perm::empty(),
    )
    .map_err(|e| refused(format!("cannot open {}: {e}", root.display())))?;
    Ok(spec_in(&top)?.map(|spec| root.join(spec)))
}

/// [`relabel_spec`] of the system whose root directory is open as `top`, the
/// path below it.
fn spec_in(top: &OwnedFd) -> Result<Option<PathBuf>, Refusal> {
    let dir = Path::new("etc/selinux");
    let Some(selinux) = open(top, dir, OFlags::PATH | OFlags::DIRECTORY)? else { return Ok(None) };
    let config = dir.join("config");
    let Some(found) = open(top, &config, OFlags::PATH)? else {
        // libselinux reads no config as disabled; a policy without one is a doubt.
        return match entries(&selinux, dir)?.into_iter().find(|(_, is_dir)| *is_dir) {
            None => Ok(None),
            Some((name, _)) => {
                Err(refused(format!("{} is missing beside the policy {name}", config.display())))
            }
        };
    };
    // Looked at through O_PATH first, so a FIFO is never opened (it would
    // block), then read with O_NONBLOCK, and looked at again.
    let is_regular = |fd: &OwnedFd| -> Result<(), Refusal> {
        let stat = rustix::fs::fstat(fd)
            .map_err(|e| refused(format!("cannot read {}: {e}", config.display())))?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile {
            Ok(())
        } else {
            Err(refused(format!("{} is no regular file", config.display())))
        }
    };
    is_regular(&found)?;
    let file = open(top, &config, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOATIME)?
        .ok_or_else(|| refused(format!("{} went away", config.display())))?;
    is_regular(&file)?;
    let mut text = String::new();
    std::fs::File::from(file)
        .read_to_string(&mut text)
        .map_err(|e| refused(format!("cannot read {}: {e}", config.display())))?;
    let config = parse(&text).map_err(|why| refused(format!("{}: {why}", config.display())))?;
    if config.mode == Mode::Disabled {
        return Ok(None);
    }
    let spec = spec_path(&config.policy);
    if regular(top, &spec)?.is_none() {
        return Err(refused(format!("{} is missing", spec.display())));
    }
    let files = spec.parent().unwrap_or(Path::new(""));
    for name in BESIDE {
        regular(top, &files.join(name))?;
    }
    Ok(Some(spec))
}

#[cfg(test)]
#[path = "selinux_tests.rs"]
mod tests;
