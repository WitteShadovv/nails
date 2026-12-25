// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A pre-check of whether the kernel a clone boots has the lockdown module
//! running. A clone boots with `lockdown=integrity`
//! (`nails_fence::cmdline::LOCKDOWN`), and a kernel without the module
//! ignores the word. The proof is nails-init's: in the session it reads
//! `/sys/kernel/security/lockdown` before it touches the volume and stops
//! unless the mode is integrity or confidentiality. This check only refuses
//! early, while the volume is still open, a kernel whose own configuration
//! says it cannot work: the first of `usr/lib/modules/<R>/config`,
//! `boot/config-<R>` and `usr/lib/modules/<R>/build/.config` in the volume
//! must build the module in (`CONFIG_SECURITY_LOCKDOWN_LSM=y`) and start it
//! (`CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`, or `lockdown` in `CONFIG_LSM`,
//! since the hidden command line carries no `lsm=` word). A volume without
//! a configuration (a stock kernel package that ships none) passes, and
//! the boot decides. A configuration that cannot be read refuses
//! `kernel-lockdown-lsm`: an error is never taken for an absent file.

use crate::Refusal;
use nails_enter::kernel::{Kernel, open_in};
use rustix::fs::OFlags;
use std::fs::File;
use std::io::{self, Read};

/// The longest configuration read; real ones are about 300 KiB.
const MAX: u64 = 4 << 20;

/// Where a volume keeps the configuration of release `release`, in order.
pub fn config_paths(release: &str) -> [String; 3] {
    [
        format!("usr/lib/modules/{release}/config"),
        format!("boot/config-{release}"),
        format!("usr/lib/modules/{release}/build/.config"),
    ]
}

/// Whether a kernel configuration's text builds the lockdown module in and
/// starts it without an `lsm=` word.
pub fn has_lockdown_lsm(config: &str) -> bool {
    let set = |line: &str| config.lines().any(|have| have.trim_end() == line);
    let listed = config.lines().filter_map(|line| line.trim_end().strip_prefix("CONFIG_LSM=\""));
    let mut listed = listed.filter_map(|list| list.strip_suffix('"'));
    set("CONFIG_SECURITY_LOCKDOWN_LSM=y")
        && (set("CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y")
            || listed.any(|list| list.split(',').any(|name| name == "lockdown")))
}

/// Refuse the kernel `k` of the volume open as `root` when its
/// configuration says the lockdown module would not run (see the module's
/// text); pass when the volume has none.
pub fn check(root: rustix::fd::BorrowedFd<'_>, k: &Kernel) -> Result<(), Refusal> {
    let release = &k.release;
    for path in config_paths(release) {
        match read_config(root, &path) {
            Ok(text) if has_lockdown_lsm(&text) => return Ok(()),
            Ok(_) => {
                let text = format!(
                    "the kernel {release} would not start the lockdown module ({path}), so a clone would run unlocked"
                );
                return Err(Refusal::new("kernel-lockdown-lsm", text));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                let text = format!("cannot read {path} in the volume: {e}");
                return Err(Refusal::new("kernel-lockdown-lsm", text));
            }
        }
    }
    Ok(())
}

/// Open `path` of the running system `view`, whose `boot` may be a file system
/// of its own ([`nails_enter::kernel::open_boot`]).
pub(crate) fn open_of_system(
    view: rustix::fd::BorrowedFd<'_>,
    path: &str,
    flags: OFlags,
) -> io::Result<rustix::fd::OwnedFd> {
    match path.strip_prefix("boot/") {
        Some(name) => nails_enter::kernel::open_boot(view, name, flags),
        None => open_in(view, path, flags),
    }
}

/// Refuse before a copy the kernel `release` of the running system `view`,
/// read without access times, when [`check`] would refuse it in the copy.
/// Only a configuration that was read and lacks the module counts. One that
/// does not read here passes: the check of the finished copy judges it.
pub fn before_copy(view: rustix::fd::BorrowedFd<'_>, release: &str) -> Result<(), Refusal> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK;
    let first = config_paths(release)
        .iter()
        .map(|path| open_of_system(view, path, flags).and_then(text_of))
        .find(|text| !matches!(text, Err(e) if e.kind() == io::ErrorKind::NotFound));
    match first {
        Some(Ok(text)) if !has_lockdown_lsm(&text) => {
            let text = "it does not start the lockdown module, which a copy needs";
            Err(Refusal::new("kernel-lockdown-lsm", text))
        }
        _ => Ok(()),
    }
}

/// The text of a regular file at `path` in the volume, at most [`MAX`]
/// bytes; anything but a regular file is an error.
fn read_config(root: rustix::fd::BorrowedFd<'_>, path: &str) -> io::Result<String> {
    text_of(open_in(root, path, OFlags::RDONLY | OFlags::NONBLOCK)?)
}

/// The text of the regular file `fd`, at most [`MAX`] bytes.
fn text_of(fd: rustix::fd::OwnedFd) -> io::Result<String> {
    let stat = rustix::fs::fstat(&fd)?;
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    let mut text = String::new();
    File::from(fd).take(MAX).read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(test)]
#[path = "kconfig_tests.rs"]
mod tests;
