// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy kernel's crash collectors, off before the volume is closed. A
//! crash of the decoy kernel between the unlock and the kexec would write
//! its log, the volume's mount lines among them, into a store that
//! survives a power-off.
//!
//! pstore is muted on every kernel: its one superblock is configured with
//! `kmsg_bytes=0` (reconfigured where it is mounted at `/sys/fs/pstore`,
//! made unmounted otherwise), so a crash dump writes no byte, and the
//! value is read back. Where efi_pstore has its `pstore_disable` switch,
//! it is set and read back. Then the backend must be none, efi_pstore
//! (muted), or ramoops without a console region, which survives the warm
//! reboot a failed kexec falls back to; ERST, pstore_blk and any other
//! backend refuse. A kernel already tainted by an oops or a warning
//! refuses, since its state is not the one the entry was tested in. After
//! the close the ring buffer is emptied (nails-fence's
//! `clear_kernel_log`), so a later report carries none of the volume's
//! lines.

use crate::Refusal;
use rustix::mount::{FsOpenFlags, FsPickFlags};
use std::io;
use std::path::Path;

/// pstore's superblock magic (`PSTOREFS_MAGIC`).
const PSTOREFS_MAGIC: i64 = 0x6165_676c;

/// The taint bits of an oops (`D`, 7) and a warning (`W`, 9).
const OOPS_OR_WARN: u64 = (1 << 7) | (1 << 9);

/// What the entry reads of the crash collectors after the mute.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// `pstore`'s `kmsg_bytes`, `None` without pstore.
    pub kmsg_bytes: Option<String>,
    /// `pstore`'s `backend`, `None` without pstore.
    pub backend: Option<String>,
    /// `ramoops`' `console_size`, `None` without ramoops.
    pub console_size: Option<String>,
    /// `efi_pstore`'s `pstore_disable`, `None` without the switch.
    pub efi_disable: Option<String>,
    /// `/proc/sys/kernel/tainted`.
    pub tainted: String,
}

fn refused(text: &str) -> Refusal {
    Refusal::new("crash-collector", text)
}

/// Refuse unless the facts show no crash report can be stored.
pub fn judge(facts: &Facts) -> Result<(), Refusal> {
    let tainted: u64 = facts
        .tainted
        .trim()
        .parse()
        .map_err(|_| refused("the kernel's taint flags do not read"))?;
    if tainted & OOPS_OR_WARN != 0 {
        return Err(refused(
            "the running kernel has had an oops or a warning since it booted; restart it first",
        ));
    }
    let Some(backend) = facts.backend.as_deref().map(str::trim) else { return Ok(()) };
    if facts.kmsg_bytes.as_deref().map(str::trim) != Some("0") {
        return Err(refused("the kernel's crash store could not be muted"));
    }
    if facts.efi_disable.as_deref().is_some_and(|value| value.trim() != "Y") {
        return Err(refused("the firmware crash store could not be switched off"));
    }
    match backend {
        "(null)" | "efi_pstore" => Ok(()),
        "ramoops" if facts.console_size.as_deref().map(str::trim) == Some("0") => Ok(()),
        "ramoops" => Err(refused("ramoops keeps a console region, which survives a warm reboot")),
        other => Err(refused(&format!("the crash store {other} cannot be muted for the entry"))),
    }
}

/// A file's text, `None` when it does not exist.
fn read(path: &Path) -> io::Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        read => read.map(Some),
    }
}

/// Mute pstore and efi_pstore below the sysfs and procfs of `sys` and
/// `proc` (`/sys`, `/proc`), then read the facts back.
pub fn mute(sys: &Path, proc: &Path) -> io::Result<Facts> {
    let params = sys.join("module/pstore/parameters");
    if params.try_exists()? {
        let mount = sys.join("fs/pstore");
        let mounted = match rustix::fs::statfs(&mount) {
            Ok(fs) => fs.f_type == PSTOREFS_MAGIC,
            Err(rustix::io::Errno::NOENT) => false,
            Err(e) => return Err(e.into()),
        };
        let fs = if mounted {
            rustix::mount::fspick(rustix::fs::CWD, &mount, FsPickFlags::FSPICK_CLOEXEC)?
        } else {
            rustix::mount::fsopen("pstore", FsOpenFlags::FSOPEN_CLOEXEC)?
        };
        rustix::mount::fsconfig_set_string(&fs, "kmsg_bytes", "0")?;
        if mounted {
            rustix::mount::fsconfig_reconfigure(&fs)?;
        } else {
            rustix::mount::fsconfig_create(&fs)?;
        }
    }
    let efi = sys.join("module/efi_pstore/parameters/pstore_disable");
    if efi.try_exists()? {
        std::fs::write(&efi, "Y")?;
    }
    Ok(Facts {
        kmsg_bytes: read(&params.join("kmsg_bytes"))?,
        backend: read(&params.join("backend"))?,
        console_size: read(&sys.join("module/ramoops/parameters/console_size"))?,
        efi_disable: read(&efi)?,
        tainted: std::fs::read_to_string(proc.join("sys/kernel/tainted"))?,
    })
}

#[cfg(test)]
#[path = "crashlog_tests.rs"]
mod tests;
