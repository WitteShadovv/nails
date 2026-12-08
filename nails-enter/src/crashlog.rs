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
//! backend refuse. The mute and that rule are nails-teardown's
//! `crash_store`, which the soft-reboot entry's write fence shares. A
//! kernel already tainted by an oops or a warning refuses, since its state
//! is not the one the entry was tested in. After the close the ring buffer
//! is emptied (nails-fence's `clear_kernel_log`), so a later report carries
//! none of the volume's lines.

use crate::Refusal;
use nails_teardown::crash_store::{self, Keeps};
use std::io;
use std::path::Path;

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
    let store = crash_store::Facts {
        kmsg_bytes: facts.kmsg_bytes.clone(),
        backend: facts.backend.clone(),
        console_size: facts.console_size.clone(),
        efi_disable: facts.efi_disable.clone(),
    };
    match crash_store::keeps(&store) {
        None => Ok(()),
        Some(Keeps::Unmuted) => Err(refused("the kernel's crash store could not be muted")),
        Some(Keeps::EfiOn) => Err(refused("the firmware crash store could not be switched off")),
        Some(Keeps::RamoopsConsole) => {
            Err(refused("ramoops keeps a console region, which survives a warm reboot"))
        }
        Some(Keeps::Backend(other)) => {
            Err(refused(&format!("the crash store {other} cannot be muted for the entry")))
        }
    }
}

/// Mute pstore and efi_pstore below the sysfs and procfs of `sys` and
/// `proc` (`/sys`, `/proc`; nails-teardown's `crash_store::mute`), then read
/// the facts back.
pub fn mute(sys: &Path, proc: &Path) -> io::Result<Facts> {
    let store = crash_store::mute(sys)?;
    Ok(Facts {
        kmsg_bytes: store.kmsg_bytes,
        backend: store.backend,
        console_size: store.console_size,
        efi_disable: store.efi_disable,
        tainted: std::fs::read_to_string(proc.join("sys/kernel/tainted"))?,
    })
}

#[cfg(test)]
#[path = "crashlog_tests.rs"]
mod tests;
