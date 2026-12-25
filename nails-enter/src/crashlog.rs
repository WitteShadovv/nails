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
//! value is read back. Where efi_pstore has its `pstore_disable` switch and
//! the kernel lets it be set, it is set and read back. From Linux 6.12.123,
//! 6.18.69 and 7.3.10 on the kernel does not, and the size alone mutes
//! efi_pstore. A mount of pstore can set the size back, so the entry reads
//! the facts again ([`read`]) before the final load. Then the backend must
//! be none (by name too), efi_pstore (muted), or ramoops without a console
//! region, which survives the warm
//! reboot a failed kexec falls back to; ERST, pstore_blk and any other
//! backend refuse, as does an ACPI ERST table without `erst_disable`, an
//! IPMI handler whose `panic_op` is not `none`, `mtdoops` with a device and
//! a Hyper-V guest, which write a panic past pstore. The mute and that rule are nails-sys's
//! `crash_store`, which the soft-reboot entry's write fence shares. A
//! kernel already tainted by an oops (`D`) refuses: the oops wrote a crash
//! record before the mute, which systemd-pstore copies to the disk at the
//! next boot. A warning (`W`) writes no pstore or kdump record (`__warn`
//! never dumps the kernel log), so it only prints [`WARN_NOTE`], which
//! names abrt's copy, and the entry goes on. A missing or unreadable taint
//! file refuses.
//! After the close the ring buffer is emptied (nails-fence's
//! `clear_kernel_log`), so a later report carries none of the volume's
//! lines.

use crate::Refusal;
use nails_sys::crash_store::{self, Keeps};
use std::io;
use std::path::Path;

/// The taint bit of an oops (`D`, 7); a warning's (`W`) is 9.
const OOPS: u64 = 1 << 7;

/// What `activate` prints for a kernel tainted by a warning alone.
pub const WARN_NOTE: &str = "note: the running kernel has logged a warning since it booted (taint W); a warning leaves no pstore or kdump record, so the entry goes on, but a crash reporter such as abrt (where installed) may have filed it under /var/spool/abrt";

/// What the entry reads of the crash collectors after the mute.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// The crash stores.
    pub store: crash_store::Facts,
    /// `/proc/sys/kernel/tainted`.
    pub tainted: String,
}

fn refused(text: &str) -> Refusal {
    Refusal::new("crash-collector", text)
}

/// The refusal for a store that [`mute`], or [`trial`] before it, could not
/// reach or set: `e` names the step.
pub fn not_muted(e: &io::Error) -> Refusal {
    refused(&format!("the crash store did not take the mute: {e}"))
}

/// Refuse unless the facts show no crash report can be stored; on a kernel
/// tainted by a warning alone, the note to print.
pub fn judge(facts: &Facts) -> Result<Option<&'static str>, Refusal> {
    let tainted = facts.tainted.trim().parse::<u64>();
    let tainted = tainted.map_err(|_| refused("the kernel's taint flags do not read"))?;
    if tainted & OOPS != 0 {
        return Err(refused(
            "the running kernel has had an oops since it booted, whose crash record systemd-pstore copies to the disk at the next boot; restart it first",
        ));
    }
    match crash_store::keeps(&facts.store) {
        // Bit 9 is a warning (`W`).
        None => Ok((tainted & (1 << 9) != 0).then_some(WARN_NOTE)),
        Some(Keeps::Unmuted) => Err(refused("the kernel's crash store is not muted")),
        Some(Keeps::EfiOn) => Err(refused("the firmware crash store is not switched off")),
        Some(Keeps::RamoopsConsole) => Err(refused("ramoops keeps its console past a warm reboot")),
        // Not `pstore.backend=none`: the kernel writes a fatal machine
        // check into ERST itself, past pstore (`apei_write_mce`).
        Some(Keeps::Backend(erst)) if erst == "erst" => Err(refused(&format!(
            "the crash store erst cannot be muted for the entry; {}",
            nails_sys::boot_words::add(&[crash_store::ERST_WORD])
        ))),
        Some(Keeps::Backend(other)) => Err(refused(&format!(
            "the crash store {other} cannot be muted for the entry; add pstore.backend=none to the kernel command line and restart"
        ))),
        Some(Keeps::Writer(text)) => Err(refused(&text)),
    }
}

/// Mute pstore and efi_pstore below the sysfs and procfs of `sys` and
/// `proc` (`/sys`, `/proc`; nails-sys's `crash_store::mute`), then read
/// the facts back.
pub fn mute(sys: &Path, proc: &Path) -> io::Result<Facts> {
    with_taint(crash_store::mute(sys, proc)?, proc)
}

/// [`mute`] up to its writes, which it does not make (nails-sys's
/// `crash_store::trial`): the facts as they are now.
pub fn trial(sys: &Path, proc: &Path) -> io::Result<Facts> {
    with_taint(crash_store::trial(sys, proc)?, proc)
}

/// The facts as they are now, with nothing set or opened for writing.
pub fn read(sys: &Path, proc: &Path) -> io::Result<Facts> {
    with_taint(crash_store::read(sys, proc)?, proc)
}

fn with_taint(store: crash_store::Facts, proc: &Path) -> io::Result<Facts> {
    let path = proc.join("sys/kernel/tainted");
    let tainted = std::fs::read_to_string(&path)
        .map_err(|e| io::Error::new(e.kind(), format!("reading {}: {e}", path.display())))?;
    Ok(Facts { store, tainted })
}

#[cfg(test)]
#[path = "crashlog_tests.rs"]
mod tests;
