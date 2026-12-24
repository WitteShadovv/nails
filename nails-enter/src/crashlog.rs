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
//! it is set and read back. Then the backend must be none (by name too), efi_pstore
//! (muted), or ramoops without a console region, which survives the warm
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
    /// `pstore`'s `kmsg_bytes`, `None` without pstore.
    pub kmsg_bytes: Option<String>,
    /// `pstore`'s `backend`, `None` without pstore.
    pub backend: Option<String>,
    /// `ramoops`' `console_size`, `None` without ramoops.
    pub console_size: Option<String>,
    /// `efi_pstore`'s `pstore_disable`, `None` without the switch.
    pub efi_disable: Option<String>,
    /// An ACPI ERST table without `erst_disable` on the command line.
    pub erst_open: bool,
    /// `ipmi_msghandler`'s `panic_op`, `None` without the IPMI handler.
    pub ipmi_panic_op: Option<String>,
    /// `mtdoops`' `mtddev`, `None` without mtdoops.
    pub mtdoops_dev: Option<String>,
    /// A Hyper-V guest that reports its panics to the host.
    pub hyperv: bool,
    /// `/proc/sys/kernel/tainted`.
    pub tainted: String,
}

fn refused(text: &str) -> Refusal {
    Refusal::new("crash-collector", text)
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
    let store = crash_store::Facts {
        kmsg_bytes: facts.kmsg_bytes.clone(),
        backend: facts.backend.clone(),
        console_size: facts.console_size.clone(),
        efi_disable: facts.efi_disable.clone(),
        erst_open: facts.erst_open,
        ipmi_panic_op: facts.ipmi_panic_op.clone(),
        mtdoops_dev: facts.mtdoops_dev.clone(),
        hyperv: facts.hyperv,
    };
    match crash_store::keeps(&store) {
        // Bit 9 is a warning (`W`).
        None => Ok((tainted & (1 << 9) != 0).then_some(WARN_NOTE)),
        Some(Keeps::Unmuted) => Err(refused("the kernel's crash store could not be muted")),
        Some(Keeps::EfiOn) => Err(refused("the firmware crash store could not be switched off")),
        Some(Keeps::RamoopsConsole) => Err(refused("ramoops keeps its console past a warm reboot")),
        // Not `pstore.backend=none`: the kernel writes a fatal machine
        // check into ERST itself, past pstore (`apei_write_mce`).
        Some(Keeps::Backend(erst)) if erst == "erst" => Err(refused(&format!(
            "the crash store erst cannot be muted for the entry; {}",
            crash_store::ERST_REMEDY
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
    let store = crash_store::mute(sys, proc)?;
    Ok(Facts {
        kmsg_bytes: store.kmsg_bytes,
        backend: store.backend,
        console_size: store.console_size,
        efi_disable: store.efi_disable,
        erst_open: store.erst_open,
        ipmi_panic_op: store.ipmi_panic_op,
        mtdoops_dev: store.mtdoops_dev,
        hyperv: store.hyperv,
        tainted: std::fs::read_to_string(proc.join("sys/kernel/tainted"))?,
    })
}

#[cfg(test)]
#[path = "crashlog_tests.rs"]
mod tests;
