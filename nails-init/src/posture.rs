// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden session's posture (invariant 8): files nails-init writes into the
//! RAM disk's `/run` before the switch, where the hidden system's systemd
//! reads them. `/run/systemd/system.control` outranks the hidden root's
//! `/etc/systemd/system`; only `/etc/systemd/system.control` outranks it,
//! and nails-init stops if that names a unit of the posture.
//!
//! Every reboot-like target is a copy of `poweroff.target`, sleep and
//! hibernation are off, no hardware watchdog runs during the session or
//! resets a shutdown that hangs, Ctrl+Alt+Del powers off, SysRq allows only
//! sync, remount read-only and power-off, kexec stays disabled, and the
//! daemons that would only make noise against the fence are masked. The
//! fence is what keeps the decoy's disks unwritten; the posture is what
//! makes every end through systemd a power-off.

use crate::exit::Why;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::io;
use std::os::unix::fs::symlink;
use std::path::Path;

/// The reboot-like targets, each a copy of [`POWEROFF`].
const TARGETS: [&str; 5] =
    ["reboot.target", "kexec.target", "halt.target", "soft-reboot.target", "ctrl-alt-del.target"];

/// The units masked, for noise only: the fence refuses what they would
/// write or ask of a disk.
const MASKS: [&str; 11] = [
    "fwupd.service",
    "fwupd-refresh.service",
    "fwupd-refresh.timer",
    "fwupd-offline-update.service",
    "smartd.service",
    "smartmontools.service",
    "kdump.service",
    "kdump-tools.service",
    "blk-availability.service",
    "multipathd.service",
    "multipathd.socket",
];

/// `poweroff.target`, as systemd ships it.
const POWEROFF: &str = "[Unit]
Description=Power-Off
Documentation=man:systemd.special(7)
DefaultDependencies=no
Requires=systemd-poweroff.service
After=systemd-poweroff.service
AllowIsolate=yes
JobTimeoutSec=30min
JobTimeoutAction=poweroff-force
";

/// The drop-ins, each `zz-nails.conf` in its directory below `/run`, so it
/// sorts after the hidden system's own.
const DROP_INS: [(&str, &str); 4] = [
    (
        "systemd/logind.conf.d",
        "[Login]
HandleLidSwitch=poweroff
HandleLidSwitchExternalPower=poweroff
HandleLidSwitchDocked=poweroff
HandleSuspendKey=poweroff
HandleHibernateKey=poweroff
HandleRebootKey=poweroff
",
    ),
    (
        "systemd/sleep.conf.d",
        "[Sleep]
AllowSuspend=no
AllowHibernation=no
AllowSuspendThenHibernate=no
AllowHybridSleep=no
",
    ),
    (
        "systemd/system.conf.d",
        "[Manager]
RuntimeWatchdogSec=off
RebootWatchdogSec=off
CtrlAltDelBurstAction=poweroff-force
",
    ),
    ("sysctl.d", "kernel.sysrq = 176\nkernel.kexec_load_disabled = 1\n"),
];

/// Write the posture into `run`, the RAM disk's `/run`.
pub fn write(run: &Path) -> Result<(), Why> {
    let write = || -> io::Result<()> {
        let control = run.join("systemd/system.control");
        std::fs::create_dir_all(&control)?;
        for target in TARGETS {
            std::fs::write(control.join(target), POWEROFF)?;
        }
        for unit in MASKS {
            symlink("/dev/null", control.join(unit))?;
        }
        for (dir, text) in DROP_INS {
            std::fs::create_dir_all(run.join(dir))?;
            std::fs::write(run.join(dir).join("zz-nails.conf"), text)?;
        }
        Ok(())
    };
    write().map_err(|_| Why::Posture)
}

/// Stop unless the hidden root at `sysroot` leaves the posture alone: its
/// `/etc/systemd/system.control` must hold neither a unit of the posture
/// nor a drop-in directory of one. The names are looked up inside the
/// hidden root, so a link there cannot lead out of it. `sysroot` itself
/// must be a directory, not a link to one.
pub fn refuse_masks(sysroot: &Path) -> Result<(), Why> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = rustix::fs::open(sysroot, flags | OFlags::DIRECTORY, Mode::empty());
    let root = root.map_err(|_| Why::Posture)?;
    for unit in TARGETS.iter().chain(&MASKS) {
        for name in [unit.to_string(), format!("{unit}.d")] {
            let path = format!("etc/systemd/system.control/{name}");
            match rustix::fs::openat2(&root, path, flags, Mode::empty(), ResolveFlags::IN_ROOT) {
                Err(rustix::io::Errno::NOENT) => {}
                Ok(_) | Err(_) => return Err(Why::Posture),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "posture_tests.rs"]
mod tests;
