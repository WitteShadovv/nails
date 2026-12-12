// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden session's posture (invariant 8): files nails-init writes into the
//! RAM disk's `/run` before the switch, where the hidden system's systemd
//! reads them. `/run/systemd/system.control` outranks the hidden root's
//! `/etc/systemd/system`; only `/etc/systemd/system.control` outranks it,
//! and nails-init stops if that names a unit of the posture.
//!
//! Every reboot-like target is a copy of `poweroff.target`, and every
//! power-off job, `poweroff.target`'s own included, powers off by force
//! after 30 s, so an orderly end that hangs still ends soon; a unit that
//! will not stop is killed after 10 s. Sleep and hibernation are off, no
//! hardware watchdog runs during the session or resets a shutdown that
//! hangs, Ctrl+Alt+Del powers off, a crash of systemd itself powers off
//! instead of freezing with no init, and kexec stays disabled. SysRq allows
//! only sync, remount read-only, and power-off and reboot, which share one
//! bit: whoever is at the keyboard can reboot at once with SysRq+B, as with
//! a reset button. The lid powers off on battery and on mains; a docked lid
//! keeps logind's default, which ignores it, since a lid shut at entry would
//! otherwise end the session.
//!
//! Units are masked for two reasons. Some would only make noise against the
//! fence, which refuses what they would write or ask of a disk: firmware
//! updates, SMART polling, crash dumps, multipath. Others keep state the
//! fence cannot see: cron, anacron and at run inherited jobs, and so do the
//! timers that `timers.target` starts for the system's and the users'
//! managers (it is masked for both; a timer another unit wants, such as
//! sysstat's collector, still runs), jobs that may copy files to other
//! machines; fprintd and bolt write enrolment records into the
//! fingerprint reader and the Thunderbolt controller. A hidden root's
//! `/etc/systemd/user` outranks `/run/systemd/user`, so a system that
//! installs `timers.target` there must mask it itself.
//!
//! The posture also starts the tripwire (`tripwire.rs`) early in the
//! session, through its unit and a link in `sysinit.target.wants`.
//!
//! The fence is what keeps the decoy's disks unwritten; the posture is what
//! makes every end through systemd a power-off.

use crate::exit::Why;
use crate::tripwire;
use rustix::fs::{Mode, OFlags, ResolveFlags};
use std::io;
use std::os::unix::fs::symlink;
use std::path::Path;

/// The reboot-like targets, each a copy of [`POWEROFF`].
const TARGETS: [&str; 5] =
    ["reboot.target", "kexec.target", "halt.target", "soft-reboot.target", "ctrl-alt-del.target"];

/// The units masked for the system manager: noise against the fence, and
/// state the fence cannot see (the module docs give each).
const MASKS: [&str; 20] = [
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
    "cron.service",
    "crond.service",
    "cronie.service",
    "anacron.service",
    "anacron.timer",
    "atd.service",
    "fprintd.service",
    "bolt.service",
    "timers.target",
];

/// The units masked for every user manager, in `/run/systemd/user`.
const USER_MASKS: [&str; 1] = ["timers.target"];

/// The job timeout every power-off target runs under.
const JOB_TIMEOUT: &str = "JobTimeoutSec=30s\nJobTimeoutAction=poweroff-force\n";

/// `poweroff.target` as systemd ships it, but with [`JOB_TIMEOUT`].
const POWEROFF: &str = "[Unit]
Description=Power-Off
Documentation=man:systemd.special(7)
DefaultDependencies=no
Requires=systemd-poweroff.service
After=systemd-poweroff.service
AllowIsolate=yes
JobTimeoutSec=30s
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
DefaultTimeoutStopSec=10s
CrashAction=poweroff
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
        std::fs::write(control.join(tripwire::UNIT), tripwire::UNIT_TEXT)?;
        let wants = control.join("sysinit.target.wants");
        std::fs::create_dir(&wants)?;
        symlink(format!("../{}", tripwire::UNIT), wants.join(tripwire::UNIT))?;
        let poweroff = control.join("poweroff.target.d");
        std::fs::create_dir(&poweroff)?;
        std::fs::write(poweroff.join("zz-nails.conf"), format!("[Unit]\n{JOB_TIMEOUT}"))?;
        let user = run.join("systemd/user");
        std::fs::create_dir_all(&user)?;
        for unit in USER_MASKS {
            symlink("/dev/null", user.join(unit))?;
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
/// `/etc/systemd/system.control` must hold neither a unit of the posture,
/// `poweroff.target` included, nor a drop-in directory of one. The names
/// are looked up inside the hidden root, so a link there cannot lead out of
/// it. `sysroot` itself must be a directory, not a link to one.
pub fn refuse_masks(sysroot: &Path) -> Result<(), Why> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = rustix::fs::open(sysroot, flags | OFlags::DIRECTORY, Mode::empty());
    let root = root.map_err(|_| Why::Posture)?;
    for unit in TARGETS.iter().chain(&MASKS).chain(&["poweroff.target", tripwire::UNIT]) {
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

/// The hidden root's unit directories that systemd reads drop-ins from.
const UNIT_DIRS: [&str; 5] = [
    "etc/systemd/system",
    "etc/systemd/system.attached",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
    "lib/systemd/system",
];

/// Stop unless the hidden root leaves the tripwire's unit alone: no
/// `nails-tripwire.service.d` or `nails-.service.d` in any unit directory,
/// and no `service.d` in the administrator's (`/etc` and `/usr/local`).
/// Distributions ship a `service.d` in their own directories (Fedora's
/// `10-timeout-abort.conf`), so that one is a named limit
/// (`tripwire.rs`). Looked up inside the hidden root, as
/// [`refuse_masks`] does.
pub fn refuse_drop_ins(sysroot: &Path) -> Result<(), Why> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let root = rustix::fs::open(sysroot, flags | OFlags::DIRECTORY, Mode::empty());
    let root = root.map_err(|_| Why::Posture)?;
    for dir in UNIT_DIRS {
        let admin = dir.starts_with("etc/") || dir.starts_with("usr/local/");
        let mut names = vec![format!("{}.d", tripwire::UNIT), "nails-.service.d".to_string()];
        if admin {
            names.push("service.d".to_string());
        }
        for name in names {
            let path = format!("{dir}/{name}");
            match rustix::fs::openat2(&root, path, flags, Mode::empty(), ResolveFlags::IN_ROOT) {
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => {}
                Ok(_) | Err(_) => return Err(Why::Posture),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "posture_tests.rs"]
mod tests;
