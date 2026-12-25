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
//! will not stop is killed after 10 s. The tripwire, the quick endings'
//! listener and `nails refence` get 40 s: they power off themselves, and
//! have to live until the limit of a power-off that hangs
//! (`nails_fence::limit`). Sleep and hibernation are off, no
//! hardware watchdog runs during the session or resets a shutdown that
//! hangs, Ctrl+Alt+Del powers off, a crash of systemd itself powers off
//! instead of freezing with no init, and kexec stays disabled. A kernel
//! panic halts, as under the command line's `panic=0`, also when a sysctl
//! file of the hidden system asks for a restart after one. Ctrl+Alt+Del
//! held, or pressed more than seven times in two seconds, powers off from
//! systemd itself, after a sync and with no systemd-shutdown: that program
//! (systemd 257 and later) first hands the keys back to the kernel, which
//! answers the next press with a restart, and a held key repeats faster
//! than the tripwire can turn that off again (its row 8). This end runs no
//! hook, so it leaves a session's wake alarm as the forced ends below do. SysRq allows
//! only sync, remount read-only, and power-off and reboot, which share one
//! bit: whoever is at the keyboard can reboot at once with SysRq+B, as with
//! a reset button. logind powers off at a lid's close on battery and on
//! mains, unless a desktop holds its `handle-lid-switch` lock (KDE's
//! PowerDevil does, always); a docked lid keeps logind's default, which
//! ignores it, since a lid shut at entry would otherwise end the session.
//! The quick endings do not rest on logind: the posture starts
//! `nails listen` ([`ENDINGS_UNIT`]) for every family, which powers off
//! at the chord and at a lid's close whatever holds the lock.
//!
//! Units are masked for two reasons. Some would only make noise against the
//! fence, which refuses what they would write or ask of a disk: firmware
//! updates, SMART polling, crash dumps, multipath. Others keep state the
//! fence cannot see: cron, anacron and at run inherited jobs, and so do the
//! timers that `timers.target` starts for the system's and the users'
//! managers (it is masked for both; a timer another unit wants, such as
//! sysstat's collector, still runs), jobs that may copy files to other
//! machines; fprintd and bolt write enrolment records into the
//! fingerprint reader and the Thunderbolt controller; vendor daemons (TLP,
//! thinkfan, asusd, supergfxd, system76-power, auto-cpufreq, NBFC, tuned,
//! power-profiles-daemon) write charge thresholds, fan curves, graphics
//! modes and platform profiles that the firmware or the embedded controller
//! keeps after the power-off. A hidden root's
//! `/etc/systemd/user` outranks `/run/systemd/user`, so a system that
//! installs `timers.target` there must mask it itself.
//!
//! The restorers that put hardware settings back at each start keep their
//! state on a tmpfs each (backlight, radio switches, the power profile,
//! UPower's charge thresholds): the session starts from what the hardware
//! holds now, and none of it outlives the session. The tmpfs only stops a
//! restore: power-profiles-daemon also writes the platform profile at every
//! start, so it is masked too. The RTC wake alarm the
//! entry found is kept in `/run`, and the power-off hook clears an alarm
//! the session set (`hook.rs`), and so does every other power-off of
//! nails-init and the tripwire, and the quick endings and `emergency` of
//! `nails`. The clear turns the alarm's interrupt off;
//! the time the session set stays in the clock's registers, and an alarm
//! the entry found is not set again. Ends that run none of them
//! (`systemctl poweroff -ff`, SysRq+O, a held power button, Ctrl+Alt+Del held)
//! leave a session's alarm armed, and only `rtc0` is read.
//! The vendor daemons' udev rules are masked too (`mask_rules`), so no
//! device's event starts them or writes their settings. Names are matched
//! by the daemons' words anywhere in a rule's name, which errs toward
//! masking (`60-outlp.rules` is masked too). Not covered: TLP's
//! NetworkManager dispatcher script (tlp-rdw), which switches radios at a
//! connection's change; NetworkManager has no directory in `/run` that
//! outranks its own, and the radios' state lives in rfkill, whose restorer
//! keeps its state on a tmpfs. A tmpfs mount that fails leaves its restorer
//! reading the disk's state, and the tmpfs mounts are not tested under
//! SELinux.
//!
//! The posture also starts the tripwire (the `nails-tripwire` crate) and the
//! quick endings' listener early in the session, through their units and
//! links in `sysinit.target.wants`.
//!
//! The fence is what keeps the decoy's disks unwritten; the posture is what
//! makes every end through systemd a power-off.

use crate::exit::{Why, stop_if};
use crate::tripwire::{self, MASKS, PROFILE_ETC, RULE_DIRS, RULE_WORDS, TMPFS, mount_unit};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
use std::{ffi::OsStr, io, os::unix::ffi::OsStrExt, os::unix::fs::symlink, path::Path};

/// The reboot-like targets, each a copy of [`POWEROFF`].
const TARGETS: [&str; 5] =
    ["reboot.target", "kexec.target", "halt.target", "soft-reboot.target", "ctrl-alt-del.target"];

/// The drop-in with the job timeout every power-off target runs under.
const JOB_TIMEOUT: &str = "[Unit]\nJobTimeoutSec=30s\nJobTimeoutAction=poweroff-force\n";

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

/// The fence's revocation, for every family: udev only asks systemd for an
/// instance of [`REFENCE_UNIT`] per disk or partition (never a loop, RAM,
/// zram, device-mapper, md, optical, nbd or ZFS device, which `unfence`
/// never opens). The instance starts with no process. `nails refence`
/// runs outside udevd's seccomp filter at the device's every `change` event
/// (a changed medium, a changed size), which systemd passes on as a reload,
/// and at its stop, which the device's own stop propagates to when the
/// device goes away. A stop that comes during a reload ends the reload's
/// `refence` by a signal and skips `ExecStop`: the reload's `-` keeps that
/// signal from counting as the unit's failure, which would power off at an
/// unplug, and `ExecStopPost` runs the `refence` the stop skipped. A
/// `refence` that fails powers off itself, and one that fails at the stop
/// fails the unit, which powers off. Its stop may take 40 seconds, longer
/// than the limit after which that power-off restarts the computer.
///
/// The second rule is for a disk on USB (usb-storage, its `ums-*` sub-drivers
/// or uas), which takes no stop at the power-off unless sd manages its
/// shutdown, and then counts an unsafe one: with this it gets SYNCHRONIZE
/// CACHE, then START STOP UNIT. The match is sd disks alone. The fence keeps
/// every other disk read-only, and a stop writes no block. Older kernels have
/// no such attribute, and udev goes on without it.
pub const REFENCE_RULE: (&str, &str) = (
    "udev/rules.d/90-nails-refence.rules",
    "SUBSYSTEM==\"block\", ENV{DEVTYPE}==\"disk|partition\", \
     KERNEL!=\"loop*|ram*|zram*|dm-*|md*|sr*|nbd*|zd*\", TAG+=\"systemd\", \
     ENV{SYSTEMD_WANTS}+=\"nails-refence@%k.service\"\n\
     ACTION==\"add\", SUBSYSTEM==\"scsi_disk\", SUBSYSTEMS==\"usb\", ATTR{manage_shutdown}=\"1\"\n",
);

/// The instance unit the rule starts.
pub const REFENCE_UNIT: (&str, &str) = (
    "systemd/system.control/nails-refence@.service",
    "[Unit]
DefaultDependencies=no
StopPropagatedFrom=dev-%i.device
ReloadPropagatedFrom=dev-%i.device
FailureAction=poweroff-force
[Service]
Type=oneshot
RemainAfterExit=yes
ExecReload=-/usr/local/sbin/nails refence
ExecStop=/usr/local/sbin/nails refence
ExecStopPost=/usr/local/sbin/nails refence
TimeoutStopSec=40s
",
);

/// The quick endings' listener, for every family: `nails listen`
/// powers off at the chord and at a lid's close, and on any error of its
/// own. Any end of the unit powers off too; it has no default dependencies,
/// so an orderly shutdown never stops it.
pub const ENDINGS_UNIT: (&str, &str) = (
    "nails-endings.service",
    "[Unit]\nDescription=Quick endings\nDefaultDependencies=no\nFailureAction=poweroff-force\n\
     SuccessAction=poweroff-force\n[Service]\nExecStart=/usr/local/sbin/nails listen\n\
     Restart=no\nStandardOutput=null\nStandardError=journal\nTimeoutStopSec=40s\n",
);

/// The drop-ins, each `zz-nails.conf` in its directory below `/run`, so it
/// sorts after the hidden system's own: systemd reads the files of all its
/// directories in the byte order of their names, and the last word counts.
/// It never reads `/etc/sysctl.conf` itself, only the `99-sysctl.conf` some
/// distributions link to it, which sorts before. A file of the hidden system
/// with a later name (`zzz.conf`), or with this name in `/etc`, still wins. The
/// entry's own `zz-network.conf` (nails-kexec's `identity.rs`) sorts later too
/// and holds only `net.ipv6` settings.
const DROP_INS: [(&str, &str); 5] = [
    ("systemd/system.control/poweroff.target.d", JOB_TIMEOUT),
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
CtrlAltDelBurstAction=poweroff-immediate
DefaultTimeoutStopSec=10s
CrashAction=poweroff
",
    ),
    ("sysctl.d", "kernel.sysrq = 176\nkernel.kexec_load_disabled = 1\nkernel.panic = 0\n"),
];

/// Write the posture into `run`, the RAM disk's `/run`.
pub fn write(run: &Path) -> Result<(), Why> {
    let write = || -> io::Result<()> {
        let control = run.join("systemd/system.control");
        std::fs::create_dir_all(control.join("sysinit.target.wants"))?;
        for target in TARGETS {
            std::fs::write(control.join(target), POWEROFF)?;
        }
        for unit in MASKS.split_whitespace() {
            symlink("/dev/null", control.join(unit))?;
        }
        let local = control.join("local-fs.target.wants");
        std::fs::create_dir(&local)?;
        for path in TMPFS.split_whitespace() {
            let text = format!(
                "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\n[Mount]\nWhat=tmpfs\nWhere={path}\nType=tmpfs\nOptions=mode=0755\n"
            );
            std::fs::write(control.join(mount_unit(path)), text)?;
            symlink(format!("../{}", mount_unit(path)), local.join(mount_unit(path)))?;
        }
        for (unit, text) in [(tripwire::UNIT, tripwire::UNIT_TEXT), ENDINGS_UNIT] {
            std::fs::write(control.join(unit), text)?;
            symlink(format!("../{unit}"), control.join("sysinit.target.wants").join(unit))?;
        }
        std::fs::create_dir_all(run.join("systemd/user"))?;
        // The one unit masked for every user manager.
        symlink("/dev/null", run.join("systemd/user/timers.target"))?;
        for (dir, text) in DROP_INS {
            std::fs::create_dir_all(run.join(dir))?;
            std::fs::write(run.join(dir).join("zz-nails.conf"), text)?;
        }
        std::fs::create_dir_all(run.join("udev/rules.d"))?;
        std::fs::write(run.join(REFENCE_RULE.0), REFENCE_RULE.1)?;
        std::fs::write(run.join(REFENCE_UNIT.0), REFENCE_UNIT.1)
    };
    write().map_err(|_| Why::Posture)
}

/// Stop unless the hidden root at `sysroot` leaves the posture alone: its
/// `/etc/systemd/system.control` must hold neither a unit of the posture,
/// `poweroff.target` included, nor a drop-in directory of one. The names
/// are looked up inside the hidden root, so a link there cannot lead out of
/// it. `sysroot` itself must be a directory, not a link to one.
pub fn refuse_masks(sysroot: &Path) -> Result<(), Why> {
    let root = open_root(sysroot)?;
    let fixed = TARGETS.into_iter().chain(MASKS.split_whitespace());
    let fixed = fixed.chain(["poweroff.target", tripwire::UNIT, ENDINGS_UNIT.0]).map(String::from);
    for unit in fixed.chain(TMPFS.split_whitespace().map(mount_unit)) {
        for name in [unit.clone(), format!("{unit}.d")] {
            absent(&root, &format!("etc/systemd/system.control/{name}"))?;
        }
    }
    absent(&root, "etc/systemd/system.control/local-fs.target.wants")
}

/// Mask every udev rule of the hidden root's distribution whose name holds
/// a word of [`RULE_WORDS`], by a link to `/dev/null` of the same name in
/// `run`'s `udev/rules.d`, which outranks `/usr/lib` and `/lib`. The
/// directories are looked up inside the hidden root, so NixOS's absolute
/// links resolve there. On NixOS the `/etc` read is the system profile's
/// ([`PROFILE_ETC`]): the system that boots, where the root's `/etc` is
/// the last boot's or, before a first boot, missing. A rule of such a name
/// in that `/etc/udev/rules.d`, which outranks `/run`, stops the entry, and
/// so does a root with none of the directories; `activate` refuses both
/// before the volume closes.
pub fn mask_rules(sysroot: &Path, run: &Path) -> Result<(), Why> {
    let (root, masks) = (open_root(sysroot)?, run.join("udev/rules.d"));
    std::fs::create_dir_all(&masks).map_err(|_| Why::Posture)?;
    let (mut read, flags) = (false, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC);
    // On NixOS the system that boots keeps its rules in its profile.
    let etc = match openat2(&root, PROFILE_ETC, flags, Mode::empty(), ResolveFlags::IN_ROOT) {
        Err(rustix::io::Errno::NOENT) => "etc",
        profile => profile.map(|_| PROFILE_ETC).map_err(|_| Why::Posture)?,
    };
    for rank in RULE_DIRS {
        let dir = rank.strip_prefix("etc/").map_or(rank.into(), |rest| format!("{etc}/{rest}"));
        let fd = match openat2(&root, &dir, flags, Mode::empty(), ResolveFlags::IN_ROOT) {
            Err(rustix::io::Errno::NOENT) => continue,
            fd => fd.map_err(|_| Why::Posture)?,
        };
        read = true;
        for entry in rustix::fs::Dir::read_from(&fd).map_err(|_| Why::Posture)? {
            let name = OsStr::from_bytes(entry.map_err(|_| Why::Posture)?.file_name().to_bytes())
                .to_owned();
            let vendor =
                RULE_WORDS.iter().any(|w| name.to_string_lossy().to_lowercase().contains(w));
            let there =
                |n| statx(CWD, masks.join(n), AtFlags::NO_AUTOMOUNT, StatxFlags::TYPE).is_ok();
            let linked = |n| there(n) || symlink("/dev/null", masks.join(n)).is_ok();
            stop_if(vendor && (rank.starts_with("etc/") || !linked(&name)), Why::Posture)?;
        }
    }
    if read { Ok(()) } else { Err(Why::Posture) }
}

/// Stop unless the hidden root leaves the tripwire's and the listener's
/// units alone: no `nails-tripwire.service.d`, `nails-endings.service.d`
/// or `nails-.service.d` in any of its unit
/// directories, and no `service.d` in the administrator's (`/etc` and
/// `/usr/local`). Distributions ship a `service.d` in their own directories
/// (Fedora's `10-timeout-abort.conf`), so that one is a named limit
/// (the `nails-tripwire` crate). Looked up inside the hidden root, as [`refuse_masks`]
/// does.
pub fn refuse_drop_ins(sysroot: &Path) -> Result<(), Why> {
    let root = open_root(sysroot)?;
    let names = [tripwire::UNIT, ENDINGS_UNIT.0, "nails-.service", "service"];
    for dir in tripwire::UNIT_DIRS.split_whitespace().filter(|dir| !dir.starts_with("/run/")) {
        let admin = dir.starts_with("/etc/") || dir.starts_with("/usr/local/");
        for name in names.iter().take(if admin { 4 } else { 3 }) {
            absent(&root, &format!("{}/{name}.d", dir.trim_start_matches('/')))?;
        }
    }
    Ok(())
}

/// The hidden root at `sysroot`, which must be a directory, not a link to
/// one.
fn open_root(sysroot: &Path) -> Result<rustix::fd::OwnedFd, Why> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::DIRECTORY;
    rustix::fs::open(sysroot, flags, Mode::empty()).map_err(|_| Why::Posture)
}

/// Stop unless nothing, not even a link, is at `path` inside `root`: the
/// name is looked up inside it, so a link there cannot lead out of it.
fn absent(root: &rustix::fd::OwnedFd, path: &str) -> Result<(), Why> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let found = openat2(root, path, flags, Mode::empty(), ResolveFlags::IN_ROOT);
    stop_if(!matches!(found, Err(rustix::io::Errno::NOENT)), Why::Posture)
}

#[cfg(test)]
#[path = "posture_tests.rs"]
mod tests;
