// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tripwire's effect probes: each second, besides the counters, the
//! fence and the posture must still show their effects. Each row is a read
//! or an open that the fence must refuse, never a write to a disk:
//!
//! 1. The hidden disk is still there (a disk that went cannot be counted).
//! 2. The hidden disk, the device-mapper control node, and a fresh node of
//!    every major a denied character name holds now, each refuse their
//!    open with EPERM: a name a module registered late is denied too.
//! 3. The hidden disk and `d0` are read-only.
//! 4. No kexec can load and none is loaded.
//! 5. No device is in the firmware-attributes class.
//! 6. Every nvmem device refuses writes: `force_ro` 1 where the kernel
//!    has it (6.11 and later; it enforces nothing before 6.12.5), and no
//!    write bit on the device's `nvmem` file or on the compat `eeprom` or
//!    `fram` file of at24, at25 and 93xx46 in the parent's directory.
//!    nails-init sets both before the switch, and the tripwire sets them
//!    each second on a device that came later (a module such as
//!    `thunderbolt` loads after the switch) or became writable again,
//!    without an alarm. sysfs refuses an open for writing of a file with no
//!    write bit, to root too. The row fails only when a device stays
//!    writable.
//! 7. No more NVMe functions are bound than at the tripwire's start.
//! 8. The kernel leaves Ctrl+Alt+Del to PID 1: the tripwire writes 0 to
//!    `kernel.ctrl-alt-del` each second, and the row fails when the write
//!    does. systemd keeps it 0 while it runs, but systemd-shutdown (257 and
//!    later) sets it to 1 as its first act, and the kernel then answers the
//!    keys with a restart of its own, with no power-off. systemd-shutdown
//!    sends its SIGTERM after that, and the tripwire runs the rows once more
//!    when it takes the signal, so the keys are off again for the rest of
//!    the shutdown. What is left is the time from systemd-shutdown's start
//!    to the tripwire's next second or its SIGTERM, whichever comes first.
//!
//! And the session must arrive: a user must have logged in within
//! [`ARRIVAL`] seconds of the tripwire's start ([`arrived`]). A user who
//! waits at the login screen past it is powered off too: a greeter's session
//! is no login. A start into an offline update or an SELinux relabel, where
//! nobody can log in, has [`UPDATE`] seconds instead ([`limit`]).

use crate::{Alarm, Baseline, Watch};
use nails_fence::devices;
use nails_fence::program::DENIED_NAMES;
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// The seconds a session has to arrive.
pub const ARRIVAL: u64 = 600;

/// The seconds an offline update or an SELinux relabel has, from the tripwire's start to its own
/// restart, which ends the session as a power-off. A power-off in the middle
/// leaves the system half updated, so this is well above what a release
/// upgrade usually takes; it is still an end that no update can put off.
pub const UPDATE: u64 = 7200;

/// The device-mapper control node.
const CONTROL: DevNum = DevNum { major: 10, minor: 236 };

/// `path` below the watched system's root.
fn at(w: &impl Watch, path: &str) -> PathBuf {
    w.root().join(path.trim_start_matches('/'))
}

/// Whether `result`, an open, was refused with EPERM.
fn eperm(result: io::Result<()>) -> bool {
    matches!(result, Err(error) if error.raw_os_error() == Some(libc::EPERM))
}

/// The names in the directory `dir`; none when it does not exist.
fn names(dir: &Path) -> io::Result<Vec<String>> {
    let Some(entries) = optional(std::fs::read_dir(dir))? else { return Ok(Vec::new()) };
    let mut names = Vec::new();
    for entry in entries {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    Ok(names)
}

/// The NVMe functions bound now.
pub fn nvme_bound(w: &impl Watch) -> io::Result<usize> {
    let names = names(&at(w, "/sys/bus/pci/drivers/nvme"))?;
    Ok(names.iter().filter(|name| name.contains(':')).count())
}

/// Fail with effect row `row` unless `holds`.
fn row(row: u8, holds: bool) -> Result<(), Alarm> {
    if holds { Ok(()) } else { Err(Alarm::Effect(row)) }
}

/// Every effect row, in order; `nvme` is the count of NVMe functions bound
/// at the start.
pub fn check(w: &impl Watch, base: &Baseline, nvme: usize) -> Result<(), Alarm> {
    let sys = Sysfs { root: at(w, "/sys") };
    let (disk, d0) = (base.disk.0, base.d0.0);
    row(1, sys.dir(disk).is_ok())?;
    let text = std::fs::read_to_string(at(w, "/proc/devices"));
    let majors = text.and_then(|text| devices::parse(&text)).map_err(|_| Alarm::Effect(2))?;
    let held = DENIED_NAMES.split(' ').flat_map(|name| majors.char_named(name));
    let fresh: Vec<DevNum> = held.map(|major| DevNum { major, minor: 0 }).collect();
    row(2, eperm(w.open_node(true, disk)) && eperm(w.open_node(false, CONTROL)))?;
    for dev in fresh {
        row(2, eperm(w.open_node(false, dev)))?;
    }
    row(3, [disk, d0].iter().all(|&dev| matches!(sys.number(dev, "ro"), Ok(1))))?;
    let read =
        |path: &str| std::fs::read_to_string(at(w, path)).map(|text| text.trim().to_string());
    let disabled = read("/proc/sys/kernel/kexec_load_disabled");
    let loaded = read("/sys/kernel/kexec_loaded");
    let off = matches!((disabled.as_deref(), loaded.as_deref()), (Ok("1"), Ok("0")));
    row(4, off && eperm(w.kexec_probe()))?;
    let attributes = names(&at(w, "/sys/class/firmware-attributes"));
    row(5, matches!(attributes, Ok(list) if list.is_empty()))?;
    let nvmem = at(w, "/sys/bus/nvmem/devices");
    let forced = force_nvmem_read_only(&nvmem).and_then(|()| nvmem_read_only(&nvmem));
    row(6, matches!(forced, Ok(true)))?;
    row(7, matches!(nvme_bound(w), Ok(now) if now <= nvme))?;
    row(8, std::fs::write(at(w, "/proc/sys/kernel/ctrl-alt-del"), "0").is_ok())
}

/// Whether every nvmem device below `dir` refuses writes: `force_ro`, where
/// the kernel has it, reads 1, and no file of [`writable`] has a write bit.
pub fn nvmem_read_only(dir: &Path) -> io::Result<bool> {
    for device in names(dir)?.into_iter().map(|name| dir.join(name)) {
        let forced = optional(std::fs::read_to_string(device.join("force_ro")))?;
        if forced.as_ref().is_some_and(|text| text.trim() != "1")
            || !writable(&device, forced.is_some())?.is_empty()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Turn every nvmem device below `dir` read-only: write 1 to each
/// `force_ro` that does not read 1, and clear the write bits of every file
/// of [`writable`], on every kernel: `force_ro` came in 6.11 and enforces
/// nothing before 6.12.5.
pub fn force_nvmem_read_only(dir: &Path) -> io::Result<()> {
    for device in names(dir)?.into_iter().map(|name| dir.join(name)) {
        let path = device.join("force_ro");
        let forced = optional(std::fs::read_to_string(&path))?;
        if forced.as_ref().is_some_and(|text| text.trim() != "1") {
            std::fs::write(&path, "1")?;
        }
        for (file, mode) in writable(&device, forced.is_some())? {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode & !0o222))?;
        }
    }
    Ok(())
}

/// The files through which `device` can be written that have a write bit,
/// with their modes: its `nvmem` file, and the compat `eeprom` or `fram`
/// file that at24, at25 and 93xx46 keep in the parent device's directory.
/// A device with neither `force_ro` nor an `nvmem` file is an error.
fn writable(device: &Path, has_force_ro: bool) -> io::Result<Vec<(PathBuf, u32)>> {
    let mut found = Vec::new();
    for name in ["nvmem", "../eeprom", "../fram"] {
        let file = device.join(name);
        match optional(std::fs::metadata(&file))? {
            Some(meta) if meta.permissions().mode() & 0o222 != 0 => {
                found.push((file, meta.permissions().mode()));
            }
            None if !has_force_ro && name == "nvmem" => return Err(io::ErrorKind::NotFound.into()),
            _ => {}
        }
    }
    Ok(found)
}

/// `Ok(None)` for a file that is not there.
fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}

/// The targets of a start in which nobody can log in, which has [`UPDATE`].
/// nails-kexec's `waiting.rs` names what makes systemd boot into each.
pub const LONG: [&str; 2] = ["system-update.target", "selinux-autorelabel.target"];

/// The seconds this start has until a user must have logged in: [`UPDATE`]
/// when systemd boots into an offline update or an SELinux relabel,
/// [`ARRIVAL`] otherwise. Nobody can log in during either, and both end in a
/// restart of their own. A relabel takes its `/.autorelabel` away only when
/// it is done, so one that is cut off would start again at every start.
///
/// A generator, which runs before any unit, shows such a start by its link
/// of `default.target` to `system-update.target` (systemd's) or
/// `selinux-autorelabel.target` (Fedora's policycoreutils). Asked once, at
/// the tripwire's start: the update takes `/system-update` away first, so
/// the next `daemon-reload`, which packages ask for, makes no link again.
/// Asking once also means that nothing in the session renews the limit; the
/// next start needs the volume's passphrase again. The journal gets
/// `update` for both, so the next entry does not take a start where nobody
/// logs in for one that failed.
pub fn limit(w: &impl Watch) -> u64 {
    let link = std::fs::read_link(at(w, "/run/systemd/generator.early/default.target"));
    if !matches!(link, Ok(to) if LONG.iter().any(|unit| to.ends_with(unit))) {
        return ARRIVAL;
    }
    drop(record(w, "update"));
    UPDATE
}

/// Whether a user is logged in, by the file logind keeps for each session
/// it registered: a user's `UID=` and `CLASS=user` or `user-light`. A
/// session's file that goes while it is read is skipped.
///
/// - The class keeps out greeters and lock screens, whatever their UID, and
///   the sessions of jobs and services, which have no terminal
///   (`background`), and a user's service manager, lingering or not
///   (`manager`). A service or a container has no such file.
/// - The UID keeps out root, system users (below 1000 on every family) and
///   60514 to 65535: container maps, GDM's greeters, dynamic users, `nobody`
///   and the 16-bit -1. It takes in homed's users (60001 to 60513) and a
///   domain's (sssd maps them to 200000 to 2000200000 unless told otherwise,
///   which containers' ranges overlap, so the UID alone tells nothing there).
///
/// A domain user with a UID below 1000 does not count.
pub fn arrived(w: &impl Watch) -> io::Result<bool> {
    let dir = at(w, "/run/systemd/sessions");
    // Beside a session's file lies a FIFO, `<id>.ref`, never opened.
    for id in names(&dir)?.iter().filter(|id| id.bytes().all(|b| b.is_ascii_alphanumeric())) {
        // The seat, terminal and display names in it need not be UTF-8.
        let Ok(bytes) = std::fs::read(dir.join(id)) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        let value = |key: &str| text.lines().find_map(|line| line.strip_prefix(key));
        let uid = value("UID=").and_then(|uid| uid.parse::<u32>().ok());
        if matches!(uid, Some(1000..=60513 | 65536..=0xffff_fffe))
            && matches!(value("CLASS="), Some("user" | "user-light"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The entry journal on the hidden root, which the entry made (nails-kexec's
/// `journal.rs`).
pub const JOURNAL: &str = "/var/lib/entry/journal";

/// Append `line` to the journal and sync it, on a thread of its own, so a
/// slow disk never holds the tripwire's loop past its watchdog; the
/// receiver hears when it is done. The line starts on a line of its own,
/// after a last line a crash cut short. A journal that does not take it is
/// no alarm: the line is a record for the next entry, not a check.
pub fn record(w: &impl Watch, line: &str) -> mpsc::Receiver<()> {
    let (path, text, (done, finished)) = (at(w, JOURNAL), format!("\n{line}\n"), mpsc::channel());
    let write = move || -> io::Result<()> {
        let mut file = std::fs::OpenOptions::new().append(true).open(path)?;
        file.write_all(text.as_bytes())?;
        file.sync_data()
    };
    match std::thread::Builder::new().spawn(move || {
        drop(write());
        done.send(())
    }) {
        // No thread, no record.
        Ok(_) | Err(_) => {}
    }
    finished
}

/// The arrival's line: whether a display and a Wi-Fi device have a driver.
pub fn arrival(w: &impl Watch) -> String {
    let bound = |class: &str, mark: &str| match names(&at(w, &format!("/sys/class/{class}"))) {
        Ok(list) => list.iter().any(|name| {
            let dir = at(w, &format!("/sys/class/{class}/{name}"));
            dir.join(mark).exists() && dir.join("device/driver").exists()
        }),
        Err(_) => false,
    };
    let (display, wifi) = (bound("drm", "dev"), bound("net", "wireless"));
    format!("arrived display={} wifi={}", u8::from(display), u8::from(wifi))
}

#[cfg(test)]
#[path = "effects_tests.rs"]
mod tests;
