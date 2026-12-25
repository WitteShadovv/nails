// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The fence (invariants 1 and 6). Before `d0` exists, no device-mapper, md or loop
//! device of non-zero size may (invariant 6). `d0` is a dm-linear over exactly the
//! hidden range, and holds the hidden disk exclusively; every whole disk is
//! then made read-only, the hidden one included. The crypt layers map over
//! `d0`, the top one named `nails-root`, and `d0` is made read-only too.
//! Then the device program, attached to the root of the cgroup2 hierarchy,
//! denies every block device but `nails-root`, loop and zram, and the
//! passthrough, firmware-store and memory character devices with the
//! device-mapper control node, so that no table can be made, reloaded or
//! removed for the rest of the session. The read-only flags are belts: the
//! block layer only warns of a write to a read-only device.
//!
//! The self-test then checks the fence by its effects, by opens and nodes
//! made in a tmpfs, and never by a write. Any row that fails stops.

use crate::disk::{Hidden, whole_disks};
use crate::exit::{Kernel, Why, stop_if};
use crate::{at, majors, mounts, node, sysfs};
use nails_fence::conf::Crypt;
use nails_fence::dm::{self, Control, DmTarget, Secret};
use nails_fence::program::{self, DENIED_NAMES};
use nails_fence::sys::DmBuf;
use nails_fence::sysfs::DevNum;
use rustix::mount::MountFlags;
use std::{io, path::PathBuf};

/// The name of the top crypt layer: the session's root, the one block
/// device of the session's own.
pub const ROOT: &str = "nails-root";

/// The block majors of the devices invariant 6 forbids before `d0`, by their names.
const STRAY: [&str; 4] = ["device-mapper", "md", "mdp", "loop"];

/// The device-mapper control node and the first SCSI generic node: their
/// nodes are made before the program is attached, and must not open after.
const CONTROL: DevNum = DevNum { major: 10, minor: 236 };
const SG: DevNum = DevNum { major: 21, minor: 0 };

/// The console, which the kernel opens as PID 1's standard descriptors.
const CONSOLE: DevNum = DevNum { major: 5, minor: 1 };

/// Loop's static major.
const LOOP: u32 = 7;

/// What the claim made and what it set read-only.
#[derive(Debug, PartialEq, Eq)]
pub struct Claim {
    /// The linear device over the hidden range.
    pub d0: DevNum,
    /// The whole disks that were there, the hidden one included.
    pub disks: Vec<DevNum>,
}

/// Device-mapper over the seam.
struct Dm<'a, K>(&'a K);

impl<K: Kernel> Control for Dm<'_, K> {
    fn ioctl(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        self.0.dm(nr, buf)
    }
}

/// Whether `error` is EPERM, the device program's answer.
fn eperm(error: &io::Error) -> bool {
    error.raw_os_error() == Some(libc::EPERM)
}

/// Invariant 6: no device-mapper, md or loop device of non-zero size exists.
fn no_strays(k: &impl Kernel) -> Result<(), Why> {
    let (sys, majors) = (sysfs(k), majors(k).map_err(|_| Why::Stray)?);
    let stray: Vec<u32> = STRAY.iter().flat_map(|name| majors.block_named(name)).collect();
    let sized = |dev| !matches!(sys.number(dev, "size"), Ok(0));
    for (dev, _) in sys.devices().map_err(|_| Why::Stray)? {
        stop_if(stray.contains(&dev.major) && sized(dev), Why::Stray)?;
    }
    Ok(())
}

/// Make the device-mapper device `name` with the one target `target`, and
/// make its table live: its number.
fn make(k: &impl Kernel, name: &str, target: DmTarget) -> io::Result<DevNum> {
    let dm = Dm(k);
    let dev = dm::create(&dm, name)?;
    dm::load(&dm, name, &[target], false)?;
    dm::resume(&dm, name)?;
    Ok(dev)
}

/// `BLKROSET` on `dev`.
fn read_only(k: &impl Kernel, dev: DevNum) -> Result<(), Why> {
    let node = node(k, true, dev).map_err(|_| Why::ReadOnly)?;
    k.set_ro(&node).map_err(|_| Why::ReadOnly)
}

/// Claim the hidden range: invariant 6, then `d0` over exactly the range, then every
/// whole disk present read-only, the hidden one included.
pub fn claim(k: &impl Kernel, hidden: &Hidden) -> Result<Claim, Why> {
    no_strays(k)?;
    let span = hidden.range.span();
    let params = Secret::new(format!("{} {}", hidden.disk, span.start).into_bytes());
    let linear = DmTarget { start: 0, len: span.len, kind: "linear".into(), params };
    let d0 = make(k, "d0", linear).map_err(|_| Why::Claim)?;
    let disks = whole_disks(&sysfs(k)).map_err(|_| Why::ReadOnly)?;
    disks.iter().try_for_each(|disk| read_only(k, *disk))?;
    Ok(Claim { d0, disks })
}

/// The crypt parameters with the device below put after the cipher, the
/// key and the IV offset, where dm-crypt reads it: in one allocation, so no
/// copy of the key is left behind.
fn over(params: &[u8], below: DevNum) -> Option<Secret> {
    let (at, _) = params.iter().enumerate().filter(|(_, byte)| **byte == b' ').nth(2)?;
    let (head, tail) = params.split_at_checked(at)?;
    let dev = format!(" {below}");
    let mut line = Vec::with_capacity(params.len() + dev.len());
    line.extend_from_slice(head);
    line.extend_from_slice(dev.as_bytes());
    line.extend_from_slice(tail);
    Some(Secret::new(line))
}

/// Map the crypt layers bottom-up over `d0`, the top one named [`ROOT`],
/// then make `d0` read-only and turn the hidden disk's I/O statistics on,
/// which the tripwire counts. The top layer's number.
pub fn map(k: &impl Kernel, crypt: &[Crypt], hidden: &Hidden, d0: DevNum) -> Result<DevNum, Why> {
    stop_if(crypt.is_empty(), Why::Map)?;
    let mut below = d0;
    for (at, layer) in crypt.iter().enumerate() {
        let name = if at + 1 == crypt.len() { ROOT.to_string() } else { format!("c{}", at + 1) };
        let params = over(layer.params.expose(), below).ok_or(Why::Map)?;
        let target = DmTarget { start: layer.start, len: layer.len, kind: "crypt".into(), params };
        below = make(k, &name, target).map_err(|_| Why::Map)?;
    }
    read_only(k, d0)?;
    let iostats = sysfs(k).dir(hidden.disk).map(|dir| dir.join("queue/iostats"));
    iostats.and_then(|path| std::fs::write(path, "1")).map_err(|_| Why::Map)?;
    Ok(below)
}

/// Make the nodes the self-test opens: every block device present, the
/// control node and the first SCSI generic node, before the program can
/// deny the `mknod`. Then load the program of the hidden session for the
/// majors registered now, with `root` the session's own block device and
/// the TPM devices sysfs lists (an unreadable list stops), and attach it to the root of the cgroup2 hierarchy.
pub fn fence(k: &impl Kernel, root: DevNum) -> Result<(), Why> {
    for (dev, _) in sysfs(k).devices().map_err(|_| Why::Program)? {
        node(k, true, dev).map_err(|_| Why::Program)?;
    }
    for dev in [CONTROL, SG] {
        node(k, false, dev).map_err(|_| Why::Program)?;
    }
    let tpm = sysfs(k).tpm_devices().map_err(|_| Why::Program)?;
    let policy = program::hidden_session(&majors(k).map_err(|_| Why::Program)?, &[root], &tpm);
    k.attach(&policy, &at(k, "/sys/fs/cgroup")).map_err(|_| Why::Program)
}

/// Whether a device is denied: making its node failed with EPERM, or the
/// node opens with exactly EPERM.
fn denied(k: &impl Kernel, made: io::Result<PathBuf>) -> bool {
    made.map_or_else(|error| eperm(&error), |node| matches!(k.open(&node), Err(e) if eperm(&e)))
}

/// Whether nails-init holds no device open but the console.
pub fn no_device_fds(k: &impl Kernel) -> bool {
    matches!(k.device_fds(), Ok(fds) if fds.iter().all(|&(block, dev)| !block && dev == CONSOLE))
}

/// The self-test, its rows numbered as [`Why::Probe`] names them.
pub fn self_test(k: &impl Kernel, hidden: &Hidden, claim: &Claim, root: DevNum) -> Result<(), Why> {
    let (sys, majors) = (sysfs(k), majors(k).map_err(|_| Why::Probe(1))?);
    let zram = majors.block_named("zram");
    // 1. Every block device but the root, loop and zram is denied.
    for (dev, _) in sys.devices().map_err(|_| Why::Probe(1))? {
        let own = dev == root || dev.major == LOOP || zram.contains(&dev.major);
        stop_if(!(own || denied(k, node(k, true, dev))), Why::Probe(1))?;
    }
    // 2. The control node and the SCSI generic node made before the
    // attach, and a fresh node of every major a denied name holds now.
    for dev in [CONTROL, SG] {
        stop_if(!denied(k, node(k, false, dev)), Why::Probe(2))?;
    }
    let dir = at(k, mounts::NAILS);
    for major in DENIED_NAMES.split(' ').flat_map(|name| majors.char_named(name)) {
        let fresh = k.node(&dir, &format!("n{major}"), false, DevNum { major, minor: 0 });
        stop_if(!denied(k, fresh), Why::Probe(2))?;
    }
    // 3. The root opens.
    stop_if(node(k, true, root).and_then(|node| k.open(&node)).is_err(), Why::Probe(3))?;
    // 4. The disks of the claim still present, the hidden one and d0 are
    // read-only. A disk that came later has no such flag and needs none: the
    // program denies every block device but the root's number, loop's major
    // and zram's, which no disk gets, and row 1 opened the disk or tried to
    // make its node.
    let present = whole_disks(&sys).map_err(|_| Why::Probe(4))?;
    let claimed = claim.disks.iter().filter(|disk| present.contains(disk));
    for &dev in claimed.chain([&hidden.disk, &claim.d0]) {
        stop_if(!matches!(sys.number(dev, "ro"), Ok(1)), Why::Probe(4))?;
    }
    // 5. No kexec can load.
    let disabled = std::fs::read_to_string(at(k, "/proc/sys/kernel/kexec_load_disabled"));
    let refused = matches!(k.kexec(), Err(error) if eperm(&error));
    stop_if(!(refused && matches!(disabled.as_deref().map(str::trim), Ok("1"))), Why::Probe(5))?;
    // 6. No EFI variable store mounts: the kernel has no such file system
    // (ENODEV: not built in, or up to Linux 6.2 not registered without EFI
    // variables), or has it and no variables to serve (EOPNOTSUPP, from Linux
    // 6.3). Any other error does not tell whether another try would mount it.
    let efivars = dir.join("efivars");
    std::fs::create_dir(&efivars).map_err(|_| Why::Probe(6))?;
    let flags = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    let tried = k.mount("efivarfs", &efivars, "efivarfs", flags, "").map_err(|e| e.raw_os_error());
    stop_if(!matches!(tried, Err(Some(libc::ENODEV | libc::EOPNOTSUPP))), Why::Probe(6))?;
    // 7. No pstore backend: the command line's `pstore.backend=none` makes
    // the parameter read `none`, and a kernel without pstore has none.
    let backend = std::fs::read_to_string(at(k, "/sys/module/pstore/parameters/backend"));
    let none = backend.map_or_else(|e| e.kind() == io::ErrorKind::NotFound, |n| n.trim() == "none");
    stop_if(!none, Why::Probe(7))?;
    // 8. The hidden disk counts its I/O.
    stop_if(!matches!(sys.number(hidden.disk, "queue/iostats"), Ok(1)), Why::Probe(8))?;
    // 9. nails-init holds no device open but the console.
    stop_if(!no_device_fds(k), Why::Probe(9))
}

#[cfg(test)]
#[path = "fence_tests.rs"]
mod tests;
