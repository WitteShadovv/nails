// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's IOMMU. The decoy's kernel turns translation off just before
//! the kexec jump, so the IOMMU guards nothing across the jump itself. What
//! a translating decoy changes: a device that keeps an address after the
//! jump holds a bus address the decoy's IOMMU handed out, not the address
//! of a page, and once the hidden kernel's drivers turn bus mastering back
//! on, the hidden kernel's own IOMMU guards it, where that kernel
//! translates the device. Its command line asks for that for every device
//! (`nails_fence::cmdline::HIDDEN`); one kind a kernel of Linux 7.4 or
//! newer leaves out all the same, AMD graphics, and there a stale access
//! would not be stopped, so the caller refuses a volume with such a kernel
//! on a machine with such graphics (`kernel-amd-graphics`). With no IOMMU, or with a
//! device in a passthrough (`identity`) group, the device holds page
//! addresses and reaches the session that follows. So the entry refuses
//! (`iommu-off`) unless the kernel lists an IOMMU unit under `class/iommu`
//! and the group of every PCI function that can master the bus (every
//! class but a bridge and an IOMMU, see [`judged`]) and of the hidden
//! volume's disk controller translates (`DMA` or `DMA-FQ`). Whatever does
//! not read refuses too.
//!
//! The case most operators hit: the firmware turns VT-d on (Kernel DMA
//! Protection), but a kernel that is off by default then puts every
//! trusted device in passthrough unless `intel_iommu=on` is on its command
//! line. On AMD a PASID-capable device (a Radeon iGPU) gets passthrough by
//! default; `amd_iommu=force_isolation` stops that up to Linux 7.3. From
//! 7.4 on the kernel keeps AMD graphics in passthrough whatever the word
//! says: still refused here, and the caller gives that refusal a text of
//! its own, which names the older kernels.

use crate::Refusal;
use std::io;
use std::path::{Path, PathBuf};

/// What turns the IOMMU on, for the operator.
const FIX: &str = "add intel_iommu=on to this system's kernel command line (on AMD: \
                   amd_iommu=force_isolation), because without it a kernel that is off by \
                   default leaves devices in passthrough even when the firmware turned VT-d \
                   on; turn on VT-d (on AMD: the IOMMU) in the firmware's settings, and do \
                   not use iommu=pt or iommu.passthrough=1";

/// The group types that translate every access.
const TRANSLATED: [&str; 2] = ["DMA", "DMA-FQ"];

fn refused(what: String) -> Refusal {
    Refusal::new("iommu-off", format!("{what}; {FIX}"))
}

fn unreadable(what: &str) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| refused(format!("cannot read {what}: {e}"))
}

/// The last name of `path`; empty for none, which names no group and no
/// PCI function, so it refuses.
fn last(path: &Path) -> String {
    path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

/// Whether a directory name is a PCI address (`dddd:bb:dd.f`, the domain of
/// four or more hex digits).
pub fn is_pci_address(name: &str) -> bool {
    let hex =
        |part: &str, len: usize| part.len() >= len && part.bytes().all(|b| b.is_ascii_hexdigit());
    let mut parts = name.split(':');
    let (Some(domain), Some(bus), Some(rest), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some((slot, function)) = rest.split_once('.') else { return false };
    hex(domain, 4)
        && bus.len() == 2
        && hex(bus, 2)
        && slot.len() == 2
        && hex(slot, 2)
        && function.len() == 1
        && hex(function, 1)
}

/// The type of the IOMMU group of the PCI function `function`, and the
/// group's name; `None` when the function is in no group.
fn group(sys: &Path, function: &Path) -> Result<Option<(String, String)>, Refusal> {
    let link = match std::fs::read_link(function.join("iommu_group")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        link => link.map_err(unreadable("an IOMMU group"))?,
    };
    let name = last(&link);
    let path = sys.join("kernel/iommu_groups").join(&name).join("type");
    let kind = std::fs::read_to_string(&path).map_err(unreadable("an IOMMU group's type"))?;
    Ok(Some((name, kind.trim().to_string())))
}

/// Refuse unless the group of `function` (`what`, for the text) translates.
fn translated(sys: &Path, what: &str, function: &Path) -> Result<(), Refusal> {
    let address = last(function);
    match group(sys, function)? {
        None => Err(refused(format!("{what} {address} is in no IOMMU group"))),
        Some((_, kind)) if TRANSLATED.contains(&kind.as_str()) => Ok(()),
        Some((name, kind)) => Err(refused(format!(
            "the IOMMU lets {what} {address} reach all memory (its group {name} is \
             \"{kind}\", not translated)"
        ))),
    }
}

/// The PCI function that drives the disk at `disk` (its device directory,
/// canonical): the nearest PCI function above it. A disk behind a VMD
/// controller hangs on a function that the kernel puts in the VMD's group,
/// so no shape needs a look past the first function: one in no group
/// refuses in [`translated`].
fn controller(disk: &Path) -> Result<PathBuf, Refusal> {
    let mut at = disk.to_path_buf();
    while at.pop() {
        if is_pci_address(&last(&at)) {
            return Ok(at);
        }
    }
    Err(refused(format!(
        "the volume's disk ({}) hangs on no PCI controller, so its IOMMU group cannot be \
         judged",
        disk.display()
    )))
}

/// Whether a PCI function of class `class` (`0xCCSSPP`) is judged: every
/// class that can master the bus. Left out: a bridge (`0x06`), which
/// forwards what the functions below it send and starts nothing itself
/// (those functions are judged), and an IOMMU (`0x0806`), which is the
/// translator, not a device behind it.
fn judged(class: &str) -> bool {
    !(class.starts_with("0x06") || class.starts_with("0x0806"))
}

/// What a function of class `class` is, for the text.
fn kind_of(class: &str) -> &'static str {
    let named = [
        ("0x03", "the display function"),
        ("0x0c03", "the USB controller"),
        ("0x0c00", "the FireWire controller"),
        ("0x01", "the storage controller"),
        ("0x0880", "the system peripheral (a Thunderbolt NHI, for one)"),
    ];
    named.iter().find(|(prefix, _)| class.starts_with(prefix)).map_or("the PCI function", |n| n.1)
}

/// Refuse the entry unless the decoy runs with an IOMMU that translates
/// every bus master's and the disk's controller's accesses. `sys` is
/// the sysfs root (`/sys`) and `disk` the canonical device directory of the
/// hidden volume's disk.
pub fn check(sys: &Path, disk: &Path) -> Result<(), Refusal> {
    let units = match std::fs::read_dir(sys.join("class/iommu")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        units => units.map_err(unreadable("the IOMMU units"))?.count(),
    };
    if units == 0 {
        return Err(refused(
            "this system runs without an IOMMU (/sys/class/iommu is empty), so a device that \
             keeps writing after the restart reaches the memory of the system it starts"
                .into(),
        ));
    }
    let devices =
        std::fs::read_dir(sys.join("bus/pci/devices")).map_err(unreadable("the PCI functions"))?;
    for entry in devices {
        let function = entry.map_err(unreadable("the PCI functions"))?.path();
        let class = std::fs::read_to_string(function.join("class"))
            .map_err(unreadable("a PCI function's class"))?;
        let class = class.trim();
        if judged(class) {
            translated(sys, kind_of(class), &function)?;
        }
    }
    translated(sys, "the volume's disk controller", &controller(disk)?)
}

#[cfg(test)]
#[path = "iommu_tests.rs"]
mod tests;
