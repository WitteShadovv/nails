// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's IOMMU. A device that keeps writing across the kexec writes
//! through the decoy's IOMMU mappings, if it has any: without an IOMMU, or
//! with a device in a passthrough (`identity`) group, it reaches every page
//! of the session that follows. So the entry refuses (`iommu-off`) unless
//! the kernel lists an IOMMU unit under `class/iommu` and the group of every
//! display function (the iGPU), every xHCI and the controller of the
//! hidden volume's disk translates (`DMA` or `DMA-FQ`). Whatever does not
//! read refuses too.

use crate::Refusal;
use std::io;
use std::path::{Path, PathBuf};

/// What turns the IOMMU on, for the operator.
const FIX: &str = "turn on VT-d (on AMD: the IOMMU) in the firmware's settings, add \
                   intel_iommu=on to the kernel command line, and do not use iommu=pt or \
                   iommu.passthrough=1";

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
/// canonical): the nearest PCI function above it in an IOMMU group, which
/// for a disk behind a VMD controller is the VMD's.
fn controller(sys: &Path, disk: &Path) -> Result<PathBuf, Refusal> {
    let mut at = disk.to_path_buf();
    while at.pop() {
        let name = last(&at);
        if is_pci_address(&name) && group(sys, &at)?.is_some() {
            return Ok(at);
        }
    }
    Err(refused(format!(
        "the volume's disk ({}) hangs on no PCI controller in an IOMMU group",
        disk.display()
    )))
}

/// Refuse the entry unless the decoy runs with an IOMMU that translates
/// the iGPU's, every xHCI's and the disk's controller's accesses. `sys` is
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
        if class.starts_with("0x03") {
            translated(sys, "the display function", &function)?;
        } else if class == "0x0c0330" {
            translated(sys, "the USB (xHCI) controller", &function)?;
        }
    }
    translated(sys, "the volume's disk controller", &controller(sys, disk)?)
}

#[cfg(test)]
#[path = "iommu_tests.rs"]
mod tests;
