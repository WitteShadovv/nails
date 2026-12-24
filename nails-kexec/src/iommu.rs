// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The IOMMU check, with the remedy the running kernel leaves open.
//!
//! [`nails_enter::iommu`] judges and refuses (`iommu-off`), and its text
//! tells an AMD machine to add `amd_iommu=force_isolation`. From Linux 7.4
//! on that word no longer moves AMD graphics into translation: the AMD
//! IOMMU driver gives an `identity` default domain to every display
//! function (class VGA or "other display") of vendor `1002` whose upstream
//! bridge is not of that vendor too, whatever the command line says
//! (`quirks_force_identity_mapping` in `drivers/iommu/amd/iommu.c`, commit
//! bf5bdfd1f8d4). That is the graphics of every APU, and a card that sits
//! right below a port of the processor. Active memory encryption lifts
//! it. Linux 7.3 and the long-term 6.18 and 6.12 do not hold the
//! rule: there the word still works.
//!
//! Such a machine is refused as before. This module only replaces the text
//! of that refusal by one that names what does work, an older kernel. It
//! chooses the text of a refusal that already stands: what
//! [`nails_enter::iommu::check`] accepts is accepted, what it refuses is
//! refused, and a fact of the rule that does not read leaves the refusal
//! its own text.

use crate::Refusal;
pub use nails_enter::iommu::is_pci_address;
use std::path::Path;

/// The PCI vendor ID of AMD's graphics, and of the bridges of a card that
/// carries a switch of its own.
const AMD_GRAPHICS: &str = "0x1002";

/// The classes the kernel's rule takes: VGA and "other display".
const CLASSES: [&str; 2] = ["0x0300", "0x0380"];

/// Whether a kernel of release `release` (`uname`'s) holds the rule: Linux
/// 7.4 or newer. A release that does not start with two numbers does not.
pub fn holds_the_rule(release: &str) -> bool {
    let mut numbers = release.split(|c: char| !c.is_ascii_digit()).map(str::parse::<u32>);
    match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) >= (7, 4),
        _ => false,
    }
}

/// A sysfs attribute, trimmed; `None` when it does not read.
fn attribute(directory: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(directory.join(name)).ok().map(|text| text.trim().to_string())
}

/// Whether the kernel's rule keeps the PCI function at `function` out of
/// translation: AMD graphics of one of the two classes, in an `identity`
/// group, with no bridge of the same vendor right above it. `None` when a
/// fact does not read.
fn kept_out(sys: &Path, function: &Path) -> Option<bool> {
    let class = attribute(function, "class")?;
    let graphics = attribute(function, "vendor")? == AMD_GRAPHICS
        && CLASSES.iter().any(|taken| class.starts_with(taken));
    if !graphics {
        return Some(false);
    }
    let group = std::fs::read_link(function.join("iommu_group")).ok()?;
    let kind = attribute(&sys.join("kernel/iommu_groups").join(group.file_name()?), "type")?;
    let place = std::fs::canonicalize(function).ok()?;
    let bridge = place.parent().filter(|above| {
        above.file_name().and_then(|name| name.to_str()).is_some_and(is_pci_address)
    });
    let own_switch = match bridge {
        Some(bridge) => attribute(bridge, "vendor")? == AMD_GRAPHICS,
        None => false,
    };
    Some(kind == "identity" && !own_switch)
}

/// The address of the first AMD graphics function a kernel of release
/// `release` keeps out of translation whatever its command line says, on a
/// machine with an AMD IOMMU (its units are `ivhd<n>`); `None` for none.
fn graphics_kept_out(sys: &Path, release: &str) -> Option<String> {
    if !holds_the_rule(release) {
        return None;
    }
    let mut units = std::fs::read_dir(sys.join("class/iommu")).ok()?.flatten();
    if !units.any(|unit| unit.file_name().to_string_lossy().starts_with("ivhd")) {
        return None;
    }
    let functions = std::fs::read_dir(sys.join("bus/pci/devices")).ok()?.flatten();
    functions
        .filter(|function| kept_out(sys, &function.path()) == Some(true))
        .map(|function| function.file_name().to_string_lossy().into_owned())
        .min()
}

/// [`nails_enter::iommu::check`] for the running kernel.
pub fn check(sys: &Path, disk: &Path) -> Result<(), Refusal> {
    check_on(sys, disk, &rustix::system::uname().release().to_string_lossy())
}

/// [`nails_enter::iommu::check`] on a kernel of release `release`: the same
/// answer, and for AMD graphics that this kernel keeps out of translation
/// a text that names the kernels that do not.
pub fn check_on(sys: &Path, disk: &Path, release: &str) -> Result<(), Refusal> {
    let Err(refusal) = nails_enter::iommu::check(sys, disk) else { return Ok(()) };
    let Some(address) = graphics_kept_out(sys, release) else { return Err(refusal) };
    let release = release.escape_debug();
    Err(Refusal::new(
        "iommu-off",
        format!(
            "the IOMMU lets the AMD graphics at {address} reach all memory, and this kernel \
             ({release}) keeps it so: from Linux 7.4 on amd_iommu=force_isolation no longer \
             changes that; start this system with an older kernel, the long-term 6.18 or \
             6.12 or any other up to 7.3, with amd_iommu=force_isolation on its command line \
             and without iommu=pt or iommu.passthrough=1"
        ),
    ))
}

#[cfg(test)]
#[path = "iommu_tests.rs"]
mod tests;
