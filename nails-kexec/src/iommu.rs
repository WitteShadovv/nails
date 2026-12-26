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
//! Two more kinds of device a kernel leaves out by a rule of its own, both
//! on Intel's IOMMU (`drivers/iommu/intel/iommu.c`). `quirk_iommu_igfx`
//! ignores the unit of the integrated graphics, which are then in no group.
//! Linux has it for the 5th generation (Broadwell) and some older than the
//! 2nd. Ubuntu's kernels add the 6th, 7th and 10th (Skylake, Kaby Lake,
//! Comet Lake). `quirk_iommu_ipu`, which only Ubuntu has, gives the camera
//! unit (IPU) an `identity` group. No word of the command line undoes
//! either. They are judged by what the kernel did ([`left_out`]) and not by
//! a list of devices, which differs from kernel to kernel.
//!
//! Such a machine is refused as before. This module only replaces the text
//! of that refusal by one that names what does work, another kernel. It
//! chooses the text of a refusal that already stands: what
//! [`nails_enter::iommu::check`] accepts is accepted, what it refuses is
//! refused, and a fact of the rule that does not read leaves the refusal
//! its own text.
//!
//! The volume's kernel is held to the same rule ([`check_volume`]): the
//! session's kernel asks for translation on its command line, and a kernel
//! of Linux 7.4 or newer would leave these graphics out of it all the
//! same, also when this system runs an older one. That refuses
//! (`kernel-amd-graphics`), and there whatever does not read refuses too.
//! Nothing here judges the volume's kernel by the two Intel rules. There
//! nails-init does, for these and any other device: it holds the session's
//! kernel to the rule of [`nails_enter::iommu`] and stops (26).

use crate::Refusal;
use nails_core::preflight::checks::kernel_cmdline;
pub use nails_enter::iommu::is_pci_address;
use nails_enter::iommu::{TRANSLATED, group, judged};
use std::path::Path;

/// The PCI vendor ID of AMD's graphics, and of the bridges of a card that
/// carries a switch of its own.
const AMD_GRAPHICS: &str = "0x1002";

/// The PCI vendor ID of Intel.
const INTEL: &str = "0x8086";

/// The classes the kernel's rule takes: VGA and "other display".
const CLASSES: [&str; 2] = ["0x0300", "0x0380"];

/// Whether a kernel of release `release` (`uname`'s, or the one an image's
/// header names) holds the rule: Linux 7.4 or newer. `None` for a release
/// that does not start with two numbers.
pub fn holds_the_rule(release: &str) -> Option<bool> {
    let mut numbers = release.split(|c: char| !c.is_ascii_digit()).map(str::parse::<u32>);
    match (numbers.next(), numbers.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => Some((major, minor) >= (7, 4)),
        _ => None,
    }
}

/// A sysfs attribute, trimmed; `None` when it does not read.
fn attribute(directory: &Path, name: &str) -> Option<String> {
    std::fs::read_to_string(directory.join(name)).ok().map(|text| text.trim().to_string())
}

/// Whether the kernel's rule takes the PCI function at `function`: AMD
/// graphics of one of the two classes, with no bridge of the same vendor
/// right above it. `None` when a fact does not read.
fn taken(function: &Path) -> Option<bool> {
    let class = attribute(function, "class")?;
    let graphics = attribute(function, "vendor")? == AMD_GRAPHICS
        && CLASSES.iter().any(|kind| class.starts_with(kind));
    if !graphics {
        return Some(false);
    }
    let place = std::fs::canonicalize(function).ok()?;
    let bridge = place.parent().filter(|above| {
        above.file_name().and_then(|name| name.to_str()).is_some_and(is_pci_address)
    });
    Some(match bridge {
        Some(bridge) => attribute(bridge, "vendor")? != AMD_GRAPHICS,
        None => true,
    })
}

/// Whether the running kernel keeps the PCI function at `function` out of
/// translation by its rule: one the rule takes (`taken`), in an `identity`
/// group. `None` when a fact does not read.
fn kept_out(sys: &Path, function: &Path) -> Option<bool> {
    if !taken(function)? {
        return Some(false);
    }
    let group = std::fs::read_link(function.join("iommu_group")).ok()?;
    let kind = attribute(&sys.join("kernel/iommu_groups").join(group.file_name()?), "type")?;
    Some(kind == "identity")
}

/// The address of the first AMD graphics function a kernel of release
/// `release` keeps out of translation whatever its command line says, on a
/// machine with an AMD IOMMU (its units are `ivhd<n>`); `None` for none.
fn graphics_kept_out(sys: &Path, release: &str) -> Option<String> {
    if holds_the_rule(release) != Some(true) {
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

/// The device of Intel's that the running kernel leaves out of translation
/// by a rule of its own, by its PCI address.
enum LeftOut {
    /// The graphics, in no group.
    Graphics(String),
    /// The camera unit, in an `identity` group.
    Camera(String),
}

/// What the running kernel leaves out by a rule of its own, on a machine
/// with an Intel IOMMU (its units are `dmar<n>`): an Intel display function
/// in no group, or else an Intel camera unit (class "other multimedia") in
/// an `identity` group. Only when every other function the check judges
/// translates, and at least one does: a second one out of translation, a USB
/// controller for one, means that the command line or the firmware is at
/// fault, and the general text says what to do there. `None` for that, for
/// nothing left out and when a fact does not read.
fn left_out(sys: &Path) -> Option<LeftOut> {
    let mut units = std::fs::read_dir(sys.join("class/iommu")).ok()?.flatten();
    if !units.any(|unit| unit.file_name().to_string_lossy().starts_with("dmar")) {
        return None;
    }
    let (mut graphics, mut cameras, mut guarded) = (Vec::new(), Vec::new(), false);
    for entry in std::fs::read_dir(sys.join("bus/pci/devices")).ok()? {
        let entry = entry.ok()?;
        let function = entry.path();
        let class = attribute(&function, "class")?;
        if !judged(&class) {
            continue;
        }
        let intel = attribute(&function, "vendor")? == INTEL;
        let address = entry.file_name().to_string_lossy().into_owned();
        match group(sys, &function).ok()? {
            Some((_, kind)) if TRANSLATED.contains(&kind.as_str()) => guarded = true,
            None if intel && class.starts_with("0x03") => graphics.push(address),
            Some((_, kind)) if intel && class.starts_with("0x0480") && kind == "identity" => {
                cameras.push(address);
            }
            _ => return None,
        }
    }
    if !guarded {
        return None;
    }
    let graphics = graphics.into_iter().min().map(LeftOut::Graphics);
    graphics.or_else(|| cameras.into_iter().min().map(LeftOut::Camera))
}

/// Whether the kernel command line `cmdline` tells the Intel IOMMU driver to
/// leave the graphics out (`intel_iommu=igfx_off`, also in a list such as
/// `intel_iommu=on,igfx_off`), read as that driver reads it.
fn igfx_off(cmdline: &str) -> bool {
    kernel_cmdline::parameters(cmdline)
        .filter(|(name, _)| name == "intel_iommu")
        .any(|(_, value)| value.split(',').any(|word| word.starts_with("igfx_off")))
}

/// The text of a refusal for `device`, on a kernel of release `release` that
/// was started with `cmdline`.
fn left_out_text(device: &LeftOut, release: &str, cmdline: &str) -> String {
    let release = release.escape_debug();
    match device {
        LeftOut::Graphics(address) if igfx_off(cmdline) => format!(
            "the Intel graphics at {address} are left out of the IOMMU and reach all memory, \
             because this system was started with intel_iommu=igfx_off; remove igfx_off from the \
             kernel command line, have intel_iommu=on there, and restart; a kernel that leaves \
             these graphics out by its own choice still does so then, and this check says what \
             to do about that"
        ),
        LeftOut::Graphics(address) => format!(
            "this kernel ({release}) guards the other devices with the IOMMU but leaves out the \
             Intel graphics at {address} by its own choice, so they reach all memory; no setting \
             of the kernel command line changes that; use a kernel that guards them, for this \
             system and for the volume's (a volume made as a copy of this system keeps this \
             kernel, and a session with it turns the computer off at its start, so copy the new \
             system onto it first); Ubuntu's kernel leaves out many Intel graphics of the \
             6th, 7th and 10th generation and some of the 8th, and the kernels of Debian, \
             Fedora, Arch and NixOS guard those; the 5th generation and some older ones are left \
             out by every kernel, and there only another computer helps"
        ),
        LeftOut::Camera(address) => format!(
            "this kernel ({release}) guards the other devices with the IOMMU but lets the Intel \
             camera unit at {address} reach all memory by its own choice (its group is \
             \"identity\"); no setting of the kernel command line changes that; turn the camera \
             off in the firmware's settings, if they have a switch for it, and restart; \
             otherwise use a kernel that guards it, for this system and for the volume's (a \
             volume made as a copy of this system keeps this kernel, and a session with it turns \
             the computer off at its start, so copy the new system onto it first): \
             Ubuntu's kernel has this rule and Linux itself does not"
        ),
    }
}

/// [`nails_enter::iommu::check`] for the running kernel.
pub fn check(sys: &Path, disk: &Path) -> Result<(), Refusal> {
    let release = rustix::system::uname().release().to_string_lossy().into_owned();
    // Only the text of a refusal depends on it, so one that does not read
    // leaves the general text.
    let cmdline = crate::activate::read("/proc/cmdline").ok();
    check_on(sys, disk, &release, cmdline.as_deref())
}

/// [`nails_enter::iommu::check`] on a kernel of release `release`: the same
/// answer, and for a device that this kernel keeps out of translation by a
/// rule of its own a text that names what does work. `cmdline` is the
/// command line the kernel was started with, `None` when it does not read.
pub fn check_on(
    sys: &Path,
    disk: &Path,
    release: &str,
    cmdline: Option<&str>,
) -> Result<(), Refusal> {
    let Err(refusal) = nails_enter::iommu::check(sys, disk) else { return Ok(()) };
    let Some(address) = graphics_kept_out(sys, release) else {
        return Err(match (left_out(sys), cmdline) {
            (Some(device), Some(cmdline)) => {
                Refusal::new("iommu-off", left_out_text(&device, release, cmdline))
            }
            _ => refusal,
        });
    };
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

/// A refusal of the volume's kernel, saying `text`.
fn volume_refused(text: String) -> Refusal {
    Refusal::new("kernel-amd-graphics", text)
}

/// Refuse (`kernel-amd-graphics`) a volume whose kernel, of release
/// `release` as its image names it, would leave this computer's AMD
/// graphics out of translation in the session: a kernel of Linux 7.4 or
/// newer, on a computer with an AMD IOMMU and a function the kernel's rule
/// takes. The command line the session's kernel starts with asks for
/// translation, and no word of it reaches these graphics there. This is
/// the rule [`check`] holds the running kernel to, so it judges by what the
/// rule takes and not by the group the running kernel gave.
///
/// A kernel older than 7.4 has no such rule and passes unread. For any
/// other, whatever does not read refuses, and so does a release that names
/// no version on a computer with such graphics. `sys` is the sysfs root
/// (`/sys`).
pub fn check_volume(sys: &Path, release: &str) -> Result<(), Refusal> {
    let newer = holds_the_rule(release);
    if newer == Some(false) {
        return Ok(());
    }
    let unread = |what: &str| {
        volume_refused(format!(
            "cannot read {what}, so it is not known whether the volume's kernel would leave AMD \
             graphics of this computer out of the IOMMU"
        ))
    };
    let mut amd = false;
    for unit in std::fs::read_dir(sys.join("class/iommu")).map_err(|_| unread("the IOMMU units"))? {
        let unit = unit.map_err(|_| unread("the IOMMU units"))?;
        amd |= unit.file_name().to_string_lossy().starts_with("ivhd");
    }
    if !amd {
        return Ok(());
    }
    let functions = sys.join("bus/pci/devices");
    let mut graphics = Vec::new();
    for function in std::fs::read_dir(functions).map_err(|_| unread("the PCI functions"))? {
        let function = function.map_err(|_| unread("the PCI functions"))?;
        let address = function.file_name().to_string_lossy().into_owned();
        let what = format!("the PCI function {address}");
        if taken(&function.path()).ok_or_else(|| unread(&what))? {
            graphics.push(address);
        }
    }
    let Some(address) = graphics.into_iter().min() else { return Ok(()) };
    let shown = release.escape_debug();
    let fix = "use a kernel older than 7.4 for the volume's system, the long-term 6.18 or 6.12 or \
               any other up to 7.3: install it there, or where the volume starts this system's \
               running kernel, start this system with it";
    Err(volume_refused(match newer {
        Some(_) => format!(
            "the volume's kernel ({shown}) would leave the AMD graphics at {address} out of the \
             IOMMU: from Linux 7.4 on none of the words this kernel is started with changes \
             that; {fix}"
        ),
        None => format!(
            "the release of the volume's kernel ({shown}) names no version, so it is not known \
             whether it would leave the AMD graphics at {address} out of the IOMMU; {fix}"
        ),
    }))
}

#[cfg(test)]
#[path = "iommu_tests.rs"]
mod tests;
