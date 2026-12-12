// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The graphics a restart into another kernel cannot bring back. A kexec is
//! no power cycle: the new kernel's driver finds the GPU as the old one
//! left it, and only a driver that resets the GPU at its start gets a
//! picture back. Two kinds are refused before the question:
//!
//! - AMD's Raven, Raven2, Dali and Picasso APUs (PCI `1002:15dd` and
//!   `1002:15d8`, every function and revision, since amdgpu binds them by
//!   these two IDs alone): Ryzen 2000 and 3000 mobile, the desktop Ryzen
//!   2200G, 2400G, 3200G and 3400G, the Athlon 200GE and 3000G families,
//!   the Athlon 3000 mobile parts and Ryzen Embedded V1000 and R1000. No
//!   reset is known for them after such a restart (`display-no-reset`).
//!   Other AMD APUs are not refused here.
//! - A machine where no connected display hangs on a PCI display function
//!   of a vendor other than NVIDIA (`display-nvidia-only`), whenever an
//!   NVIDIA display function is present: no reset is known to bring an
//!   NVIDIA display back after a kexec. A display
//!   on a firmware framebuffer (simpledrm) or on USB does not count, a
//!   machine with an NVIDIA GPU and no display connected is refused too,
//!   and so is one whose NVIDIA driver lists no DRM connectors.
//!
//! Whatever does not read refuses (`unreadable`).

use crate::Refusal;
use crate::iommu::is_pci_address;
use std::io;
use std::path::{Path, PathBuf};

/// AMD's PCI vendor ID and the device IDs amdgpu takes as `CHIP_RAVEN`.
const AMD: &str = "0x1002";
const NO_RESET: [&str; 2] = ["0x15dd", "0x15d8"];

/// NVIDIA's PCI vendor ID.
const NVIDIA: &str = "0x10de";

fn unreadable(what: &Path) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| Refusal::new("unreadable", format!("cannot read {}: {e}", what.display()))
}

fn attribute(function: &Path, name: &str) -> Result<String, Refusal> {
    let path = function.join(name);
    Ok(std::fs::read_to_string(&path).map_err(unreadable(&path))?.trim().to_string())
}

/// A PCI function's vendor and class.
fn ids(function: &Path) -> Result<(String, String), Refusal> {
    Ok((attribute(function, "vendor")?, attribute(function, "class")?))
}

/// Whether a class (`0xCCSSPP`) is a display controller's.
fn is_display(class: &str) -> bool {
    class.starts_with("0x03")
}

/// Refuse the entry on a GPU the restart cannot bring back. `sys` is the
/// sysfs root (`/sys`).
pub fn check(sys: &Path) -> Result<(), Refusal> {
    let devices = sys.join("bus/pci/devices");
    let mut nvidia = None;
    for entry in std::fs::read_dir(&devices).map_err(unreadable(&devices))? {
        let function = entry.map_err(unreadable(&devices))?.path();
        let address =
            function.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let (vendor, class) = ids(&function)?;
        let device = attribute(&function, "device")?;
        if vendor == AMD && NO_RESET.contains(&device.as_str()) {
            return Err(Refusal::new(
                "display-no-reset",
                format!(
                    "the AMD graphics at {address} (a Raven, Raven2, Dali or Picasso APU, as in \
                     Ryzen 2000 and 3000 laptops, Ryzen 2200G to 3400G desktops and Athlon \
                     200GE and 3000G) has no known reset for a kernel that starts without a \
                     power cycle; this computer cannot be used for this"
                ),
            ));
        }
        if vendor == NVIDIA && is_display(&class) {
            nvidia.get_or_insert(address);
        }
    }
    match nvidia {
        Some(address) if !other_display(sys)? => Err(Refusal::new(
            "display-nvidia-only",
            format!(
                "no connected display hangs on graphics other than the NVIDIA GPU at {address}, \
                 and an NVIDIA display stays dark after the restart; connect the display to the \
                 built-in graphics, set the firmware to hybrid or integrated graphics, or use a \
                 computer whose display is not on NVIDIA"
            ),
        )),
        _ => Ok(()),
    }
}

/// Whether a connector under `class/drm` reads `connected` and its card's
/// device is a PCI display function of a vendor other than NVIDIA.
fn other_display(sys: &Path) -> Result<bool, Refusal> {
    let drm = sys.join("class/drm");
    let entries = match std::fs::read_dir(&drm) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        entries => entries.map_err(unreadable(&drm))?,
    };
    for entry in entries {
        let name = entry.map_err(unreadable(&drm))?.file_name().to_string_lossy().into_owned();
        let Some((card, _)) = name.split_once('-') else { continue };
        if attribute(&drm.join(&name), "status")? != "connected" {
            continue;
        }
        let device = drm.join(card).join("device");
        let device: PathBuf = std::fs::canonicalize(&device).map_err(unreadable(&device))?;
        let pci = device.file_name().is_some_and(|n| is_pci_address(&n.to_string_lossy()));
        if pci {
            let (vendor, class) = ids(&device)?;
            if vendor != NVIDIA && is_display(&class) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
#[path = "gpu_tests.rs"]
mod tests;
