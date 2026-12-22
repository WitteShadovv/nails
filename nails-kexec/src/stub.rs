// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the kernel to boot lets `pci-stub` take every NVIDIA function
//! (`nails_fence::cmdline::CLAIM`) before any driver that could drive one.

use crate::Refusal;
use nails_enter::modules::{Found, Index};

/// The drivers that can take an NVIDIA function: the GPU's own, its
/// framebuffers', the audio function's and the USB-C function's UCSI bus's.
/// Not `xhci_pci`: some kernels build it in beside a stub module, and the
/// USB-C function it keeps is no display or audio function (nails-init
/// accepts it).
pub const NVIDIA_DRIVERS: [&str; 7] =
    ["nouveau", "nova_core", "nvidia", "nvidiafb", "rivafb", "snd_hda_intel", "i2c_nvidia_gpu"];

/// Refuse a kernel whose `pci-stub` is a module while one of
/// [`NVIDIA_DRIVERS`] is built in: that driver registers before the stub
/// can, so it, not the stub, would take an NVIDIA function that comes
/// (`nails_fence::cmdline::CLAIM`). A kernel with no stub at all refuses
/// when its modules resolve (`module-missing`).
pub fn first(index: &Index) -> Result<(), Refusal> {
    if index.lookup("pci_stub") == Some(Found::Builtin) {
        return Ok(());
    }
    match NVIDIA_DRIVERS.iter().find(|name| index.lookup(name) == Some(Found::Builtin)) {
        None => Ok(()),
        Some(name) => Err(Refusal::new(
            "kernel-pci-stub",
            format!(
                "the volume's kernel has {name} built in and pci-stub as a module, so an NVIDIA \
                 device that appears in the session could get a driver"
            ),
        )),
    }
}

#[cfg(test)]
#[path = "stub_tests.rs"]
mod tests;
