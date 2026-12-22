// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// An index whose `modules.dep` and `modules.builtin` are `dep` and
/// `builtin`.
fn stub_index(dep: &str, builtin: &str) -> Index {
    Index::parse(dep, "", "", builtin, b"").expect("an index")
}

#[test]
fn a_stub_module_beside_a_built_in_driver_of_an_nvidia_function_refuses() {
    const STUB: &str = "kernel/drivers/pci/pci-stub.ko.xz:\n";
    for (path, name) in [
        ("kernel/drivers/video/fbdev/nvidia/nvidiafb.ko", "nvidiafb"),
        ("kernel/drivers/video/fbdev/riva/rivafb.ko", "rivafb"),
        ("kernel/sound/pci/hda/snd-hda-intel.ko", "snd_hda_intel"),
        ("kernel/drivers/gpu/drm/nouveau/nouveau.ko", "nouveau"),
        ("kernel/drivers/gpu/nova-core/nova_core.ko", "nova_core"),
        ("kernel/drivers/i2c/busses/i2c-nvidia-gpu.ko", "i2c_nvidia_gpu"),
    ] {
        let refusal = first(&stub_index(STUB, &format!("{path}\n"))).unwrap_err();
        assert_eq!(refusal.id, "kernel-pci-stub", "{name}");
        assert!(refusal.text.contains(name), "{refusal}");
        // A built-in stub registers first (drivers/pci links before them).
        let builtin = format!("kernel/drivers/pci/pci-stub.ko\n{path}\n");
        first(&stub_index("", &builtin)).expect(name);
    }
    // Every such driver a module: the stub, which nails-init loads first,
    // registers before each.
    let modules = "kernel/drivers/pci/pci-stub.ko.xz:\nkernel/drivers/usb/host/xhci-pci.ko.xz:\n\
                   kernel/sound/pci/hda/snd-hda-intel.ko.xz:\n";
    first(&stub_index(modules, "")).expect("all modules");
    assert!(NVIDIA_DRIVERS.contains(&"nvidia"));
    // A built-in xhci_pci (some kernels from 6.17) refuses nothing: it keeps the
    // GPU's USB-C function, which nails-init accepts.
    let xhci = "kernel/drivers/usb/host/xhci-pci.ko\n";
    first(&stub_index(STUB, xhci)).expect("a built-in xhci_pci");
}
