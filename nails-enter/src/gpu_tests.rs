// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

#[derive(Clone, Copy)]
/// A PCI function of the fake tree: where it sits below `devices`, its
/// vendor, device and class.
struct Function {
    path: &'static str,
    vendor: &'static str,
    device: &'static str,
    class: &'static str,
}

/// The display and network functions of a Dell XPS 15 7590, as its sysfs
/// read on 2026-12-12: the Intel iGPU (i915), the GTX 1650 below its root
/// port (nvidia, class 3D controller) and the AX200 Wi-Fi card.
const XPS: [Function; 3] = [
    Function {
        path: "pci0000:00/0000:00:02.0",
        vendor: "0x8086",
        device: "0x3e9b",
        class: "0x030000",
    },
    Function {
        path: "pci0000:00/0000:00:01.0/0000:01:00.0",
        vendor: "0x10de",
        device: "0x1f91",
        class: "0x030200",
    },
    Function {
        path: "pci0000:00/0000:00:1d.0/0000:3b:00.0",
        vendor: "0x8086",
        device: "0x2723",
        class: "0x028000",
    },
];

/// A fake sysfs root holding `functions`, and the DRM cards of the XPS:
/// `card0` on the GTX 1650 with no connector (nvidia-drm lists none),
/// `card1` on the iGPU with `eDP-1` in the state `panel` and `DP-1` to
/// `DP-3` disconnected.
fn tree(functions: &[Function], panel: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    std::fs::create_dir_all(root.join("bus/pci/devices")).expect("mkdir");
    std::fs::create_dir_all(root.join("class/drm")).expect("mkdir");
    for f in functions {
        let function = root.join("devices").join(f.path);
        std::fs::create_dir_all(&function).expect("mkdir");
        for (name, value) in [("vendor", f.vendor), ("device", f.device), ("class", f.class)] {
            std::fs::write(function.join(name), format!("{value}\n")).expect("write");
        }
        let address = f.path.rsplit('/').next().expect("an address");
        symlink(&function, root.join("bus/pci/devices").join(address)).expect("symlink");
    }
    card(root, "pci0000:00/0000:00:01.0/0000:01:00.0", "card0", &[]);
    card(
        root,
        "pci0000:00/0000:00:02.0",
        "card1",
        &[
            ("DP-1", "disconnected"),
            ("DP-2", "disconnected"),
            ("DP-3", "disconnected"),
            ("eDP-1", panel),
        ],
    );
    dir
}

/// Add the DRM card `name` on the device at `device` (below `devices`),
/// with its `connectors` and their states, as the kernel lays them out:
/// `device/drm/cardN/cardN-<connector>`, each linked in `class/drm`.
fn card(root: &Path, device: &str, name: &str, connectors: &[(&str, &str)]) {
    let device = root.join("devices").join(device);
    let card = device.join("drm").join(name);
    std::fs::create_dir_all(&card).expect("mkdir");
    symlink(&device, card.join("device")).expect("symlink");
    symlink(&card, root.join("class/drm").join(name)).expect("symlink");
    for (connector, status) in connectors {
        let entry = format!("{name}-{connector}");
        let path = card.join(&entry);
        std::fs::create_dir_all(&path).expect("mkdir");
        std::fs::write(path.join("status"), format!("{status}\n")).expect("write");
        symlink(&path, root.join("class/drm").join(&entry)).expect("symlink");
    }
}

fn id(result: Result<(), Refusal>) -> &'static str {
    result.expect_err("a refusal").id
}

#[test]
fn the_xps_with_its_panel_on_the_igpu_passes() {
    let dir = tree(&XPS, "connected");
    assert_eq!(check(dir.path()), Ok(()));
}

#[test]
fn an_nvidia_gpu_with_no_connected_display_elsewhere_refuses() {
    // The lid's panel off, nothing else plugged in.
    let dir = tree(&XPS, "disconnected");
    let refusal = check(dir.path()).expect_err("a refusal");
    assert_eq!(refusal.id, "display-nvidia-only");
    assert!(refusal.text.contains("0000:01:00.0"), "{refusal}");
    assert!(refusal.text.contains("NVIDIA"), "{refusal}");
}

#[test]
fn a_monitor_on_the_nvidia_card_alone_refuses() {
    let dir = tree(&XPS, "disconnected");
    card(dir.path(), "pci0000:00/0000:00:01.0/0000:01:00.0", "card2", &[("HDMI-A-1", "connected")]);
    assert_eq!(id(check(dir.path())), "display-nvidia-only");
}

#[test]
fn a_desktop_with_only_an_nvidia_vga_card_refuses() {
    let gpu = Function {
        path: "pci0000:00/0000:00:01.0/0000:01:00.0",
        vendor: "0x10de",
        device: "0x2484",
        class: "0x030000",
    };
    let dir = tree(&[gpu], "connected");
    // The iGPU's card is in the tree, but no PCI function holds it.
    std::fs::remove_file(dir.path().join("class/drm/card1-eDP-1")).expect("rm");
    std::fs::remove_file(dir.path().join("class/drm/card1")).expect("rm");
    assert_eq!(id(check(dir.path())), "display-nvidia-only");
}

#[test]
fn a_firmware_framebuffer_or_usb_display_does_not_count() {
    let dir = tree(&XPS, "disconnected");
    // simpledrm sits on a platform device, a DisplayLink adapter on USB:
    // neither has a PCI display function behind it.
    std::fs::create_dir_all(dir.path().join("devices/platform/simple-framebuffer.0"))
        .expect("mkdir");
    card(dir.path(), "platform/simple-framebuffer.0", "card3", &[("Unknown-1", "connected")]);
    let usb = "pci0000:00/0000:00:14.0/usb3/3-1/3-1:1.0";
    std::fs::create_dir_all(dir.path().join("devices").join(usb)).expect("mkdir");
    card(dir.path(), usb, "card4", &[("DVI-I-1", "connected")]);
    // Nor does a card on a PCI function that is no display controller.
    card(
        dir.path(),
        "pci0000:00/0000:00:1d.0/0000:3b:00.0",
        "card5",
        &[("Virtual-1", "connected")],
    );
    assert_eq!(id(check(dir.path())), "display-nvidia-only");
}

#[test]
fn an_nvidia_gpu_and_no_drm_class_refuses() {
    let dir = tree(&XPS, "connected");
    std::fs::remove_dir_all(dir.path().join("class/drm")).expect("rmdir");
    assert_eq!(id(check(dir.path())), "display-nvidia-only");
}

#[test]
fn no_nvidia_gpu_needs_no_connected_display() {
    let dir = tree(&[XPS[0], XPS[2]], "disconnected");
    assert_eq!(check(dir.path()), Ok(()));
    std::fs::remove_dir_all(dir.path().join("class/drm")).expect("rmdir");
    assert_eq!(check(dir.path()), Ok(()));
}

#[test]
fn an_nvidia_function_that_is_no_display_needs_none() {
    // The audio function of an NVIDIA card is no display.
    let audio = Function {
        path: "pci0000:00/0000:00:01.0/0000:01:00.1",
        vendor: "0x10de",
        device: "0x10fa",
        class: "0x040300",
    };
    let dir = tree(&[XPS[0], audio], "disconnected");
    assert_eq!(check(dir.path()), Ok(()));
}

#[test]
fn raven_raven2_dali_and_picasso_refuse_by_id() {
    for (device, class) in [("0x15dd", "0x030000"), ("0x15d8", "0x030000"), ("0x15d8", "0x038000")]
    {
        let apu = Function {
            path: "pci0000:00/0000:00:08.1/0000:05:00.0",
            vendor: "0x1002",
            device,
            class,
        };
        let dir = tree(&[apu, XPS[2]], "connected");
        let refusal = check(dir.path()).expect_err("a refusal");
        assert_eq!(refusal.id, "display-no-reset", "{device}");
        assert!(refusal.text.contains("0000:05:00.0"), "{refusal}");
        assert!(refusal.text.contains("Ryzen"), "{refusal}");
    }
}

#[test]
fn other_amd_apus_and_the_ids_of_other_vendors_pass() {
    for (vendor, device) in [("0x1002", "0x1636"), ("0x1002", "0x15bf"), ("0x8086", "0x15dd")] {
        let gpu = Function {
            path: "pci0000:00/0000:00:08.1/0000:05:00.0",
            vendor,
            device,
            class: "0x030000",
        };
        let dir = tree(&[gpu], "connected");
        assert_eq!(check(dir.path()), Ok(()), "{vendor}:{device}");
    }
}

#[test]
fn whatever_does_not_read_refuses() {
    for attribute in ["vendor", "device", "class"] {
        let dir = tree(&XPS, "connected");
        std::fs::remove_file(dir.path().join("devices/pci0000:00/0000:00:02.0").join(attribute))
            .expect("rm");
        assert_eq!(id(check(dir.path())), "unreadable", "{attribute}");
    }
    let dir = tree(&XPS, "connected");
    std::fs::remove_file(
        dir.path().join("devices/pci0000:00/0000:00:02.0/drm/card1/card1-eDP-1/status"),
    )
    .expect("rm");
    assert_eq!(id(check(dir.path())), "unreadable");
    let dir = tree(&XPS, "connected");
    std::fs::remove_dir_all(dir.path().join("bus/pci/devices")).expect("rmdir");
    assert_eq!(id(check(dir.path())), "unreadable");
}

#[test]
fn a_status_other_than_connected_does_not_count() {
    for status in ["unknown", "Connected", ""] {
        let dir = tree(&XPS, status);
        assert_eq!(id(check(dir.path())), "display-nvidia-only", "{status:?}");
    }
}
