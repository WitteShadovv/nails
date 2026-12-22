// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{Fake, capture, conf};

const LOADS: [&str; 3] = [
    "module lib/modules/virtio_blk.ko",
    "module lib/modules/dm-mod.ko",
    "module lib/modules/nvme-core.ko",
];

/// A fake whose /proc/devices is a kernel's after its providers loaded.
fn fake() -> Fake {
    let fake = bare();
    fake.put("/proc/devices", capture("nixos-6.12/proc-devices-providers"));
    fake
}

/// A fake with the hidden command line only.
fn bare() -> Fake {
    let fake = Fake::new();
    fake.put("/proc/cmdline", format!("{},nvme,vmd quiet\n", nails_fence::cmdline::HIDDEN));
    fake
}

#[test]
fn modules_load_in_order_then_providers_and_every_name_is_registered() {
    let fake = fake();
    load(&fake, &conf()).unwrap();
    assert_eq!(fake.log(), LOADS);
}

#[test]
fn a_module_already_loaded_is_fine() {
    let fake = fake();
    fake.fail_with("module lib/modules/dm-mod.ko", libc::EEXIST);
    load(&fake, &conf()).unwrap();
    assert_eq!(fake.log(), LOADS);
}

#[test]
fn a_module_is_named_by_its_file_with_any_compression() {
    let mut conf = conf();
    for (paths, nvme) in [
        (vec!["/lib/modules/nvme.ko"], true),
        (vec!["/lib/modules/nvme.ko.zst"], true),
        (vec!["/a/b/nvme.ko.xz"], true),
        (vec!["/lib/modules/nvme-core.ko", "/lib/modules/nvme-auth.ko"], false),
        (vec!["/lib/modules/nvme_fabrics.ko", "/lib/modules/nvmet.ko"], false),
        (vec!["/lib/modules/nvme"], false),
        (vec![], false),
    ] {
        conf.modules = paths.iter().map(|path| path.to_string()).collect();
        assert_eq!(loads(&conf, "nvme"), nvme, "{paths:?}");
        let storage = storage(&conf);
        assert!(nails_fence::cmdline::STORAGE.contains(&storage));
        assert_eq!(storage, if nvme { ",vmd" } else { ",nvme,vmd" });
    }
    conf.modules = vec!["/lib/modules/vmd.ko".into(), "/lib/modules/nvme.ko".into()];
    assert_eq!(storage(&conf), "");
    conf.modules = vec!["/lib/modules/vmd.ko".into()];
    assert_eq!(storage(&conf), ",nvme,vmd", "VMD without NVMe keeps both from loading");
}

#[test]
fn a_module_with_no_device_to_drive_or_missing_its_symbols_is_fine() {
    for errno in [libc::ENODEV, libc::ENOENT] {
        for failing in LOADS {
            let fake = fake();
            fake.fail_with(failing, errno);
            load(&fake, &conf()).unwrap();
            assert_eq!(fake.log(), LOADS);
        }
    }
}

#[test]
fn a_module_file_that_does_not_open_stops() {
    for (at, failing) in LOADS.iter().enumerate() {
        let fake = fake();
        fake.fail_with(failing, 0);
        assert_eq!(load(&fake, &conf()), Err(Why::Module(at + 1)));
    }
}

#[test]
fn no_disk_driver_that_binds_leaves_no_disk_to_find() {
    // The disk driver's ENODEV passes the load; the search then proves the
    // need by its effect, and finds no disk.
    let fake = fake();
    fake.fail_with("module lib/modules/virtio_blk.ko", libc::ENODEV);
    load(&fake, &conf()).unwrap();
    assert_eq!(crate::disk::find(&fake, &conf()), Err(Why::NoDisk));
}

#[test]
fn any_other_error_stops_at_its_line() {
    for errno in [libc::EINVAL, libc::EPERM, libc::ENOEXEC, libc::EKEYREJECTED, libc::EBADMSG] {
        for (at, failing) in LOADS.iter().enumerate() {
            let fake = fake();
            fake.fail_with(failing, errno);
            assert_eq!(load(&fake, &conf()), Err(Why::Module(at + 1)), "{errno} {failing}");
            assert_eq!(fake.log(), LOADS[..=at]);
        }
    }
}

#[test]
fn a_denied_name_with_a_provider_must_be_registered() {
    let fake = bare();
    fake.put("/proc/devices", capture("nixos-6.12/proc-devices-boot"));
    assert_eq!(load(&fake, &conf()), Err(Why::Names));
    let mut none = conf();
    let unregistered = ["sg", "nvme", "nvme-generic", "mtd", "vfio", "uio", "rpmb"];
    none.noproviders = unregistered.iter().map(|name| name.to_string()).collect();
    load(&fake, &none).unwrap();
    for (name, _) in nails_fence::providers::PROVIDERS {
        let fake = bare();
        let devices = capture("nixos-6.12/proc-devices-providers");
        let others = devices.lines().filter(|line| !line.ends_with(&format!(" {name}")));
        fake.put("/proc/devices", others.map(|line| format!("{line}\n")).collect::<String>());
        let mut without = conf();
        without.noproviders = vec![name.to_string()];
        load(&fake, &without).unwrap();
        assert_eq!(load(&fake, &conf()), Err(Why::Names), "{name}");
    }
}

#[test]
fn an_unreadable_proc_devices_stops() {
    let fake = bare();
    assert_eq!(load(&fake, &conf()), Err(Why::Names));
    fake.put("/proc/devices", "Character devices:\n  1 mem\n");
    assert_eq!(load(&fake, &conf()), Err(Why::Names));
}

#[test]
fn only_a_compressed_module_file_is_one() {
    for (path, compressed_file) in [
        ("/lib/modules/ext4.ko.xz", true),
        ("/lib/modules/ext4.ko.zst", true),
        ("/lib/modules/ext4.ko.gz", true),
        ("/lib/modules/ext4.ko", false),
        ("/lib/modules/ext4.xz", false),
        ("/lib/modules/xz.ko", false),
        ("/", false),
    ] {
        assert_eq!(compressed(Path::new(path)), compressed_file, "{path}");
    }
}

/// A fake with the PCI function 0000:00:05.0 (vendor 1b36, device 0010)
/// and a configuration that keeps it from every driver.
fn nobind() -> (Fake, Conf) {
    let fake = fake();
    fake.put("/sys/bus/pci/devices/0000:00:05.0/vendor", "0x1b36\n");
    fake.put("/sys/bus/pci/devices/0000:00:05.0/device", "0x0010\n");
    let mut conf = conf();
    conf.nobind = vec!["0000:00:05.0 1b36:0010".to_string()];
    (fake, conf)
}

fn override_of(fake: &Fake) -> Option<String> {
    let path = fake.root().join("sys/bus/pci/devices/0000:00:05.0/driver_override");
    std::fs::read_to_string(path).ok()
}

#[test]
fn a_nobind_function_gets_no_driver_before_any_module_loads() {
    let (fake, conf) = nobind();
    // Even when the first module then fails, the override is already set.
    fake.fail("module lib/modules/virtio_blk.ko");
    assert_eq!(load(&fake, &conf), Err(Why::Module(1)));
    assert_eq!(override_of(&fake).as_deref(), Some("none"));
    let (fake, conf) = nobind();
    load(&fake, &conf).unwrap();
    assert_eq!(override_of(&fake).as_deref(), Some("none"));
    assert_eq!(fake.log(), LOADS);
}

#[test]
fn a_nobind_function_that_is_not_the_entrys_stops_before_any_module() {
    for line in ["0000:00:05.0 1b36:0011", "0000:00:05.0 8086:0010", "0000:00:05.0"] {
        let (fake, mut conf) = nobind();
        conf.nobind = vec![line.to_string()];
        assert_eq!(load(&fake, &conf), Err(Why::Storage), "{line}");
        assert_eq!(override_of(&fake), None, "{line}");
        assert!(fake.log().is_empty(), "{line}");
    }
}

#[test]
fn a_nobind_address_outside_pci_devices_or_unreadable_stops() {
    for line in ["../../x 1b36:0010", "0000:00:06.0 1b36:0010"] {
        let (fake, mut conf) = nobind();
        conf.nobind = vec![line.to_string()];
        assert_eq!(load(&fake, &conf), Err(Why::Storage), "{line}");
        assert!(fake.log().is_empty(), "{line}");
    }
}

#[test]
fn a_driver_override_that_does_not_take_the_write_stops() {
    let (fake, conf) = nobind();
    let path = fake.root().join("sys/bus/pci/devices/0000:00:05.0/driver_override");
    std::fs::create_dir_all(path).unwrap();
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
    assert!(fake.log().is_empty());
}

#[test]
fn a_nobind_address_with_other_characters_stops_even_where_its_files_exist() {
    // The files exist below the address, so only the address's characters
    // can stop it.
    let (fake, mut conf) = nobind();
    fake.put("/sys/bus/pci/devices/0000:00:05.0/sub/vendor", "0x1b36\n");
    fake.put("/sys/bus/pci/devices/0000:00:05.0/sub/device", "0x0010\n");
    conf.nobind = vec!["0000:00:05.0/sub 1b36:0010".to_string()];
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
    let written = fake.root().join("sys/bus/pci/devices/0000:00:05.0/sub/driver_override");
    assert!(!written.exists());
    assert!(fake.log().is_empty());
}

/// The fake and configuration of [`nobind`] with an NVIDIA GPU at
/// 0000:01:00.0 (10de:1f91) kept from every driver too.
fn nvidia() -> (Fake, Conf) {
    let (fake, mut conf) = nobind();
    fake.put("/sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n");
    fake.put("/sys/bus/pci/devices/0000:01:00.0/device", "0x1f91\n");
    fake.put("/sys/bus/pci/devices/0000:01:00.0/power/control", "on\n");
    conf.nobind.push("0000:01:00.0 10de:1f91".to_string());
    (fake, conf)
}

fn power_of(fake: &Fake, address: &str) -> Option<String> {
    let path = fake.root().join(format!("sys/bus/pci/devices/{address}/power/control"));
    std::fs::read_to_string(path).ok()
}

#[test]
fn an_nvidia_function_may_sleep_and_another_nvme_drive_keeps_its_power() {
    let (fake, conf) = nvidia();
    load(&fake, &conf).unwrap();
    let gpu = fake.root().join("sys/bus/pci/devices/0000:01:00.0/driver_override");
    assert_eq!(std::fs::read_to_string(gpu).unwrap(), "none");
    assert_eq!(power_of(&fake, "0000:01:00.0").as_deref(), Some("auto"));
    assert_eq!(power_of(&fake, "0000:00:05.0"), None);
    assert_eq!(fake.log(), LOADS);
}

#[test]
fn an_nvidia_function_whose_power_control_does_not_take_auto_stops_before_any_module() {
    let (fake, conf) = nvidia();
    let control = fake.root().join("sys/bus/pci/devices/0000:01:00.0/power/control");
    std::fs::remove_file(&control).unwrap();
    std::fs::create_dir_all(&control).unwrap();
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
    assert!(fake.log().is_empty());
}

#[test]
fn a_nobind_function_with_a_driver_after_the_load_stops() {
    for address in ["0000:00:05.0", "0000:01:00.0"] {
        let (fake, conf) = nvidia();
        let function = fake.root().join(format!("sys/bus/pci/devices/{address}"));
        std::os::unix::fs::symlink("../../bus/pci/drivers/nouveau", function.join("driver"))
            .unwrap();
        assert_eq!(load(&fake, &conf), Err(Why::Storage), "{address}");
        // The modules loaded: the check is the load's effect, after it.
        assert_eq!(fake.log(), LOADS, "{address}");
    }
}

#[test]
fn a_module_gets_the_parameters_the_command_line_carries_for_it() {
    let fake = fake();
    let line = format!(
        "{} nvme-core.io_timeout=255 nvme_core.default_ps_max_latency_us=0 libata.force=noncq\n",
        nails_fence::cmdline::HIDDEN
    );
    fake.put("/proc/cmdline", line);
    load(&fake, &conf()).unwrap();
    let mut want = LOADS.map(String::from);
    want[2] = format!("{} io_timeout=255 default_ps_max_latency_us=0", LOADS[2]);
    assert_eq!(fake.log(), want);
}

#[test]
fn an_unreadable_command_line_stops_before_any_module() {
    let fake = fake();
    std::fs::remove_file(at(&fake, "/proc/cmdline")).unwrap();
    assert_eq!(load(&fake, &conf()), Err(Why::Cmdline));
    assert!(fake.log().iter().all(|line| !line.starts_with("module ")));
}

/// The fake and configuration of [`nvidia`] with the GPU's USB-C function
/// at 0000:01:00.2 (10de:1ada), which the entry did not list: one that
/// came after the entry, or that it never saw.
fn late() -> (Fake, Conf, PathBuf) {
    let (fake, conf) = nvidia();
    fake.put("/sys/bus/pci/devices/0000:01:00.2/vendor", "0x10de\n");
    let function = fake.root().join("sys/bus/pci/devices/0000:01:00.2");
    (fake, conf, function)
}

#[test]
fn an_nvidia_function_the_entry_did_not_list_with_any_driver_but_the_stub_or_xhci_stops() {
    for driver in
        ["snd_hda_intel", "nvidia-gpu-i2c", "nvidiafb", "nvidia-gpu", "nouveau", "nova-core"]
    {
        let (fake, conf, function) = late();
        let target = format!("../../../bus/pci/drivers/{driver}");
        std::os::unix::fs::symlink(target, function.join("driver")).unwrap();
        assert_eq!(load(&fake, &conf), Err(Why::Storage), "{driver}");
        assert_eq!(fake.log(), LOADS, "{driver}");
    }
}

#[test]
fn an_nvidia_function_held_by_the_stub_or_by_none_goes_on() {
    for driver in ["pci-stub", "xhci_hcd"] {
        let (fake, conf, function) = late();
        load(&fake, &conf).unwrap();
        let target = format!("../../../bus/pci/drivers/{driver}");
        std::os::unix::fs::symlink(target, function.join("driver")).unwrap();
        load(&fake, &conf).unwrap();
    }
}

#[test]
fn a_listed_nvidia_function_the_built_in_stub_took_is_unbound_and_must_end_with_none() {
    // The fake keeps the link after the unbind, as a kernel that refused it
    // would: the check after the load then stops.
    let (fake, conf) = nvidia();
    fake.put("/sys/bus/pci/drivers/pci-stub/unbind", "");
    let listed = fake.root().join("sys/bus/pci/devices/0000:01:00.0/driver");
    std::os::unix::fs::symlink("../../drivers/pci-stub", &listed).unwrap();
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
    let unbind = fake.root().join("sys/bus/pci/drivers/pci-stub/unbind");
    assert_eq!(std::fs::read_to_string(unbind).unwrap(), "0000:01:00.0");
    assert_eq!(fake.log(), LOADS);
    // Another driver is not the stub's to leave: no unbind, and a stop.
    let (fake, conf) = nvidia();
    let listed = fake.root().join("sys/bus/pci/devices/0000:01:00.0/driver");
    std::os::unix::fs::symlink("../../drivers/nouveau", &listed).unwrap();
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
}

#[test]
fn the_stub_holds_no_function_of_another_vendor_and_an_unreadable_vendor_stops() {
    let (fake, conf) = nvidia();
    let nvme = fake.root().join("sys/bus/pci/devices/0000:00:05.0/driver");
    std::os::unix::fs::symlink("../../../bus/pci/drivers/pci-stub", nvme).unwrap();
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
    let (fake, conf, function) = late();
    std::fs::remove_file(function.join("vendor")).unwrap();
    assert_eq!(load(&fake, &conf), Err(Why::Storage));
}

#[test]
fn the_stub_gets_the_claim_of_every_nvidia_function_as_its_ids() {
    let fake = fake();
    let mut conf = conf();
    conf.modules.insert(0, "/lib/modules/pci-stub.ko.xz".to_string());
    load(&fake, &conf).unwrap();
    assert_eq!(fake.log()[0], "module lib/modules/pci-stub.ko.xz ids=10de:ffffffff");
}
