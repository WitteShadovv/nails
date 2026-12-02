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
    let fake = Fake::new();
    fake.put("/proc/devices", capture("nixos-6.12/proc-devices-providers"));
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
    let fake = Fake::new();
    fake.put("/proc/devices", capture("nixos-6.12/proc-devices-boot"));
    assert_eq!(load(&fake, &conf()), Err(Why::Names));
    let mut none = conf();
    let unregistered = ["sg", "nvme", "nvme-generic", "mtd", "vfio", "uio", "rpmb"];
    none.noproviders = unregistered.iter().map(|name| name.to_string()).collect();
    load(&fake, &none).unwrap();
    for (name, _) in nails_fence::providers::PROVIDERS {
        let fake = Fake::new();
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
    let fake = Fake::new();
    assert_eq!(load(&fake, &conf()), Err(Why::Names));
    fake.put("/proc/devices", "Character devices:\n  1 mem\n");
    assert_eq!(load(&fake, &conf()), Err(Why::Names));
}
