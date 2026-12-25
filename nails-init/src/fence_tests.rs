// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::disk;
use crate::tests_fake::{Fake, conf, dev, key};
use nails_fence::conf::Crypt;

/// The hidden disk of the tests' configuration, found.
fn hidden(fake: &Fake) -> Hidden {
    disk::find(fake, &conf()).unwrap()
}

/// The log from `from` on.
fn since(fake: &Fake, from: usize) -> Vec<String> {
    fake.log()[from..].to_vec()
}

/// A world fenced and ready for the self-test: the hidden disk, the claim
/// and the root.
fn fenced(fake: &Fake) -> (Hidden, Claim, DevNum) {
    let hidden = hidden(fake);
    let claim = claim(fake, &hidden).unwrap();
    let root = map(fake, &conf().crypt, &hidden, claim.d0).unwrap();
    fence(fake, root).unwrap();
    (hidden, claim, root)
}

#[test]
fn the_claim_maps_d0_over_exactly_the_range_and_makes_every_disk_read_only() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let from = fake.log().len();
    let disks = vec![dev(11, 0), dev(253, 0), dev(253, 16)];
    assert_eq!(claim(&fake, &hidden), Ok(Claim { d0: dev(254, 0), disks }));
    let read_only = [
        "mknod b11:0 run/nails/b11:0",
        "ro 11:0",
        "ro 253:0",
        "mknod b253:16 run/nails/b253:16",
        "ro 253:16",
    ];
    let dm = ["dm create d0", "dm load d0 secure 0 2097152 linear 253:0 1050624", "dm resume d0"];
    assert_eq!(since(&fake, from), [&dm[..], &read_only].concat());
}

#[test]
fn a_device_mapper_md_or_loop_device_with_sectors_stops_the_claim() {
    for (path, number) in [("virtual/block/dm-9", dev(254, 9)), ("virtual/block/loop1", dev(7, 1))]
    {
        let fake = Fake::world();
        let hidden = hidden(&fake);
        fake.block(path, number, 8, false, None);
        let from = fake.log().len();
        assert_eq!(claim(&fake, &hidden), Err(Why::Stray), "{path}");
        assert!(since(&fake, from).is_empty(), "{path}");
    }
    let fake = Fake::world();
    let hidden = hidden(&fake);
    fake.block("virtual/block/md0", dev(9, 0), 8, false, None);
    fake.put("/proc/devices", "Character devices:\n  1 mem\n\nBlock devices:\n  9 md\n");
    assert_eq!(claim(&fake, &hidden), Err(Why::Stray));
    fake.put("/proc/devices", "Character devices:\n");
    assert_eq!(claim(&fake, &hidden), Err(Why::Stray));
}

#[test]
fn empty_device_mapper_and_loop_devices_are_no_strays() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    fake.block("virtual/block/loop1", dev(7, 1), 0, false, None);
    assert!(claim(&fake, &hidden).is_ok());
}

#[test]
fn a_claim_that_fails_stops() {
    for (failing, why) in [
        ("dm create d0", Why::Claim),
        ("dm load d0", Why::Claim),
        ("dm resume d0", Why::Claim),
        ("ro 253:16", Why::ReadOnly),
        ("mknod b11:0", Why::ReadOnly),
    ] {
        let fake = Fake::world();
        let hidden = hidden(&fake);
        fake.fail(failing);
        assert_eq!(claim(&fake, &hidden), Err(why), "{failing}");
    }
}

#[test]
fn the_crypt_layer_maps_over_d0_as_the_root_with_its_key_sent_once() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    let from = fake.log().len();
    assert_eq!(map(&fake, &conf().crypt, &hidden, d0), Ok(dev(254, 1)));
    let table =
        format!("0 2064384 crypt aes-xts-plain64 {} 0 254:0 32768 1 sector_size:4096", key());
    let want = [
        "dm create nails-root".to_string(),
        format!("dm load nails-root secure {table}"),
        "dm resume nails-root".into(),
        "mknod b254:0 run/nails/b254:0".into(),
        "ro 254:0".into(),
    ];
    assert_eq!(since(&fake, from), want);
    let iostats = sysfs(&fake).number(dev(253, 0), "queue/iostats").unwrap();
    assert_eq!(iostats, 1);
}

#[test]
fn layers_map_bottom_up_and_only_the_top_one_is_the_root() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    let layer = |cipher: &str| Crypt {
        start: 0,
        len: 2048,
        params: Secret::new(format!("{cipher} {} 0 0", key()).into_bytes()),
    };
    let crypt = [layer("aes-xts-plain64"), layer("serpent-xts-plain64")];
    assert_eq!(map(&fake, &crypt, &hidden, d0), Ok(dev(254, 2)));
    let loads: Vec<String> =
        fake.log().into_iter().filter(|l| l.starts_with("dm load c")).collect();
    assert_eq!(
        loads,
        [format!("dm load c1 secure 0 2048 crypt aes-xts-plain64 {} 0 254:0 0", key())]
    );
    let top =
        format!("dm load nails-root secure 0 2048 crypt serpent-xts-plain64 {} 0 254:1 0", key());
    assert!(fake.log().contains(&top));
}

#[test]
fn a_layer_without_an_offset_or_no_layer_at_all_stops() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    assert_eq!(map(&fake, &[], &hidden, d0), Err(Why::Map));
    let short = Crypt {
        start: 0,
        len: 8,
        params: Secret::new(format!("aes-xts-plain64 {} 0", key()).into_bytes()),
    };
    assert_eq!(map(&fake, &[short], &hidden, d0), Err(Why::Map));
}

#[test]
fn a_map_that_fails_stops() {
    for (failing, why) in [
        ("dm create nails-root", Why::Map),
        ("dm load nails-root", Why::Map),
        ("ro 254:0", Why::ReadOnly),
    ] {
        let fake = Fake::world();
        let hidden = hidden(&fake);
        let d0 = claim(&fake, &hidden).unwrap().d0;
        fake.fail(failing);
        assert_eq!(map(&fake, &conf().crypt, &hidden, d0), Err(why), "{failing}");
    }
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    std::fs::remove_file(sysfs(&fake).dir(dev(253, 0)).unwrap().join("queue/iostats")).unwrap();
    std::fs::remove_dir(sysfs(&fake).dir(dev(253, 0)).unwrap().join("queue")).unwrap();
    assert_eq!(map(&fake, &conf().crypt, &hidden, d0), Err(Why::Map));
}

#[test]
fn the_fence_makes_its_nodes_before_it_attaches() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    let root = map(&fake, &conf().crypt, &hidden, d0).unwrap();
    let from = fake.log().len();
    fence(&fake, root).unwrap();
    let log = since(&fake, from);
    let made = ["b7:0", "b253:1", "b253:2", "b254:1", "c10:236", "c21:0"];
    let mknods: Vec<&str> = log.iter().filter_map(|l| l.strip_prefix("mknod ")).collect();
    let mknods: Vec<&str> = mknods.iter().map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(mknods, made);
    assert_eq!(log.last().unwrap(), "attach sys/fs/cgroup");
}

#[test]
fn a_fence_that_fails_stops() {
    for failing in ["attach", "mknod c21:0", "mknod b7:0"] {
        let fake = Fake::world();
        let hidden = hidden(&fake);
        let d0 = claim(&fake, &hidden).unwrap().d0;
        let root = map(&fake, &conf().crypt, &hidden, d0).unwrap();
        fake.fail(failing);
        assert_eq!(fence(&fake, root), Err(Why::Program), "{failing}");
    }
}

#[test]
fn the_self_test_passes_a_sound_fence_and_never_writes() {
    let fake = Fake::world();
    let (hidden, claim, root) = fenced(&fake);
    let from = fake.log().len();
    self_test(&fake, &hidden, &claim, root).unwrap();
    let log = since(&fake, from);
    for act in &log {
        let probe = ["open ", "mknod ", "kexec", "mount efivarfs ", "fds"];
        assert!(probe.iter().any(|p| act.starts_with(p)), "{act}");
    }
    assert!(log.contains(&"open b254:1".to_string()), "{log:?}");
    assert!(log.contains(&"mknod c244:0 run/nails/n244".to_string()), "{log:?}");
    // The variable store is probed read-only: MS_RDONLY (0x1), MS_NOSUID
    // (0x2), MS_NODEV (0x4) and MS_NOEXEC (0x8).
    let efivars = "mount efivarfs efivarfs run/nails/efivars 0xf ".to_string();
    assert!(log.contains(&efivars), "{log:?}");
}

#[test]
fn each_row_of_the_self_test_fails_alone() {
    type Break = fn(&Fake);
    let cases: [(Break, u8); 16] = [
        (|f| f.leak(dev(253, 16)), 1),
        (|f| f.leak(dev(253, 2)), 1),
        (|f| f.leak(dev(254, 0)), 1),
        (|f| f.fail("open b11:0"), 1),
        (|f| f.leak(dev(10, 236)), 2),
        (|f| f.leak(dev(244, 0)), 2),
        (|f| f.fail("open b254:1"), 3),
        (|f| std::fs::write(sysfs(f).dir(dev(253, 16)).unwrap().join("ro"), "0\n").unwrap(), 4),
        (|f| std::fs::write(sysfs(f).dir(dev(253, 0)).unwrap().join("ro"), "0\n").unwrap(), 4),
        (|f| std::fs::write(sysfs(f).dir(dev(254, 0)).unwrap().join("ro"), "0\n").unwrap(), 4),
        (|f| *f.kexec.lock().unwrap() = libc::EBADF, 5),
        (|f| f.put("/proc/sys/kernel/kexec_load_disabled", "0\n"), 5),
        (|f| f.put("/sys/module/pstore/parameters/backend", "efi_pstore\n"), 7),
        (
            |f| {
                std::fs::write(sysfs(f).dir(dev(253, 0)).unwrap().join("queue/iostats"), "0\n")
                    .unwrap()
            },
            8,
        ),
        (|f| f.fds.lock().unwrap().push((true, dev(253, 0))), 9),
        (|f| f.fds.lock().unwrap().push((false, dev(10, 236))), 9),
    ];
    for (at, (broken, row)) in cases.into_iter().enumerate() {
        let fake = Fake::world();
        let (hidden, claim, root) = fenced(&fake);
        broken(&fake);
        assert_eq!(self_test(&fake, &hidden, &claim, root), Err(Why::Probe(row)), "case {at}");
    }
}

/// A kernel without EFI variables says ENODEV or, where efivarfs is built in,
/// EOPNOTSUPP. A mount that works fails the row, and one that failed for
/// another reason proves nothing.
#[test]
fn only_a_kernel_without_efi_variables_passes_the_efivarfs_row() {
    let judged = |answer: Option<i32>| {
        let fake = Fake::new();
        std::fs::create_dir_all(at(&fake, mounts::NAILS)).unwrap();
        fake.disks();
        fake.put("/proc/devices", crate::tests_fake::registered());
        fake.put("/proc/sys/kernel/kexec_load_disabled", "1\n");
        if let Some(errno) = answer {
            fake.fail_with("mount efivarfs", errno);
        }
        let (hidden, claim, root) = fenced(&fake);
        self_test(&fake, &hidden, &claim, root)
    };
    for errno in [libc::ENODEV, libc::EOPNOTSUPP] {
        assert_eq!(judged(Some(errno)), Ok(()), "{errno}");
    }
    for answer in [None, Some(libc::EPERM), Some(libc::EBUSY), Some(libc::ENOMEM)] {
        assert_eq!(judged(answer), Err(Why::Probe(6)), "{answer:?}");
    }
}

#[test]
fn a_pstore_set_to_none_or_absent_passes_and_any_backend_fails() {
    let fake = Fake::world();
    let (hidden, claim, root) = fenced(&fake);
    fake.put("/sys/module/pstore/parameters/backend", "none\n");
    self_test(&fake, &hidden, &claim, root).unwrap();
    let fake = Fake::world();
    let (hidden, claim, root) = fenced(&fake);
    assert!(!at(&fake, "/sys/module/pstore").exists());
    self_test(&fake, &hidden, &claim, root).unwrap();
    for backend in ["(null)\n", "ramoops\n", "efi_pstore\n", "\n"] {
        let fake = Fake::world();
        let (hidden, claim, root) = fenced(&fake);
        fake.put("/sys/module/pstore/parameters/backend", backend);
        assert_eq!(self_test(&fake, &hidden, &claim, root), Err(Why::Probe(7)), "{backend:?}");
    }
    let fake = Fake::world();
    let (hidden, claim, root) = fenced(&fake);
    std::fs::create_dir_all(at(&fake, "/sys/module/pstore/parameters/backend")).unwrap();
    assert_eq!(self_test(&fake, &hidden, &claim, root), Err(Why::Probe(7)));
}

#[test]
fn a_device_that_came_after_the_fence_counts_as_denied_when_its_node_is() {
    let fake = Fake::world();
    let (hidden, claim, root) = fenced(&fake);
    // A stick plugged in now: the claim did not make it read-only.
    fake.block("pci0/usb1/block/sda", dev(8, 0), 64, true, None);
    assert_eq!(sysfs(&fake).number(dev(8, 0), "ro").unwrap(), 0);
    self_test(&fake, &hidden, &claim, root).unwrap();
    assert!(fake.log().contains(&"mknod b8:0 run/nails/b8:0".to_string()));
    fake.leak(dev(8, 0));
    assert_eq!(self_test(&fake, &hidden, &claim, root), Err(Why::Probe(1)));
}

#[test]
fn a_disk_of_the_claim_that_went_away_is_no_stop_but_the_hidden_one_is() {
    for (name, disk, passes) in [("vdb", dev(253, 16), true), ("vda", dev(253, 0), false)] {
        let fake = Fake::world();
        let (hidden, claim, root) = fenced(&fake);
        assert!(claim.disks.contains(&disk));
        std::fs::remove_file(at(&fake, "/sys/class/block").join(name)).unwrap();
        std::fs::remove_file(at(&fake, "/sys/dev/block").join(disk.to_string())).unwrap();
        let want = if passes { Ok(()) } else { Err(Why::Probe(4)) };
        assert_eq!(self_test(&fake, &hidden, &claim, root), want, "{name}");
    }
}

#[test]
fn only_the_console_may_stay_open() {
    let fake = Fake::world();
    assert!(no_device_fds(&fake));
    fake.fds.lock().unwrap().clear();
    assert!(no_device_fds(&fake));
    fake.fds.lock().unwrap().push((false, dev(4, 1)));
    assert!(!no_device_fds(&fake));
    let fake = Fake::world();
    fake.fail("fds");
    assert!(!no_device_fds(&fake));
}

#[test]
fn a_tpm_list_that_does_not_read_stops_the_fence() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    let root = map(&fake, &conf().crypt, &hidden, d0).unwrap();
    // A TPM whose number cannot be read.
    std::fs::create_dir_all(at(&fake, "/sys/class/tpm/tpm0")).unwrap();
    assert_eq!(fence(&fake, root), Err(Why::Program));
}

#[test]
fn the_tpm_devices_sysfs_lists_reach_the_attached_policy() {
    let fake = Fake::world();
    let hidden = hidden(&fake);
    let d0 = claim(&fake, &hidden).unwrap().d0;
    let root = map(&fake, &conf().crypt, &hidden, d0).unwrap();
    fake.put("/sys/class/tpm/tpm7/dev", "254:7\n");
    fake.put("/sys/class/tpmrm/tpmrm7/dev", "250:65543\n");
    assert_eq!(fence(&fake, root), Ok(()));
    assert!(fake.denies(false, dev(254, 7)), "tpm7 from sysfs is denied");
    assert!(fake.denies(false, dev(250, 65543)), "tpmrm7 from sysfs is denied");
    assert!(!fake.denies(false, dev(254, 8)));
}
