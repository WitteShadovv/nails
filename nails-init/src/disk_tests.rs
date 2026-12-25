// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::mounts::NAILS;
use crate::tests_fake::{Fake, conf, dev, first};

/// A fake with the tests' disks and nails-init's directory.
fn fake() -> Fake {
    let fake = Fake::new();
    std::fs::create_dir_all(at(&fake, NAILS)).unwrap();
    fake.disks();
    fake
}

fn sleeps(fake: &Fake) -> usize {
    fake.log().iter().filter(|line| line.starts_with("sleep ")).count()
}

#[test]
fn the_hidden_disk_is_found_by_its_partition_and_first_bytes() {
    let fake = fake();
    let hidden = find(&fake, &conf()).unwrap();
    assert_eq!(hidden.disk, dev(253, 0));
    assert_eq!(hidden.range.span(), Span { start: 1050624, len: 2097152 });
    let read = format!("read 253:0 {}", 1050624 * 512);
    assert_eq!(fake.log(), ["mknod b253:0 run/nails/b253:0", &read]);
}

#[test]
fn with_the_nvme_driver_loaded_the_hidden_disk_s_controller_is_the_only_one() {
    let mut nvme = conf();
    nvme.modules.push("/lib/modules/nvme.ko".into());
    // Without the NVMe driver, no controller count is read.
    find(&fake(), &conf()).unwrap();
    for (controllers, found) in [(0, false), (1, true), (2, false), (3, false)] {
        let world = fake();
        std::fs::create_dir_all(at(&world, "/sys/class/nvme")).unwrap();
        for number in 0..controllers {
            let link = at(&world, &format!("/sys/class/nvme/nvme{number}"));
            std::os::unix::fs::symlink("/sys/devices/pci0/nvme", link).unwrap();
        }
        let got = find(&world, &nvme);
        assert_eq!(got.is_ok(), found, "{controllers} controllers");
        if !found {
            assert_eq!(got, Err(Why::Storage), "{controllers} controllers");
        }
    }
    // No class directory at all: no controller, a stop.
    assert_eq!(find(&fake(), &nvme), Err(Why::Storage));
}

/// A decoy's NVMe drive with native multipath: the fence covers the disk
/// that shows, and the hidden path behind it has no number to open.
#[test]
fn the_disk_of_a_multipath_nvme_drive_is_a_whole_disk() {
    let fake = fake();
    let head = "virtual/nvme-subsystem/nvme-subsys0/nvme0n1";
    fake.block(head, dev(259, 0), 4194304, true, None);
    let path = at(&fake, "/sys/class/block/nvme0c0n1");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("hidden"), "1\n").unwrap();
    assert!(whole_disks(&sysfs(&fake)).unwrap().contains(&dev(259, 0)));
}

#[test]
fn whole_disks_are_those_with_hardware_and_no_parent() {
    let fake = fake();
    let disks = whole_disks(&sysfs(&fake)).unwrap();
    assert_eq!(disks, [dev(11, 0), dev(253, 0), dev(253, 16)]);
}

#[test]
fn no_disk_of_the_capacity_is_no_disk_after_sixty_seconds() {
    let fake = fake();
    let mut other = conf();
    other.disk.capacity += 1;
    assert_eq!(find(&fake, &other), Err(Why::NoDisk));
    assert_eq!(sleeps(&fake), 599);
    assert!(fake.log().iter().all(|line| !line.starts_with("sleep ") || line == "sleep 100ms"));
}

#[test]
fn a_disk_with_other_first_bytes_stops_after_the_wait_with_its_own_reason() {
    let fake = fake();
    let mut other = conf();
    other.first[4095] ^= 1;
    assert_eq!(find(&fake, &other), Err(Why::Mismatch));
    assert_eq!(sleeps(&fake), 599);
}

#[test]
fn a_disk_of_the_same_size_that_differs_does_not_hide_the_one_that_comes_later() {
    // An internal disk of the volume's capacity, there from the start: with
    // other first bytes in a partition of that number, or with a partition
    // that does not hold the range. The volume's disk, on USB, comes later.
    for partition in [(3143680, (2, 1050624)), (2048, (2, 2048))] {
        let fake = Fake::new();
        std::fs::create_dir_all(at(&fake, NAILS)).unwrap();
        fake.block("pci0/ata1/block/sda", dev(8, 0), 4194304, true, None);
        let (len, place) = partition;
        fake.block("pci0/ata1/block/sda/sda2", dev(8, 2), len, false, Some(place));
        fake.hold(dev(8, 0), 1050624 * 512, vec![0; MATCH]);
        fake.on_sleep(|fake, count| {
            if count == 20 {
                fake.disks();
            }
        });
        assert_eq!(find(&fake, &conf()).unwrap().disk, dev(253, 0), "{partition:?}");
        assert_eq!(sleeps(&fake), 20);
    }
}

#[test]
fn a_disk_that_differed_and_went_away_is_still_the_reason() {
    let fake = fake();
    let mut other = conf();
    other.first[4095] ^= 1;
    fake.on_sleep(|fake, count| {
        if count == 1 {
            std::fs::remove_file(at(fake, "/sys/class/block/vda")).unwrap();
        }
    });
    assert_eq!(find(&fake, &other), Err(Why::Mismatch));
}

#[test]
fn a_disk_that_comes_late_after_fifty_seconds_is_found() {
    let fake = Fake::new();
    std::fs::create_dir_all(at(&fake, NAILS)).unwrap();
    fake.on_sleep(|fake, count| {
        if count == 500 {
            fake.disks();
        }
    });
    assert_eq!(find(&fake, &conf()).unwrap().disk, dev(253, 0));
}

#[test]
fn a_partition_not_shown_yet_is_waited_for() {
    let fake = fake();
    let mut later = conf();
    later.disk.partition = 3;
    fake.on_sleep(|fake, count| {
        if count == 5 {
            fake.block(
                "pci0/virtio1/block/vda/vda3",
                dev(253, 3),
                3143680,
                false,
                Some((3, 1050624)),
            );
        }
    });
    assert_eq!(find(&fake, &later).unwrap().disk, dev(253, 0));
    assert_eq!(sleeps(&fake), 5);
}

#[test]
fn a_disk_that_comes_later_is_found() {
    let fake = Fake::new();
    std::fs::create_dir_all(at(&fake, NAILS)).unwrap();
    fake.on_sleep(|fake, count| {
        if count == 3 {
            fake.disks();
        }
    });
    assert_eq!(find(&fake, &conf()).unwrap().disk, dev(253, 0));
    assert_eq!(sleeps(&fake), 3);
}

/// A second disk like `vda`, at 253:32.
fn clone(fake: &Fake) {
    fake.block("pci0/virtio3/block/vdc", dev(253, 32), 4194304, true, None);
    fake.block("pci0/virtio3/block/vdc/vdc2", dev(253, 34), 3143680, false, Some((2, 1050624)));
    fake.hold(dev(253, 32), 1050624 * 512, first());
}

#[test]
fn two_disks_with_the_range_stop_at_once() {
    let fake = fake();
    clone(&fake);
    assert_eq!(find(&fake, &conf()), Err(Why::TwoDisks));
    assert_eq!(sleeps(&fake), 0);
}

#[test]
fn a_disk_that_cannot_be_read_decides_nothing() {
    let fake = fake();
    clone(&fake);
    fake.fail("read 253:32");
    assert_eq!(find(&fake, &conf()), Err(Why::NoDisk));
}

#[test]
fn another_partition_or_capacity_is_no_match() {
    type Edit = fn(&mut nails_fence::conf::Conf);
    let edits: [(Edit, Why); 3] = [
        (|c| c.disk.partition = 1, Why::Mismatch),
        (|c| c.disk.partition = 3, Why::NoDisk),
        (|c| c.disk.capacity += 1, Why::NoDisk),
    ];
    for (edit, why) in edits {
        let fake = fake();
        let mut other = conf();
        edit(&mut other);
        assert_eq!(find(&fake, &other), Err(why));
        assert!(fake.log().iter().all(|line| !line.starts_with("read ")), "{:?}", fake.log());
    }
}

#[test]
fn a_range_one_sector_outside_its_partition_is_no_match() {
    // vda2 is sectors 1050624 to 4194303.
    for (start, len, inside) in [
        (1050623, 2097152, false),
        (1050624, 3143681, false),
        (1050624, 3143680, true),
        (4194303, 1, true),
        (4194303, 2, false),
    ] {
        let fake = fake();
        fake.hold(dev(253, 0), start * 512, first());
        let mut other = conf();
        other.disk.start = start;
        other.disk.len = len;
        let found = find(&fake, &other);
        assert_eq!(found.is_ok(), inside, "{start} {len}: {found:?}");
    }
}

#[test]
fn a_whole_disk_range_needs_a_disk_without_partitions() {
    let partitioned = fake();
    let mut whole = conf();
    whole.disk =
        nails_fence::conf::Disk { capacity: 4194304, partition: 0, start: 1050624, len: 1024 };
    assert_eq!(find(&partitioned, &whole), Err(Why::Mismatch));

    let bare = fake();
    bare.hold(dev(253, 16), 2048 * 512, first());
    whole.disk =
        nails_fence::conf::Disk { capacity: 2097152, partition: 0, start: 2048, len: 4096 };
    let hidden = find(&bare, &whole).unwrap();
    assert_eq!(hidden.disk, dev(253, 16));
    let log = bare.log();
    assert_eq!(log[..2], ["mknod b253:16 run/nails/b253:16", "rescan 253:16"]);
}

#[test]
fn a_whole_disk_whose_table_appears_at_the_rescan_is_no_match() {
    let fake = fake();
    fake.hold(dev(253, 16), 2048 * 512, first());
    let mut whole = conf();
    whole.disk =
        nails_fence::conf::Disk { capacity: 2097152, partition: 0, start: 2048, len: 4096 };
    // The partition the rescan shows: sysfs holds it from the start here.
    fake.block("pci0/virtio2/block/vdb/vdb1", dev(253, 17), 2048, false, Some((1, 2048)));
    assert_eq!(find(&fake, &whole), Err(Why::Mismatch));
    let fake2 = fake_with_failing_rescan();
    assert_eq!(find(&fake2.0, &fake2.1), Err(Why::NoDisk));
}

/// A whole-disk range on `vdb` whose rescan fails: it decides nothing.
fn fake_with_failing_rescan() -> (Fake, nails_fence::conf::Conf) {
    let fake = fake();
    fake.hold(dev(253, 16), 2048 * 512, first());
    fake.fail_with("rescan 253:16", libc::EBUSY);
    let mut whole = conf();
    whole.disk =
        nails_fence::conf::Disk { capacity: 2097152, partition: 0, start: 2048, len: 4096 };
    (fake, whole)
}

#[test]
fn the_baseline_holds_the_disk_s_and_d0_s_counters() {
    let fake = fake();
    fake.block("virtual/block/dm-0", dev(254, 0), 2097152, false, None);
    baseline(&fake, dev(253, 0), dev(254, 0)).unwrap();
    let stat = "1        0        8        0        0        0        0        0        0        0        0";
    let text = std::fs::read_to_string(at(&fake, BASELINE)).unwrap();
    assert_eq!(text, format!("253:0 {stat}\n254:0 {stat}\n"));
    assert_eq!(baseline(&fake, dev(253, 0), dev(254, 9)), Err(Why::Baseline));
}
