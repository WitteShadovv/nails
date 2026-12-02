// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{Fake, dev};

/// A RAM disk after its steps: the specials' directories, `/init`, the
/// modules and nails-init's node of the root.
fn world() -> Fake {
    let fake = Fake::world();
    fake.put("/init", b"\x7fELF nails-init");
    fake.put("/lib/modules/dm-mod.ko", b"\x7fELF");
    for dir in ["/proc", "/dev", "/sysroot"] {
        std::fs::create_dir_all(at(&fake, dir)).unwrap();
    }
    fake
}

#[test]
fn the_root_mounts_as_ext4_without_discard_on_an_empty_sysroot() {
    let fake = Fake::world();
    mount_root(&fake, dev(254, 1)).unwrap();
    let mount = "mount ext4 run/nails/b254:1 sysroot 0x0 nodiscard";
    assert_eq!(fake.log(), ["mknod b254:1 run/nails/b254:1", mount]);
    assert_eq!(mount_root(&fake, dev(254, 1)), Err(Why::Root), "sysroot is no longer empty");
    let fake = Fake::world();
    fake.fail("mount ext4");
    assert_eq!(mount_root(&fake, dev(254, 1)), Err(Why::Root));
}

#[test]
fn the_switch_deletes_the_ram_disk_moves_the_specials_and_executes_init() {
    let fake = world();
    let init = "/nix/var/nix/profiles/system/init";
    assert_eq!(switch(&fake, init), Why::Switch, "the fake cannot execute");
    let log = fake.log();
    // The descriptors are read from /proc before /proc moves.
    let moves = ["fds", "move dev sysroot/dev", "move proc sysroot/proc", "move sys sysroot/sys"];
    let tail = [&moves[..], &["move run sysroot/run", "say nails-init: switch_root"]].concat();
    assert_eq!(log[..log.len() - 1], tail);
    assert_eq!(log.last().unwrap(), &format!("switch_root sysroot {init}"));
    let mut left: Vec<String> = std::fs::read_dir(fake.root())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(left, ["dev", "proc", "run", "sys", "sysroot"]);
    assert!(at(&fake, "/run/nails").is_dir(), "the mounts keep what they hold");
}

#[test]
fn a_device_left_open_or_a_failed_move_stops_the_switch() {
    let fake = world();
    fake.fds.lock().unwrap().push((false, dev(10, 236)));
    assert_eq!(switch(&fake, "/sbin/init"), Why::Probe(9));
    assert!(!fake.log().iter().any(|act| act.starts_with("switch_root")));
    assert!(!fake.log().iter().any(|act| act.starts_with("move ")));
    let fake = world();
    fake.fail("move sys");
    assert_eq!(switch(&fake, "/sbin/init"), Why::Switch);
    assert!(!fake.log().iter().any(|act| act.starts_with("say ")));
}
