// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_window_is_aligned_inside_any_buffer() {
    let mut buf = vec![0u8; 3 * MATCH];
    for offset in [0, 1, 7, 511, 4095] {
        let window = aligned(&mut buf[offset..offset + 2 * MATCH]).expect("a window");
        assert_eq!(window.len(), MATCH);
        assert_eq!(window.as_ptr() as usize % MATCH, 0);
    }
    assert!(aligned(&mut [0u8; 100]).is_none());
}

fn disk(block: &str) -> (tempfile::TempDir, Sysfs, DevNum) {
    let dir = tempfile::tempdir().expect("a directory");
    let at = dir.path().join("devices/pci0/vda");
    std::fs::create_dir_all(at.join("queue")).expect("mkdir");
    std::fs::write(at.join("dev"), "253:0\n").expect("write");
    std::fs::write(at.join("queue/logical_block_size"), block).expect("write");
    std::fs::create_dir_all(dir.path().join("dev/block")).expect("mkdir");
    std::os::unix::fs::symlink(&at, dir.path().join("dev/block/253:0")).expect("symlink");
    let sys = Sysfs { root: dir.path().to_path_buf() };
    (dir, sys, DevNum { major: 253, minor: 0 })
}

#[test]
fn a_range_start_must_suit_the_disks_blocks() {
    let (_dir, sys, dev) = disk("512\n");
    assert!(check_alignment(&sys, dev, 22_081).is_ok());
    let (_dir, sys, dev) = disk("4096\n");
    assert!(check_alignment(&sys, dev, 22_080).is_ok());
    assert_eq!(check_alignment(&sys, dev, 22_081).expect_err("refused").id, "close-align");
    for block in ["8192\n", "256\n", "0\n", "x\n"] {
        let (_dir, sys, dev) = disk(block);
        assert_eq!(check_alignment(&sys, dev, 0).expect_err(block).id, "close-align");
    }
}
