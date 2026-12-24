// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_deadline::within;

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

/// A control node that records the commands it is sent.
struct Recording(std::cell::RefCell<Vec<u8>>);

impl Control for Recording {
    fn ioctl(&self, nr: u8, _buf: &mut nails_fence::sys::DmBuf) -> io::Result<()> {
        self.0.borrow_mut().push(nr);
        Ok(())
    }
}

#[test]
fn a_volume_that_does_not_unmount_refuses_before_any_layer_is_removed() {
    // A directory that is no mount point: the unmount fails, as root or not.
    let dir = tempfile::tempdir().expect("a directory");
    let ctl = Recording(std::cell::RefCell::new(Vec::new()));
    let refused = close(&ctl, dir.path(), &["top".to_string()]).expect_err("refused");
    assert_eq!(refused.id, "close");
    assert!(refused.text.contains("it is still open at"), "{}", refused.text);
    assert!(refused.text.contains("this attempt is noted on it"), "{}", refused.text);
    assert!(ctl.0.borrow().is_empty(), "no layer was removed");
}

/// A layer that stays is told as unlocked, not as open or closed.
#[test]
fn a_layer_that_does_not_close_is_told_as_unlocked() {
    let text = still_unlocked("top", &"busy");
    assert!(text.contains("unmounted but still unlocked"), "{text}");
    assert!(text.contains("layer top: busy"), "{text}");
}

/// A disk of `len` bytes whose every byte is the number of its sector.
fn numbered(len: usize) -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("disk");
    let bytes: Vec<u8> = (0..len).map(|at| (at / 512 % 251) as u8).collect();
    std::fs::write(&path, &bytes).expect("write");
    (dir, path, bytes)
}

#[test]
fn the_first_bytes_are_those_at_the_ranges_start() {
    let (_dir, path, bytes) = numbered(4 * MATCH);
    for start in [0u64, 8, 16] {
        let at = usize::try_from(start).expect("a start") * 512;
        let read = within({
            let path = path.clone();
            move || read_first(&path, start)
        });
        assert_eq!(read.expect("read"), bytes[at..at + MATCH], "{start}");
    }
}

#[test]
fn a_disk_that_ends_inside_the_first_bytes_fails_the_read() {
    // Half of the window lies past the end: the read fails rather than
    // fill the window with what lies before.
    let (_dir, path, _) = numbered(8 * 512 + MATCH / 2);
    let at_the_end = path.clone();
    assert!(within(move || read_first(&at_the_end, 8)).is_err());
    assert!(read_first(&path, u64::MAX).is_err(), "a start past any disk");
}

#[test]
fn a_file_the_kernel_cannot_read_directly_is_not_read_through_its_cache() {
    // procfs has no direct reads, so the open fails; a read through the
    // page cache would open it and run out of bytes instead.
    let error = read_first(Path::new("/proc/self/stat"), 0).expect_err("refused");
    assert_eq!(error.raw_os_error(), Some(libc::EINVAL), "{error}");
}
