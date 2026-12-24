// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

// The trees below stand for the kernel's procfs, sysfs and runtime directory.
// None holds `module/pstore/parameters`, so no test asks the kernel to mount
// or reconfigure pstore, and no test reaches a device or a bpf call.

use super::*;
use crate::mountinfo::parse_mountinfo;
use std::os::unix::fs::MetadataExt;

fn dev(text: &str) -> DevNum {
    DevNum::parse(text).unwrap()
}

/// A [`RealKernel`] over the trees below `root`: `proc`, `sys` and `run`.
fn kernel_in(root: &Path) -> RealKernel {
    let leak = |name: &str| -> &'static str {
        Box::leak(
            root.join(name)
                .to_str()
                .unwrap()
                .to_owned()
                .into_boxed_str(),
        )
    };
    RealKernel {
        proc: leak("proc"),
        sys: leak("sys"),
        run: leak("run"),
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn holders_name_writers_and_deleted_files_on_the_filesystem() {
    let proc = tempfile::tempdir().unwrap();
    let pid = proc.path().join("42");
    std::fs::create_dir_all(pid.join("fd")).unwrap();
    std::fs::create_dir_all(pid.join("fdinfo")).unwrap();
    std::fs::write(pid.join("comm"), "journald\n").unwrap();
    let fd = |n: &str, target: &str, mnt: i32, flags: &str| {
        std::os::unix::fs::symlink(target, pid.join("fd").join(n)).unwrap();
        std::fs::write(
            pid.join("fdinfo").join(n),
            format!("pos:\t0\nflags:\t{flags}\nmnt_id:\t{mnt}\n"),
        )
        .unwrap();
    };
    fd("3", "/var/log/x", 7, "0100002"); // read-write on the filesystem
    fd("4", "/etc/os-release", 7, "0100000"); // read-only on it
    fd("5", "/home/y", 9, "0100001"); // written, another filesystem
    fd("6", "/var/old (deleted)", 7, "0100000"); // deleted, read-only
    std::fs::write(
        pid.join("maps"),
        "7f00-7f01 r-xp 00000000 00:21 12 /usr/lib/libc.so.6 (deleted)\n\
         7f02-7f03 r-xp 00000000 00:21 13 /usr/lib/libc.so.6 (deleted)\n\
         7f04-7f05 rw-s 00000000 00:01 14 /memfd:x (deleted)\n",
    )
    .unwrap();
    let mut held = holders(proc.path(), &[7]);
    held.sort();
    assert_eq!(
        held,
        vec![
            "42 journald: /usr/lib/libc.so.6 (deleted, mapped)",
            "42 journald: /var/log/x",
            "42 journald: /var/old (deleted)",
        ]
    );
}

#[test]
fn holders_name_every_process_that_holds_one_up_to_eight() {
    let proc = tempfile::tempdir().unwrap();
    let holding = |pid: u32| {
        let base = proc.path().join(pid.to_string());
        std::fs::create_dir_all(base.join("fd")).unwrap();
        std::fs::write(base.join("comm"), "worker\n").unwrap();
        std::fs::write(
            base.join("maps"),
            format!("7f00-7f01 r-xp 00000000 00:21 12 /usr/lib/lib{pid}.so (deleted)\n"),
        )
        .unwrap();
    };
    // Two processes: both are named.
    holding(10);
    holding(11);
    let mut held = holders(proc.path(), &[7]);
    held.sort();
    assert_eq!(
        held,
        vec![
            "10 worker: /usr/lib/lib10.so (deleted, mapped)",
            "11 worker: /usr/lib/lib11.so (deleted, mapped)",
        ]
    );
    // Twelve: the reason names eight.
    for pid in 12..22 {
        holding(pid);
    }
    assert_eq!(holders(proc.path(), &[7]).len(), 8);
}

#[test]
fn a_device_number_is_encoded_as_the_kernel_decodes_it() {
    // The kernel's huge_decode_dev (new_decode_dev) of the encoded number
    // gives the device back.
    let decode = |n: u64| ((n & 0xfff00) >> 8, (n & 0xff) | ((n >> 12) & 0xfff00));
    for (major, minor) in [(253, 3), (253, 300), (259, 65_536), (8, 255), (8, 256)] {
        let encoded = dm_encode(DevNum { major, minor });
        assert_eq!(
            decode(encoded),
            (u64::from(major), u64::from(minor)),
            "{major}:{minor}"
        );
    }
    assert_eq!(dm_encode(dev("253:3")), 0xfd03);
    assert_eq!(dm_encode(dev("253:300")), 0x10_fd2c);
}

#[test]
fn the_table_request_names_the_device_and_asks_for_its_table() {
    let buf = dm_status_request(dev("253:300"), 16 * 1024);
    let u32_at = |at: usize| u32::from_ne_bytes(buf[at..at + 4].try_into().unwrap());
    assert_eq!(buf.len(), 16 * 1024);
    // struct dm_ioctl: version[0], data_size, data_start, flags, dev.
    assert_eq!(u32_at(0), 4, "the interface version");
    assert_eq!(u32_at(12), 16 * 1024, "the buffer's size");
    assert_eq!(u32_at(16), DM_IOCTL_SIZE as u32, "where the reply starts");
    assert_eq!(u32_at(28), 1 << 4, "DM_STATUS_TABLE_FLAG: the table");
    assert_eq!(
        u64::from_ne_bytes(buf[40..48].try_into().unwrap()),
        dm_encode(dev("253:300"))
    );
    // Nothing else of the header is set: no name, no uuid, no other flag.
    assert!(buf[48..DM_IOCTL_SIZE].iter().all(|&b| b == 0));
}

#[test]
fn a_reply_that_does_not_fit_is_asked_again_larger_and_a_table_cut_short_is_an_error() {
    // DM_BUFFER_FULL_FLAG, include/uapi/linux/dm-ioctl.h.
    let full = 1 << 8;
    assert_eq!(dm_next_size(16 * 1024, 0).unwrap(), None);
    assert_eq!(
        dm_next_size(16 * 1024, 1 << 4).unwrap(),
        None,
        "the table flag"
    );
    assert_eq!(dm_next_size(16 * 1024, full).unwrap(), Some(64 * 1024));
    assert_eq!(
        dm_next_size(4 * 1024 * 1024, full).unwrap(),
        Some(16 * 1024 * 1024)
    );
    let error = dm_next_size(16 * 1024 * 1024, full).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    // The sizes asked for, from the first: 16 KiB up to 16 MiB, then the end.
    let mut size = DM_FIRST_BUFFER;
    let mut asked = vec![size];
    for _ in 0..10 {
        match dm_next_size(size, full) {
            Ok(Some(next)) => size = next,
            _ => break,
        }
        asked.push(size);
    }
    assert_eq!(
        asked,
        [
            16 * 1024,
            64 * 1024,
            256 * 1024,
            1024 * 1024,
            4 * 1024 * 1024,
            16 * 1024 * 1024
        ]
    );
}

#[test]
fn the_swap_areas_are_read_from_the_kernel_s_list() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = kernel_in(dir.path());
    let file = dir.path().join("swap file");
    std::fs::write(&file, "").unwrap();
    let on = DevNum::from_raw(std::fs::metadata(&file).unwrap().dev()).text();
    write(
        &dir.path().join("proc/swaps"),
        &format!(
            "Filename\tType\tSize\tUsed\tPriority\n\
             {}\tfile\t1024\t0\t-2\n\
             /nonexistent/swap\tpartition\t1024\t0\t-3\n",
            file.display().to_string().replace(' ', "\\040")
        ),
    );
    // A file by the filesystem it is on; a name that is gone is skipped.
    assert_eq!(kernel.swaps(), vec![Swap::File(on)]);
}

#[test]
fn a_superblock_reads_read_only_by_the_mount_table() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = kernel_in(dir.path());
    write(
        &dir.path().join("proc/self/mountinfo"),
        "1 0 8:1 / / rw,relatime - ext4 /dev/sda1 ro\n\
         2 1 8:2 / /srv ro,relatime - ext4 /dev/sda2 rw\n",
    );
    let sb = |sb_dev: &str| Superblock {
        sb_dev: sb_dev.into(),
        fstype: "ext4".into(),
        device: None,
        read_write: true,
    };
    // The superblock's own options count, not the mount's.
    assert_eq!(kernel.superblock_read_only(&sb("8:1")), Some(true));
    assert_eq!(kernel.superblock_read_only(&sb("8:2")), Some(false));
    assert_eq!(kernel.superblock_read_only(&sb("8:3")), None, "no mount");
}

#[test]
fn a_device_reads_read_only_by_its_flag_in_sysfs() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = kernel_in(dir.path());
    write(&dir.path().join("sys/dev/block/8:0/ro"), "1\n");
    write(&dir.path().join("sys/dev/block/8:16/ro"), "0\n");
    let device = |text: &str| Device {
        dev: dev(text),
        node: PathBuf::from("/nonexistent"),
    };
    assert!(kernel.device_read_only(&device("8:0")));
    assert!(!kernel.device_read_only(&device("8:16")));
}

#[test]
fn discard_is_read_from_and_turned_off_in_the_queue_file() {
    let dir = tempfile::tempdir().unwrap();
    let queue = dir.path().join("discard_max_bytes");
    std::fs::write(&queue, "2147450880\n").unwrap();
    assert_eq!(KERNEL.discard_max(&queue).unwrap(), 2_147_450_880);
    KERNEL.discard_off(&queue).unwrap();
    assert_eq!(std::fs::read_to_string(&queue).unwrap(), "0\n");
    assert_eq!(KERNEL.discard_max(&queue).unwrap(), 0);
    std::fs::write(&queue, "unlimited\n").unwrap();
    assert!(KERNEL.discard_max(&queue).is_err());
    assert!(KERNEL.discard_max(&dir.path().join("nonexistent")).is_err());
}

#[test]
fn the_crash_store_is_read_from_and_muted_in_sysfs_with_the_modprobe_drop_in() {
    let dir = tempfile::tempdir().unwrap();
    let kernel = kernel_in(dir.path());
    let switch = dir
        .path()
        .join("sys/module/efi_pstore/parameters/pstore_disable");
    write(&switch, "N\n");
    write(
        &dir.path()
            .join("sys/module/ramoops/parameters/console_size"),
        "0\n",
    );
    let dropin = dir.path().join("run/modprobe.d/50-overlay-runtime.conf");
    // Reading changes nothing.
    let read = kernel.crash_store().unwrap();
    assert_eq!(read.efi_disable.as_deref(), Some("N\n"));
    assert_eq!(read.console_size.as_deref(), Some("0\n"));
    assert!(!dropin.exists());
    // The mute switches the EFI backend off and leaves the drop-in for a
    // module loaded later.
    let muted = kernel.mute_crash_store().unwrap();
    assert_eq!(muted.efi_disable.as_deref(), Some("Y"));
    assert_eq!(std::fs::read_to_string(&switch).unwrap(), "Y");
    assert_eq!(
        std::fs::read_to_string(&dropin).unwrap(),
        "options pstore kmsg_bytes=0\noptions efi_pstore pstore_disable=Y\n\
         options ipmi_msghandler panic_op=none\n"
    );
}

#[test]
fn a_superblock_is_reconfigured_through_a_mount_a_lookup_reaches() {
    let mounts = crate::mountinfo::read_mountinfo().unwrap();
    let root = crate::mountinfo::top_mount_at(&mounts, Path::new("/")).unwrap();
    let sb = Superblock {
        sb_dev: root.dev.clone(),
        fstype: root.fstype.clone(),
        device: None,
        read_write: true,
    };
    let found = visible_mount(&mounts, &sb).unwrap();
    assert_eq!(found.dev, root.dev);
    assert!(nextroot::reaches(&found.mount_point, found.mount_id));
    // A mount of another superblock at the same place is not it, nor is one
    // of the same superblock that a lookup of its point does not reach
    // (another mount covers it, or it is in another namespace).
    let other = parse_mountinfo(&format!(
        "{} 0 9:99 / / rw - ext4 /dev/x rw\n",
        root.mount_id
    ));
    assert!(visible_mount(&other, &sb).is_none());
    let covered = parse_mountinfo(&format!(
        "{} 0 {} / / rw - ext4 /dev/x rw\n",
        i32::MAX,
        root.dev
    ));
    assert!(visible_mount(&covered, &sb).is_none());
}

#[test]
fn a_device_whose_recorded_node_is_gone_is_reached_by_its_number() {
    let device = Device {
        dev: dev("8:16"),
        node: PathBuf::from("/nonexistent/sdb"),
    };
    assert_eq!(node_now(&device), PathBuf::from("/dev/block/8:16"));
}

#[test]
fn the_cgroup2_root_is_the_unified_mount_or_the_hybrid_one() {
    let unified = parse_mountinfo(
        "30 25 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
         31 25 0:28 / /run/other rw - cgroup2 cgroup2 rw\n",
    );
    assert_eq!(
        cgroup_root_of(&unified).unwrap(),
        PathBuf::from("/sys/fs/cgroup")
    );
    let hybrid = parse_mountinfo(
        "30 25 0:27 / /sys/fs/cgroup rw - tmpfs tmpfs rw\n\
         31 30 0:28 / /sys/fs/cgroup/unified rw - cgroup2 cgroup2 rw\n\
         32 30 0:29 / /sys/fs/cgroup/systemd rw - cgroup cgroup rw,name=systemd\n",
    );
    assert_eq!(
        cgroup_root_of(&hybrid).unwrap(),
        PathBuf::from("/sys/fs/cgroup/unified")
    );
    // A container's view, whose root is a cgroup below the hierarchy's, is
    // not the root; nor is a cgroup v1 hierarchy.
    let below =
        parse_mountinfo("30 25 0:27 /machine.slice /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n");
    assert_eq!(
        cgroup_root_of(&below).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let v1 = parse_mountinfo("32 30 0:29 / /sys/fs/cgroup/systemd rw - cgroup cgroup rw\n");
    assert!(cgroup_root_of(&v1).is_err());
}

#[test]
fn the_flags_of_the_table_request_are_the_kernel_s() {
    // include/uapi/linux/dm-ioctl.h.
    assert_eq!(DM_STATUS_TABLE_FLAG, 16);
    assert_eq!(DM_BUFFER_FULL_FLAG, 256);
}
