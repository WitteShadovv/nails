// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_sys::mountinfo::parse_mountinfo;

const TABLE: &str = "\
22 1 254:0 / / rw,relatime - ext4 /dev/mapper/root rw
30 22 254:1 / /mnt/data rw,relatime - ext4 /dev/mapper/data rw
31 30 0:40 / /mnt/data/run rw - tmpfs tmpfs rw
32 22 254:0 /home /srv/home rw - ext4 /dev/mapper/root rw
";

fn dev(text: &str) -> DevNum {
    DevNum::parse(text).expect("a device number")
}

#[test]
fn the_volume_is_the_deepest_mount_above_the_program() {
    let entries = parse_mountinfo(TABLE);
    let file = Path::new("/mnt/data/usr/local/sbin/x");
    let volume = find(&entries, file, dev("254:1")).expect("the volume");
    assert_eq!(volume, Volume { root: PathBuf::from("/mnt/data"), dev: dev("254:1") });
}

#[test]
fn a_program_on_the_system_root_a_bind_mount_or_another_device_is_refused() {
    let entries = parse_mountinfo(TABLE);
    let refused = |file: &str, number: &str| {
        find(&entries, Path::new(file), dev(number)).expect_err("refused").id
    };
    assert_eq!(refused("/usr/local/sbin/x", "254:0"), "volume-mount");
    assert_eq!(refused("/srv/home/x", "254:0"), "volume-mount");
    assert_eq!(refused("/mnt/data/x", "254:7"), "volume-mount");
    assert_eq!(refused("/mnt/data/run/x", "254:1"), "volume-mount");
    assert_eq!(find(&[], Path::new("/x"), dev("1:1")).expect_err("no mount").id, "volume-mount");
}

#[test]
fn settings_are_empty_without_a_file_and_read_with_one() {
    let dir = tempfile::tempdir().expect("a directory");
    let root = nails_enter::kernel::open_root(dir.path()).expect("the root");
    assert_eq!(settings(rustix::fd::AsFd::as_fd(&root)).expect("no file"), "");
    std::fs::create_dir_all(dir.path().join("etc/nails")).expect("the folder");
    std::fs::write(dir.path().join(SETTINGS), "accept-drive-log S1\n").expect("the file");
    let text = settings(rustix::fd::AsFd::as_fd(&root)).expect("the file");
    assert_eq!(text, "accept-drive-log S1\n");
}

#[test]
fn the_init_program_is_read_from_beside_the_program() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("nails-init"), b"init").expect("the init");
    assert_eq!(init_beside(&dir.path().join("prog")).expect("read"), b"init");
    let missing = init_beside(&dir.path().join("sub/prog")).expect_err("none");
    assert_eq!(missing.id, "init-missing");
}

#[test]
fn the_init_program_beside_is_no_link_no_fifo_and_no_directory() {
    let dir = tempfile::tempdir().expect("a directory");
    let elsewhere = dir.path().join("decoy-file");
    std::fs::write(&elsewhere, b"decoy").expect("the file");
    for (sub, make) in [
        (
            "link",
            (|p: &std::path::Path, e: &std::path::Path| {
                std::os::unix::fs::symlink(e, p).expect("a link")
            }) as fn(&std::path::Path, &std::path::Path),
        ),
        ("fifo", |p, _| {
            let mode = rustix::fs::Mode::from_raw_mode(0o600);
            let fifo = rustix::fs::FileType::Fifo;
            rustix::fs::mknodat(rustix::fs::CWD, p, fifo, mode, 0).expect("a FIFO");
        }),
        ("dir", |p, _| std::fs::create_dir(p).expect("a directory")),
    ] {
        let place = dir.path().join(sub);
        std::fs::create_dir(&place).expect("a folder");
        make(&place.join("nails-init"), &elsewhere);
        // A FIFO would block here; the test ends instead.
        let refused = init_beside(&place.join("prog")).expect_err(sub);
        assert_eq!(refused.id, "init-missing", "{sub}");
    }
}

#[test]
fn settings_that_do_not_open_refuse() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("etc/nails")).expect("the folder");
    // A link to itself never opens: no answer, rather than no settings.
    std::os::unix::fs::symlink("kexec.conf", dir.path().join(SETTINGS)).expect("a link");
    let root = nails_enter::kernel::open_root(dir.path()).expect("the root");
    let refused = settings(rustix::fd::AsFd::as_fd(&root)).expect_err("refused");
    assert_eq!(refused.id, "settings-unreadable");
}

#[test]
fn settings_that_are_a_fifo_refuse_without_waiting() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("etc/nails")).expect("the folder");
    let (at, mode) = (dir.path().join(SETTINGS), rustix::fs::Mode::from_raw_mode(0o600));
    rustix::fs::mknodat(rustix::fs::CWD, &at, rustix::fs::FileType::Fifo, mode, 0).expect("a FIFO");
    let root = nails_enter::kernel::open_root(dir.path()).expect("the root");
    // An open that blocks would hang the test: it is waited for elsewhere.
    let (done, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        done.send(settings(rustix::fd::AsFd::as_fd(&root)).map_err(|refusal| refusal.id))
    });
    let answer = answer.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(answer, Ok(Err("settings-unreadable")));
}

#[test]
fn a_volume_at_a_place_of_the_systems_own_is_not_set_up() {
    for place in ["/home", "/home/alice", "/opt", "/usr/local", "/srv", "/var/lib", "/boot/efi"] {
        let refusal = own_place(Path::new(place)).expect_err(place);
        assert_eq!(refusal.id, "volume-mount");
        assert!(refusal.text.contains("such as /run/data"), "{}", refusal.text);
    }
    for place in ["/run/data", "/mnt", "/media/alice/data", "/run/media/alice/data", "/data"] {
        assert!(own_place(Path::new(place)).is_ok(), "{place}");
    }
    assert!(own_place(Path::new("/home/alice/data")).is_ok(), "a folder made for it");
}

/// Real mounts in a user and mount namespace (the kernel lane).
mod kernel_tests {
    use super::*;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    #[test]
    fn a_volume_mounted_read_only_is_not_set_up() {
        let _ = Rerun::new(nails_core::test_path!(a_volume_mounted_read_only_is_not_set_up))
            .in_user_mount_ns()
            .run(|| {
                let volume = ScratchTmpfs::new("");
                writable(volume.path()).expect("writable");
                let flags = nix::mount::MsFlags::MS_REMOUNT | nix::mount::MsFlags::MS_RDONLY;
                nix::mount::mount(None::<&str>, volume.path(), None::<&str>, flags, None::<&str>)
                    .expect("remount the volume read-only");
                let refused = writable(volume.path()).expect_err("read-only");
                assert_eq!(refused.id, "init-write");
                assert!(refused.text.contains("remount,rw"), "{refused}");
            });
    }
}
