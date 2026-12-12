// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! libmount's `utab` lines across a switch, against given mount tables.

use super::*;
use crate::mountinfo::parse_mountinfo;

const NEXTROOT: &str = "/run/nextroot";

/// At an entry: the decoy's root at 62 and the next root's tree, with its
/// overlay, the hidden volume (on a reused ID, 71) and a bind with a space in
/// its source.
fn entry_table() -> Vec<MountEntry> {
    parse_mountinfo(
        "62 1 253:0 / / rw - ext4 /dev/vda rw\n\
         40 62 0:40 / /run/nextroot rw - overlay overlay rw\n\
         71 40 254:0 / /run/nextroot/mnt/data rw - ext4 /dev/mapper/data rw\n\
         90 40 0:41 /sub /run/nextroot/srv rw - ext4 /dev/my\\040disk rw\n",
    )
}

fn kept(utab: &str) -> String {
    let kept = surviving_lines(utab.as_bytes(), &entry_table(), Path::new(NEXTROOT));
    String::from_utf8(kept).unwrap()
}

#[test]
fn a_line_is_read_the_way_libmount_reads_it() {
    let line = Line::parse(
        b"ID=85 UNIQID=7 SRC=/dev/my\\040disk TARGET=/srv ROOT=/sub OPTS=X-a SRC=/dev/other",
    )
    .unwrap();
    assert_eq!(line.id, 85);
    assert_eq!(line.id_at, 3..5);
    assert_eq!(line.source.as_deref(), Some(Path::new("/dev/my disk")));
    assert_eq!(line.target.as_deref(), Some(Path::new("/srv")));
    assert_eq!(line.root.as_deref(), Some(Path::new("/sub")));
    // UNIQID is not the ID, and a field libmount does not know is skipped.
    let line = Line::parse(b"UNIQID=9 FOO=ID=3 TARGET=/x").unwrap();
    assert_eq!(line.id, 0);
    assert_eq!(line.target.as_deref(), Some(Path::new("/x")));
    // libmount skips a line whose number runs into the next field (it
    // writes UNIQID without a space after it) or is no number at all.
    assert!(Line::parse(b"ID=40 UNIQID=7SRC=overlay TARGET=/ ROOT=/").is_none());
    assert!(Line::parse(b"ID=x SRC=overlay TARGET=/ ROOT=/").is_none());
    assert!(Line::parse(b"ID= SRC=overlay TARGET=/ ROOT=/").is_none());
    assert!(Line::parse(b"ID=99999999999999999999 TARGET=/").is_none());
    // An empty number at the end of the line is no number: libmount reads the
    // line without an ID and joins it by its path.
    for bare in [
        &b"TARGET=/x ID="[..],
        b"TARGET=/x UNIQID=",
        b"TARGET=/x ID=\r",
    ] {
        let line = Line::parse(bare).unwrap();
        assert_eq!(
            (line.id, line.target.as_deref()),
            (0, Some(Path::new("/x")))
        );
    }
    // Blanks before the first field and a carriage return at the end do not
    // count; blank lines and comments are skipped.
    let line = Line::parse(b" \tID=7 TARGET=/x\r").unwrap();
    assert_eq!((line.id, line.id_at), (7, 5..6));
    for skipped in [&b""[..], b"  \t", b"# ID=7 TARGET=/x", b" #ID=7"] {
        assert!(Line::parse(skipped).is_none());
    }
}

/// libmount reads no empty value: unmangle() returns no string for one,
/// which mnt_parse_utab_line takes for a failed allocation, and the line is
/// skipped. Found by the `utab` fuzz target, which compares the reading with
/// libmount's: such a line kept its ID and so named a mount.
#[test]
fn a_line_with_an_empty_value_is_skipped() {
    for line in [
        &b"ID=62 SRC=/dev/vda TARGET="[..],
        b"ID=40 SRC= TARGET=/ ROOT=/ OPTS=x-initrd.mount",
        b"ID=40 SRC=overlay TARGET=/ ROOT=\tOPTS=x-initrd.mount",
        b"TARGET=/x OPTS= ATTRS=y",
        b"TARGET=/x BINDSRC= ",
    ] {
        assert!(Line::parse(line).is_none(), "{line:?}");
    }
    // An empty value of a field libmount does not know is skipped with it.
    let line = Line::parse(b"FOO= ID=40 TARGET=/x").unwrap();
    assert_eq!(
        (line.id, line.target.as_deref()),
        (40, Some(Path::new("/x")))
    );
    // Even next to a mount with an empty source, the line names no mount.
    let mounts = parse_mountinfo("40 1 0:40 / /run/nextroot rw - tmpfs  rw\n");
    let line = b"ID=40 SRC= TARGET=/ ROOT=/ OPTS=x-initrd.mount\n";
    assert!(surviving_lines(line, &mounts, Path::new(NEXTROOT)).is_empty());
    assert!(initrd_mounts(line, &mounts).is_empty());
}

#[test]
fn a_line_with_an_empty_id_is_matched_by_its_path() {
    let line = "SRC=overlay TARGET=/ ROOT=/ OPTS=X-kept ID=\n";
    assert_eq!(kept(line), line);
    assert_eq!(
        kept("SRC=wrappers TARGET=/run/wrappers ROOT=/ OPTS=X ID=\n"),
        ""
    );
}

#[test]
fn a_line_for_a_mount_the_next_root_keeps_survives() {
    let line = "ID=40 SRC=overlay TARGET=/sysroot ROOT=/ OPTS=x-initrd.mount\n";
    assert_eq!(kept(line), line);
    let escaped = "ID=90 SRC=/dev/my\\040disk TARGET=/srv ROOT=/sub OPTS=X-mine\n";
    assert_eq!(kept(escaped), escaped);
}

#[test]
fn a_line_for_a_mount_the_switch_leaves_behind_is_dropped() {
    // The decoy's root is still mounted at the transition, but PID 1
    // detaches it with the switch, and its ID goes to the next mount.
    assert_eq!(
        kept("ID=62 SRC=/dev/vda TARGET=/sysroot ROOT=/ OPTS=x-initrd.mount\n"),
        ""
    );
}

#[test]
fn a_line_whose_id_now_names_another_mount_is_dropped() {
    // ID 71 was the decoy's /nix/.ro-store; the hidden volume has it now.
    assert_eq!(
        kept("ID=71 SRC=nix-store TARGET=/sysroot/nix/.ro-store ROOT=/ OPTS=x-initrd.mount\n"),
        ""
    );
    assert_eq!(
        kept("ID=90 SRC=/dev/my\\040disk TARGET=/srv ROOT=/other OPTS=X-mine\n"),
        ""
    );
}

#[test]
fn a_line_without_an_id_survives_only_with_its_mount_in_the_next_root() {
    // libmount joins a line without an ID to the mount at its target with its
    // source and root, one mounted later too: carried without its mount, the
    // line would mark the next userspace's /run/wrappers an initrd mount while
    // systemd mounts it, which drops local-fs.target's order on it.
    for gone in [
        "SRC=wrappers TARGET=/run/wrappers ROOT=/ OPTS=x-initrd.mount\n",
        // The next root is the overlay, not the decoy's device.
        "SRC=/dev/vda TARGET=/ OPTS=x-initrd.mount\n",
        "SRC=/dev/my\\040disk TARGET=/srv ROOT=/ OPTS=X-mine\n",
        "SRC=/dev/other TARGET=/srv ROOT=/sub OPTS=X-mine\n",
        "SRC=/dev/my\\040disk ROOT=/sub OPTS=X-mine\n",
    ] {
        assert_eq!(kept(gone), "", "{gone}");
    }
    let utab = "SRC=/dev/my\\040disk TARGET=/srv ROOT=/sub OPTS=X-mine\n\
                SRC=overlay TARGET=/ ROOT=/ OPTS=X-kept\n\
                SRC=overlay TARGET=/ OPTS=X-no-root\n";
    assert_eq!(kept(utab), utab);
}

#[test]
fn malformed_lines_go() {
    let utab = "ID=x SRC=/dev/vda TARGET=/ ROOT=/ OPTS=x-initrd.mount\n\
                \n\
                ID=40 UNIQID=3SRC=overlay TARGET=/ ROOT=/ OPTS=x-initrd.mount\n\
                ID=40 SRC=overlay TARGET=/ ROOT=/ OPTS=x-initrd.mount";
    assert_eq!(
        kept(utab),
        "ID=40 SRC=overlay TARGET=/ ROOT=/ OPTS=x-initrd.mount\n"
    );
}

#[test]
fn a_line_that_is_not_utf8_is_copied_unchanged_or_dropped() {
    let nextroot = Path::new(NEXTROOT);
    let line = b"ID=40 SRC=overlay TARGET=/\xff ROOT=/ OPTS=X-mine\n";
    assert_eq!(surviving_lines(line, &entry_table(), nextroot), line);
    let other = b"ID=40 SRC=over\xfflay TARGET=/ ROOT=/ OPTS=X-mine\n";
    assert!(surviving_lines(other, &entry_table(), nextroot).is_empty());
    let pathless = b"SRC=/dev/disk\xff TARGET=/x OPTS=X-mine\n";
    assert!(surviving_lines(pathless, &entry_table(), nextroot).is_empty());
}

/// The decoy's mount table when the copy was taken, at the entry.
const DECOY_AT_ENTRY: &str = "\
62 1 253:0 / / rw - ext4 /dev/vda rw
65 62 0:30 / /nix/.ro-store ro - 9p nix-store rw
68 62 0:31 / /nix/.rw-store rw - tmpfs tmpfs rw
85 62 0:32 / /nix/store ro - overlay overlay rw
90 62 0:41 /sub /srv rw - ext4 /dev/my\\040disk rw
";

/// The decoy's copy: the initrd's lines (with the initrd's targets), a line
/// of the decoy's own, and two without an ID.
const SAVED: &str = "\
ID=62 SRC=/dev/vda TARGET=/sysroot ROOT=/ OPTS=x-initrd.mount
ID=65 SRC=nix-store TARGET=/sysroot/nix/.ro-store ROOT=/ OPTS=x-initrd.mount
ID=68 SRC=tmpfs TARGET=/sysroot/nix/.rw-store ROOT=/ OPTS=x-initrd.mount
ID=85 SRC=overlay TARGET=/sysroot/nix/store ROOT=/ OPTS=x-initrd.mount
ID=90 SRC=/dev/my\\040disk TARGET=/srv ROOT=/sub OPTS=X-mine
SRC=overlay TARGET=/nix/store ROOT=/ OPTS=x-initrd.mount
SRC=/dev/vda TARGET=/ OPTS=x-initrd.mount
";

#[test]
fn the_mounts_utab_marks_as_an_initrd_s_are_found_as_libmount_joins_them() {
    let mounts = parse_mountinfo(DECOY_AT_ENTRY);
    // By ID, and the line without one by its target, source and root; the
    // line without a root joins no mount, and X-mine is no initrd mount.
    assert_eq!(
        initrd_mounts(SAVED.as_bytes(), &mounts),
        [62, 65, 68, 85, 85]
    );
    // A line whose ID names a mount of another source, and options that only
    // start like the initrd's, mark nothing.
    let other = "ID=90 SRC=tmpfs TARGET=/srv ROOT=/ OPTS=x-initrd.mount\n\
                 ID=65 SRC=nix-store TARGET=/nix/.ro-store ROOT=/ OPTS=x-initrd.mounted\n";
    assert!(initrd_mounts(other.as_bytes(), &mounts).is_empty());
}

#[test]
fn the_mounts_utab_names_are_recorded_with_it() {
    let mountinfo = format!("{DECOY_AT_ENTRY}99 62 0:60 / /tmp rw - tmpfs tmpfs rw\n");
    let named = named_mounts(SAVED.as_bytes(), mountinfo.as_bytes());
    assert_eq!(named, DECOY_AT_ENTRY.as_bytes());
    assert!(named_mounts(b"SRC=overlay TARGET=/ ROOT=/\n", mountinfo.as_bytes()).is_empty());
}

/// A mount at a folder whose name is not valid UTF-8: its line is recorded
/// byte for byte, and a utab line that names its path joins it only with
/// that exact byte.
#[test]
fn a_mount_whose_path_is_not_utf8_is_recorded_and_joined_byte_for_byte() {
    let mountinfo =
        b"70 1 0:60 / /srv/a\xff rw - tmpfs tmpfs rw\n71 1 0:61 / /srv/a\xfe rw - tmpfs tmpfs rw\n";
    let utab = b"ID=70 SRC=tmpfs TARGET=/srv/a\xff ROOT=/ OPTS=x-initrd.mount\n";
    assert_eq!(
        named_mounts(utab, mountinfo),
        b"70 1 0:60 / /srv/a\xff rw - tmpfs tmpfs rw\n"
    );
    let mounts = parse_mountinfo(mountinfo);
    assert_eq!(initrd_mounts(utab, &mounts), [70]);
    let by_path = b"SRC=tmpfs TARGET=/srv/a\xfe ROOT=/ OPTS=x-initrd.mount\n";
    assert_eq!(initrd_mounts(by_path, &mounts), [71]);
    let neither = b"SRC=tmpfs TARGET=/srv/a\xfd ROOT=/ OPTS=x-initrd.mount\n";
    assert!(initrd_mounts(neither, &mounts).is_empty());
}

/// A `/run` with libmount's `utab`.
fn run_with_utab(text: &str) -> tempfile::TempDir {
    let run = tempfile::tempdir().unwrap();
    std::fs::create_dir(run.path().join("mount")).unwrap();
    std::fs::write(run.path().join(UTAB), text).unwrap();
    run
}

#[test]
fn utab_is_rewritten_the_way_libmount_writes_it() {
    let run = run_with_utab("ID=1 decoy\nID=99 hidden\n");
    let path = run.path().join(UTAB);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = std::fs::metadata(&path).unwrap().ino();
    // What a transition killed halfway left, under this process's ID.
    std::fs::write(path.with_extension(std::process::id().to_string()), "x").unwrap();
    let written = update(run.path(), |text| {
        assert_eq!(text, b"ID=1 decoy\nID=99 hidden\n");
        b"ID=1 decoy\n".to_vec()
    });
    assert!(written.unwrap());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "ID=1 decoy\n");
    // A new file with libmount's mode, renamed over the old one; no other
    // file is left, and no lock file where there was none.
    let meta = std::fs::metadata(&path).unwrap();
    assert_ne!(meta.ino(), before);
    assert_eq!(meta.permissions().mode() & 0o7777, 0o644);
    let names: Vec<_> = std::fs::read_dir(run.path().join("mount"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, ["utab"]);
    // Unchanged, it is not written; missing, it stays missing.
    assert!(!update(run.path(), <[u8]>::to_vec).unwrap());
    assert_eq!(std::fs::metadata(&path).unwrap().ino(), meta.ino());
    let empty = tempfile::tempdir().unwrap();
    assert!(!update(empty.path(), |_| b"ID=1 decoy\n".to_vec()).unwrap());
    assert!(!empty.path().join(UTAB).exists());
}

#[test]
fn a_libmount_update_in_progress_finishes_first() {
    // libmount holds its lock while it reads utab and renames its new copy
    // over it: the switch reads only after that, and its copy is the last.
    let run = run_with_utab("ID=1 decoy\n");
    let lock = File::create(run.path().join(UTAB_LOCK)).unwrap();
    lock.lock().unwrap();
    let (read, seen) = std::sync::mpsc::channel();
    let switch = std::thread::spawn({
        let run = run.path().to_path_buf();
        move || {
            update(&run, |text| {
                read.send(text.to_vec()).unwrap();
                b"ID=2 back\n".to_vec()
            })
        }
    });
    assert!(seen.recv_timeout(Duration::from_millis(300)).is_err());
    std::fs::write(run.path().join(UTAB), "ID=1 decoy\nID=3 libmount\n").unwrap();
    lock.unlock().unwrap();
    assert_eq!(
        seen.recv_timeout(Duration::from_secs(10)).unwrap(),
        b"ID=1 decoy\nID=3 libmount\n"
    );
    assert!(switch.join().unwrap().unwrap());
    assert_eq!(
        std::fs::read_to_string(run.path().join(UTAB)).unwrap(),
        "ID=2 back\n"
    );
    assert!(run.path().join(UTAB_LOCK).exists());
}
