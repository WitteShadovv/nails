// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::path::PathBuf;

/// A volume's top `v` and a directory `outside` beside it, which stands for
/// the decoy.
fn volume() -> (tempfile::TempDir, PathBuf, PathBuf, Top) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    let outside = dir.path().join("outside");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let top = Top::open(&root).unwrap();
    (dir, root, outside, top)
}

fn fifo(path: &Path) {
    let mode = Mode::from_raw_mode(0o600);
    rustix::fs::mknodat(rustix::fs::CWD, path, FileType::Fifo, mode, 0).unwrap();
}

/// A thing at a name: what it is, how to make it, whether it is unchanged.
type Shape = (&'static str, fn(&Path), fn(&Path) -> bool);

fn empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).unwrap().next().is_none()
}

#[test]
fn directories_are_made_below_the_top_and_a_link_on_the_way_refuses() {
    let (_dir, root, outside, top) = volume();
    top.dir("usr/local/sbin").unwrap();
    assert!(root.join("usr/local/sbin").is_dir());
    top.dir("usr/local/sbin").unwrap();
    // A link anywhere on the way, to the decoy or inside the volume.
    symlink(&outside, root.join("etc")).unwrap();
    assert!(top.dir("etc/systemd").is_err());
    symlink("usr", root.join("inside")).unwrap();
    assert!(top.dir("inside/local").is_err());
    for bad in ["../outside", "usr/../..", "./usr"] {
        assert!(top.dir(bad).is_err(), "{bad}");
    }
    assert!(empty(&outside));
    // An absolute path is not below the top either.
    assert!(top.dir(&format!("{}/x", outside.display())).is_err());
    assert!(empty(&outside));
}

#[test]
fn a_file_is_written_whole_with_its_mode_and_replaces_only_its_own_name() {
    let (_dir, root, outside, top) = volume();
    top.write("usr/local/sbin", "p", b"one", 0o755).unwrap();
    top.write("usr/local/sbin", "p", b"two", 0o755).unwrap();
    let path = root.join("usr/local/sbin/p");
    assert_eq!(std::fs::read(&path).unwrap(), b"two");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o755);
    top.write("etc", "f", b"x", 0o644).unwrap();
    assert_eq!(std::fs::metadata(root.join("etc/f")).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(!root.join("usr/local/sbin/p.new").exists());
    // A link at the name is replaced, not written through.
    let target = outside.join("t");
    std::fs::write(&target, b"decoy").unwrap();
    symlink(&target, root.join("etc/l")).unwrap();
    top.write("etc", "l", b"mine", 0o644).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"decoy");
    assert!(std::fs::symlink_metadata(root.join("etc/l")).unwrap().is_file());
    // A link at the new name is not written through either.
    symlink(&target, root.join("etc/m.new")).unwrap();
    top.write("etc", "m", b"mine", 0o644).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"decoy");
    // A link on the way refuses.
    symlink(&outside, root.join("lib")).unwrap();
    assert!(top.write("lib", "x", b"x", 0o644).is_err());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
}

#[test]
fn a_link_replaces_only_a_link() {
    let (_dir, root, outside, top) = volume();
    top.put_link("etc", "static", "/nix/store/a-x/etc").unwrap();
    let link = root.join("etc/static");
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("/nix/store/a-x/etc"));
    top.put_link("etc", "static", "/nix/store/b-x/etc").unwrap();
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("/nix/store/b-x/etc"));
    assert!(!root.join("etc/static.new").exists());
    let shapes: [Shape; 3] = [
        (
            "a file",
            |p| std::fs::write(p, b"mine").unwrap(),
            |p| std::fs::read(p).unwrap() == b"mine",
        ),
        (
            "a directory",
            |p| std::fs::create_dir(p).unwrap(),
            |p| std::fs::symlink_metadata(p).unwrap().is_dir(),
        ),
        ("a FIFO", fifo, |p| std::fs::symlink_metadata(p).unwrap().file_type().is_fifo()),
    ];
    for (what, make, intact) in shapes {
        let name = what.replace(' ', "-");
        let path = root.join("etc").join(&name);
        make(&path);
        assert!(top.put_link("etc", &name, "/x").is_err(), "{what}");
        assert!(intact(&path), "{what} was changed");
        assert!(!root.join("etc").join(format!("{name}.new")).exists(), "{what}");
    }
    symlink(&outside, root.join("run")).unwrap();
    assert!(top.put_link("run", "l", "/x").is_err());
    assert!(empty(&outside));
}

#[test]
fn remove_takes_a_file_or_nothing_and_never_follows() {
    let (_dir, root, outside, top) = volume();
    top.remove("etc/nails/init", "flake.lock").unwrap();
    std::fs::write(root.join("etc/nails/init/flake.lock"), b"").unwrap();
    top.remove("etc/nails/init", "flake.lock").unwrap();
    assert!(!root.join("etc/nails/init/flake.lock").exists());
    std::fs::create_dir(root.join("etc/nails/init/flake.lock")).unwrap();
    assert!(top.remove("etc/nails/init", "flake.lock").is_err());
    std::fs::write(outside.join("flake.lock"), b"decoy").unwrap();
    symlink(&outside, root.join("w")).unwrap();
    assert!(top.remove("w", "flake.lock").is_err());
    assert!(outside.join("flake.lock").exists());
}

#[test]
fn touch_makes_an_empty_file_and_refuses_anything_else() {
    let (_dir, root, outside, top) = volume();
    top.touch("etc", "NIXOS").unwrap();
    assert!(root.join("etc/NIXOS").is_file());
    std::fs::write(root.join("etc/NIXOS"), b"kept").unwrap();
    top.touch("etc", "NIXOS").unwrap();
    assert_eq!(std::fs::read(root.join("etc/NIXOS")).unwrap(), b"kept");
    symlink(outside.join("n"), root.join("etc/l")).unwrap();
    assert!(top.touch("etc", "l").is_err());
    assert!(empty(&outside));
    std::fs::create_dir(root.join("etc/d")).unwrap();
    assert!(top.touch("etc", "d").is_err());
    // A FIFO refuses at once instead of waiting for a reader.
    fifo(&root.join("etc/f"));
    assert!(top.touch("etc", "f").is_err());
}

#[test]
fn the_top_itself_must_be_a_directory_reached_without_a_link() {
    let (dir, root, _outside, _top) = volume();
    let link = dir.path().join("l");
    symlink(&root, &link).unwrap();
    assert!(Top::open(&link).is_err());
    assert!(Top::open(&dir.path().join("missing")).is_err());
}

#[test]
fn a_path_is_resolved_beneath_the_top_through_no_link() {
    let (_dir, root, outside, top) = volume();
    std::fs::create_dir_all(root.join("usr/local")).unwrap();
    symlink("usr", root.join("inside")).unwrap();
    let at = top.0.as_fd();
    let held = beneath(at, "usr/local", OFlags::PATH).unwrap();
    let cloexec = rustix::io::fcntl_getfd(&held).unwrap();
    assert!(cloexec.contains(rustix::io::FdFlags::CLOEXEC));
    assert!(rustix::io::fcntl_getfd(&top.0).unwrap().contains(rustix::io::FdFlags::CLOEXEC));
    // A link inside the volume, in the middle or at the end.
    assert!(beneath(at, "inside/local", OFlags::PATH).is_err());
    // O_PATH|O_NOFOLLOW alone would hold a link at the end as itself; a
    // directory is wanted, so it refuses.
    assert!(beneath(at, "inside", OFlags::PATH | OFlags::DIRECTORY).is_err());
    assert!(beneath(at, "inside", OFlags::RDONLY).is_err());
    // Up and out, or from the system's top.
    assert!(beneath(at, "usr/../../outside", OFlags::PATH).is_err());
    assert!(beneath(at, &outside.to_string_lossy(), OFlags::PATH).is_err());
    // A file where a directory is wanted.
    std::fs::write(root.join("f"), b"").unwrap();
    assert!(top.dir("f/x").is_err());
    assert!(Top::open(&root.join("f")).is_err());
}
