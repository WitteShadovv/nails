// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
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
fn a_directory_has_its_mode_whatever_the_umask_and_an_old_one_keeps_its_own() {
    let name = nails_core::test_path!(
        a_directory_has_its_mode_whatever_the_umask_and_an_old_one_keeps_its_own
    );
    // In a process of its own: the umask is the whole process's.
    let _ = nails_core::test_support::Rerun::new(name).run(|| {
        rustix::process::umask(Mode::from_raw_mode(0o077));
        let (_dir, root, _, top) = volume();
        let mode = |path: &str| root.join(path).metadata().unwrap().mode() & 0o7777;
        std::fs::create_dir(root.join("etc")).unwrap();
        std::fs::set_permissions(root.join("etc"), std::fs::Permissions::from_mode(0o711)).unwrap();
        top.dir_with_mode("etc/nails/passwords", 0o700).unwrap();
        assert_eq!(["etc", "etc/nails", "etc/nails/passwords"].map(mode), [0o711, 0o755, 0o700]);
        // The clone's copy makes its own the same way.
        crate::clone::InRoot::open(&root).unwrap().dir("usr/local/sbin").unwrap();
        assert_eq!(["usr", "usr/local", "usr/local/sbin"].map(mode), [0o755; 3]);
    });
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
    assert_eq!(names(&root.join("usr/local/sbin")), ["p"]);
    // A link at the name is replaced, not written through.
    let target = outside.join("t");
    std::fs::write(&target, b"decoy").unwrap();
    symlink(&target, root.join("etc/l")).unwrap();
    top.write("etc", "l", b"mine", 0o644).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"decoy");
    assert!(std::fs::symlink_metadata(root.join("etc/l")).unwrap().is_file());
    // A link or a file at a name like the new one's is left alone.
    symlink(&target, root.join("etc/m.new")).unwrap();
    std::fs::write(root.join("etc/.m.new"), b"kept").unwrap();
    top.write("etc", "m", b"mine", 0o644).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"decoy");
    assert_eq!(std::fs::read(root.join("etc/.m.new")).unwrap(), b"kept");
    assert!(std::fs::symlink_metadata(root.join("etc/m.new")).unwrap().is_symlink());
    // A link on the way refuses.
    symlink(&outside, root.join("lib")).unwrap();
    assert!(top.write("lib", "x", b"x", 0o644).is_err());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
}

/// Accepts a link to a system's `etc`, as `init` passes for `etc/static`.
const OURS: fn(&[u8]) -> bool = store_etc;

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_link_replaces_only_a_link_of_ours() {
    let (_dir, root, outside, top) = volume();
    top.put_link("etc", "static", "/nix/store/a-x/etc", OURS).unwrap();
    let link = root.join("etc/static");
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("/nix/store/a-x/etc"));
    top.put_link("etc", "static", "/nix/store/b-x/etc", OURS).unwrap();
    assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("/nix/store/b-x/etc"));
    // An equal link is left as it is.
    let before = std::fs::symlink_metadata(&link).unwrap().ino();
    top.put_link("etc", "static", "/nix/store/b-x/etc", OURS).unwrap();
    assert_eq!(std::fs::symlink_metadata(&link).unwrap().ino(), before);
    assert_eq!(names(&root.join("etc")), ["static"]);
    let shapes: [Shape; 6] = [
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
        (
            "a link elsewhere",
            |p| symlink("/home/op/notes", p).unwrap(),
            |p| std::fs::read_link(p).unwrap() == Path::new("/home/op/notes"),
        ),
        (
            "a relative link",
            |p| symlink("../somewhere", p).unwrap(),
            |p| std::fs::read_link(p).unwrap() == Path::new("../somewhere"),
        ),
        (
            "a link below a store path",
            |p| symlink("/nix/store/a-x/etc/x", p).unwrap(),
            |p| std::fs::read_link(p).unwrap() == Path::new("/nix/store/a-x/etc/x"),
        ),
        ("a FIFO", fifo, |p| std::fs::symlink_metadata(p).unwrap().file_type().is_fifo()),
    ];
    for (what, make, intact) in shapes {
        let name = what.replace(' ', "-");
        let path = root.join("etc").join(&name);
        make(&path);
        let refused = top.put_link("etc", &name, "/nix/store/c-x/etc", OURS).expect_err(what);
        assert!(refused.to_string().contains("no link init made"), "{what}: {refused}");
        assert!(intact(&path), "{what} was changed");
    }
    // A file at a name like a new one's is never removed.
    std::fs::write(root.join("etc/static.new"), b"mine").unwrap();
    top.put_link("etc", "static", "/nix/store/d-x/etc", OURS).unwrap();
    assert_eq!(std::fs::read(root.join("etc/static.new")).unwrap(), b"mine");
    let left: Vec<String> =
        names(&root.join("etc")).into_iter().filter(|n| n.starts_with('.')).collect();
    assert!(left.is_empty(), "{left:?}");
    symlink(&outside, root.join("run")).unwrap();
    assert!(top.put_link("run", "l", "/x", OURS).is_err());
    assert!(empty(&outside));
}

#[test]
fn only_a_system_etc_in_the_store_is_ours() {
    for text in ["/nix/store/abc-nixos-system-x/etc", "/nix/store/abc-etc/etc"] {
        assert!(store_etc(text.as_bytes()), "{text}");
    }
    for text in [
        "/nix/store//etc",
        "/nix/store/../etc",
        "/nix/store/./etc",
        "/nix/store/a/b/etc",
        "/nix/store/a/etc/",
        "/nix/store/a/etcx",
        "nix/store/a/etc",
        "/home/op/notes",
        "",
    ] {
        assert!(!store_etc(text.as_bytes()), "{text}");
    }
}

/// A thread moves a file of its own onto the name and takes the name back,
/// over and over, while the link is put there: the file is never lost.
#[test]
fn a_file_moved_onto_the_name_meanwhile_is_never_lost() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let (_dir, root, _outside, top) = volume();
    let etc = root.join("etc");
    top.put_link("etc", "static", "/nix/store/a-x/etc", OURS).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let racer = {
        let (etc, done) = (etc.clone(), Arc::clone(&done));
        std::thread::spawn(move || {
            let mut lost = Vec::new();
            let mut rounds = 0u32;
            while !done.load(Ordering::SeqCst) {
                rounds += 1;
                let mine = etc.join(format!("f{rounds}"));
                std::fs::write(&mine, rounds.to_string()).unwrap();
                if std::fs::rename(&mine, etc.join("static")).is_err() {
                    continue;
                }
                let back = etc.join(format!("b{rounds}"));
                if std::fs::rename(etc.join("static"), &back).is_err() {
                    // The name is gone: the file must lie somewhere in etc.
                }
                // Names come and go while this looks: a link put_link
                // removes is no file of this thread's, and a file put_link
                // renames can miss one listing. A lost file misses them all:
                // only this thread writes one.
                let found = (0..200).any(|_| {
                    std::fs::read_dir(&etc).unwrap().flatten().any(|entry| {
                        let path = entry.path();
                        std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file())
                            && std::fs::read_to_string(&path).is_ok_and(|t| t == rounds.to_string())
                    })
                });
                if !found {
                    lost.push(rounds);
                }
            }
            (rounds, lost)
        })
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut n = 0u32;
    while std::time::Instant::now() < until {
        n += 1;
        let target = format!("/nix/store/{n}-x/etc");
        let _either = top.put_link("etc", "static", &target, OURS);
    }
    done.store(true, Ordering::SeqCst);
    let (rounds, lost) = racer.join().unwrap();
    assert!(rounds > 10, "{rounds}");
    assert!(lost.is_empty(), "lost {} of {rounds}: {lost:?}", lost.len());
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

/// Directories are held by O_PATH: a directory this user may enter and
/// write but not list still takes a new one.
#[test]
fn a_directory_without_read_permission_is_still_made_into() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (_dir, root, _outside, top) = volume();
    std::fs::create_dir(root.join("a")).unwrap();
    let no_read = std::fs::Permissions::from_mode(0o311);
    std::fs::set_permissions(root.join("a"), no_read.clone()).unwrap();
    std::fs::set_permissions(&root, no_read).unwrap();
    let made = top.dir("a/b").map(drop);
    let open = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(&root, open.clone()).unwrap();
    std::fs::set_permissions(root.join("a"), open).unwrap();
    made.unwrap();
    assert!(root.join("a/b").is_dir());
}

/// Real mounts in a user and mount namespace (the kernel lane).
mod kernel_tests {
    use super::*;
    use nails_core::test_support::Rerun;

    /// Detaches the mount at its path when dropped, so the temporary
    /// directory beneath can be removed even after a failed assertion.
    struct Detach(PathBuf);

    impl Drop for Detach {
        fn drop(&mut self) {
            let _ = nix::mount::umount2(&self.0, nix::mount::MntFlags::MNT_DETACH);
        }
    }

    /// Red team 12-23: the claim says "or leaving the mount". A directory of
    /// the decoy bound onto a directory of the volume stands for any mount
    /// below the top: every write of `Top` must refuse and reach nothing.
    #[test]
    fn a_mount_on_the_way_refuses_and_takes_no_write() {
        let _ = Rerun::new(nails_core::test_path!(a_mount_on_the_way_refuses_and_takes_no_write))
            .in_user_mount_ns()
            .run(|| {
                let (_dir, root, outside, top) = volume();
                std::fs::create_dir(root.join("etc")).unwrap();
                nix::mount::mount(
                    Some(&outside),
                    &root.join("etc"),
                    None::<&str>,
                    nix::mount::MsFlags::MS_BIND,
                    None::<&str>,
                )
                .expect("bind the decoy's directory onto the volume's etc");
                let _mounted = Detach(root.join("etc"));
                assert!(top.dir("etc/nails").is_err(), "a directory was made across the mount");
                assert!(top.write("etc", "f", b"x", 0o644).is_err(), "a file was written");
                assert!(top.touch("etc", "NIXOS").is_err(), "a file was touched");
                let linked = top.put_link("etc", "static", "/nix/store/a-x/etc", OURS);
                assert!(linked.is_err(), "a link was made");
                assert!(empty(&outside), "the mounted directory took a write");
            });
    }
}

#[test]
fn a_swap_replaces_only_what_the_caller_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let top = Top::open(dir.path()).unwrap();
    let at = dir.path().join("p");
    std::fs::write(&at, b"one").unwrap();
    let stat = rustix::fs::stat(&at).unwrap();
    let id = (stat.st_dev, stat.st_ino);
    let other = |found: &Found| *found == Found::File((id.0, id.1 + 1));
    assert!(top.swap_link("", "p", "target", &other).is_err());
    assert_eq!(std::fs::read(&at).unwrap(), b"one");
    // Accepted at the look and not after the swap: it is put back.
    let looks = std::cell::Cell::new(0);
    let once = |_: &Found| {
        looks.set(looks.get() + 1);
        looks.get() == 1
    };
    assert!(top.swap_link("", "p", "target", &once).is_err());
    assert_eq!(std::fs::read(&at).unwrap(), b"one");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "nothing left over");
    top.swap_link("", "p", "target", &|found| *found == Found::File(id)).unwrap();
    assert_eq!(std::fs::read_link(&at).unwrap(), Path::new("target"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "nothing left over");
}

/// What a failed swap back leaves gets a name that no clean-up removes, even
/// when it holds the very bytes of the installed program.
#[test]
fn a_foreign_file_is_parked_where_no_clean_up_looks() {
    let dir = tempfile::tempdir().unwrap();
    let top = Top::open(dir.path()).unwrap();
    std::fs::create_dir_all(dir.path().join(crate::init_nixos::SBIN)).unwrap();
    std::fs::write(dir.path().join(crate::init_nixos::LINK_TARGET), b"program").unwrap();
    std::fs::write(dir.path().join(".nails.1-2.new"), b"program").unwrap();
    let kept = park(top.fd(), ".nails.1-2.new", "nails");
    assert!(kept.ends_with(".kept"), "{kept}");
    crate::installed::tidy(&top).unwrap();
    assert_eq!(std::fs::read(dir.path().join(&kept)).unwrap(), b"program");
    assert_eq!(park(top.fd(), "absent", "nails"), "absent", "the name it still has");
}

/// Another program puts its own link at the name between the swap and the
/// look at what came out: the swap back leaves that link at the new name,
/// and it is not removed.
#[test]
fn a_link_that_took_the_name_after_the_swap_is_not_removed() {
    let dir = tempfile::tempdir().unwrap();
    let top = Top::open(dir.path()).unwrap();
    let at = dir.path().join("p");
    std::fs::write(&at, b"one").unwrap();
    let looks = std::cell::Cell::new(0);
    let once = |_: &Found| {
        looks.set(looks.get() + 1);
        if looks.get() == 2 {
            std::fs::remove_file(&at).unwrap();
            symlink("theirs", &at).unwrap();
        }
        looks.get() == 1
    };
    assert!(top.swap_link("", "p", "target", &once).is_err());
    assert_eq!(std::fs::read(&at).unwrap(), b"one");
    let links: Vec<PathBuf> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
        .collect();
    assert_eq!(links, [Path::new("theirs")]);
}

/// The copy stands for the one that a child holds between its fork and its
/// program.
#[test]
fn a_dropped_lock_frees_the_volume_though_a_copy_of_it_is_open() {
    let (_dir, _root, _outside, top) = volume();
    let lock = top.lock().unwrap().unwrap();
    let copy = lock.0.try_clone().unwrap();
    assert!(top.lock().unwrap().is_none());
    drop(lock);
    assert!(top.lock().unwrap().is_some());
    drop(copy);
}

/// With an attribute any user may set in place of the label.
#[test]
fn a_folder_and_all_it_holds_get_one_label_and_a_link_leads_nowhere() {
    let (_dir, root, outside, top) = volume();
    let name = "user.nails.label";
    let label = |path: &Path| {
        let mut read = [0u8; 16];
        rustix::fs::getxattr(path, name, &mut read).ok().map(|size| read[..size].to_vec())
    };
    std::fs::create_dir_all(root.join("gui/bin")).unwrap();
    std::fs::write(root.join("gui/bin/session"), "x").unwrap();
    std::fs::write(root.join("beside"), "x").unwrap();
    top.label_tree("gui", name, b"new").unwrap();
    for given in ["gui", "gui/bin", "gui/bin/session"] {
        assert_eq!(label(&root.join(given)).as_deref(), Some(&b"new"[..]), "{given}");
    }
    assert_eq!(label(&root.join("beside")), None);
    // The kernel gives a link itself no attribute of this kind.
    symlink(&outside, root.join("gui/bin/out")).unwrap();
    assert!(top.label_tree("gui", name, b"new").is_err());
    assert_eq!(label(&outside), None);
}
