// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn entries(list: &[(&str, Kind)]) -> Vec<(String, Kind)> {
    list.iter().map(|(name, kind)| (name.to_string(), kind.clone())).collect()
}

/// `/` of a Debian 13 system, as `ls -la /` shows it.
fn debian_root() -> Vec<(String, Kind)> {
    use Kind::{Dir, Link};
    entries(&[
        ("bin", Link),
        ("boot", Dir),
        ("dev", Dir),
        ("etc", Dir),
        ("home", Dir),
        ("initrd.img", Link),
        ("lib", Link),
        ("lib64", Link),
        ("lost+found", Dir),
        ("media", Dir),
        ("mnt", Dir),
        ("opt", Dir),
        ("proc", Dir),
        ("root", Dir),
        ("run", Dir),
        ("sbin", Link),
        ("srv", Dir),
        ("sys", Dir),
        ("tmp", Dir),
        ("usr", Dir),
        ("var", Dir),
        ("vmlinuz", Link),
    ])
}

fn var() -> Vec<(String, Kind)> {
    use Kind::{Dir, Link};
    entries(&[
        ("cache", Dir),
        ("lib", Dir),
        ("lock", Link),
        ("log", Dir),
        ("run", Link),
        ("tmp", Dir),
    ])
}

fn var_lib() -> Vec<(String, Kind)> {
    use Kind::{Dir, Other};
    entries(&[
        ("apt", Dir),
        ("cloud", Dir),
        ("dpkg", Dir),
        ("private", Dir),
        ("shells.state", Other),
        ("sss", Dir),
        ("systemd", Dir),
    ])
}

#[test]
fn the_plan_copies_the_allowlist_and_only_the_skeleton_of_the_rest() {
    let plan = plan(&debian_root(), &var(), &var_lib(), &[]);
    assert_eq!(
        plan.trees,
        ["boot", "etc", "usr", "var/lib/apt", "var/lib/dpkg", "var/lib/systemd"]
    );
    let alone = [
        "bin",
        "dev",
        "home",
        "lib",
        "lib64",
        "lost+found",
        "media",
        "mnt",
        "opt",
        "proc",
        "root",
        "run",
        "sbin",
        "srv",
        "sys",
        "tmp",
        "var",
        "var/cache",
        "var/lib",
        "var/lock",
        "var/log",
        "var/run",
        "var/tmp",
        "var/lib/cloud",
        "var/lib/private",
        "var/lib/sss",
    ];
    assert_eq!(plan.alone, alone);
    // The root's kernel links are not copied: the copy's own come from its /boot.
    assert!(!plan.alone.iter().any(|name| name == "vmlinuz" || name == "initrd.img"));
}

#[test]
fn with_adds_opt_usr_local_and_sssd_state() {
    let with = ["/opt", "/usr/local", "/var/lib/sss"].map(String::from);
    let plan = plan(&debian_root(), &var(), &var_lib(), &with);
    for tree in ["opt", "usr/local", "var/lib/sss"] {
        assert!(plan.trees.iter().any(|t| t == tree), "{tree}");
        assert!(!plan.alone.iter().any(|t| t == tree), "{tree}");
    }
    assert!(!create_args(&plan).contains(&"--exclude=usr/local".to_string()));
}

#[test]
fn a_name_tar_would_read_as_an_option_is_skipped() {
    let root = entries(&[("--to-command=x", Kind::Dir), ("-C", Kind::Link), ("usr", Kind::Dir)]);
    let plan = plan(&root, &[], &entries(&[("-x", Kind::Dir)]), &[]);
    assert_eq!(plan.trees, ["usr"]);
    assert!(plan.alone.is_empty(), "{:?}", plan.alone);
}

#[test]
fn the_reading_tar_has_rd31s_flags_the_exclusions_and_no_recursion_for_the_skeleton() {
    let plan = plan(&debian_root(), &var(), &var_lib(), &[]);
    let args = create_args(&plan);
    for flag in [
        "--xattrs",
        "--xattrs-include=*",
        "--acls",
        "--sparse",
        "--one-file-system",
        "--numeric-owner",
        "--anchored",
    ] {
        assert!(args.iter().any(|arg| arg == flag), "{flag}");
    }
    assert!(!args.iter().any(|arg| arg.starts_with("--selinux")), "RD31: no --selinux");
    for path in [
        "etc/fstab",
        "etc/crypttab",
        "boot/grub",
        "boot/efi",
        "usr/local",
        "var/lib/systemd/random-seed",
    ] {
        assert!(args.contains(&format!("--exclude={path}")), "{path}");
    }
    assert!(!args.iter().any(|arg| arg == "--"), "-- would make --no-recursion a file name");
    let cut = args.iter().position(|arg| arg == "--no-recursion").expect("the skeleton");
    let before: Vec<&String> = args[..cut].iter().filter(|arg| !arg.starts_with('-')).collect();
    assert_eq!(before, plan.trees.iter().collect::<Vec<_>>(), "trees before the cut");
    assert_eq!(&args[cut + 1..], plan.alone.as_slice(), "single entries after it");
}

#[test]
fn the_writing_tar_keeps_permissions_and_extended_attributes() {
    let args = extract_args(Path::new("/mnt/vol"));
    for flag in
        ["-x", "--same-permissions", "--xattrs", "--xattrs-include=*", "--acls", "--numeric-owner"]
    {
        assert!(args.iter().any(|arg| arg == flag), "{flag}");
    }
    assert_eq!(args[args.len() - 2..], ["-C".to_string(), "/mnt/vol".to_string()]);
}

#[test]
fn proc_locks_names_the_locked_inodes() {
    let text = "1: POSIX  ADVISORY  WRITE 1234 08:01:131090 0 EOF\n\
                1: -> POSIX  ADVISORY  WRITE 1240 08:01:131090 0 EOF\n\
                2: FLOCK  ADVISORY  WRITE 99 fd:00:12 0 EOF\n\
                3: OFDLCK ADVISORY  READ  -1 103:02:7 0 EOF\n\
                junk\n";
    let held = locked(text);
    assert!(held.contains(&(8, 1, 131090)));
    assert!(held.contains(&(0xfd, 0, 12)));
    assert!(held.contains(&(0x103, 2, 7)));
    assert_eq!(held.len(), 3);
}

#[test]
fn every_hash_leaves_the_copys_shadow_file() {
    let shadow = "root:$y$j9T$abc$def:20000:0:99999:7:::\n\
                  daemon:*:20000:0:99999:7:::\n\
                  op:$6$salt$hash:20000:0:99999:7:::\n\
                  locked:!$y$j9T$x$y:20000::::::\n\
                  empty::20000::::::\n\
                  nologin:!*:20000::::::\n";
    let out = without_hashes(shadow);
    assert!(!out.contains('$'), "{out}");
    let fields: Vec<&str> = out.lines().map(|line| line.split(':').nth(1).unwrap()).collect();
    assert_eq!(fields, ["!", "*", "!", "!", "!", "!*"], "an empty password is locked too");
    assert!(out.lines().all(|line| line.split(':').count() == 9));
}

#[test]
fn passwords_are_set_for_root_and_the_people() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                  op:x:1000:1000:Op,,,:/home/op:/bin/bash\n\
                  svc:x:1001:1001::/home/svc:/usr/sbin/nologin\n\
                  nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
                  bad:x:abc:1:::/bin/sh\n";
    let names: Vec<String> = accounts(passwd).into_iter().map(|account| account.0).collect();
    assert_eq!(names, ["root", "op"]);
}

#[test]
fn with_takes_only_the_three_optional_directories() {
    for dir in ["/etc", "/opt/x", "opt", "/"] {
        let refused = init(Path::new("/nonexistent"), &[dir.to_string()]).expect_err("refused");
        assert_eq!(refused.id, "init-option", "{dir}");
    }
}

/// A copied Debian system on the volume: a kernel with its index and
/// systemd, nothing NAILS puts there yet.
fn copied_system() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("a directory");
    let release = "6.12.57+deb13-amd64";
    let tree = dir.path().join("usr/lib/modules").join(release);
    std::fs::create_dir_all(&tree).expect("mkdir");
    std::fs::write(tree.join("modules.dep"), "").expect("write");
    let version = format!("{release} (dk@debian.org) #1 SMP");
    let mut image = vec![0u8; 0x200 + 0x3c0 + version.len() + 64];
    image[0x202..0x206].copy_from_slice(b"HdrS");
    image[0x20e..0x210].copy_from_slice(&0x3c0u16.to_le_bytes());
    image[0x5c0..0x5c0 + version.len()].copy_from_slice(version.as_bytes());
    std::fs::create_dir_all(dir.path().join("boot")).expect("mkdir");
    std::fs::write(dir.path().join(format!("boot/vmlinuz-{release}")), image).expect("write");
    let systemd = dir.path().join("usr/lib/systemd/systemd");
    std::fs::create_dir_all(systemd.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&systemd, "").expect("write");
    std::fs::set_permissions(&systemd, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    dir
}

#[test]
fn the_hook_goes_where_the_copys_systemd_runs_it_and_passes_activates_check() {
    use std::os::unix::fs::PermissionsExt;
    let volume = copied_system();
    let hooks = volume.path().join("usr/lib/systemd/system-shutdown");
    assert!(!hooks.exists(), "Debian ships no hook directory");
    let origin = volume.path().join("nails-kexec");
    std::fs::write(&origin, b"program").expect("write");
    install(volume.path(), &origin, b"init bytes").expect("installed");
    let hook = hooks.join("nails-power-off");
    assert_eq!(std::fs::read(&hook).expect("the hook"), b"init bytes");
    assert_eq!(std::fs::metadata(&hook).expect("its mode").permissions().mode() & 0o777, 0o755);
    let sbin = volume.path().join("usr/local/sbin");
    assert_eq!(std::fs::read(sbin.join("nails-init")).expect("nails-init"), b"init bytes");
    assert_eq!(std::fs::read(sbin.join("nails-kexec")).expect("the program"), b"program");
    assert_eq!(
        std::fs::read_link(volume.path().join("nails")).expect("the link"),
        Path::new("usr/local/sbin/nails-kexec")
    );
    assert!(check(volume.path(), b"init bytes").is_ok());
    // What activate would refuse, init refuses too.
    assert_eq!(check(volume.path(), b"other").err().map(|r| r.id), Some("kernel-hook"));
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(check(volume.path(), b"init bytes").err().map(|r| r.id), Some("kernel-hook"));
    std::fs::remove_file(volume.path().join("usr/lib/systemd/systemd")).expect("unlink");
    assert_eq!(check(volume.path(), b"init bytes").err().map(|r| r.id), Some("kernel-init"));
}

#[test]
fn an_automount_point_is_told_without_mounting_it() {
    // No automount can be made here; a plain directory and a missing path.
    let dir = tempfile::tempdir().expect("a directory");
    assert!(!automount(&dir.path().to_string_lossy()).expect("looked at"));
    assert!(automount(&dir.path().join("missing").to_string_lossy()).is_err());
}

#[test]
fn a_listing_with_an_entry_it_cannot_look_at_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(dir.path().join("sub")).expect("mkdir");
    let listed = listing(&dir.path().to_string_lossy()).expect("listed");
    assert_eq!(listed, [("sub".to_string(), Kind::Dir)]);
    assert!(listing(&dir.path().join("missing").to_string_lossy()).is_err());
}

const RELEASE: &str = "6.12.57+deb13-amd64";

/// A small system tree at `dir`: what the copy keeps, leaves out and makes
/// empty, each with a marker file.
fn source_tree(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    for (path, text) in [
        ("usr/bin/tool", "tool"),
        ("usr/local/bin/agent", "agent"),
        ("usr/lib/systemd/systemd", ""),
        ("etc/fstab", "fstab"),
        ("etc/crypttab", "crypttab"),
        ("etc/hosts", "hosts"),
        ("boot/grub/grub.cfg", "grub"),
        ("var/lib/dpkg/status", "status"),
        ("var/lib/systemd/random-seed", "seed"),
        ("var/lib/systemd/timers/stamp", "stamp"),
        ("var/lib/other/secret", "secret"),
        ("var/log/syslog", "log"),
        ("opt/vendor/agent", "agent"),
        ("home/op/notes", "notes"),
    ] {
        let at = dir.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        std::fs::write(&at, text).expect("write");
    }
    let systemd = dir.join("usr/lib/systemd/systemd");
    std::fs::set_permissions(&systemd, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let tree = dir.join("usr/lib/modules").join(RELEASE);
    std::fs::create_dir_all(&tree).expect("mkdir");
    std::fs::write(tree.join("modules.dep"), "").expect("write");
    std::fs::write(dir.join(format!("boot/vmlinuz-{RELEASE}")), "image").expect("write");
    std::os::unix::fs::symlink("usr/bin", dir.join("bin")).expect("symlink");
}

fn tar() -> PathBuf {
    nails_teardown::whole_root::tools::find(None, "tar").expect("GNU tar on the test host")
}

#[test]
fn the_copy_keeps_the_allowlist_and_leaves_the_rest_empty() {
    let from = tempfile::tempdir().expect("a directory");
    let into = tempfile::tempdir().expect("a directory");
    source_tree(from.path());
    let list = |path: &str| listing(&from.path().join(path).to_string_lossy()).expect("listed");
    let plan = plan(&list(""), &list("var"), &list("var/lib"), &[]);
    copy(&tar(), &create_args(&plan), from.path(), into.path()).expect("copied");
    let at = |path: &str| into.path().join(path);
    for kept in ["usr/bin/tool", "etc/hosts", "var/lib/dpkg/status", "var/lib/systemd/timers/stamp"]
    {
        assert!(at(kept).is_file(), "{kept} is copied");
    }
    for left in [
        "usr/local",
        "etc/fstab",
        "etc/crypttab",
        "boot/grub",
        "var/lib/systemd/random-seed",
        "var/lib/other/secret",
        "var/log/syslog",
        "opt/vendor",
        "home/op",
    ] {
        assert!(!at(left).exists(), "{left} is left out");
    }
    for empty in ["var/lib/other", "var/log", "opt", "home"] {
        assert!(at(empty).is_dir(), "{empty} is made empty");
    }
    assert_eq!(std::fs::read_link(at("bin")).expect("the link"), Path::new("usr/bin"));
    let with = plan_with(&from, &["/opt", "/usr/local"]);
    let into = tempfile::tempdir().expect("a directory");
    copy(&tar(), &create_args(&with), from.path(), into.path()).expect("copied");
    assert!(into.path().join("opt/vendor/agent").is_file(), "--with /opt");
    assert!(into.path().join("usr/local/bin/agent").is_file(), "--with /usr/local");
}

fn plan_with(from: &tempfile::TempDir, with: &[&str]) -> Plan {
    let list = |path: &str| listing(&from.path().join(path).to_string_lossy()).expect("listed");
    let with: Vec<String> = with.iter().map(|dir| dir.to_string()).collect();
    plan(&list(""), &list("var"), &list("var/lib"), &with)
}

#[test]
fn a_failing_tar_fails_the_copy() {
    let from = tempfile::tempdir().expect("a directory");
    let into = tempfile::tempdir().expect("a directory");
    let args = ["-c", "-f", "-", "missing-member"].map(String::from);
    assert!(copy(&tar(), &args, from.path(), into.path()).is_err());
}

#[test]
fn the_source_must_be_able_to_start_its_copy() {
    use std::os::unix::fs::PermissionsExt;
    let from = tempfile::tempdir().expect("a directory");
    source_tree(from.path());
    let plan = plan_with(&from, &[]);
    assert!(check_source(from.path(), RELEASE, &plan).is_ok());
    let id = |dir: &tempfile::TempDir| check_source(dir.path(), RELEASE, &plan).err().map(|r| r.id);
    assert_eq!(
        check_source(from.path(), "6.99.0", &plan).err().map(|r| r.id),
        Some("clone-source")
    );
    let systemd = from.path().join("usr/lib/systemd/systemd");
    std::fs::set_permissions(&systemd, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(id(&from), Some("clone-source"), "systemd not executable");
    std::fs::set_permissions(&systemd, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::remove_file(from.path().join(format!("boot/vmlinuz-{RELEASE}"))).expect("unlink");
    assert_eq!(id(&from), Some("clone-source"), "no image");
    let tree = from.path().join("usr/lib/modules").join(RELEASE);
    std::fs::write(tree.join("vmlinuz"), "image").expect("write");
    assert!(check_source(from.path(), RELEASE, &plan).is_ok(), "the image in the tree");
    std::fs::remove_file(tree.join("modules.dep")).expect("unlink");
    assert_eq!(id(&from), Some("clone-source"), "no module index");
}

#[test]
fn homes_are_filled_from_skel_and_only_under_home_and_root() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("etc/skel")).expect("mkdir");
    std::fs::write(root.path().join("etc/skel/.profile"), "profile").expect("write");
    let (uid, gid) = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
    let accounts = [
        ("op".to_string(), uid, gid, "/home/op".to_string()),
        ("root".to_string(), uid, gid, "/root".to_string()),
        ("svc".to_string(), uid, gid, "/srv/svc".to_string()),
        ("none".to_string(), uid, gid, "/".to_string()),
    ];
    homes(&tar(), root.path(), &accounts).expect("homes");
    for home in ["home/op", "root"] {
        let dir = root.path().join(home);
        assert_eq!(std::fs::read(dir.join(".profile")).expect(".profile"), b"profile", "{home}");
        let mode = std::fs::metadata(&dir).expect("its mode").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{home}");
    }
    assert!(!root.path().join("srv").exists(), "a home elsewhere is not made");
}

#[test]
fn a_held_dpkg_lock_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let lock = dir.path().join("lock-frontend");
    std::fs::write(&lock, "").expect("write");
    let meta = std::fs::metadata(&lock).expect("stat");
    let (major, minor) = (rustix::fs::major(meta.dev()), rustix::fs::minor(meta.dev()));
    let held =
        format!("1: POSIX  ADVISORY  WRITE 99 {major:02x}:{minor:02x}:{} 0 EOF\n", meta.ino());
    let paths = [lock.clone(), dir.path().join("missing")];
    assert_eq!(check_idle_in(&held, &paths).err().map(|r| r.id), Some("clone-busy"));
    let other =
        format!("1: POSIX  ADVISORY  WRITE 99 {major:02x}:{minor:02x}:{} 0 EOF\n", meta.ino() + 1);
    assert!(check_idle_in(&other, &paths).is_ok());
    assert!(check_idle_in("", &paths).is_ok(), "a missing lock file is no lock");
}

#[test]
fn a_pacman_lock_or_a_pending_offline_update_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let lock = dir.path().join("db.lck");
    let update = dir.path().join("system-update");
    let missing = dir.path().join("missing");
    assert!(check_no_markers_in(&[lock.clone(), update.clone(), missing.clone()]).is_ok());
    std::fs::write(&lock, "").expect("write");
    assert_eq!(
        check_no_markers_in(&[lock, missing.clone()]).err().map(|r| r.id),
        Some("clone-busy")
    );
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &update).expect("link");
    assert_eq!(
        check_no_markers_in(&[update, missing]).err().map(|r| r.id),
        Some("clone-busy"),
        "a dangling link counts"
    );
}

#[test]
fn the_busy_checks_cover_dpkg_rpm_pacman_and_offline_updates() {
    assert!(LOCKS.contains(&"/usr/lib/sysimage/rpm/.rpm.lock"));
    assert!(LOCKS.contains(&"/var/lib/rpm/.rpm.lock"));
    assert!(MARKERS.contains(&"/var/lib/pacman/db.lck"));
    assert!(MARKERS.contains(&"/system-update"));
}

#[test]
fn only_an_empty_volume_takes_a_clone() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("usr/local/sbin")).expect("mkdir");
    std::fs::write(dir.path().join("nails-kexec"), "").expect("write");
    assert!(check_empty(dir.path()).is_ok(), "the programs and usr/local may be there");
    for written in ["etc", "usr/lib", "var", "boot"] {
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(dir.path().join(written)).expect("mkdir");
        assert_eq!(
            check_empty(dir.path()).err().map(|r| r.id),
            Some("clone-not-empty"),
            "{written}"
        );
    }
}

#[test]
fn the_password_is_asked_twice_and_never_empty() {
    assert!(same_password("pw", "pw").is_ok());
    assert_eq!(same_password("", "").err().map(|r| r.id), Some("clone-password"));
    assert_eq!(same_password("pw", "pv").err().map(|r| r.id), Some("clone-password"));
    let mut text = String::from("secret");
    wipe(&mut text);
    assert!(text.is_empty());
}

#[test]
fn the_hash_method_is_the_copy_s_and_strong() {
    assert_eq!(encrypt_method("# c\nENCRYPT_METHOD YESCRYPT\n"), Ok("YESCRYPT"));
    assert_eq!(encrypt_method("ENCRYPT_METHOD\tSHA512\n"), Ok("SHA512"));
    assert_eq!(encrypt_method("ENCRYPT_METHOD SHA256"), Ok("SHA256"));
    for text in [
        "",
        "# ENCRYPT_METHOD YESCRYPT\n",
        "ENCRYPT_METHOD DES\n",
        "ENCRYPT_METHOD MD5\n",
        "ENCRYPT_METHOD\n",
        "ENCRYPT_METHOD yescrypt\n",
        "ENCRYPT_METHOD YESCRYPT x\n",
        "ENCRYPT_METHOD YESCRYPT\nENCRYPT_METHOD SHA512\n",
    ] {
        assert!(encrypt_method(text).is_err(), "{text:?}");
    }
}

#[test]
fn var_s_update_stamp_is_copied_and_no_other_file_of_var() {
    let var = [
        (".updated".to_string(), Kind::Other),
        ("stray".to_string(), Kind::Other),
        ("cache".to_string(), Kind::Dir),
    ];
    let plan = plan(&[], &var, &[], &[]);
    assert!(plan.alone.contains(&"var/.updated".to_string()), "{plan:?}");
    assert!(!plan.alone.iter().any(|p| p == "var/stray"), "{plan:?}");
}

#[test]
fn passwords_need_the_copy_s_strong_hash_method() {
    let root = tempfile::tempdir().expect("a temporary directory");
    let names = ["op".to_string()];
    assert!(set_passwords(root.path(), &names, "pw").is_err(), "no login.defs");
    std::fs::create_dir(root.path().join("etc")).expect("etc");
    std::fs::write(root.path().join("etc/login.defs"), "ENCRYPT_METHOD DES\n").expect("login.defs");
    let refused = set_passwords(root.path(), &names, "pw").expect_err("DES refuses");
    assert!(refused.to_string().contains("ENCRYPT_METHOD DES"), "{refused}");
}
