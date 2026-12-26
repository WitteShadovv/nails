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
        ("selinux", Dir),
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
        [
            "boot",
            "etc",
            "usr",
            "var/lib/apt",
            "var/lib/cloud",
            "var/lib/dpkg",
            "var/lib/selinux",
            "var/lib/systemd",
        ]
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
        "var/lib/private",
        "var/lib/sss",
    ];
    assert_eq!(plan.alone, alone);
    // The root's kernel links are not copied: the copy's own come from its /boot.
    assert!(!plan.alone.iter().any(|name| name == "vmlinuz" || name == "initrd.img"));
    // No file directly in `/` is copied, so a relabel that waits on the decoy
    // does not wait on the copy.
    let relabel = entries(&[(".autorelabel", Kind::Other), ("etc", Kind::Dir)]);
    let plan = super::plan(&relabel, &[], &[], &[]);
    assert_eq!((plan.trees, plan.alone), (vec!["etc".to_string()], vec![]));
}

#[test]
fn with_adds_opt_usr_local_and_sssd_state() {
    let with = ["/opt", "/usr/local", "/var/lib/sss"].map(String::from);
    let plan = plan(&debian_root(), &var(), &var_lib(), &with);
    for tree in ["opt", "usr/local", "var/lib/sss"] {
        assert!(plan.trees.iter().any(|t| t == tree), "{tree}");
        assert!(!plan.alone.iter().any(|t| t == tree), "{tree}");
    }
}

#[test]
fn with_one_directory_adds_only_that_one() {
    let plan = plan(&debian_root(), &var(), &var_lib(), &["/opt".to_string()]);
    assert!(plan.trees.iter().any(|t| t == "opt"));
    for other in ["usr/local", "var/lib/sss"] {
        assert!(!plan.trees.iter().any(|t| t == other), "{other}");
    }
    assert!(plan.alone.iter().any(|t| t == "var/lib/sss"), "sss made empty");
}

/// The copy has nothing of a `/opt` that is a link, nor of one that is not
/// there: asked for by name, that is told and not passed over.
#[test]
fn a_with_directory_that_is_a_link_or_missing_is_told() {
    let with = ["/opt", "/usr/local", "/var/lib/sss"].map(String::from);
    let from = tempfile::tempdir().expect("a directory");
    for dir in &with {
        std::fs::create_dir_all(from.path().join(&dir[1..])).expect("mkdir");
    }
    let of = |root: &[(String, Kind)]| {
        ahead::with_there(from.path(), &plan(root, &var(), &var_lib(), &with), &with)
    };
    let mut root = debian_root();
    assert_eq!(of(&root), Ok(()));
    root.iter_mut().filter(|(name, _)| name == "opt").for_each(|entry| entry.1 = Kind::Link);
    let refused = of(&root).expect_err("a link");
    assert_eq!(refused.id, "init-option");
    assert!(refused.text.starts_with("/opt is a link or not there"), "{refused}");
    root.retain(|(name, _)| name != "opt");
    assert_eq!(of(&root).expect_err("nothing there").id, "init-option");
    let none = plan(&root, &var(), &var_lib(), &[]);
    assert_eq!(ahead::with_there(from.path(), &none, &[]), Ok(()));
    // The plan always has a tree for /usr/local, there or not.
    let local = from.path().join("usr/local");
    std::fs::remove_dir(&local).expect("rmdir");
    let refused = of(&debian_root()).expect_err("no /usr/local");
    assert!(refused.text.starts_with("/usr/local is a link or not there"), "{refused}");
    std::os::unix::fs::symlink("../opt", &local).expect("symlink");
    assert_eq!(of(&debian_root()).expect_err("a link").id, "init-option");
    let source = include_str!("clone.rs");
    let at = |text: &str| source.find(text).unwrap_or_else(|| panic!("{text}"));
    assert!(
        at("ahead::with_there(Path::new(\"/\"), &plan, with)?;")
            < at("new_password(&shadow, ask)?;")
    );
}

#[test]
fn a_name_tar_would_read_as_an_option_is_skipped() {
    let root = entries(&[("--to-command=x", Kind::Dir), ("-C", Kind::Link), ("usr", Kind::Dir)]);
    let plan = plan(&root, &[], &entries(&[("-x", Kind::Dir)]), &[]);
    assert_eq!(plan.trees, ["usr"]);
    assert!(plan.alone.is_empty(), "{:?}", plan.alone);
}

#[test]
fn the_reading_tar_reads_only_the_walked_list_with_rd31s_flags() {
    let args = create_args();
    for flag in [
        "--xattrs",
        "--xattrs-include=*",
        "--acls",
        "--sparse",
        "--one-file-system",
        "--numeric-owner",
        "--no-recursion",
        "--null",
        "--verbatim-files-from",
        "--files-from=-",
    ] {
        assert!(args.iter().any(|arg| arg == flag), "{flag}");
    }
    assert!(!args.iter().any(|arg| arg.starts_with("--selinux")), "RD31: no --selinux");
    assert!(!args.iter().any(|arg| !arg.starts_with('-')), "no name on the command line");
}

#[test]
fn the_exclusions_cover_what_lies_below() {
    for path in [
        "etc/fstab",
        "boot/grub",
        "boot/grub/grub.cfg",
        "boot/grub2/grubenv",
        "boot/loader/entries/x.conf",
        "boot/efi/EFI",
        "var/lib/sss/db/cache_example.com.ldb",
        "var/lib/sss/secrets/secrets.ldb",
        "var/lib/sss/mc/passwd",
        "usr/local/bin",
    ] {
        assert!(excluded(path, false), "{path}");
    }
    for path in [
        "etc/fstab.d",
        "boot/grubby",
        "usr/localx",
        "usr/lib",
        "var/lib/sss",
        "var/lib/sss/db/config.ldb",
        // Copied empty: sssd does not make them.
        "var/lib/sss/secrets",
        "var/lib/sss/mc",
        "var/lib/sss/mcx",
    ] {
        assert!(!excluded(path, false), "{path}");
    }
    assert!(!excluded("usr/local/bin", true), "--with /usr/local");
}

/// `--with /var/lib/sss` lists sssd's `secrets` and `mc`, each as a directory
/// with nothing below it.
#[test]
fn sssds_secret_directories_are_copied_empty() {
    let from = tempfile::tempdir().expect("a directory");
    let sss = from.path().join("var/lib/sss");
    for dir in ["db", "mc", "secrets/sub"] {
        std::fs::create_dir_all(sss.join(dir)).expect("made");
    }
    for file in ["db/config.ldb", "db/cache_x.ldb", "mc/passwd", "secrets/secrets.ldb"] {
        std::fs::write(sss.join(file), "x").expect("written");
    }
    let plan = Plan { trees: vec!["var/lib/sss".into()], alone: Vec::new() };
    let mut listed = names(&walked(&from, &plan));
    listed.sort();
    let kept = ["", "/db", "/db/config.ldb", "/mc", "/secrets"];
    assert_eq!(listed, kept.map(|name| format!("var/lib/sss{name}")));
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
    // Root's modes on the way, as a decoy has them, whatever the umask.
    for way in ["usr", "usr/lib", "usr/lib/systemd"] {
        let at = dir.path().join(way);
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    dir
}

/// This program's file at `origin`, in a folder of its own on the volume.
fn place(origin: &Path) {
    std::fs::create_dir_all(origin.parent().expect("a parent")).expect("mkdir");
    std::fs::write(origin, b"program").expect("write");
}

/// This test's account, in root's place for [`install_as`].
fn mine() -> (u32, u32) {
    (rustix::process::geteuid().as_raw(), rustix::process::getegid().as_raw())
}

/// [`settle`] as `init_by` runs it: the program is told by its file as it
/// was at the start.
fn settled(volume: &Path, origin: &Path) -> Result<(), Refusal> {
    let top = crate::volume_files::Top::open(volume).expect("the top");
    settle(volume, &top, crate::init_nixos::program_id(origin).expect("the program"))
}

#[test]
fn the_hook_goes_where_the_copys_systemd_runs_it_and_passes_activates_check() {
    use std::os::unix::fs::PermissionsExt;
    let volume = copied_system();
    let hooks = volume.path().join("usr/lib/systemd/system-shutdown");
    assert!(!hooks.exists(), "Debian ships no hook directory");
    let origin = volume.path().join("new/nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init bytes", mine()).expect("installed");
    let hook = hooks.join("nails-power-off");
    assert_eq!(std::fs::read(&hook).expect("the hook"), b"init bytes");
    assert_eq!(std::fs::metadata(&hook).expect("its mode").permissions().mode() & 0o777, 0o755);
    assert!(check(volume.path(), b"init bytes").is_ok(), "the check needs no link");
    settled(volume.path(), &origin).expect("settled");
    let sbin = volume.path().join("usr/local/sbin");
    assert_eq!(std::fs::read(sbin.join("nails-init")).expect("nails-init"), b"init bytes");
    assert_eq!(std::fs::read(sbin.join("nails")).expect("the program"), b"program");
    assert_eq!(
        std::fs::read_link(volume.path().join("nails")).expect("the link"),
        Path::new("usr/local/sbin/nails")
    );
    assert!(check(volume.path(), b"init bytes").is_ok());
    // What activate would refuse, init refuses too.
    assert_eq!(check(volume.path(), b"other").err().map(|r| r.id), Some("kernel-hook"));
    std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    assert_eq!(check(volume.path(), b"init bytes").err().map(|r| r.id), Some("kernel-hook"));
    std::fs::remove_file(volume.path().join("usr/lib/systemd/systemd")).expect("unlink");
    assert_eq!(check(volume.path(), b"init bytes").err().map(|r| r.id), Some("kernel-init"));
}

/// `init --clone` refuses a copy whose kernel configuration would not start
/// the lockdown module, as `activate` would, before the first entry.
#[test]
fn the_copy_s_kernel_must_start_the_lockdown_module() {
    let volume = copied_system();
    let origin = volume.path().join("new/nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init bytes", mine()).expect("installed");
    assert!(check(volume.path(), b"init bytes").is_ok(), "no configuration passes");
    let boot = volume.path().join("boot");
    let release = std::fs::read_dir(&boot).expect("boot").find_map(|entry| {
        let name = entry.expect("an entry").file_name().into_string().expect("a name");
        name.strip_prefix("vmlinuz-").map(str::to_string)
    });
    let config = boot.join(format!("config-{}", release.expect("a kernel")));
    std::fs::write(&config, "# CONFIG_SECURITY_LOCKDOWN_LSM is not set\n").expect("write");
    let refused = check(volume.path(), b"init bytes").expect_err("refused");
    assert_eq!(refused.id, "kernel-lockdown-lsm");
    assert!(refused.text.contains("run init --clone again"), "{}", refused.text);
}

#[test]
fn an_automount_point_is_told_without_mounting_it() {
    // No automount can be made here; a plain directory and a missing path.
    let dir = tempfile::tempdir().expect("a directory");
    assert!(!automount(dir.path()).expect("looked at"));
    assert!(automount(&dir.path().join("missing")).is_err());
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
        ("etc/crypttab.initramfs", "crypttab"),
        ("etc/clonetab", "clonetab"),
        ("etc/veritytab", "veritytab"),
        ("etc/integritytab", "integritytab"),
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

fn tar() -> String {
    let found = nails_sys::tools::find(None, "tar");
    found.expect("GNU tar on the test host").to_string_lossy().into_owned()
}

fn walked(from: &tempfile::TempDir, plan: &Plan) -> Vec<u8> {
    walk(from.path(), plan).expect("walked")
}

fn names(list: &[u8]) -> Vec<String> {
    list.split(|b| *b == 0)
        .filter(|n| !n.is_empty())
        .map(|n| String::from_utf8_lossy(n).into_owned())
        .collect()
}

#[test]
fn the_copy_keeps_the_allowlist_and_leaves_the_rest_empty() {
    let from = tempfile::tempdir().expect("a directory");
    let into = tempfile::tempdir().expect("a directory");
    source_tree(from.path());
    // A program its users run but cannot read, as the window's are, stays one.
    let tool = std::os::unix::fs::PermissionsExt::from_mode(0o711);
    std::fs::set_permissions(from.path().join("usr/bin/tool"), tool).expect("chmod");
    let list = |path: &str| listing(&from.path().join(path).to_string_lossy()).expect("listed");
    let plan = plan(&list(""), &list("var"), &list("var/lib"), &[]);
    copy(&tar(), &walked(&from, &plan), from.path(), into.path(), &crate::Cancel::default())
        .expect("copied");
    let at = |path: &str| into.path().join(path);
    let mode = std::os::unix::fs::MetadataExt::mode(&at("usr/bin/tool").metadata().expect("stat"));
    assert_eq!(mode & 0o7777, 0o711, "the copy keeps the mode");
    for kept in ["usr/bin/tool", "etc/hosts", "var/lib/dpkg/status", "var/lib/systemd/timers/stamp"]
    {
        assert!(at(kept).is_file(), "{kept} is copied");
    }
    for left in [
        "usr/local",
        "etc/fstab",
        "etc/crypttab",
        "etc/crypttab.initramfs",
        "etc/clonetab",
        "etc/veritytab",
        "etc/integritytab",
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
    copy(&tar(), &walked(&from, &with), from.path(), into.path(), &crate::Cancel::default())
        .expect("copied");
    let list = names(&walked(&from, &with));
    assert_eq!(list.iter().filter(|n| *n == "usr/local").count(), 1, "usr/local once");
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
    assert!(
        copy(&tar(), b"missing-member\0", from.path(), into.path(), &crate::Cancel::default())
            .is_err()
    );
}

#[test]
fn a_nixos_system_is_told_to_install_a_configuration() {
    let from = tempfile::tempdir().expect("a directory");
    source_tree(from.path());
    let plan = plan_with(&from, &[]);
    std::fs::write(from.path().join("etc/NIXOS"), "").expect("write");
    let refused = check_source(from.path(), RELEASE, &plan).expect_err("NixOS");
    assert_eq!(refused.id, "clone-source");
    assert!(refused.text.contains("`init <flake directory>#<configuration>`"), "{}", refused.text);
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
fn every_entry_read_from_skel_is_the_accounts() {
    let skel = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(skel.path().join(".config/app")).expect("mkdir");
    std::fs::write(skel.path().join(".config/app/settings"), "x").expect("write");
    // Ids no test runner has: only tar's flags can put them there.
    let mut read = Command::new(tar())
        .args(skel_args(skel.path(), 54321, 54322))
        .stdout(Stdio::piped())
        .spawn()
        .expect("tar reads");
    let listed = Command::new(tar())
        .args(["-t", "-v", "--numeric-owner", "-f", "-"])
        .stdin(read.stdout.take().expect("its pipe"))
        .output()
        .expect("tar lists");
    assert!(read.wait().expect("tar ends").success() && listed.status.success());
    let listed = String::from_utf8(listed.stdout).expect("text");
    assert_eq!(listed.lines().count(), 4, "{listed}");
    for line in listed.lines() {
        assert_eq!(line.split_whitespace().nth(1), Some("54321/54322"), "{line}");
    }
}

#[test]
#[allow(unsafe_code)]
fn a_held_package_lock_refuses_by_the_kernels_answer() {
    use std::os::fd::AsRawFd;
    let dir = tempfile::tempdir().expect("a directory");
    let lock = dir.path().join("lock-frontend");
    std::fs::write(&lock, "").expect("write");
    let paths = [("lock-frontend", BUSY), ("missing", BUSY)];
    let none = || None;
    assert!(check_idle_in(dir.path(), &paths, none).is_ok(), "an unlocked file and a missing one");
    // Another open file of this process holds a write lock, as dpkg's would.
    let holder = std::fs::OpenOptions::new().read(true).write(true).open(&lock).expect("open");
    // SAFETY: zero is a valid flock; the descriptor is open.
    let mut held: libc::flock = unsafe { std::mem::zeroed() };
    held.l_type = libc::F_WRLCK as libc::c_short;
    held.l_whence = libc::SEEK_SET as libc::c_short;
    // SAFETY: an open descriptor and a filled `flock`.
    let done = unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_OFD_SETLK, &held) };
    assert_eq!(done, 0, "the lock is taken");
    assert_eq!(check_idle_in(dir.path(), &paths, none).err().map(|r| r.id), Some("clone-busy"));
    // Released by hand: a child another test forks at this moment holds a
    // copy of the descriptor, which would keep the lock past a close.
    held.l_type = libc::F_UNLCK as libc::c_short;
    // SAFETY: an open descriptor and a filled `flock`.
    let done = unsafe { libc::fcntl(holder.as_raw_fd(), libc::F_OFD_SETLK, &held) };
    assert_eq!(done, 0, "the lock is given back");
    drop(holder);
    assert!(check_idle_in(dir.path(), &paths, none).is_ok(), "released");
    // Any error but a missing file refuses.
    let through_a_file = [("lock-frontend/x", BUSY)];
    assert_eq!(
        check_idle_in(dir.path(), &through_a_file, none).err().map(|r| r.id),
        Some("clone-busy")
    );
    // A flock, as snapd holds one, is seen too.
    let flocked = std::fs::File::open(&lock).expect("open");
    rustix::fs::flock(&flocked, rustix::fs::FlockOperation::LockExclusive).expect("flock");
    assert_eq!(check_idle_in(dir.path(), &paths, none).err().map(|r| r.id), Some("clone-busy"));
    rustix::fs::flock(&flocked, rustix::fs::FlockOperation::Unlock).expect("unlock");
}

#[test]
fn pacmans_lock_refuses() {
    let root = tempfile::tempdir().expect("a directory");
    let lock = root.path().join("var/lib/pacman/db.lck");
    std::fs::create_dir_all(lock.parent().expect("a parent")).expect("mkdir");
    assert!(check_idle(root.path()).is_ok(), "no lock");
    // pacman holds no lock on it: the file being there is the lock.
    std::fs::write(&lock, "").expect("write");
    assert_eq!(check_idle(root.path()).err().map(|r| r.id), Some("clone-busy"));
}

#[test]
fn a_running_snapd_refuses_and_says_how_to_stop_it() {
    // snapd holds its state lock for as long as it runs, so a copy taken
    // then may hold a change half done.
    let dir = tempfile::tempdir().expect("a directory");
    let lock = dir.path().join("state.lock");
    std::fs::write(&lock, "").expect("write");
    let holder = std::fs::File::open(&lock).expect("open");
    rustix::fs::flock(&holder, rustix::fs::FlockOperation::LockExclusive).expect("flock");
    let snapd = LOCKS.iter().find(|(path, _)| path.contains("snapd")).expect("snapd's lock");
    assert_eq!(snapd.0, "/var/lib/snapd/state.lock");
    let refusal =
        check_idle_in(dir.path(), &[("state.lock", snapd.1)], || None).expect_err("refused");
    assert_eq!(refusal.id, "clone-busy");
    assert!(refusal.text.contains("systemctl stop snapd.socket snapd.service"), "{}", refusal.text);
}

#[test]
fn only_an_empty_volume_takes_a_clone() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("usr/local/sbin")).expect("mkdir");
    std::fs::write(dir.path().join("nails-kexec"), "").expect("write");
    assert!(check_empty(dir.path()).is_ok(), "the programs and usr/local may be there");
    let blocked = tempfile::tempdir().expect("a directory");
    std::fs::write(blocked.path().join("usr"), "").expect("a file where usr belongs");
    assert_eq!(check_empty(blocked.path()).err().map(|r| r.id), Some("clone-not-empty"));
    for written in ["etc", "usr/lib", "usr/bin", "var", "boot", "bin", "home", "root", "opt"] {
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
    use crate::password::tests::typed;
    let (given, short, none) = (typed("decoy"), typed("near"), Vec::new());
    assert!(answered(&given, &given, "").is_ok());
    assert_eq!(answered(&none, &none, "").err().map(|r| r.id), Some("clone-password"));
    assert_eq!(answered(&given, &short, "").err().map(|r| r.id), Some("clone-password"));
}

#[test]
fn the_decoys_password_is_refused_and_asked_again() {
    use crate::password::tests::{YESCRYPT, typed};
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(root.path().join("etc")).expect("mkdir");
    std::fs::write(root.path().join("etc/shadow"), "root:!:1::::::\n").expect("write");
    std::fs::write(root.path().join("etc/login.defs"), "ENCRYPT_METHOD SHA512\n").expect("write");
    let tools = tempfile::tempdir().expect("a directory");
    let chpasswd = fake_chpasswd(tools.path());
    let input = format!("{chpasswd}.input");
    let accounts = [("root".to_string(), 0, 0, "/root".to_string())];
    let decoy = format!("op:{YESCRYPT}:1::::::\n");
    let run = |names: &[&str]| {
        let mut answers = names.iter().flat_map(|name| [*name, *name]).map(typed);
        let password = new_password(&decoy, |_, clear| {
            let answer = answers.next().ok_or_else(|| io::Error::other("asked too often"))?;
            assert!(answer.iter().all(|byte| clear.push(*byte)));
            Ok(())
        })?;
        lock_and_set(root.path(), &accounts, &chpasswd, &password)
    };
    let refusal = run(&["decoy", "decoy", "decoy"]).expect_err("the decoy's password");
    assert_eq!(refusal.id, "clone-password");
    assert!(refusal.text.contains("opens an account of this computer"), "{}", refusal.text);
    assert!(!Path::new(&input).exists(), "nothing was set");
    run(&["decoy", "hidden"]).expect("another password is taken");
    assert!(Path::new(&input).exists());
    let other = typed("other");
    let unchecked = answered(&other, &other, "op:$1$abc$def:1::::::\n").expect_err("refused");
    assert_eq!(unchecked.id, "clone-password");
}

fn piped(input: &[u8]) -> std::io::PipeReader {
    let (reader, mut writer) = std::io::pipe().expect("a pipe");
    writer.write_all(input).expect("write");
    reader
}

fn read(input: &[u8]) -> std::io::Result<Box<Clear>> {
    use std::os::fd::AsFd;
    let mut clear = Box::new(Clear::new());
    read_password(piped(input).as_fd(), &mut clear)?;
    Ok(clear)
}

#[test]
fn the_password_is_read_a_byte_at_a_time_into_one_buffer() {
    use std::io::Read;
    use std::os::fd::AsFd;
    let reader = piped(b"s3cret\nrest");
    let mut clear = Box::new(Clear::new());
    read_password(reader.as_fd(), &mut clear).expect("read");
    assert_eq!(clear.bytes(), b"s3cret");
    let mut rest = String::new();
    (&reader).read_to_string(&mut rest).ok();
    assert_eq!(rest, "rest", "nothing after the newline is read");
    for cancel in [&b"ab\x03cd\n"[..], b"ab\x1ccd\n", b"ab\x1acd\n"] {
        assert!(read(cancel).is_err(), "Ctrl+C, Ctrl+\\ and Ctrl+Z cancel: {cancel:?}");
    }
    // chpasswd would stumble over it, after the whole copy.
    let nul = read(b"a\0b\n").err().expect("refused");
    assert_eq!(nul.to_string(), password::NUL_BYTE);
    assert!(read(b"no newline").is_err(), "the end refuses");
    let long = vec![b'x'; PASSWORD_MAX + 1];
    assert!(read(&[long.as_slice(), b"\n"].concat()).is_err());
    let full = vec![b'x'; PASSWORD_MAX];
    let read_full = read(&[full.as_slice(), b"\n"].concat()).expect("read");
    assert_eq!(read_full.bytes().len(), PASSWORD_MAX);
}

#[test]
#[allow(unsafe_code)]
fn a_dropped_password_buffer_is_zero() {
    let mut clear = std::mem::ManuallyDrop::new(*read(b"s3cret\n").expect("read"));
    // SAFETY: dropped in place once and never used as a `Clear` again; its
    // bytes are only read.
    unsafe { std::ptr::drop_in_place(&mut *clear) };
    assert!(clear.buf.iter().all(|byte| *byte == 0));
    assert_eq!(clear.len, 0);
}

#[test]
fn every_write_after_the_copy_stays_inside_it() {
    use std::os::unix::fs::symlink;
    let volume = copied_system();
    let decoy = tempfile::tempdir().expect("the system the copy came from");
    std::fs::create_dir_all(decoy.path().join("sbin")).expect("mkdir");
    // The copy holds /usr/local/sbin as an absolute link, as a decoy may.
    std::fs::create_dir_all(volume.path().join("usr/local")).expect("mkdir");
    symlink(decoy.path().join("sbin"), volume.path().join("usr/local/sbin")).expect("symlink");
    let origin = volume.path().join("new/nails");
    place(&origin);
    let refused =
        install_as(volume.path(), &origin, b"init", mine()).expect_err("a link out is refused");
    assert!(refused.text.contains("leads out"), "{}", refused.text);
    let outside: Vec<_> = std::fs::read_dir(decoy.path().join("sbin")).expect("list").collect();
    assert!(outside.is_empty(), "nothing written outside the copy: {outside:?}");
    // The shadow file through a link out is resolved inside the copy too.
    std::fs::create_dir_all(volume.path().join("etc")).expect("mkdir");
    std::fs::write(decoy.path().join("shadow"), "root:$y$x$y:1::::::\n").expect("write");
    symlink(decoy.path().join("shadow"), volume.path().join("etc/shadow")).expect("symlink");
    let _ = strip_hashes(volume.path());
    assert!(std::fs::read_to_string(decoy.path().join("shadow")).expect("read").contains('$'));
}

#[test]
fn a_hash_file_that_cannot_be_read_refuses() {
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("etc/shadow"))
        .expect("a directory where shadow belongs");
    assert!(strip_hashes(root.path()).is_err());
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("etc/security/opasswd")).expect("mkdir");
    assert!(strip_hashes(root.path()).is_err());
}

#[test]
fn a_lock_question_the_kernel_cannot_answer_is_an_error() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("lock");
    std::fs::write(&path, "").expect("write");
    let flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC;
    let fd = rustix::fs::open(&path, flags, rustix::fs::Mode::empty()).expect("open");
    assert!(lock_held(&fd).is_err(), "an O_PATH descriptor holds no lock to ask about");
}

#[test]
fn a_shadow_file_keeps_its_owner_and_mode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("etc")).expect("mkdir");
    let shadow = root.path().join("etc/shadow");
    std::fs::write(&shadow, "root:$y$a$b:1::::::\n").expect("write");
    std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o640)).expect("chmod");
    strip_hashes(root.path()).expect("stripped");
    let meta = std::fs::metadata(&shadow).expect("stat");
    assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
    assert_eq!(meta.uid(), rustix::process::getuid().as_raw());
}

#[test]
fn every_hash_file_of_the_copy_loses_its_hashes() {
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("etc/security")).expect("mkdir");
    for file in HASH_FILES {
        std::fs::write(root.path().join(file), "root:$y$j9T$a$b:20000::::::\n").expect("write");
    }
    std::fs::write(root.path().join("etc/security/opasswd"), "op:1000:1:$6$old\n").expect("write");
    strip_hashes(root.path()).expect("stripped");
    for file in HASH_FILES {
        let text = std::fs::read_to_string(root.path().join(file)).expect("read");
        assert!(!text.contains('$'), "{file}: {text}");
    }
    assert_eq!(std::fs::read(root.path().join("etc/security/opasswd")).expect("read"), b"");
    let bare = tempfile::tempdir().expect("a directory");
    assert!(strip_hashes(bare.path()).is_ok(), "missing files are no hashes");
}

#[test]
fn the_walk_lists_the_allowlist_once_and_leaves_out_the_exclusions() {
    let from = tempfile::tempdir().expect("a directory");
    source_tree(from.path());
    let list = names(&walked(&from, &plan_with(&from, &[])));
    for kept in ["usr", "usr/bin/tool", "etc/hosts", "var/lib/dpkg/status", "bin", "var/log", "opt"]
    {
        assert_eq!(list.iter().filter(|n| *n == kept).count(), 1, "{kept}");
    }
    for left in [
        "usr/local",
        "usr/local/bin/agent",
        "etc/fstab",
        "boot/grub",
        "var/log/syslog",
        "opt/vendor",
    ] {
        assert!(!list.iter().any(|n| n == left), "{left}");
    }
}

#[test]
fn the_directories_init_makes_are_roots_whatever_the_umask() {
    use std::os::unix::fs::PermissionsExt;
    let volume = copied_system();
    for dir in ["usr/local/sbin", "usr/lib/systemd/system-shutdown"] {
        let at = volume.path().join(dir);
        std::fs::create_dir_all(&at).expect("mkdir");
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    }
    std::fs::set_permissions(
        volume.path().join("usr/local"),
        std::fs::Permissions::from_mode(0o777),
    )
    .expect("chmod");
    let origin = volume.path().join("new/nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init", mine()).expect("installed");
    for dir in ["usr/local", "usr/local/sbin", "usr/lib/systemd/system-shutdown"] {
        let mode = std::fs::metadata(volume.path().join(dir)).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "{dir}");
    }
}

#[test]
fn a_listing_leaves_the_directorys_access_time() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("x"), "x").expect("write");
    let old = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec { tv_sec: 946_684_800, tv_nsec: 0 },
        last_modification: rustix::fs::Timespec { tv_sec: 946_684_900, tv_nsec: 0 },
    };
    rustix::fs::utimensat(rustix::fs::CWD, dir.path(), &old, rustix::fs::AtFlags::empty())
        .expect("set the times");
    listing(&dir.path().to_string_lossy()).expect("listed");
    let atime = std::fs::metadata(dir.path()).expect("stat").atime();
    assert_eq!(atime, 946_684_800, "relatime would have stamped a read without O_NOATIME");
}

#[test]
fn the_systems_own_lock_files_and_markers_are_asked() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().expect("a directory");
    assert!(check_idle(root.path()).is_ok(), "none there");
    // rpm's lock at Fedora 44's place, held.
    let lock = root.path().join("usr/lib/sysimage/rpm/.rpm.lock");
    std::fs::create_dir_all(lock.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&lock, "").expect("write");
    let held = std::fs::File::open(&lock).expect("open");
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).expect("flock");
    assert_eq!(check_idle(root.path()).err().map(|r| r.text), Some(BUSY.to_string()));
    rustix::fs::flock(&held, rustix::fs::FlockOperation::Unlock).expect("unlock");
    assert!(check_idle(root.path()).is_ok(), "released");
    for (marker, text) in MARKERS {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join(marker.trim_start_matches('/'));
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        symlink("/nowhere", &at).expect("a dangling link");
        assert_eq!(
            check_idle(root.path()).err().map(|r| r.text),
            Some(text.to_string()),
            "{marker}"
        );
    }
    // A marker that cannot be looked at refuses: a file where its directory belongs.
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("var/lib")).expect("mkdir");
    std::fs::write(root.path().join("var/lib/pacman"), "").expect("a file");
    assert_eq!(check_idle(root.path()).err().map(|r| r.id), Some("clone-busy"));
}

#[test]
fn look_tells_kinds_modes_and_devices_without_following_by_default() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("f");
    std::fs::write(&file, "x").expect("write");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o751)).expect("chmod");
    symlink("f", dir.path().join("l")).expect("symlink");
    let at = look(&file, false).expect("look");
    assert!(at.file && !at.dir && !at.link);
    assert_eq!(at.mode, 0o751);
    let dev = std::fs::metadata(&file).expect("stat").dev();
    assert_eq!(at.dev, (rustix::fs::major(dev), rustix::fs::minor(dev)));
    assert!(look(&dir.path().join("l"), false).expect("look").link);
    assert!(look(&dir.path().join("l"), true).expect("look").file, "followed");
    assert!(look(dir.path(), false).expect("look").dir);
    assert!(look(&dir.path().join("missing"), false).is_err());
}

#[test]
fn the_way_to_a_lock_file_is_looked_at_directory_by_directory() {
    let root = tempfile::tempdir().expect("a directory");
    assert_eq!(way_in(root.path(), "/var/lib/dpkg/lock").ok(), Some(false), "var missing");
    std::fs::create_dir_all(root.path().join("var/lib/dpkg")).expect("mkdir");
    assert_eq!(way_in(root.path(), "/var/lib/dpkg/lock").ok(), Some(true));
    assert_eq!(way_in(root.path(), "/system-update").ok(), Some(true), "no directory on the way");
    // A file on the way is no automount point: the open after it fails instead.
    std::fs::write(root.path().join("var/lib/pacman"), "").expect("a file");
    assert_eq!(way_in(root.path(), "/var/lib/pacman/db.lck").ok(), Some(true));
}

/// Once before the questions, so a system at work is refused before anything
/// is asked, and again right before the copy, since the questions may wait for
/// long: each time after a walk, and no other step comes between the last busy
/// check and the copy.
#[test]
fn the_busy_check_comes_after_the_walk_and_before_the_copy() {
    let source = include_str!("clone.rs");
    let idle = "check_idle(Path::new(\"/\"))?;";
    assert_eq!(source.matches(idle).count(), 2);
    let at = |text: &str| source.find(text).unwrap_or_else(|| panic!("{text}"));
    let (first, last) = (at(idle), source.rfind(idle).expect("the second"));
    let asked = at("new_password(&shadow, ask)?;");
    assert!(at("let found = walk(Path::new(\"/\"), &plan)") < first && first < asked);
    let walked = at("let list = walk(Path::new(\"/\"), &plan)");
    let copied = at("copy(tar, &list, Path::new(\"/\"), &root, &cancel)");
    assert!(asked < walked && walked < last && last < copied);
    let between = source.get(last + idle.len()..copied).expect("the text between");
    assert!(!between.contains(';'), "{between}");
    // What the databases said before that walk is compared right after the copy.
    let before = at("let databases = busy::databases(Path::new(\"/\"))?;");
    assert!(asked < before && before < walked);
    let after = at("busy::unchanged(Path::new(\"/\"), &databases).map_err(partial)?;");
    assert!(copied < after && after < at("homes(tar, &root, &accounts)"));
}

/// A package manager that starts after the last busy check and is done before
/// the copy ends holds no lock at either look: its database tells.
#[test]
fn a_package_manager_that_ran_during_the_copy_refuses_it() {
    use std::os::unix::fs::MetadataExt;
    let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(946_684_800);
    let status = "var/lib/dpkg/status";
    let places = [
        status,
        "var/lib/rpm/rpmdb.sqlite",
        "usr/lib/sysimage/rpm/rpmdb.sqlite",
        "var/lib/pacman/local",
    ];
    for place in places {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join(place);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        let empty = busy::databases(root.path()).expect("no database");
        if place.ends_with("local") {
            std::fs::create_dir(&at).expect("mkdir");
        } else {
            std::fs::write(&at, "old").expect("write");
        }
        // As dpkg, rpm and pacman write: a new file, the same file, an entry.
        let age = |path: &Path| {
            std::fs::File::open(path).expect("open").set_modified(long_ago).expect("aged");
        };
        age(&at);
        let before = busy::databases(root.path()).expect("read");
        assert_eq!(busy::unchanged(root.path(), &before), Ok(()), "{place}");
        if place == status {
            let new = root.path().join("var/lib/dpkg/status-new");
            std::fs::write(&new, "new").expect("write");
            age(&new);
            std::fs::rename(&new, &at).expect("rename");
        } else if place.ends_with("local") {
            std::fs::create_dir(at.join("new-1.0-1")).expect("mkdir");
        } else {
            let inode = std::fs::metadata(&at).expect("stat").ino();
            std::fs::write(&at, "new").expect("write");
            assert_eq!(std::fs::metadata(&at).expect("stat").ino(), inode, "the same file");
        }
        for seen in [&before, &empty] {
            let refused = busy::unchanged(root.path(), seen).expect_err(place);
            assert_eq!(refused.id, "clone-copy", "{place}");
            assert_eq!(refused.text, "a package manager ran during the copy");
        }
    }
    // One still at work when the copy ends may not have written yet.
    let root = tempfile::tempdir().expect("a directory");
    let lock = root.path().join("var/lib/dpkg/lock-frontend");
    std::fs::create_dir_all(lock.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&lock, "").expect("write");
    let before = busy::databases(root.path()).expect("read");
    let held = std::fs::File::open(&lock).expect("open");
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).expect("flock");
    let refused = busy::unchanged(root.path(), &before).expect_err("at work");
    assert_eq!((refused.id, refused.text.as_str()), ("clone-copy", BUSY));
    rustix::fs::flock(&held, rustix::fs::FlockOperation::Unlock).expect("unlock");
    assert_eq!(busy::unchanged(root.path(), &before), Ok(()), "done, with nothing changed");
}

/// Arch keeps its package database in `/var/lib/pacman`, GDM's state in
/// `gdm` (not Debian's `gdm3`), iwd's Wi-Fi networks and dhcpcd's DUID: the
/// copy keeps them, or the hidden system would lose them.
#[test]
fn an_arch_copy_keeps_pacman_s_database() {
    use Kind::Dir;
    let arch = entries(&[
        ("dhcpcd", Dir),
        ("gdm", Dir),
        ("iwd", Dir),
        ("machines", Dir),
        ("pacman", Dir),
        ("systemd", Dir),
    ]);
    let plan = plan(&debian_root(), &var(), &arch, &[]);
    let want = [
        "boot",
        "etc",
        "usr",
        "var/lib/dhcpcd",
        "var/lib/gdm",
        "var/lib/iwd",
        "var/lib/pacman",
        "var/lib/systemd",
    ];
    assert_eq!(plan.trees, want);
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
    assert!(set_passwords(CHPASSWD, root.path(), &names, &Clear::new()).is_err(), "no login.defs");
    std::fs::create_dir(root.path().join("etc")).expect("etc");
    std::fs::write(root.path().join("etc/login.defs"), "ENCRYPT_METHOD DES\n").expect("login.defs");
    let refused =
        set_passwords(CHPASSWD, root.path(), &names, &Clear::new()).expect_err("DES refuses");
    assert!(refused.to_string().contains("ENCRYPT_METHOD DES"), "{refused}");
}

#[test]
fn the_copy_s_usr_keeps_this_system_s_time() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (from, to) = (dir.path().join("from"), dir.path().join("to"));
    std::fs::create_dir(&from).expect("from");
    std::fs::create_dir(&to).expect("to");
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_123);
    std::fs::File::open(&from).expect("open").set_modified(old).expect("an old time");
    std::fs::write(to.join("new"), "").expect("a write into to");
    same_usr_time(&from, &to).expect("set");
    assert_eq!(std::fs::metadata(&to).unwrap().modified().unwrap(), old);
    assert!(same_usr_time(&dir.path().join("gone"), &to).is_err());
}

#[test]
fn an_image_based_system_is_refused() {
    let root = tempfile::tempdir().expect("a directory");
    assert!(image_based(root.path()).is_ok());
    for mark in IMAGE_BASED {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path().join(mark);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
        std::fs::write(&at, "").expect("the mark");
        assert_eq!(
            image_based(root.path()).expect_err("refused").id,
            "clone-image-based",
            "{mark}"
        );
    }
    let root = tempfile::tempdir().expect("a directory");
    std::fs::write(root.path().join("run"), "").expect("run as a file");
    assert!(image_based(root.path()).is_err(), "a mark that cannot be looked at");
}

#[test]
fn init_installs_keeps_the_usr_time_relabels_and_then_checks() {
    let source = include_str!("clone.rs");
    let at = |text: &str| source.find(text).unwrap_or_else(|| panic!("{text}"));
    let steps = [
        "install(&root, origin, &init)?;",
        "same_usr_time(Path::new(\"/usr\"), &root.join(\"usr\"))",
        "crate::selinux::relabel(&root).map_err(partial)?;",
        "check(&root, &init)?;",
    ];
    let places: Vec<usize> = steps.iter().map(|step| at(step)).collect();
    assert!(places.windows(2).all(|pair| pair[0] < pair[1]), "{places:?}");
    for step in steps {
        assert_eq!(source.matches(step).count(), 1, "{step}");
    }
}

#[test]
fn login_defs_is_read_inside_the_copy() {
    let root = tempfile::tempdir().expect("a directory");
    let outside = tempfile::tempdir().expect("a directory");
    std::fs::write(outside.path().join("login.defs"), "ENCRYPT_METHOD YESCRYPT\n").expect("write");
    std::fs::create_dir(root.path().join("etc")).expect("etc");
    std::os::unix::fs::symlink(
        outside.path().join("login.defs"),
        root.path().join("etc/login.defs"),
    )
    .expect("a link out of the copy");
    let names = ["op".to_string()];
    assert!(
        set_passwords(CHPASSWD, root.path(), &names, &Clear::new()).is_err(),
        "a link is not followed"
    );
}

/// A file, a link to it and a link to nothing in a new directory.
fn links() -> tempfile::TempDir {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("f"), "text").expect("write");
    std::fs::create_dir(dir.path().join("d")).expect("mkdir");
    symlink("f", dir.path().join("l")).expect("symlink");
    symlink("d", dir.path().join("ld")).expect("symlink");
    symlink("nowhere", dir.path().join("dangling")).expect("symlink");
    dir
}

#[test]
fn a_link_itself_is_no_automount_point_and_is_not_followed() {
    let dir = links();
    assert!(!automount(&dir.path().join("dangling")).expect("the link is looked at"));
}

#[test]
fn a_tree_that_is_a_link_is_not_entered() {
    let dir = links();
    let plan = Plan { trees: vec!["ld".into()], alone: Vec::new() };
    assert!(walk(dir.path(), &plan).is_err());
}

#[test]
fn the_walk_leaves_a_directorys_access_time() {
    use std::os::unix::fs::MetadataExt;
    let from = tempfile::tempdir().expect("a directory");
    let tree = from.path().join("tree");
    std::fs::create_dir(&tree).expect("mkdir");
    std::fs::write(tree.join("x"), "x").expect("write");
    let old = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec { tv_sec: 946_684_800, tv_nsec: 0 },
        last_modification: rustix::fs::Timespec { tv_sec: 946_684_900, tv_nsec: 0 },
    };
    rustix::fs::utimensat(rustix::fs::CWD, &tree, &old, rustix::fs::AtFlags::empty())
        .expect("set the times");
    walk(from.path(), &Plan { trees: vec!["tree".into()], alone: Vec::new() }).expect("walked");
    assert_eq!(std::fs::metadata(&tree).expect("stat").atime(), 946_684_800);
}

#[test]
fn the_copys_root_is_a_directory_and_resolves_inside_one_mount() {
    use rustix::fs::ResolveFlags;
    let dir = links();
    assert!(InRoot::open(&dir.path().join("f")).is_err());
    assert_eq!(
        InRoot::resolve(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV
    );
}

#[test]
fn a_read_in_the_copy_gives_the_files_bytes_and_follows_no_link() {
    let dir = links();
    let copy = InRoot::open(dir.path()).expect("open");
    assert_eq!(copy.read("f").expect("read"), Some(b"text".to_vec()));
    assert_eq!(copy.read("missing").expect("read"), None);
    assert!(copy.read("l").is_err(), "a link is not followed");
    let through_a_file = copy.dir("f/x").expect_err("a file is on the way");
    assert_eq!(through_a_file.kind(), std::io::ErrorKind::NotADirectory);
}

#[test]
fn a_look_in_the_copy_fails_on_an_error_other_than_a_missing_name() {
    let dir = links();
    let copy = InRoot::open(dir.path()).expect("open");
    assert!(copy.exists("f").expect("looked"));
    assert!(!copy.exists("missing").expect("looked"));
    let through_a_file = copy.exists("f/x").expect_err("a file is on the way");
    assert_eq!(through_a_file.kind(), std::io::ErrorKind::NotADirectory);
}

#[test]
fn a_plain_way_has_no_link_or_nothing_there_yet() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("usr/bin")).expect("mkdir");
    std::fs::write(dir.path().join("usr/f"), "text").expect("write");
    std::os::unix::fs::symlink("bin", dir.path().join("usr/sbin")).expect("link");
    let copy = InRoot::open(dir.path()).expect("open");
    for rel in ["usr", "usr/bin", "usr/f", "usr/sbin", "usr/missing", "missing", "missing/x"] {
        copy.plain_way(rel).expect(rel);
    }
}

#[test]
fn a_link_to_anything_but_a_directory_beside_it_is_no_plain_way() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("usr/bin/deep")).expect("mkdir");
    std::fs::write(dir.path().join("usr/f"), "text").expect("write");
    let copy = InRoot::open(dir.path()).expect("open");
    // `../usr/bin` ends beside the link, but leaves its directory on the way.
    for to in ["/usr/bin", "../usr/bin", "..", "bin/deep", "f", "missing"] {
        let link = dir.path().join("usr/l");
        std::os::unix::fs::symlink(to, &link).expect("link");
        let refused = copy.plain_way("usr/l").expect_err(to).to_string();
        assert_eq!(refused, "usr/l in the copy is a link that leads out of its directory", "{to}");
        std::fs::remove_file(&link).expect("unlink");
    }
}

/// Only a missing parent is a plain way. A socket in its place fails the
/// look as no directory (`O_DIRECTORY`); an open for reading would fail
/// with another error (`ENXIO`), and one of a pipe would wait for a writer.
#[test]
fn a_parent_that_is_no_directory_is_no_plain_way() {
    let dir = tempfile::tempdir().expect("a directory");
    let _socket = std::os::unix::net::UnixListener::bind(dir.path().join("s")).expect("a socket");
    let copy = InRoot::open(dir.path()).expect("open");
    let refused = copy.plain_way("s/x").expect_err("a socket is on the way");
    assert_eq!(refused.kind(), std::io::ErrorKind::NotADirectory);
}

/// The walk to a directory only looks at the directories on its way
/// (`O_PATH`): one this user may not read is no obstacle. Root reads every
/// directory, so the test proves nothing there and is skipped.
#[test]
fn a_directory_on_the_way_needs_no_read_permission() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = links();
    let closed = dir.path().join("d");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o300)).expect("chmod");
    let copy = InRoot::open(dir.path()).expect("open");
    let made = copy.dir("d/made");
    let found = copy.dir("d/made");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    made.expect("made below a directory this user cannot read");
    found.expect("found below a directory this user cannot read");
    assert!(dir.path().join("d/made").is_dir());
}

#[test]
fn a_write_that_does_not_keep_takes_the_new_mode() {
    use std::os::unix::fs::PermissionsExt;
    let dir = links();
    let copy = InRoot::open(dir.path()).expect("open");
    let mode = || std::fs::metadata(dir.path().join("f")).expect("stat").permissions().mode();
    std::fs::set_permissions(dir.path().join("f"), std::fs::Permissions::from_mode(0o600))
        .expect("chmod");
    copy.write("f", b"new", 0o755, false).expect("written");
    assert_eq!(mode() & 0o7777, 0o755);
}

#[test]
fn a_reading_tar_that_fails_fails_the_copy_from_the_volume() {
    let into = tempfile::tempdir().expect("a directory");
    let args = ["-c", "-f", "-", "/nonexistent-member"].map(String::from);
    assert!(copy_from(&tar(), &args, into.path()).is_err());
}

#[test]
fn a_password_that_never_ends_in_a_newline_is_no_password() {
    let refused = read(b"ab").err().expect("refused");
    assert_eq!(refused.to_string(), "no password given");
}

#[test]
fn the_terminal_loses_its_echo_and_signal_keys_alone() {
    use rustix::termios::LocalModes;
    let modes = LocalModes::ECHO | LocalModes::ISIG | LocalModes::ICANON;
    assert_eq!(silenced(modes), LocalModes::ICANON);
}

/// A `chpasswd` that keeps its arguments and its input beside itself.
fn fake_chpasswd(dir: &Path) -> String {
    let program = dir.join("chpasswd");
    let text = "#!/bin/sh\necho \"$@\" > \"$0.args\"\nwhile IFS= read -r line; do echo \"$line\"; done > \"$0.input\"\n";
    nails_sys::test_support::write_executable(&program, text, 0o755);
    program.to_string_lossy().into_owned()
}

#[test]
fn the_hashes_go_and_the_new_password_reaches_chpasswd() {
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(root.path().join("etc")).expect("mkdir");
    std::fs::write(root.path().join("etc/shadow"), "root:$y$a$b:1::::::\n").expect("write");
    // Files of an old Latin-1 system: a comment and a person's name.
    let defs = b"# M\xe4rz\nENCRYPT_METHOD SHA512\n";
    std::fs::write(root.path().join("etc/login.defs"), defs).expect("write");
    let passwd = b"root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000:J\xfcrg:/home/op:/bin/bash\n";
    std::fs::write(root.path().join("etc/passwd"), passwd).expect("write");
    let tools = tempfile::tempdir().expect("a directory");
    let chpasswd = fake_chpasswd(tools.path());
    let accounts = accounts_of(root.path()).expect("read");
    let want = [
        ("root".to_string(), 0, 0, "/root".to_string()),
        ("op".to_string(), 1000, 1000, "/home/op".to_string()),
    ];
    assert_eq!(accounts, want);
    let answer = |_: &str, clear: &mut Clear| {
        b"pw".iter().for_each(|byte| assert!(clear.push(*byte)));
        Ok(())
    };
    let password = new_password("", answer).expect("taken");
    lock_and_set(root.path(), &accounts, &chpasswd, &password).expect("set");
    let shadow = std::fs::read_to_string(root.path().join("etc/shadow")).expect("read");
    assert!(!shadow.contains('$'), "{shadow}");
    let said = |suffix: &str| std::fs::read_to_string(format!("{chpasswd}{suffix}")).expect("read");
    assert_eq!(said(".input"), "root:pw\nop:pw\n");
    assert_eq!(said(".args"), format!("-c SHA512 --root {}\n", root.path().display()));
}

#[test]
fn an_automount_point_or_an_unreadable_directory_on_the_way_refuses() {
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("var/lib")).expect("mkdir");
    let refused = way_in_by(root.path(), "/var/lib/lock", |dir| Ok(dir.ends_with("lib")))
        .expect_err("an automount point");
    assert_eq!(refused.id, "clone-source");
    assert!(refused.text.contains("/var/lib is an idle automount point"), "{}", refused.text);
    std::fs::write(root.path().join("var/file"), "").expect("write");
    // A file on the way: what lies below cannot be looked at, which is not "missing".
    let refused = way_in(root.path(), "/var/file/dir/lock").expect_err("refused");
    assert_eq!(refused.id, "clone-busy");
}

#[test]
fn a_linked_lock_file_is_not_followed() {
    let dir = links();
    // Not even through the copy a link on the way is opened through.
    let view = || plain_view(dir.path());
    let refused = check_idle_in(dir.path(), &[("l", BUSY)], view).expect_err("refused");
    assert_eq!(refused.id, "clone-busy");
    let refused = check_idle_in(dir.path(), &[("l", BUSY)], || None).expect_err("refused");
    assert_eq!(refused.id, "clone-busy");
}

#[test]
fn the_password_is_asked_for_on_standard_input() {
    let output = crate::tests_child::child("clone::tests::child_asks", "s3cret\nrest\n");
    let stdout = String::from_utf8_lossy(&output.stdout);
    // The child's own asserts check the answer: nothing of it is printed.
    assert!(stdout.contains("test result: ok. 1 passed"), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("the prompt: "), "{output:?}");
}

#[test]
#[ignore = "the_password_is_asked_for_on_standard_input runs it in a child"]
fn child_asks() {
    if crate::tests_child::is_child() {
        let mut clear = Box::new(Clear::new());
        // A password is never printed, not even a test's: the child fails
        // instead when the answer is not the fixture's.
        assert!(ask("the prompt: ", &mut clear).is_ok());
        assert!(clear.bytes() == b"s3cret");
    }
}

/// A name that is a FIFO where a directory was refuses at once: without
/// `O_DIRECTORY` the open for reading would wait for a writer.
#[test]
fn a_fifo_where_a_directory_is_read_refuses_without_waiting() {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    type Read = fn(&Path) -> io::Result<()>;
    let reads: [Read; 2] =
        [|path| super::entries(path).map(drop), |path| listing(&path.to_string_lossy()).map(drop)];
    let dir = tempfile::tempdir().expect("a directory");
    let fifo = dir.path().join("fifo");
    mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).expect("a FIFO");
    for read in reads {
        let (done, answer) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || done.send(read(&path).map_err(|e| e.raw_os_error())));
        let answer = answer.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(answer, Ok(Err(Some(libc::ENOTDIR))));
    }
}

/// Where it may not copy without access times, `init` stops there; where it
/// may, it goes on to read the volume, which here is not there. Nothing is
/// written either way.
#[test]
fn init_stops_where_it_may_not_copy_without_access_times() {
    let origin = Path::new("/nonexistent/nails-kexec");
    let refused = |may: bool| init_by(origin, &[], || Ok(()), || may).expect_err("no volume").id;
    assert_eq!(refused(false), "init-namespace");
    assert_ne!(refused(true), "init-namespace");
    let locked = init_by(origin, &[], || Err(io::Error::other("no")), || true);
    assert_eq!(locked.expect_err("unlocked").id, "memory");
}

/// The file a write goes through is new: a file or a link put at its name,
/// between the unlink and the open, fails the open, and nothing is written
/// through the link.
#[test]
fn a_new_file_is_never_opened_over_what_is_at_its_name() {
    let dir = tempfile::tempdir().expect("a directory");
    let target = dir.path().join("target");
    std::fs::write(&target, "keep").expect("write");
    std::os::unix::fs::symlink(&target, dir.path().join("link")).expect("symlink");
    std::os::unix::fs::symlink("missing", dir.path().join("dangling")).expect("symlink");
    let fd: rustix::fd::OwnedFd = std::fs::File::open(dir.path()).expect("open").into();
    for name in ["target", "link", "dangling"] {
        let error = InRoot::create_new(&fd, name).expect_err(name);
        assert_eq!(error.raw_os_error(), Some(libc::EEXIST), "{name}");
    }
    assert_eq!(std::fs::read_to_string(&target).expect("read"), "keep");
    assert!(!dir.path().join("missing").exists());
    let file = InRoot::create_new(&fd, "new").expect("created");
    let flags = rustix::io::fcntl_getfd(&file).expect("the flags");
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC), "{flags:?}");
}

/// A stand-in for the copy of the mounts a lock behind a link is opened
/// through: the directory itself (a test cannot make a `noatime` copy).
fn plain_view(root: &Path) -> Option<rustix::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    rustix::fs::open(root, OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).ok()
}

/// Fedora's `/var/lib/rpm` is a link to `/usr/lib/sysimage/rpm`: the busy
/// check never follows it on the system's own mounts, where that would
/// stamp the link's access time, and sees the lock through the copy.
#[test]
fn the_busy_check_never_follows_rpms_link_and_sees_its_lock_through_the_copy() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let root = tempfile::tempdir().expect("a directory");
    let lock = root.path().join("usr/lib/sysimage/rpm/.rpm.lock");
    std::fs::create_dir_all(lock.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&lock, "").expect("write");
    std::fs::create_dir_all(root.path().join("var/lib")).expect("mkdir");
    let link = root.path().join("var/lib/rpm");
    symlink("../../usr/lib/sysimage/rpm", &link).expect("rpm's link");
    let old = rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec { tv_sec: 946_684_800, tv_nsec: 0 },
        last_modification: rustix::fs::Timespec { tv_sec: 946_684_900, tv_nsec: 0 },
    };
    rustix::fs::utimensat(rustix::fs::CWD, &link, &old, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .expect("set the link's times");
    let atime = || std::fs::symlink_metadata(&link).expect("lstat").atime();
    // Without a quiet copy the path behind the link refuses, unfollowed.
    let refused = check_idle_by(root.path(), || None).expect_err("refused");
    assert_eq!(refused.id, "clone-busy");
    assert!(refused.text.contains("/var/lib/rpm/.rpm.lock lies behind a link"), "{refused}");
    assert_eq!(atime(), 946_684_800, "relatime would have stamped a followed link");
    // Through the copy, rpm's lock held under either name refuses.
    let view = || plain_view(root.path());
    assert!(check_idle_by(root.path(), view).is_ok(), "idle");
    let held = std::fs::File::open(&lock).expect("open");
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).expect("flock");
    let busy = [("var/lib/rpm/.rpm.lock", BUSY)];
    assert_eq!(
        check_idle_in(root.path(), &busy, view).err().map(|r| r.text),
        Some(BUSY.to_string())
    );
    rustix::fs::flock(&held, rustix::fs::FlockOperation::Unlock).expect("unlock");
}

/// A clone never removes the engine, or anything else, at the volume's
/// `nails`: it refuses (init-link-taken) and leaves it as it was, as `init`
/// does; its own link passes.
#[test]
fn a_clone_never_replaces_what_sits_at_nails() {
    use std::os::unix::fs::symlink;
    type Make = fn(&Path);
    let taken: [(&str, Make); 3] = [
        ("the engine", |at| std::fs::write(at, b"engine").expect("write")),
        ("a directory", |at| std::fs::create_dir(at).expect("mkdir")),
        ("another link", |at| symlink("elsewhere", at).expect("symlink")),
    ];
    for (what, make) in taken {
        let volume = copied_system();
        let nails = volume.path().join("nails");
        make(&nails);
        let before = std::fs::symlink_metadata(&nails).expect("lstat");
        let top = crate::volume_files::Top::open(volume.path()).expect("the top");
        assert_eq!(
            crate::init_nixos::link_slot(&top, (0, 0)).err().map(|r| r.id),
            Some("init-link-taken"),
            "{what}"
        );
        let origin = volume.path().join("new/nails");
        place(&origin);
        install_as(volume.path(), &origin, b"init", mine()).expect("the copy's own files");
        let refused = settled(volume.path(), &origin).expect_err("refused");
        assert_eq!(refused.id, "init-link-taken", "{what}");
        let after = std::fs::symlink_metadata(&nails).expect("still there");
        assert_eq!(
            (before.file_type(), std::os::unix::fs::MetadataExt::ino(&before)),
            (after.file_type(), std::os::unix::fs::MetadataExt::ino(&after)),
            "{what}"
        );
    }
    let volume = copied_system();
    symlink("usr/local/sbin/nails", volume.path().join("nails")).expect("its own link");
    let origin = volume.path().join("new/nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init", mine()).expect("installed");
    settled(volume.path(), &origin).expect("its own link passes");
}

/// The documented first run: the program lies at the volume's `nails` with
/// `nails-init` beside it. The clone puts both into place and the link takes
/// the program's name.
#[test]
fn a_clone_run_from_the_volumes_top_moves_both_programs_into_place() {
    let volume = copied_system();
    let origin = volume.path().join("nails");
    place(&origin);
    std::fs::write(volume.path().join("nails-init"), b"init").expect("write");
    install_as(volume.path(), &origin, b"init", mine()).expect("installed");
    // Until the copy has passed every check, both stay where they were put: a
    // clone that refuses here leaves the operator's files.
    assert_eq!(std::fs::read(&origin).expect("the program"), b"program");
    assert!(!std::fs::symlink_metadata(&origin).expect("lstat").is_symlink());
    assert_eq!(std::fs::read(volume.path().join("nails-init")).expect("still there"), b"init");
    settled(volume.path(), &origin).expect("settled");
    assert_eq!(std::fs::read_link(&origin).expect("a link"), Path::new("usr/local/sbin/nails"));
    assert_eq!(std::fs::read(&origin).expect("through the link"), b"program");
    let sbin = volume.path().join("usr/local/sbin");
    assert_eq!(std::fs::read(sbin.join("nails-init")).expect("nails-init"), b"init");
    assert!(!volume.path().join("nails-init").exists(), "one copy is left");
}

/// A clone is stopped after each of its steps in turn, as `init_by` runs them:
/// `activate` takes the volume for set up only after the last one, also when
/// an earlier run left its link there.
#[test]
fn a_clone_stopped_between_any_two_steps_never_counts_as_set_up() {
    use rustix::fd::AsFd;
    type Step<'a> = &'a dyn Fn() -> Result<(), Refusal>;
    let finished = |volume: &Path| {
        let root = kernel::open_root(volume).expect("open the volume");
        crate::installed::check_finished(root.as_fd()).map_err(|refusal| refusal.id)
    };
    for earlier in [None, Some("usr/local/sbin/nails"), Some("usr/local/sbin/nails-kexec")] {
        let volume = copied_system();
        let volume = volume.path();
        let origin = match earlier {
            None => volume.join("nails"),
            Some(target) => {
                std::os::unix::fs::symlink(target, volume.join("nails")).expect("an earlier link");
                volume.join("new/nails")
            }
        };
        place(&origin);
        let top = crate::volume_files::Top::open(volume).expect("the top");
        let program = crate::init_nixos::program_id(&origin).expect("the program");
        let steps: [(&str, Step<'_>); 5] = [
            ("the old link", &|| crate::init_nixos::forget_link(&top, program)),
            ("install", &|| install_as(volume, &origin, b"init", mine())),
            ("relabel", &|| crate::selinux::relabel(volume)),
            ("check", &|| check(volume, b"init")),
            ("settle", &|| settle(volume, &top, program)),
        ];
        for (n, (step, run)) in steps.iter().enumerate() {
            run().unwrap_or_else(|refusal| panic!("{step}: {refusal}"));
            let wanted = if n + 1 == steps.len() { Ok(()) } else { Err("init-unfinished") };
            assert_eq!(finished(volume), wanted, "stopped after: {step}, {earlier:?}");
        }
    }
}

/// The last step itself, stopped where the link gets its label.
#[test]
fn a_link_that_gets_no_label_never_takes_its_name() {
    let volume = copied_system();
    let origin = volume.path().join("nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init", mine()).expect("installed");
    let top = crate::volume_files::Top::open(volume.path()).expect("the top");
    let program = crate::init_nixos::program_id(&origin).expect("the program");
    let refused = crate::init_nixos::put_nails_link(&top, program, |new| {
        let link = std::fs::read_link(volume.path().join(new)).expect("the new link");
        assert_eq!(link, Path::new("usr/local/sbin/nails"));
        Err(Refusal::new("selinux", "no label"))
    });
    assert_eq!(refused.err().map(|refusal| refusal.id), Some("selinux"));
    assert!(!std::fs::symlink_metadata(&origin).expect("lstat").is_symlink());
    let hidden = std::fs::read_dir(volume.path())
        .expect("list")
        .filter(|entry| entry.as_ref().expect("an entry").file_name().as_encoded_bytes()[0] == b'.')
        .count();
    assert_eq!(hidden, 0, "the unlabelled link is gone");
}

/// A power cut must not keep the link and lose the files it vouches for.
#[test]
fn what_was_written_reaches_the_disk_before_the_link_is_made() {
    let volume = copied_system();
    let top = crate::volume_files::Top::open(volume.path()).expect("the top");
    top.sync().expect("a descriptor syncfs takes");
    let source = include_str!("init_nixos.rs");
    let (_, body) = source.split_once("fn put_nails_link(").expect("the function");
    let (body, _) = body.split_once("\n}\n").expect("its end");
    let at = |text: &str| body.find(text).unwrap_or_else(|| panic!("{text}"));
    let synced = at("    volume.sync().map_err(install_failed)?;\n");
    for step in ["new_link(", "label(&new)", "take_free_name(", "swap_in(", "tidy("] {
        assert!(synced < at(step), "{step}");
    }
}

#[test]
fn init_looks_at_the_engines_slot_before_it_copies_or_asks() {
    let source = include_str!("clone.rs");
    let at = |text: &str| source.find(text).unwrap_or_else(|| panic!("{text}"));
    let slot = at("crate::init_nixos::link_slot(&top, program)?;");
    assert!(at("check_empty(&root)?;") < slot);
    // One run at a time, from before the look until the end.
    assert!(at("let _only = crate::init_nixos::only_run(&top)?;") < at("check_empty(&root)?;"));
    assert!(slot < at("copy(tar, &list, Path::new(\"/\"), &root, &cancel)"));
    assert!(slot < at("new_password(&shadow, ask)?;"));
    assert!(!source.contains("unlinkat(&self.root"), "no link is made by removing a name");
    // The operator's two files are touched last, after every refusal.
    // No link of an earlier run says "set up" while the copy is made.
    let forgotten = at("    crate::init_nixos::forget_link(&top, program)?;\n");
    assert!(slot < forgotten);
    assert!(forgotten < at("copy(tar, &list, Path::new(\"/\"), &root, &cancel)"));
    let settled = at("    settle(&root, &top, program).map_err(partial)?;\n");
    for step in [
        "    install(&root, origin, &init)?;\n",
        "    crate::selinux::relabel(&root).map_err(partial)?;\n",
        "    check(&root, &init)?;\n",
    ] {
        assert!(at(step) < settled, "{step}");
    }
    assert!(settled < at("say(\"done: "), "nothing is done before it");
}

/// The directories the programs and the hook go into, and the files, are
/// the owner's with mode 0755; a directory above them that another account
/// owns, or that its group or others may write, refuses before a write.
#[test]
fn install_makes_its_way_the_owners_and_refuses_one_others_may_change() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (uid, gid) = mine();
    let volume = copied_system();
    let origin = volume.path().join("new/nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init", (uid, gid)).expect("installed");
    for path in [
        "usr/local",
        "usr/local/sbin",
        "usr/lib/systemd/system-shutdown",
        "usr/local/sbin/nails",
        "usr/local/sbin/nails-init",
        "usr/lib/systemd/system-shutdown/nails-power-off",
    ] {
        let seen = std::fs::metadata(volume.path().join(path)).expect("stat");
        assert_eq!((seen.uid(), seen.gid(), seen.mode() & 0o7777), (uid, gid, 0o755), "{path}");
    }
    let sbin = |volume: &tempfile::TempDir| volume.path().join("usr/local/sbin/nails");
    for way in ["", "usr", "usr/lib", "usr/lib/systemd"] {
        let volume = copied_system();
        let origin = volume.path().join("new/nails");
        place(&origin);
        let at = volume.path().join(way);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        let refused = install_as(volume.path(), &origin, b"init", (uid, gid)).expect_err(way);
        assert_eq!(refused.id, "init-install", "{way}");
        assert!(refused.text.contains(&format!("/{way} in the copy")), "{refused}");
        assert!(refused.text.contains("chown root:root"), "{refused}");
        assert!(!sbin(&volume).exists(), "nothing written: {way}");
        assert!(!volume.path().join("nails").exists(), "no link: {way}");
    }
    // Another account's way (here this test's, with another in root's place).
    let volume = copied_system();
    let origin = volume.path().join("new/nails");
    place(&origin);
    let refused = install_as(volume.path(), &origin, b"init", (uid + 1, gid)).expect_err("refused");
    assert_eq!(refused.id, "init-install");
    assert!(refused.text.contains("/ in the copy belongs to another account"), "{refused}");
    assert!(!sbin(&volume).exists(), "nothing written");
}

/// A link on the way to the programs passes only to a directory beside it
/// (Fedora's `sbin -> bin`): one an account made into its own home, by a
/// relative or an absolute name, would lead past the owner checks, and the
/// system follows an absolute one out of the copy at `activate`.
#[test]
fn a_link_on_the_programs_way_passes_only_to_a_directory_beside_it() {
    use std::os::unix::fs::symlink;
    for target in ["/home/a/bin", "../../home/a/bin", "bin/inner"] {
        let volume = copied_system();
        std::fs::create_dir_all(volume.path().join("home/a/bin")).expect("mkdir");
        std::fs::create_dir_all(volume.path().join("usr/local/bin/inner")).expect("mkdir");
        symlink(target, volume.path().join("usr/local/sbin")).expect("symlink");
        let origin = volume.path().join("new/nails");
        place(&origin);
        let refused = install_as(volume.path(), &origin, b"init", mine()).expect_err(target);
        assert_eq!(refused.id, "init-install", "{target}");
        assert!(refused.text.contains("usr/local/sbin in the copy is a link"), "{refused}");
        for dir in ["home/a/bin", "usr/local/bin/inner"] {
            let names: Vec<_> = std::fs::read_dir(volume.path().join(dir)).expect("list").collect();
            assert!(names.is_empty(), "nothing written through {target}: {names:?}");
        }
        assert!(!volume.path().join("nails").exists(), "no link: {target}");
    }
    let volume = copied_system();
    std::fs::create_dir_all(volume.path().join("usr/local/bin")).expect("mkdir");
    symlink("bin", volume.path().join("usr/local/sbin")).expect("symlink");
    let origin = volume.path().join("new/nails");
    place(&origin);
    install_as(volume.path(), &origin, b"init", mine()).expect("a link beside passes");
    assert_eq!(std::fs::read(volume.path().join("usr/local/bin/nails")).expect("read"), b"program");
}

/// A rename anywhere on the system while the lock behind rpm's `..` link is
/// looked up makes the scoped lookup fail with EAGAIN: the busy check asks
/// again rather than refusing an idle system (a flake of the shuffle job).
#[test]
fn a_rename_racing_the_lookup_behind_rpms_link_is_no_refusal() {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};
    let root = tempfile::tempdir().expect("a directory");
    let lock = root.path().join("usr/lib/sysimage/rpm/.rpm.lock");
    std::fs::create_dir_all(lock.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&lock, "").expect("write");
    std::fs::create_dir_all(root.path().join("var/lib")).expect("mkdir");
    symlink("../../usr/lib/sysimage/rpm", root.path().join("var/lib/rpm")).expect("rpm's link");
    let other = tempfile::tempdir().expect("a directory renames happen in");
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (a, b) = (other.path().join("a"), other.path().join("b"));
            std::fs::write(&a, "").expect("write");
            while !stop.load(Ordering::Relaxed) {
                std::fs::rename(&a, &b).expect("rename");
                std::fs::rename(&b, &a).expect("rename");
            }
        });
        let view = || plain_view(root.path());
        let paths = [("var/lib/rpm/.rpm.lock", BUSY)];
        let results: Vec<_> = (0..2000)
            .map(|_| check_idle_in(root.path(), &paths, view).map_err(|r| r.text))
            .collect();
        stop.store(true, Ordering::Relaxed);
        assert!(results.iter().all(Result::is_ok), "{:?}", results.iter().find(|r| r.is_err()));
    });
}

/// A lookup that stays raced refuses (clone-busy) and says to try again,
/// never reads as "no lock held": with no second ask, a rename
/// racing the lookup behind rpm's `..` link soon gives that refusal.
#[test]
fn a_lookup_raced_past_the_cap_refuses_and_says_to_try_again() {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, Ordering};
    let root = tempfile::tempdir().expect("a directory");
    let lock = root.path().join("usr/lib/sysimage/rpm/.rpm.lock");
    std::fs::create_dir_all(lock.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&lock, "").expect("write");
    std::fs::create_dir_all(root.path().join("var/lib")).expect("mkdir");
    symlink("../../usr/lib/sysimage/rpm", root.path().join("var/lib/rpm")).expect("rpm's link");
    let other = tempfile::tempdir().expect("a directory renames happen in");
    let stop = AtomicBool::new(false);
    let refusal = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (a, b) = (other.path().join("a"), other.path().join("b"));
            std::fs::write(&a, "").expect("write");
            while !stop.load(Ordering::Relaxed) {
                std::fs::rename(&a, &b).expect("rename");
                std::fs::rename(&b, &a).expect("rename");
            }
        });
        let view = || plain_view(root.path());
        let paths = [("var/lib/rpm/.rpm.lock", BUSY)];
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut refusal = None;
        while refusal.is_none() && std::time::Instant::now() < until {
            refusal = check_idle_asking(root.path(), &paths, view, false).err();
        }
        stop.store(true, Ordering::Relaxed);
        refusal
    });
    let refusal = refusal.expect("a raced lookup within 20 s");
    assert_eq!(refusal.id, "clone-busy");
    assert!(refusal.text.contains("try again in a moment"), "{refusal}");
}

/// Every question and every refusal that can come first does: the copy's
/// first write is after them all.
#[test]
fn everything_that_can_be_known_or_asked_comes_before_the_copy() {
    let source = include_str!("clone.rs");
    let at = |text: &str| source.find(text).unwrap_or_else(|| panic!("{text}"));
    let copy = at("copy(tar, &list, Path::new(\"/\"), &root, &cancel)");
    for step in [
        "crate::readiness::before_init(origin, &volume, true)?;",
        "ahead::finishable()?;",
        "crate::init_nixos::crypt_only(volume.dev)?;",
        "ahead::passwd(",
        "ahead::someone(",
        "ahead::shells(",
        "ahead::fits(&root, &found)?;",
        "ahead::header_question(kind, person, say, crate::activate::answer)?;",
        "new_password(&shadow, ask)?;",
    ] {
        assert!(at(step) < copy, "{step}");
    }
    let locked = at("    harden()\n");
    assert!(locked < at("new_password(&shadow, ask)?;"), "the password's memory is locked first");
    let handled = at("crate::Cancel::install_for_a_secret()");
    assert!(handled < at("new_password(&shadow, ask)?;"), "a signal wipes the password");
}

/// A signal ends a copy that would go on for long, and both tars with it.
#[test]
fn a_signal_stops_the_copy() {
    let dir = tempfile::tempdir().expect("a directory");
    let slow = dir.path().join("tar");
    nails_sys::test_support::write_executable(&slow, "#!/bin/sh\nexec sleep 600\n", 0o755);
    let cancel = crate::Cancel::default();
    cancel.set();
    let begun = std::time::Instant::now();
    // Longer than a pipe holds: the feed must end too.
    let list = vec![b'x'; 1 << 20];
    let ended = copy(&slow.to_string_lossy(), &list, dir.path(), dir.path(), &cancel);
    assert!(ended.is_err());
    assert!(begun.elapsed() < std::time::Duration::from_secs(60), "the copy went on");
    let refusal = stopped(&cancel, PARTIAL).expect_err("stopped");
    assert_eq!(refusal.id, "cancelled");
    assert!(refusal.text.contains("make a new file system"), "{}", refusal.text);
    assert_eq!(stopped(&crate::Cancel::default(), PARTIAL), Ok(()));
}

/// A copy that failed is no volume to go on with: every refusal after it began
/// says so, and names the new file system it needs.
#[test]
fn every_failure_after_the_copy_began_names_the_way_on() {
    let told = partial(Refusal::new("selinux", "not labelled"));
    assert_eq!((told.id, told.text), ("selinux", format!("not labelled; {PARTIAL}")));
    let volume = tempfile::tempdir().expect("a directory");
    let missing = volume.path().join("missing");
    let unread = install_as(volume.path(), &missing, b"init", mine()).expect_err("no program");
    assert!(unread.text.ends_with(PARTIAL), "{unread}");
    let unread = check(&missing, b"init").expect_err("no volume");
    assert!(unread.id == "clone-check" && unread.text.ends_with(PARTIAL), "{unread}");
    let source = include_str!("clone.rs");
    let (_, after) = source.split_once("    let copied = ").expect("the copy");
    let (after, _) = after.split_once("say(\"done: ").expect("the end");
    // The last two say it themselves (above).
    let told = ["(broken(", "(partial)", "PARTIAL", "install(&root", "check(&root"];
    for line in after.lines().filter(|line| line.contains(")?")) {
        assert!(told.iter().any(|way| line.contains(way)), "{line}");
    }
}

/// The clone's copy asked on real mounts, in a user and mount namespace.
mod kernel_tests {
    use super::*;
    use nails_core::test_path;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    /// The way up from a mount's root is the directory it is mounted in, so
    /// only `NO_XDEV` tells a mount beside the link from the copy's own
    /// directory.
    #[test]
    fn a_link_to_a_mount_beside_it_is_no_plain_way() {
        let test = test_path!(a_link_to_a_mount_beside_it_is_no_plain_way);
        let _ = Rerun::new(test).in_user_mount_ns().run(|| {
            let root = ScratchTmpfs::new("");
            let beside = root.mkdir("usr/bin");
            std::os::unix::fs::symlink("bin", root.path().join("usr/sbin")).expect("link");
            let copy = InRoot::open(root.path()).expect("open");
            copy.plain_way("usr/sbin").expect("a directory of the copy");
            let flags = nix::mount::MsFlags::empty();
            nix::mount::mount(Some("tmpfs"), &beside, Some("tmpfs"), flags, None::<&str>)
                .expect("mount a tmpfs");
            let refused = copy.plain_way("usr/sbin").expect_err("a mount").to_string();
            assert!(refused.ends_with("is a link that leads out of its directory"), "{refused}");
        });
    }
}
