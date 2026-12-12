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
