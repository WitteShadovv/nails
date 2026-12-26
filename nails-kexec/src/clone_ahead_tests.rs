// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn a_file_with_two_names_is_counted_once_and_one_that_is_gone_not_at_all() {
    let dir = tempfile::tempdir().expect("a directory");
    // On the disk before it is measured: while ext4 writes a file out, its
    // block count changes, and another test's syncfs can start that.
    let settled = |name: &str| {
        let mut file = std::fs::File::create(dir.path().join(name)).expect("create");
        std::io::Write::write_all(&mut file, &vec![7_u8; 1 << 20]).expect("write");
        file.sync_all().expect("sync");
    };
    settled("a");
    let one = needed(dir.path(), b"a\0").expect("read").0;
    assert!(one >= 1 << 20, "{one}");
    std::fs::hard_link(dir.path().join("a"), dir.path().join("b")).expect("link");
    assert_eq!(needed(dir.path(), b"a\0b\0gone\0").expect("read"), (one, 1));
    std::fs::hard_link(dir.path().join("a"), dir.path().join("d")).expect("link");
    assert_eq!(needed(dir.path(), b"a\0b\0d\0").expect("read"), (one, 1), "three names");
    settled("c");
    let (both, inodes) = needed(dir.path(), b"a\0b\0c\0").expect("read");
    assert!(both >= one + (1 << 20) && inodes == 2, "{both} {inodes}");
}

#[test]
fn a_volume_too_small_for_the_copy_is_refused_with_both_sizes() {
    let space = |free| Space { free, total: 100_000_000_000 };
    let need = 10_000_000_000;
    let least = need + need / 20 + SPARE;
    assert_eq!(enough(need, space(least)), Ok(()));
    let refusal = enough(need, space(least - 1)).expect_err("too small");
    assert_eq!(refusal.id, "init-space");
    assert!(refusal.text.contains("10.7 GB"), "{}", refusal.text);
    assert!(refusal.text.contains("nothing was copied"), "{}", refusal.text);
}

#[test]
fn a_volume_with_too_few_inodes_is_refused_before_the_copy() {
    let need = 400_000;
    let least = need + need / 20 + SPARE_INODES;
    assert_eq!(enough_inodes(need, least, 1_000_000), Ok(()));
    let refusal = enough_inodes(need, least - 1, 1_000_000).expect_err("too few");
    assert_eq!(refusal.id, "init-space");
    for part in ["430000 inodes", "429999 free", "nothing was copied", "which erases everything"] {
        assert!(refusal.text.contains(part), "{}", refusal.text);
    }
    assert_eq!(enough_inodes(need, 0, 0), Ok(()), "a file system that counts none");
}

/// Real mounts in a user and mount namespace (the kernel lane).
mod kernel_tests {
    use super::*;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    #[test]
    fn a_copy_does_not_fit_on_a_volume_with_too_few_free_inodes() {
        let test = nails_core::test_path!(a_copy_does_not_fit_on_a_volume_with_too_few_free_inodes);
        let _ = Rerun::new(test).in_user_mount_ns().run(|| {
            // Room for the copy in both: the directory `/etc` alone.
            let volume = |inodes: u64| ScratchTmpfs::new(&format!("size=1G,nr_inodes={inodes}"));
            let few = volume(SPARE_INODES);
            let refusal = fits(few.path(), b"etc\0").expect_err("too few");
            assert_eq!(refusal.id, "init-space");
            assert!(refusal.text.contains("inodes"), "{}", refusal.text);
            fits(volume(SPARE_INODES + 100).path(), b"etc\0").expect("enough");
        });
    }
}

#[test]
fn only_yes_accepts_a_visible_header_and_the_question_says_what_it_shows() {
    let said = std::cell::RefCell::new(String::new());
    let ask = |answer: &str| {
        let answer = answer.to_string();
        said.borrow_mut().clear();
        let say = |line: &str| said.borrow_mut().push_str(line);
        header_question(Some("LUKS"), true, say, || Ok(answer)).map_err(|refusal| refusal.id)
    };
    assert_eq!(ask("yes\n"), Ok(true));
    let shown = said.borrow().clone();
    assert!(shown.contains("sees that an encrypted volume is there"), "{shown}");
    assert!(shown.contains("LUKS") && shown.contains(ACCEPT), "{shown}");
    for answer in ["", "\n", "y\n", "no\n", "YES\n"] {
        assert_eq!(ask(answer), Err("not-confirmed"), "{answer:?}");
    }
    let gone = header_question(Some("LUKS"), true, |_| {}, || Err(io::Error::other("gone")));
    assert_eq!(gone.map_err(|refusal| refusal.id), Err("not-confirmed"));
}

#[test]
fn nobody_is_asked_without_a_header_or_a_terminal() {
    let none = header_question(None, true, |_| panic!("said"), || panic!("asked"));
    assert_eq!(none, Ok(false));
    // The cells and the window's helper: told, not asked, nothing accepted.
    let piped = header_question(Some("LUKS"), false, |_| {}, || panic!("asked"));
    assert_eq!(piped, Ok(false));
}

#[test]
fn the_accepted_header_is_one_line_of_the_copys_settings() {
    let volume = tempfile::tempdir().expect("a directory");
    let file = volume.path().join(SETTINGS);
    accept_header(volume.path()).expect("added");
    accept_header(volume.path()).expect("there already");
    assert_eq!(std::fs::read_to_string(&file).expect("read"), format!("{ACCEPT}\n"));
    std::fs::write(&file, "network tor").expect("write");
    accept_header(volume.path()).expect("added");
    let text = std::fs::read_to_string(&file).expect("read");
    assert_eq!(text, format!("network tor\n{ACCEPT}\n"));
    crate::settings::read(&text).expect("settings this program reads");
}

/// Every account taken here is one the session's ten-minute limit counts
/// (`nails-tripwire`): uid 1000 to 59999, with a login shell.
#[test]
fn a_system_where_only_root_logs_in_is_refused_before_the_copy() {
    let root = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534::/:/usr/sbin/nologin\n";
    let sss = ["/var/lib/sss".to_string()];
    for alone in ["", "svc:x:999:999::/srv:/bin/sh\n", "op:x:1000:1000::/home/op:/sbin/nologin\n"] {
        let passwd = format!("{root}{alone}");
        let refusal = someone(&passwd, &["/opt".into()]).expect_err("root alone");
        assert_eq!(refusal.id, "clone-source");
        assert!(refusal.text.contains("ten minutes"), "{}", refusal.text);
        assert!(refusal.text.contains("nothing was copied"), "{}", refusal.text);
        assert_eq!(someone(&passwd, &sss), Ok(()), "a domain's account may log in");
    }
    let normal = format!("{root}op:x:1000:1000:Op,,,:/home/op:/bin/bash\n");
    assert_eq!(someone(&normal, &[]), Ok(()));
}

#[test]
fn a_passwd_file_that_is_a_link_is_refused_before_the_copy() {
    let dir = tempfile::tempdir().expect("a directory");
    let (file, link) = (dir.path().join("accounts"), dir.path().join("passwd"));
    std::fs::write(&file, b"op:x:1000:1000:J\xfcrg:/home/op:/bin/bash\n").expect("write");
    assert!(passwd(&file).expect("a file").starts_with("op:x:1000:"));
    std::os::unix::fs::symlink("accounts", &link).expect("a link");
    let refusal = passwd(&link).expect_err("a link");
    assert_eq!(refusal.id, "clone-source");
    for part in ["passwd is a link", "nothing was copied"] {
        assert!(refusal.text.contains(part), "{}", refusal.text);
    }
    assert_eq!(passwd(&dir.path().join("gone")).expect_err("none").id, "clone-source");
}

/// A system with bash in `/usr/bin`, fish in `/usr/local/bin` and in a home,
/// links to them, and what the walk of a copy without `--with` lists of it.
fn system_with_shells() -> (tempfile::TempDir, Vec<u8>) {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().expect("a directory");
    let at = |path: &str| dir.path().join(path);
    for path in ["usr/bin", "usr/local/bin", "etc", "home/op/bin"] {
        std::fs::create_dir_all(at(path)).expect("mkdir");
    }
    for program in ["usr/bin/bash", "usr/local/bin/fish", "home/op/bin/fish"] {
        std::fs::write(at(program), "").expect("write");
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(at(program), mode).expect("chmod");
    }
    std::fs::write(at("usr/bin/data"), "").expect("write");
    for (to, link) in [
        ("usr/bin", "bin"),
        ("/etc/sh", "usr/bin/sh"),
        ("../bin/bash", "etc/sh"),
        ("/usr/local/bin/fish", "usr/bin/fish"),
        ("loop", "usr/bin/loop"),
    ] {
        symlink(to, at(link)).expect("a link");
    }
    let (trees, alone) = (["etc", "usr"], ["bin", "home"]);
    let plan =
        Plan { trees: trees.map(String::from).into(), alone: alone.map(String::from).into() };
    let list = super::super::walk(dir.path(), &plan).expect("walked");
    (dir, list)
}

#[test]
fn an_account_whose_shell_is_not_in_the_copy_is_told_before_the_copy() {
    let (dir, list) = system_with_shells();
    let passwd = |each: &[&str]| {
        let line = |(n, shell): (usize, &&str)| format!("u{n}:x:{}:9::/home/u:{shell}\n", 1000 + n);
        let normal: String = each.iter().enumerate().map(line).collect();
        format!("root:x:0:0::/root:/bin/bash\n{normal}")
    };
    let ask = |each: &[&str], with: &[String]| shells(dir.path(), &list, &passwd(each), with);
    // Through the links as the copy holds them, and login's own default.
    for shell in ["/usr/bin/bash", "/bin/bash", "/bin/sh", "/usr/bin/../bin/sh", ""] {
        assert_eq!(ask(&[shell], &[]), Ok(None), "{shell}");
    }
    for shell in [
        "/usr/local/bin/fish",
        "/usr/bin/fish",
        "/home/op/bin/fish",
        "/usr/bin/gone",
        "/usr/bin/data",
        "/usr/bin/loop",
        "/usr/bin",
    ] {
        let refusal = ask(&[shell], &[]).expect_err(shell);
        assert_eq!(refusal.id, "clone-source");
        for part in [shell, "u0 (", "nothing was copied", "usermod -s", "--with /usr/local"] {
            assert!(refusal.text.contains(part), "{}", refusal.text);
        }
        let note = ask(&[shell, "/bin/bash"], &[]).expect("one can log in").expect("a note");
        assert!(note.contains(&format!("u0 ({shell})")) && !note.contains("u1"), "{note}");
        let sss = ["/var/lib/sss".to_string()];
        assert!(ask(&[shell], &sss).expect("a domain's account may").is_some());
    }
}

#[test]
fn a_shell_in_usr_local_is_fine_once_that_is_copied() {
    let (dir, _) = system_with_shells();
    let trees = ["etc", "usr", "usr/local"].map(String::from);
    let plan = Plan { trees: trees.into(), alone: vec!["bin".into()] };
    let list = super::super::walk(dir.path(), &plan).expect("walked");
    let passwd = "op:x:1000:1000::/home/op:/usr/bin/fish\n";
    assert_eq!(shells(dir.path(), &list, passwd, &["/usr/local".into()]), Ok(None));
}

#[test]
fn a_login_defs_the_copy_could_not_use_is_refused_before_it() {
    let dir = tempfile::tempdir().expect("a directory");
    let defs = dir.path().join("login.defs");
    assert_eq!(hashable(&defs).expect_err("no file").id, "clone-password");
    std::fs::write(&defs, "ENCRYPT_METHOD DES\n").expect("write");
    let refusal = hashable(&defs).expect_err("a weak method");
    assert_eq!(refusal.id, "clone-password");
    assert!(refusal.text.contains("ENCRYPT_METHOD DES"), "{}", refusal.text);
    assert!(refusal.text.contains("nothing was copied"), "{}", refusal.text);
    // The method lines Debian, Ubuntu, Fedora and Arch ship.
    for shipped in ["ENCRYPT_METHOD SHA512\n", "# hash\nENCRYPT_METHOD YESCRYPT\n"] {
        std::fs::write(&defs, shipped).expect("write");
        assert_eq!(hashable(&defs), Ok(()), "{shipped}");
    }
}

/// The copy holds the link, not what it leads to.
#[test]
fn a_link_is_counted_as_itself() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("a"), vec![7_u8; 1 << 20]).expect("write");
    std::os::unix::fs::symlink("a", dir.path().join("l")).expect("a link");
    let link = needed(dir.path(), b"l\0").expect("read").0;
    assert!(link < 1 << 20, "{link}");
}

#[test]
fn what_a_copy_needs_is_counted_from_the_root() {
    let dir = tempfile::tempdir().expect("a directory");
    let file = dir.path().join("a");
    std::fs::write(&file, vec![7_u8; 1 << 20]).expect("write");
    // Settled before it is measured, as above.
    std::fs::File::open(&file).and_then(|f| f.sync_all()).expect("sync");
    let list = [file.as_os_str().as_encoded_bytes(), b"\0"].concat();
    // Paths of the walk are below `/`, without it.
    let need = fits(dir.path(), &list[1..]).expect("room for a MiB and what a copy leaves");
    assert!(need >= 1 << 20, "{need}");
}

#[test]
fn a_setting_check_refuses_is_told_when_the_copy_is_done() {
    let copy = tempfile::tempdir().expect("a directory");
    let at = |path: &str| copy.path().join(path);
    std::fs::create_dir_all(at("usr/lib/udev/rules.d")).expect("mkdir");
    assert_eq!(refused_later(copy.path()), None);
    std::fs::create_dir_all(at("etc/systemd/system/service.d")).expect("mkdir");
    let note = refused_later(copy.path()).expect("a note");
    let place = format!("refuse the copy at {} as it is", copy.path().display());
    let path = format!(" has {}, which", at("etc/systemd/system/service.d").display());
    for part in [&place, &path, "Delete it on the mounted volume"] {
        assert!(note.contains(part), "{note}");
    }
    // A vendor daemon's rule is named the same way.
    std::fs::create_dir_all(at("etc/udev/rules.d")).expect("mkdir");
    std::fs::write(at("etc/udev/rules.d/99-asusd.rules"), "").expect("write");
    let note = refused_later(copy.path()).expect("a note");
    let rule = format!(" rule {} of", at("etc/udev/rules.d/99-asusd.rules").display());
    assert!(note.contains(&rule), "{note}");
    let source = include_str!("clone.rs");
    let done = source.find("say(\"done: ").expect("the end");
    assert!(done < source.find("ahead::refused_later(&root)").expect("the note"));
}

#[test]
fn a_device_that_is_no_volume_has_no_header_to_tell() {
    assert!(header_of(nails_fence::sysfs::DevNum { major: 0, minor: 0 }).is_err());
}
