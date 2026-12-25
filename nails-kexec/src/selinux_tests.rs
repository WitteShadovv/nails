// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs;
use std::os::fd::AsFd;
use std::path::PathBuf;

const FEDORA: &str = "# This file controls the state of SELinux on the system.\n\
                      SELINUX=enforcing\n\
                      # SELINUXTYPE= can take one of these three values:\n\
                      SELINUXTYPE=targeted\n";

fn config(mode: Mode, policy: &str) -> Config {
    Config { mode, policy: policy.into() }
}

#[test]
fn fedora_config_is_read() {
    assert_eq!(parse(FEDORA), Ok(config(Mode::Enforcing, "targeted")));
}

#[test]
fn values_ignore_case_and_trailing_space_and_the_type_defaults() {
    assert_eq!(parse("SELINUX=Permissive \n"), Ok(config(Mode::Permissive, "targeted")));
    assert_eq!(parse("SELINUX=DISABLED\nSELINUXTYPE=mls\n"), Ok(config(Mode::Disabled, "mls")));
}

#[test]
fn the_type_key_is_read_as_libselinux_reads_it() {
    // Leading white space and any case, as libselinux 3.11 takes them.
    for line in ["selinuxtype=mls", "SelinuxType=mls", "  SELINUXTYPE=mls", "\tSELINUXTYPE=mls  "] {
        let text = format!("SELINUX=enforcing\n{line}\n");
        assert_eq!(parse(&text), Ok(config(Mode::Enforcing, "mls")), "{line:?}");
    }
}

#[test]
fn forms_libselinux_reads_otherwise_refuse() {
    // The verifier's rows: libselinux finds no mode in the first three and
    // reads targeted for the last, so none of them may pass as written.
    for text in [
        " SELINUX=disabled\n",
        "\tSELINUX=disabled\n",
        "\u{a0}SELINUX=disabled\n",
        "SELINUX =disabled\n",
        "selinux=disabled\n",
        "SELINUX=enforcing\nSELINUXTYPE =mls\n",
        "SELINUX= enforcing\n",
    ] {
        assert!(parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn a_line_longer_than_libselinux_reads_refuses() {
    let comment = format!("#{}SELINUX=enforcing\nSELINUX=disabled\n", "x".repeat(MAX_LINE - 1));
    assert!(parse(&comment).unwrap_err().contains("longer"));
    let fits = format!("#{}\nSELINUX=disabled\n", "x".repeat(MAX_LINE - 1));
    assert_eq!(parse(&fits), Ok(config(Mode::Disabled, "targeted")));
}

#[test]
fn every_doubt_is_an_error() {
    for text in [
        "",
        "# SELINUX=enforcing\n",
        "SELINUX=enforcing # a comment\n",
        "SELINUX=\n",
        "SELINUX=on\n",
        "SELINUX enforcing\n",
        "SELINUX=enforcing\nSELINUX=disabled\n",
        "SELINUX=enforcing\nSELINUXTYPE=a\nSELINUXTYPE=b\n",
        "SELINUX=enforcing\nSELINUXTYPE=\n",
        "SELINUX=enforcing\nSELINUXTYPE=..\n",
        "SELINUX=enforcing\nSELINUXTYPE=.\n",
        "SELINUX=enforcing\nSELINUXTYPE=../x\n",
        "SELINUX=enforcing\nSELINUXTYPE=a b\n",
    ] {
        assert!(parse(text).is_err(), "{text:?}");
    }
}

#[test]
fn other_keys_are_ignored() {
    assert_eq!(
        parse("SETLOCALDEFS=0\nSELINUX=enforcing\n"),
        Ok(config(Mode::Enforcing, "targeted"))
    );
}

#[test]
fn setfiles_labels_the_root_against_itself() {
    let root = Path::new("/mnt/v");
    let spec = root.join(spec_path("targeted"));
    let args = setfiles_args(root, &spec, root);
    let spec = "/mnt/v/etc/selinux/targeted/contexts/files/file_contexts";
    assert_eq!(args, ["-F", "-r", "/mnt/v", spec, "/mnt/v"].map(OsString::from));
}

fn root_with(config: Option<&str>, spec: bool) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a temporary directory");
    let dir = root.path().join("etc/selinux");
    fs::create_dir_all(dir.join("targeted/contexts/files")).expect("the policy directory");
    if let Some(text) = config {
        fs::write(dir.join("config"), text).expect("the config");
    }
    if spec {
        fs::write(
            dir.join("targeted/contexts/files/file_contexts"),
            "/ system_u:object_r:root_t:s0\n",
        )
        .expect("the file contexts");
    }
    root
}

#[test]
fn no_selinux_directory_needs_no_labels() {
    let root = tempfile::tempdir().expect("a temporary directory");
    assert_eq!(relabel_spec(root.path()), Ok(None));
}

#[test]
fn disabled_needs_no_labels() {
    let root = root_with(Some("SELINUX=disabled\n"), false);
    assert_eq!(relabel_spec(root.path()), Ok(None));
}

#[test]
fn enforcing_and_permissive_label_with_the_policy_contexts() {
    for mode in ["enforcing", "permissive"] {
        let root = root_with(Some(&format!("SELINUX={mode}\n")), true);
        let spec = root.path().join("etc/selinux/targeted/contexts/files/file_contexts");
        assert_eq!(relabel_spec(root.path()), Ok(Some(spec)), "{mode}");
    }
}

fn refusal(root: &Path) -> Refusal {
    relabel_spec(root).expect_err("a refusal")
}

#[test]
fn a_policy_without_config_refuses() {
    let root = root_with(None, true);
    assert!(refusal(root.path()).text.contains("beside the policy targeted"));
}

#[test]
fn missing_contexts_refuse() {
    let root = root_with(Some(FEDORA), false);
    let refused = refusal(root.path());
    assert_eq!(refused.id, "selinux");
    assert!(refused.text.contains("file_contexts is missing"), "{}", refused.text);
}

#[test]
fn a_bad_config_refuses() {
    let root = root_with(Some("SELINUX=sometimes\n"), true);
    assert!(refusal(root.path()).text.contains("an unknown mode"));
}

#[test]
fn links_and_directories_refuse() {
    let root = root_with(None, true);
    let config = root.path().join("etc/selinux/config");
    std::os::unix::fs::symlink("/etc/selinux/config", &config).expect("a link");
    assert_eq!(refusal(root.path()).id, "selinux");
    fs::remove_file(&config).expect("the link removed");
    fs::create_dir(&config).expect("a directory");
    assert!(refusal(root.path()).text.contains("no regular file"));

    let root = root_with(Some(FEDORA), false);
    let spec = root.path().join("etc/selinux/targeted/contexts/files/file_contexts");
    std::os::unix::fs::symlink("/dev/null", &spec).expect("a link");
    assert!(refusal(root.path()).text.contains("no regular file"));

    let root = tempfile::tempdir().expect("a temporary directory");
    fs::create_dir(root.path().join("etc")).expect("etc");
    std::os::unix::fs::symlink("/etc/selinux", root.path().join("etc/selinux")).expect("a link");
    assert!(refusal(root.path()).text.contains("cannot open"));
}

#[test]
fn a_link_anywhere_on_the_policy_path_refuses() {
    // The verifier's steering: each one labelled the copy from outside it.
    let outside = root_with(Some(FEDORA), true);
    let evil = outside.path().join("etc/selinux/targeted");
    for (link, target) in [
        ("etc/selinux/targeted", evil.clone()),
        ("etc/selinux/targeted", PathBuf::from("../../../../srv/evil")),
        ("etc/selinux/targeted/contexts", evil.join("contexts")),
    ] {
        let root = root_with(Some(FEDORA), true);
        let at = root.path().join(link);
        fs::remove_dir_all(&at).expect("the directory removed");
        std::os::unix::fs::symlink(&target, &at).expect("a link");
        assert!(relabel_spec(root.path()).is_err(), "{link} -> {}", target.display());
    }
    let root = tempfile::tempdir().expect("a temporary directory");
    std::os::unix::fs::symlink(outside.path().join("etc"), root.path().join("etc"))
        .expect("a link");
    assert!(relabel_spec(root.path()).is_err(), "etc -> outside");
}

#[test]
fn the_files_beside_the_spec_must_be_regular_or_absent() {
    for name in BESIDE {
        let root = root_with(Some(FEDORA), true);
        let at = root.path().join("etc/selinux/targeted/contexts/files").join(name);
        fs::write(&at, "").expect("a regular file");
        assert!(relabel_spec(root.path()).is_ok(), "{name} regular");
        fs::remove_file(&at).expect("removed");
        std::os::unix::fs::symlink("/etc/passwd", &at).expect("a link");
        assert!(relabel_spec(root.path()).is_err(), "{name} a link");
    }
}

#[test]
fn a_root_that_is_a_link_or_no_directory_refuses() {
    let root = root_with(Some(FEDORA), true);
    let place = tempfile::tempdir().expect("a temporary directory");
    let link = place.path().join("v");
    std::os::unix::fs::symlink(root.path(), &link).expect("a link");
    assert!(refusal(&link).text.contains("no directory"));
    let file = place.path().join("f");
    fs::write(&file, "").expect("a file");
    assert!(refusal(&file).text.contains("no directory"));
    assert!(refusal(&place.path().join("gone")).text.contains("cannot read"));
}

#[test]
fn an_error_other_than_missing_refuses() {
    // ENOTDIR, not ENOENT: neither may read as "no SELinux".
    let root = tempfile::tempdir().expect("a temporary directory");
    fs::write(root.path().join("etc"), "").expect("etc as a file");
    assert!(refusal(root.path()).text.contains("cannot open"));

    let root = root_with(Some(FEDORA), false);
    let policy = root.path().join("etc/selinux/targeted");
    fs::remove_dir_all(&policy).expect("the policy removed");
    fs::write(&policy, "").expect("the policy as a file");
    assert!(refusal(root.path()).text.contains("cannot open"));
}

#[test]
fn no_config_and_no_policy_is_no_selinux() {
    // Ubuntu: etc/selinux holds only semanage.conf.
    let root = tempfile::tempdir().expect("a temporary directory");
    let dir = root.path().join("etc/selinux");
    fs::create_dir_all(&dir).expect("etc/selinux");
    fs::write(dir.join("semanage.conf"), "").expect("semanage.conf");
    assert_eq!(relabel_spec(root.path()), Ok(None));
}

#[test]
fn an_unreadable_config_refuses() {
    let root = root_with(Some(FEDORA), true);
    let config = root.path().join("etc/selinux/config");
    fs::write(&config, [0xff, 0xfe]).expect("bytes that are no text");
    assert!(refusal(root.path()).text.contains("cannot read"));
}

#[test]
fn only_c_white_space_is_stripped() {
    for space in ["\u{a0}", "\u{2003}", "\u{85}"] {
        let text = format!("SELINUX=enforcing\n{space}SELINUXTYPE=mls\n");
        assert_ne!(parse(&text), Ok(config(Mode::Enforcing, "mls")), "{space:?}");
        let text = format!("SELINUX=enforcing{space}\n");
        assert!(parse(&text).is_err(), "{space:?} after the mode");
    }
    for space in ["\u{b}", "\u{c}", "\r", "\t", " "] {
        let text = format!("SELINUX=enforcing\n{space}SELINUXTYPE=mls{space}\n");
        assert_eq!(parse(&text), Ok(config(Mode::Enforcing, "mls")), "{space:?}");
    }
}

#[test]
fn a_fifo_config_refuses_and_does_not_hang() {
    let root = root_with(None, true);
    let config = root.path().join("etc/selinux/config");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &config,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .expect("a FIFO");
    assert!(refusal(root.path()).text.contains("no regular file"));
}

/// A stand-in `setfiles` in `dir` that writes its arguments to `args` and
/// ends with `rc`.
fn fake_setfiles(dir: &Path, rc: i32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let program = dir.join("setfiles");
    let script = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}/args\nexit {rc}\n", dir.display());
    fs::write(&program, script).expect("the stand-in");
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("its mode");
    program
}

/// [`relabel_with`] the stand-in at `setfiles`, again while another test
/// thread's fork still holds the just written stand-in open for writing
/// (ETXTBSY), as happens when tests run in parallel.
fn relabel_fake(root: &Path, setfiles: &Path) -> Result<(), Refusal> {
    for _ in 0..50 {
        match relabel_with(root, root, || Some(setfiles.to_path_buf())) {
            Err(e) if e.text.contains("Text file busy") => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            other => return other,
        }
    }
    panic!("the stand-in stayed busy");
}

#[test]
fn relabel_runs_setfiles_on_the_copy() {
    let root = root_with(Some(FEDORA), true);
    let bin = tempfile::tempdir().expect("a temporary directory");
    let setfiles = fake_setfiles(bin.path(), 0);
    assert_eq!(relabel_fake(root.path(), &setfiles), Ok(()));
    let args = fs::read_to_string(bin.path().join("args")).expect("setfiles ran");
    let spec = root.path().join(spec_path("targeted"));
    let want: Vec<String> = setfiles_args(root.path(), &spec, root.path())
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(args.lines().collect::<Vec<_>>(), want);
}

/// The link made after the copy was labelled is labelled alone, by its own
/// path below the same root.
#[test]
fn one_entry_is_labelled_by_the_copys_policy_too() {
    let root = Path::new("/mnt/v");
    let spec = root.join(spec_path("targeted"));
    let (all, one) =
        (setfiles_args(root, &spec, root), setfiles_args(root, &spec, &root.join("nails")));
    assert_eq!(all[..all.len() - 1], one[..one.len() - 1]);
    assert_eq!(
        one.last().map(|what| what.to_string_lossy().into_owned()).as_deref(),
        Some("/mnt/v/nails")
    );
    let none = tempfile::tempdir().expect("a temporary directory");
    assert_eq!(relabel_one(none.path(), "nails"), Ok(()), "no SELinux, nothing to label");
    let gone = none.path().join("gone");
    assert_eq!(relabel_one(&gone, "nails").expect_err("no copy").id, "selinux");
}

#[test]
fn relabel_without_selinux_runs_nothing() {
    for root in [
        tempfile::tempdir().expect("a temporary directory"),
        root_with(Some("SELINUX=disabled\n"), false),
    ] {
        let looked = std::cell::Cell::new(false);
        let find = || {
            looked.set(true);
            None
        };
        assert_eq!(relabel_with(root.path(), root.path(), find), Ok(()));
        assert!(!looked.get(), "no setfiles is looked for");
    }
}

#[test]
fn relabel_refuses_without_setfiles_or_when_it_fails() {
    let root = root_with(Some(FEDORA), true);
    let refused = relabel_with(root.path(), root.path(), || None).expect_err("a refusal");
    assert_eq!(refused.id, "selinux");
    assert!(refused.text.contains("no setfiles"), "{}", refused.text);

    let bin = tempfile::tempdir().expect("a temporary directory");
    let setfiles = fake_setfiles(bin.path(), 255);
    let refused = relabel_fake(root.path(), &setfiles).expect_err("a refusal");
    assert!(refused.text.contains("not labelled"), "{}", refused.text);

    let gone = bin.path().join("gone");
    let refused = relabel_with(root.path(), root.path(), || Some(gone)).expect_err("a refusal");
    assert!(refused.text.contains("cannot run"), "{}", refused.text);

    let root = root_with(Some(FEDORA), false);
    let refused = relabel_with(root.path(), root.path(), || Some(PathBuf::from("/bin/true")))
        .expect_err("a refusal");
    assert!(refused.text.contains("is missing"), "{}", refused.text);
}

/// The running system is judged by the rule its copy is: what would refuse
/// the finished copy refuses before it, and what needs no labels passes.
#[test]
fn a_system_whose_copy_could_not_be_labelled_is_refused_before_it() {
    let early = |root: &tempfile::TempDir, setfiles: Option<PathBuf>| {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let top = rustix::fs::open(root.path(), flags, Perm::empty()).expect("open");
        before_copy_with(&top, || setfiles)
    };
    let there = || Some(PathBuf::from("/usr/sbin/setfiles"));
    assert_eq!(early(&root_with(Some(FEDORA), true), there()), Ok(()));
    let none = tempfile::tempdir().expect("a temporary directory");
    for unlabelled in [none, root_with(Some("SELINUX=disabled\n"), false)] {
        assert_eq!(early(&unlabelled, None), Ok(()), "no setfiles is asked for");
    }
    for (root, setfiles, why) in [
        (root_with(Some(FEDORA), true), None, "no setfiles"),
        (root_with(Some(FEDORA), false), there(), "is missing"),
        (root_with(Some("SELINUX=maybe\n"), true), there(), "an unknown mode"),
    ] {
        let refusal = early(&root, setfiles).expect_err(why);
        assert_eq!(refusal.id, "selinux");
        assert!(refusal.text.contains(why), "{}", refusal.text);
        assert!(refusal.text.ends_with("nothing was copied"), "{}", refusal.text);
    }
}

#[test]
fn without_selinux_the_domain_is_left_alone() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let exec = dir.path().join("exec");
    let mut command = std::process::Command::new("true");
    let gone = dir.path().join("enforce");
    assert!(!same_domain_with(&gone, &dir.path().join("current"), &exec, &mut command).unwrap());
    assert!(command.status().unwrap().success());
    assert!(!exec.exists(), "nothing written");
}

#[test]
fn with_selinux_the_program_starts_in_the_current_domain() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (enforce, current, exec) =
        (dir.path().join("enforce"), dir.path().join("current"), dir.path().join("exec"));
    fs::write(&enforce, "1").unwrap();
    fs::write(&current, "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\0").unwrap();
    fs::write(&exec, "").unwrap();
    let mut command = std::process::Command::new("true");
    assert!(same_domain_with(&enforce, &current, &exec, &mut command).unwrap());
    assert!(command.status().unwrap().success());
    assert_eq!(
        fs::read_to_string(&exec).unwrap(),
        "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023"
    );

    // The domain cannot be set: the program never starts.
    let mut command = std::process::Command::new("true");
    let nowhere = dir.path().join("none/exec");
    same_domain_with(&enforce, &current, &nowhere, &mut command).unwrap();
    assert!(command.status().is_err());

    // No context, or one that cannot be read: a refusal.
    fs::write(&current, "").unwrap();
    let mut command = std::process::Command::new("true");
    assert!(same_domain_with(&enforce, &current, &exec, &mut command).is_err());
    let mut command = std::process::Command::new("true");
    assert!(same_domain_with(&enforce, &dir.path().join("x"), &exec, &mut command).is_err());
    // enforce that is not missing but unreadable as a path: a refusal.
    let mut command = std::process::Command::new("true");
    let bad = enforce.join("below-a-file");
    assert!(same_domain_with(&bad, &current, &exec, &mut command).is_err());
}

#[test]
fn the_domain_is_set_exactly_where_selinux_runs() {
    let mut command = std::process::Command::new("true");
    let runs = Path::new(ENFORCE).exists();
    assert_eq!(same_domain(&mut command).ok(), Some(runs));
}

/// With an attribute any user may set in place of the label.
#[test]
fn a_memory_file_gets_the_label_of_a_program_where_selinux_runs() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (enforce, like) = (dir.path().join("enforce"), dir.path().join("like"));
    let name = "user.nails.label";
    let copy = fs::File::create(dir.path().join("copy")).unwrap();
    let label = |file: &fs::File| {
        let mut read = [0u8; 64];
        let size = rustix::fs::fgetxattr(file, name, &mut read).ok()?;
        read.get(..size).map(<[u8]>::to_vec)
    };
    fs::write(&like, "").unwrap();
    assert!(!label_as_with(&enforce, name, copy.as_fd(), &like).unwrap(), "no SELinux");
    fs::write(&enforce, "1").unwrap();
    assert!(label_as_with(&enforce, name, copy.as_fd(), &like).is_err(), "nothing to copy");
    let set = rustix::fs::XattrFlags::empty();
    rustix::fs::setxattr(&like, name, b"", set).unwrap();
    assert!(label_as_with(&enforce, name, copy.as_fd(), &like).is_err(), "an empty one");
    assert_eq!(label(&copy), None);
    rustix::fs::setxattr(&like, name, b"system_u:object_r:bin_t:s0\0", set).unwrap();
    assert!(label_as_with(&enforce, name, copy.as_fd(), &like).unwrap());
    assert_eq!(label(&copy).as_deref(), Some(&b"system_u:object_r:bin_t:s0\0"[..]));
}

#[test]
fn relabel_reads_the_copy_s_rule() {
    let root = root_with(Some("SELINUX=sometimes\n"), true);
    assert_eq!(relabel(root.path()).expect_err("a refusal").id, "selinux");
}
