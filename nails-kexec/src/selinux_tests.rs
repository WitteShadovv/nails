// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs;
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
    let args = setfiles_args(root, &spec);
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
