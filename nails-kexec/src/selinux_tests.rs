// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs;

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
fn modes_ignore_case_and_spaces_and_the_type_defaults() {
    assert_eq!(parse(" SELINUX = Permissive \n"), Ok(config(Mode::Permissive, "targeted")));
    assert_eq!(parse("SELINUX=DISABLED\nSELINUXTYPE=mls\n"), Ok(config(Mode::Disabled, "mls")));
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
fn a_directory_without_config_refuses() {
    let root = root_with(None, true);
    assert_eq!(refusal(root.path()).id, "selinux");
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
    assert!(refusal(root.path()).text.contains("no regular file"));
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
    assert!(refusal(root.path()).text.contains("no directory"));
}

#[test]
fn an_unreadable_config_refuses() {
    let root = root_with(Some(FEDORA), true);
    let config = root.path().join("etc/selinux/config");
    fs::write(&config, [0xff, 0xfe]).expect("bytes that are no text");
    assert!(refusal(root.path()).text.contains("cannot read"));
}
