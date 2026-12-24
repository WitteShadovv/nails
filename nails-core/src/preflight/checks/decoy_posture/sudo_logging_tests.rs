// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::RealFilesystem;

fn scan_text(main: &str) -> SudoLogging {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sudoers");
    std::fs::write(&path, main).unwrap();
    scan_sudoers(&RealFilesystem, &path)
}

#[test]
fn a_stock_sudoers_has_no_findings() {
    let logging = scan_text(
        "# sudoers\nDefaults env_reset\nDefaults secure_path=\"/usr/bin:/bin\"\n\
         root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) ALL\n@includedir /nonexistent\n",
    );
    assert_eq!(logging, SudoLogging::default());
    assert!(logging.findings().is_empty());
}

#[test]
fn detects_logfile_and_io_logging() {
    let logging = scan_text(
        "Defaults logfile=\"/var/log/sudo.log\"\n\
         Defaults log_output, log_input\n\
         Defaults iolog_dir=/var/log/sudo-io/%{user}\n",
    );
    assert_eq!(logging.logfile.as_deref(), Some("/var/log/sudo.log"));
    assert_eq!(logging.io_logging, vec!["log_input", "log_output"]);
    assert_eq!(
        logging.iolog_dir.as_deref(),
        Some("/var/log/sudo-io/%{user}")
    );
    let findings = logging.findings();
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(findings[0].contains("iolog_dir=/var/log/sudo-io/%{user}"));
    assert!(findings[1].contains("/var/log/sudo.log"));
}

#[test]
fn a_later_negation_without_a_scope_cancels() {
    let logging = scan_text("Defaults log_output\nDefaults !log_output\n");
    assert!(logging.io_logging.is_empty(), "{logging:?}");
    let logging = scan_text("Defaults !log_output\nDefaults log_output\n");
    assert_eq!(logging.io_logging, vec!["log_output"]);
    let logging = scan_text("Defaults logfile=/x\nDefaults:alice !logfile\n");
    assert_eq!(logging.logfile.as_deref(), Some("/x"));
    let logging = scan_text("Defaults logfile=/x\nDefaults !logfile\n");
    assert_eq!(logging.logfile, None);
    let logging = scan_text("Defaults !logfile\nDefaults logfile = /x\n");
    assert_eq!(logging.logfile.as_deref(), Some("/x"));
    let logging = scan_text("Defaults:alice, bob !log_input\nDefaults:%wheel, bob log_input\n");
    assert_eq!(logging.io_logging, vec!["log_input"]);
}

#[test]
fn scoped_defaults_and_continuations_count() {
    let logging =
        scan_text("Defaults>root log_ttyout\nDefaults@host1 env_reset, \\\n  log_stdin\n");
    assert_eq!(logging.io_logging, vec!["log_stdin", "log_ttyout"]);
}

#[test]
fn command_tags_count_as_io_logging() {
    let logging = scan_text("alice ALL = (root) NOPASSWD: LOG_OUTPUT: /usr/bin/bash\n");
    assert_eq!(logging.io_logging, vec!["LOG_OUTPUT: tag"]);
    let logging = scan_text("alice ALL = (root) NOLOG_OUTPUT: ALL\n");
    assert!(logging.io_logging.is_empty());
    let logging = scan_text("alice ALL=(root)LOG_INPUT:ALL\n");
    assert_eq!(logging.io_logging, vec!["LOG_INPUT: tag"]);
}

#[test]
fn comments_and_uids_are_told_apart() {
    let logging = scan_text(
        "# Defaults log_output\nDefaults env_reset # log_input\n#1000 ALL=(ALL) LOG_INPUT: ALL\n",
    );
    assert_eq!(logging.io_logging, vec!["LOG_INPUT: tag"]);
}

#[test]
fn iolog_dir_alone_is_reported() {
    let findings = scan_text("Defaults iolog_dir=/srv/io\n").findings();
    assert_eq!(findings.len(), 1);
    assert!(findings[0].contains("iolog_dir=/srv/io"));
}

/// What `main` records of alice running `/mnt/data/tool`.
fn records(main: &str) -> Vec<String> {
    scan_text(main).records(&Who {
        user: Some("alice".into()),
        command: Some("/mnt/data/tool".into()),
    })
}

#[test]
fn a_scoped_negation_counts_only_for_the_user_and_command_that_run() {
    let global = "Defaults log_output\n";
    for covers in [
        "Defaults:alice !log_output",
        "Defaults: bob , alice !log_output",
        "Defaults!/mnt/data/tool !log_output",
        "Defaults !log_output",
    ] {
        assert!(
            records(&format!("{global}{covers}\n")).is_empty(),
            "{covers}"
        );
    }
    for not in [
        "Defaults:bob !log_output",
        "Defaults:%wheel !log_output",
        "Defaults:ADMINS !log_output",
        "Defaults:ALL, !alice !log_output",
        "Defaults@host !log_output",
        "Defaults>root !log_output",
        "Defaults!/usr/bin/tool !log_output",
        "Defaults!/mnt/data/* !log_output",
        "Defaults:alice !log_input",
        "alice ALL = NOLOG_OUTPUT: ALL",
    ] {
        let found = records(&format!("{global}{not}\n"));
        assert_eq!(found, ["log_output"], "{not}");
    }
    // The lines go in turn, and a command's come last.
    assert!(!records("Defaults:alice !log_output\nDefaults log_output\n").is_empty());
    assert!(records("Defaults!/mnt/data/tool !log_output\nDefaults log_output\n").is_empty());
    // Nobody known: no scoped negation counts.
    let unknown = scan_text(&format!("{global}Defaults:alice !log_output\n"));
    assert_eq!(unknown.records(&Who::default()), ["log_output"]);
}

#[test]
fn a_setting_for_plainly_named_others_is_not_the_operators() {
    for others in [
        "Defaults:bob log_output",
        "Defaults:bob, carol log_input, log_output",
        "Defaults!/usr/bin/passwd log_output",
        "bob ALL = (root) LOG_OUTPUT: ALL",
    ] {
        assert!(records(&format!("{others}\n")).is_empty(), "{others}");
    }
    for maybe in [
        "Defaults:alice log_output",
        "Defaults:%wheel log_output",
        "Defaults:bob, OPS log_output",
        "Defaults@host log_output",
        "Defaults!SHELLS log_output",
        "Defaults!/usr/local/tool log_output",
        "%sudo ALL = LOG_OUTPUT: ALL",
        "bob, alice ALL = LOG_OUTPUT: ALL",
    ] {
        assert!(!records(&format!("{maybe}\n")).is_empty(), "{maybe}");
    }
}

#[test]
fn a_backslash_before_blanks_continues_the_line() {
    for gap in ["", " ", " \t ", "\r"] {
        let text = format!("Defaults env_reset, \\{gap}\n  log_output\n");
        assert_eq!(records(&text), ["log_output"], "{gap:?}");
    }
    let text = "Defaults env_reset, \\ \n \\ \n log_output\n";
    assert_eq!(records(text), ["log_output"]);
}

#[test]
fn a_comment_that_ends_in_a_backslash_hides_no_line() {
    for comment in [
        "# note \\",
        "# note \\  ",
        "#\\",
        "Defaults env_reset # note \\",
        "Defaults env_reset, \\\n insults # note \\",
    ] {
        let text = format!("{comment}\nDefaults log_output\n");
        assert_eq!(records(&text), ["log_output"], "{comment}");
    }
    // A `#` in quotes and a user's number begin no comment.
    let text = "Defaults badpass_message=\"#x\", \\\n log_output\n";
    assert_eq!(records(text), ["log_output"]);
    let text = "#1000 ALL = \\\n LOG_OUTPUT: ALL\n";
    assert_eq!(records(text), ["LOG_OUTPUT: tag"]);
}

#[test]
fn a_tag_counts_with_blanks_before_its_colon_and_after_another_tag() {
    for tags in [
        "LOG_OUTPUT : ALL",
        "LOG_OUTPUT\t: ALL",
        "NOPASSWD:LOG_OUTPUT:ALL",
        "NOPASSWD : LOG_OUTPUT : ALL",
    ] {
        let found = records(&format!("alice ALL = (root) {tags}\n"));
        assert_eq!(found, ["LOG_OUTPUT: tag"], "{tags}");
    }
    for none in ["NOLOG_OUTPUT : ALL", "/usr/bin/x LOG_OUTPUT"] {
        assert!(
            records(&format!("alice ALL = {none}\n")).is_empty(),
            "{none}"
        );
    }
}

#[test]
fn a_users_name_in_another_case_may_be_the_operators() {
    for line in ["Defaults:aLICE log_output", "aLICE ALL = LOG_OUTPUT: ALL"] {
        assert!(!records(&format!("{line}\n")).is_empty(), "{line}");
    }
    let text = "Defaults log_output\nDefaults:aLICE !log_output\n";
    assert_eq!(records(text), ["log_output"], "not surely lifted");
    assert!(records("Defaults:bOB log_output\n").is_empty());
}

#[test]
fn a_comment_in_sudo_conf_hides_no_plugin() {
    for before in ["# note \\", "#1 \\", "Set x y \\ ", "Path x \\\\"] {
        let lines = logical_lines(&format!("{before}\nPlugin p o.so\n"), conf_continued);
        assert_eq!(lines.len(), 2, "{before}");
    }
    assert_eq!(
        logical_lines("Plugin p \\\no.so\n", conf_continued),
        ["Plugin p  o.so"]
    );
}

/// A system root with these files.
fn system(files: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (path, text) in files {
        let at = dir.path().join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }
    dir
}

fn on_system(files: &[(&str, &str)]) -> Option<SudoRecords> {
    records_on(&RealFilesystem, system(files).path(), &Who::default())
}

#[test]
fn a_stock_system_records_nothing() {
    let sudoers = (
        "etc/sudoers",
        "Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n",
    );
    assert_eq!(on_system(&[]), None, "no sudo");
    assert_eq!(on_system(&[sudoers]), None);
    let fedora = "# Plugin python_io python_plugin.so\nPlugin sudoers_policy sudoers.so\n\
                  Plugin sudoers_io sudoers.so\nSet disable_coredump false\n";
    assert_eq!(on_system(&[sudoers, ("etc/sudo.conf", fedora)]), None);
    // Ubuntu's desktop names sssd with no configuration of it.
    let nss = (
        "etc/nsswitch.conf",
        "passwd: files sss\nsudoers: files sss\n",
    );
    assert_eq!(on_system(&[sudoers, nss]), None);
}

#[test]
fn what_cannot_be_told_is_no_pass() {
    let untold = |files: &[(&str, &str)]| match on_system(files) {
        Some(SudoRecords::Untold(what)) => what.join(", "),
        other => panic!("{other:?}"),
    };
    let conf = |text| [("etc/sudo.conf", text)];
    assert!(untold(&conf("Plugin python_io python_plugin.so\n")).contains("a plugin in"));
    assert!(untold(&conf("Path plugin_dir /opt/x\n")).contains("plugin directory"));
    let nss = |text| ("etc/nsswitch.conf", text);
    assert!(untold(&[nss("sudoers: files ldap\n")]).contains("directory service"));
    let sssd = ("etc/sssd/sssd.conf", "[sssd]\n");
    assert!(untold(&[nss("sudoers : files sss # x\n"), sssd]).contains("directory service"));
    let cycle = ("etc/sudoers", "@include sudoers\n");
    assert_eq!(untold(&[cycle]), "includes too deep in /etc/sudoers");
    // A directory where a file is expected does not read.
    assert!(untold(&[("etc/sudoers/x", "")]).ends_with("etc/sudoers"));
    assert!(untold(&[("etc/sudo.conf/x", "")]).contains("/etc/sudo.conf"));
    assert!(untold(&[("etc/nsswitch.conf/x", "")]).contains("/etc/nsswitch.conf"));
}

#[test]
fn a_sudoers_file_the_plugin_line_names_is_read() {
    let found = on_system(&[
        (
            "etc/sudo.conf",
            "Plugin sudoers_policy sudoers.so sudoers_file=/etc/mine\n",
        ),
        ("etc/mine", "Defaults log_ttyout\n"),
    ]);
    assert_eq!(found, Some(SudoRecords::On(vec!["log_ttyout".into()])));
}

#[test]
fn an_include_by_host_name_is_followed() {
    let fs = crate::MockFilesystem::new();
    fs.mock_add_file("/etc/sudoers", "@include /etc/sudoers.%h # mine\n");
    fs.mock_add_file("/etc/sudoers.box", "Defaults log_input\n");
    let logging = scan_sudoers(&fs, Path::new("/etc/sudoers"));
    assert_eq!(logging.unread.len(), 1, "no host name: {logging:?}");
    fs.mock_add_file(HOSTNAME, "box.example\n");
    let logging = scan_sudoers(&fs, Path::new("/etc/sudoers"));
    assert_eq!(logging.io_logging, ["log_input"]);
    assert!(logging.unread.is_empty(), "{logging:?}");
}

#[test]
fn follows_include_dirs_like_sudo() {
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("sudoers");
    let drop_in = dir.path().join("sudoers.d");
    std::fs::create_dir(&drop_in).unwrap();
    std::fs::write(&main, "Defaults env_reset\n#includedir sudoers.d\n").unwrap();
    std::fs::write(drop_in.join("10-io"), "Defaults log_output\n").unwrap();
    // sudo skips names with a dot or a trailing tilde.
    std::fs::write(drop_in.join("README.txt"), "Defaults logfile=/a\n").unwrap();
    std::fs::write(drop_in.join("20-old~"), "Defaults logfile=/b\n").unwrap();
    std::fs::write(drop_in.join("30-inc"), "@include ../extra\n").unwrap();
    std::fs::write(dir.path().join("extra"), "Defaults logfile=/var/log/sudo\n").unwrap();

    let logging = scan_sudoers(&RealFilesystem, &main);
    assert_eq!(logging.io_logging, vec!["log_output"]);
    assert_eq!(logging.logfile.as_deref(), Some("/var/log/sudo"));
}

#[test]
fn an_include_cycle_terminates() {
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("sudoers");
    std::fs::write(&main, "@include sudoers\nDefaults log_input\n").unwrap();
    let logging = scan_sudoers(&RealFilesystem, &main);
    assert_eq!(logging.io_logging, vec!["log_input"]);
}

#[test]
fn an_unreadable_sudoers_contributes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let logging = scan_sudoers(&RealFilesystem, &dir.path().join("missing"));
    assert_eq!(logging, SudoLogging::default());
}

/// A sudoers file that holds a byte that is no UTF-8, as a comment in
/// Latin-1, is read as sudo reads it, where it counted as one NAILS
/// cannot read and warned so.
#[test]
fn a_sudoers_with_bytes_that_are_no_text_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sudoers");
    std::fs::write(
        &path,
        b"# Ren\xe9's machine\nDefaults logfile=\"/var/log/sudo.log\"\n",
    )
    .unwrap();
    let logging = scan_sudoers(&RealFilesystem, &path);
    assert!(logging.unread.is_empty(), "{logging:?}");
    assert_eq!(logging.logfile.as_deref(), Some("/var/log/sudo.log"));
}

/// A mock root with `sudoers`, whose `/etc/sudoers.d` is an automount point
/// with nothing mounted on it.
fn automounted(sudoers: &str) -> crate::MockFilesystem {
    let fs = crate::MockFilesystem::new();
    fs.mock_set_mount_table(
        "20 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
         40 20 0:60 / /etc/sudoers.d rw,relatime - autofs /etc/auto.sudo \
         rw,fd=7,pgrp=900,timeout=300,minproto=5,maxproto=5,direct,pipe_ino=200\n",
    );
    fs.mock_add_file("/etc/sudoers", sudoers);
    fs
}

#[test]
fn sudo_records_reads_the_running_system_through_the_guard() {
    let who = Who::default();
    let ask = |sudoers: &str| sudo_records(&automounted(sudoers), &who);
    assert_eq!(ask("Defaults env_reset\n"), None);
    let on = Some(SudoRecords::On(vec!["log_output".into()]));
    assert_eq!(ask("Defaults log_output\n"), on);
    let skipped = SudoRecords::Untold(vec!["a file on an automount point".into()]);
    assert_eq!(ask("@includedir /etc/sudoers.d\n"), Some(skipped));
    // What is on outweighs what the guard did not read.
    assert_eq!(ask("Defaults log_output\n@includedir /etc/sudoers.d\n"), on);
    let fs = automounted("");
    fs.mock_set_mount_table_error("no mountinfo");
    let untold = SudoRecords::Untold(vec!["the mount table".into()]);
    assert_eq!(sudo_records(&fs, &who), Some(untold));
}

#[test]
fn includes_too_deep_are_named_once_beside_other_doubts() {
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("sudoers");
    // A directory where a file is expected does not read.
    std::fs::create_dir(dir.path().join("closed")).unwrap();
    std::fs::write(
        &main,
        "@include closed\n@include sudoers\n@include sudoers\n",
    )
    .unwrap();
    let logging = scan_sudoers(&RealFilesystem, &main);
    let deep = |untold: &&Untold| untold.what == "includes too deep in /etc/sudoers";
    assert_eq!(logging.unread.iter().filter(deep).count(), 1);
}

#[test]
fn a_cycle_through_an_include_dir_terminates() {
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("sudoers");
    std::fs::create_dir(dir.path().join("sudoers.d")).unwrap();
    std::fs::write(&main, "@includedir sudoers.d\n").unwrap();
    let drop_in = dir.path().join("sudoers.d/10-back");
    std::fs::write(drop_in, "@includedir ../sudoers.d\n").unwrap();
    let logging = scan_sudoers(&RealFilesystem, &main);
    let what: Vec<&str> = logging.unread.iter().map(|u| u.what.as_str()).collect();
    assert_eq!(what, ["includes too deep in /etc/sudoers"]);
}

#[test]
fn a_user_whose_name_begins_like_defaults_is_still_a_user() {
    let found = records("Defaultsx ALL = LOG_OUTPUT: ALL\n");
    assert_eq!(found, ["LOG_OUTPUT: tag"]);
}

#[test]
fn a_path_setting_with_no_value_sets_nothing() {
    let logging = scan_text("Defaults logfile=\nDefaults iolog_dir=\n");
    assert!(logging.findings().is_empty(), "{logging:?}");
    let logging = scan_text("Defaults logfile=/x\nDefaults logfile=\n");
    assert_eq!(logging.logfile.as_deref(), Some("/x"));
}
