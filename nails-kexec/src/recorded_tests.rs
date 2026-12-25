// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_core::MockFilesystem;
use std::os::unix::fs::symlink;

const ID: &str = "terminal-recorded";

/// A fake `/proc` of these processes: pid, parent, program, comm, open files.
fn proc(processes: &[(u32, u32, &str, &str, &[&str])]) -> tempfile::TempDir {
    let proc = tempfile::tempdir().expect("a directory");
    for (pid, parent, exe, comm, files) in processes {
        let dir = proc.path().join(pid.to_string());
        std::fs::create_dir_all(dir.join("fd")).expect("mkdir");
        let stat = format!("{pid} ({comm}) S {parent} 1 1 0\n");
        std::fs::write(dir.join("stat"), stat).expect("write");
        std::fs::write(dir.join("comm"), format!("{comm}\n")).expect("write");
        symlink(exe, dir.join("exe")).expect("a link");
        for (n, file) in files.iter().enumerate() {
            symlink(file, dir.join("fd").join(n.to_string())).expect("a link");
        }
    }
    proc
}

const INIT: (u32, u32, &str, &str, &[&str]) = (1, 0, "/usr/lib/systemd/systemd", "systemd", &[]);
const SHELL: (u32, u32, &str, &str, &[&str]) = (20, 1, "/usr/bin/bash", "bash", &[]);

/// The refusal for a tool (40) run by a sudo with these open files.
fn under_sudo(files: &[&str]) -> Result<(), Refusal> {
    let proc = proc(&[
        INIT,
        SHELL,
        (30, 20, "/usr/bin/sudo", "sudo", &["/dev/pts/1", "socket:[7]"]),
        (31, 30, "/usr/bin/sudo", "sudo", files),
        (40, 31, "/mnt/data/tool", "tool", &["/tmp/timing"]),
    ]);
    judge_above(proc.path(), 40)
}

#[test]
fn a_sudo_that_holds_an_io_logs_timing_file_records() {
    assert!(under_sudo(&["/dev/ptmx"]).is_ok(), "a plain sudo, and this program's own files");
    let refused = under_sudo(&["/dev/ptmx", "/var/log/sudo-io/00/00/01/timing"]);
    let refused = refused.expect_err("it records");
    assert_eq!(refused.id, ID);
    assert!(refused.text.starts_with("sudo records this terminal"), "{}", refused.text);
}

#[test]
fn a_recorder_anywhere_above_refuses_and_a_script_of_that_name_does_not() {
    let run = |exe: &str, comm: &str| {
        let sudo: (u32, u32, &str, &str, &[&str]) = (30, 21, "/usr/bin/sudo", "sudo", &[]);
        let proc = proc(&[INIT, SHELL, (21, 20, exe, comm, &[]), sudo, (40, 30, "/x", "x", &[])]);
        judge_above(proc.path(), 40)
    };
    for (exe, comm) in [
        ("/usr/bin/script", "script"),
        ("/usr/bin/tlog-rec-session", "tlog-rec-sessio"),
        ("/usr/bin/python3.13", "asciinema"),
    ] {
        assert_eq!(run(exe, comm).expect_err(exe).id, ID);
    }
    assert!(run("/usr/bin/bash", "script").is_ok(), "a shell script called script");
    assert!(run("/usr/bin/fish", "fish").is_ok());
}

#[test]
fn a_parent_that_ended_is_no_recorder_and_one_that_does_not_read_refuses() {
    let proc = proc(&[(40, 39, "/x", "x", &[])]);
    assert!(judge_above(proc.path(), 40).is_ok(), "39 is gone");
    std::fs::create_dir_all(proc.path().join("39/comm")).expect("mkdir");
    assert_eq!(judge_above(proc.path(), 40).expect_err("unreadable").id, ID);
}

/// Only an open file that is gone says nothing: any other error refuses.
#[test]
fn an_open_file_of_sudo_that_does_not_read_refuses() {
    let sudo: (u32, u32, &str, &str, &[&str]) = (30, 20, "/usr/bin/sudo", "sudo", &["/dev/ptmx"]);
    let proc = proc(&[INIT, SHELL, sudo, (40, 30, "/x", "x", &[])]);
    assert!(judge_above(proc.path(), 40).is_ok());
    // No link, so its target cannot be read.
    std::fs::write(proc.path().join("30/fd/1"), "").expect("write");
    let refused = judge_above(proc.path(), 40).expect_err("unreadable");
    assert!(refused.text.starts_with("cannot tell"), "{}", refused.text);
}

#[test]
fn sudos_variables_say_whom_it_ran_this_for() {
    let set = |name: &str| match name {
        "SUDO_USER" => Some("alice".to_string()),
        "SUDO_COMMAND" => Some("/mnt/data/tool check --all".to_string()),
        _ => None,
    };
    let all = Who { user: Some("alice".into()), command: Some("/mnt/data/tool".into()) };
    assert_eq!(who(set), all);
    let none = Who { user: None, command: None };
    assert_eq!(who(|_| Some(String::new())), none, "an empty one says nothing");
    assert_eq!(who(|_| None), none);
}

fn settings(files: &[(&str, &str)], user: &str) -> Result<(), Refusal> {
    let fs = MockFilesystem::new();
    fs.mock_set_mount_table("20 1 8:2 / / rw - ext4 /dev/sda2 rw\n");
    files.iter().for_each(|(path, text)| fs.mock_add_file(path, text));
    judge_settings(&fs, &Who { user: Some(user.into()), command: None })
}

#[test]
fn sudos_settings_refuse_for_the_user_they_record() {
    let text = "Defaults log_output, log_input\nDefaults:bob !log_output, !log_input\n";
    let sudoers = [("/etc/sudoers", text)];
    assert!(settings(&sudoers, "bob").is_ok());
    let refused = settings(&sudoers, "alice").expect_err("recorded");
    assert_eq!(refused.id, ID);
    assert!(refused.text.contains("(log_input, log_output)"), "{}", refused.text);
    let log = [("/etc/sudoers", "Defaults logfile=/var/log/sudo.log\n")];
    assert!(settings(&log, "alice").is_ok(), "a log of commands holds no output");
}

#[test]
fn every_text_is_one_line_with_a_remedy_and_no_withheld_word() {
    let deep = "@include /etc/sudoers.d/nails\n@include /etc/sudoers\n";
    let mut texts = vec![
        under_sudo(&["/var/log/sudo-io/1/timing"]).expect_err("recorded").text,
        settings(&[("/etc/sudoers", "Defaults log_ttyout\n")], "a").expect_err("on").text,
        settings(&[("/etc/sudoers", deep)], "a").expect_err("too deep").text,
        settings(&[("/etc/sudo.conf", "Plugin x_io x.so\n")], "a").expect_err("a plugin").text,
        judge_above(Path::new("/nonexistent"), 1).expect_err("no proc").text,
    ];
    let fs = MockFilesystem::new();
    fs.mock_set_mount_table("20 1 8:2 / / rw - ext4 /dev/sda2 rw\n");
    fs.mock_add_file("/etc/sudoers", "@include /etc/sudoers.d/nails\n");
    fs.mock_set_lookup_error("/etc/sudoers.d/nails", io::ErrorKind::PermissionDenied);
    texts.push(judge_settings(&fs, &Who::default()).expect_err("unreadable").text);
    assert!(texts.last().is_some_and(|text| text.contains("a file /etc/sudoers includes")));
    let fix = crate::readiness::remedy(ID).shown();
    assert!(!fix.is_empty() && !fix.contains('\n'));
    for text in &texts {
        assert!(!text.contains('\n') && text.contains("; "), "{text}");
    }
    for text in texts.into_iter().chain([fix.to_owned()]) {
        let lower = text.to_ascii_lowercase();
        let withheld = crate::checks::WITHHELD.iter().find(|word| lower.contains(**word));
        assert_eq!(withheld, None, "a withheld word in {text}");
    }
}

#[test]
fn it_is_asked_before_the_verbs_first_word() {
    let source = include_str!("entry.rs");
    for (verb, says) in [
        ("fn before_copy(", "volume::of_program("),
        ("fn check(", "crate::readiness::run("),
        ("Verb::Init { source } =>", "crate::init_nixos::init("),
        ("Verb::Clone { with } =>", "crate::clone::init("),
    ] {
        let from = source.find(verb).expect(verb);
        let at = |call: &str| from + source[from..].find(call).expect(call);
        assert!(at("unrecorded_root()") < at(says), "{verb}");
    }
    for (verb, says) in [
        ("Verb::Cancel =>", "power::cancel("),
        ("Verb::Status =>", "crate::network::running_status("),
        ("Verb::Media =>", "Places::running()"),
    ] {
        let from = source.find(verb).expect(verb);
        let at = |call: &str| from + source[from..].find(call).expect(call);
        assert!(at("unrecorded_here()") < at(says), "{verb}");
    }
    // sudo's settings are the decoy's files: no read of them stamps one.
    let from = source.find("fn unrecorded_root(").expect("its body");
    let at = |call: &str| from + source[from..].find(call).expect(call);
    assert!(at("activate::quiet()?") < at("recorded::by_settings()?"));
}
