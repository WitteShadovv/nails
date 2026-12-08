// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_reboot_asks_logind_to_kexec() {
    assert_eq!(
        reboot_args(),
        [
            "call",
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "RebootWithFlags",
            "t",
            "2"
        ]
    );
}

/// The reboot call waits for logind's answer as long as the tool runner
/// lets it: with a `--timeout` of its own, `busctl` gives up on a logind that
/// answers late and ends with an error, which reads as a refusal while
/// logind still acts on the call.
#[test]
fn the_reboot_call_sets_no_timeout_of_its_own() {
    assert!(!reboot_args().iter().any(|arg| arg.starts_with("--timeout")), "{:?}", reboot_args());
}

#[test]
fn the_shutdown_flag_reads_from_busctl_json() {
    assert_eq!(parse_preparing("{\"type\":\"b\",\"data\":true}\n"), Some(true));
    assert_eq!(parse_preparing("{\"type\":\"b\",\"data\":false}"), Some(false));
    for bad in ["", "{}", "{\"type\":\"s\",\"data\":\"yes\"}", "true"] {
        assert_eq!(parse_preparing(bad), None, "{bad}");
    }
}

#[test]
fn only_a_block_on_shutdown_blocks() {
    let reply = r#"{"type":"a(ssssuu)","data":[[
        ["shutdown:sleep","UPower","Pause","delay",0,812],
        ["shutdown","apt","Upgrading","block",0,900],
        ["sleep","GNOME","Lock","block",1000,1200],
        ["handle-power-key:shutdown","gsd","Keys","block-weak",1000,1300]
    ]]}"#;
    assert_eq!(parse_blockers(reply), Some(vec!["apt".to_string()]));
    assert_eq!(parse_blockers(r#"{"type":"a(ssssuu)","data":[[]]}"#), Some(vec![]));
    assert_eq!(parse_blockers(r#"{"data":[[["shutdown"]]]}"#), None);
    assert_eq!(parse_blockers("not json"), None);
}

/// A busctl in `dir` that notes its arguments and prints `reply`, ending
/// with `status`: the calls file, and the tool.
fn busctl(dir: &Path, reply: &str, status: u8) -> (std::path::PathBuf, std::path::PathBuf) {
    let (calls, tool) = (dir.join("calls"), dir.join("busctl"));
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\nprintf '%s\\n' '{reply}'\nexit {status}\n",
        calls.display()
    );
    nails_teardown::test_support::write_executable(&tool, script, 0o755);
    (calls, tool)
}

const MANAGER_ARGS: &str =
    "org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager";

#[test]
fn the_shutdown_flag_is_asked_of_logind() {
    for (data, preparing) in [("true", true), ("false", false)] {
        let dir = tempfile::tempdir().expect("a directory");
        let (calls, tool) = busctl(dir.path(), &format!("{{\"type\":\"b\",\"data\":{data}}}"), 0);
        assert_eq!(preparing_for_shutdown(&tool), Some(preparing));
        let asked = std::fs::read_to_string(calls).expect("the calls");
        let expected =
            format!("--json=short --timeout=2 get-property {MANAGER_ARGS} PreparingForShutdown\n");
        assert_eq!(asked, expected);
    }
    let dir = tempfile::tempdir().expect("a directory");
    let (_, tool) = busctl(dir.path(), "{\"type\":\"b\",\"data\":true}", 1);
    assert_eq!(preparing_for_shutdown(&tool), None, "a busctl that failed");
}

#[test]
fn the_blockers_are_asked_of_logind() {
    let reply = r#"{"type":"a(ssssuu)","data":[[["shutdown","apt","Upgrading","block",0,900]]]}"#;
    let dir = tempfile::tempdir().expect("a directory");
    let (calls, tool) = busctl(dir.path(), reply, 0);
    assert_eq!(blockers(&tool), Some(vec!["apt".to_string()]));
    let asked = std::fs::read_to_string(calls).expect("the calls");
    assert_eq!(asked, format!("--json=short --timeout=2 call {MANAGER_ARGS} ListInhibitors\n"));
    let dir = tempfile::tempdir().expect("a directory");
    let (_, tool) = busctl(dir.path(), reply, 1);
    assert_eq!(blockers(&tool), None, "a busctl that failed");
}
