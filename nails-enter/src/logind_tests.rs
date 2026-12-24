// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_end_asks_logind_for_a_power_off() {
    assert_eq!(
        power_off_args(),
        [
            "call",
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
            "PowerOff",
            "b",
            "false"
        ]
    );
}

/// The call waits for logind's answer as long as the tool runner
/// lets it: with a `--timeout` of its own, `busctl` gives up on a logind that
/// answers late and ends with an error, which reads as a refusal while
/// logind still acts on the call.
#[test]
fn the_power_off_call_sets_no_timeout_of_its_own() {
    assert!(
        !power_off_args().iter().any(|arg| arg.starts_with("--timeout")),
        "{:?}",
        power_off_args()
    );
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
    nails_sys::test_support::write_executable(&tool, script, 0o755);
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

#[test]
fn the_sleep_flag_is_asked_of_logind() {
    for (data, preparing) in [("true", true), ("false", false)] {
        let dir = tempfile::tempdir().expect("a directory");
        let (calls, tool) = busctl(dir.path(), &format!("{{\"type\":\"b\",\"data\":{data}}}"), 0);
        assert_eq!(preparing_for_sleep(&tool), Some(preparing));
        let asked = std::fs::read_to_string(calls).expect("the calls");
        let expected =
            format!("--json=short --timeout=2 get-property {MANAGER_ARGS} PreparingForSleep\n");
        assert_eq!(asked, expected);
    }
    let dir = tempfile::tempdir().expect("a directory");
    let (_, tool) = busctl(dir.path(), "{\"type\":\"b\",\"data\":false}", 1);
    assert_eq!(preparing_for_sleep(&tool), None, "a busctl that failed");
}

fn kill_of(user_processes: bool, only: &[&str], exclude: &[&str]) -> Kill {
    let own = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
    Kill { user_processes, only: own(only), exclude: own(exclude) }
}

/// logind's own rule, row by row (`manager_shall_kill`).
#[test]
fn logind_ends_a_logins_programs_as_its_own_rule_says() {
    for (kill, user, ends) in [
        // The settings every distribution ships: nobody.
        (kill_of(false, &[], &["root"]), "root", false),
        (kill_of(false, &[], &["root"]), "ada", false),
        // KillUserProcesses=yes: everybody but the excluded.
        (kill_of(true, &[], &["root"]), "ada", true),
        (kill_of(true, &[], &["root"]), "root", false),
        // No user excluded by name: an older systemd lets root be all the same.
        (kill_of(true, &[], &[]), "root", false),
        (kill_of(true, &[], &[]), "ada", true),
        // Another user excluded by name: root is no longer let be.
        (kill_of(true, &[], &["ada"]), "root", true),
        (kill_of(true, &[], &["ada"]), "ada", false),
        // Named users only, whatever KillUserProcesses says.
        (kill_of(false, &["ada"], &["root"]), "ada", true),
        (kill_of(true, &["ada"], &["root"]), "bob", false),
        (kill_of(false, &["root"], &["ada"]), "root", true),
        // Excluded wins over named.
        (kill_of(true, &["ada"], &["ada"]), "ada", false),
    ] {
        assert_eq!(kill.ends(user, true), ends, "{kill:?} {user}");
    }
}

/// A newer logind takes an empty `KillExcludeUsers` to let nobody be, root
/// neither. The default, which it answers as `root`, lets root be.
#[test]
fn an_empty_exclusion_lets_root_be_only_where_logind_takes_it_so() {
    assert!(!kill_of(true, &[], &[]).ends("root", true));
    assert!(kill_of(true, &[], &[]).ends("root", false));
    assert!(!kill_of(false, &["root"], &[]).ends("root", true));
    assert!(kill_of(false, &["root"], &[]).ends("root", false));
    for empty_spares_root in [true, false] {
        assert!(!kill_of(false, &[], &[]).ends("root", empty_spares_root));
        assert!(!kill_of(true, &[], &["root"]).ends("root", empty_spares_root));
        assert!(kill_of(true, &[], &[]).ends("ada", empty_spares_root));
    }
}

const KILL_REPLY: &str = "{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[]}\n{\"type\":\"as\",\"data\":[\"root\"]}\n";

#[test]
fn the_kill_settings_read_from_three_lines_of_busctl_json() {
    assert_eq!(parse_kill(KILL_REPLY), Some(kill_of(true, &[], &["root"])));
    let named = "{\"type\":\"b\",\"data\":false}\n\n{\"type\":\"as\",\"data\":[\"ada\",\"bob\"]}\n{\"type\":\"as\",\"data\":[]}";
    assert_eq!(parse_kill(named), Some(kill_of(false, &["ada", "bob"], &[])));
    for bad in [
        "",
        "{\"type\":\"b\",\"data\":true}",
        "{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[]}",
        // The lines in another order, a name that is no text, a fourth line.
        "{\"type\":\"as\",\"data\":[]}\n{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[]}",
        "{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[1]}\n{\"type\":\"as\",\"data\":[]}",
        "{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[]}\n{\"type\":\"as\",\"data\":[2]}",
        "{\"type\":\"b\",\"data\":true}\n{\"type\":\"as\",\"data\":[]}\n{\"type\":\"as\",\"data\":[]}\n{\"type\":\"b\",\"data\":true}",
        "not json",
    ] {
        assert_eq!(parse_kill(bad), None, "{bad}");
    }
}

#[test]
fn the_kill_settings_are_asked_of_logind() {
    let dir = tempfile::tempdir().expect("a directory");
    let (calls, tool) = busctl(dir.path(), KILL_REPLY.trim_end(), 0);
    assert_eq!(kill(&tool), Some(kill_of(true, &[], &["root"])));
    let asked = std::fs::read_to_string(calls).expect("the calls");
    let expected = format!(
        "--json=short --timeout=2 get-property {MANAGER_ARGS} KillUserProcesses KillOnlyUsers \
         KillExcludeUsers\n"
    );
    assert_eq!(asked, expected);
    let dir = tempfile::tempdir().expect("a directory");
    let (_, tool) = busctl(dir.path(), KILL_REPLY.trim_end(), 1);
    assert_eq!(kill(&tool), None, "a busctl that failed");
}

const SESSIONS: &str = r#"{"type":"a(susso)","data":[[
    ["2",1000,"ada","","/org/freedesktop/login1/session/_32"],
    ["c1",0,"root","seat0","/org/freedesktop/login1/session/c1"]
]]}"#;

#[test]
fn a_sessions_user_reads_from_the_list_of_sessions() {
    assert_eq!(parse_session_user(SESSIONS, "2").as_deref(), Some("ada"));
    assert_eq!(parse_session_user(SESSIONS, "c1").as_deref(), Some("root"));
    assert_eq!(parse_session_user(SESSIONS, "3"), None, "no such session");
    assert_eq!(parse_session_user(SESSIONS, ""), None);
    assert_eq!(parse_session_user(r#"{"type":"a(susso)","data":[[]]}"#, "2"), None);
    assert_eq!(parse_session_user(r#"{"data":[[["2",1000]]]}"#, "2"), None, "no name");
    assert_eq!(
        parse_session_user(r#"{"data":[[["2",1000,7]]]}"#, "2"),
        None,
        "a name that is no text"
    );
    assert_eq!(parse_session_user("not json", "2"), None);
}

#[test]
fn a_sessions_user_is_asked_of_logind() {
    let dir = tempfile::tempdir().expect("a directory");
    let reply = r#"{"type":"a(susso)","data":[[["7",0,"root","seat0","/x"]]]}"#;
    let (calls, tool) = busctl(dir.path(), reply, 0);
    assert_eq!(session_user(&tool, "7").as_deref(), Some("root"));
    assert_eq!(session_user(&tool, "8"), None);
    let asked = std::fs::read_to_string(calls).expect("the calls");
    let call = format!("--json=short --timeout=2 call {MANAGER_ARGS} ListSessions\n");
    assert_eq!(asked, format!("{call}{call}"));
    let dir = tempfile::tempdir().expect("a directory");
    let (_, tool) = busctl(dir.path(), reply, 1);
    assert_eq!(session_user(&tool, "7"), None, "a busctl that failed");
}
