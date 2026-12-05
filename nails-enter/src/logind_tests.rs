// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_reboot_asks_logind_to_kexec() {
    assert_eq!(
        reboot_args(),
        [
            "--timeout=2",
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
