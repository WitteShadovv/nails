// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn line(words: &[&str]) -> Option<Verb> {
    parse(&words.iter().map(OsString::from).collect::<Vec<_>>())
}

#[test]
fn each_verb_parses_and_nothing_else_does() {
    assert_eq!(line(&["activate"]), Some(Verb::Activate { kernel: None }));
    let kernel = Some("6.12.112".to_string());
    assert_eq!(line(&["activate", "--kernel", "6.12.112"]), Some(Verb::Activate { kernel }));
    assert_eq!(line(&["activate", "--cancel"]), Some(Verb::Cancel));
    assert_eq!(line(&["deactivate"]), Some(Verb::Deactivate));
    assert_eq!(line(&["emergency"]), Some(Verb::Emergency));
    assert_eq!(line(&["listen"]), Some(Verb::Listen));
    assert_eq!(line(&["guard"]), Some(Verb::Guard));
    assert_eq!(line(&["status"]), Some(Verb::Status));
    let source = "/etc/nixos#laptop".to_string();
    assert_eq!(line(&["init", "/etc/nixos#laptop"]), Some(Verb::Init { source }));
    for refused in [
        &[][..],
        &["activate", "--kernel"],
        &["activate", "--kernel", "--cancel"],
        &["activate", "--cancel", "--kernel", "6.12"],
        &["activate", "extra"],
        &["emergency", "now"],
        &["status", "now"],
        &["listen", "--lid"],
        &["init"],
        &["init", "--flake"],
        &["init", "/etc/nixos#a", "extra"],
    ] {
        assert_eq!(line(refused), None, "{refused:?}");
    }
}
