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
    assert_eq!(line(&["check"]), Some(Verb::Check));
    assert_eq!(line(&["deactivate"]), Some(Verb::Deactivate));
    assert_eq!(line(&["emergency"]), Some(Verb::Emergency));
    assert_eq!(line(&["listen"]), Some(Verb::Listen));
    assert_eq!(line(&["guard"]), Some(Verb::Guard));
    assert_eq!(line(&["status"]), Some(Verb::Status));
    assert_eq!(line(&["media"]), Some(Verb::Media));
    assert_eq!(line(&["refence"]), Some(Verb::Refence));
    let identity = "8:16:42".to_string();
    assert_eq!(line(&["unfence", "8:16:42"]), Some(Verb::Unfence { identity }));
    let source = "/etc/nixos#laptop".to_string();
    assert_eq!(line(&["init", "/etc/nixos#laptop"]), Some(Verb::Init { source }));
    for refused in [
        &[][..],
        &["activate", "--kernel"],
        &["activate", "--kernel", "--cancel"],
        &["activate", "--cancel", "--kernel", "6.12"],
        &["activate", "extra"],
        &["status", "now"],
        &["listen", "--lid"],
        &["check", "now"],
        &["media", "all"],
        &["unfence"],
        &["unfence", "--all"],
        &["unfence", "8:16:42", "8:32:43"],
        &["refence", "8:16"],
        &["init"],
        &["init", "--flake"],
        &["init", "/etc/nixos#a", "extra"],
    ] {
        assert_eq!(line(refused), None, "{refused:?}");
    }
}

#[test]
fn clone_takes_with_pairs_only() {
    let args = |line: &str| -> Vec<OsString> { line.split(' ').map(OsString::from).collect() };
    assert_eq!(parse(&args("init --clone")), Some(Verb::Clone { with: Vec::new() }));
    assert_eq!(
        parse(&args("init --clone --with /opt --with /usr/local")),
        Some(Verb::Clone { with: vec!["/opt".into(), "/usr/local".into()] })
    );
    for line in [
        "init --clone --with",
        "init --clone /opt",
        "init --clone --with --with",
        "init --clone --kernel x",
    ] {
        assert_eq!(parse(&args(line)), None, "{line}");
    }
}

#[test]
fn every_line_whose_verb_is_emergency_powers_off() {
    for words in [
        &["emergency"][..],
        &["-q", "emergency"],
        &["emergency", "-q"],
        &["--quiet", "emergency"],
        &["emergency", "--quiet"],
        &["--no-log-file", "emergency"],
        &["emergency", "--json"],
        &["--json", "emergency"],
        &["-c", "/mnt/data/nails.toml", "emergency"],
        &["--config", "/mnt/data/nails.toml", "emergency", "-v"],
        &["--color", "never", "emergency"],
        &["emergency", "--poweroff"],
        &["emergency", "--reboot"],
        &["emergency", "--countdown", "5"],
        &["emergency", "--poweroff", "--json", "--color", "never"],
        &["emergency", "now"],
        &["--", "emergency"],
    ] {
        assert_eq!(line(words), Some(Verb::Emergency), "{words:?}");
    }
    // The line of the soft-reboot engine's operator guide, after the program.
    let old = ["emergency", "--poweroff"].map(OsString::from);
    assert!(is_emergency(&old));
    // A word that is not UTF-8 does not keep the power-off from happening.
    let odd = [OsString::from("emergency"), std::os::unix::ffi::OsStringExt::from_vec(vec![0xff])];
    assert_eq!(parse(&odd), Some(Verb::Emergency));
}

#[test]
fn only_the_help_or_another_verb_is_no_emergency() {
    for words in [
        &["emergency", "--help"][..],
        &["emergency", "-h"],
        &["--help", "emergency"],
        &["-c", "emergency"],
        &["--config", "emergency", "status"],
        &["status", "emergency"],
        &["config", "set", "window.emergency", "poweroff"],
        &["init", "emergency"],
        &[],
    ] {
        assert_ne!(line(words), Some(Verb::Emergency), "{words:?}");
    }
}

#[test]
fn a_line_of_the_soft_reboot_engine_names_the_migration_guide() {
    let said = |words: &[&str]| retired(&words.iter().map(OsString::from).collect::<Vec<_>>());
    for gone in GONE {
        let text = said(&["-q", gone]).expect(gone);
        assert!(text.contains(gone) && text.contains(MIGRATION), "{text}");
    }
    for old in [
        &["activate", "--overlay-only"][..],
        &["--json", "status"],
        &["status", "--json"],
        &["deactivate", "-y"],
        &["check", "--overlay-only"],
        &["init", "--force", "/etc/nixos#laptop"],
    ] {
        let text = said(old).expect("an old line");
        assert!(text.starts_with(USAGE) && text.contains(MIGRATION), "{text}");
    }
    for other in [
        &["activate"][..],
        &["emergency", "--poweroff"],
        &["recover", "--help"],
        &["activate", "-h"],
        &["verify"],
        &["config", "show"],
        &["gui"],
        &[],
    ] {
        assert_eq!(said(other), None, "{other:?}");
    }
}
