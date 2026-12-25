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
    assert_eq!(line(&["check"]), Some(Verb::Check { kernel: None }));
    assert_eq!(
        line(&["check", "--kernel", "6.18.2"]),
        Some(Verb::Check { kernel: Some("6.18.2".into()) })
    );
    for wrong in
        [&["check", "--kernel"][..], &["check", "--kernel", ""], &["check", "--kernel", "-x"]]
    {
        assert_eq!(line(wrong), None, "{wrong:?}");
    }
    assert_eq!(line(&["deactivate"]), Some(Verb::Deactivate));
    assert_eq!(line(&["emergency"]), Some(Verb::Emergency));
    assert_eq!(line(&["listen"]), Some(Verb::Listen));
    assert_eq!(line(&["guard"]), Some(Verb::Guard));
    let go = Verb::LetGo { entry: "7".into(), systemctl: "/s".into(), busctl: "/b".into() };
    assert_eq!(line(&["let-go", "7", "/s", "/b"]), Some(go));
    assert_eq!(line(&["let-go"]), None);
    assert_eq!(line(&["let-go", "7", "/s"]), None);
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
        &["emergency", "now"],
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
fn a_line_that_stops_short_says_what_it_needs() {
    for (line, needs) in [
        ("init", "init --clone"),
        ("init --clone --with", "/usr/local"),
        ("init --clone --with /opt --with", "/usr/local"),
        ("activate --kernel", "release"),
        ("check --kernel", "release"),
        ("unfence", "`media`"),
    ] {
        let words: Vec<OsString> = line.split(' ').map(OsString::from).collect();
        let text = retired(&words).expect(line);
        assert!(text.contains(needs) && !text.contains(MIGRATION), "{line}: {text}");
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

#[test]
fn update_takes_a_file_or_undo_and_nothing_else() {
    let args = |line: &str| line.split(' ').map(OsString::from).collect::<Vec<_>>();
    let update = |line: &str| parse(&args(line));
    assert_eq!(update("update"), Some(Verb::Update(Update::Network)));
    assert_eq!(update("update --undo"), Some(Verb::Update(Update::Undo)));
    let file = Update::File("a.tar.gz".into());
    assert_eq!(update("update --from a.tar.gz"), Some(Verb::Update(file)));
    for bad in ["update a.tar.gz", "update --from", "update --from --undo", "update --undo x"] {
        assert_eq!(update(bad), None, "{bad}");
    }
    let short = retired(&args("update --from")).expect("what is missing");
    assert!(short.contains(".minisig"), "{short}");
}
