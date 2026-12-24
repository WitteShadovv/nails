// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use nails_api::protocol::Hello;
use std::path::Path;

#[test]
fn a_duration_has_a_space_before_its_unit() {
    for (seconds, words) in [
        (-5, "less than 1 min"),
        (59, "less than 1 min"),
        (60, "1 min"),
        (2400, "40 min"),
        (3600, "1 h"),
        (7800, "2 h 10 min"),
        (90061, "25 h 1 min"),
    ] {
        assert_eq!(duration(seconds), words, "{seconds}");
    }
}

#[test]
fn counts_agree_with_their_nouns() {
    assert_eq!(problems(1), "1 problem. Nothing was changed.");
    assert_eq!(problems(2), "2 problems. Nothing was changed.");
}

#[test]
fn terminal_lines_name_the_engine_on_the_hidden_volume() {
    let engine = Path::new("/mnt/data/nails");
    assert_eq!(
        open_from_terminal(Some(engine)),
        "Open a terminal and run: sudo /mnt/data/nails gui"
    );
    assert_eq!(
        engine_fix("Run `sudo /mnt/data/nails check` to see why"),
        "Run sudo /mnt/data/nails check to see why"
    );
}

#[test]
fn a_mismatch_names_what_differs() {
    let hello = |protocol, engine: &str| Hello {
        protocol,
        engine: engine.to_string(),
    };
    assert_eq!(
        mismatch(&hello(1, "0.4.0"), &hello(1, "0.3.0")),
        "This window is from release 0.4.0 and NAILS on the hidden volume from release 0.3.0. \
         They work together only when both come from one release."
    );
    assert!(
        mismatch(&hello(2, "0.4.0"), &hello(1, "0.4.0"))
            .contains("protocol 2 and NAILS on the hidden volume protocol 1")
    );
}

#[test]
fn an_engine_sentence_gets_its_capital_and_its_full_stop() {
    assert_eq!(
        sentence("the token names no plan"),
        "The token names no plan."
    );
    assert_eq!(sentence("  Done.  "), "Done.");
    assert_eq!(sentence("Why?"), "Why?");
    assert_eq!(sentence(""), "");
    assert_eq!(
        sentence("host 'ubuntu' has no layer"),
        "Host 'ubuntu' has no layer."
    );
}

#[test]
fn an_engine_sentence_that_starts_with_a_name_keeps_its_case() {
    for (engine, shown) in [
        (
            "systemd 255 supports soft-reboot",
            "systemd 255 supports soft-reboot.",
        ),
        (
            "soft-reboot.target and systemd-soft-reboot.service are installed",
            "soft-reboot.target and systemd-soft-reboot.service are installed.",
        ),
        (
            "timesyncd keeps a clock file",
            "timesyncd keeps a clock file.",
        ),
        ("apt/dpkg are present", "apt/dpkg are present."),
        ("ip, nft: present", "ip, nft: present."),
        ("1.8 GB free", "1.8 GB free."),
    ] {
        assert_eq!(sentence(engine), shown);
    }
}

#[test]
fn the_window_title_and_app_id_name_nothing_about_the_tool_or_the_storage() {
    for neutral in [WINDOW_TITLE, APP_ID] {
        let lowered = neutral.to_lowercase();
        for word in [
            "nails",
            "hidden",
            "decoy",
            "emergency",
            "rehearsal",
            "veracrypt",
            "luks",
            "cryptsetup",
            "/mnt",
        ] {
            assert!(!lowered.contains(word), "{neutral} names {word}");
        }
    }
    assert_eq!(
        APP_ID, "session",
        "the menu entry of a hidden session is session.desktop"
    );
}

/// Plasma keeps the app ids of a decoy's open windows at a logout, so the
/// window has one there that an open terminal has too.
#[test]
fn only_beside_a_decoys_plasma_the_window_has_the_terminals_app_id() {
    assert_eq!(app_id(false, "KDE"), PLASMA_TERMINAL);
    assert_eq!(app_id(false, "X-Vendor:KDE"), PLASMA_TERMINAL);
    for (kexec_session, desktop) in [
        (true, "KDE"),
        (false, "GNOME"),
        (false, "XKDE"),
        (false, ""),
    ] {
        assert_eq!(app_id(kexec_session, desktop), APP_ID, "{desktop}");
    }
}
