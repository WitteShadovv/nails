// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

use super::*;

fn lines(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|line| (*line).to_string()).collect()
}

/// The identifiers the rules test pins, read from its source.
fn pinned() -> Vec<String> {
    let rules = include_str!("../../../nails-core/tests/core_crate_rules.rs");
    let start = rules.find("const REFUSAL_IDS").expect("the pinned list");
    let list = &rules[start..];
    let list = &list[..list.find("];").expect("the list's end")];
    list.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

#[test]
fn every_pinned_refusal_has_a_remedy_and_no_other_is_known() {
    let mut known: Vec<String> = REMEDIES.iter().map(|(id, _)| (*id).to_string()).collect();
    known.sort();
    let mut pinned = pinned();
    pinned.sort();
    assert!(pinned.len() > 50, "{pinned:?}");
    assert_eq!(known, pinned);
    assert!(REMEDIES.iter().all(|(_, remedy)| !remedy.is_empty()));
}

#[test]
fn a_known_refusal_shows_its_id_text_and_remedy() {
    let read = read(&lines(&[
        "no IOMMU translates the disk's controller (iommu-off)",
    ]));
    assert_eq!(
        read,
        [Line::Refusal {
            id: "iommu-off".to_string(),
            text: "no IOMMU translates the disk's controller".to_string(),
            remedy: remedy("iommu-off").unwrap(),
        }]
    );
}

#[test]
fn an_unknown_id_shows_the_raw_line() {
    let line = "something new refused (brand-new-id)";
    assert_eq!(read(&lines(&[line])), [Line::Unknown(line.to_string())]);
}

#[test]
fn a_kept_check_takes_the_fix_line_under_it_as_its_remedy() {
    let read = read(&lines(&[
        "swap: refused: swap is on",
        "  fix: Turn swap off.",
        "locate-database: warning: updatedb may run",
        "refused by swap (kept-check)",
    ]));
    assert_eq!(read.len(), 3, "{read:?}");
    assert_eq!(
        read[0],
        Line::Check {
            name: "swap".to_string(),
            refused: true,
            message: "swap is on".to_string(),
            remedy: Some("Turn swap off.".to_string()),
        }
    );
    assert!(matches!(
        &read[1],
        Line::Check {
            refused: false,
            remedy: None,
            ..
        }
    ));
    assert!(matches!(&read[2], Line::Refusal { id, .. } if id == "kept-check"));
}

#[test]
fn other_lines_are_notes() {
    let note = "The next start does not carry these start settings of this system:";
    assert_eq!(read(&lines(&[note])), [Line::Note(note.to_string())]);
    for odd in ["a (Upper)", "a ()", "(x", "Name: refused: x"] {
        assert_eq!(read(&lines(&[odd])), [Line::Note(odd.to_string())], "{odd}");
    }
}

#[test]
fn only_exit_code_zero_passes() {
    assert!(passed(Some(0)));
    for code in [Some(1), Some(2), Some(-1), None] {
        assert!(!passed(code), "{code:?}");
    }
}

/// A remedy names only controls the page has: the window's Emergency
/// control does not show on the decoy, and the unload's button is
/// "Unload and Power Off". Removable Media's refusals name its Look Again.
/// Every "Use <Control>" counts, not the first only.
#[test]
fn every_remedy_names_only_controls_that_exist() {
    let named = [
        crate::text::KEXEC_CANCEL_CONFIRM,
        crate::text::KEXEC_CHECK,
        crate::text::SESSION_MEDIA_AGAIN,
    ];
    let exists = |control: &str| named.iter().any(|label| control.starts_with(label));
    for (id, remedy) in REMEDIES {
        assert!(!remedy.contains("Emergency"), "{id}: {remedy}");
        assert!(!remedy.contains("Cancel Loaded Kernel"), "{id}: {remedy}");
        for control in named_controls(remedy) {
            assert!(
                exists(control),
                "{id} names a control the page lacks: {remedy}"
            );
        }
    }
    // The second of two is read as well as the first.
    let two = "Use Check first. Use Cancel Loaded Kernel then.";
    let controls = named_controls(two);
    assert_eq!(controls.len(), 2);
    assert!(exists(controls[0]));
    assert!(!exists(controls[1]));
    assert!(named_controls("Use a volume with another mode.").is_empty());
}

/// A volume with ext2 or ext3 is taken, so the advice does not ask for ext4
/// alone.
#[test]
fn the_file_system_remedy_names_every_one_that_works() {
    let shown = remedy("volume-filesystem").expect("known");
    for kind in ["ext4", "ext3", "ext2"] {
        assert!(shown.contains(kind), "{shown}");
    }
}

/// The `end` remedy says to switch off by hand where the keys may be in
/// memory, and to mount again only otherwise.
#[test]
fn the_end_remedy_puts_switching_off_first() {
    assert_eq!(
        remedy("end"),
        Some(
            "See the text. If it says the running kernel may hold the volume's keys, or that \
             the power-off did not happen, switch this computer off by hand now with its power \
             button. Otherwise the volume is closed: open and mount it again to try again."
        )
    );
}

/// The two phrases are the program's own: a reword there fails here, so it
/// cannot bring Enter back silently.
#[test]
fn the_switch_off_phrases_are_the_programs_own() {
    let power = include_str!("../../../nails-kexec/src/power.rs");
    let finish = include_str!("../../../nails-kexec/src/finish.rs");
    assert!(
        power.contains(POWER_OFF_FAILED),
        "power.rs no longer says it"
    );
    assert!(
        finish.contains(KEYS_IN_MEMORY),
        "finish.rs no longer says it"
    );
}

/// Either phrase alone says to switch off.
#[test]
fn each_switch_off_phrase_alone_says_to_switch_off() {
    assert!(says_switch_off(
        "the guard is gone; the running kernel may hold the volume's keys by now"
    ));
    assert!(says_switch_off("the power-off did not happen: EIO"));
    assert!(!says_switch_off("the volume's keys are in the table"));
    let read = read(&lines(&[
        "the running kernel may hold the volume's keys by now",
    ]));
    assert!(matches!(&read[0], Line::SwitchOff(_)), "{read:?}");
}

/// The line under a check is its remedy only when it says so, and the
/// program's fix never takes the place of the window's own.
#[test]
fn a_fix_line_belongs_to_the_line_above_it() {
    let read = read(&lines(&[
        "swap: refused: a disk swap",
        "  fix: turn it off",
        "decoy-persistence: warning: a record",
        "First start with this kernel and firmware.",
        "no IOMMU (iommu-off)",
        "  fix: turn the IOMMU on",
        "something new (new-id)",
        "  fix: do this",
    ]));
    assert!(matches!(&read[0], Line::Check { remedy: Some(fix), .. } if fix == "turn it off"));
    assert!(
        matches!(&read[1], Line::Check { remedy: None, .. }),
        "{read:?}"
    );
    assert!(matches!(&read[2], Line::Note(_)), "{read:?}");
    assert!(matches!(&read[3], Line::Refusal { id, .. } if id == "iommu-off"));
    assert!(
        matches!(&read[4], Line::Unknown(said) if said.ends_with(". Fix: do this")),
        "{read:?}"
    );
    assert_eq!(read.len(), 5, "{read:?}");
}

/// The states where the keys may be in memory say to switch off by hand,
/// as a refusal, not a note.
#[test]
fn a_power_off_that_did_not_happen_says_to_switch_off() {
    let lines = lines(&[
        "the guard is gone; the running kernel may hold the volume's keys by now (end)",
        "the power-off did not happen: EIO; switch this computer off by hand",
    ]);
    assert!(switch_off(&lines));
    let read = read(&lines);
    assert!(matches!(&read[0], Line::Refusal { id, .. } if id == "end"));
    assert!(matches!(&read[1], Line::SwitchOff(_)), "{read:?}");
    assert!(!switch_off(&self::lines(&["no IOMMU (iommu-off)"])));
}

/// Nix's and the builders' lines on the install's page are notes, whatever
/// they look like; only the program's known refusals are refusals.
#[test]
fn the_install_reads_only_known_refusals_as_refusals() {
    let read = read_init(&lines(&[
        "trace: warning: x is deprecated",
        "make: [Makefile:3: all] Error 1 (ignored)",
        "trace: this module may hold the volume's keys in a file",
        "cannot build: nix ended with 1 (init-build)",
    ]));
    assert!(matches!(&read[0], Line::Note(_)), "{read:?}");
    assert!(matches!(&read[1], Line::Note(_)), "{read:?}");
    assert!(matches!(&read[2], Line::Note(_)), "{read:?}");
    assert!(
        matches!(&read[3], Line::Refusal { id, .. } if id == "init-build"),
        "{read:?}"
    );
}

/// The page's advice for a first start gives the limits the program's notes
/// name, for an ordinary start and for one that installs an update.
#[test]
fn the_advice_for_a_first_start_says_what_the_programs_notes_say() {
    let advice = crate::text::KEXEC_TRIAL_FIX;
    let journal = include_str!("../../../nails-kexec/src/journal.rs");
    let waiting = include_str!("../../../nails-kexec/src/waiting.rs");
    for phrase in [
        "turns off by itself within about ten minutes",
        "Do not hold the power button before that.",
    ] {
        assert!(advice.contains(phrase), "{advice}");
        assert!(journal.contains(phrase), "journal.rs: {phrase:?}");
    }
    for phrase in [
        "after two hours at the latest",
        "n update or an SELinux relabel is waiting",
    ] {
        assert!(advice.contains(phrase), "{advice}");
        assert!(waiting.contains(phrase), "waiting.rs: {phrase:?}");
    }
}

/// The status and trial phrases the page reads are the program's own.
#[test]
fn the_status_phrases_are_the_programs_own() {
    let journal = include_str!("../../../nails-kexec/src/journal.rs");
    for phrase in [STATUS_LOADED, STATUS_NOT_LOADED, TRIAL]
        .into_iter()
        .chain(STATUS_NO_ARRIVAL)
    {
        assert!(
            journal.contains(phrase),
            "journal.rs no longer says {phrase:?}"
        );
    }
}
