// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(clippy::disallowed_methods)]
use super::*;

#[test]
fn without_a_terminal_the_offer_reads_nothing_and_keeps_the_picked_kernel() {
    // The helper's pipe stays open and empty until its own question: a read
    // here would never return.
    let read = |_: &mut String| panic!("the offer read an input nobody answers it on");
    assert!(!settle(false, "6.19.0", "6.18.2", read).expect("no refusal"));
    assert_eq!(
        journal::offer_told("6.19.0", "6.18.2"),
        "The last start with kernel 6.19.0 did not finish. Kernel 6.18.2 worked before. To start it instead, name it as the kernel release (--kernel 6.18.2)."
    );
}

#[test]
fn at_a_terminal_the_offer_takes_the_answer() {
    let typed = |text: &'static str| {
        settle(true, "6.19.0", "6.18.2", move |line| {
            line.push_str(text);
            Ok(text.len())
        })
    };
    assert!(typed("\n").expect("an answer"));
    assert!(!typed("n\n").expect("an answer"));
    assert_eq!(typed("").expect_err("no answer").id, "not-confirmed");
}

/// The window's helper knows one question, `activate`'s own. It writes the
/// clone's password itself and closes the input of every other verb. So a new
/// reader of standard input has to say here how it ends without a person.
#[test]
fn every_reader_of_standard_input_is_known() {
    let known = [
        // The question; and `cryptsetup refresh`, which gets the input only
        // where it is a terminal.
        ("activate.rs", 2),
        // The password the helper writes; and a question asked at a terminal
        // only.
        ("clone.rs", 2),
        // `--cancel` and `update`'s download, which ask at a terminal only,
        // and the look at who started a run that put an update in place.
        ("entry.rs", 3),
        // The offer, asked at a terminal only.
        ("offer.rs", 1),
        // `init`'s passwords: the window does not run `init`.
        ("password.rs", 1),
    ];
    let mut found = Vec::new();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for entry in std::fs::read_dir(src).expect("the sources") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("a source");
        let reads = text.matches("stdin()").count();
        if reads > 0 {
            found.push((name, reads));
        }
    }
    found.sort();
    assert_eq!(found, known.map(|(name, reads)| (name.to_string(), reads)));
}
