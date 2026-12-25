// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the binary prints, with and without its one argument.

/// The output of `nails-setup` run with `args`.
fn run(args: &[&str]) -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nails-setup"))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn card_prints_the_posture_card_and_nothing_else() {
    assert_eq!(run(&["card"]), nails_setup::card::render());
}

#[test]
fn without_card_it_says_that_the_guided_setup_is_not_there_yet() {
    let text = run(&[]);
    assert!(text.contains("not available in this build yet"), "{text}");
}
