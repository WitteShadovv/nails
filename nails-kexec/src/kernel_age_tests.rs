// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// The start program's own rule is the one that counts, so every release gets
/// the answer it gives.
#[test]
fn a_kernel_the_start_program_would_stop_at_is_refused() {
    for (release, ok) in [
        ("6.3.0", true),
        ("6.12.43+deb13-amd64", true),
        ("7.4-rc2", true),
        ("10.0.1", true),
        ("6.2.16", false),
        ("6.1.0-57-amd64", false),
        ("5.15.0", false),
        ("6", false),
        ("6.12+", false),
        ("next", false),
        ("", false),
    ] {
        assert_eq!(nails_init::steps::at_least_6_3(release), ok, "{release}");
        assert_eq!(check(release).map_err(|refusal| refusal.id).is_ok(), ok, "{release}");
    }
    let refusal = check("6.1.0\u{1b}[2J").expect_err("too old");
    assert_eq!(refusal.id, "kernel-too-old");
    assert!(refusal.text.contains("Linux 6.3 or newer"), "{}", refusal.text);
    assert!(!refusal.text.contains('\u{1b}'), "{:?}", refusal.text);
}

/// `check` and both set ups ask it too, not only `activate`, whose order the
/// fault table holds.
#[test]
fn every_verb_that_judges_a_kernel_asks_its_age() {
    for (name, source, call) in [
        ("check", include_str!("readiness.rs"), "crate::kernel_age::check(&k.release)?;"),
        ("init", include_str!("readiness_ahead.rs"), "kernel_age::check(&release)"),
        ("activate", include_str!("activate.rs"), "crate::kernel_age::check(&k.release)?;"),
    ] {
        assert!(source.contains(call), "{name}");
    }
}
