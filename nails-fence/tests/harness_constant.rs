// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kexec harness boots each fence-lane cell with its own copy of the
//! hidden command line, in `nix/kexec-tests/cells.json`. That copy must be
//! this crate's constant, or the cells would test another command line than
//! nails-init checks.

use nails_fence::cmdline::HIDDEN;
use std::path::Path;

#[test]
fn the_harness_boots_the_constant() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nix/kexec-tests/cells.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let key = "\"cmdline\": \"";
    assert_eq!(text.matches(key).count(), 1, "one cmdline in {}", path.display());
    let start = text.find(key).unwrap() + key.len();
    let end = start + text[start..].find('"').unwrap();
    assert_eq!(&text[start..end], HIDDEN);
}
