// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn an_open_that_succeeds_or_fails_otherwise_is_no_denial() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "x").unwrap();
    must_open(&file).unwrap();
    assert!(must_deny(&file).unwrap_err().to_string().contains("opened"));
    let missing = dir.path().join("missing");
    assert!(must_open(&missing).is_err());
    let err = must_deny(&missing).unwrap_err().to_string();
    assert!(err.contains("No such file"), "{err}");
}

#[test]
fn a_node_in_a_missing_directory_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let null = DevNum { major: 1, minor: 3 };
    assert!(node(&dir.path().join("missing"), "null", false, null).is_err());
    assert!(
        node(&dir.path().join("missing"), "loop", true, DevNum { major: 7, minor: 0 }).is_err()
    );
}
