// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kexec harness keeps its own copies of two of this crate's rules: the
//! hidden command line each fence-lane cell boots with, in
//! `nix/kexec-tests/cells.json`, and the optional dm-crypt words its
//! configuration writer allows, in `nix/kexec-tests/py/nails_kexec/conf.py`.
//! Each copy must equal this crate's, or the cells would test another
//! command line than nails-init checks, and the writer would write a crypt
//! line nails-init refuses, or refuse one it takes. Both copies also give
//! every case of `tests/fixtures/crypt-params.txt` the same verdict (the
//! tests of `conf.rs` and the harness's `test_conf.py`).

use nails_fence::cmdline::HIDDEN;
use nails_fence::conf::OPTIONS;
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

#[test]
fn the_harness_s_writer_allows_the_optional_crypt_words_nails_init_allows() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../nix/kexec-tests/py/nails_kexec/conf.py");
    let text = std::fs::read_to_string(&path).unwrap();
    let key = "\nOPTIONS = (\n";
    assert_eq!(text.matches(key).count(), 1, "one OPTIONS in {}", path.display());
    let start = text.find(key).unwrap() + key.len();
    let end = start + text[start..].find("\n)\n").unwrap();
    let copy: Vec<&str> = text[start..end]
        .lines()
        .map(|line| line.trim().strip_suffix(',').unwrap())
        .map(|word| word.strip_prefix('"').unwrap().strip_suffix('"').unwrap())
        .collect();
    assert_eq!(copy, OPTIONS.split(' ').collect::<Vec<_>>());
}
