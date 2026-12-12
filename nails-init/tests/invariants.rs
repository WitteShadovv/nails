// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The invariant index at the top of `src/main.rs`: invariants 1 to 9, each once and
//! in order, each with the invariant and what keeps it, and each attacked by a
//! row of the kexec harness's attack table.

const IDS: [&str; 9] = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];

#[test]
fn the_index_lists_every_invariant_once_with_what_keeps_it() {
    let main = include_str!("../src/main.rs");
    let rows: Vec<Vec<&str>> = main
        .lines()
        .filter_map(|line| line.strip_prefix("//! | "))
        .filter(|row| row.starts_with(|c: char| c.is_ascii_digit()))
        .map(|row| row.trim_end_matches('|').split(" | ").map(str::trim).collect())
        .collect();
    let ids: Vec<&str> = rows.iter().map(|row| row[0]).collect();
    assert_eq!(ids, IDS);
    for row in &rows {
        assert_eq!(row.len(), 3, "invariant {}: {row:?}", row[0]);
        assert!(row[1].len() > 20 && row[2].len() > 20, "invariant {}: {row:?}", row[0]);
    }
}

/// The harness's attack table (`nix/kexec-tests/py/nails_kexec/attacks.py`)
/// names the invariants it attacks in `INVARIANTS`, and its own tests check
/// that each has a row: they must be the index's.
#[test]
fn the_attack_table_attacks_every_invariant_of_the_index() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nix/kexec-tests/py/nails_kexec/attacks.py");
    let table = std::fs::read_to_string(&path).unwrap();
    let line = table.lines().find_map(|line| line.strip_prefix("INVARIANTS = (")).unwrap();
    let ids: Vec<&str> = line.trim_end_matches(')').split(',').map(str::trim).collect();
    assert_eq!(ids, IDS, "{}", path.display());
}
