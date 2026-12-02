// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The invariant index at the top of `src/main.rs`: invariants 1 to 9, each once and
//! in order, each with the invariant and what keeps it.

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
    assert_eq!(ids, ["1", "2", "3", "4", "5", "6", "7", "8", "9"]);
    for row in &rows {
        assert_eq!(row.len(), 3, "invariant {}: {row:?}", row[0]);
        assert!(row[1].len() > 20 && row[2].len() > 20, "invariant {}: {row:?}", row[0]);
    }
}
