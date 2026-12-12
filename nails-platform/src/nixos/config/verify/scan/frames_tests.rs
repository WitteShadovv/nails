// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for where the NixOS scan's strings and `inherit`s end, and
//! which values name a mapping.

use super::*;

/// An indented string ends at the first `''` that is no escape: `'''`,
/// `''$` and `''\` with the byte after it are text. Nix reads `''a'''b''`
/// as `a''b` and `''a''\nb''` as `a\nb`.
#[test]
fn an_indented_string_ends_past_its_escapes() {
    let end = |line: &[u8], from| indented_end(line, from, &mut None);
    assert_eq!(end(b"a'''b''", 0), Some(5));
    assert_eq!(end(b"a''$b''", 0), Some(5));
    assert_eq!(end(b"a''\\nb''", 0), Some(6));
    assert_eq!(end(b"''a'''b''", 2), Some(7));
    assert_eq!(end(b"a''", 0), Some(1));
    assert_eq!(end(b"a'''", 0), None);
    assert_eq!(end(b"a", 0), None);
}

/// A reading of an indented string that comes to a byte a reading before it
/// on its line passed, other than `'` and `\`, ends where that one ended.
/// Elsewhere it reads on by itself: at a `'` or a `\` that the reading
/// before stepped over as part of an escape, where it starts past the end of
/// the reading before or before its start, and on a line of another length,
/// as a comment's is.
#[test]
fn an_indented_string_ends_where_the_last_reading_it_meets_ended() {
    let read = |line: &[u8], starts: &[usize]| {
        let mut last = None;
        let ends: Vec<_> = starts
            .iter()
            .map(|&from| indented_end(line, from, &mut last))
            .collect();
        ends
    };
    // The `$` of `''$`, which the first reading stepped over, ends there
    // too. A `'` and a `\` it stepped over begin an end of their own.
    assert_eq!(read(b"a''$b''", &[0, 3]), [Some(5), Some(5)]);
    assert_eq!(read(b"''''x''", &[0, 2]), [Some(5), Some(2)]);
    assert_eq!(read(b"a''\\''x''", &[0, 3]), [Some(7), Some(4)]);
    // Past the end of the first reading, and before its start.
    assert_eq!(read(b"ab''cd''", &[0, 4]), [Some(2), Some(6)]);
    assert_eq!(read(b"xa''b''", &[4, 0]), [Some(5), Some(2)]);
    // A comment's line, shorter than the first reading's.
    let line = b"ab''$c''";
    let mut last = None;
    assert_eq!(indented_end(line, 0, &mut last), Some(6));
    assert_eq!(indented_end(&line[..4], 1, &mut last), Some(2));
}

/// A line keeps the reading that reached farthest. One that ends sooner, as
/// the empty string `''''` ends before a value that holds the next one, or
/// where it ends leaves it, so a reading after it still ends where it meets
/// the one kept; one that ends past it, or at the end of the line, takes
/// its place. The ends are a reading afresh's either way, and only the time
/// differs: a reading of the scan once kept the last reading instead, so
/// each value after a `''''` read on by itself to the end of the line.
#[test]
fn a_line_keeps_the_reading_that_reached_farthest() {
    let kept = |line: &[u8], starts: &[usize]| {
        let mut farthest = None;
        for &from in starts {
            indented_end(line, from, &mut farthest);
        }
        farthest.map(|read| (read.from, read.end))
    };
    // To the end of the line; then the `''''` at 5, which ends at once;
    // then from the `$` at 14, which ends where it meets the first.
    let line = b"a''$ ''''; b''$ c";
    assert_eq!(kept(line, &[0]), Some((0, None)));
    assert_eq!(kept(line, &[0, 7]), Some((0, None)));
    assert_eq!(kept(line, &[0, 7, 14]), Some((0, None)));
    // Past the end of the one kept, and to the end of the line.
    assert_eq!(kept(b"ab''cd''", &[0, 4]), Some((4, Some(6))));
    assert_eq!(kept(line, &[7, 14]), Some((14, None)));
}

/// A `"…"` string ends at the first quote no backslash escapes: Nix reads
/// `"a\"b"` as `a"b`.
#[test]
fn a_string_ends_past_an_escaped_quote() {
    assert_eq!(string_end(b"a\\\"b\"", 0), Some(4));
    assert_eq!(string_end(b"a\\\\\"b", 0), Some(3));
    assert_eq!(string_end(b"ab\"", 0), Some(2));
    assert_eq!(string_end(b"a\\\"", 0), None);
}

/// The names an `inherit` defines, read from after the keyword: the names
/// in front of its `;`, or to the end of the line when the `;` is on a
/// later one, and not the expression in parentheses they come from.
#[test]
fn an_inherit_defines_the_names_outside_its_parentheses() {
    let read = |line: &str| {
        let mut names = Vec::new();
        let end = inherit(true, line.as_bytes(), b"inherit".len(), &mut names);
        let found: Vec<&str> = names
            .iter()
            .map(|(range, _)| &line[range.clone()])
            .collect();
        (end, found.join(" "))
    };
    assert_eq!(read("inherit data;"), (12, "data".to_string()));
    assert_eq!(read("inherit data"), (12, "data".to_string()));
    assert_eq!(read("inherit (data) vault;"), (20, "vault".to_string()));
    assert_eq!(read("inherit (a (b)) c d;"), (19, "c d".to_string()));
    let mut names = Vec::new();
    assert_eq!(inherit(false, b"inherit data;", 7, &mut names), 12);
    assert!(names.is_empty());
}

/// A `name` names a mapping in an entry of `luks.devices` or
/// `clevis.devices`, or right below `luks.devices` in its list form; a
/// `name` in a list elsewhere names nothing.
#[test]
fn a_name_names_a_mapping_only_below_the_devices() {
    let path = |names: &[&str]| {
        names
            .iter()
            .fold(Path::default(), |path, name| path.with(name.as_bytes()))
    };
    assert_eq!(
        value_names(path(&["luks", "devices", "name"]), true),
        Some(Named::Mapping)
    );
    assert_eq!(value_names(path(&["luks", "devices", "name"]), false), None);
    assert_eq!(
        value_names(path(&["luks", "devices", "data", "name"]), false),
        Some(Named::Mapping)
    );
    assert_eq!(value_names(path(&["users", "x", "name"]), true), None);
    assert_eq!(value_names(path(&["users", "name"]), true), None);
}

/// A `}` or a `]` read on a string closes nothing: the string comes first.
#[test]
fn a_bracket_on_a_string_closes_nothing() {
    let mut layer = Layer::default();
    let mut frames = layer.on(&[]);
    for open in [b"{", b"[", b"\""] {
        frames.punctuation(open, 0, 0);
    }
    for bracket in [b"}", b"]"] {
        frames.punctuation(bracket, 0, 0);
        assert!(
            matches!(frames.top(), Some(Frame::Str { indented: false })),
            "{:?}",
            frames.top()
        );
    }
}
