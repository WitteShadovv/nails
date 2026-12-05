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
    assert_eq!(indented_end(b"a'''b''", 0), Some(5));
    assert_eq!(indented_end(b"a''$b''", 0), Some(5));
    assert_eq!(indented_end(b"a''\\nb''", 0), Some(6));
    assert_eq!(indented_end(b"''a'''b''", 2), Some(7));
    assert_eq!(indented_end(b"a''", 0), Some(1));
    assert_eq!(indented_end(b"a'''", 0), None);
    assert_eq!(indented_end(b"a", 0), None);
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
