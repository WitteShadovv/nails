// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for where the NixOS scan's tokens end.

use super::*;

/// A number is as long as Nix's lexer reads one: an integer, or a float
/// (`[1-9][0-9]*\.[0-9]*` or `0?\.[0-9]+`) and its exponent.
#[test]
fn a_number_is_as_long_as_nix_reads_one() {
    for (text, len) in [
        ("1", 1),
        ("1.", 2),
        ("1.5", 3),
        ("1.55", 4),
        ("12.5", 4),
        (".5", 2),
        ("0.5", 3),
        ("00.5", 2),
        ("0.e5", 1),
        ("1e5", 1),
        ("1.5e", 3),
        ("1.5e+", 3),
        ("1.5e3", 5),
        ("1.5e10", 6),
        ("1.5E+3", 6),
        ("1.5e-3", 6),
        ("10.01e1", 7),
        ("a", 0),
    ] {
        assert_eq!(number_len(text.as_bytes(), 0), len, "{text:?}");
    }
}

/// A URI is a scheme, a `:` and at least one byte of the URI's own; one
/// that starts at a later `:` in the same run is read afresh.
#[test]
fn a_uri_is_as_long_as_nix_reads_one() {
    for (text, end) in [
        ("http://x", Some(8)),
        ("abc:de$", Some(7)),
        ("a: ", None),
        ("a:", None),
        ("1a:b", None),
        ("a_b:c", None),
    ] {
        assert_eq!(
            uri_end(text.as_bytes(), 0, &mut Runs::default()),
            end,
            "{text:?}"
        );
    }
    let line = b"a:b c:d";
    let mut runs = Runs::default();
    assert_eq!(uri_end(line, 0, &mut runs), Some(3));
    assert_eq!(uri_end(line, 4, &mut runs), Some(7));
}

/// A path takes a `~` before its first `/`, and a `/` after its parts.
#[test]
fn a_path_is_as_long_as_nix_reads_one() {
    for (text, len) in [
        ("~/a", 3),
        ("~/a/", 4),
        ("~", 0),
        ("a/b/", 4),
        ("a/b", 3),
        ("/${", 1),
        ("//a", 0),
        ("a", 0),
    ] {
        assert_eq!(
            path_len(text.as_bytes(), 0, &mut Runs::default()),
            len,
            "{text:?}"
        );
    }
}

/// A run of tokens ends where Nix's lexer ends its last one, and a URI
/// takes every byte of its own.
#[test]
fn a_run_of_tokens_ends_where_nix_ends_it() {
    for (text, end) in [
        ("abc:de$", (7, false)),
        ("abc:de${", (7, false)),
        ("1.5e3''", (5, false)),
        ("./a''", (3, true)),
        ("~/a/${", (4, true)),
        ("a''", (3, false)),
    ] {
        assert_eq!(token_end(text.as_bytes(), 0), end, "{text:?}");
    }
}
