// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// A newline, a carriage return and a NUL each end a line, as they do for
/// systemd: what follows a lone carriage return or a NUL is a line of its own.
#[test]
fn a_newline_a_carriage_return_and_a_nul_each_end_a_line() {
    assert_eq!(read_lines("a\nb"), ["a", "b"]);
    assert_eq!(read_lines("a\rb"), ["a", "b"]);
    assert_eq!(read_lines("a\0b"), ["a", "b"]);
    assert_eq!(read_lines("a\rb\0c\nd\n"), ["a", "b", "c", "d"]);
    assert_eq!(read_lines(""), Vec::<&str>::new());
    assert_eq!(read_lines("a"), ["a"]);
}

/// A run of line ends ends a single line only while no kind repeats in it
/// and no NUL has come first: `\r\n` and `\n\r` end one line, while `\n\n`,
/// and a NUL followed by another end, end two, the second of them empty.
#[test]
fn a_line_end_that_repeats_or_follows_a_nul_ends_another_line() {
    assert_eq!(read_lines("a\r\nb"), ["a", "b"]);
    assert_eq!(read_lines("a\n\rb"), ["a", "b"]);
    assert_eq!(read_lines("a\n\nb"), ["a", "", "b"]);
    assert_eq!(read_lines("a\r\rb"), ["a", "", "b"]);
    assert_eq!(read_lines("a\0\nb"), ["a", "", "b"]);
    assert_eq!(read_lines("a\r\n\0b"), ["a", "b"]);
}

/// The byte lines keep every other byte, a byte that is no UTF-8 among them.
#[test]
fn the_byte_lines_keep_every_other_byte() {
    assert_eq!(
        config_lines(b"x=\xff\ry"),
        [b"x=\xff".as_slice(), b"y".as_slice()]
    );
}
