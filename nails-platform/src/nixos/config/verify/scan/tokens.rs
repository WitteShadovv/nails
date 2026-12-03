// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Where comments and Nix's tokens begin and end in a line.

/// Where a comment that holds `from` ends in `line`: a block comment
/// (`block`) at its first `*/`, a `#` comment at a carriage return; the end
/// of the line when it does not end on it.
pub(super) fn comment_end(line: &[u8], from: usize, block: bool) -> usize {
    let end: &[u8] = if block { b"*/" } else { b"\r" };
    line.get(from..)
        .and_then(|rest| rest.windows(end.len()).position(|window| window == end))
        .map_or(line.len(), |at| from + at)
}

/// Where the text of a comment line starts, past blanks, comment markers and
/// the carriage return of a CRLF line: its column is the line's indentation.
pub(super) fn comment_text(line: &[u8], from: usize) -> usize {
    from + line[from..]
        .iter()
        .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'#' | b'*' | b'/'))
        .count()
}

pub(super) fn skip_blanks(line: &[u8], from: usize) -> usize {
    from + line.get(from..).map_or(0, |rest| {
        rest.iter()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count()
    })
}

/// [`skip_blanks`], past carriage returns too where `cr`, as Nix reads them
/// outside a string.
pub(super) fn skip_space(line: &[u8], from: usize, cr: bool) -> usize {
    from + line.get(from..).map_or(0, |rest| {
        rest.iter()
            .take_while(|&&b| is_blank(b) || (cr && b == b'\r'))
            .count()
    })
}

pub(super) fn is_blank(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

/// The start of a token (a word, a path, a URL or a number), not the inside
/// of one. As Nix reads it (`nix`), a token starts at any byte of one after
/// a byte of none, so an operator (`+`, `++`, `//`, `@`, `:`, `.`) that
/// starts a run of such bytes is read with the word after it.
pub(super) fn is_token_start(line: &[u8], i: usize, nix: bool) -> bool {
    let starts = if nix {
        is_token_byte(line[i])
    } else {
        is_identifier_byte(line[i])
    };
    starts && (i == 0 || !is_token_byte(line[i - 1]))
}

/// Where the run of tokens that starts at `i` ends, as Nix's lexer reads
/// it, and whether its last token is a path: each token is the longest of a
/// URI, a path, an identifier, a number and an operator that starts there.
/// So a URI (`http://example.org/a''`) takes every byte Nix allows in one,
/// `'` and `*` among them; `'` continues an identifier (`a''`, also
/// `2 +a''` and `{ } //a''`) but ends a path (`./a''` and `/a''` are a path
/// and a string); a path takes the `${` after it, also a lone `/` before
/// one (`/${x}`), and the slashes and path bytes after a part of it
/// (`./a//${x}`); and elsewhere `/*` starts a comment, also right after a
/// word (`true/* a 5" disk */`). The runs a path and a URI scheme take are
/// read once ([`Runs`]), so a long run of tokens is read in linear time.
pub(super) fn token_end(line: &[u8], i: usize) -> (usize, bool) {
    let mut runs = Runs::default();
    let mut at = i;
    let mut path = false;
    while at < line.len() && !line[at..].starts_with(b"/*") {
        let as_path = path_len(line, at, &mut runs);
        let len = [
            uri_end(line, at, &mut runs).map_or(0, |end| end - at),
            identifier_len(line, at),
            number_len(line, at),
            operator_len(line, at),
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        if as_path == 0 && len == 0 {
            break;
        }
        // Nix's lexer takes the `${` after a path with it, so a path right
        // before an interpolation is one whatever else is as long (`/${x}`).
        path = as_path > len || (as_path > 0 && line[at + as_path..].starts_with(b"${"));
        at = if path {
            path_tail_end(line, at + as_path)
        } else {
            at + len
        };
    }
    (at.max(i + 1), path)
}

/// The ends of the runs [`token_end`] reads, each kept for the bytes it
/// covers: every byte of a run of path bytes, or of URI scheme bytes, ends
/// that run at the same place, and what follows the run is read once.
#[derive(Debug, Default)]
struct Runs {
    /// A run of path bytes: where it was read from and where it ends.
    path_bytes: Option<(usize, usize)>,
    /// Where the path whose path bytes end at the first ends, if one does.
    path_tail: Option<(usize, Option<usize>)>,
    /// A run of URI scheme bytes: where it was read from and where it ends.
    scheme: Option<(usize, usize)>,
    /// Where the URI whose `:` stands at the first ends, if one does.
    uri: Option<(usize, Option<usize>)>,
}

/// The end of the run of bytes `takes` that holds `at`, from `run`, the run
/// read last, or read from `at`, which is kept in `run`.
fn run_end(
    line: &[u8],
    at: usize,
    run: &mut Option<(usize, usize)>,
    takes: impl Fn(u8) -> bool,
) -> usize {
    if let Some((start, end)) = *run
        && start <= at
        && at < end
    {
        return end;
    }
    let end = at + line[at..].iter().take_while(|&&b| takes(b)).count();
    *run = Some((at, end));
    end
}

/// A byte Nix allows in a path.
fn is_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+')
}

/// The length of the path that starts at `at`, as Nix's lexer reads one:
/// path bytes or `~`, then one or more `/` each followed by path bytes, and
/// a `/` after them; or the part before an interpolation (`./a/${x}`). 0
/// where none starts.
fn path_len(line: &[u8], at: usize, runs: &mut Runs) -> usize {
    let bytes_end = if line[at] == b'~' {
        at + 1
    } else {
        run_end(line, at, &mut runs.path_bytes, is_path_byte)
    };
    let end = match runs.path_tail {
        Some((from, end)) if from == bytes_end => end,
        _ => {
            let end = path_after(line, bytes_end);
            runs.path_tail = Some((bytes_end, end));
            end
        }
    };
    end.map_or(0, |end| end - at)
}

/// Where a path ends whose first path bytes end at `from`: one or more `/`
/// each followed by path bytes, and a `/` after them, or a `/` before an
/// interpolation. `None` where no path does.
fn path_after(line: &[u8], from: usize) -> Option<usize> {
    let mut end = from;
    let mut parts = 0;
    while line.get(end) == Some(&b'/') && line.get(end + 1).is_some_and(|&b| is_path_byte(b)) {
        end += 1;
        end += line[end..].iter().take_while(|&&b| is_path_byte(b)).count();
        parts += 1;
    }
    if line.get(end) == Some(&b'/') && (parts > 0 || line[end + 1..].starts_with(b"${")) {
        Some(end + 1)
    } else if parts == 0 {
        None
    } else {
        Some(end)
    }
}

/// Where the rest of a path ends, from `at`, right after a part of it or an
/// interpolation in it: Nix's lexer reads on as long as path bytes and
/// slashes follow, any number of slashes in a row among them
/// (`./a/${x}//b`, `./a//${x}b`), and a `'` ends it. `at` where none
/// follows.
pub(super) fn path_tail_end(line: &[u8], at: usize) -> usize {
    at + line[at..]
        .iter()
        .take_while(|&&b| is_path_byte(b) || b == b'/')
        .count()
}

/// The length of the identifier that starts at `at`: a letter or `_`, then
/// letters, digits, `_`, `'` and `-`. 0 where none starts.
fn identifier_len(line: &[u8], at: usize) -> usize {
    if !(line[at].is_ascii_alphabetic() || line[at] == b'_') {
        return 0;
    }
    1 + line[at + 1..]
        .iter()
        .take_while(|&&b| is_identifier_byte(b) || b == b'\'')
        .count()
}

/// The length of the number that starts at `at`, as Nix's lexer reads one:
/// digits, or a float and its exponent. 0 where none starts.
fn number_len(line: &[u8], at: usize) -> usize {
    let digits = |from: usize| {
        line.get(from..).map_or(0, |rest| {
            rest.iter().take_while(|b| b.is_ascii_digit()).count()
        })
    };
    let int = digits(at);
    let mut end = at + int;
    // Nix's float is `[1-9][0-9]*\.[0-9]*` or `0?\.[0-9]+`, then an
    // exponent: `0.e5` is the integer 0, a `.` and the name `e5`.
    let fraction = line.get(end) == Some(&b'.')
        && ((int > 0 && line[at] != b'0')
            || ((int == 0 || (int == 1 && line[at] == b'0')) && digits(end + 1) > 0));
    if fraction {
        end += 1 + digits(end + 1);
    }
    if fraction
        && matches!(line.get(end), Some(b'e' | b'E'))
        && line.get(end + 1..).is_some_and(|rest| {
            let sign = usize::from(matches!(rest.first(), Some(b'+' | b'-')));
            rest.get(sign).is_some_and(u8::is_ascii_digit)
        })
    {
        end += 1;
        end += usize::from(matches!(line.get(end), Some(b'+' | b'-')));
        end += digits(end);
    }
    end - at
}

/// The length of the operator of token bytes that starts at `at`: `//` and
/// `++`, or one of `.`, `/`, `~`, `+`, `-`, `@` and `:`. 0 where none
/// starts.
fn operator_len(line: &[u8], at: usize) -> usize {
    if line[at..].starts_with(b"//") || line[at..].starts_with(b"++") {
        2
    } else {
        usize::from(matches!(
            line[at],
            b'.' | b'/' | b'~' | b'+' | b'-' | b'@' | b':'
        ))
    }
}

/// The end of the URI that starts at `i`, if one does, as Nix's lexer reads
/// one: a scheme (a letter, then letters, digits, `+`, `-` or `.`), a `:`
/// and at least one byte of the URI's own.
fn uri_end(line: &[u8], i: usize, runs: &mut Runs) -> Option<usize> {
    if !line.get(i)?.is_ascii_alphabetic() {
        return None;
    }
    let colon = run_end(line, i, &mut runs.scheme, |b| {
        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
    });
    if line.get(colon) != Some(&b':') {
        return None;
    }
    match runs.uri {
        Some((at, end)) if at == colon => end,
        _ => {
            let rest = line[colon + 1..]
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b"%/?:@&=+$,-_.!~*'".contains(&b))
                .count();
            let end = (rest > 0).then_some(colon + 1 + rest);
            runs.uri = Some((colon, end));
            end
        }
    }
}

/// A byte of a token: a Nix identifier, or a path, URL or number. A keyword
/// is a whole token, so `./let/in.nix` holds none.
pub(super) fn is_token_byte(byte: u8) -> bool {
    is_identifier_byte(byte) || matches!(byte, b'.' | b'/' | b'~' | b'+' | b'@' | b':')
}

pub(in super::super) fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

#[cfg(test)]
#[path = "tokens_tests.rs"]
mod tests;
