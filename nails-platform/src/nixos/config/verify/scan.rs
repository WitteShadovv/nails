// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The attribute paths a `.nix` file defines, line by line.
//!
//! A mapping name or a filesystem label is often an ordinary word (`data`),
//! so the reference check counts one only where the file defines it as one
//! ([`Named`]). [`Scanner`] reads the file a line at a time and follows what
//! Nix makes of it: attribute sets and the paths they define, lists, `let`
//! blocks, `with` clauses, strings and interpolations. A bracket inside a
//! string does not count, so a shell prompt or a script in a string does not
//! throw it off.
//!
//! Comments count too: a block commented out line by line names an entry as
//! plainly as a live one. A comment is read as code, on a copy of the brackets
//! open around it, so it never changes how the code after it is read.
//! Consecutive comment lines share the copy, so a commented-out block that
//! spans lines is followed. A bracket a comment line opened is closed again at
//! the next comment line indented no deeper, and a string in a comment ends
//! with its line: prose such as `# keep [ for later` or `# a 5" disk` does not
//! hide a block commented out below it. A comment line that starts by closing
//! a bracket closes that one itself, and two exceptions keep a block that a
//! tool commented out whole: a comment line with no text (`#` alone, as
//! editors comment out a blank line) closes nothing, and a block a
//! definition's value opened (`x = {`, `x = [`) stays open over the lines
//! indented exactly as deep as the line that opened it, as in a block whose
//! lines keep no indentation of their own. A block whose lines are indented
//! less than its first is not followed. Parentheses are not followed.
//!
//! Comments and tokens end where Nix's lexer ends them. A block comment ends
//! at its first `*/`, whatever quotes it holds (`/* a 5" disk */`), and
//! starts at a `/*` right after a word too (`true/* … */`); a `#` comment
//! ends at a carriage return as well as at the end of the line, and what
//! follows the carriage return is code, where a carriage return is a blank.
//! A `'` continues an identifier (`a''` is a name, not the start of a
//! string), also one right after an operator (`2 +a''`, `{ } //a''`) or a
//! block comment (`/* x */a''`), but not a path (`./a''` is a path and a
//! string), nor the rest of one after an interpolation in it
//! (`./a${x}b''`, also when the path starts with the interpolation, as in
//! `/${x}b''`, or slashes stand in a row next to it, as in `./a${x}//b''`),
//! and a URI holds every byte
//! Nix allows in one, `'` and `*` among them (`http://example.org/a''`). A
//! scanner made with [`Reading::Quotes`] reads them by quotes and brackets
//! alone instead, and the check counts what either reading finds.
//!
//! The scanner also records the escapes of the strings and quoted attribute
//! names it reads, in code and in comments ([`Scanner::escapes`]), and the
//! attribute names each line defines ([`Scanner::defined`]).

mod frames;
mod tokens;

use super::escapes::{self, Escape};
use frames::{Frame, Frames, Layer, Values, indented_text};
use std::ops::Range;
use tokens::{
    comment_end, comment_text, is_blank, is_token_byte, is_token_start, path_tail_end, skip_blanks,
    token_end,
};

pub(super) use tokens::is_identifier_byte;

/// What a range of a line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Named {
    /// A device-mapper mapping: the name of a `luks.devices` or
    /// `clevis.devices` entry, or the value of an option that names one
    /// (`encrypted.label`, a `luks.devices` entry's `name`, `name` in the
    /// list form of `luks.devices`).
    Mapping,
    /// A filesystem label: the value of a `fileSystems` or `swapDevices`
    /// entry's `label`.
    Label,
}

/// How a [`Scanner`] reads comments and tokens.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Reading {
    /// As Nix's lexer reads them; see the module docs.
    #[default]
    Nix,
    /// By quotes and brackets alone: a quote opens a string in a comment as
    /// in code, and the string runs on past the comment's end; a `#` comment
    /// runs to the end of the line; a token is a run of the bytes of words,
    /// paths and URLs, with no `'` and no URI of Nix's own. Where it parts
    /// from Nix it reads text as code, a string or a comment that Nix does
    /// not, and the check counts the names either reading finds.
    Quotes,
}

/// The frames comments read, on the code's ([`Layer`]).
#[derive(Debug)]
struct Comment {
    layer: Layer,
    /// How many frames the code held when it began.
    base: usize,
    /// Made for a comment after code on its line: it ends with the line.
    trailing: bool,
}

impl Comment {
    /// A comment on `code`, the code's frames as they stand.
    fn on(code: &Layer, trailing: bool) -> Self {
        Self {
            layer: Layer::over(code),
            base: code.depth(),
            trailing,
        }
    }
}

/// Reads a file line by line; see the module docs.
#[derive(Debug, Default)]
pub(super) struct Scanner {
    reading: Reading,
    code: Layer,
    comment: Option<Comment>,
    /// Inside a `/* … */` comment.
    in_block_comment: bool,
    /// The attribute names the line read last defines
    /// ([`Scanner::defined`]).
    defined: Vec<Range<usize>>,
    /// The escapes in the strings of the line read last
    /// ([`Scanner::escapes`]).
    escapes: Vec<Escape>,
    /// What the text of an indented string names whose `''` ended the line
    /// read last, right after a definition's `=` in code
    /// (`label = ''⏎  secrets'';`).
    text_below: Option<Named>,
}

impl Scanner {
    /// A scanner that reads comments and tokens as `reading` says.
    pub(super) fn reading(reading: Reading) -> Self {
        Self {
            reading,
            ..Self::default()
        }
    }

    /// The attribute names the line [`Scanner::line`] read last defines,
    /// without quotes, in code and in comments, `let` bindings among them.
    pub(super) fn defined(&mut self) -> Vec<Range<usize>> {
        std::mem::take(&mut self.defined)
    }

    /// The escapes in the strings of the line [`Scanner::line`] read last,
    /// in the order of the line ([`escapes`]). The text of a quoted
    /// attribute name is a string too.
    pub(super) fn escapes(&mut self) -> Vec<Escape> {
        std::mem::take(&mut self.escapes)
    }

    /// The ranges of `line` that name something ([`Named`]). `line` is read
    /// as the file spells it, so an escape keeps its case (`\N` is no `\n`),
    /// and a keyword and an attribute name that leads to a mapping are
    /// compared in any case.
    pub(super) fn line(&mut self, line: &[u8]) -> Vec<(Range<usize>, Named)> {
        let mut names: Vec<_> = self.take_text_below(line).into_iter().collect();
        let mut defined = Vec::new();
        let mut escaped = Vec::new();
        let in_string = matches!(self.frames(false).top(), Some(Frame::Str { .. }));
        let first = skip_blanks(line, 0);
        let indent = comment_text(line, first);
        if self.in_block_comment
            || (!in_string && (line[first..].starts_with(b"#") || line[first..].starts_with(b"/*")))
        {
            let comment = self
                .comment
                .get_or_insert_with(|| Comment::on(&self.code, false));
            comment.trailing = false;
            let base = comment.base;
            if line.get(indent).is_some_and(|b| !matches!(b, b'}' | b']')) {
                self.frames(true).recover(base, indent);
            }
        }
        let nix = self.reading == Reading::Nix;
        let mut in_comment = self.in_block_comment;
        let mut attribute = self.frames(in_comment).expects_attribute();
        // Where the comment the line is in ends on it.
        let mut close = comment_end(line, 0, in_comment);
        let full = line;
        // Where a comment or the rest of a path after an interpolation in it
        // ended on the line, and where the Nix reading's last path ended: a
        // token starts right after a comment and after such a rest, and a
        // `${` right after a path is an interpolation in it.
        let mut token_at = usize::MAX;
        let mut path_end = usize::MAX;
        let mut tail_at = usize::MAX;
        // The values of the definitions on the line, in code and in
        // comments, each with its own readings: a comment's reading ends
        // with the comment, so readings kept for both would let a line of
        // values in code and in comments in turn read each on by itself.
        let mut values = <[Values; 2]>::default();
        let mut i = 0;
        while i < full.len() {
            // A comment ends where Nix's lexer ends it, whatever the frames it
            // is read on hold: a block comment at its first
            // `*/`, also inside a quote the comment holds, and a `#` comment
            // at a carriage return as well as at the end of the line. What
            // it holds is read up to there, a string in it ends with it, and
            // what follows is code.
            if nix && in_comment && i >= close {
                i = close + if self.in_block_comment { 2 } else { 1 };
                self.in_block_comment = false;
                in_comment = false;
                attribute = self.frames(false).expects_attribute();
                self.end_strings();
                token_at = i;
                continue;
            }
            let line = if nix && in_comment {
                &full[..close]
            } else {
                full
            };
            if let Some(Frame::Str { indented }) = self.frames(in_comment).top().copied() {
                let next = self.frames(in_comment).string(line, i, indented);
                let raw = i..next.min(line.len());
                if let Some(text) = escapes::decode(&line[raw.clone()], indented) {
                    escaped.push(Escape { raw, text });
                }
                i = next;
                continue;
            }
            if !in_comment && (line[i] == b'#' || line[i..].starts_with(b"/*")) {
                let block = line[i] == b'/';
                self.in_block_comment = block;
                if self.comment.is_none() {
                    self.comment = Some(Comment::on(&self.code, true));
                }
                in_comment = true;
                if i <= first {
                    attribute = self.frames(true).expects_attribute();
                }
                i += if block { 2 } else { 1 };
                close = comment_end(full, i, block);
                continue;
            }
            if !nix && in_comment && self.in_block_comment && line[i..].starts_with(b"*/") {
                self.in_block_comment = false;
                in_comment = false;
                attribute = self.frames(false).expects_attribute();
                i += 2;
                continue;
            }
            // Nix reads a carriage return outside a string as a blank.
            let blank = is_blank(line[i]) || (nix && line[i] == b'\r');
            if !in_comment && !blank {
                self.comment = None;
            }
            if attribute {
                if blank || (in_comment && matches!(line[i], b'#' | b'*')) {
                    i += 1;
                    continue;
                }
                attribute = false;
                let (attributes, named) = (defined.len(), names.len());
                if let Some((next, value)) = self.frames(in_comment).definition(
                    line,
                    i,
                    indent,
                    nix,
                    &mut names,
                    &mut defined,
                ) {
                    let below = value.and_then(|(at, named)| {
                        values[usize::from(in_comment)].read(line, at, named, &mut names)
                    });
                    // The escapes of the quoted names it defines or names.
                    let quoted = defined[attributes..]
                        .iter()
                        .chain(names[named..].iter().map(|(range, _)| range))
                        .filter(|range| range.start > 0 && line[range.start - 1] == b'"');
                    let mut ranges: Vec<Range<usize>> = quoted.cloned().collect();
                    ranges.sort_by_key(|range| range.start);
                    ranges.dedup();
                    for range in ranges {
                        escaped.extend(quoted_escapes(line, range));
                    }
                    self.text_below = below.filter(|_| !in_comment);
                    i = next;
                    continue;
                }
            }
            if nix && i == tail_at {
                // The rest of a path after an interpolation in it, which a
                // `'` ends (`./a${x}b''` is a path and a string).
                let end = path_tail_end(line, i);
                tail_at = usize::MAX;
                path_end = end;
                // Nix's lexer reads what ends the path afresh, so a token
                // starts there (`./a${x}b~/${x}c''` holds a second path).
                token_at = end;
                if end > i {
                    attribute = false;
                    i = end;
                    continue;
                }
            }
            if nix && i == path_end && line[i..].starts_with(b"${") {
                self.frames(in_comment)
                    .push(Frame::PathInterpolation, indent);
                attribute = false;
                i += 2;
                continue;
            }
            if is_token_start(line, i, nix) || (nix && i == token_at && is_token_byte(line[i])) {
                let end = if nix {
                    let (end, path) = token_end(line, i);
                    if path {
                        path_end = end;
                    }
                    end
                } else {
                    i + line[i..].iter().take_while(|&&b| is_token_byte(b)).count()
                };
                attribute = self.frames(in_comment).keyword(&line[i..end], indent);
                i = end;
                continue;
            }
            if nix && line[i] == b'}' && self.frames(in_comment).closes_path_interpolation() {
                tail_at = i + 1;
            }
            attribute = self.frames(in_comment).punctuation(line, i, indent);
            i += if line[i..].starts_with(b"${") || line[i..].starts_with(b"''") {
                2
            } else {
                1
            };
        }
        let ends = self
            .comment
            .as_ref()
            .is_some_and(|comment| comment.trailing && !self.in_block_comment);
        if ends {
            self.comment = None;
        } else {
            self.end_strings();
        }
        escaped.sort_by_key(|escape| escape.raw.start);
        self.defined = defined;
        self.escapes = escaped;
        names
    }

    /// The text of the indented string whose `''` ended the line read last
    /// right after a definition's `=`, where `line` ends it, and what it
    /// names.
    fn take_text_below(&mut self, line: &[u8]) -> Option<(Range<usize>, Named)> {
        let named = self.text_below.take()?;
        let in_text = matches!(
            self.frames(false).top(),
            Some(Frame::Str { indented: true })
        );
        Some((indented_text(line).filter(|_| in_text)?, named))
    }

    /// The frames that code, or a comment (`in_comment`), reads.
    fn frames(&mut self, in_comment: bool) -> Frames<'_> {
        match &mut self.comment {
            Some(comment) if in_comment => comment.layer.on(self.code.entries()),
            _ => self.code.on(&[]),
        }
    }

    /// End every string the open comment left open, and what is open inside
    /// it.
    fn end_strings(&mut self) {
        if let Some(base) = self.comment.as_ref().map(|comment| comment.base) {
            self.frames(true).end_strings(base);
        }
    }
}

/// The escapes in `range`, the text of a quoted attribute name.
fn quoted_escapes(line: &[u8], range: Range<usize>) -> Vec<Escape> {
    let mut found = Vec::new();
    let mut at = range.start;
    while at < range.end {
        if line[at] == b'\\' {
            let raw = at..(at + 2).min(range.end);
            if let Some(text) = escapes::decode(&line[raw.clone()], false) {
                found.push(Escape { raw, text });
            }
            at += 2;
        } else {
            at += 1;
        }
    }
    found
}

#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;
