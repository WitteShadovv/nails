// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The frames the scan reads a line on: the attribute sets, lists, `let`
//! blocks, strings and interpolations open around it, and the definitions
//! they read.

use super::Named;
use super::tokens::{is_identifier_byte, skip_space};
use std::ops::Range;

/// An attribute set, or a `let` block.
#[derive(Debug, Clone, Default)]
pub(super) struct Attrs {
    /// The path its attributes are defined below.
    path: Vec<String>,
    /// The full path of the definition whose value is being read, from its
    /// `=` to its `;`: a `{` or `[` in that value opens a block of it.
    value: Option<Vec<String>>,
    /// The indentation of the line that set `value`.
    value_indent: usize,
    /// `with …;` clauses read in that value: their `;` does not end it.
    withs: usize,
    /// That value is a list itself (`= [`), not a call such as
    /// `lib.mkMerge [`: its attribute sets are elements, not attributes.
    list_value: bool,
    /// An element of such a list, as in the old list form of `luks.devices`.
    in_list: bool,
    /// A `let` block, which `in` ends.
    binding: bool,
}

/// One open bracket or string.
#[derive(Debug, Clone)]
pub(super) enum Frame {
    Attrs(Attrs),
    /// A list in the value of a path. In `lib.mkMerge [ { … } { … } ]`
    /// each attribute set in it is a value of that path too; when the list
    /// is the value itself (`elements`), each is an element.
    List {
        path: Vec<String>,
        elements: bool,
    },
    /// An interpolation, `${ … }`.
    Interpolation,
    /// An interpolation in a path (`./a/${x}b`), which the Nix reading
    /// opens: the path goes on after its `}`.
    PathInterpolation,
    /// A string: `''…''` when `indented`, else `"…"`.
    Str {
        indented: bool,
    },
}

impl Frame {
    /// A block a definition's value opened (`x = {`, `x = [`, or a set in
    /// such a list), as opposed to a bracket in prose.
    fn is_value(&self) -> bool {
        match self {
            Frame::Attrs(attrs) => !attrs.path.is_empty(),
            Frame::List { path, .. } => !path.is_empty(),
            Frame::Interpolation | Frame::PathInterpolation | Frame::Str { .. } => false,
        }
    }
}

/// The open frames, the file's top level first, each with the indentation of
/// the line that opened it.
#[derive(Debug, Clone)]
pub(super) struct Stack(pub(super) Vec<(Frame, usize)>);

impl Default for Stack {
    fn default() -> Self {
        Self(vec![(Frame::Attrs(Attrs::default()), 0)])
    }
}

/// The copy of the code's frames that comments read.
#[derive(Debug, Clone)]
pub(super) struct Comment {
    pub(super) stack: Stack,
    /// How many frames were copied from the code.
    pub(super) base: usize,
    /// Made for a comment after code on its line: it ends with the line.
    pub(super) trailing: bool,
}

impl Comment {
    /// Close what earlier comment lines opened at `indent` or deeper, except
    /// a block a definition's value opened at `indent` itself, and end a
    /// definition such a line left without its `;`.
    pub(super) fn recover(&mut self, indent: usize) {
        while self.stack.0.len() > self.base
            && self
                .stack
                .0
                .last()
                .is_some_and(|(frame, at)| *at > indent || (*at == indent && !frame.is_value()))
        {
            self.stack.0.pop();
        }
        if let Some(attrs) = self.stack.attrs_mut()
            && attrs.value.is_some()
            && attrs.value_indent >= indent
        {
            attrs.value = None;
            attrs.withs = 0;
        }
    }
}

impl Stack {
    pub(super) fn top(&self) -> Option<&Frame> {
        self.0.last().map(|(frame, _)| frame)
    }

    fn attrs_mut(&mut self) -> Option<&mut Attrs> {
        match self.0.last_mut() {
            Some((Frame::Attrs(attrs), _)) => Some(attrs),
            _ => None,
        }
    }

    /// Whether the innermost frame waits for an attribute.
    pub(super) fn expects_attribute(&self) -> bool {
        matches!(self.top(), Some(Frame::Attrs(Attrs { value: None, .. })))
    }

    /// The path a block opened here defines below: the definition whose
    /// value is being read, or the list's path; none elsewhere.
    fn block_path(&self) -> Vec<String> {
        match self.top() {
            Some(Frame::Attrs(Attrs {
                value: Some(path), ..
            }))
            | Some(Frame::List { path, .. }) => path.clone(),
            _ => Vec::new(),
        }
    }

    /// One step inside the string that holds `i`: past an escape, into an
    /// interpolation, or out of the string. Returns where to go on.
    pub(super) fn string(&mut self, line: &[u8], i: usize, indented: bool) -> usize {
        let rest = &line[i..];
        if rest.starts_with(b"$$") {
            return i + 2;
        }
        if rest.starts_with(b"${") {
            self.0.push((Frame::Interpolation, usize::MAX));
            return i + 2;
        }
        if indented {
            if rest.starts_with(b"'''") || rest.starts_with(b"''$") {
                return i + 3;
            }
            if rest.starts_with(b"''\\") {
                return i + 4;
            }
            if rest.starts_with(b"''") {
                self.0.pop();
                return i + 2;
            }
        } else if rest[0] == b'\\' {
            return i + 2;
        } else if rest[0] == b'"' {
            self.0.pop();
        }
        i + 1
    }

    /// The byte at `i` outside a string and a token: a bracket, a string's
    /// opening, a `;` or anything else. Returns whether an attribute may
    /// start after it.
    pub(super) fn punctuation(&mut self, line: &[u8], i: usize, indent: usize) -> bool {
        let rest = &line[i..];
        if rest.starts_with(b"${") {
            self.0.push((Frame::Interpolation, indent));
            return false;
        }
        if rest.starts_with(b"''") {
            self.0.push((Frame::Str { indented: true }, indent));
            return false;
        }
        match rest[0] {
            b'"' => self.0.push((Frame::Str { indented: false }, indent)),
            b'{' => {
                let attrs = Attrs {
                    path: self.block_path(),
                    in_list: matches!(self.top(), Some(Frame::List { elements: true, .. })),
                    ..Attrs::default()
                };
                self.0.push((Frame::Attrs(attrs), indent));
                return true;
            }
            b'[' => {
                let path = self.block_path();
                let elements = matches!(
                    self.top(),
                    Some(Frame::Attrs(Attrs {
                        list_value: true,
                        value: Some(_),
                        ..
                    }))
                );
                self.0.push((Frame::List { path, elements }, indent));
            }
            b']' => self.close(|frame| matches!(frame, Frame::List { .. })),
            b'}' => self.close(|frame| {
                matches!(
                    frame,
                    Frame::Attrs(_) | Frame::Interpolation | Frame::PathInterpolation
                )
            }),
            b';' => {
                if let Some(attrs) = self.attrs_mut() {
                    if attrs.withs > 0 {
                        attrs.withs -= 1;
                    } else {
                        attrs.value = None;
                    }
                }
                return self.expects_attribute();
            }
            _ => {}
        }
        false
    }

    /// Whether a `}` here closes an interpolation in a path, as [`Stack::close`]
    /// finds the frame it closes.
    pub(super) fn closes_path_interpolation(&self) -> bool {
        for (frame, _) in self.0.iter().skip(1).rev() {
            match frame {
                Frame::PathInterpolation => return true,
                Frame::Attrs(_) | Frame::Interpolation | Frame::Str { .. } => return false,
                Frame::List { .. } => {}
            }
        }
        false
    }

    /// Close the innermost frame `closes` takes, and every frame above it.
    /// Nothing closes when a string, an interpolation or the top level comes
    /// first.
    fn close(&mut self, closes: impl Fn(&Frame) -> bool) {
        for at in (1..self.0.len()).rev() {
            let frame = &self.0[at].0;
            if closes(frame) {
                self.0.truncate(at);
                return;
            }
            if matches!(
                frame,
                Frame::Str { .. } | Frame::Interpolation | Frame::PathInterpolation
            ) {
                return;
            }
        }
    }

    /// The token `word`, which may be a keyword: `let` opens a block of
    /// bindings, which `in` closes, and `with` makes the next `;` part of the
    /// value being read. Returns whether a binding may start after it. A
    /// keyword is read in any case (`LET`, `With`), as in a comment that
    /// writes one so.
    pub(super) fn keyword(&mut self, word: &[u8], indent: usize) -> bool {
        match word.to_ascii_lowercase().as_slice() {
            b"let" => {
                let attrs = Attrs {
                    binding: true,
                    ..Attrs::default()
                };
                self.0.push((Frame::Attrs(attrs), indent));
                true
            }
            b"in" => {
                if let Some(Frame::Attrs(Attrs { binding: true, .. })) = self.top() {
                    self.0.pop();
                }
                false
            }
            b"with" => {
                if let Some(attrs) = self.attrs_mut()
                    && attrs.value.is_some()
                {
                    attrs.withs += 1;
                }
                false
            }
            _ => false,
        }
    }

    /// End every string a comment left open, and what is open inside it.
    pub(super) fn end_strings(&mut self, base: usize) {
        if let Some(at) = self
            .0
            .iter()
            .skip(base)
            .position(|(frame, _)| matches!(frame, Frame::Str { .. }))
        {
            self.0.truncate(base + at);
        }
    }

    /// Read the definition that may start at `start` on a line indented by
    /// `indent`: `inherit …;` or an attribute path and its `=`. Pushes what
    /// it names to `names` and the attribute names it defines to `defined`,
    /// and returns where to go on, or `None` when no definition starts
    /// there.
    pub(super) fn definition(
        &mut self,
        line: &[u8],
        start: usize,
        indent: usize,
        cr: bool,
        names: &mut Vec<(Range<usize>, Named)>,
        defined: &mut Vec<Range<usize>>,
    ) -> Option<usize> {
        let attrs = self.attrs_mut()?;
        // The old list form's elements are no entries: `name` names one.
        let entries = !(attrs.in_list && names_entry(&attrs.path));
        // `inherit` in any case, as a keyword is read.
        if line[start..]
            .get(..b"inherit".len())
            .is_some_and(|word| word.eq_ignore_ascii_case(b"inherit"))
            && !line
                .get(start + b"inherit".len())
                .copied()
                .is_some_and(is_identifier_byte)
        {
            let entries = entries && names_entry(&attrs.path);
            return Some(inherit(entries, line, start + b"inherit".len(), names));
        }
        let (components, end) = attribute_path(line, start, cr)?;
        let next = skip_space(line, end, cr);
        if line.get(next) != Some(&b'=') || line.get(next + 1) == Some(&b'=') {
            return None;
        }
        let mut full: Vec<String> = attrs.path.clone();
        let offset = full.len();
        full.extend(
            components
                .iter()
                .map(|(text, _)| String::from_utf8_lossy(text).into_owned()),
        );
        for (index, (_, range)) in components.into_iter().enumerate() {
            if entries && names_entry(&full[..offset + index]) {
                names.push((range.clone(), Named::Mapping));
            }
            defined.push(range);
        }
        let value = skip_space(line, next + 1, cr);
        if let Some(named) = value_names(&full, attrs.in_list)
            && let Some(range) = quoted(line, value)
        {
            names.push((range, named));
        }
        attrs.value = Some(full);
        attrs.value_indent = indent;
        attrs.withs = 0;
        attrs.list_value = line.get(value) == Some(&b'[');
        Some(next + 1)
    }
}

/// Read an `inherit` (`inherit data;`, `inherit (cfg) data;`) from `from`
/// to its `;`, which is left for the caller: the names it defines are
/// entries when `entries`.
fn inherit(
    entries: bool,
    line: &[u8],
    from: usize,
    names: &mut Vec<(Range<usize>, Named)>,
) -> usize {
    let mut i = from;
    let mut depth = 0usize;
    while i < line.len() && line[i] != b';' {
        match line[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                if let Some(((_, range), end)) = component(line, i) {
                    if entries {
                        names.push((range, Named::Mapping));
                    }
                    i = end;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    i
}

/// Whether an attribute right below `path` is an entry of `luks.devices` or
/// `clevis.devices`, which names a mapping.
fn names_entry(path: &[String]) -> bool {
    path.len() >= 2
        && path[path.len() - 1].eq_ignore_ascii_case("devices")
        && ["luks", "clevis"]
            .iter()
            .any(|name| path[path.len() - 2].eq_ignore_ascii_case(name))
}

/// What the string value of the definition at `full` names, if anything:
/// `encrypted.label` and the `name` of a `luks.devices` entry name a
/// mapping, the `label` of a `fileSystems` or `swapDevices` entry a
/// filesystem label.
fn value_names(full: &[String], in_list: bool) -> Option<Named> {
    let (last, parent) = full.split_last()?;
    let is = |text: &str, word: &str| text.eq_ignore_ascii_case(word);
    if is(last, "label") && parent.last().is_some_and(|p| is(p, "encrypted")) {
        Some(Named::Mapping)
    } else if is(last, "label")
        && parent
            .iter()
            .any(|c| is(c, "filesystems") || is(c, "swapdevices"))
    {
        Some(Named::Label)
    } else if is(last, "name")
        && ((in_list && names_entry(parent))
            || parent.split_last().is_some_and(|(_, up)| names_entry(up)))
    {
        Some(Named::Mapping)
    } else {
        None
    }
}

/// The text of a `"…"` or `''…''` string that starts at `at` and ends on
/// its line, escapes as the file spells them. Nix strips the spaces in
/// front of the text of an indented string on one line as its indentation,
/// so `'' data''` is `data`.
fn quoted(line: &[u8], at: usize) -> Option<Range<usize>> {
    if line[at..].starts_with(b"''") {
        let end = indented_end(line, at + 2)?;
        let start = at + 2 + line[at + 2..end].iter().take_while(|&&b| b == b' ').count();
        return Some(start..end);
    }
    if line.get(at) != Some(&b'"') {
        return None;
    }
    Some(at + 1..string_end(line, at + 1)?)
}

/// The closing `''` of the indented string whose text starts at `from`,
/// past its escapes (`'''`, `''$` and `''\` with the byte after it).
fn indented_end(line: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at < line.len() {
        let rest = &line[at..];
        if rest.starts_with(b"'''") || rest.starts_with(b"''$") {
            at += 3;
        } else if rest.starts_with(b"''\\") {
            at += 4;
        } else if rest.starts_with(b"''") {
            return Some(at);
        } else {
            at += 1;
        }
    }
    None
}

/// The closing quote of the `"…"` string whose text starts at `from`, past
/// its escapes.
fn string_end(line: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at < line.len() {
        match line[at] {
            b'"' => return Some(at),
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    None
}

/// One component of an attribute path being read: its text and its range.
type Component = (Vec<u8>, Range<usize>);

/// The attribute path at `start` (`a.b."c"`, blanks allowed around each
/// dot, and carriage returns where `cr`): its components and where it ends.
fn attribute_path(line: &[u8], start: usize, cr: bool) -> Option<(Vec<Component>, usize)> {
    let mut components = Vec::new();
    let (first, mut end) = component(line, start)?;
    components.push(first);
    loop {
        let dot = skip_space(line, end, cr);
        if line.get(dot) != Some(&b'.') {
            break;
        }
        let Some((next, after)) = component(line, skip_space(line, dot + 1, cr)) else {
            break;
        };
        components.push(next);
        end = after;
    }
    Some((components, end))
}

/// One attribute name at `start` (`data` or `"data"`): its text and range
/// without quotes, and where it ends.
fn component(line: &[u8], start: usize) -> Option<(Component, usize)> {
    if line.get(start) == Some(&b'"') {
        let close = string_end(line, start + 1)?;
        let range = start + 1..close;
        return Some(((line[range.clone()].to_vec(), range), close + 1));
    }
    let len = line
        .get(start..)?
        .iter()
        .take_while(|&&b| is_identifier_byte(b) || b == b'\'')
        .count();
    if len == 0 {
        return None;
    }
    let range = start..start + len;
    Some(((line[range.clone()].to_vec(), range), start + len))
}
