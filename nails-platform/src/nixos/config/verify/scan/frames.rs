// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The frames the scan reads a line on: the attribute sets, lists, `let`
//! blocks, strings and interpolations open around it, and the definitions
//! they read.
//!
//! The scan reads a file in time linear in its size, however deeply its
//! frames nest. A frame keeps only the end of the attribute path it is
//! defined below ([`Path`]), which is all the scan asks of a path. Each
//! frame knows where the frames below it stand that a `]`, a `}` and the end
//! of a comment close ([`Entry`]), so none is looked for. A comment reads on
//! the code's frames, which code does not change while the comment is open
//! ([`Layer`]): the comment copies only a frame of the code's that it
//! changes, and the ones it closes it counts off. And the indented strings
//! of the values on a line, which may hold each other, are read to their end
//! in time linear in the length of the line ([`Values`]).

use super::Named;
use super::tokens::{is_identifier_byte, skip_space};
use std::ops::Range;

/// A name of an attribute path, as far as the scan asks about it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Word {
    /// No name: the path is shorter.
    #[default]
    None,
    Devices,
    Luks,
    Clevis,
    Label,
    Encrypted,
    Name,
    /// Any other name.
    Other,
}

impl Word {
    /// The word `name` is, in any case.
    fn of(name: &[u8]) -> Self {
        [
            (&b"devices"[..], Word::Devices),
            (b"luks", Word::Luks),
            (b"clevis", Word::Clevis),
            (b"label", Word::Label),
            (b"encrypted", Word::Encrypted),
            (b"name", Word::Name),
        ]
        .into_iter()
        .find(|(word, _)| name.eq_ignore_ascii_case(word))
        .map_or(Word::Other, |(_, word)| word)
    }
}

/// The end of an attribute path: its last four names, the last one last, and
/// whether one of its names is `fileSystems` or `swapDevices`. That is all
/// the scan asks of a path, so a path takes the same room however long it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Path {
    last: [Word; 4],
    storage: bool,
}

impl Path {
    fn is_empty(&self) -> bool {
        self.last[3] == Word::None
    }

    /// This path with the name `name` after it.
    fn with(self, name: &[u8]) -> Self {
        let [_, a, b, c] = self.last;
        Self {
            last: [a, b, c, Word::of(name)],
            storage: self.storage
                || name.eq_ignore_ascii_case(b"filesystems")
                || name.eq_ignore_ascii_case(b"swapdevices"),
        }
    }

    /// Whether an attribute right below this path is an entry of
    /// `luks.devices` or `clevis.devices`, which names a mapping.
    fn names_entry(&self) -> bool {
        entry_of(self.last[3], self.last[2])
    }
}

/// Whether the names `devices` and the `owner` before it lead to the entries
/// of `luks.devices` or `clevis.devices`.
fn entry_of(devices: Word, owner: Word) -> bool {
    devices == Word::Devices && matches!(owner, Word::Luks | Word::Clevis)
}

/// An attribute set, or a `let` block.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Attrs {
    /// The path its attributes are defined below.
    path: Path,
    /// The full path of the definition whose value is being read, from its
    /// `=` to its `;`: a `{` or `[` in that value opens a block of it.
    value: Option<Path>,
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
#[derive(Debug, Clone, Copy)]
pub(super) enum Frame {
    Attrs(Attrs),
    /// A list in the value of a path. In `lib.mkMerge [ { … } { … } ]`
    /// each attribute set in it is a value of that path too; when the list
    /// is the value itself (`elements`), each is an element.
    List {
        path: Path,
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

/// An open frame, the indentation of the line that opened it, and where the
/// frames stand that close with it: each counts from the bottom of the
/// stack, the file's top level, which none of them is.
#[derive(Debug, Clone, Copy)]
pub(super) struct Entry {
    frame: Frame,
    indent: usize,
    /// The frame a `]` here closes: the innermost list with no string or
    /// interpolation above it.
    list: Option<usize>,
    /// The frame a `}` here closes: the innermost attribute set or
    /// interpolation with only lists above it.
    brace: Option<usize>,
    /// The innermost string, at this frame or below it.
    string: Option<usize>,
}

/// A stack of frames, the file's top level first: the first `shared` frames
/// of the stack below it, which it reads but never changes, and its own
/// above them. The code's stack has none below it; a comment's has the
/// code's.
#[derive(Debug)]
pub(super) struct Layer {
    shared: usize,
    own: Vec<Entry>,
}

impl Default for Layer {
    /// The code's frames at the start of a file: its top level alone.
    fn default() -> Self {
        let top = Entry {
            frame: Frame::Attrs(Attrs::default()),
            indent: 0,
            list: None,
            brace: None,
            string: None,
        };
        Self {
            shared: 0,
            own: vec![top],
        }
    }
}

impl Layer {
    /// A comment's frames on `below`, the code's, as they stand.
    pub(super) fn over(below: &Layer) -> Self {
        Self {
            shared: below.depth(),
            own: Vec::new(),
        }
    }

    /// How many frames the code's stack holds.
    pub(super) fn depth(&self) -> usize {
        self.shared + self.own.len()
    }

    /// The frames of this layer read as one stack, on `below`, the frames
    /// of the layer below it.
    pub(super) fn on<'a>(&'a mut self, below: &'a [Entry]) -> Frames<'a> {
        debug_assert!(self.shared <= below.len(), "the frames below changed");
        Frames { below, layer: self }
    }

    /// This layer's own frames, which a layer above it reads.
    pub(super) fn entries(&self) -> &[Entry] {
        &self.own
    }
}

/// The frames of a [`Layer`], read as one stack.
pub(super) struct Frames<'a> {
    below: &'a [Entry],
    layer: &'a mut Layer,
}

impl Frames<'_> {
    fn len(&self) -> usize {
        self.layer.depth()
    }

    fn entry(&self, at: usize) -> &Entry {
        match at.checked_sub(self.layer.shared) {
            Some(own) => &self.layer.own[own],
            None => &self.below[at],
        }
    }

    fn last(&self) -> Option<&Entry> {
        self.len().checked_sub(1).map(|at| self.entry(at))
    }

    /// The innermost frame, which this layer may change: a frame of the
    /// layer below is copied first.
    fn last_mut(&mut self) -> Option<&mut Entry> {
        if self.layer.own.is_empty() && self.layer.shared > 0 {
            self.layer.shared -= 1;
            self.layer.own.push(self.below[self.layer.shared]);
        }
        self.layer.own.last_mut()
    }

    pub(super) fn push(&mut self, frame: Frame, indent: usize) {
        let at = self.len();
        let below = self.last().copied();
        let inherited = |of: fn(&Entry) -> Option<usize>| below.as_ref().and_then(of);
        let entry = Entry {
            frame,
            indent,
            list: match frame {
                Frame::List { .. } => Some(at),
                Frame::Attrs(_) => inherited(|entry| entry.list),
                _ => None,
            },
            brace: match frame {
                Frame::List { .. } => inherited(|entry| entry.brace),
                Frame::Str { .. } => None,
                _ => (at > 0).then_some(at),
            },
            string: match frame {
                Frame::Str { .. } => Some(at),
                _ => inherited(|entry| entry.string),
            },
        };
        self.layer.own.push(entry);
    }

    fn pop(&mut self) {
        if let Some(at) = self.len().checked_sub(1) {
            self.truncate(at);
        }
    }

    /// Close every frame from `at` up.
    fn truncate(&mut self, at: usize) {
        match at.checked_sub(self.layer.shared) {
            Some(own) => self.layer.own.truncate(own),
            None => {
                self.layer.own.clear();
                self.layer.shared = at;
            }
        }
    }

    pub(super) fn top(&self) -> Option<&Frame> {
        self.last().map(|entry| &entry.frame)
    }

    fn attrs_mut(&mut self) -> Option<&mut Attrs> {
        match self.last_mut() {
            Some(Entry {
                frame: Frame::Attrs(attrs),
                ..
            }) => Some(attrs),
            _ => None,
        }
    }

    /// Whether the innermost frame waits for an attribute.
    pub(super) fn expects_attribute(&self) -> bool {
        matches!(self.top(), Some(Frame::Attrs(Attrs { value: None, .. })))
    }

    /// The path a block opened here defines below: the definition whose
    /// value is being read, or the list's path; none elsewhere.
    fn block_path(&self) -> Path {
        match self.top() {
            Some(Frame::Attrs(Attrs {
                value: Some(path), ..
            }))
            | Some(Frame::List { path, .. }) => *path,
            _ => Path::default(),
        }
    }

    /// Close what earlier comment lines opened at `indent` or deeper, above
    /// the `base` frames the comment found, except a block a definition's
    /// value opened at `indent` itself, and end a definition such a line
    /// left without its `;`.
    pub(super) fn recover(&mut self, base: usize, indent: usize) {
        while self.len() > base
            && self.last().is_some_and(|entry| {
                entry.indent > indent || (entry.indent == indent && !entry.frame.is_value())
            })
        {
            self.pop();
        }
        if let Some(attrs) = self.attrs_mut()
            && attrs.value.is_some()
            && attrs.value_indent >= indent
        {
            attrs.value = None;
            attrs.withs = 0;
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
            self.push(Frame::Interpolation, usize::MAX);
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
                self.pop();
                return i + 2;
            }
        } else if rest[0] == b'\\' {
            return i + 2;
        } else if rest[0] == b'"' {
            self.pop();
        }
        i + 1
    }

    /// The byte at `i` outside a string and a token: a bracket, a string's
    /// opening, a `;` or anything else. Returns whether an attribute may
    /// start after it.
    pub(super) fn punctuation(&mut self, line: &[u8], i: usize, indent: usize) -> bool {
        let rest = &line[i..];
        if rest.starts_with(b"${") {
            self.push(Frame::Interpolation, indent);
            return false;
        }
        if rest.starts_with(b"''") {
            self.push(Frame::Str { indented: true }, indent);
            return false;
        }
        match rest[0] {
            b'"' => self.push(Frame::Str { indented: false }, indent),
            b'{' => {
                let attrs = Attrs {
                    path: self.block_path(),
                    in_list: matches!(self.top(), Some(Frame::List { elements: true, .. })),
                    ..Attrs::default()
                };
                self.push(Frame::Attrs(attrs), indent);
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
                self.push(Frame::List { path, elements }, indent);
            }
            // The innermost frame each closes, with every frame above it.
            // Nothing closes when a string, an interpolation or the top
            // level comes first.
            b']' => {
                if let Some(at) = self.last().and_then(|entry| entry.list) {
                    self.truncate(at);
                }
            }
            b'}' => {
                if let Some(at) = self.last().and_then(|entry| entry.brace) {
                    self.truncate(at);
                }
            }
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

    /// Whether a `}` here closes an interpolation in a path.
    pub(super) fn closes_path_interpolation(&self) -> bool {
        self.last()
            .and_then(|entry| entry.brace)
            .is_some_and(|at| matches!(self.entry(at).frame, Frame::PathInterpolation))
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
                self.push(Frame::Attrs(attrs), indent);
                true
            }
            b"in" => {
                if let Some(Frame::Attrs(Attrs { binding: true, .. })) = self.top() {
                    self.pop();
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

    /// End every string a comment left open above the `base` frames it
    /// found, and what is open inside it. Each string it ends it reads once.
    pub(super) fn end_strings(&mut self, base: usize) {
        let mut lowest = None;
        let mut string = self.last().and_then(|entry| entry.string);
        while let Some(at) = string.filter(|&at| at >= base) {
            lowest = Some(at);
            string = at.checked_sub(1).and_then(|below| self.entry(below).string);
        }
        if let Some(at) = lowest {
            self.truncate(at);
        }
    }

    /// Read the definition that may start at `start` on a line indented by
    /// `indent`: `inherit …;` or an attribute path and its `=`. Pushes the
    /// names its path names to `names` and the attribute names it defines
    /// to `defined`, and returns where to go on, or `None` when no
    /// definition starts there, and where its value starts with what a
    /// string there names, for [`Values::read`] to read.
    pub(super) fn definition(
        &mut self,
        line: &[u8],
        start: usize,
        indent: usize,
        cr: bool,
        names: &mut Vec<(Range<usize>, Named)>,
        defined: &mut Vec<Range<usize>>,
    ) -> Option<(usize, Option<(usize, Named)>)> {
        let attrs = self.attrs_mut()?;
        // The old list form's elements are no entries: `name` names one.
        let entries = !(attrs.in_list && attrs.path.names_entry());
        // `inherit` in any case, as a keyword is read.
        if line[start..]
            .get(..b"inherit".len())
            .is_some_and(|word| word.eq_ignore_ascii_case(b"inherit"))
            && !line
                .get(start + b"inherit".len())
                .copied()
                .is_some_and(is_identifier_byte)
        {
            let entries = entries && attrs.path.names_entry();
            return Some((
                inherit(entries, line, start + b"inherit".len(), names),
                None,
            ));
        }
        let (components, end) = attribute_path(line, start, cr)?;
        let next = skip_space(line, end, cr);
        if line.get(next) != Some(&b'=') || line.get(next + 1) == Some(&b'=') {
            return None;
        }
        let mut full = attrs.path;
        for range in components {
            if entries && full.names_entry() {
                names.push((range.clone(), Named::Mapping));
            }
            full = full.with(&line[range.clone()]);
            defined.push(range);
        }
        let value = skip_space(line, next + 1, cr);
        let named = value_names(full, attrs.in_list).map(|named| (value, named));
        attrs.value = Some(full);
        attrs.value_indent = indent;
        attrs.withs = 0;
        attrs.list_value = line.get(value) == Some(&b'[');
        Some((next + 1, named))
    }
}

/// The values on one line that may name something, read in the order of
/// the line ([`Values::read`]).
///
/// The reading of an indented string takes `''$` for an escape, so where a
/// value's `''${` opens an interpolation that holds another value's `''${`
/// (`label = ''${ f { label = ''${ … }''; } }'';`), the reading of each runs
/// on past the next one's opening to the same end. A reading stops where it
/// meets the one before it that reached farthest, also after a value whose
/// reading ends at once (`label = '''';`), so the readings take time linear
/// in the length of the line however many values it holds
/// ([`indented_end`]).
#[derive(Debug, Default)]
pub(super) struct Values {
    farthest: Option<Read>,
}

/// Where a reading of an indented string on a line started and ended
/// ([`indented_end`]).
#[derive(Debug, Clone, Copy)]
struct Read {
    from: usize,
    /// The length of the line it read: a comment's reading ends with the
    /// comment.
    len: usize,
    /// Its closing `''`, `None` where it ran to the end of the line.
    end: Option<usize>,
}

impl Values {
    /// Read the value at `at` whose string names `named` ([`value_names`]):
    /// the text of a `"…"` or `''…''` string that ends on its line goes to
    /// `names`. Returns `named` where an indented string opens there whose
    /// text starts on the next line ([`indented_text`]).
    pub(super) fn read(
        &mut self,
        line: &[u8],
        at: usize,
        named: Named,
        names: &mut Vec<(Range<usize>, Named)>,
    ) -> Option<Named> {
        if let Some(range) = quoted(line, at, &mut self.farthest) {
            names.push((range, named));
            return None;
        }
        opens_text_below(line, at).then_some(named)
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
                if let Some((range, end)) = component(line, i) {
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

/// What the string value of the definition at `full` names, if anything:
/// `encrypted.label` and the `name` of a `luks.devices` entry name a
/// mapping, the `label` of a `fileSystems` or `swapDevices` entry a
/// filesystem label.
fn value_names(full: Path, in_list: bool) -> Option<Named> {
    let [a, b, parent, last] = full.last;
    if last == Word::Label && parent == Word::Encrypted {
        Some(Named::Mapping)
    } else if last == Word::Label && full.storage {
        Some(Named::Label)
    } else if last == Word::Name && ((in_list && entry_of(parent, b)) || entry_of(b, a)) {
        Some(Named::Mapping)
    } else {
        None
    }
}

/// The text of a `"…"` or `''…''` string that starts at `at` and ends on
/// its line, escapes as the file spells them. Nix strips the spaces in
/// front of the text of an indented string on one line as its indentation,
/// so `'' data''` is `data`. `farthest` is the reading of an indented
/// string on the line that reached farthest ([`indented_end`]).
fn quoted(line: &[u8], at: usize, farthest: &mut Option<Read>) -> Option<Range<usize>> {
    if line[at..].starts_with(b"''") {
        let end = indented_end(line, at + 2, farthest)?;
        let start = at + 2 + line[at + 2..end].iter().take_while(|&&b| b == b' ').count();
        return Some(start..end);
    }
    if line.get(at) != Some(&b'"') {
        return None;
    }
    Some(at + 1..string_end(line, at + 1)?)
}

/// Whether an indented string opens at `at` and only spaces follow it on
/// the line: Nix's lexer takes them and the line break with the `''`, so
/// the string's text starts on the next line.
fn opens_text_below(line: &[u8], at: usize) -> bool {
    line[at..].starts_with(b"''") && line[at + 2..].iter().all(|&b| b == b' ')
}

/// The text of an indented string that ends on `line` and whose text
/// started on it ([`opens_text_below`]). Nix strips the spaces in front of
/// a string's lines as its indentation, so a string of this one line is its
/// text without them: `''⏎  data''` is `data`.
pub(super) fn indented_text(line: &[u8]) -> Option<Range<usize>> {
    let start = line.iter().take_while(|&&b| b == b' ').count();
    Some(start..indented_end(line, start, &mut None)?)
}

/// The closing `''` of the indented string whose text starts at `from`,
/// past its escapes (`'''`, `''$` and `''\` with the byte after it).
///
/// `farthest` is the reading before this one on the same line (of the same
/// length: a comment's reading ends with the comment) that reached
/// farthest. Where this one comes to a byte that one passed, other than `'`
/// and `\`, it ends where that one ended. That one either stood on the byte
/// as well, or stepped over it from the escape in front of it (the `$` of
/// `''$`, the byte after `''\`) to the byte after it, and a byte other than
/// `'` begins no `''`, so this one steps there too: from there on, both
/// read alike. So each reading ends where a reading afresh ends.
///
/// The readings that share one `farthest`, made in the line's order, stand on
/// at most twice as many bytes as the line holds. The code and the comments
/// keep one each, so all the readings of a line stand on at most four times its
/// bytes. A reading that stands on a byte past the end of every reading before
/// it ends there or past it and takes the place of `farthest`, so no later
/// reading does so on that byte. Short of that end, a reading stands on bytes
/// only from its start to the first byte other than `'` and `\`, at the latest
/// the `=` of the next value's definition, which no escape steps over (the byte
/// before it is a blank or ends a name, never a `\`), so these stretches do not
/// overlap. A reading that ends sooner (`''''`, `''\''`) leaves `farthest` as
/// it is.
fn indented_end(line: &[u8], from: usize, farthest: &mut Option<Read>) -> Option<usize> {
    let known = farthest.filter(|read| read.len == line.len() && read.from <= from);
    let mut at = from;
    let mut end = None;
    while let Some(&byte) = line.get(at) {
        if let Some(read) = known
            && byte != b'\''
            && byte != b'\\'
            && read.end.is_none_or(|stop| at <= stop)
        {
            end = read.end;
            break;
        }
        let rest = &line[at..];
        if rest.starts_with(b"'''") || rest.starts_with(b"''$") {
            at += 3;
        } else if rest.starts_with(b"''\\") {
            at += 4;
        } else if rest.starts_with(b"''") {
            end = Some(at);
            break;
        } else {
            at += 1;
        }
    }
    // A reading to the end of the line reaches farthest.
    let reach = |end: Option<usize>| end.unwrap_or(line.len());
    if known.is_none_or(|read| reach(end) > reach(read.end)) {
        *farthest = Some(Read {
            from,
            len: line.len(),
            end,
        });
    }
    end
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

/// The attribute path at `start` (`a.b."c"`, blanks allowed around each
/// dot, and carriage returns where `cr`): the range of each of its names,
/// without quotes, and where it ends.
fn attribute_path(line: &[u8], start: usize, cr: bool) -> Option<(Vec<Range<usize>>, usize)> {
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

/// One attribute name at `start` (`data` or `"data"`): its range without
/// quotes, and where it ends.
fn component(line: &[u8], start: usize) -> Option<(Range<usize>, usize)> {
    if line.get(start) == Some(&b'"') {
        let close = string_end(line, start + 1)?;
        return Some((start + 1..close, close + 1));
    }
    let len = line
        .get(start..)?
        .iter()
        .take_while(|&&b| is_identifier_byte(b) || b == b'\'')
        .count();
    if len == 0 {
        return None;
    }
    Some((start..start + len, start + len))
}

#[cfg(test)]
#[path = "frames_tests.rs"]
mod tests;
