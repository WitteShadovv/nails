// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Texts that only the operator's own terminal (or the window, which reads
//! the same lines) shows: a fix, a question, a line of progress.
//!
//! The strings of this crate fall in two classes, which a test of nails-core
//! (`decoy_visible_strings_name_nothing_denied`) holds apart. Every string
//! literal is of the first class, as if it could outlive the terminal or be
//! seen by others: an argument of a started program, a unit's name, a file, a
//! log line. It holds no denied word. Only a literal inside [`terminal!`] is
//! of the second, and may name the program's documented files.
//!
//! The type keeps the two apart in the code: a [`Text`] has no `Display`, no
//! `Debug` and no conversion to a string, so it cannot be formatted into an
//! argument, a file or a log line. [`say`] and [`say_fix`] print it, and [`Text::shown`]
//! gives it to the one other printer, the report's.

/// A text for the operator's terminal alone, made by [`terminal!`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Text(&'static str);

impl Text {
    /// For [`terminal!`] only, whose literal the deny-list test reads.
    #[doc(hidden)]
    pub const fn of_macro(text: &'static str) -> Self {
        Self(text)
    }

    /// The words, for a printer of the terminal. The deny-list test pins
    /// where this is called.
    pub const fn shown(self) -> &'static str {
        self.0
    }
}

/// A [`Text`] of one string literal.
macro_rules! terminal {
    ($text:literal) => {
        $crate::terminal::Text::of_macro($text)
    };
}
pub(crate) use terminal;

/// Write `text` as a line to the operator's terminal.
pub fn say(text: Text) {
    crate::activate::say(text.shown());
}

/// Write `text` as the `fix:` line under a refusal.
pub fn say_fix(text: Text) {
    crate::activate::say(&format!("  fix: {}", text.shown()));
}
