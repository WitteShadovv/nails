// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `/proc/devices`: the majors the kernel registered, by name. A file
//! without both sections, or with a line that is not `<major> <name>`, is an
//! error.

use crate::invalid;
use std::io;

/// The registered majors of each section, in the file's order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Majors {
    /// `Character devices:`.
    pub char: Vec<(u32, String)>,
    /// `Block devices:`.
    pub block: Vec<(u32, String)>,
}

impl Majors {
    /// The character majors named `name`.
    pub fn char_named(&self, name: &str) -> Vec<u32> {
        let named = self.char.iter().filter(|(_, n)| n == name);
        named.map(|(major, _)| *major).collect()
    }

    /// The block majors named `name`.
    pub fn block_named(&self, name: &str) -> Vec<u32> {
        let named = self.block.iter().filter(|(_, n)| n == name);
        named.map(|(major, _)| *major).collect()
    }
}

/// The lines of one section.
fn section(text: &str) -> io::Result<Vec<(u32, String)>> {
    let line = |line: &str| {
        let (major, name) = line
            .trim_start()
            .split_once(' ')
            .ok_or_else(|| invalid(line))?;
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(invalid(line));
        }
        Ok((major.parse().map_err(|_| invalid(line))?, name.to_string()))
    };
    text.lines().map(line).collect()
}

/// Parse the text of `/proc/devices`.
pub fn parse(text: &str) -> io::Result<Majors> {
    let rest = text.strip_prefix("Character devices:\n");
    let rest = rest.ok_or_else(|| invalid("no character section"))?;
    let (chars, blocks) = match rest.strip_prefix("\nBlock devices:\n") {
        Some(blocks) => ("", blocks),
        None => rest
            .split_once("\n\nBlock devices:\n")
            .ok_or_else(|| invalid("no block section"))?,
    };
    Ok(Majors {
        char: section(chars)?,
        block: section(blocks)?,
    })
}

/// Read the running kernel's `/proc/devices`.
pub fn read() -> io::Result<Majors> {
    parse(&std::fs::read_to_string("/proc/devices")?)
}

#[cfg(test)]
#[path = "devices_tests.rs"]
pub(crate) mod tests;
