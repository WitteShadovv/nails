// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's initramfs format: a "newc" cpio archive. Each entry is a
//! 110-byte header (`070701` and thirteen 8-digit hex fields), its name and
//! a NUL padded to four bytes, then its data padded to four bytes; the
//! archive ends with the entry `TRAILER!!!`. The kernel unpacks archives
//! written one after another, so the configuration can follow the first
//! archive later. Every entry is owned by root, dated 0 and has one link,
//! and a directory comes before what it holds, since the kernel makes no
//! parent directory.

use std::io::{self, Write};

/// One entry of an archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry<'a> {
    /// A directory, mode 0755.
    Dir(&'a str),
    /// A regular file with its permission bits and its bytes.
    File(&'a str, u32, &'a [u8]),
}

/// The name of the last entry of every archive.
pub const TRAILER: &str = "TRAILER!!!";

/// The zero bytes that pad `len` to four.
fn pad(len: usize) -> &'static [u8] {
    match len % 4 {
        0 => &[],
        1 => &[0, 0, 0],
        2 => &[0, 0],
        _ => &[0],
    }
}

/// Write the header and the name of an entry: its `mode` (type and
/// permissions), data length and name.
fn header(out: &mut impl Write, ino: u32, mode: u32, len: usize, name: &str) -> io::Result<()> {
    let len = u32::try_from(len).map_err(|_| io::Error::other("an entry over 4 GiB"))?;
    let namesize = u32::try_from(name.len() + 1).map_err(io::Error::other)?;
    let fields = [ino, mode, 0, 0, 1, 0, len, 0, 0, 0, 0, namesize, 0];
    let mut head = String::with_capacity(110);
    head.push_str("070701");
    for field in fields {
        head.push_str(&format!("{field:08x}"));
    }
    out.write_all(head.as_bytes())?;
    out.write_all(name.as_bytes())?;
    out.write_all(&[0])?;
    out.write_all(pad(110 + name.len() + 1))
}

/// Write `entries`, then the trailer, as one archive. A name must be
/// relative, without a NUL.
pub fn write(out: &mut impl Write, entries: &[Entry<'_>]) -> io::Result<()> {
    for (ino, entry) in (1u32..).zip(entries) {
        let (name, mode, data) = match entry {
            Entry::Dir(name) => (*name, 0o040_755, &[][..]),
            Entry::File(name, perm, data) => (*name, 0o100_000 | (perm & 0o7777), *data),
        };
        if name.is_empty() || name.starts_with('/') || name.contains('\0') || name == TRAILER {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "an archive name"));
        }
        header(out, ino, mode, data.len(), name)?;
        out.write_all(data)?;
        out.write_all(pad(data.len()))?;
    }
    header(out, 0, 0, 0, TRAILER)
}

#[cfg(test)]
#[path = "cpio_tests.rs"]
mod tests;
