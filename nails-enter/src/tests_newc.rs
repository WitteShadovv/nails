// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A model of the kernel's initramfs reader, for the tests of the archives
//! this crate writes.

use crate::cpio::TRAILER;

/// An entry as the kernel's unpacker reads it: name, mode and data.
pub type Read = (String, u32, Vec<u8>);

/// A newc reader after the kernel's `init/initramfs.c`: every header and
/// every data start on four bytes, the archive ends at its trailer and
/// nothing but padding follows. `None` for anything else.
pub fn unpack(bytes: &[u8]) -> Option<Vec<Read>> {
    let mut at = 0;
    let mut entries = Vec::new();
    loop {
        if at % 4 != 0 || bytes.get(at..at + 6)? != b"070701" {
            return None;
        }
        let field = |i: usize| {
            let text = std::str::from_utf8(bytes.get(at + 6 + 8 * i..at + 14 + 8 * i)?).ok()?;
            u32::from_str_radix(text, 16).ok()
        };
        let (mode, nlink, len, namesize) =
            (field(1)?, field(4)?, field(6)? as usize, field(11)? as usize);
        if (field(2)?, field(3)?, field(5)?, nlink) != (0, 0, 0, 1) {
            return None;
        }
        let name = bytes.get(at + 110..at + 110 + namesize)?;
        let (last, name) = name.split_last()?;
        if *last != 0 {
            return None;
        }
        let name = String::from_utf8(name.to_vec()).ok()?;
        at = (at + 110 + namesize).div_ceil(4) * 4;
        if name == TRAILER {
            return bytes.get(at..)?.is_empty().then_some(entries);
        }
        entries.push((name, mode, bytes.get(at..at + len)?.to_vec()));
        at = (at + len).div_ceil(4) * 4;
    }
}
