// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A decoy's `/etc/fstab`, which the attach gate and `verify`'s examiner read,
//! and the options of its entries NAILS does not read.
//!
//! The input is the file. The target checks that:
//!
//! - `parse_fstab` reads the same entries as `parse_fstab_lines`, each from a
//!   line that is neither blank nor a comment, and that line read alone gives
//!   the same entry again;
//! - every option `unread_fstab_options` names is the name of an option of
//!   the entry, and none is named twice;
//! - every line of plain fields (printable ASCII, spaces and tabs) is read in
//!   its device, mount point, type and options as glibc's `getmntent()` reads
//!   it for systemd up to 258, and as libmount reads it from 259 on, where
//!   libmount reads the line at all (the models in `nails_fuzz::glibc` and
//!   `nails_fuzz::libmount`), for a line whose only escapes are `\040`,
//!   `\011` and `\012`.
//!   An option with a backslash, which the readers read differently, is one
//!   `unread_fstab_options` names. A file whose first line libmount would take for
//!   one of another table is left out of that comparison.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nails_base::fstab::{FstabEntry, parse_fstab, parse_fstab_lines};
use nails_base::hidden_root::separation::unread_fstab_options;
use nails_fuzz::systemd::option_words;
use nails_fuzz::{glibc, libmount};
use std::os::unix::ffi::OsStrExt;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let entries = parse_fstab(&text);
    let lines = parse_fstab_lines(&text);
    assert_eq!(
        entries,
        lines
            .iter()
            .map(|(entry, _)| entry.clone())
            .collect::<Vec<_>>()
    );
    for (entry, line) in &lines {
        assert!(!line.is_empty() && !line.starts_with('#'), "{line:?}");
        assert_eq!(parse_fstab(line), [entry.clone()], "{line:?}");
        let unread = unread_fstab_options(entry);
        for (at, name) in unread.iter().enumerate() {
            assert!(!unread[..at].contains(name), "{name} twice: {unread:?}");
            let named = |option: &String| {
                option.split_once('=').map_or(option.as_str(), |(n, _)| n) == name
            };
            assert!(
                entry.options.iter().any(named),
                "{name} is no option of {entry:?}"
            );
        }
    }
    if libmount::first_fstab_line(data).is_some_and(libmount::other_table) {
        return;
    }
    for line in data.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line
            .iter()
            .all(|&b| b == b' ' || b == b'\t' || b.is_ascii_graphic())
        {
            read_alike(line);
        }
    }
});

/// The plain fstab line `line`, read by NAILS, by glibc, and by libmount
/// where libmount reads it: the same fields, or no entry to any of them.
fn read_alike(line: &[u8]) {
    let shown = std::str::from_utf8(line).expect("a plain line is ASCII");
    let by_glibc = glibc::getmntent(line);
    let by_libmount = libmount::parse_fstab_line(line);
    let entries = parse_fstab(shown);
    let Some(entry) = single(&entries, shown) else {
        // Blank, a comment, or one field: glibc gives that no mount point,
        // which systemd skips, and libmount does not read it.
        assert!(
            by_glibc.as_ref().is_none_or(|e| e.dir.is_empty()),
            "{shown:?}: {by_glibc:?}"
        );
        assert_eq!(by_libmount, None, "{shown:?}");
        return;
    };
    // The type is decoded as libmount decodes it, whatever its escapes.
    if let Some(read) = &by_libmount
        && let Ok(kind) = std::str::from_utf8(&read.fstype)
    {
        assert_eq!(entry.vfstype, kind, "{shown:?}: the type libmount reads");
    }
    // An option with a backslash is read differently by each reader (glibc
    // undoes four escapes, libmount every one, a `\054` splitting the
    // option): NAILS reads none of them and names each as unread.
    if let Some(option) = entry.options.iter().find(|option| option.contains('\\')) {
        let name = option
            .split_once('=')
            .map_or(option.as_str(), |(name, _)| name);
        assert!(
            unread_fstab_options(entry)
                .iter()
                .any(|unread| unread == name),
            "{shown:?}: {option} is read"
        );
        return;
    }
    // Past the escapes all three undo alike (`\040`, `\011`, `\012`), the
    // readers part: glibc undoes `\134` and `\\` too and keeps the rest,
    // libmount undoes every octal escape, out of a byte's range too. A line
    // with another backslash is left out of the comparison.
    if other_escape(line) {
        return;
    }
    // NAILS keeps these as written in the options: undo them as both do.
    let options: Vec<Vec<u8>> = entry
        .options
        .iter()
        .map(|option| {
            let option = option.replace("\\040", " ").replace("\\011", "\t");
            option.replace("\\012", "\n").into_bytes()
        })
        .collect();
    let nails = (
        entry.spec.as_bytes(),
        entry.file.as_os_str().as_bytes(),
        entry.vfstype.as_bytes(),
        options,
    );
    let words = |opts: &[u8]| -> Vec<Vec<u8>> {
        option_words(opts).into_iter().map(<[u8]>::to_vec).collect()
    };
    let read = by_glibc.unwrap_or_else(|| panic!("{shown:?} is no entry to glibc"));
    let kind = if read.kind.is_empty() {
        b"auto".as_slice()
    } else {
        read.kind.as_slice()
    };
    let opts = if read.opts.is_empty() {
        b"defaults".as_slice()
    } else {
        read.opts.as_slice()
    };
    assert_eq!(
        nails,
        (
            read.fsname.as_slice(),
            read.dir.as_slice(),
            kind,
            words(opts)
        ),
        "{shown:?} read by glibc"
    );
    if let Some(read) = by_libmount {
        let opts = read.options.as_deref().unwrap_or(b"defaults");
        assert_eq!(
            nails,
            (
                read.source.as_slice(),
                read.target.as_slice(),
                read.fstype.as_slice(),
                words(opts)
            ),
            "{shown:?} read by libmount"
        );
    }
}

/// The one entry of the line `shown`, or none for a line that holds none.
fn single<'a>(entries: &'a [FstabEntry], shown: &str) -> Option<&'a FstabEntry> {
    match entries {
        [] => None,
        [entry] => Some(entry),
        _ => panic!("{shown:?} is one line: {entries:?}"),
    }
}

/// Whether `line` holds a backslash that does not start `\040`, `\011` or
/// `\012`: glibc reads `\\` and `\134` as one backslash in every field, where
/// NAILS keeps it as written in an option, and glibc keeps any other escape
/// that NAILS and libmount undo.
fn other_escape(line: &[u8]) -> bool {
    line.iter().enumerate().any(|(at, &byte)| {
        byte == b'\\' && !matches!(line.get(at + 1..at + 4), Some(b"040" | b"011" | b"012"))
    })
}
