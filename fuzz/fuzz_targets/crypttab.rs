// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A decoy's `/etc/crypttab`, which `verify`'s examiner reads to tell which
//! encrypted volumes the decoy opens at boot.
//!
//! The input is the file. The target checks that:
//!
//! - `parse_crypttab` reads the same entries as `parse_crypttab_lines`, and
//!   each entry's line has its name as its first field and holds its source;
//! - a name and a source are never empty and hold no white space, and a key
//!   is never `none` or `-`, which mean no key;
//! - every device NAILS resolves is the node systemd-cryptsetup-generator
//!   opens (the model in `nails_fuzz::systemd`);
//! - an entry written back as one crypttab line reads as the same entry.

#![no_main]

use libfuzzer_sys::fuzz_target;
use nails_base::crypttab::{CrypttabEntry, parse_crypttab, parse_crypttab_lines};
use nails_fuzz::systemd::fstab_node_to_udev_node;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let entries = parse_crypttab(&text);
    let lines = parse_crypttab_lines(&text);
    assert_eq!(
        entries,
        lines
            .iter()
            .map(|(entry, _)| entry.clone())
            .collect::<Vec<_>>()
    );
    for (entry, line) in &lines {
        assert_eq!(line.split_whitespace().next(), Some(entry.name.as_str()));
        assert!(line.contains(entry.source.as_str()), "{line:?}");
        for field in [&entry.name, &entry.source] {
            assert!(
                !field.is_empty() && !field.contains(char::is_whitespace),
                "{line:?}"
            );
        }
        assert!(
            !matches!(entry.key.as_deref(), Some("none" | "-")),
            "{line:?}"
        );
        if let Some(device) = entry.device()
            && !entry.source.contains('\0')
        {
            assert_eq!(
                device,
                Path::new(&fstab_node_to_udev_node(&entry.source)),
                "the device of {:?}",
                entry.source
            );
        }
        // A name that starts with `#` reads as a comment at the start of a
        // line, so only the others are written back.
        if !entry.name.starts_with('#') {
            assert_eq!(parse_crypttab(&written(entry)), [entry.clone()]);
        }
    }
});

/// `entry` as one crypttab line: its fields split by single spaces, `none`
/// for no key where options follow, the options joined by commas.
fn written(entry: &CrypttabEntry) -> String {
    let mut line = format!("{} {}", entry.name, entry.source);
    if entry.key.is_some() || !entry.options.is_empty() {
        line.push(' ');
        line.push_str(entry.key.as_deref().unwrap_or("none"));
    }
    if !entry.options.is_empty() {
        line.push(' ');
        line.push_str(&entry.options.join(","));
    }
    line
}
