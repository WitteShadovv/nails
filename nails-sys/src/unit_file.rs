// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether a name is a plain unit file name with a known unit suffix, so a
//! name read from a plan or from systemd can never reach outside the unit
//! directory it is written to or read from.

/// The unit suffixes a runtime unit or mask may have. The fstab policy masks
/// an automount with its mount.
const UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".target",
    ".socket",
    ".timer",
    ".path",
    ".mount",
    ".automount",
    ".swap",
    ".scope",
];

/// Whether `name` is a plain unit file name with a known suffix.
pub fn valid_unit_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\0')
        && UNIT_SUFFIXES
            .iter()
            .any(|s| name.len() > s.len() && name.ends_with(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_names_are_plain_file_names_with_a_unit_suffix() {
        assert!(valid_unit_name("overlay-runtime-monitor.service"));
        assert!(valid_unit_name("dev-disk-by\\x2duuid-1234.swap"));
        assert!(valid_unit_name("boot-efi.mount"));
        for bad in [
            "",
            ".service",
            "../etc.service",
            "a/b.service",
            "noext",
            ".hidden.service",
            "x.conf",
        ] {
            assert!(!valid_unit_name(bad), "{bad:?}");
        }
    }
}
