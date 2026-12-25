// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// The families whose kernels the fixtures were captured from.
pub(crate) const FAMILIES: &[&str] =
    &["debian-13", "ubuntu-26.04", "fedora-45", "arch", "nixos-6.12", "nixos-7.2"];

/// A fixture of `tests/fixtures/<family>/`.
pub(crate) fn fixture(family: &str, name: &str) -> String {
    let path = format!("{}/tests/fixtures/{family}/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn every_captured_file_parses_with_the_majors_every_kernel_has() {
    for family in FAMILIES {
        for name in ["proc-devices-boot", "proc-devices-providers"] {
            let majors = parse(&fixture(family, name)).unwrap_or_else(|e| panic!("{family}: {e}"));
            assert_eq!(majors.char_named("mem"), vec![1], "{family}");
            assert_eq!(majors.char_named("misc"), vec![10], "{family}");
            assert_eq!(majors.block_named("blkext"), vec![259], "{family}");
            assert_eq!(majors.char_named("blkext"), Vec::<u32>::new(), "{family}");
            // Every line of the file is one entry.
            let lines = fixture(family, name).lines().count();
            assert_eq!(majors.char.len() + majors.block.len() + 3, lines, "{family}");
        }
    }
}

#[test]
fn the_providers_register_their_names() {
    let majors = parse(&fixture("debian-13", "proc-devices-providers")).unwrap();
    for (name, major) in [
        ("sg", 21),
        ("mtd", 90),
        ("rpmb", 240),
        ("uio", 241),
        ("vfio", 242),
        ("nvme-generic", 243),
        ("nvme", 244),
        ("bsg", 246),
        ("tpm", 253),
    ] {
        assert_eq!(majors.char_named(name), vec![major], "{name}");
    }
    assert_eq!(majors.block_named("mmc"), vec![179]);
    // Debian 13's kernel has no vfio device files.
    assert!(majors.char_named("vfio-dev").is_empty());
    let nixos = parse(&fixture("nixos-7.2", "proc-devices-providers")).unwrap();
    assert_eq!(nixos.char_named("vfio-dev"), vec![240]);
    // A name with a slash, and a major above 255.
    assert!(nixos.char.contains(&(4, "/dev/vc/0".to_string())));
    assert!(nixos.char.iter().any(|(major, _)| *major > 255));
}

#[test]
fn empty_sections_parse() {
    assert_eq!(parse("Character devices:\n\nBlock devices:\n").unwrap(), Majors::default());
    let only_block = parse("Character devices:\n\nBlock devices:\n  7 loop\n").unwrap();
    assert_eq!(only_block.block, vec![(7, "loop".to_string())]);
    assert!(only_block.char.is_empty());
}

#[test]
fn a_missing_section_or_a_bad_line_is_refused() {
    let good = fixture("arch", "proc-devices-boot");
    for bad in [
        String::new(),
        good.replacen("Character devices:", "Char devices:", 1),
        good.replacen("Block devices:", "Disk devices:", 1),
        good.replacen("\n\nBlock devices:", "\nBlock devices:", 1),
        good.split("\n\n").next().unwrap().to_string(),
        good.replacen("  1 mem", "  1", 1),
        good.replacen("  1 mem", "  1 ", 1),
        good.replacen("  1 mem", "one mem", 1),
        good.replacen("  1 mem", "  1 m em", 1),
        good.replacen("  1 mem", "4294967296 mem", 1),
        good.replacen("  1 mem", "-1 mem", 1),
        good.replacen("  8 sd", "", 1),
        format!("{good}Block devices:\n"),
    ] {
        assert!(parse(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_running_kernel_s_devices_read_with_mem_at_one() {
    let text = std::fs::read_to_string("/proc/devices").unwrap();
    assert_eq!(parse(&text).unwrap().char_named("mem"), vec![1]);
}
