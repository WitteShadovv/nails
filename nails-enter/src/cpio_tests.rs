// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_newc::{Read, unpack};
use proptest::prelude::*;

fn archive(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    write(&mut out, entries).expect("an archive");
    out
}

#[test]
fn an_archive_reads_back_as_written() {
    let bytes = archive(&[
        Entry::Dir("lib"),
        Entry::Dir("lib/modules"),
        Entry::File("init", 0o755, b"\x7fELF..."),
        Entry::File("lib/modules/ext4.ko.xz", 0o644, b"xz"),
        Entry::File("empty", 0o600, b""),
    ]);
    let read = unpack(&bytes).expect("a newc archive");
    let want: Vec<Read> = vec![
        ("lib".into(), 0o040_755, vec![]),
        ("lib/modules".into(), 0o040_755, vec![]),
        ("init".into(), 0o100_755, b"\x7fELF...".to_vec()),
        ("lib/modules/ext4.ko.xz".into(), 0o100_644, b"xz".to_vec()),
        ("empty".into(), 0o100_600, vec![]),
    ];
    assert_eq!(read, want);
}

#[test]
fn the_header_is_the_kernels() {
    let bytes = archive(&[Entry::File("a", 0o644, b"x")]);
    let head = std::str::from_utf8(&bytes[..110]).expect("ASCII");
    assert_eq!(
        head,
        "07070100000001000081a4000000000000000000000001000000000000000100000000\
         00000000000000000000000000000002\
         00000000"
    );
    // 110 + "a\0" is 112, a multiple of four: the data follows at once,
    // then three bytes pad it, and the trailer starts at 116.
    assert_eq!(&bytes[110..116], b"a\0x\0\0\0");
    assert_eq!(&bytes[116..122], b"070701");
    assert_eq!(bytes.len() % 4, 0);
}

#[test]
fn two_archives_in_a_row_stay_aligned() {
    let mut bytes = archive(&[Entry::File("init", 0o755, b"12345")]);
    let first = bytes.len();
    write(&mut bytes, &[Entry::File("nails.conf", 0o600, b"conf")]).expect("a second archive");
    assert_eq!(first % 4, 0);
    assert!(unpack(&bytes[..first]).is_some());
    assert!(unpack(&bytes[first..]).is_some());
}

#[test]
fn a_name_the_kernel_would_read_otherwise_is_refused() {
    for name in ["", "/init", "a\0b", TRAILER] {
        let mut out = Vec::new();
        assert!(write(&mut out, &[Entry::File(name, 0o644, b"")]).is_err(), "{name:?}");
    }
}

#[test]
fn only_permission_bits_of_a_files_mode_are_kept() {
    let read = unpack(&archive(&[Entry::File("a", 0o170_777, b"")])).expect("an archive");
    assert_eq!(read[0].1, 0o100_777);
}

proptest! {
    #[test]
    fn every_archive_reads_back(
        files in proptest::collection::vec(("[a-z]{1,12}(/[a-z0-9._-]{1,9}){0,3}", 0u32..0o1000, proptest::collection::vec(any::<u8>(), 0..70)), 0..8)
    ) {
        let entries: Vec<Entry<'_>> =
            files.iter().map(|(name, mode, data)| Entry::File(name, *mode, data)).collect();
        let read = unpack(&archive(&entries)).expect("a newc archive");
        let want: Vec<Read> =
            files.iter().map(|(name, mode, data)| (name.clone(), 0o100_000 | mode, data.clone())).collect();
        prop_assert_eq!(read, want);
    }
}
