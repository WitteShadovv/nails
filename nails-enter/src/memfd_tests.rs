// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;

#[test]
fn a_copy_holds_the_bytes_and_takes_no_change() {
    let bytes: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let mut copy = copy(&mut bytes.as_slice()).expect("a copy");
    let mut back = Vec::new();
    copy.seek(SeekFrom::Start(0)).expect("seek");
    copy.read_to_end(&mut back).expect("read");
    assert_eq!(back, bytes);
    let write = copy.write_at(b"x", 0).expect_err("sealed against writes");
    assert_eq!(write.raw_os_error(), Some(libc::EPERM));
    let grow = copy.set_len(1 << 20).expect_err("sealed against growth");
    assert_eq!(grow.raw_os_error(), Some(libc::EPERM));
    assert_eq!(copy.metadata().expect("metadata").len(), 200_000);
}

#[test]
fn an_unsealed_file_takes_writes_until_it_is_sealed() {
    let mut file = create().expect("a memory file");
    file.write_all(b"first").expect("write");
    seal(&file).expect("seal");
    assert!(file.write_all(b"more").is_err());
}

#[test]
fn only_a_memory_file_counts_as_one() {
    assert!(is_memfd(Path::new("/memfd:copy (deleted)")));
    assert!(!is_memfd(Path::new("/mnt/usr/local/sbin/nails-kexec")));
    assert!(!is_memfd(Path::new("memfd:copy")));
    assert!(!is_memfd(Path::new("/tmp/memfd:copy")));
}

#[test]
fn the_test_process_does_not_run_from_a_memory_file() {
    assert!(!running_from_memfd().expect("read /proc/self/exe"));
}

/// A reader that hands out one byte per call, as a pipe may.
struct Trickle<'a>(&'a [u8]);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match (self.0.split_first(), buf.first_mut()) {
            (Some((byte, rest)), Some(slot)) => {
                *slot = *byte;
                self.0 = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

#[test]
fn bytes_compare_whatever_the_reads_return() {
    let long: Vec<u8> = (0..70_000u32).map(|n| (n % 7) as u8).collect();
    assert!(same_bytes(&mut Trickle(&long), &mut long.as_slice()).expect("compare"));
    let mut other = long.clone();
    if let Some(last) = other.last_mut() {
        *last ^= 1;
    }
    assert!(!same_bytes(&mut Trickle(&long), &mut other.as_slice()).expect("compare"));
    assert!(!same_bytes(&mut &long[..69_999], &mut long.as_slice()).expect("compare"));
    assert!(!same_bytes(&mut long.as_slice(), &mut &long[..69_999]).expect("compare"));
    assert!(same_bytes(&mut &b""[..], &mut &b""[..]).expect("compare"));
}

#[test]
fn the_origin_is_believed_only_with_the_programs_own_bytes() {
    let dir = tempfile::tempdir().expect("a directory");
    let (exe, same, other) =
        (dir.path().join("exe"), dir.path().join("same"), dir.path().join("other"));
    std::fs::write(&exe, b"program").expect("write");
    std::fs::write(&same, b"program").expect("write");
    std::fs::write(&other, b"programs").expect("write");
    assert_eq!(origin(&same, &exe).expect("the same bytes"), same);
    assert!(origin(&other, &exe).is_err());
    assert!(origin(Path::new("same"), &exe).is_err());
    assert!(origin(&dir.path().join("missing"), &exe).is_err());
}
