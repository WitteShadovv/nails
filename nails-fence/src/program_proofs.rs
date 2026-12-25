// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The device program proved with Kani (`just kani`).

use super::run::run;
use super::*;
use std::fmt;

/// Stands for `format!`: only an error's text is formatted here, no proof
/// reads one, and Kani would follow every digit of it.
fn no_text(_: fmt::Arguments<'_>) -> String {
    String::new()
}

/// Stands for [`imm`] with a number it accepts, which
/// `an_immediate_is_the_number_or_refused` proves it returns unchanged. With
/// any other number [`program`] refuses the policy.
fn accepted(value: u32) -> io::Result<i32> {
    kani::assume(value <= i32::MAX as u32);
    Ok(value as i32)
}

/// Stands for the standard library's search for a byte, whose steps depend
/// on an address's alignment, which Kani leaves open.
fn find_byte(byte: u8, text: &[u8]) -> Option<usize> {
    let mut at = 0;
    while at < text.len() {
        if text[at] == byte {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// The program of `policy`, which must have `N` instructions: an array, so
/// that Kani knows its length.
fn compiled<const N: usize>(policy: &Policy) -> [Insn; N] {
    let Ok(prog) = program(policy) else {
        panic!("a policy of accepted numbers has a program");
    };
    assert!(prog.len() == N);
    std::array::from_fn(|at| prog[at])
}

fn any_device() -> DevNum {
    DevNum { major: kani::any(), minor: kani::any() }
}

/// A number is its own immediate, or refused where the kernel would compare
/// another one.
#[kani::proof]
#[kani::stub(std::fmt::format, no_text)]
fn an_immediate_is_the_number_or_refused() {
    let value: u32 = kani::any();
    match imm(value) {
        Ok(imm) => assert!(i64::from(imm) as u64 == u64::from(value)),
        Err(_) => assert!(value > i32::MAX as u32),
    }
}

/// The kernel's majors: `zram`'s where it is registered, a disk driver's.
fn block_majors(zram: Option<u32>, disk: u32) -> Majors {
    let mut block = vec![(disk, "sd".to_string())];
    block.extend(zram.map(|major| (major, "zram".to_string())));
    Majors { char: Vec::new(), block }
}

/// The block devices a session may open: loop devices (block major 7), zram
/// devices, the session's root and the devices `nails unfence` opened.
fn may_open(zram: Option<u32>, own: &[DevNum], major: u32, minor: u32) -> bool {
    major == 7
        || zram == Some(major)
        || own.iter().any(|dev| major == dev.major && minor == dev.minor)
}

/// The session's rules allow exactly the block devices of [`may_open`], for
/// a root and up to three opened devices (a drive and two partitions), with
/// and without zram, whatever numbers the kernel gave them.
#[kani::proof]
#[kani::stub(core::slice::memchr::memchr, find_byte)]
#[kani::unwind(80)]
fn the_session_s_rules_allow_no_block_device_but_its_own() {
    let own: [DevNum; 4] = std::array::from_fn(|_| any_device());
    let (disk, minor, major) = (kani::any(), kani::any(), kani::any());
    for zram in [None, Some(kani::any())] {
        for count in 1..=own.len() {
            let own = &own[..count];
            let policy = hidden_session(&block_majors(zram, disk), own, &[]);
            let open = policy.verdict(DEV_BLOCK, major, minor) == Verdict::Allow;
            assert!(open == may_open(zram, own, major, minor));
        }
    }
    kani::cover!(!may_open(None, &own, major, minor) && major == disk, "a disk is denied");
}

/// The session's program answers as [`may_open`] says for a session with
/// these devices, and denies everything that is neither a block nor a
/// character device. For any access. `N` is the length of the program. It
/// returns the block major asked, the answer and a disk driver's major.
fn the_program_opens_only<const N: usize>(
    zram: Option<u32>,
    own: &[DevNum],
) -> (u32, Verdict, u32) {
    let disk = kani::any();
    let prog = compiled::<N>(&hidden_session(&block_majors(zram, disk), own, &[]));
    let (major, minor) = (kani::any(), kani::any());
    let access = u32::from(kani::any::<u16>());
    let answer = run(&prog, DEV_BLOCK, access, major, minor);
    assert!((answer == Verdict::Allow) == may_open(zram, own, major, minor));
    let other = u32::from(kani::any::<u16>());
    kani::assume(other != DEV_BLOCK && other != DEV_CHAR);
    assert!(run(&prog, other, access, major, minor) == Verdict::Deny);
    (major, answer, disk)
}

/// [`the_program_opens_only`] at a session's start without zram.
#[kani::proof]
#[kani::stub(std::fmt::format, no_text)]
#[kani::stub(core::slice::memchr::memchr, find_byte)]
#[kani::stub(imm, accepted)]
#[kani::unwind(90)]
fn the_program_opens_only_the_root_at_the_start() {
    let root = any_device();
    let (major, answer, disk) = the_program_opens_only::<33>(None, &[root]);
    kani::cover!(answer == Verdict::Allow && major == root.major && major != 7, "the root opens");
    kani::cover!(answer == Verdict::Deny && major == disk, "a disk is denied");
}

/// [`the_program_opens_only`] with zram and a device `nails unfence` opened.
#[kani::proof]
#[kani::stub(std::fmt::format, no_text)]
#[kani::stub(core::slice::memchr::memchr, find_byte)]
#[kani::stub(imm, accepted)]
#[kani::unwind(90)]
fn the_program_opens_only_the_root_and_the_opened_device() {
    let own = [any_device(), any_device()];
    let (major, answer, disk) = the_program_opens_only::<36>(Some(kani::any()), &own);
    kani::cover!(answer == Verdict::Allow && major == own[1].major, "the opened device opens");
    kani::cover!(answer == Verdict::Deny && major == disk, "a disk is denied");
}

/// The names of the drivers whose character devices a session denies.
const NAMES: [&str; 12] = [
    "sg",
    "bsg",
    "nvme",
    "nvme-generic",
    "tpm",
    "mtd",
    "vfio",
    "vfio-dev",
    "uio",
    "rpmb",
    "firewire",
    "dax",
];

/// The character devices a session denies: SCSI generic (character major
/// 21), MTD (90), every major of a driver of [`NAMES`], the fixed numbers
/// and the TPM devices sysfs lists.
fn denied(named: &[u32], tpm: &[DevNum], major: u32, minor: u32) -> bool {
    major == 21
        || major == 90
        || named.contains(&major)
        || (major == 1 && [1, 4].contains(&minor))
        || (major == 10 && [144, 220, 221, 222, 224, 236].contains(&minor))
        || tpm.iter().any(|dev| major == dev.major && minor == dev.minor)
}

/// The kernel's majors: `named` for the first drivers of `names`, and a
/// terminal's.
fn char_majors(named: &[u32], names: &[&str], tty: u32) -> Majors {
    let mut char = vec![(tty, "tty".to_string())];
    char.extend(named.iter().zip(names).map(|(major, name)| (*major, (*name).to_string())));
    Majors { char, block: Vec::new() }
}

/// The session's rules deny exactly the character devices of [`denied`],
/// with every driver of [`NAMES`] registered and two TPM devices, whatever
/// numbers the kernel gave them.
#[kani::proof]
#[kani::stub(core::slice::memchr::memchr, find_byte)]
#[kani::unwind(80)]
fn the_session_s_rules_deny_every_character_device_of_the_table() {
    let named: [u32; NAMES.len()] = kani::any();
    let tpm = [any_device(), any_device()];
    let (tty, major, minor) = (kani::any(), kani::any(), kani::any());
    let policy = hidden_session(&char_majors(&named, &NAMES, tty), &[], &tpm);
    let deny = policy.verdict(DEV_CHAR, major, minor) == Verdict::Deny;
    assert!(deny == denied(&named, &tpm, major, minor));
    kani::cover!(!deny && major == tty, "a terminal opens");
}

/// The session's program denies exactly the character devices of
/// [`denied`], for three registered drivers and two TPM devices. For any
/// access.
#[kani::proof]
#[kani::stub(std::fmt::format, no_text)]
#[kani::stub(core::slice::memchr::memchr, find_byte)]
#[kani::stub(imm, accepted)]
#[kani::unwind(90)]
fn the_program_denies_every_character_device_of_the_table() {
    let named: [u32; 3] = kani::any();
    let names = ["bsg", "nvme", "tpm"];
    let (tty, tpm) = (kani::any(), [any_device(), any_device()]);
    let prog = compiled::<38>(&hidden_session(&char_majors(&named, &names, tty), &[], &tpm));
    let (major, minor) = (kani::any(), kani::any());
    let access = u32::from(kani::any::<u16>());
    let answer = run(&prog, DEV_CHAR, access, major, minor);
    assert!((answer == Verdict::Deny) == denied(&named, &tpm, major, minor));
    kani::cover!(answer == Verdict::Allow && major == tty, "a terminal opens");
    kani::cover!(answer == Verdict::Deny && major == named[1], "an NVMe controller is denied");
}
