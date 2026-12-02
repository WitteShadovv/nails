// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::sys::{DM_DATA, DmIoctl};
use std::cell::RefCell;

/// A reply captured from Linux 6.12 (`tests/fixtures/dm/<name>.hex`): the
/// devices `fence-linear` (254:0, `0 8192 linear 7:0 2048`), `fence-crypt`
/// (254:1, `aes-xts-plain64` with a test key over it, `sector_size:4096`)
/// and `fence-two` (254:2, two linear targets).
pub(crate) fn captured(name: &str) -> Box<DmBuf> {
    let path = format!("{}/tests/fixtures/dm/{name}.hex", env!("CARGO_MANIFEST_DIR"));
    let hex = std::fs::read_to_string(path).unwrap();
    let bytes: Vec<u8> = (0..hex.trim().len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect();
    let u32_at = |at: usize| u32::from_ne_bytes(bytes[at..at + 4].try_into().unwrap());
    let mut buf = DmBuf::new();
    buf.header.version = [u32_at(0), u32_at(4), u32_at(8)];
    buf.header.data_size = u32_at(12);
    buf.header.data_start = u32_at(16);
    buf.header.target_count = u32_at(20);
    buf.header.flags = u32_at(28);
    buf.header.dev = u64::from_ne_bytes(bytes[40..48].try_into().unwrap());
    buf.header.name.copy_from_slice(&bytes[48..176]);
    buf.data[..bytes.len() - DM_HEADER].copy_from_slice(&bytes[DM_HEADER..]);
    buf
}

/// A control node that records each request and answers with a reply.
pub(crate) struct Fake {
    pub requests: RefCell<Vec<(u8, DmIoctl, Vec<u8>)>>,
    pub reply: Option<Box<DmBuf>>,
}

impl Fake {
    pub(crate) fn new(reply: Option<Box<DmBuf>>) -> Self {
        Self { requests: RefCell::new(Vec::new()), reply }
    }
}

impl Control for Fake {
    fn ioctl(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        let data = buf.data.to_vec();
        self.requests.borrow_mut().push((nr, buf.header, data));
        if let Some(reply) = &self.reply {
            buf.header = reply.header;
            buf.data = reply.data;
        }
        Ok(())
    }
}

fn target(start: u64, len: u64, kind: &str, params: &str) -> DmTarget {
    DmTarget { start, len, kind: kind.to_string(), params: Secret::new(params.as_bytes().to_vec()) }
}

fn dev(major: u32, minor: u32) -> DevNum {
    DevNum { major, minor }
}

#[test]
fn captured_tables_read_with_their_keys() {
    let crypt = parse_table(&captured("table-crypt")).unwrap();
    assert_eq!(crypt.len(), 1);
    assert_eq!((crypt[0].start, crypt[0].len), (0, 4096));
    assert_eq!(crypt[0].kind, "crypt");
    let key: String = (0u8..64).map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        crypt[0].params.expose(),
        format!("aes-xts-plain64 {key} 0 254:0 0 1 sector_size:4096").as_bytes()
    );
    let linear = parse_table(&captured("table-linear")).unwrap();
    assert_eq!(linear[0].params.expose(), b"7:0 2048");
    let two = parse_table(&captured("table-two")).unwrap();
    let spans: Vec<(u64, u64, &[u8])> =
        two.iter().map(|t| (t.start, t.len, t.params.expose())).collect();
    assert_eq!(spans, vec![(0, 1024, &b"7:0 16384"[..]), (1024, 1024, &b"7:0 32768"[..])]);
}

#[test]
fn captured_replies_that_did_not_fit_are_refused() {
    // The kernel sets DM_BUFFER_FULL_FLAG and a data_size below the header.
    for name in ["table-crypt-full", "list-devices-full"] {
        let buf = captured(name);
        assert_ne!(buf.header.flags & BUFFER_FULL_FLAG, 0, "{name}");
        assert!(parse_table(&buf).is_err(), "{name}");
        assert!(parse_list(&buf).is_err(), "{name}");
        let mut unflagged = captured(name);
        unflagged.header.flags &= !BUFFER_FULL_FLAG;
        assert!(parse_table(&unflagged).is_err(), "{name}: shorter than its header");
        assert!(parse_list(&unflagged).is_err(), "{name}: shorter than its header");
    }
}

#[test]
fn a_captured_device_list_reads_each_device_once() {
    let devices = parse_list(&captured("list-devices")).unwrap();
    assert_eq!(
        devices,
        vec![
            (dev(254, 1), "fence-crypt".to_string()),
            (dev(254, 0), "fence-linear".to_string()),
            (dev(254, 2), "fence-two".to_string()),
        ]
    );
    let mut none = DmBuf::new();
    none.header.data_size = (DM_HEADER + 16) as u32;
    assert_eq!(parse_list(&none).unwrap(), Vec::new());
    // With no device at all the kernel's data_size covers the header alone
    // (list_devices in drivers/md/dm-ioctl.c), as a runner's 7.0 shows.
    none.header.data_size = DM_HEADER as u32;
    assert_eq!(parse_list(&none).unwrap(), Vec::new());
}

#[test]
fn replies_shorter_than_they_say_or_that_do_not_lead_on_are_refused() {
    let mut cut = captured("table-two");
    cut.header.data_size = (DM_HEADER + 60) as u32;
    assert!(parse_table(&cut).is_err(), "a second target cut short");
    let mut lying = captured("table-linear");
    lying.header.target_count = 2;
    assert!(parse_table(&lying).is_err(), "more targets than the data holds");
    lying.header.target_count = 1;
    lying.header.data_size = u32::MAX;
    assert!(parse_table(&lying).is_err(), "a size beyond the buffer");
    lying.header.data_size = DM_HEADER as u32 + 48;
    lying.header.data_start = DM_HEADER as u32 + 64;
    assert!(parse_table(&lying).is_err(), "data starting past its end");
    let mut stuck = captured("table-two");
    stuck.data[20..24].copy_from_slice(&0u32.to_ne_bytes());
    assert!(parse_table(&stuck).is_err(), "a target pointing back");
    let mut unended = captured("table-linear");
    let end = unended.header.data_size as usize - DM_HEADER;
    unended.data[SPEC..end].fill(b'x');
    assert!(parse_table(&unended).is_err(), "parameters with no NUL");
    let mut not_text = captured("table-linear");
    not_text.data[24] = 0xff;
    assert!(parse_table(&not_text).is_err(), "a type that is not UTF-8");
    let mut list = captured("list-devices");
    list.data[8..12].copy_from_slice(&0x4000u32.to_ne_bytes());
    assert!(parse_list(&list).is_err(), "a record past the data");
}

#[test]
fn a_full_sixteen_byte_type_name_has_no_nul() {
    let mut buf = captured("table-linear");
    buf.data[24..40].copy_from_slice(b"abcdefghijklmnop");
    assert_eq!(parse_table(&buf).unwrap()[0].kind, "abcdefghijklmnop");
}

#[test]
fn a_load_lays_out_its_targets_as_the_kernel_reads_them() {
    let fake = Fake::new(None);
    let targets = [
        target(0, 4096, "crypt", "aes-xts-plain64 00ff 0 254:0 0"),
        target(4096, 8, "linear", "7:0 0"),
    ];
    load(&fake, "nails-root", &targets, true).unwrap();
    let requests = fake.requests.borrow();
    let (nr, header, data) = &requests[0];
    assert_eq!(*nr, TABLE_LOAD);
    assert_eq!(header.flags, SECURE_DATA_FLAG | READONLY_FLAG);
    assert_eq!(header.target_count, 2);
    assert_eq!(&header.name[..11], b"nails-root\0");
    // The first spec, its parameters NUL-terminated and padded to 8 bytes.
    assert_eq!(&data[0..8], &0u64.to_ne_bytes());
    assert_eq!(&data[8..16], &4096u64.to_ne_bytes());
    assert_eq!(&data[20..24], &72u32.to_ne_bytes());
    assert_eq!(&data[24..30], b"crypt\0");
    assert_eq!(&data[40..72], b"aes-xts-plain64 00ff 0 254:0 0\0\0");
    // The second, its `next` counted from itself.
    assert_eq!(&data[72..80], &4096u64.to_ne_bytes());
    assert_eq!(&data[92..96], &48u32.to_ne_bytes());
    assert_eq!(&data[96..103], b"linear\0");
    assert_eq!(&data[112..118], b"7:0 0\0");
    drop(requests);
    load(&fake, "d0", &targets[1..], false).unwrap();
    assert_eq!(fake.requests.borrow()[1].1.flags, SECURE_DATA_FLAG);
}

#[test]
fn a_load_that_cannot_be_written_is_refused_before_any_request() {
    let fake = Fake::new(None);
    for bad in [
        target(0, 8, "", "x"),
        target(0, 8, "sixteen-letters!", "x"),
        target(0, 8, "lin\0ear", "x"),
        target(0, 8, "linear", "7:0\0 0"),
        target(0, 8, "linear", &"x".repeat(DM_DATA)),
    ] {
        assert!(load(&fake, "d0", &[bad], false).is_err());
    }
    let many: Vec<DmTarget> = (0..400).map(|i| target(i, 1, "linear", "7:0 0")).collect();
    assert!(load(&fake, "d0", &many, false).is_err());
    assert!(fake.requests.borrow().is_empty());
}

#[test]
fn names_the_kernel_would_refuse_are_refused_here() {
    let fake = Fake::new(None);
    for bad in ["", "a/b", "nul\0", &"n".repeat(128)] {
        assert!(create(&fake, bad).is_err(), "{bad:?}");
        assert!(resume(&fake, bad).is_err(), "{bad:?}");
        assert!(remove(&fake, bad).is_err(), "{bad:?}");
    }
    assert!(fake.requests.borrow().is_empty());
    assert!(create(&fake, &"n".repeat(127)).is_ok());
}

#[test]
fn create_resume_and_remove_name_their_device() {
    let mut reply = DmBuf::new();
    reply.header.dev = 0xfe03;
    let fake = Fake::new(Some(reply));
    assert_eq!(create(&fake, "d0").unwrap(), dev(254, 3));
    resume(&fake, "d0").unwrap();
    remove(&fake, "d0").unwrap();
    let requests = fake.requests.borrow();
    let sent: Vec<(u8, &[u8], u32)> =
        requests.iter().map(|(nr, header, _)| (*nr, &header.name[..3], header.flags)).collect();
    assert_eq!(
        sent,
        vec![
            (DEV_CREATE, &b"d0\0"[..], 0),
            (DEV_SUSPEND, &b"d0\0"[..], 0),
            (DEV_REMOVE, &b"d0\0"[..], 0),
        ]
    );
}

#[test]
fn a_table_read_asks_for_the_table_of_one_device_and_its_keys_wiped() {
    let fake = Fake::new(Some(captured("table-crypt")));
    let targets = table(&fake, dev(254, 1)).unwrap();
    assert_eq!(targets[0].kind, "crypt");
    let requests = fake.requests.borrow();
    let (nr, header, _) = &requests[0];
    assert_eq!(*nr, TABLE_STATUS);
    assert_eq!(header.flags, STATUS_TABLE_FLAG | SECURE_DATA_FLAG);
    assert_eq!(header.dev, 0xfe01);
    assert_eq!(header.data_start as usize, DM_HEADER);
    assert_eq!(header.version, [4, 0, 0]);
    let lister = Fake::new(Some(captured("list-devices")));
    assert_eq!(list(&lister).unwrap().len(), 3);
    assert_eq!(lister.requests.borrow()[0].0, LIST_DEVICES);
}

#[test]
fn a_device_number_dm_cannot_encode_is_refused_before_any_request() {
    let fake = Fake::new(None);
    assert!(table(&fake, dev(5000, 0)).is_err());
    assert!(fake.requests.borrow().is_empty());
}

#[test]
fn the_commands_and_flags_are_the_kernel_s() {
    let commands = (LIST_DEVICES, DEV_CREATE, DEV_REMOVE, DEV_SUSPEND, TABLE_LOAD, TABLE_STATUS);
    assert_eq!(commands, (2, 3, 4, 6, 9, 12));
    let flags = (READONLY_FLAG, STATUS_TABLE_FLAG, BUFFER_FULL_FLAG, SECURE_DATA_FLAG);
    assert_eq!(flags, (0x1, 0x10, 0x100, 0x8000));
}

#[test]
fn a_parameter_line_of_a_multiple_of_eight_bytes_keeps_room_for_its_nul() {
    let fake = Fake::new(None);
    load(
        &fake,
        "d0",
        &[target(0, 8, "linear", "7:0 2048"), target(8, 8, "linear", "7:0 0")],
        false,
    )
    .unwrap();
    let requests = fake.requests.borrow();
    let data = &requests[0].2;
    assert_eq!(&data[20..24], &56u32.to_ne_bytes());
    assert_eq!(&data[40..56], b"7:0 2048\0\0\0\0\0\0\0\0");
    assert_eq!(&data[56..64], &8u64.to_ne_bytes(), "the second spec starts at 56");
}
