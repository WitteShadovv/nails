// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::sys::DmIoctl;
use std::cell::RefCell;

/// A `DM_TABLE_STATUS` reply as the kernel writes it: the `struct dm_ioctl`,
/// then each `struct dm_target_spec` with its parameters, `next` counted
/// from the first.
pub(crate) fn reply(targets: &[(&str, &str)]) -> Box<DmBuf> {
    let mut data = Vec::new();
    for (kind, params) in targets {
        let mut spec = vec![0u8; SPEC];
        spec[24..24 + kind.len()].copy_from_slice(kind.as_bytes());
        let mut body = params.as_bytes().to_vec();
        body.push(0);
        while !(spec.len() + body.len()).is_multiple_of(8) {
            body.push(0);
        }
        let next = data.len() + spec.len() + body.len();
        spec[20..24].copy_from_slice(&(next as u32).to_ne_bytes());
        data.extend(spec);
        data.extend(body);
    }
    let mut buf = DmBuf::new();
    buf.header.data_size = (DM_HEADER + data.len()) as u32;
    buf.header.target_count = targets.len() as u32;
    buf.data[..data.len()].copy_from_slice(&data);
    buf
}

/// A control node that records each request's header and answers with a
/// reply.
pub(crate) struct Fake {
    pub requests: RefCell<Vec<(u8, DmIoctl)>>,
    pub reply: Box<DmBuf>,
}

impl Fake {
    pub(crate) fn new(reply: Box<DmBuf>) -> Self {
        Self {
            requests: RefCell::new(Vec::new()),
            reply,
        }
    }
}

impl Control for Fake {
    fn ioctl(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        self.requests.borrow_mut().push((nr, buf.header));
        buf.header = self.reply.header;
        buf.data = self.reply.data;
        Ok(())
    }
}

#[test]
fn a_table_reply_gives_its_target_types_in_order() {
    let three = reply(&[
        ("linear", "8:2 2048"),
        (
            "raid",
            "raid1 3 0 region_size 4096 2 254:1 254:2 254:3 254:4",
        ),
        ("crypt", "aes-xts-plain64 :64:logon:cryptsetup:x 0 8:3 4096"),
    ]);
    assert_eq!(
        parse_types(&three).unwrap(),
        vec!["linear".to_string(), "raid".into(), "crypt".into()]
    );
    assert_eq!(parse_types(&reply(&[])).unwrap(), Vec::<String>::new());
    // A 16-byte name fills its field with no NUL.
    assert_eq!(
        parse_types(&reply(&[("abcdefghijklmnop", "")])).unwrap(),
        vec!["abcdefghijklmnop".to_string()]
    );
}

#[test]
fn a_reply_shorter_than_it_says_is_refused() {
    let mut short = reply(&[("linear", "8:2 0")]);
    short.header.data_size = (DM_HEADER + 30) as u32;
    assert!(parse_types(&short).is_err(), "a target cut short");
    short.header.data_size = (DM_HEADER - 1) as u32;
    assert!(parse_types(&short).is_err(), "shorter than its header");
    let mut lying = reply(&[("linear", "8:2 0")]);
    lying.header.target_count = 2;
    assert!(
        parse_types(&lying).is_err(),
        "more targets than the data holds"
    );
    lying.header.target_count = 1;
    lying.header.data_size = u32::MAX;
    assert!(parse_types(&lying).is_err(), "a size beyond the buffer");
    lying.header.data_size = DM_HEADER as u32 + 48;
    lying.header.data_start = DM_HEADER as u32 + 64;
    assert!(parse_types(&lying).is_err(), "data starting past its end");
}

#[test]
fn a_reply_that_did_not_fit_or_does_not_lead_on_is_refused() {
    let mut full = reply(&[("linear", "8:2 0")]);
    full.header.flags |= BUFFER_FULL_FLAG;
    assert!(parse_types(&full).is_err());
    let mut stuck = reply(&[("linear", "8:2 0"), ("linear", "8:3 0")]);
    stuck.data[20..24].copy_from_slice(&0u32.to_ne_bytes());
    assert!(parse_types(&stuck).is_err());
    let mut not_text = reply(&[("linear", "8:2 0")]);
    not_text.data[24] = 0xff;
    assert!(parse_types(&not_text).is_err());
}

#[test]
fn the_table_request_asks_for_the_table_of_one_device() {
    let fake = Fake::new(reply(&[("crypt", "aes-xts-plain64 0 8:3 4096")]));
    let types = table_types(
        &fake,
        DevNum {
            major: 254,
            minor: 3,
        },
    )
    .unwrap();
    assert_eq!(types, vec!["crypt".to_string()]);
    let requests = fake.requests.borrow();
    let (nr, header) = &requests[0];
    assert_eq!(*nr, TABLE_STATUS);
    assert_eq!(header.flags, STATUS_TABLE_FLAG);
    assert_eq!(header.dev, 0xfe03);
    assert_eq!(header.data_start as usize, DM_HEADER);
    assert_eq!(header.version, [4, 0, 0]);
}

#[test]
fn a_device_number_dm_cannot_encode_is_refused_before_any_request() {
    let fake = Fake::new(reply(&[]));
    assert!(
        table_types(
            &fake,
            DevNum {
                major: 5000,
                minor: 0
            }
        )
        .is_err()
    );
    assert!(fake.requests.borrow().is_empty());
}
