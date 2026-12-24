// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut out = ((value.len() + 4) as u16).to_ne_bytes().to_vec();
    out.extend(kind.to_ne_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

/// An answer of type `kind` about the card 2, with `body` after its headers.
fn answer(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = request(2);
    out[4..6].copy_from_slice(&kind.to_ne_bytes());
    out.extend(body);
    let len = out.len() as u32;
    out[..4].copy_from_slice(&len.to_ne_bytes());
    out
}

#[test]
fn both_addresses_are_read_and_a_missing_permanent_one_is_none() {
    let now = [2, 0x5a, 0x17, 0xc4, 9, 0x3e];
    let own = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
    let mut body = attribute(3, b"eth0\0");
    body.extend(attribute(IFLA_ADDRESS, &now));
    let without = parse(&answer(RTM_NEWLINK, &body), 2).unwrap();
    assert_eq!(
        without,
        Addresses {
            current: now.to_vec(),
            permanent: None
        }
    );
    body.extend(attribute(IFLA_PERM_ADDRESS | 0x8000, &own));
    let with = parse(&answer(RTM_NEWLINK, &body), 2).unwrap();
    assert_eq!(
        with,
        Addresses {
            current: now.to_vec(),
            permanent: Some(own.to_vec())
        }
    );
}

#[test]
fn an_answer_that_does_not_read_is_an_error() {
    let good = answer(RTM_NEWLINK, &attribute(IFLA_ADDRESS, &[1; 6]));
    assert!(parse(&good, 2).is_ok());
    assert!(parse(&good, 3).is_err(), "another card");
    for len in 0..good.len() {
        assert!(parse(&good[..len], 2).is_err(), "{len} bytes");
    }
    // An attribute shorter than its own header, which would never end.
    assert!(parse(&answer(RTM_NEWLINK, &[0, 0, 1, 0]), 2).is_err());
    let mut other = good.clone();
    other[8] = 9;
    assert!(parse(&other, 2).is_err(), "another request's");
    let mut refused = answer(NLMSG_ERROR, &[]);
    refused[16..20].copy_from_slice(&(-19_i32).to_ne_bytes());
    assert_eq!(parse(&refused, 2).unwrap_err().raw_os_error(), Some(19));
}

/// The kernel's own answers: the loopback card's address, and no such card.
#[test]
fn the_kernel_answers() {
    let index = std::fs::read_to_string("/sys/class/net/lo/ifindex").unwrap();
    let lo = read(index.trim().parse().unwrap()).unwrap();
    assert_eq!(lo.current, [0; 6]);
    assert_eq!(lo.permanent, None);
    assert_eq!(
        read(i32::MAX.unsigned_abs()).unwrap_err().raw_os_error(),
        Some(19)
    );
}
