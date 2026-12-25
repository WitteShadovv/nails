// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// An answer of type `kind` with the words `body` after its header.
fn answer(kind: u16, body: &[u32]) -> Vec<u8> {
    let mut out = request();
    out[4..6].copy_from_slice(&kind.to_ne_bytes());
    out.extend(body.iter().flat_map(|word| word.to_ne_bytes()));
    let len = out.len() as u32;
    out[..4].copy_from_slice(&len.to_ne_bytes());
    out
}

#[test]
fn the_daemons_pid_is_the_fourth_word_of_the_status() {
    let status = |pid| answer(AUDIT_GET, &[1, 2, 3, pid, 5, 6, 7, 8, 9, 10]);
    assert_eq!(parse(&status(612)).unwrap(), 612);
    assert_eq!(parse(&status(0)).unwrap(), 0);
}

#[test]
fn a_refusal_of_the_kernel_is_an_error() {
    const EPERM: i32 = 1;
    let refused = answer(NLMSG_ERROR, &[(-EPERM).cast_unsigned(), 0]);
    assert_eq!(parse(&refused).unwrap_err().raw_os_error(), Some(EPERM));
}

#[test]
fn an_answer_that_does_not_read_is_an_error() {
    let good = answer(AUDIT_GET, &[1, 2, 3, 0]);
    assert!(parse(&good).is_ok());
    for len in 0..good.len() {
        assert!(parse(&good[..len]).is_err(), "{len} bytes");
    }
    assert!(parse(&answer(AUDIT_GET, &[1, 2, 3])).is_err(), "no pid");
    assert!(
        parse(&answer(1300, &[1, 2, 3, 0])).is_err(),
        "another message"
    );
    let mut other = good;
    other[8] = 9;
    assert!(parse(&other).is_err(), "another request's");
}

/// The kernel's own audit socket is in the list when it has audit.
#[test]
fn an_ordinary_user_gets_no_answer() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let sockets = std::fs::read_to_string("/proc/net/netlink").unwrap();
    let audit = |line: &str| line.split_ascii_whitespace().nth(1) == Some("9");
    if sockets.lines().any(audit) {
        daemon().unwrap_err();
    } else {
        assert_eq!(daemon().unwrap(), 0);
    }
}
