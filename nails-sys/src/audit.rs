// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Which process the kernel sends its audit records to, which
//! `/proc/net/netlink` does not say.
//!
//! The question itself writes no record: the kernel fills in its status and
//! answers. An audit socket that joined no group and is not the registered
//! daemon's only ever gets answers to its own requests (`kernel/audit.c`,
//! the same in 6.8, 6.12 and 7.0).

use crate::link_address::{u16_at, u32_at};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use std::io;

const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const AUDIT_GET: u16 = 1000;
/// `nlmsghdr`.
const HEADER: usize = 16;
/// `pid` in `audit_status`, after `mask`, `enabled` and `failure`.
const PID: usize = HEADER + 12;
/// The request's sequence number, which its answer repeats.
const SEQUENCE: u32 = 1;
/// How long to wait for the answer, which a thread of the kernel's sends.
const WAIT: Timespec = Timespec {
    tv_sec: 2,
    tv_nsec: 0,
};

/// The pid of the registered audit daemon, 0 when there is none or the kernel
/// has no audit. Only root in the first user and pid namespaces gets it.
pub fn daemon() -> io::Result<u32> {
    let opened = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::AUDIT),
    );
    let socket = match opened {
        Err(Errno::PROTONOSUPPORT) => return Ok(0),
        opened => opened?,
    };
    let kernel = SocketAddrNetlink::new(0, 0);
    rustix::net::sendto(&socket, &request(), SendFlags::empty(), &kernel)?;
    let mut ready = [PollFd::new(&socket, PollFlags::IN)];
    if rustix::event::poll(&mut ready, Some(&WAIT))? == 0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut answer = [0; 1024];
    let flags = RecvFlags::TRUNC | RecvFlags::DONTWAIT;
    let (_, len) = rustix::net::recv(&socket, answer.as_mut_slice(), flags)?;
    parse(answer.get(..len).ok_or_else(cut)?)
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("audit: {what}"))
}

fn cut() -> io::Error {
    bad("a cut answer")
}

fn request() -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    out.extend((HEADER as u32).to_ne_bytes());
    out.extend(AUDIT_GET.to_ne_bytes());
    out.extend(NLM_F_REQUEST.to_ne_bytes());
    out.extend(SEQUENCE.to_ne_bytes());
    out.extend([0; 4]); // the sender's port
    out
}

fn parse(answer: &[u8]) -> io::Result<u32> {
    let len = u32_at(answer, 0).ok_or_else(cut)? as usize;
    let message = answer.get(..len).ok_or_else(cut)?;
    if u32_at(message, 8) != Some(SEQUENCE) {
        return Err(bad("an answer to another request"));
    }
    match u16_at(message, 4) {
        Some(NLMSG_ERROR) => {
            let code = u32_at(message, HEADER).ok_or_else(cut)?.cast_signed();
            Err(io::Error::from_raw_os_error(code.wrapping_neg()))
        }
        Some(AUDIT_GET) => u32_at(message, PID).ok_or_else(cut),
        _ => Err(bad("an answer about something else")),
    }
}

#[cfg(test)]
#[path = "audit_tests.rs"]
mod tests;
