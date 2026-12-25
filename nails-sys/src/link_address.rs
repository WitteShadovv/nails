// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hardware address a network card has now and the permanent one its
//! driver reports, as the kernel says them over rtnetlink: `ip` prints the
//! permanent address since iproute2 5.6 only and BusyBox's never, and a
//! missing word there reads like a card with an address of its own.

use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};
use std::io;

const NLMSG_ERROR: u16 = 2;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const NLM_F_REQUEST: u16 = 1;
const IFLA_ADDRESS: u16 = 1;
/// Linux 5.6; the kernel leaves it out where the driver set none.
const IFLA_PERM_ADDRESS: u16 = 54;
/// The two flags in an attribute's type.
const TYPE: u16 = 0x3fff;
/// `nlmsghdr` and `ifinfomsg`, 16 bytes each.
const HEADERS: usize = 32;
/// The request's sequence number, which its answer repeats.
const SEQUENCE: u32 = 1;

/// A network card's hardware addresses, as bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Addresses {
    pub current: Vec<u8>,
    /// `None` when the driver reports none, or the kernel is older than 5.6.
    pub permanent: Option<Vec<u8>>,
}

/// The addresses of the card with the interface index `index`.
pub fn read(index: u32) -> io::Result<Addresses> {
    let kind = SocketType::DGRAM;
    // No protocol number is NETLINK_ROUTE.
    let socket =
        rustix::net::socket_with(AddressFamily::NETLINK, kind, SocketFlags::CLOEXEC, None)?;
    let kernel = SocketAddrNetlink::new(0, 0);
    rustix::net::sendto(&socket, &request(index), SendFlags::empty(), &kernel)?;
    let mut answer = vec![0; 1 << 16];
    // The kernel has answered by the time the request returns: no wait.
    let flags = RecvFlags::TRUNC | RecvFlags::DONTWAIT;
    let (_, len) = rustix::net::recv(&socket, answer.as_mut_slice(), flags)?;
    parse(
        answer
            .get(..len)
            .ok_or_else(|| bad("a longer answer than expected"))?,
        index,
    )
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("rtnetlink: {what}"))
}

fn request(index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADERS);
    out.extend((HEADERS as u32).to_ne_bytes());
    out.extend(RTM_GETLINK.to_ne_bytes());
    out.extend(NLM_F_REQUEST.to_ne_bytes());
    out.extend(SEQUENCE.to_ne_bytes());
    out.extend([0; 8]); // the sender's port, then the family and type: any
    out.extend(index.to_ne_bytes());
    out.extend([0; 8]); // the flags and their change mask
    out
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn parse(answer: &[u8], index: u32) -> io::Result<Addresses> {
    let cut = || bad("a cut answer");
    let len = u32_at(answer, 0).ok_or_else(cut)? as usize;
    let message = answer.get(..len).ok_or_else(cut)?;
    let kind = u16_at(message, 4).ok_or_else(cut)?;
    if u32_at(message, 8) != Some(SEQUENCE) {
        return Err(bad("an answer to another request"));
    }
    if kind == NLMSG_ERROR {
        let code = u32_at(message, 16).ok_or_else(cut)?.cast_signed();
        return Err(io::Error::from_raw_os_error(code.wrapping_neg()));
    }
    if kind != RTM_NEWLINK || u32_at(message, 20) != Some(index) {
        return Err(bad("an answer about something else"));
    }
    let (mut current, mut permanent) = (Vec::new(), None);
    let mut rest = message.get(HEADERS..).ok_or_else(cut)?;
    while !rest.is_empty() {
        let len = usize::from(u16_at(rest, 0).ok_or_else(cut)?);
        let kind = u16_at(rest, 2).ok_or_else(cut)? & TYPE;
        let value = rest.get(4..len).ok_or_else(cut)?;
        match kind {
            IFLA_ADDRESS => current = value.to_vec(),
            IFLA_PERM_ADDRESS => permanent = Some(value.to_vec()),
            _ => {}
        }
        // Each attribute starts at a multiple of four; the last may end short.
        rest = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    Ok(Addresses { current, permanent })
}

#[cfg(test)]
#[path = "link_address_tests.rs"]
mod tests;
