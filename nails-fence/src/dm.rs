// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Device-mapper through its control node: requests built here, sent
//! through a [`Control`], and replies read back. A reply that did not fit,
//! or that is shorter than what it says it holds, is an error.

use crate::invalid;
use crate::sys::{self, DM_HEADER, DmBuf};
use crate::sysfs::DevNum;
use rustix::fd::{AsFd, OwnedFd};
use std::io;

/// `DM_TABLE_STATUS_CMD`.
pub const TABLE_STATUS: u8 = 12;
/// `DM_STATUS_TABLE_FLAG`: the table rather than the targets' status.
pub const STATUS_TABLE_FLAG: u32 = 1 << 4;
/// `DM_BUFFER_FULL_FLAG`: the reply did not fit the buffer.
pub const BUFFER_FULL_FLAG: u32 = 1 << 8;

/// `sizeof(struct dm_target_spec)`, before its parameter string.
const SPEC: usize = 40;

/// Where device-mapper commands go: the kernel's control node, or a test's
/// stand-in.
pub trait Control {
    /// Run command `nr` with the request in `buf`, which the reply replaces.
    fn ioctl(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()>;
}

/// The kernel's control node, open.
#[derive(Debug)]
pub struct Node(OwnedFd);

impl Node {
    /// Open `/dev/mapper/control`.
    pub fn open() -> io::Result<Self> {
        let flags = rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC;
        let fd = rustix::fs::open("/dev/mapper/control", flags, rustix::fs::Mode::empty())?;
        Ok(Self(fd))
    }
}

impl Control for Node {
    fn ioctl(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        sys::dm_ioctl(self.0.as_fd(), nr, buf)
    }
}

/// The data of a reply, as far as its header says it reaches: refused when
/// it did not fit its buffer.
fn reply_data(buf: &DmBuf) -> io::Result<&[u8]> {
    if buf.header.flags & BUFFER_FULL_FLAG != 0 {
        return Err(invalid("a reply that did not fit its buffer"));
    }
    let end = usize::try_from(buf.header.data_size).map_err(invalid)?;
    let start = usize::try_from(buf.header.data_start).map_err(invalid)?;
    let data = |at: usize| at.checked_sub(DM_HEADER);
    match (data(start), data(end)) {
        (Some(start), Some(end)) if start <= end => buf.data.get(start..end),
        _ => None,
    }
    .ok_or_else(|| invalid("a reply shorter than it says"))
}

/// The `u32` at `at` of `bytes`.
fn u32_at(bytes: &[u8], at: usize) -> io::Result<usize> {
    let word = at.checked_add(4).and_then(|end| bytes.get(at..end));
    let word = word.ok_or_else(|| invalid("a reply shorter than it says"))?;
    let mut array = [0u8; 4];
    array.copy_from_slice(word);
    usize::try_from(u32::from_ne_bytes(array)).map_err(invalid)
}

/// The target types of a `DM_TABLE_STATUS` reply, in order.
pub fn parse_types(buf: &DmBuf) -> io::Result<Vec<String>> {
    let data = reply_data(buf)?;
    let mut types = Vec::new();
    let mut at = 0usize;
    for _ in 0..buf.header.target_count {
        let spec = at.checked_add(SPEC).and_then(|end| data.get(at..end));
        let spec = spec.ok_or_else(|| invalid("a target cut short"))?;
        let name = spec
            .get(24..)
            .and_then(|name| name.split(|&b| b == 0).next());
        let name = name.ok_or_else(|| invalid(at))?;
        types.push(String::from_utf8(name.to_vec()).map_err(invalid)?);
        let next = u32_at(spec, 20)?;
        if next <= at {
            return Err(invalid("a target that does not lead on"));
        }
        at = next;
    }
    Ok(types)
}

/// The target types of the live table of the device-mapper device `dev`
/// (`DM_TABLE_STATUS` on its number, as `dmsetup table -j -m` asks).
pub fn table_types(ctl: &impl Control, dev: DevNum) -> io::Result<Vec<String>> {
    let mut buf = DmBuf::new();
    buf.header.flags = STATUS_TABLE_FLAG;
    buf.header.dev = dev.encode()?;
    ctl.ioctl(TABLE_STATUS, &mut buf)?;
    parse_types(&buf)
}

#[cfg(test)]
#[path = "dm_tests.rs"]
mod tests;
