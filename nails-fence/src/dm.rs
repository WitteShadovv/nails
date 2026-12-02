// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Device-mapper through its control node: requests built here, sent
//! through a [`Control`], and replies read back. A reply that did not fit,
//! or that is shorter than what it says it holds, is an error. Every load
//! and every table read carries `DM_SECURE_DATA_FLAG`, so the kernel wipes
//! its copies of a key, and the request buffer is zeroed when it is dropped.

use crate::invalid;
use crate::sys::{self, DM_HEADER, DmBuf};
use crate::sysfs::DevNum;
use rustix::fd::{AsFd, OwnedFd};
use std::io;

/// `DM_LIST_DEVICES_CMD`.
pub const LIST_DEVICES: u8 = 2;
/// `DM_DEV_CREATE_CMD`.
pub const DEV_CREATE: u8 = 3;
/// `DM_DEV_REMOVE_CMD`.
pub const DEV_REMOVE: u8 = 4;
/// `DM_DEV_SUSPEND_CMD`, which resumes a device when `DM_SUSPEND_FLAG` is
/// not set.
pub const DEV_SUSPEND: u8 = 6;
/// `DM_TABLE_LOAD_CMD`.
pub const TABLE_LOAD: u8 = 9;
/// `DM_TABLE_STATUS_CMD`.
pub const TABLE_STATUS: u8 = 12;
/// `DM_READONLY_FLAG`.
pub const READONLY_FLAG: u32 = 1;
/// `DM_STATUS_TABLE_FLAG`: the table rather than the targets' status.
pub const STATUS_TABLE_FLAG: u32 = 1 << 4;
/// `DM_BUFFER_FULL_FLAG`: the reply did not fit the buffer.
pub const BUFFER_FULL_FLAG: u32 = 1 << 8;
/// `DM_SECURE_DATA_FLAG`: the kernel wipes its buffers of this request.
pub const SECURE_DATA_FLAG: u32 = 1 << 15;

/// `sizeof(struct dm_target_spec)`, before its parameter string.
const SPEC: usize = 40;

/// Bytes that must not outlive their use, such as a table line with a key:
/// zeroed when dropped, and never printed, cloned or compared.
pub struct Secret(Vec<u8>);

impl Secret {
    /// Keep `bytes`, which must not grow afterwards.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        sys::zero(&mut self.0);
    }
}

/// One target of a table.
pub struct DmTarget {
    /// The first sector it maps.
    pub start: u64,
    /// The sectors it maps.
    pub len: u64,
    /// The target type, such as `linear` or `crypt`.
    pub kind: String,
    /// The parameter line, which carries the key of a `crypt` target.
    pub params: Secret,
}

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

/// A request naming the device `name`.
fn named(name: &str, flags: u32) -> io::Result<Box<DmBuf>> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= 128 || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(invalid(format!("device-mapper name {name:?}")));
    }
    let mut buf = DmBuf::new();
    buf.header.flags = flags;
    put(&mut buf.header.name, 0, bytes)?;
    Ok(buf)
}

/// Copy `bytes` into `dst` at `at`.
fn put(dst: &mut [u8], at: usize, bytes: &[u8]) -> io::Result<()> {
    let to = at
        .checked_add(bytes.len())
        .and_then(|end| dst.get_mut(at..end));
    to.ok_or_else(|| invalid("a table larger than a request"))?
        .copy_from_slice(bytes);
    Ok(())
}

/// `len` bytes of `bytes` from `at`.
fn take(bytes: &[u8], at: usize, len: usize) -> io::Result<&[u8]> {
    at.checked_add(len)
        .and_then(|end| bytes.get(at..end))
        .ok_or_else(|| invalid("a reply shorter than it says"))
}

fn word<const N: usize>(bytes: &[u8], at: usize) -> io::Result<[u8; N]> {
    let mut array = [0u8; N];
    array.copy_from_slice(take(bytes, at, N)?);
    Ok(array)
}

/// The NUL-terminated text at `at`.
fn text(bytes: &[u8], at: usize) -> io::Result<&[u8]> {
    let rest = bytes.get(at..).ok_or_else(|| invalid(at))?;
    let end = rest.iter().position(|&b| b == 0);
    take(rest, 0, end.ok_or_else(|| invalid("an unended text"))?)
}

fn offset(bytes: [u8; 4]) -> io::Result<usize> {
    usize::try_from(u32::from_ne_bytes(bytes)).map_err(invalid)
}

/// The data of a reply, as far as its header says it reaches: refused when
/// it did not fit its buffer or reaches outside it.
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

/// Create the device `name`, with no table yet: its number.
pub fn create(ctl: &impl Control, name: &str) -> io::Result<DevNum> {
    let mut buf = named(name, 0)?;
    ctl.ioctl(DEV_CREATE, &mut buf)?;
    DevNum::decode(buf.header.dev)
}

/// Load `targets` as the inactive table of `name`. Each spec's `next`
/// counts from itself.
pub fn load(
    ctl: &impl Control,
    name: &str,
    targets: &[DmTarget],
    read_only: bool,
) -> io::Result<()> {
    let ro = if read_only { READONLY_FLAG } else { 0 };
    let mut buf = named(name, SECURE_DATA_FLAG | ro)?;
    let mut at = 0usize;
    for target in targets {
        let (kind, params) = (target.kind.as_bytes(), target.params.expose());
        if kind.is_empty() || kind.len() >= 16 || kind.contains(&0) || params.contains(&0) {
            return Err(invalid(format!("target {:?}", target.kind)));
        }
        let next = (SPEC + params.len() + 1).next_multiple_of(8);
        take(&buf.data, at, next).map_err(|_| invalid("a table larger than a request"))?;
        put(&mut buf.data, at, &target.start.to_ne_bytes())?;
        put(&mut buf.data, at + 8, &target.len.to_ne_bytes())?;
        put(
            &mut buf.data,
            at + 20,
            &u32::try_from(next).map_err(invalid)?.to_ne_bytes(),
        )?;
        put(&mut buf.data, at + 24, kind)?;
        put(&mut buf.data, at + SPEC, params)?;
        at += next;
    }
    buf.header.target_count = u32::try_from(targets.len()).map_err(invalid)?;
    ctl.ioctl(TABLE_LOAD, &mut buf)
}

/// Make the loaded table of `name` its live one.
pub fn resume(ctl: &impl Control, name: &str) -> io::Result<()> {
    ctl.ioctl(DEV_SUSPEND, &mut *named(name, 0)?)
}

/// Remove the device `name`.
pub fn remove(ctl: &impl Control, name: &str) -> io::Result<()> {
    ctl.ioctl(DEV_REMOVE, &mut *named(name, 0)?)
}

/// The live table of the device `dev`, keys included (`DM_TABLE_STATUS`, as
/// `dmsetup table --showkeys` asks).
pub fn table(ctl: &impl Control, dev: DevNum) -> io::Result<Vec<DmTarget>> {
    let mut buf = DmBuf::new();
    buf.header.flags = STATUS_TABLE_FLAG | SECURE_DATA_FLAG;
    buf.header.dev = dev.encode()?;
    ctl.ioctl(TABLE_STATUS, &mut buf)?;
    parse_table(&buf)
}

/// The targets of a `DM_TABLE_STATUS` reply, in order: each spec's `next`
/// counts from the first.
pub fn parse_table(buf: &DmBuf) -> io::Result<Vec<DmTarget>> {
    let data = reply_data(buf)?;
    let mut targets = Vec::new();
    let mut at = 0usize;
    for _ in 0..buf.header.target_count {
        let spec = take(data, at, SPEC)?;
        let kind = text(spec, 24).or_else(|_| take(spec, 24, 16))?;
        targets.push(DmTarget {
            start: u64::from_ne_bytes(word(spec, 0)?),
            len: u64::from_ne_bytes(word(spec, 8)?),
            kind: String::from_utf8(kind.to_vec()).map_err(invalid)?,
            params: Secret::new(text(data, at + SPEC)?.to_vec()),
        });
        let next = offset(word(spec, 20)?)?;
        if next <= at {
            return Err(invalid("a target that does not lead on"));
        }
        at = next;
    }
    Ok(targets)
}

/// Every device-mapper device: its number and name.
pub fn list(ctl: &impl Control) -> io::Result<Vec<(DevNum, String)>> {
    let mut buf = DmBuf::new();
    ctl.ioctl(LIST_DEVICES, &mut buf)?;
    parse_list(&buf)
}

/// The devices of a `DM_LIST_DEVICES` reply: each record's `next` counts
/// from itself, and the last one's is 0. A first record of device 0 means
/// no device.
pub fn parse_list(buf: &DmBuf) -> io::Result<Vec<(DevNum, String)>> {
    let data = reply_data(buf)?;
    let mut devices = Vec::new();
    let mut at = 0usize;
    loop {
        let dev = u64::from_ne_bytes(word(data, at)?);
        if dev == 0 && at == 0 {
            return Ok(devices);
        }
        let name = String::from_utf8(text(data, at + 12)?.to_vec()).map_err(invalid)?;
        devices.push((DevNum::decode(dev)?, name));
        match offset(word(data, at + 8)?)? {
            0 => return Ok(devices),
            next => at = at.checked_add(next).ok_or_else(|| invalid(next))?,
        }
    }
}

#[cfg(test)]
#[path = "dm_tests.rs"]
mod tests;
