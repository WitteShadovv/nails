// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The volume's stack, read from the kernel while it is open: one or more
//! dm-crypt layers, each a device-mapper table of one `crypt` target over
//! the whole of its device, on the layer below; the bottom one on a
//! partition, or on a whole disk with no partition, of a physical disk.
//! Anything else (a linear or integrity layer, LVM, a loop file) refuses.
//!
//! Each table is read with `DM_TABLE_STATUS` and its key flag, as
//! `dmsetup table --showkeys` reads it: `<cipher> <key> <iv offset>
//! <device> <offset> [<count> <options>...]`. A key the table names in the
//! kernel keyring cannot be read, and refuses with the command that puts
//! the key back in the table.
//!
//! For `nails-init` the stack becomes the configuration's `disk` line and
//! its `crypt` lines, bottom first. The bottom layer's sectors on the whole
//! disk (the partition's start plus its offset, for its length) are the
//! hidden range, which `d0` maps alone, so its offset becomes 0; an upper
//! layer keeps its offset on the layer below. Of the optional words only
//! those that decide where and how bytes are written stay
//! (`sector_size:<n>`, `iv_large_sectors`); `allow_discards` and the
//! performance words go, and any other word refuses. The keys stay in
//! [`Secret`]s and no refusal names a table's text.

use crate::Refusal;
use nails_fence::conf::{Crypt, Disk};
use nails_fence::dm::{DmTarget, Secret};
use nails_fence::range::{self, Span};
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io;

/// The most layers read.
const DEPTH: usize = 8;

/// The optional words kept, in the order the kernel writes them.
const KEPT: [&str; 4] =
    ["sector_size:1024", "sector_size:2048", "sector_size:4096", "iv_large_sectors"];

/// The optional words dropped: the default sector size, the discards a
/// fenced session never passes on, and the performance words.
const DROPPED: [&str; 7] = [
    "sector_size:512",
    "allow_discards",
    "same_cpu_crypt",
    "high_priority",
    "submit_from_crypt_cpus",
    "no_read_workqueue",
    "no_write_workqueue",
];

/// One crypt layer.
pub struct Layer {
    /// Its device-mapper name.
    pub name: String,
    /// Its cipher specification, as the table names it.
    pub cipher: String,
    /// Its configuration line.
    pub crypt: Crypt,
}

/// The stack under the volume.
pub struct Stack {
    /// The crypt layers, bottom first.
    pub layers: Vec<Layer>,
    /// The whole disk the bottom layer lies on.
    pub disk: DevNum,
    /// The configuration's `disk` line: the hidden range on that disk.
    pub range: Disk,
}

/// A crypt target's parameters, split: the key as a span of their bytes.
struct Params<'a> {
    cipher: &'a str,
    key: &'a [u8],
    iv_offset: &'a str,
    device: DevNum,
    offset: u64,
    options: Vec<&'a str>,
}

fn feature() -> Refusal {
    Refusal::new("crypt-feature", "a crypt layer uses a feature this version does not map")
}

/// Split a crypt target's parameter line.
fn split(params: &[u8]) -> Result<Params<'_>, Refusal> {
    let text = std::str::from_utf8(params).map_err(|_| feature())?;
    let mut words = text.split(' ');
    let (Some(cipher), Some(key), Some(iv_offset), Some(device), Some(offset)) =
        (words.next(), words.next(), words.next(), words.next(), words.next())
    else {
        return Err(feature());
    };
    if key.starts_with(':') {
        let text = "a crypt layer's key is in the kernel keyring; run `cryptsetup refresh \
                    --disable-keyring <name>` for it, then try again";
        return Err(Refusal::new("crypt-keyring", text));
    }
    if cipher.split(['-', '(', ')', ':', ',']).any(|part| part == "lrw") {
        let text = "a crypt layer uses LRW mode (an old TrueCrypt volume), which this version \
                    does not map; move the data to a volume that uses XTS";
        return Err(Refusal::new("crypt-cipher", text));
    }
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    let number = |word: &str| word.parse::<u64>().map_err(|_| feature());
    if key.is_empty() || !key.bytes().all(hex) || number(iv_offset)?.to_string() != iv_offset {
        return Err(feature());
    }
    let device = DevNum::parse(device).map_err(|_| feature())?;
    let words: Vec<&str> = words.collect();
    let (count, options) = match words.split_first() {
        None => (0, Vec::new()),
        Some((count, rest)) => (number(count)?, rest.to_vec()),
    };
    if usize::try_from(count).map_err(|_| feature())? != options.len() {
        return Err(feature());
    }
    Ok(Params { cipher, key: key.as_bytes(), iv_offset, device, offset: number(offset)?, options })
}

/// The configuration's parameters of a layer: the cipher, the key, the IV
/// offset, `offset`, and the kept optional words with their count.
fn conf_params(params: &Params<'_>, offset: u64) -> Result<Secret, Refusal> {
    for option in &params.options {
        if !KEPT.contains(option) && !DROPPED.contains(option) {
            return Err(feature());
        }
    }
    let kept: Vec<&str> = KEPT.into_iter().filter(|word| params.options.contains(word)).collect();
    let head = format!("{} ", params.cipher);
    let tail = match kept.len() {
        0 => format!(" {} {offset}", params.iv_offset),
        n => format!(" {} {offset} {n} {}", params.iv_offset, kept.join(" ")),
    };
    let mut line = Vec::with_capacity(head.len() + params.key.len() + tail.len());
    line.extend_from_slice(head.as_bytes());
    line.extend_from_slice(params.key);
    line.extend_from_slice(tail.as_bytes());
    Ok(Secret::new(line))
}

fn unreadable(error: &io::Error) -> Refusal {
    Refusal::new("stack-unreadable", format!("cannot read the volume's devices: {error}"))
}

/// A layer as its table holds it.
struct Read {
    name: String,
    len: u64,
    params: Secret,
}

/// Read the stack under the device `top`, whose tables `table` reads, in
/// the block devices `sys` describes.
pub fn read(
    sys: &Sysfs,
    table: impl Fn(DevNum) -> io::Result<Vec<DmTarget>>,
    top: DevNum,
) -> Result<Stack, Refusal> {
    let not_crypt = || {
        let text = "the volume is not dm-crypt over a partition or a whole disk";
        Refusal::new("stack-not-crypt", text)
    };
    let mut found: Vec<Read> = Vec::new();
    let mut dev = top;
    while let Some(name) = dm_name(sys, dev)? {
        let mut targets = table(dev).map_err(|e| unreadable(&e))?;
        let size = sys.number(dev, "size").map_err(|e| unreadable(&e))?;
        let (Some(target), None) = (targets.pop(), targets.pop()) else { return Err(not_crypt()) };
        let whole = target.start == 0 && target.len == size;
        if target.kind != "crypt" || !whole || found.len() == DEPTH {
            return Err(not_crypt());
        }
        dev = split(target.params.expose())?.device;
        found.push(Read { name, len: target.len, params: target.params });
    }
    found.reverse();
    let (disk, range) = place(sys, dev, &found)?;
    let mut layers = Vec::new();
    for (at, read) in found.into_iter().enumerate() {
        let params = split(read.params.expose())?;
        let offset = if at == 0 { 0 } else { params.offset };
        let crypt = Crypt { start: 0, len: read.len, params: conf_params(&params, offset)? };
        layers.push(Layer { name: read.name, cipher: params.cipher.to_string(), crypt });
    }
    Ok(Stack { layers, disk, range })
}

/// The device-mapper name of `dev`, or `None` for a device of another kind.
fn dm_name(sys: &Sysfs, dev: DevNum) -> Result<Option<String>, Refusal> {
    let dir = sys.dir(dev).map_err(|e| unreadable(&e))?;
    match std::fs::read_to_string(dir.join("dm/name")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        read => Ok(Some(read.map_err(|e| unreadable(&e))?.trim().to_string())),
    }
}

/// Place the bottom layer of `found`, on the device `bottom`, on its whole
/// disk: the disk, and the hidden range, which must lie inside the
/// partition (or the partitionless disk), and the partition inside the
/// disk.
fn place(sys: &Sysfs, bottom: DevNum, found: &[Read]) -> Result<(DevNum, Disk), Refusal> {
    let refused = || {
        let text = "the volume does not lie on a partition or a whole disk of a physical disk";
        Refusal::new("stack-disk", text)
    };
    let number = |dev: DevNum, name: &str| sys.number(dev, name).map_err(|e| unreadable(&e));
    // No crypt layer at all: the reason is that, not where it lies.
    let layer = found.first().ok_or_else(|| {
        let text = "the volume is not dm-crypt over a partition or a whole disk";
        Refusal::new("stack-not-crypt", text)
    })?;
    if !sys.is_hardware(bottom).map_err(|e| unreadable(&e))? {
        return Err(refused());
    }
    let parent = sys.parent(bottom).map_err(|e| unreadable(&e))?;
    let disk = match parent {
        Some(disk) => disk,
        None => bottom,
    };
    let capacity = number(disk, "size")?;
    let mut partitioned = false;
    for (dev, _) in sys.devices().map_err(|e| unreadable(&e))? {
        partitioned |= dev != disk && sys.parent(dev).map_err(|e| unreadable(&e))? == Some(disk);
    }
    let (partition, index) = match parent {
        Some(_) => {
            let span = Span { start: number(bottom, "start")?, len: number(bottom, "size")? };
            (Some(span), number(bottom, "partition")?)
        }
        None => (None, 0),
    };
    let offset = split(layer.params.expose())?.offset;
    let span = range::translate(partition, offset, layer.len, capacity, partitioned)
        .map_err(|_| refused())?
        .span();
    let partition = u32::try_from(index).map_err(|_| refused())?;
    Ok((disk, Disk { capacity, partition, start: span.start, len: span.len }))
}

#[cfg(test)]
#[path = "stack_tests.rs"]
mod tests;
