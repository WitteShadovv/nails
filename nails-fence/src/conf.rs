// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `/nails.conf`, what the entry hands to `nails-init`: the last archive of
//! the initrd, written after the decoy closed the hidden volume. One key and
//! its values per line, in this order:
//!
//! ```text
//! nails.conf 1
//! session <32 hex digits>
//! disk <capacity> <partition number, or 0 for the whole disk> <start> <length>
//! match <8192 hex digits: the range's first 4 KiB>
//! crypt <start> <length> <dm-crypt parameters>   (one or more, bottom first)
//! fs ext4
//! init <absolute path>
//! hook <absolute path>
//! clock local|utc                                 (none or one: a clone's clock mode)
//! zone <zoneinfo name>                            (none or one, after clock)
//! module <absolute path>                          (any, in load order)
//! provider <absolute path>                        (any, in load order)
//! noprovider <denied name>                        (any)
//! end <the byte length of every line above>
//! ```
//!
//! Sizes and offsets are 512-byte sectors, numbers decimal with no leading
//! zero, hex lower case. The format has one spelling: [`parse`] refuses
//! anything [`write`] would not write, so a truncated file, a line out of
//! place, an unknown or repeated key, a crypt line with an optional word
//! not in [`OPTIONS`] or a byte the kernel would read differently, or a
//! length that does not match is an error.
//! The crypt lines carry keys: the written bytes are a [`Secret`], and no
//! error names a crypt line's text.

use crate::dm::Secret;
use crate::invalid;
use crate::providers::PROVIDERS;
use std::io;

/// The bytes of the range's start that `nails-init` compares.
pub const MATCH: usize = 4096;
/// What every `nails-init` binary holds, and the entry looks for in the one
/// it boots, so that both come from one version and read one format.
pub const INIT_MARKER: &str =
    concat!("\0nails-init ", env!("CARGO_PKG_VERSION"), " nails.conf 1\0");
/// The largest file [`write`] writes, in one allocation that never moves.
const LIMIT: usize = 1 << 20;

/// The optional words of dm-crypt a crypt line may carry, each at most once
/// and in this order, the order the kernel writes them in a table. Every
/// other word is refused: `allow_discards` would let a trim through to the
/// disk, and the integrity words change what dm-crypt writes. The kernel
/// matches these words in any case, splits its parameters at any white
/// space and reads a backslash as an escape, so a crypt line holds only
/// printable ASCII words split by single spaces, no backslash, and these
/// words only in lower case: the kernel then reads the words written.
pub const OPTIONS: &str = concat!(
    "same_cpu_crypt high_priority submit_from_crypt_cpus no_read_workqueue no_write_workqueue ",
    "sector_size:1024 sector_size:2048 sector_size:4096 iv_large_sectors"
);

/// Where the hidden range lies, in 512-byte sectors of its disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disk {
    /// The whole disk's size.
    pub capacity: u64,
    /// The partition holding the range, or 0 for a disk with none.
    pub partition: u32,
    /// The range's first sector on the whole disk.
    pub start: u64,
    /// The range's length.
    pub len: u64,
}

/// One crypt layer, mapped on the layer below it.
pub struct Crypt {
    /// The target's own first sector in its device-mapper table, which the
    /// kernel takes only as 0. Where the layer lies on the layer below is
    /// the offset word of its parameters.
    pub start: u64,
    /// Its length.
    pub len: u64,
    /// The dm-crypt parameters, key included, with no device.
    pub params: Secret,
}

/// The configuration.
pub struct Conf {
    /// The session's identifier.
    pub session: [u8; 16],
    /// The hidden range.
    pub disk: Disk,
    /// The range's first [`MATCH`] bytes.
    pub first: Vec<u8>,
    /// The crypt layers, bottom first.
    pub crypt: Vec<Crypt>,
    /// The hidden system's init.
    pub init: String,
    /// The power-off hook in the hidden system's systemd-shutdown
    /// directory, which nails-init checks is itself.
    pub hook: String,
    /// The decoy's clock convention and time zone, carried into a hidden
    /// system that does not set its own (a clone; a NixOS system's
    /// configuration sets both).
    pub clock: Option<Clock>,
    /// The modules to load, in order.
    pub modules: Vec<String>,
    /// The modules that register denied names, in order.
    pub providers: Vec<String>,
    /// The denied names this kernel has no provider of.
    pub noproviders: Vec<String>,
}

/// How the decoy keeps its clock: the hardware clock in local time or in
/// UTC (`/etc/adjtime`'s third line), and its time zone's name below
/// `/usr/share/zoneinfo`, if it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    /// The hardware clock keeps local time.
    pub local: bool,
    /// The time zone, such as `Europe/Zurich`.
    pub zone: Option<String>,
}

/// Whether `name` is a time zone name: `zoneinfo`'s relative path, of
/// letters, digits, `_`, `+`, `-` and `/`, with no empty, `.` or `..` part.
pub fn zone_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_+-/".contains(&b);
    name.len() <= 64
        && name.bytes().all(plain)
        && name.split('/').all(|p| !matches!(p, "" | "." | ".."))
}

/// Append `key values...` and a newline, within [`LIMIT`], which the
/// buffer holds without moving.
fn line(out: &mut Vec<u8>, key: &str, values: &[&[u8]]) -> io::Result<()> {
    let len = key.len() + values.iter().map(|value| value.len() + 1).sum::<usize>() + 1;
    if out.len() + len > LIMIT {
        return Err(invalid("a configuration over its size"));
    }
    out.extend_from_slice(key.as_bytes());
    for value in values {
        out.push(b' ');
        out.extend_from_slice(value);
    }
    out.push(b'\n');
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The configuration as bytes.
pub fn write(conf: &Conf) -> io::Result<Secret> {
    let mut secret = Secret::new(Vec::with_capacity(LIMIT));
    let out = &mut secret.0;
    line(out, "nails.conf", &[b"1"])?;
    line(out, "session", &[hex(&conf.session).as_bytes()])?;
    let d = conf.disk;
    let disk = format!("{} {} {} {}", d.capacity, d.partition, d.start, d.len);
    line(out, "disk", &[disk.as_bytes()])?;
    line(out, "match", &[hex(&conf.first).as_bytes()])?;
    for crypt in &conf.crypt {
        let span = format!("{} {}", crypt.start, crypt.len);
        line(out, "crypt", &[span.as_bytes(), crypt.params.expose()])?;
    }
    line(out, "fs", &[b"ext4"])?;
    line(out, "init", &[conf.init.as_bytes()])?;
    line(out, "hook", &[conf.hook.as_bytes()])?;
    if let Some(clock) = &conf.clock {
        line(out, "clock", &[if clock.local { b"local" } else { b"utc" }])?;
        if let Some(zone) = &clock.zone {
            zone_name(zone).then_some(()).ok_or_else(|| invalid("a time zone name"))?;
            line(out, "zone", &[zone.as_bytes()])?;
        }
    }
    let lists = [("module", &conf.modules), ("provider", &conf.providers)];
    for (key, values) in lists.into_iter().chain([("noprovider", &conf.noproviders)]) {
        for value in values {
            line(out, key, &[value.as_bytes()])?;
        }
    }
    let end = out.len().to_string();
    line(out, "end", &[end.as_bytes()])?;
    Ok(secret)
}

/// A decimal number as [`write`] writes it.
fn number(text: &str) -> io::Result<u64> {
    let value: u64 = text.parse().map_err(|_| invalid("a number"))?;
    if value.to_string() != text {
        return Err(invalid("a number"));
    }
    Ok(value)
}

/// Lower-case hex of exactly `len` bytes.
fn unhex(text: &str, len: usize) -> io::Result<Vec<u8>> {
    let digit = |c: &u8| (*c as char).to_digit(16).filter(|_| !c.is_ascii_uppercase());
    let byte = |pair: &[u8]| Some(digit(pair.first()?)? << 4 | digit(pair.get(1)?)?);
    let bytes: Option<Vec<u32>> = text.as_bytes().chunks(2).map(byte).collect();
    let bytes = bytes.filter(|b| b.len() == len);
    let bytes = bytes.ok_or_else(|| invalid("hex"))?;
    bytes.into_iter().map(|b| u8::try_from(b).map_err(invalid)).collect()
}

/// A path value: absolute, with no space.
fn path(text: &str) -> io::Result<String> {
    if !text.starts_with('/') || text.contains(' ') {
        return Err(invalid("a path"));
    }
    Ok(text.to_string())
}

/// A crypt line's value: its start and length, then the dm-crypt parameters
/// with no device, the cipher, the key, the IV offset and the offset, then
/// none or the count of the [`OPTIONS`] that follow. Its error never names
/// its text, which holds a key.
fn crypt(value: &str) -> io::Result<Crypt> {
    let mut parts = value.splitn(3, ' ');
    let (Some(start), Some(len), Some(params)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(invalid("a crypt line"));
    };
    let words: Vec<&str> = params.split(' ').collect();
    let plain = params.bytes().all(|b| b == b' ' || (b.is_ascii_graphic() && b != b'\\'));
    if !plain || words.contains(&"") || !words.get(4..).is_some_and(options) {
        return Err(invalid("a crypt feature"));
    }
    let (start, len) = (number(start)?, number(len)?);
    let params = Secret::new(params.as_bytes().to_vec());
    Ok(Crypt { start, len, params })
}

/// Whether `rest`, the words after a crypt line's offset, are none, or
/// their count and as many [`OPTIONS`], each once and in its order.
fn options(rest: &[&str]) -> bool {
    let kept: Vec<&str> = OPTIONS.split(' ').filter(|option| rest.contains(option)).collect();
    rest.is_empty() || rest.join(" ") == format!("{} {}", kept.len(), kept.join(" "))
}

/// The lines of a configuration, taken in order.
struct Lines<'a>(std::iter::Peekable<std::str::Split<'a, char>>);

impl<'a> Lines<'a> {
    /// The value of the next line, which must be of `key`.
    fn one(&mut self, key: &str) -> io::Result<&'a str> {
        let value = self.0.next().and_then(|line| value(line, key));
        value.ok_or_else(|| invalid(format!("no {key} line where one belongs")))
    }

    /// The values of the next lines of `key`, as many as follow.
    fn all(&mut self, key: &str) -> Vec<&'a str> {
        let mut values = Vec::new();
        while let Some(line) = self.0.next_if(|line| value(line, key).is_some()) {
            values.extend(value(line, key));
        }
        values
    }

    /// The paths of the next lines of `key`.
    fn paths(&mut self, key: &str) -> io::Result<Vec<String>> {
        self.all(key).into_iter().map(path).collect()
    }
}

fn value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?.strip_prefix(' ')
}

/// Parse the bytes of a configuration.
pub fn parse(bytes: &[u8]) -> io::Result<Conf> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("a configuration"))?;
    let last = text.strip_suffix('\n').and_then(|body| body.rsplit_once('\n'));
    let (head, end) = last.ok_or_else(|| invalid("no end line"))?;
    let end = number(value(end, "end").ok_or_else(|| invalid("no end line"))?)?;
    if usize::try_from(end).map_err(invalid)? != head.len() + 1 {
        return Err(invalid("a length that does not match"));
    }
    let mut lines = Lines(head.split('\n').peekable());
    if lines.one("nails.conf")? != "1" {
        return Err(invalid("an unknown version"));
    }
    let session = unhex(lines.one("session")?, 16)?;
    let disk: Vec<u64> = lines.one("disk")?.split(' ').map(number).collect::<io::Result<_>>()?;
    let [capacity, partition, start, len] = disk[..] else {
        return Err(invalid("a disk line"));
    };
    let partition = u32::try_from(partition).map_err(invalid)?;
    let first = unhex(lines.one("match")?, MATCH)?;
    let crypt: Vec<Crypt> = lines.all("crypt").into_iter().map(crypt).collect::<io::Result<_>>()?;
    if crypt.is_empty() || lines.one("fs")? != "ext4" {
        return Err(invalid("no crypt layer or no ext4"));
    }
    let (init, hook) = (path(lines.one("init")?)?, path(lines.one("hook")?)?);
    let clock = match (lines.all("clock").as_slice(), lines.all("zone").as_slice()) {
        ([], []) => None,
        ([mode @ ("local" | "utc")], zones @ ([] | [_])) if zones.iter().all(|z| zone_name(z)) => {
            Some(Clock { local: *mode == "local", zone: zones.first().map(|z| z.to_string()) })
        }
        _ => return Err(invalid("clock or zone lines")),
    };
    let (modules, providers) = (lines.paths("module")?, lines.paths("provider")?);
    let noproviders: Vec<String> = lines.all("noprovider").into_iter().map(String::from).collect();
    let denied = |name: &String| PROVIDERS.iter().any(|(denied, _)| denied == name);
    if !noproviders.iter().all(denied) || lines.0.next().is_some() {
        return Err(invalid("an unknown noprovider or a line out of place"));
    }
    Ok(Conf {
        session: session.try_into().map_err(|_| invalid("session"))?,
        disk: Disk { capacity, partition, start, len },
        first,
        crypt,
        init,
        hook,
        clock,
        modules,
        providers,
        noproviders,
    })
}

#[cfg(test)]
#[path = "conf_tests.rs"]
mod tests;
