// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `/nails.conf`, what the entry hands to `nails-init`: the last archive of
//! the initrd, written after the decoy closed the hidden volume. One key and
//! its values per line, in this order:
//!
//! ```text
//! nails.conf 2
//! session <32 hex digits>
//! rtc <seconds>                                   (the hardware clock's reading)
//! disk <capacity> <partition number, or 0 for the whole disk> <start> <length>
//! match <8192 hex digits: the range's first 4 KiB>
//! crypt <start> <length> <dm-crypt parameters>   (one or more, bottom first)
//! fs ext4
//! init <absolute path>
//! hook <absolute path>
//! rtcmodule <absolute path>                       (any, in load order)
//! module <absolute path>                          (any, in load order)
//! provider <absolute path>                        (any, in load order)
//! noprovider <denied name>                        (any)
//! nobind <PCI address> <vendor>:<device>          (any: kept from every driver)
//! end <the byte length of every line above>
//! ```
//!
//! Sizes and offsets are 512-byte sectors, numbers decimal with no leading
//! zero, hex lower case. `rtc` is the hardware clock's reading when the
//! configuration was formed, in [`crate::rtc::seconds`], and the `rtcmodule`
//! lines load that clock's driver, which `nails-init` loads first. The format has one spelling: [`parse`] refuses
//! anything [`write`] would not write, so a truncated file, a line out of
//! place, an unknown or repeated key, a crypt line with an optional word
//! not in [`OPTIONS`] or a byte the kernel would read differently, or a
//! length that does not match is an error.
//! The crypt lines carry keys: the written bytes are a [`Secret`], and no
//! error names a crypt line's text.

use crate::dm::Secret;
use crate::providers::PROVIDERS;
use crate::{invalid, refuse};
use std::io;

/// The bytes of the range's start that `nails-init` compares.
pub const MATCH: usize = 4096;
/// What every `nails-init` binary holds, and the entry looks for in the one
/// it boots, so that both come from one version and read one format. Its last
/// word is the program the units nails-init writes run: one that names another
/// would leave them with nothing to run. `update` finds the version of a newer
/// release's programs by how it begins, so that much stays as it is.
pub const INIT_MARKER: &str =
    concat!("\0nails-init ", env!("CARGO_PKG_VERSION"), " nails.conf 2 sbin/nails\0");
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
    /// The hardware clock's reading when the configuration was formed.
    pub rtc: u64,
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
    /// The modules of the hardware clock's driver, loaded first, in order.
    pub rtc_modules: Vec<String>,
    /// The modules to load, in order.
    pub modules: Vec<String>,
    /// The modules that register denied names, in order.
    pub providers: Vec<String>,
    /// The denied names this kernel has no provider of.
    pub noproviders: Vec<String>,
    /// The PCI functions `nails-init` keeps from every driver, each as
    /// `<address> <vendor>:<device>` (an NVMe drive beside the hidden one,
    /// an NVIDIA GPU's display and audio functions).
    pub nobind: Vec<String>,
}

/// Append `key values...` and a newline, within [`LIMIT`], which the
/// buffer holds without moving.
fn line(out: &mut Vec<u8>, key: &str, values: &[&[u8]]) -> io::Result<()> {
    let len = key.len() + values.iter().map(|value| value.len() + 1).sum::<usize>() + 1;
    refuse(out.len() + len > LIMIT, "a configuration over its size")?;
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
    line(out, "nails.conf", &[b"2"])?;
    line(out, "session", &[hex(&conf.session).as_bytes()])?;
    line(out, "rtc", &[conf.rtc.to_string().as_bytes()])?;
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
    let keys = ["rtcmodule", "module", "provider", "noprovider", "nobind"];
    let lists = [&conf.rtc_modules, &conf.modules, &conf.providers, &conf.noproviders];
    for (key, values) in keys.into_iter().zip(lists.into_iter().chain([&conf.nobind])) {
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
    let value = text.parse::<u64>().map_err(|_| invalid("a number"))?;
    (value.to_string() == text).then_some(value).ok_or_else(|| invalid("a number"))
}

/// Lower-case hex of exactly `len` bytes.
fn unhex(text: &str, len: usize) -> io::Result<Vec<u8>> {
    let digit = |c: &u8| (*c as char).to_digit(16).filter(|_| !c.is_ascii_uppercase());
    let byte = |pair: &[u8]| Some(digit(pair.first()?)? << 4 | digit(pair.get(1)?)?);
    let bytes: Option<Vec<u32>> = text.as_bytes().chunks(2).map(byte).collect();
    let bytes = bytes.filter(|b| b.len() == len).ok_or_else(|| invalid("hex"))?;
    bytes.into_iter().map(|b| u8::try_from(b).map_err(invalid)).collect()
}

/// A path value: absolute, with no space.
fn path(text: &str) -> io::Result<String> {
    let absolute = text.starts_with('/') && !text.contains(' ');
    absolute.then(|| text.to_string()).ok_or_else(|| invalid("a path"))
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
    refuse(
        !plain || words.contains(&"") || !words.get(4..).is_some_and(options),
        "a crypt feature",
    )?;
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
    refuse(
        usize::try_from(end).map_err(invalid)? != head.len() + 1,
        "a length that does not match",
    )?;
    let mut lines = Lines(head.split('\n').peekable());
    (lines.one("nails.conf")? == "2").then_some(()).ok_or_else(|| invalid("an unknown version"))?;
    let session = unhex(lines.one("session")?, 16)?;
    let rtc = number(lines.one("rtc")?)?;
    let disk: Vec<u64> = lines.one("disk")?.split(' ').map(number).collect::<io::Result<_>>()?;
    let [capacity, partition, start, len] = disk[..] else {
        return Err(invalid("a disk line"));
    };
    let partition = u32::try_from(partition).map_err(invalid)?;
    let first = unhex(lines.one("match")?, MATCH)?;
    let crypt: Vec<Crypt> = lines.all("crypt").into_iter().map(crypt).collect::<io::Result<_>>()?;
    refuse(crypt.is_empty() || lines.one("fs")? != "ext4", "no crypt layer or no ext4")?;
    let (init, hook) = (path(lines.one("init")?)?, path(lines.one("hook")?)?);
    let rtc_modules = lines.paths("rtcmodule")?;
    let (modules, providers) = (lines.paths("module")?, lines.paths("provider")?);
    let noproviders: Vec<String> = lines.all("noprovider").into_iter().map(String::from).collect();
    let nobind: Vec<String> = lines.all("nobind").into_iter().map(String::from).collect();
    let denied = |name: &String| PROVIDERS.iter().any(|(denied, _)| denied == name);
    refuse(
        !noproviders.iter().all(denied) || lines.0.next().is_some(),
        "an unknown noprovider or a line out of place",
    )?;
    Ok(Conf {
        session: session.try_into().map_err(|_| invalid("session"))?,
        rtc,
        disk: Disk { capacity, partition, start, len },
        first,
        crypt,
        init,
        hook,
        rtc_modules,
        modules,
        providers,
        noproviders,
        nobind,
    })
}

#[cfg(test)]
#[path = "conf_tests.rs"]
mod tests;
