// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The session's two quick endings, `listen`: a unit of the session's system
//! runs it from its start, and it powers the machine off at once
//! ([`crate::power::panic_off`]) on
//!
//! - the chord, Ctrl+Alt+Backspace pressed twice within [`CHORD_WINDOW`] on
//!   one keyboard, at the desktop, the lock screen or a text console alike;
//! - a lid that closes: a switch's edge from open to closed. A lid that is
//!   closed already when its device appears (a laptop on a dock) ends
//!   nothing until it opens and closes again.
//!
//! It reads the kernel's input devices (`/dev/input/event*`), never a
//! desktop's, so it works under every desktop and none. Each device is
//! opened read-only, without access times, not grabbed (the desktop still
//! gets every key), and masked in the kernel (`EVIOCSMASK`) to the five keys
//! and the lid switch: no other key ever reaches this process. Devices that
//! have neither are closed again. No directory yet (before udev) is no
//! device yet. The directory is read again each
//! [`RESCAN`], for a keyboard plugged in later. It writes no file of its own:
//! a left-out device's line goes to the journal, and the sync before the power-off is the only write it causes.
//!
//! A device it cannot open or read is left out, with a line on standard
//! error, and the others still count: one odd device (an ACPI button, a
//! touchpad that refuses a request) must not end the session.
//!
//! It fails closed otherwise. Every error of the directory or the wait (the
//! kernel's `ENODEV`, `ENOENT` and `ENXIO` of a device that went away aside)
//! ends in the power-off: a listener that
//! could not read would leave the chord dead without a sign. A lost event
//! (`SYN_DROPPED`) reads the lid's state again, and a lid found closed that
//! was open counts as its edge. The unit's own failure, a start that did not
//! happen included, powers off too (`FailureAction=poweroff-force`).
//!
//! The card the operator carries: "the chord. If the screen is not dark
//! within 3 seconds, hold the power button." The hold leaves the
//! firmware's own record of a forced power-off, and the next start's
//! "the system was not shut down properly" notes on both systems.

use crate::power::{Power, panic_off};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The directory of the kernel's input devices.
pub const INPUT_DIR: &str = "/dev/input";
/// How far apart the chord's two presses may be.
pub const CHORD_WINDOW: Duration = Duration::from_secs(2);
/// How often the directory is read for new devices.
pub const RESCAN: Duration = Duration::from_secs(1);

/// `EV_SYN`, `EV_KEY` and `EV_SW` of `linux/input-event-codes.h`.
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_SW: u16 = 5;
/// `SYN_DROPPED`: the kernel's queue overflowed and events were lost.
pub const SYN_DROPPED: u16 = 3;
/// `SW_LID`.
pub const SW_LID: u16 = 0;
/// `KEY_BACKSPACE`.
pub const KEY_BACKSPACE: u16 = 14;
/// `KEY_LEFTCTRL` and `KEY_RIGHTCTRL`.
pub const CTRL: [u16; 2] = [29, 97];
/// `KEY_LEFTALT` and `KEY_RIGHTALT`.
pub const ALT: [u16; 2] = [56, 100];

/// What the devices show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// The device `dev` was opened, or read again after lost events: its
    /// lid's state (`Some(true)` closed), `None` for a device with no lid.
    State { dev: u64, lid: Option<bool> },
    /// An event of `dev`, at `at`.
    Event { dev: u64, kind: u16, code: u16, value: i32, at: Instant },
    /// The device `dev` went away.
    Gone { dev: u64 },
}

/// Where the devices come from: a seam for the tests.
pub trait Inputs {
    /// What the devices showed since the last call, waiting a little when
    /// nothing did. An error is any failure but a device that went away.
    fn next(&mut self) -> io::Result<Vec<Seen>>;
}

/// The keys held on each device, the chord's first press, and each lid.
#[derive(Debug, Default)]
pub struct Endings {
    held: BTreeMap<u64, BTreeSet<u16>>,
    chord: Option<Instant>,
    lid: BTreeMap<u64, bool>,
}

impl Endings {
    /// Take in `seen`: whether the session ends now.
    pub fn see(&mut self, seen: Seen) -> bool {
        match seen {
            Seen::State { dev, lid } => {
                self.held.remove(&dev);
                let Some(closed) = lid else {
                    self.lid.remove(&dev);
                    return false;
                };
                // An open lid found closed after lost events closed then.
                self.lid.insert(dev, closed) == Some(false) && closed
            }
            Seen::Gone { dev } => {
                self.held.remove(&dev);
                self.lid.remove(&dev);
                false
            }
            Seen::Event { dev, kind, code, value, at } => self.event(dev, kind, code, value, at),
        }
    }

    fn event(&mut self, dev: u64, kind: u16, code: u16, value: i32, at: Instant) -> bool {
        match (kind, code) {
            (EV_SW, SW_LID) => {
                let closed = value != 0;
                // A close the state did not see coming is a close too: only
                // a lid known to be closed already ends nothing.
                self.lid.insert(dev, closed) != Some(true) && closed
            }
            (EV_KEY, KEY_BACKSPACE) if value == 1 => {
                let held = self.held.get(&dev);
                let down =
                    |keys: [u16; 2]| held.is_some_and(|h| keys.iter().any(|k| h.contains(k)));
                if !(down(CTRL) && down(ALT)) {
                    return false;
                }
                if self.chord.is_some_and(|first| at.duration_since(first) <= CHORD_WINDOW) {
                    return true;
                }
                self.chord = Some(at);
                false
            }
            (EV_KEY, code) if CTRL.contains(&code) || ALT.contains(&code) => {
                let held = self.held.entry(dev).or_default();
                if value == 0 {
                    held.remove(&code);
                } else {
                    held.insert(code);
                }
                false
            }
            _ => false,
        }
    }
}

/// Listen to `inputs` until the chord, a lid's close or an error, then
/// power off through `power`: the power-off's error, if it returns at all.
pub fn listen<I: Inputs, P: Power + Clone + Send + 'static>(
    inputs: &mut I,
    power: &P,
) -> io::Error {
    let mut endings = Endings::default();
    loop {
        match inputs.next() {
            Ok(seen) => {
                if seen.into_iter().any(|s| endings.see(s)) {
                    return panic_off(power);
                }
            }
            Err(_) => return panic_off(power),
        }
    }
}

/// Say on standard error that the device `name` is left out, because of `e`.
fn skipped(name: &std::ffi::OsStr, e: &io::Error) {
    use std::io::Write;
    let line = format!("input device {} left out: {e}", name.to_string_lossy().escape_debug());
    match writeln!(io::stderr(), "{line}") {
        Ok(()) | Err(_) => {}
    }
}

/// Whether `e` says the device went away.
pub fn gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENOENT | libc::ENXIO))
}

/// The events in `bytes`, as `read` returned them from an event device:
/// each the type, code and value, the last eight bytes of a record of
/// `size` bytes (the time before them differs between the architectures).
pub fn decode(bytes: &[u8], size: usize) -> Vec<(u16, u16, i32)> {
    bytes
        .chunks_exact(size)
        .filter_map(|record| {
            let tail = record.get(size.checked_sub(8)?..)?;
            let kind = u16::from_ne_bytes([*tail.first()?, *tail.get(1)?]);
            let code = u16::from_ne_bytes([*tail.get(2)?, *tail.get(3)?]);
            let value = i32::from_ne_bytes(tail.get(4..8)?.try_into().ok()?);
            Some((kind, code, value))
        })
        .collect()
}

/// Whether bit `bit` is set in the kernel's bitmap `bits`.
pub fn bit(bits: &[u8], bit: u16) -> bool {
    bits.get(usize::from(bit / 8)).is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
}

/// A bitmap of `len` bytes with `bits` set.
pub fn bitmap(len: usize, bits: &[u16]) -> Vec<u8> {
    let mut map = vec![0u8; len];
    for b in bits {
        if let Some(byte) = map.get_mut(usize::from(b / 8)) {
            *byte |= 1 << (b % 8);
        }
    }
    map
}

/// The bytes of the kernel's key bitmap (`KEY_MAX` 0x2ff), its switch
/// bitmap (`SW_MAX` 0x10) and its type bitmap (`EV_MAX` 0x1f).
const KEY_BYTES: usize = 0x2ff / 8 + 1;
const SW_BYTES: usize = 0x10 / 8 + 1;
const EV_BYTES: usize = 0x1f / 8 + 1;

/// `struct input_mask` of `linux/input.h`.
#[repr(C)]
struct InputMask {
    kind: u32,
    codes_size: u32,
    codes_ptr: u64,
}

/// `ioctl(fd, request, arg)` on an event device.
#[allow(unsafe_code)]
fn ioctl(fd: &File, request: rustix::ioctl::Opcode, arg: *mut libc::c_void) -> io::Result<()> {
    // SAFETY: every caller passes a request of the evdev interface whose
    // size, encoded in the request, is the size of the buffer `arg` points
    // to, which lives for the call; the kernel reads or fills only that.
    let done = unsafe { libc::ioctl(fd.as_raw_fd(), request as _, arg) };
    if done < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `EVIOCGBIT(kind, len)`: the device's bitmap of the codes of `kind`
/// (the types for 0).
fn bits(fd: &File, kind: u8, len: usize) -> io::Result<Vec<u8>> {
    use rustix::ioctl::{Direction, opcode};
    let mut map = vec![0u8; len];
    let request = opcode::from_components(Direction::Read, b'E', 0x20 + kind, len);
    ioctl(fd, request, map.as_mut_ptr().cast())?;
    Ok(map)
}

/// The mask bitmap `codes` padded with zeros to whole `long`s: the kernel
/// refuses (EINVAL) a mask whose size is not a multiple of `sizeof(long)`
/// (evdev's `bits_from_user`), as the type and switch masks would be.
pub fn mask_bytes(codes: &[u8]) -> Vec<u8> {
    let word = std::mem::size_of::<libc::c_long>();
    let mut padded = codes.to_vec();
    padded.resize(codes.len().div_ceil(word) * word, 0);
    padded
}

/// `EVIOCSMASK`: only the codes `codes` of `kind` reach this reader.
fn mask(fd: &File, kind: u16, codes: &[u8]) -> io::Result<()> {
    let mut codes = mask_bytes(codes);
    let mut mask = InputMask {
        kind: u32::from(kind),
        codes_size: u32::try_from(codes.len()).map_err(io::Error::other)?,
        codes_ptr: codes.as_mut_ptr() as u64,
    };
    let request = rustix::ioctl::opcode::write::<InputMask>(b'E', 0x93);
    ioctl(fd, request, std::ptr::from_mut(&mut mask).cast())
}

/// The lid's state: whether `SW_LID` is set in `EVIOCGSW`.
fn lid_closed(fd: &File) -> io::Result<bool> {
    use rustix::ioctl::{Direction, opcode};
    let mut map = vec![0u8; SW_BYTES];
    ioctl(
        fd,
        opcode::from_components(Direction::Read, b'E', 0x1b, SW_BYTES),
        map.as_mut_ptr().cast(),
    )?;
    Ok(bit(&map, SW_LID))
}

/// Ready an opened device: `None` when it has neither the keys nor a lid,
/// otherwise masked to them, with its lid's state.
fn ready(fd: &File) -> io::Result<Option<Option<bool>>> {
    let types = bits(fd, 0, EV_BYTES)?;
    let keys = bit(&types, EV_KEY) && bit(&bits(fd, 1, KEY_BYTES)?, KEY_BACKSPACE);
    let lid = bit(&types, EV_SW) && bit(&bits(fd, 5, SW_BYTES)?, SW_LID);
    if !keys && !lid {
        return Ok(None);
    }
    mask(fd, EV_SYN, &bitmap(EV_BYTES, &[EV_SYN, EV_KEY, EV_SW]))?;
    let wanted: Vec<u16> = CTRL.into_iter().chain(ALT).chain([KEY_BACKSPACE]).collect();
    mask(fd, EV_KEY, &bitmap(KEY_BYTES, &wanted))?;
    mask(fd, EV_SW, &bitmap(SW_BYTES, &[SW_LID]))?;
    Ok(Some(if lid { Some(lid_closed(fd)?) } else { None }))
}

/// The kernel's input devices.
pub struct Devices {
    dir: PathBuf,
    open: BTreeMap<OsString, (u64, File)>,
    passed: BTreeSet<OsString>,
    next_id: u64,
    scanned: Option<Instant>,
}

impl Devices {
    /// The devices of the directory `dir`, none opened yet.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            open: BTreeMap::new(),
            passed: BTreeSet::new(),
            next_id: 0,
            scanned: None,
        }
    }

    /// Open the devices that appeared, forget those that went.
    fn rescan(&mut self, seen: &mut Vec<Seen>) -> io::Result<()> {
        let mut names = BTreeSet::new();
        // No directory yet is no device yet: the unit starts before udev
        // and the first input driver, so it waits for them as for a
        // keyboard plugged in later. Any other error refuses.
        let entries = match std::fs::read_dir(&self.dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            entries => Some(entries?),
        };
        for entry in entries.into_iter().flatten() {
            let name = entry?.file_name();
            if name.as_encoded_bytes().starts_with(b"event") {
                names.insert(name);
            }
        }
        self.passed.retain(|name| names.contains(name));
        let left: Vec<OsString> =
            self.open.keys().filter(|n| !names.contains(*n)).cloned().collect();
        for name in left {
            if let Some((dev, _)) = self.open.remove(&name) {
                seen.push(Seen::Gone { dev });
            }
        }
        for name in names {
            if self.open.contains_key(&name) || self.passed.contains(&name) {
                continue;
            }
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    libc::O_NONBLOCK | libc::O_NOATIME | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
                .open(self.dir.join(&name));
            let ready = opened.and_then(|fd| Ok((ready(&fd)?, fd)));
            match ready {
                Ok((Some(lid), fd)) => {
                    self.next_id += 1;
                    seen.push(Seen::State { dev: self.next_id, lid });
                    self.open.insert(name, (self.next_id, fd));
                }
                Ok((None, _)) => {
                    self.passed.insert(name);
                }
                Err(e) if gone(&e) => {}
                Err(e) => {
                    // A device this program cannot read is left out, and
                    // said: it ends nothing, the others still do.
                    skipped(&name, &e);
                    self.passed.insert(name);
                }
            }
        }
        Ok(())
    }

    /// Read every event `fd` holds.
    fn drain(dev: u64, fd: &File, seen: &mut Vec<Seen>) -> io::Result<()> {
        let size = std::mem::size_of::<libc::input_event>();
        let mut buf = vec![0u8; size * 64];
        loop {
            let read = match rustix::io::read(fd, &mut buf[..]) {
                Ok(read) => read,
                Err(rustix::io::Errno::AGAIN) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            let at = Instant::now();
            let bytes =
                buf.get(..read).ok_or_else(|| io::Error::other("a read past its buffer"))?;
            for (kind, code, value) in decode(bytes, size) {
                if kind == EV_SYN && code == SYN_DROPPED {
                    seen.push(Seen::State { dev, lid: Self::lid_again(fd)? });
                } else {
                    seen.push(Seen::Event { dev, kind, code, value, at });
                }
            }
            if read == 0 {
                return Err(io::Error::from_raw_os_error(libc::ENODEV));
            }
        }
    }

    /// The lid's state read again after lost events, `None` for no lid.
    fn lid_again(fd: &File) -> io::Result<Option<bool>> {
        let has = bit(&bits(fd, 0, EV_BYTES)?, EV_SW) && bit(&bits(fd, 5, SW_BYTES)?, SW_LID);
        if has { lid_closed(fd).map(Some) } else { Ok(None) }
    }
}

impl Inputs for Devices {
    fn next(&mut self) -> io::Result<Vec<Seen>> {
        let mut seen = Vec::new();
        if self.scanned.is_none_or(|at| at.elapsed() >= RESCAN) {
            self.rescan(&mut seen)?;
            self.scanned = Some(Instant::now());
        }
        let ready: Vec<bool> = {
            use rustix::event::{PollFd, PollFlags, Timespec, poll};
            let mut fds: Vec<PollFd<'_>> =
                self.open.values().map(|(_, fd)| PollFd::new(fd, PollFlags::IN)).collect();
            let wait = Timespec { tv_sec: 0, tv_nsec: 250_000_000 };
            match poll(&mut fds, Some(&wait)) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => return Ok(seen),
                Err(e) => return Err(e.into()),
            }
            fds.iter().map(|fd| !fd.revents().is_empty()).collect()
        };
        let mut gone_names = Vec::new();
        for ((name, (dev, fd)), ready) in self.open.iter().zip(ready) {
            if !ready {
                continue;
            }
            match Self::drain(*dev, fd, &mut seen) {
                Ok(()) => {}
                Err(e) if gone(&e) => gone_names.push((name.clone(), *dev, false)),
                Err(e) => {
                    skipped(name, &e);
                    gone_names.push((name.clone(), *dev, true));
                }
            }
        }
        for (name, dev, skip) in gone_names {
            self.open.remove(&name);
            if skip {
                self.passed.insert(name);
            }
            seen.push(Seen::Gone { dev });
        }
        Ok(seen)
    }
}

#[cfg(test)]
#[path = "endings_tests.rs"]
mod tests;
