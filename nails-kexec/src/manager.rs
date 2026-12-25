// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! systemd's own socket, for the one call the restart's first unit makes
//! while the system goes down.
//!
//! By then the message bus may have stopped (Arch, Fedora and NixOS stop it, Ubuntu
//! does not), so `busctl` has nobody to talk to. `systemctl` talks to this
//! socket, but `systemctl stop` also asks whether the unit's files changed,
//! for which systemd lists directories and dates them. So the call is made
//! here: the D-Bus greeting as root, then `StopUnit`, with no answer asked
//! for. Whoever calls looks at the units to see what came of it.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// The socket, which `systemctl` uses as root.
pub const SOCKET: &str = "/run/systemd/private";

/// How long systemd has for one step of the greeting.
const ANSWER: Duration = Duration::from_secs(3);

/// The longest answer to the greeting: `OK` and an id of 32 digits.
const GREETING: usize = 64;

/// A connection to systemd that has been greeted.
#[derive(Debug)]
pub struct Manager {
    stream: UnixStream,
    serial: u32,
}

impl Manager {
    /// Connect to `socket` as this process's user.
    pub fn connect(socket: &Path) -> io::Result<Self> {
        let mut stream = UnixStream::connect(socket)?;
        stream.set_read_timeout(Some(ANSWER))?;
        stream.set_write_timeout(Some(ANSWER))?;
        // The number's digits, each as the two of its code.
        let user = rustix::process::geteuid().as_raw().to_string();
        let user: String = user.bytes().map(|digit| format!("{digit:02x}")).collect();
        stream.write_all(format!("\0AUTH EXTERNAL {user}\r\n").as_bytes())?;
        let mut said = Vec::new();
        while !said.ends_with(b"\r\n") {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte)?;
            said.extend(byte);
            if said.len() > GREETING {
                return Err(io::Error::other("systemd's greeting does not end"));
            }
        }
        if !said.starts_with(b"OK ") {
            return Err(io::Error::other("systemd does not take the greeting"));
        }
        stream.write_all(b"BEGIN\r\n")?;
        Ok(Self { stream, serial: 0 })
    }

    /// Ask systemd to stop `unit`. A call that reaches it together with the
    /// end of the greeting waits there for the next one, so ask again until
    /// the unit is gone: a second stop joins the first.
    pub fn stop(&mut self, unit: &str) -> io::Result<()> {
        self.serial += 1;
        self.stream.write_all(&stop_call(self.serial, unit)?)
    }
}

/// D-Bus's codes of the header's fields.
const PATH: u8 = 1;
const INTERFACE: u8 = 2;
const MEMBER: u8 = 3;
const DESTINATION: u8 = 6;
const SIGNATURE: u8 = 8;

/// The message that calls `StopUnit(unit, "replace")`: little-endian, a method
/// call that expects no reply, version 1.
fn stop_call(serial: u32, unit: &str) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    string(&mut body, unit)?;
    string(&mut body, "replace")?;
    let mut fields = Vec::new();
    for (code, kind, value) in [
        (PATH, b'o', "/org/freedesktop/systemd1"),
        (INTERFACE, b's', "org.freedesktop.systemd1.Manager"),
        (MEMBER, b's', "StopUnit"),
        (DESTINATION, b's', "org.freedesktop.systemd1"),
    ] {
        pad(&mut fields, 8);
        fields.extend([code, 1, kind, 0]);
        string(&mut fields, value)?;
    }
    pad(&mut fields, 8);
    fields.extend([SIGNATURE, 1, b'g', 0, 2, b's', b's', 0]);
    let mut message = vec![b'l', 1, 1, 1];
    message.extend(size(&body)?);
    message.extend(serial.to_le_bytes());
    message.extend(size(&fields)?);
    message.extend(fields);
    pad(&mut message, 8);
    message.extend(body);
    Ok(message)
}

/// The length of `bytes` as D-Bus writes it.
fn size(bytes: &[u8]) -> io::Result<[u8; 4]> {
    u32::try_from(bytes.len()).map(u32::to_le_bytes).map_err(io::Error::other)
}

/// Fill `to` up to a multiple of `boundary`. The fields start at a multiple of
/// eight in the message, so their own boundaries are the message's.
fn pad(to: &mut Vec<u8>, boundary: usize) {
    to.resize(to.len().next_multiple_of(boundary), 0);
}

/// Add `text` as a D-Bus string or path.
fn string(to: &mut Vec<u8>, text: &str) -> io::Result<()> {
    pad(to, 4);
    to.extend(size(text.as_bytes())?);
    to.extend(text.as_bytes());
    to.push(0);
    Ok(())
}

#[cfg(test)]
#[path = "manager_tests.rs"]
mod tests;
