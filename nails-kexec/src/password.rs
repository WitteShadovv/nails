// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden system's own login passwords, which `init` asks for.
//!
//! Each hidden account gets a password of its own, asked twice. One that
//! opens an account of the decoy, by the decoy's `/etc/shadow` and crypt(3)'s
//! schemes, is refused: someone who knows the decoy's password must not get
//! into the hidden system with it, and a hidden password the decoy also takes
//! would tie the two together. A decoy hash in a scheme this program cannot
//! check refuses as well. Only the new password's yescrypt hash is written,
//! into the volume. The clear text lives in buffers this program wipes once
//! the hash is made, in the memory `init` has locked and kept out of dumps.

use crate::Refusal;
use crate::nix_run::Stop;
use std::io;
use std::path::Path;

/// The longest password read, in bytes: libxcrypt refuses 512 and more, so
/// a longer one could never open the account.
pub const MAX: usize = 511;

/// Where the hidden system reads each account's hash, by name (the module
/// `init-passwords.nix` names the same place).
pub const DIR: &str = "etc/nails/passwords";

/// How often a refused password is asked again.
pub const TRIES: u32 = 3;

/// A buffer of clear text, wiped when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    /// The secret `bytes`, which it takes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        let capacity = self.0.capacity();
        self.0.resize(capacity, 0);
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

/// The decoy's accounts and their hashes, from `/etc/shadow`'s text: each
/// line's second field, a lock's leading `!` taken off. A field with no hash
/// (empty, `*`, `!`, `!!`) opens nothing with a password and is left out.
pub fn decoy_hashes(shadow: &str) -> Vec<(&str, &str)> {
    shadow
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            let hash = fields.next()?.trim_start_matches('!');
            (!hash.is_empty() && !hash.starts_with('*')).then_some((name, hash))
        })
        .collect()
}

/// Whether `password` opens `hash`; `None` for a scheme this program cannot
/// check (yescrypt, SHA-512 and SHA-256 crypt only), and for a hash of those
/// schemes its verifier does not read. libxcrypt takes forms the verifiers
/// refuse (an empty salt, salt characters outside their alphabet), so only
/// the verifier's "wrong password" means the password does not open it.
pub fn opens(password: &[u8], hash: &str) -> Option<bool> {
    use yescrypt::PasswordVerifier;
    let verified = if hash.starts_with("$y$") {
        yescrypt::Yescrypt::default().verify_password(password, hash)
    } else if hash.starts_with("$6$") || hash.starts_with("$5$") {
        sha_crypt::ShaCrypt::default().verify_password(password, hash)
    } else {
        return None;
    };
    match verified {
        Ok(()) => Some(true),
        Err(yescrypt::password_hash::Error::PasswordInvalid) => Some(false),
        Err(_) => None,
    }
}

fn refused(text: impl Into<String>) -> Refusal {
    Refusal::new("init-password", text)
}

/// Refuse the password typed as `first` and `second` for `account` unless
/// both are the same, not empty, and open no account of the decoy's `shadow`.
pub fn accept(account: &str, first: &Secret, second: &Secret, shadow: &str) -> Result<(), Refusal> {
    if first.bytes() != second.bytes() {
        return Err(refused(format!("the two passwords for {account} differ")));
    }
    if first.bytes().is_empty() {
        return Err(refused(format!("the password for {account} is empty")));
    }
    match against_decoy(first.bytes(), shadow) {
        Ok(()) => Ok(()),
        Err(Decoy::Opens(name)) => Err(refused(format!(
            "the password for {account} opens this computer's account {name}: choose another"
        ))),
        Err(Decoy::Unchecked(name)) => Err(refused(format!(
            "this computer's account {name} has a password hash this program cannot \
             compare with (yescrypt, SHA-512 or SHA-256 crypt only)"
        ))),
    }
}

/// The account of the decoy that keeps an answer from being taken.
pub enum Decoy<'a> {
    /// The answer opens it.
    Opens(&'a str),
    /// Its hash is one this program cannot compare with.
    Unchecked(&'a str),
}

/// Refuse `typed` when it opens an account of the decoy's `shadow`, or may:
/// the comparison both `init`s make.
pub fn against_decoy<'a>(typed: &[u8], shadow: &'a str) -> Result<(), Decoy<'a>> {
    for (name, hash) in decoy_hashes(shadow) {
        match opens(typed, hash) {
            Some(false) => {}
            Some(true) => return Err(Decoy::Opens(name)),
            None => return Err(Decoy::Unchecked(name)),
        }
    }
    Ok(())
}

/// Refuse before any password is typed when the decoy's `shadow` holds a
/// hash this program cannot compare with: no answer could be taken.
pub fn comparable(shadow: &str) -> Result<(), Refusal> {
    for (name, hash) in decoy_hashes(shadow) {
        // Any word tells whether the verifier reads the hash; the hash's own
        // text is at hand and is no password.
        if opens(hash.as_bytes(), hash).is_none() {
            return Err(refused(format!(
                "this computer's account {name} has a password hash this program cannot \
                 compare with (yescrypt, SHA-512 or SHA-256 crypt only)"
            )));
        }
    }
    Ok(())
}

/// The yescrypt hash of `password`, with a random salt.
pub fn hash(password: &Secret) -> Result<String, Refusal> {
    use yescrypt::PasswordHasher;
    yescrypt::Yescrypt::default()
        .hash_password(password.bytes())
        .map(|hash| hash.to_string())
        .map_err(|e| refused(format!("cannot hash the password: {e}")))
}

/// The decoy's `/etc/shadow` at `path`, read without dating its access: a
/// read of the decoy's files must write nothing on its disk.
pub fn read_shadow(path: &Path) -> Result<String, Refusal> {
    let bytes = nails_sys::decoy::read(path);
    let text = bytes.and_then(|bytes| String::from_utf8(bytes).map_err(io::Error::other));
    text.map_err(|e| refused(format!("cannot read {}: {e}", path.display())))
}

/// How a password is read after a prompt, until a signal sets the flag.
pub type Ask = dyn Fn(&str, &Stop) -> io::Result<Secret>;

/// Read one line from standard input after `prompt` on standard error
/// ([`ask_on`]).
pub fn ask(prompt: &str, stop: &Stop) -> io::Result<Secret> {
    stop.noted(|| ask_on(rustix::stdio::stdin(), prompt, stop))
}

/// Read one line from `input` after `prompt` on standard error. Where
/// `input` is a terminal, without its echo and with Ctrl+C read as a byte
/// that cancels, so that the terminal is always set back as it was. At most
/// [`MAX`] bytes, read one at a time into a buffer that never grows, so no
/// copy of the clear text is left behind. A signal that sets `stop` ends the
/// wait, and the terminal is set back then too.
pub fn ask_on(input: rustix::fd::BorrowedFd<'_>, prompt: &str, stop: &Stop) -> io::Result<Secret> {
    use rustix::termios::{OptionalActions, tcgetattr, tcsetattr};
    use std::io::Write;
    let saved = tcgetattr(input).ok();
    if let Some(saved) = &saved {
        let mut quiet = saved.clone();
        quiet_modes(&mut quiet);
        tcsetattr(input, OptionalActions::Flush, &quiet)?;
    }
    match write!(io::stderr(), "{prompt}") {
        Ok(()) | Err(_) => {}
    }
    let read = read_line(|byte| {
        typed(input, stop)?;
        Ok(rustix::io::read(input, byte)?)
    });
    if let Some(saved) = &saved {
        tcsetattr(input, OptionalActions::Flush, saved)?;
        match writeln!(io::stderr()) {
            Ok(()) | Err(_) => {}
        }
    }
    read
}

/// Wait until `input` has something to read, or fail once `stop` is set.
fn typed(input: rustix::fd::BorrowedFd<'_>, stop: &Stop) -> io::Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let tick = Timespec { tv_sec: 0, tv_nsec: 100_000_000 };
    while !stop.is_set() {
        match poll(&mut [PollFd::new(&input, PollFlags::IN)], Some(&tick)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
    }
    Err(io::Error::new(io::ErrorKind::Interrupted, "stopped by a signal"))
}

/// The byte a terminal gives for Ctrl+C without its signal.
pub const INTERRUPT: u8 = 0x03;

/// The terminal's modes while a password is typed: canonical and without
/// echo, which Linux treats as password entry (it wipes the line it hands
/// over and keeps it out of the TTY audit). No signal for Ctrl+C: it is a
/// byte that also ends the line, so the read returns it at once and cancels,
/// and the terminal is always set back, with what was typed after flushed.
pub fn quiet_modes(termios: &mut rustix::termios::Termios) {
    use rustix::termios::{LocalModes, SpecialCodeIndex};
    termios.local_modes.remove(LocalModes::ECHO | LocalModes::ISIG);
    termios.local_modes.insert(LocalModes::ICANON);
    termios.special_codes[SpecialCodeIndex::VEOL] = INTERRUPT;
}

/// Why both `init`s refuse a NUL byte in a password: `chpasswd` and the
/// programs one logs in with read C strings, which end there.
pub const NUL_BYTE: &str = "the password holds a NUL byte (Ctrl+Space or Ctrl+@)";

/// A line read by `read`, one byte at a time, into a buffer of [`MAX`] bytes.
pub fn read_line(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> io::Result<Secret> {
    let mut line = Secret::new(Vec::with_capacity(MAX));
    let mut byte = [0u8; 1];
    let ended = loop {
        match read(&mut byte) {
            Err(e) => break Err(e),
            Ok(0) if line.0.is_empty() => {
                break Err(io::Error::new(io::ErrorKind::UnexpectedEof, "no password"));
            }
            Ok(0) => break Ok(()),
            Ok(_) if byte[0] == b'\n' => break Ok(()),
            Ok(_) if byte[0] == INTERRUPT => {
                break Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            Ok(_) if byte[0] == 0 => {
                break Err(io::Error::new(io::ErrorKind::InvalidInput, NUL_BYTE));
            }
            Ok(_) if line.0.len() == MAX => {
                break Err(io::Error::new(io::ErrorKind::InvalidInput, "password too long"));
            }
            Ok(_) => line.0.push(byte[0]),
        }
    };
    byte.fill(0);
    std::hint::black_box(&byte);
    ended.map(|()| line)
}

/// The accounts `init`'s evaluation listed, one name per line, each a plain
/// user name.
pub fn accounts(listed: &str) -> Result<Vec<String>, Refusal> {
    let names: Vec<String> = listed.lines().map(str::to_string).collect();
    let plain = |name: &String| {
        name.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
    };
    if names.is_empty() {
        return Err(refused("the configuration's accounts could not be read"));
    }
    if let Some(name) = names.iter().find(|name| !plain(name)) {
        return Err(refused(format!(
            "the account {name:?} has a name this program does not take: lower-case letters, \
             digits, _ and -, starting with a letter or _, at most 32"
        )));
    }
    Ok(names)
}

/// The Nix list of `names`, for the wrapper's `accounts.nix`.
pub fn nix_list(names: &[String]) -> String {
    let quoted: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
    format!("[ {} ]\n", quoted.join(" "))
}

/// Write `hash` as `name`'s file in `volume`, readable by root alone.
pub fn write_hash(
    volume: &crate::volume_files::Top,
    name: &str,
    hash: &str,
) -> Result<(), Refusal> {
    let fail = |e: io::Error| refused(format!("cannot write the password's hash: {e}"));
    // Resolved below the volume's top, as every write of init: no link on
    // the way, the directory root's alone, the file written whole and
    // flushed under a name of its own, then renamed over the old one.
    volume.dir_with_mode(DIR, 0o700).map_err(fail)?;
    volume.write(DIR, name, format!("{hash}\n").as_bytes(), 0o600).map_err(fail)
}

#[cfg(test)]
#[path = "password_tests.rs"]
pub(crate) mod tests;
