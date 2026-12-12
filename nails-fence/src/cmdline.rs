// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden kernel's command line: one constant, followed by nothing but
//! words that only select output. The entry composes it from the decoy's
//! own command line, and `nails-init` checks `/proc/cmdline` against it
//! word by word before anything else, so a word such as `dm-mod.create=`,
//! which would map a device before `/init` runs, never boots a session.
//!
//! The constant turns off EFI runtime services and the ERST store (both
//! survive a power-off), zeroes freed memory, forbids a second kexec and
//! hibernation, keeps a built-in md from scanning the disks, keeps systemd
//! from opening a crypttab, reading an fstab or mounting a GPT partition of
//! its own, and from writing saved backlight and radio states back into
//! the firmware, lets no pstore backend register, halts on a panic instead
//! of rebooting into the decoy, and on an oops instead of running on
//! damaged. It turns DMA translation on where the machine has an IOMMU
//! (Intel's by its word; AMD's is on unless told otherwise), with no
//! passthrough domain and with every unmapping flushed from the IOMMU at
//! once, so that a device still writing through a buffer of the decoy's,
//! or one freed since, faults instead of writing the session's memory; a
//! machine without an IOMMU has no such guard. And it keeps from loading the NVIDIA
//! drivers, the firmware-attributes class (so no driver that writes
//! firmware settings through it can load) and Google's SMI firmware
//! variables.
//!
//! The `module_blacklist=` word ends in the storage form ([`STORAGE`]): the
//! NVMe driver and the VMD driver stay unloaded unless the hidden disk needs
//! them, so the hidden kernel binds no NVMe controller but the hidden
//! disk's (invariant 9). It stays one word, since a second
//! `module_blacklist=` would replace the first.
//!
//! A hidden system that is not a Nix profile (a clone of the decoy's own
//! system) boots with [`LOCKDOWN`] right after that word. Arch leaves its
//! kernel unlocked even under Secure Boot, so the word is what keeps root
//! in such a session from writing kernel memory or loading an unsigned
//! module. Debian, Ubuntu, Fedora and Arch sign their kernels' modules with
//! a key built into the kernel, so their modules still load. A Nix profile
//! boots without it: its out-of-tree modules carry no signature.

use crate::invalid;
use std::io;

/// The words every hidden kernel boots with, in this order.
pub const HIDDEN: &str = "efi=noruntime erst_disable init_on_free=1 \
    sysctl.kernel.kexec_load_disabled=1 nohibernate raid=noautodetect luks=no fstab=no \
    systemd.gpt_auto=0 systemd.restore_state=0 pstore.backend=none panic=0 oops=panic \
    intel_iommu=on iommu.passthrough=0 iommu.strict=1 \
    module_blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm,nouveau,\
    firmware_attributes_class,gsmi";

/// The ends the constant's last word may have: both drivers kept from
/// loading (the hidden disk is no NVMe drive), the VMD driver only (an NVMe
/// drive not behind VMD), or neither (an NVMe drive behind VMD).
pub const STORAGE: [&str; 3] = [",nvme,vmd", ",vmd", ""];

/// The word every hidden system but a Nix profile boots with.
pub const LOCKDOWN: &str = "lockdown=integrity";

/// The init of a Nix system profile, as the hidden system starts it.
pub const PROFILE_INIT: &str = "/nix/var/nix/profiles/system/init";

/// Whether the hidden system that starts `init` boots with [`LOCKDOWN`]:
/// every one but a Nix profile's.
pub fn locks_down(init: &str) -> bool {
    init != PROFILE_INIT
}

/// Whether `word` only selects output: `quiet`, `loglevel=<0-7>` or
/// `console=tty<letters><digits>[,<letters and digits>]`.
pub fn is_output(word: &str) -> bool {
    if let Some(level) = word.strip_prefix("loglevel=") {
        return matches!(level.as_bytes(), [b'0'..=b'7']);
    }
    let Some(console) = word.strip_prefix("console=tty") else {
        return word == "quiet";
    };
    let (device, options) = match console.split_once(',') {
        Some((device, options)) => (device, Some(options)),
        None => (console, None),
    };
    let digits = device.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let plain = |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric());
    plain(digits) && digits.chars().all(|c| c.is_ascii_digit()) && options.is_none_or(plain)
}

/// The hidden command line for a decoy booted with `decoy`, a hidden disk
/// that needs the storage form `storage`, one of [`STORAGE`], and a hidden
/// system that starts `init`: the constant, [`LOCKDOWN`] where
/// [`locks_down`] says so, then the decoy's output words in their order,
/// and no other word.
pub fn compose(decoy: &str, storage: &str, init: &str) -> String {
    let output = decoy.split_ascii_whitespace().filter(|word| is_output(word));
    let constant = format!("{HIDDEN}{storage}");
    let lockdown = locks_down(init).then_some(LOCKDOWN);
    std::iter::once(constant.as_str()).chain(lockdown).chain(output).collect::<Vec<_>>().join(" ")
}

/// What a checked command line holds besides the constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Line {
    /// The storage form, one of [`STORAGE`].
    pub storage: &'static str,
    /// Whether [`LOCKDOWN`] follows the constant.
    pub lockdown: bool,
}

/// Refuse a command line (as `/proc/cmdline` holds it) that is not the
/// constant's words in order, its last in one of the storage forms, then
/// [`LOCKDOWN`] or not, followed by output words only. Which forms it has.
pub fn check(actual: &str) -> io::Result<Line> {
    let mut words = actual.split_ascii_whitespace();
    let (head, last) = HIDDEN.rsplit_once(' ').ok_or_else(|| invalid(HIDDEN))?;
    for want in head.split(' ') {
        if words.next() != Some(want) {
            return Err(invalid(format!("a command line without {want}")));
        }
    }
    let end = words.next().and_then(|word| word.strip_prefix(last));
    let storage = STORAGE.into_iter().find(|storage| end == Some(*storage));
    let storage = storage.ok_or_else(|| invalid(format!("a command line without {last}")))?;
    let mut words = words.peekable();
    let lockdown = words.next_if_eq(&LOCKDOWN).is_some();
    match words.find(|word| !is_output(word)) {
        Some(word) => Err(invalid(format!("the command-line word {word}"))),
        None => Ok(Line { storage, lockdown }),
    }
}

#[cfg(test)]
#[path = "cmdline_tests.rs"]
mod tests;
