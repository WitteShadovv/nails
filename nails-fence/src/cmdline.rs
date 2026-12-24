// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden kernel's command line: one constant, followed by nothing but
//! words that only select output. The entry composes it from the decoy's
//! own command line, and `nails-init` checks `/proc/cmdline` against it
//! word by word before anything else, so a word such as `dm-mod.create=`,
//! which would map a device before `/init` runs, never boots a session.
//!
//! The constant turns off EFI runtime services and the ERST store (both
//! survive a power-off), zeroes freed memory, leaves Ctrl+Alt+Del to PID 1
//! from before `/init` starts (a kernel boots with the keys as an immediate
//! restart of its own, which would hand the keys in memory to the decoy's
//! boot while nails-init runs; nails-init takes no signal for them, and
//! systemd makes them a power-off), forbids a second kexec and
//! hibernation, keeps a built-in md from scanning the disks, keeps systemd
//! from opening a crypttab, reading an fstab or mounting a GPT partition of
//! its own, and from writing saved backlight and radio states back into
//! the firmware, lets no pstore backend register, keeps the IPMI driver from
//! writing a panic event into a BMC's event log (`panic_op`, see
//! nails-sys's `crash_store`; a built-in driver reads the word at boot,
//! a module modprobe loads from `/proc/cmdline`), halts on a panic instead
//! of rebooting into the decoy, and on an oops instead of running on
//! damaged. It turns DMA translation on where the machine has an IOMMU
//! (Intel's by its word; AMD's is on unless told otherwise), with no
//! passthrough default domain and with every unmapping flushed from the
//! IOMMU at once, so that a device still writing through a buffer of the
//! decoy's, or one freed since, faults instead of writing the session's
//! memory; a machine without an IOMMU has no such guard. On AMD a
//! PASID-capable device, a Radeon iGPU for one, would still get a
//! passthrough domain up to Linux 7.3: `amd_iommu=force_isolation` is what
//! keeps it translated there. The word is one flag that only the AMD IOMMU
//! driver reads, so a machine with Intel's IOMMU or with none runs as
//! without it. It hides a device's PASID, PRI and ATS from the IOMMU
//! driver: AMD's NPU driver (amdxdna) asks for a PASID and does not work
//! in the session as it comes; amdgpu asks the IOMMU for none, but
//! translated graphics without ATS can flicker on some laptops with
//! integrated graphics (the driver's remedy is its `sg_display=0`, set in
//! the volume's system, since no such word is carried). From Linux 7.4 on
//! the word no longer covers AMD graphics, which get a passthrough domain
//! whatever these words are, so a hidden kernel that new would have no
//! such guard for them: the entry refuses to start one on a machine with
//! such graphics. And it keeps from loading the NVIDIA
//! drivers, the firmware-attributes class (so no driver that writes
//! firmware settings through it can load), Google's SMI firmware variables
//! and the two pvpanic drivers, through which a QEMU guest tells its host
//! that its kernel panicked. No Debian, Ubuntu, Fedora or Arch kernel
//! builds either in, and NixOS's builds neither.
//!
//! [`CLAIM`] gives every NVIDIA PCI function (vendor `10de`, any device) to
//! `pci-stub`, a driver that drives nothing, whenever the function comes:
//! at the kernel's scan, at a rescan, or hot-plugged. The PCI core offers a
//! new function to the drivers in the order they registered, and a match
//! binds it, so the stub wins over every driver that registers after it:
//! built in, it registers before every other device driver that could match
//! (`drivers/pci` links first); as a module, nails-init loads it before any
//! other. The entry refuses a kernel whose stub is a module while a driver
//! that matches an NVIDIA function is built in. A function nails-init
//! keeps from every driver (`nobind`) stays unbound.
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
//!
//! The decoy's words that set a storage driver's parameter the hidden disk
//! may need are carried too ([`CARRIED`]): exact parameter names, each
//! with a value grammar, so a quote or any other word is dropped. A built-in
//! driver reads them from the command line, a module modprobe loads later
//! from `/proc/cmdline`, and one nails-init loads gets them as its load
//! parameters ([`params`]). So are the words that choose how udev names the
//! network cards: systemd-networkd makes a stable link-local address, and
//! NetworkManager the number in its DHCPv6 requests, from the card's name,
//! so a session that names it otherwise looks like another computer on the
//! network. The kernel itself reads none of them. No input driver's word is
//! carried
//! (`i8042.debug` and `i8042.unmask_kbd_data` would log keystrokes).

use crate::{invalid, refuse};
use std::io;

/// The words every hidden kernel boots with, in this order.
pub const HIDDEN: &str = "efi=noruntime erst_disable init_on_free=1 sysctl.kernel.ctrl-alt-del=0 \
    sysctl.kernel.kexec_load_disabled=1 nohibernate raid=noautodetect luks=no fstab=no \
    systemd.gpt_auto=0 systemd.restore_state=0 pstore.backend=none ipmi_msghandler.panic_op=none \
    panic=0 oops=panic intel_iommu=on amd_iommu=force_isolation iommu.passthrough=0 iommu.strict=1 \
    pci_stub.ids=10de:ffffffff module_blacklist=nvidia,nvidia_drm,nvidia_modeset,nvidia_uvm,\
    nouveau,nova_core,nova_drm,pvpanic_mmio,pvpanic_pci,firmware_attributes_class,gsmi";

/// The word that gives every NVIDIA function to `pci-stub` (a word of
/// [`HIDDEN`]).
pub const CLAIM: &str = "pci_stub.ids=10de:ffffffff";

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
    let (device, options) = console.split_once(',').map_or((console, None), |(d, o)| (d, Some(o)));
    let digits = device.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let plain = |text: &str| !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric());
    plain(digits) && digits.chars().all(|c| c.is_ascii_digit()) && options.is_none_or(plain)
}

/// The carried words: a storage driver's parameter or how udev names the
/// network cards, by its name as the kernel reads it (dashes are
/// underscores), the bytes its value may hold (no quote, no backslash, no
/// space) and their most: 9 digits keep a number inside the driver's range,
/// so it never fails after the kexec. `net.ifnames` takes systemd's words for
/// yes and no.
pub const CARRIED: [(&str, &[u8], usize); 8] = [
    ("usb_storage.quirks", LIST, 64),
    ("usbcore.quirks", LIST, 64),
    ("libata.force", LIST, 64),
    ("nvme_core.default_ps_max_latency_us", DIGITS, 9),
    ("nvme_core.io_timeout", DIGITS, 9),
    ("net.ifnames", b"01aeflnorstuyAEFLNORSTUY", 5), // pragma: allowlist secret
    ("net.naming_scheme", b"abcdefghijklmnopqrstuvwxyz0123456789.-", 32),
    ("biosdevname", b"01", 1),
];
const DIGITS: &[u8] = b"0123456789";
/// Quirk and force lists: `046d:c52b:u,...`, `1.00:noncq,3gbps`.
const LIST: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz:.,";

/// The name of `word`'s parameter as the kernel reads it and its value,
/// when `word` is carried.
fn carried(word: &str) -> Option<(String, &str)> {
    // Alone, this word means yes.
    let word = if word == "net.ifnames" { "net.ifnames=1" } else { word };
    let (name, value) = word.split_once('=').map(|(n, v)| (n.replace('-', "_"), v))?;
    let &(_, set, most) = CARRIED.iter().find(|(carried, ..)| *carried == name)?;
    let fits = (1..=most).contains(&value.len()) && value.bytes().all(|b| set.contains(&b));
    fits.then_some((name, value))
}

/// Whether the entry carries the decoy's `word` into the hidden command line:
/// a storage driver's parameter, or an output word but a serial console's
/// (`console=ttyS0,115200n8`), a line another machine can record. nails-init
/// takes such a word ([`check`]), and nothing the entry composes holds one:
/// only the harness, which writes a kernel's command line itself, uses it.
pub fn is_carried(word: &str) -> bool {
    let serial = word.split_once("=tty").is_some_and(|(_, t)| t.starts_with(char::is_alphabetic));
    carried(word).is_some() || (is_output(word) && !serial)
}

/// The load parameters of the module `module` from the carried words of
/// `cmdline` and its [`CLAIM`], as `finit_module` takes them.
pub fn params(cmdline: &str, module: &str) -> String {
    let own = format!("{}.", module.replace('-', "_"));
    let param = |word: &str| {
        let claim = || CLAIM.split_once('=').filter(|_| word == CLAIM).map(|(n, v)| (n.into(), v));
        carried(word)
            .or_else(claim)
            .and_then(|(name, value)| Some(format!("{}={value}", name.strip_prefix(&own)?)))
    };
    cmdline.split_ascii_whitespace().filter_map(param).collect::<Vec<_>>().join(" ")
}

/// The hidden command line for a decoy booted with `decoy`, a hidden disk
/// that needs the storage form `storage`, one of [`STORAGE`], and a hidden
/// system that starts `init`: the constant, [`LOCKDOWN`] where
/// [`locks_down`] says so, then the decoy's output and carried words in their order,
/// and no other word.
pub fn compose(decoy: &str, storage: &str, init: &str) -> String {
    let output = decoy.split_ascii_whitespace().filter(|word| is_carried(word));
    let words = locks_down(init).then_some(LOCKDOWN).into_iter().chain(output);
    words.fold(format!("{HIDDEN}{storage}"), |line, word| line + " " + word)
}

/// Refuse a command line (as `/proc/cmdline` holds it) that is not the
/// constant's words in order, its last in one of the storage forms, then
/// [`LOCKDOWN`] or not, followed by output and carried words only. The storage form it
/// has, and whether it has [`LOCKDOWN`].
pub fn check(actual: &str) -> io::Result<(&'static str, bool)> {
    let mut words = actual.split_ascii_whitespace().peekable();
    let (head, last) = HIDDEN.rsplit_once(' ').ok_or_else(|| invalid(HIDDEN))?;
    for want in head.split(' ') {
        refuse(words.next() != Some(want), format!("a command line without {want}"))?;
    }
    let end = words.next().and_then(|word| word.strip_prefix(last));
    let storage = STORAGE.into_iter().find(|storage| end == Some(*storage));
    let storage = storage.ok_or_else(|| invalid(format!("a command line without {last}")))?;
    let lockdown = words.next_if_eq(&LOCKDOWN).is_some();
    match words.find(|word| !is_output(word) && !is_carried(word)) {
        Some(word) => Err(invalid(format!("the command-line word {word}"))),
        None => Ok((storage, lockdown)),
    }
}

#[cfg(test)]
#[path = "cmdline_tests.rs"]
mod tests;
