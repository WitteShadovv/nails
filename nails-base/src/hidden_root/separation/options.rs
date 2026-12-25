// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the boot mounts a line of the decoy's fstab or opens a line of its
//! crypttab, as systemd reads its options.
//!
//! systemd's fstab and crypttab generators match an option by its name, given
//! alone or with a value (`fstab_test_option()`, [`option_named`]), and of
//! `noauto` and `auto` the last one given wins (`fstab_test_yes_no_option()`):
//! systemd 260.5 reads `noauto=1` and `auto,noauto=` as `noauto`,
//! `noauto,auto=0` as `auto`, and `x-systemd.automount=0` as an automount. So
//! the judge reads `noauto`, `auto`, `x-systemd.automount` and its older
//! spelling `comment=systemd.automount` by their names ([`fstab_noauto`],
//! [`crypttab_noauto`]), as it reads `bind` and `rbind`
//! ([`is_bind_option`](crate::fstab::is_bind_option)), through the shared
//! readers of [`crate::fstab`] ([`any_named`], [`last_named`],
//! [`FstabEntry::is_noauto`]), which the session's fstab policy reads them
//! with too. Their `has_option` matches a whole option, which neither uses
//! for these. The generator mounts a line for `/` or `/usr` whatever `noauto`
//! says, and links one that names a unit by `x-systemd.wanted-by=` or
//! `x-systemd.required-by=` into that unit, whatever `noauto` says.
//!
//! A line counts as one the boot does not mount or open only when NAILS
//! reads every option it gives (see the `known` module): any other line may
//! be pulled in at boot by an option NAILS does not read, so the claims count
//! it as one the boot mounts or opens.
//!
//! How `systemd-cryptsetup` opens a crypttab line the judge reads by the
//! options that set its type, in their order, of which the last one wins, as
//! systemd 260.5 logged type=PLAIN for `luks,discard,swap` and type=LUKS for
//! `swap,luks`; the crypttab generator also has `systemd-makefs` make swap for
//! `swap`, and a filesystem for `tmp` or `tmp=`, on the mapping, whatever their
//! order ([`opens_as_luks`]). The decoy's own crypttab line is let be only
//! where it opens its LUKS mapping as LUKS and makes neither.
//!
//! Some options have the boot write over the device a line names itself
//! ([`overwrites`], [`formats_its_device`]): of a crypttab line `swap`, `tmp`
//! and `tmp=`, for which `systemd-makefs` makes swap or a filesystem on the
//! mapping, and so over its source, plain mode, which opens the source with
//! no header to check, so whatever writes to the mapping writes over the
//! source at the offset the line gives, and a header kept apart from the
//! source (`header=`), which checks nothing on the source either; and of an
//! fstab line `x-systemd.makefs`, alone or with a value, for which the
//! generator has `systemd-makefs` make a filesystem, or swap on a swap line,
//! on the line's device wherever it finds no filesystem there. It probes for
//! filesystems only, so a whole disk with a partition table and nothing at its
//! own start looks empty to it, and the `systemd-makefs` of systemd 262
//! formatted such a disk. The judge fails such a line on any device of the
//! hidden drive, as an option that opens a device for writing fails (see the
//! `reads` module): its whole disk, a partition of it and a device stacked on
//! one of them. A line for a device the volume is stored on fails as one that
//! opens or mounts it, as before, and so the decoy's own fstab line for the
//! filesystem a root on its storage lies in, which formats nothing there, as
//! that filesystem is found on its device, stays the decoy's own line for its
//! folder. For the same reason the judge lets be an fstab line with
//! `x-systemd.makefs` for a device a filesystem is mounted from now, such as
//! the line for the filesystem a container file the root is opened from lies
//! in: that device holds the filesystem.

use super::known::{reads_every_known, reads_every_known_crypttab};
use crate::crypttab::CrypttabEntry;
use crate::fstab::{FstabEntry, any_named, last_named, option_named};

/// Whether the boot never mounts the fstab line `entry`, as systemd's fstab
/// generator reads it ([`FstabEntry::is_noauto`]): the last of `noauto` and
/// `auto` is `noauto`, by name, and the line has no automount, which the boot
/// sets up whatever `noauto` says, names no unit to pull it in, is no line
/// for `/` or `/usr`, which the generator takes for mandatory, and gives
/// only options NAILS reads, each in a form it reads ([`reads_every_known`]).
/// The session's fstab policy takes a line for one the boot never mounts by
/// the same reading.
pub(super) fn fstab_noauto(entry: &FstabEntry) -> bool {
    entry.is_noauto() && reads_every_known(entry)
}

/// Whether the boot does not open the crypttab line `entry` by itself, as
/// systemd's crypttab generator reads it: the last of `noauto` and `auto` is
/// `noauto`, by name, so `cryptsetup.target` does not pull it in, and the
/// line gives only options NAILS reads ([`reads_every_known_crypttab`]).
pub(super) fn crypttab_noauto(entry: &CrypttabEntry) -> bool {
    last_named(&entry.options, "noauto", "auto") && reads_every_known_crypttab(entry)
}

/// How `systemd-cryptsetup` opens a crypttab line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CryptType {
    /// As a LUKS volume: it loads the LUKS header, or fails.
    Luks,
    /// As a TrueCrypt or VeraCrypt volume.
    Tcrypt,
    /// As plain dm-crypt, with no header.
    Plain,
    /// As a BitLocker volume.
    Bitlk,
}

/// How `systemd-cryptsetup` opens the crypttab line `entry`, as it reads the
/// options in their order, of which the last that sets a type wins (systemd
/// 260.5 `parse_one_option()`): `luks`, `key-slot=` and `keyslot=` set LUKS,
/// `header=` sets it unless the type is TrueCrypt, `tcrypt`, its `tcrypt-*`
/// forms, `veracrypt` and `tcrypt-keyfile=` set TrueCrypt, `plain`, `swap`,
/// `tmp` and `tmp=` plain dm-crypt, and `bitlk` BitLocker. A line that sets
/// none it opens as LUKS: it loads a LUKS header, or fails.
fn crypt_type(entry: &CrypttabEntry) -> CryptType {
    let mut set = None;
    for option in &entry.options {
        let valued = |name: &str| option_named(option, name).flatten().is_some();
        set = match option.as_str() {
            "luks" => Some(CryptType::Luks),
            "tcrypt" | "tcrypt-hidden" | "tcrypthidden" | "tcrypt-system" | "tcrypt-veracrypt"
            | "veracrypt" => Some(CryptType::Tcrypt),
            "plain" | "swap" | "tmp" => Some(CryptType::Plain),
            "bitlk" => Some(CryptType::Bitlk),
            _ if valued("key-slot") || valued("keyslot") => Some(CryptType::Luks),
            _ if valued("tcrypt-keyfile") => Some(CryptType::Tcrypt),
            _ if valued("tmp") => Some(CryptType::Plain),
            _ if valued("header") && set != Some(CryptType::Tcrypt) => Some(CryptType::Luks),
            _ => set,
        };
    }
    set.unwrap_or(CryptType::Luks)
}

/// Whether the boot opens the crypttab line `entry` as a LUKS volume and
/// leaves what it opens as it is: `systemd-cryptsetup` opens it as LUKS
/// ([`crypt_type`]), and it gives neither `swap` nor `tmp`, by name, for which
/// systemd's crypttab generator has `systemd-makefs` make swap or a
/// filesystem on the mapping wherever it finds none.
pub(super) fn opens_as_luks(entry: &CrypttabEntry) -> bool {
    crypt_type(entry) == CryptType::Luks && !any_named(&entry.options, &["swap", "tmp"])
}

/// Whether `systemd-cryptsetup` opens the crypttab line `entry` as plain
/// dm-crypt ([`crypt_type`]), with the key it is given and no header.
pub(crate) fn opens_plain(entry: &CrypttabEntry) -> bool {
    crypt_type(entry) == CryptType::Plain
}

/// How the boot writes over the device a crypttab line opens, its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Overwrite {
    /// `systemd-makefs` makes swap on the mapping (`swap`).
    Swap,
    /// `systemd-makefs` makes a filesystem on the mapping (`tmp`, `tmp=`).
    Filesystem,
    /// The line opens it as plain dm-crypt, with no header to check, so
    /// whatever writes to the mapping writes over the source.
    Plain,
    /// The line opens it with a header kept apart from it (`header=`), which
    /// checks nothing on the source, so whatever writes to the mapping
    /// writes over the source.
    Detached,
}

/// How the boot writes over the source of the crypttab line `entry`, if it
/// may: `swap` and `tmp`, by name, whatever the order of the options, else
/// plain mode, by the last option that sets a type ([`crypt_type`]), and
/// else a `header=`, by name, of any type: `systemd-cryptsetup` then loads the
/// header from where that option says, and maps the source at the offset the
/// header gives, whatever lies on it.
pub(super) fn overwrites(entry: &CrypttabEntry) -> Option<Overwrite> {
    if any_named(&entry.options, &["swap"]) {
        Some(Overwrite::Swap)
    } else if any_named(&entry.options, &["tmp"]) {
        Some(Overwrite::Filesystem)
    } else if crypt_type(entry) == CryptType::Plain {
        Some(Overwrite::Plain)
    } else {
        any_named(&entry.options, &["header"]).then_some(Overwrite::Detached)
    }
}

/// Whether the boot formats the device of the fstab line `entry` where it
/// finds no filesystem there: an option named `x-systemd.makefs`, alone or
/// with a value, as systemd's fstab generator reads it.
pub(super) fn formats_its_device(entry: &FstabEntry) -> bool {
    any_named(&entry.options, &["x-systemd.makefs"])
}

#[cfg(test)]
#[path = "options_tests.rs"]
mod tests;
