// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Backend-entries pre-flight check
//!
//! Refuses activation while the decoy's `/etc/fstab` or `/etc/crypttab` holds
//! an entry that opens or mounts the hidden volume, or has the boot write over
//! its drive, among the lines it reads (see below, and the decoy requirements
//! for what it lets pass).
//!
//! Such an entry is an enabler stored on the decoy: it names the hidden drive
//! in the decoy's own configuration, where an examination reads it, and at boot
//! it may even open or mount the volume. The threat model forbids it and the
//! decoy requirements say the hidden backend never has one. The attach gate
//! ignores these entries (writing to the root stays safe); this check reports
//! them, from the same judge ([`separation`]), so `check` and activation share
//! it. `--allow-decoy-storage` covers only the decoy's own lines for a root it
//! accepted as a part of a filesystem the decoy uses (a bind of a folder of it,
//! or a btrfs subvolume of it): the fstab lines that the decoy's boot mounted
//! at `/` or at a system folder, a folder below `/var` or `/.snapshots` among
//! them ([`separation::counts_as_system_folder`]), for another part of that
//! filesystem, while the mount there shows it, are no finding then
//! ([`EntryFinding::system_folder`]), and neither are the crypttab lines its
//! boot opens that make a device that filesystem lies on while the decoy mounts
//! another part of it at `/` or by such an fstab line, as on an encrypted
//! decoy, where the mapping they make is a LUKS one and `systemd-cryptsetup`
//! opens the line as LUKS, by the last of its options that sets a type, with
//! neither `swap` nor `tmp`. A line that mounts that filesystem at any other
//! folder still is one, since it may name the hidden drive's disk, and so are
//! a line whose mount is not there, a line that mounts the volume itself (a
//! bind line of any type from the root's folder among them), a swap or image
//! line whose file lies in the root's folder, a `noauto` crypttab line, one
//! with `tcrypt-hidden`, one that opens the device in plain mode or as another
//! kind, or has the boot make swap or a filesystem on it, one for any other
//! device and every line for a root that is the whole filesystem.
//! `_netdev` lets no line go. The check reads `noauto`, `auto` and the
//! automount options by their names, alone or with a value, as systemd's
//! generators do: `noauto=1` and `auto,noauto=` are `noauto`, `noauto,auto=0`
//! is not, and `x-systemd.automount=0` is an automount, which the boot sets up
//! whatever `noauto` says. A line counts as one the boot mounts or does not
//! mount, and the flag lets it be, only when the check reads every option it
//! gives (see below).
//!
//! An entry that opens only another volume on the same drive (a VeraCrypt
//! outer volume of another partition) warns: the decoy is configured to open
//! storage on that drive.
//!
//! A crypttab line's key file and `header=`, which `systemd-cryptsetup` reads,
//! a `tcrypt-keyfile=`, and the device after the last `:` of its key field or a
//! `header=`, which systemd's crypttab generator mounts for it
//! (`/key:/dev/sdb`, `header=/hdr:/dev/sdb`), are read as its source is, a
//! device's path in `/dev` through its links that stay in `/dev`: a device the
//! volume is stored on fails the line, as one that the boot reads or mounts,
//! the decoy's own crypttab line too. So are its `tpm2-device=` and
//! `fido2-device=` other than `auto`, which `systemd-cryptsetup` opens and
//! writes to, and its `tpm2-signature=` and `tpm2-pcrlock=` files, and of every
//! fstab line the devices and paths its options name: ext4's `journal_path=`
//! and `journal_dev=`, XFS's `logdev=` and `rtdev=`, btrfs's `device=`,
//! `x-systemd.requires-mounts-for=` and `x-systemd.wants-mounts-for=`, cifs's
//! `credentials=` and an overlay's folders. Of these, an option that has the
//! boot open the device it names for writing, `tpm2-device=`, `fido2-device=`
//! and the devices of ext4, XFS and btrfs, fails the line on any device of the
//! hidden drive: its whole disk, a partition of it, or a device stacked on one
//! of them. So does the device of a `header=<path>:<device>`, which the
//! crypttab generator mounts read-write, and a device a `header=` names
//! itself, which `cryptsetup` writes to where it repairs the header, and a line
//! that has the boot write over a device it names itself, by `x-systemd.makefs`
//! on an fstab line, for which `systemd-makefs` formats a device where it finds
//! no filesystem, or by a crypttab line's `swap`, `tmp`, plain mode or a
//! `header=`, which writes over its source or lets whatever writes to its
//! mapping do so.
//!
//! A bind line's source, the path of a swap or image file, of what a FUSE
//! program reads and of a FUSE program named by its path, and a crypttab source
//! that is no tag and no device's path in `/dev`, such as a container file, and
//! so its key file, its header or a file its boot mounts for one of these, are
//! read as they are written, one part at a time, and no link in them is
//! followed: such a path in the volume fails as one that names it, and so does
//! a path that names the file the volume is stored in, the container file it is
//! opened from or the image it is in, by the path the loop driver shows for it
//! or by any path to the same file, its device and inode: the boot opens that
//! file a second time. A path through a FUSE view or an overlay of its folder
//! shows another device and inode, and is not matched. A line whose path cannot
//! be told fails as well, with or without the flag: a path with a symbolic link
//! in any part, one that is not absolute, a device node, one that crosses the
//! folder of a line of the fstab, a `noauto` one too, while that line's mount
//! is not there now, one with a part that cannot be looked up, one whose lookup
//! would mount an automount point, and a device's path in `/dev` that no block
//! device answers to, by that path or by a tag, and on whose way a link leads
//! out of `/dev`, which the check does not follow, so it looks up nothing past
//! `/dev`. Such a line may mount the volume, so the check says why it cannot
//! tell where the line leads, and to write it with its real path.
//!
//! The check reads only plain fstab lines, whose fields NAILS splits and
//! decodes as `libmount` and systemd do and whose options are on its lists, in
//! the forms they list (see the `separation` module): a line that holds a
//! control character other than a tab, or white space other than a space or a
//! tab, a backslash in its first field or mount point that begins none of the
//! escapes `\040`, `\011`, `\012` and `\134`, a backslash in its type or
//! options, a quote in its options, a list of types other than one of the
//! local filesystems NAILS lists (`btrfs`, `exfat`, `ext2` to `ext4`, `f2fs`,
//! `iso9660`, `msdos`, `ntfs3`, `udf`, `vfat`, `xfs`) on a device's line with
//! only generic options, or a first field that is
//! neither an absolute path nor a `UUID=`, `LABEL=`, `PARTUUID=` or
//! `PARTLABEL=` tag, such as a relative path or an `ID=` tag, which NAILS does
//! not resolve, or that leads into `/dev` but does not start with `/dev/` or
//! holds a `..` (`//dev/sdb`), unless it is the line of a RAM, kernel,
//! host-share, network, overlay or ZFS filesystem and no bind line, fails too,
//! with or without the flag. So does a line of local storage that gives an
//! option no list holds, such as `X-mount.subdir=`, which has `libmount` mount
//! a folder of the filesystem, or one in a form NAILS does not read, such as an
//! `x-systemd.wanted-by=` or `x-systemd.required-by=` that names a unit other
//! than `local-fs.target`, which systemd links the line into in place of
//! `local-fs.target`, one that names none, a flag with a value, or `subvol` or
//! `subvolid` with no value; a line with `loop` whose first field is no image
//! or swap file's path, a device's say, which `libmount` would mount a second
//! time through a new loop device; and a line of any type with an option no
//! list holds whose value may name a path or a device, absolute, a tag, or with
//! a `/` or a `:` in it. A bind line is one with a `bind` or `rbind` option,
//! `bind=x` too, as `libmount` reads it. A FUSE line is read as `mount.fuse`
//! reads it: the source it gives its program, the part after the `#` of a
//! `fuse` line's first field and a `fuse.<program>` line's whole first field,
//! is judged as a first field is, where it is an absolute path or such a tag,
//! and fails otherwise, unless that program takes a remote source by it
//! (`sshfs`, `s3fs`, an rclone remote and a few more); a `#` in the first field
//! of a line of any other type that begins with `fuse` fails too, and so does a
//! FUSE program named by a path with a `/` that is not absolute. The check
//! reads only plain crypttab lines as well: a line that holds such a character,
//! a quote or a backslash in one of its four fields, text after them, a source that is neither
//! an absolute path nor such a tag, a source, key file or header that leads
//! into `/dev` so, a key file or header on a device the boot mounts whose path
//! holds a `..`, which can lead out of that mount, a `keyscript=` (but
//! see [`UNPLAIN_CRYPTTAB`]), a program
//! Debian's initramfs hands the key field to, or an option no list holds or in
//! a form NAILS does not read, such as a `tpm2-device=` in a `driver:param`
//! form, fails with or without the flag. Of a plain crypttab line it reads the
//! name, the source, the key file, the `header=`, `tcrypt-keyfile=` and token
//! options and what the boot mounts for them, `noauto`, `auto`, the options
//! that set how `systemd-cryptsetup` opens it, `swap` and `tmp` among them, and
//! the TrueCrypt options. The check names what it could not read, and the
//! options it does not read, and says to write the line plainly.
//!
//! `/etc/crypttab.initramfs`, which mkinitcpio copies into the initramfs as
//! its crypttab, is read by the same rules.
//!
//! The lines of the other tables of device mappings its boot sets up,
//! `/etc/clonetab`, `/etc/veritytab` and `/etc/integritytab`, are judged by
//! every device and path they name ([`separation::table_entries`]), and
//! `--allow-decoy-storage` lets none of them be.
//!
//! An entry the decoy's own boot needs (one that mounts its root or another
//! of its filesystems or its swap, or opens a device below one of them) cannot
//! go: the hidden root lies on the decoy's own storage then, and the check says
//! to put it on storage of its own instead. The entries only the hidden volume
//! needs still have to go, so where both kinds are flagged it says both.

use super::super::{CheckResult, PreFlightCheck};
use crate::filesystem::mountinfo::top_mount_at;
use crate::hidden_root::Allow;
use crate::hidden_root::separation::{self, EntryFinding, EntryKind, Verdict};
use crate::{Filesystem, Result};
use std::path::{Path, PathBuf};

/// What the operator does about a blocking entry, and what removing it leaves:
/// an editor or a tool that rewrites the file frees the old blocks, which a
/// scan of the disk still reads.
pub const REMEDIATION: &str = "Remove the line long before the next use; open the volume by hand \
     each time. Earlier copies of the file can remain on the disk (freed blocks, snapshots, \
     backups, a configuration's history), where an examination may still find the line.";

/// What an installer's leftover line is, added to the fix where one names the
/// volume's device: Debian's installer writes it for the USB stick it ran from
/// (`/dev/sdb1 /media/usb0 auto rw,user,noauto 0 0`), and a kernel name such
/// as `/dev/sdb1` is that of whatever drive is attached there next.
pub const INSTALLER_LINE: &str = "A line for /media/usb0 with a device such as /dev/sdb1 is what \
     Debian's installer leaves for the USB stick it ran from. That name now belongs to the drive \
     of the volume. No program needs the line, so it can go.";

/// What the operator does when the decoy's own boot needs a blocking entry:
/// removing it would break the decoy, so the hidden root has to move.
pub const STORAGE_OF_ITS_OWN: &str = "Do not remove a line the decoy's own boot needs: put the \
     hidden root on storage of its own instead.";

/// What the operator does about blocking entries of both kinds. A line only
/// the hidden volume needs is flagged no more once the hidden root moves, and
/// would stay behind naming it, so it goes as [`REMEDIATION`] says.
pub const REMOVE_AND_MOVE: &str = "Remove the lines only the hidden volume needs long before the \
     next use, and open the volume by hand each time. Do not remove a line the decoy's own boot \
     needs: put the hidden root on storage of its own instead.";

/// What the operator does about an entry whose path cannot be told: no link
/// in it is followed, so the line has to name its real path, and once it does
/// with every folder on the way mounted, the check tells what it mounts.
pub const UNTOLD: &str = "Write such a line with its real path long before the next use, \
     absolute and with no symbolic link in it, and a device by its path in /dev, or remove it. If \
     a folder on its way is not mounted now, mount it. Then run the command again, with sudo if it \
     ran without.";

/// What the operator does about an fstab line that is not plain: NAILS reads
/// only plain lines, so the line has to be written plainly, and once it is,
/// the check tells what it mounts.
pub const UNPLAIN: &str = "Write such a line plainly long before the next use, or remove it: its \
     fields apart by spaces or tabs, one filesystem type, no backslash in its type or options, no \
     quote in its options, no backslash in its first two fields but in the escapes \\040, \\011, \
     \\012 and \\134, and as its first field a UUID=, LABEL=, PARTUUID= or PARTLABEL= tag, a \
     device by its path that starts with /dev/ and holds no .., or another absolute path, unless \
     it is no bind line and is for a RAM, kernel, host-share, network, overlay or ZFS filesystem \
     or for a FUSE program that takes a remote source. A line of the type fuse gives its program \
     that path or tag after a # (program#/path), a line of another type that begins with fuse \
     holds no # in its first field, and a FUSE program is named alone or by its absolute path. Its \
     options are ones NAILS reads, in the forms its decoy requirements list: an \
     x-systemd.wanted-by= or x-systemd.required-by= names local-fs.target, subvol= and subvolid= \
     give a value, and a flag such as nofail has none. Then run the command again.";

/// What the operator does about a crypttab line that is not plain: NAILS
/// reads only plain lines, so the line has to be written plainly, and once it
/// is, the check tells what it opens.
pub const UNPLAIN_CRYPTTAB: &str = "Write such a crypttab line plainly long before the next use, \
     or remove it: its four fields apart by spaces or tabs, with nothing after them, not even a \
     comment, and no quote and no backslash in them, and as its source a UUID=, LABEL=, PARTUUID= or PARTLABEL= tag, a device by its path that starts \
     with /dev/ and holds no .., or another absolute path, such as a container file's. Its key \
     file and its header= name a device or a file in the same way, the path of a file on a device \
     (path:device) holds no .., and the line gives no keyscript=, but one of the \
     cryptsetup package's own on a line for an attached device that is not the volume's, with \
     none or one word as its key field, or /bin/cat there with none or a file's plain absolute path. Its \
     options are ones NAILS reads, in the forms its decoy requirements list: tpm2-device= and fido2-device= are auto or \
     an absolute path. Then run the command again.";

/// What the operator does about a line of another table of device mappings
/// ([`separation::TABLES`]) that is not plain.
pub const UNPLAIN_TABLE: &str = "Write such a line of /etc/clonetab, /etc/veritytab or \
     /etc/integritytab plainly long before the next use, or remove it: its fields apart by spaces \
     or tabs, no quote and no backslash in them, and each device by its path that starts with \
     /dev/ and holds no .., or by a UUID=, LABEL=, PARTUUID= or PARTLABEL= tag. Then run the \
     command again.";

/// What the operator does about the options, by their names, that make lines
/// not plain: NAILS reads no other option, so the lines go without them.
pub fn unread_options(options: &[String]) -> String {
    let (s, them) = if options.len() == 1 {
        ("", "it")
    } else {
        ("s", "them")
    };
    format!(
        "NAILS does not read the option{s} {} as such a line gives {them}: write the line without \
         {them} long before the next use, or remove the line. Then run the command again.",
        listed(options)
    )
}

/// Pre-flight check that no decoy fstab or crypttab entry opens or mounts the
/// hidden volume.
#[derive(Debug, Clone)]
pub struct BackendEntriesCheck {
    hidden_volume_root: PathBuf,
    allow: Allow,
}

impl BackendEntriesCheck {
    /// A check of the volume mounted at `hidden_volume_root`.
    pub fn new(hidden_volume_root: PathBuf) -> Self {
        Self {
            hidden_volume_root,
            allow: Allow::Nothing,
        }
    }

    /// Let be the decoy's own lines for a root that `allow`
    /// (`--allow-decoy-storage`) accepts on a filesystem the decoy uses.
    #[must_use]
    pub fn allowing(mut self, allow: Allow) -> Self {
        self.allow = allow;
        self
    }
}

/// `<file>: '<line>' (<why>)` for each finding, and whether the decoy's own
/// boot needs it.
fn describe(findings: &[&EntryFinding]) -> String {
    findings
        .iter()
        .map(|f| {
            let needed = if f.boot_needs {
                ", and the decoy's own boot needs it"
            } else {
                ""
            };
            format!("{}: '{}' ({}{needed})", f.file, f.line, f.why)
        })
        .collect::<Vec<_>>()
        .join("; ")
}

impl<F: Filesystem> PreFlightCheck<F> for BackendEntriesCheck {
    fn name(&self) -> &'static str {
        "backend-entries"
    }

    fn description(&self) -> &'static str {
        "Validates no decoy fstab or crypttab entry opens or mounts the hidden volume"
    }

    fn requires_hidden_volume(&self) -> bool {
        true
    }

    fn run(&self, fs: &F) -> Result<CheckResult> {
        let root = &self.hidden_volume_root;
        let table = fs.mount_table()?;
        let canonical = fs.canonicalize(root).unwrap_or_else(|_| root.clone());
        let Some(hidden) = top_mount_at(&table, &canonical) else {
            // No volume of its own, so no entry can open one; the attach
            // gate refuses such a root before this check matters.
            return Ok(CheckResult::Pass(format!(
                "No volume is mounted at {}, so no entry opens one",
                root.display()
            )));
        };
        if matches!(hidden.fstype.as_str(), "tmpfs" | "ramfs") {
            return Ok(CheckResult::Pass(format!(
                "The volume at {} lives in RAM; no entry can open it",
                root.display()
            )));
        }

        let mut collected = separation::collect(fs, &table, Path::new("/"));
        let (tables, unread) =
            separation::table_entries(fs, &table, Path::new("/"), &collected, hidden);
        collected.unreadable.extend(unread);
        if !collected.unreadable.is_empty() {
            let files = collected
                .unreadable
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Ok(CheckResult::fail_with(
                format!(
                    "Could not read {files} to look for entries that open the volume at {}",
                    root.display()
                ),
                "Run the command again with sudo.",
            ));
        }
        let mut judgement = separation::judge(&collected.scene(&table), hidden);
        judgement.entries.extend(tables);
        // A root the operator accepted on a filesystem the decoy uses lies on
        // it, and the decoy's own lines for / and its system folders mount
        // that filesystem for the decoy, or open the device it lies on: they
        // are what the flag accepted.
        let accepted = self.allow == Allow::DecoyStorage
            && matches!(judgement.verdict, Verdict::OnDecoyFilesystem { .. });
        let (own, entries): (Vec<&EntryFinding>, Vec<&EntryFinding>) = judgement
            .entries
            .iter()
            .partition(|f| accepted && f.system_folder.is_some());
        let of_kind = |kind: EntryKind| -> Vec<&EntryFinding> {
            entries.iter().copied().filter(|f| f.kind == kind).collect()
        };

        let blocking = of_kind(EntryKind::Blocking);
        let untold = of_kind(EntryKind::Untold);
        if !blocking.is_empty() || !untold.is_empty() {
            return Ok(entries_failure(root, &blocking, &untold));
        }
        let outer = of_kind(EntryKind::OuterWarning);
        if !outer.is_empty() {
            return Ok(CheckResult::Warn(format!(
                "The decoy is configured to open storage on the drive that holds {}: {}",
                root.display(),
                describe(&outer)
            )));
        }
        if !own.is_empty() {
            return Ok(CheckResult::Pass(decoys_own_lines(root, &own)));
        }
        Ok(CheckResult::Pass(format!(
            "No fstab or crypttab entry opens or mounts the volume at {}",
            root.display()
        )))
    }
}

/// The failure for the entries for the hidden drive: those that open or
/// mount it, `blocking`, and those whose path cannot be told or that are not
/// plain, `untold`, which may (at least one of the two is there). The fix
/// says what to do about each kind.
fn entries_failure(
    root: &Path,
    blocking: &[&EntryFinding],
    untold: &[&EntryFinding],
) -> CheckResult {
    let root = root.display();
    let mut message = Vec::new();
    let unread: String;
    let mut fix: Vec<&str> = Vec::new();
    if !blocking.is_empty() {
        message.push(format!(
            "The decoy's configuration names the volume at {root}: {}.",
            describe(blocking)
        ));
        let needed = blocking.iter().filter(|f| f.boot_needs).count();
        fix.push(if needed == 0 {
            REMEDIATION
        } else if needed == blocking.len() {
            STORAGE_OF_ITS_OWN
        } else {
            REMOVE_AND_MOVE
        });
        // The device, the mount point and the type, as the finding shows them.
        let installers = |f: &&EntryFinding| {
            f.file == separation::FSTAB
                && f.line.starts_with("/dev/sd")
                && f.line.contains(" /media/usb")
        };
        if blocking.iter().any(installers) {
            fix.push(INSTALLER_LINE);
        }
    }
    if !untold.is_empty() {
        let may = if blocking.is_empty() {
            format!("The decoy's configuration may name the volume at {root}")
        } else {
            "It may name it as well".to_string()
        };
        message.push(format!("{may}: {}.", describe(untold)));
        if untold.iter().any(|f| !f.not_plain) {
            fix.push(UNTOLD);
        }
        if untold
            .iter()
            .any(|f| f.not_plain && f.file == separation::FSTAB)
        {
            fix.push(UNPLAIN);
        }
        if untold
            .iter()
            .any(|f| f.not_plain && separation::CRYPTTABS.contains(&f.file))
        {
            fix.push(UNPLAIN_CRYPTTAB);
        }
        if untold
            .iter()
            .any(|f| f.not_plain && separation::TABLES.contains(&f.file))
        {
            fix.push(UNPLAIN_TABLE);
        }
        let mut options: Vec<String> = Vec::new();
        for option in untold.iter().flat_map(|f| &f.options) {
            if !options.contains(option) {
                options.push(option.clone());
            }
        }
        if !options.is_empty() {
            unread = unread_options(&options);
            fix.push(&unread);
        }
    }
    message.push(
        "Such an entry is stored on the decoy, where an examination reads it, and can open or \
         mount the volume at boot."
            .to_string(),
    );
    CheckResult::fail_with(message.join(" "), fix.join("\n"))
}

/// The pass of a root that `--allow-decoy-storage` accepted on a filesystem
/// the decoy uses, which only the decoy's own lines in `own` name: its fstab
/// lines by their folders, and its crypttab lines, which unlock a device that
/// filesystem lies on, as they read.
fn decoys_own_lines(root: &Path, own: &[&EntryFinding]) -> String {
    let places: Vec<String> = own
        .iter()
        .filter(|f| f.file == separation::FSTAB)
        .filter_map(|f| f.system_folder.as_deref())
        .map(|at| at.display().to_string())
        .collect();
    let unlocked: Vec<String> = own
        .iter()
        .filter(|f| separation::CRYPTTABS.contains(&f.file))
        .map(|f| format!("'{}'", f.line))
        .collect();
    let lines = |count: usize| if count == 1 { "line" } else { "lines" };
    let mut named = Vec::new();
    if !places.is_empty() {
        named.push(format!("{} for {}", lines(places.len()), listed(&places)));
    }
    if !unlocked.is_empty() {
        let its = if named.is_empty() { "" } else { "its " };
        named.push(format!(
            "{its}crypttab {} {}",
            lines(unlocked.len()),
            listed(&unlocked)
        ));
    }
    let does = match (places.len(), unlocked.len()) {
        (1, 0) => "mounts",
        (_, 0) => "mount",
        (0, 1) => "unlocks",
        (0, _) => "unlock",
        _ => "unlock and mount",
    };
    format!(
        "No fstab or crypttab entry names the volume at {} other than the decoy's own {}, which \
         {does} the filesystem that --allow-decoy-storage accepted it on",
        root.display(),
        named.join(" and ")
    )
}

/// `items` as a list: `a`, `a and b`, `a, b and c`.
fn listed(items: &[String]) -> String {
    match items.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => items.join(""),
    }
}

#[cfg(test)]
#[path = "backend_entries_tests.rs"]
mod tests;
