// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Swap and hibernation pre-flight classification.
//!
//! A single swap can defeat the forensic guarantees: memory (including
//! decryption keys and traces of the hidden session) can be paged out to
//! persistent storage, and a hibernation image writes the whole of RAM to disk.
//!
//! Not every swap is equal, though. RAM-only `zram` (the Fedora default and
//! NixOS `zramSwap`) never touches persistent storage, so failing on it merely
//! trains users to bypass all pre-flight checks. This module classifies swap
//! *per device* instead of with a single boolean:
//!
//! - `/dev/zramN` passes only when `/sys/block/zramN/backing_dev` reads `none`
//!   (no disk backing); a backed zram device fails.
//! - dm-crypt swap (`/dev/mapper/*`) whose crypttab entry opens it as plain
//!   dm-crypt with `/dev/urandom` or `/dev/random` as its key file warns rather
//!   than fails: its contents are unrecoverable after reboot, but it is still
//!   worth surfacing. The `swap` option gives no such key by itself.
//! - every other device (plain partition, file swap, or a mapper without a
//!   random key) fails.
//!
//! Hibernation is classified separately: a configured `/sys/power/resume` or a
//! `resume=` on the kernel command line means a hibernation image can be written
//! to disk, so it fails.
//!
//! # No writes
//!
//! Every probe reads the filesystem through the [`Filesystem`] trait; nothing
//! here calls `swapoff` or mutates anything. The same classifier backs the
//! pre-flight check (which `nails check` runs too) and `verify`, so both report
//! identical verdicts. Nothing re-checks swap during the session: swap enabled
//! after activation shows only when `verify` or `check` is run.

use super::{CheckResult, PreFlightCheck};
use crate::crypttab::{CrypttabEntry, parse_crypttab};
use crate::fstab::any_named;
use crate::hidden_root::separation::opens_plain;
use crate::{Filesystem, Result};
use std::path::{Path, PathBuf};

/// The kernel's active-swap table.
const PROC_SWAPS: &str = "/proc/swaps";
/// Maps a dm-crypt mapper name to its backing device and key source.
const CRYPTTAB: &str = "/etc/crypttab";
/// The crypttab whose lines an initramfs built by mkinitcpio opens first.
const INITRAMFS_CRYPTTAB: &str = "/etc/crypttab.initramfs";
/// The booted kernel command line (carries `resume=` when hibernation is wired).
const PROC_CMDLINE: &str = "/proc/cmdline";
/// `major:minor` of the configured hibernation resume device (`0:0` when unset).
const SYS_POWER_RESUME: &str = "/sys/power/resume";

/// Severity of a swap/hibernation posture, ordered `Pass < Warn < Fail` so the
/// worst finding across devices wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SwapSeverity {
    /// No device or hibernation channel can write memory to persistent storage.
    Pass,
    /// Only ephemeral encrypted swap is active; surfaced but not blocking.
    Warn,
    /// At least one channel can leak memory to persistent storage.
    Fail,
}

/// The aggregated swap/hibernation posture of the running system.
#[derive(Debug, Clone)]
pub struct SwapPosture {
    /// The worst severity across all swap devices and the hibernation check.
    pub severity: SwapSeverity,
    /// Human-readable description of each non-passing finding.
    pub findings: Vec<String>,
    /// The `/proc/swaps` filenames of the disk-backed devices that failed
    /// (plain partitions, file swap, disk-backed zram, fixed-key dm-crypt), in
    /// the order the kernel lists them, each whose name is UTF-8 (see
    /// [`Self::unnamed_disk_swap`]). RAM-only zram and ephemeral encrypted
    /// swap are excluded, so the remediation can name exactly the devices the
    /// operator must `swapoff` instead of a blanket `swapoff -a`.
    pub disk_swap_devices: Vec<String>,
    /// Whether a disk-backed device that failed has a name that is no UTF-8,
    /// which `disk_swap_devices` cannot give `swapoff`: the remediation turns
    /// every swap off instead.
    pub unnamed_disk_swap: bool,
    /// Whether a hibernation channel (a configured resume device or a `resume=`
    /// kernel argument) can write memory to disk.
    pub hibernation_active: bool,
    /// The files NAILS could not read for another reason than that they are
    /// not there, in the order it read them: each may hide a channel, so each
    /// is a failing finding too, which says NAILS cannot tell.
    pub unread: Vec<String>,
}

/// Classify every active swap device plus the hibernation channel.
///
/// Reads `/proc/swaps`, the relevant `/sys` and crypttab entries, and the kernel
/// command line through `fs`. A missing `/proc/swaps` (or an empty one) means no
/// swap is active and classifies as [`SwapSeverity::Pass`]. One that is there
/// but cannot be read, and so a zram device's `backing_dev`, `/sys/power/resume`
/// or `/proc/cmdline`, may hide a channel: NAILS cannot tell, which fails as a
/// channel does ([`SwapPosture::unread`]).
pub fn classify_swap<F: Filesystem>(fs: &F) -> SwapPosture {
    let mut severity = SwapSeverity::Pass;
    let mut findings = Vec::new();
    let mut disk_swap_devices = Vec::new();
    let mut unnamed_disk_swap = false;
    let mut unread = Vec::new();

    // Read as bytes: the kernel gives a swap file's name as it is, which need
    // not be UTF-8.
    let swaps = match fs.read_file_bytes(Path::new(PROC_SWAPS)) {
        Ok(swaps) => swaps,
        Err(error) if error.nothing_there() => Vec::new(),
        Err(error) => {
            severity = SwapSeverity::Fail;
            findings.push(format!(
                "NAILS cannot tell which swap is active: it cannot read {PROC_SWAPS} ({error})"
            ));
            unread.push(PROC_SWAPS.to_string());
            Vec::new()
        }
    };

    // The first line of /proc/swaps is a header; every later line is a device.
    for bytes in swaps.split(|&byte| byte == b'\n').skip(1) {
        // A name that is no UTF-8 is shown with its bytes replaced, which no
        // `swapoff` finds: the fix turns every swap off then.
        let named = std::str::from_utf8(bytes).is_ok();
        let line = String::from_utf8_lossy(bytes);
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split_whitespace();
        let Some(raw_filename) = cols.next() else {
            continue;
        };
        // The kernel octal-escapes whitespace and backslashes in the path.
        let decoded = crate::filesystem::mountinfo::unescape_octal(raw_filename);
        let filename = decoded.as_str();
        let kind = cols.next().unwrap_or("");
        let unread_before = unread.len();
        let (device_severity, detail) = classify_device(fs, filename, kind, &mut unread);
        if device_severity != SwapSeverity::Pass {
            severity = severity.max(device_severity);
            findings.push(detail);
        }
        // Only the disk-backed failures are offered to `swapoff`: an ephemeral
        // encrypted device merely warns and a RAM-only zram passes, so naming
        // them would send the operator to disable swap that is already safe.
        // Nor is a device NAILS cannot tell is disk-backed: the fix names
        // what to make readable.
        if device_severity == SwapSeverity::Fail && unread.len() == unread_before {
            if named {
                disk_swap_devices.push(filename.to_string());
            } else {
                unnamed_disk_swap = true;
            }
        }
    }

    let (hibernation, untold) = hibernation_findings(fs, &mut unread);
    let hibernation_active = !hibernation.is_empty();
    for detail in hibernation.into_iter().chain(untold) {
        severity = severity.max(SwapSeverity::Fail);
        findings.push(detail);
    }

    SwapPosture {
        severity,
        findings,
        disk_swap_devices,
        unnamed_disk_swap,
        hibernation_active,
        unread,
    }
}

/// Build the remediation for a failing swap posture, naming the exact devices to
/// disable so the operator does not have to run a blanket `swapoff -a`, and
/// the files NAILS could not read. A device whose name is no UTF-8 cannot be
/// named: then the blanket form it is.
fn fail_remediation(posture: &SwapPosture) -> String {
    let swapoff = if posture.unnamed_disk_swap {
        Some("sudo swapoff -a".to_string())
    } else if posture.disk_swap_devices.is_empty() {
        None
    } else {
        Some(format!(
            "sudo swapoff {}",
            posture.disk_swap_devices.join(" ")
        ))
    };
    if posture.unread.is_empty() {
        return channel_remediation(swapoff, posture.hibernation_active);
    }
    let read = format!(
        "Make {} readable to NAILS, then run the check again.",
        posture.unread.join(", ")
    );
    if swapoff.is_none() && !posture.hibernation_active {
        read
    } else {
        format!(
            "{} {read}",
            channel_remediation(swapoff, posture.hibernation_active)
        )
    }
}

/// The remediation for the channels found: the disk swap to turn off
/// (`swapoff`, when one was identified) and whether hibernation is active.
fn channel_remediation(swapoff: Option<String>, hibernation_active: bool) -> String {
    match (swapoff, hibernation_active) {
        (Some(cmd), true) => format!(
            "Disable the active disk swap ({cmd}) and hibernation (remove resume= and clear \
             /sys/power/resume); keep only RAM-only zram."
        ),
        (Some(cmd), false) => {
            format!("Disable the active disk swap: {cmd}. Keep only RAM-only zram.")
        }
        (None, true) => {
            "Disable hibernation (remove resume= from the kernel command line and clear \
             /sys/power/resume)."
                .to_string()
        }
        // No specific disk device was identified (e.g. an unparsable row); fall
        // back to the blanket form.
        (None, false) => {
            "Disable disk and file swap (sudo swapoff -a) and hibernation (remove resume=); \
             keep only RAM-only zram."
                .to_string()
        }
    }
}

/// Classify a single `/proc/swaps` entry by its filename and type column; a
/// file NAILS cannot read lands in `unread`.
fn classify_device<F: Filesystem>(
    fs: &F,
    filename: &str,
    kind: &str,
    unread: &mut Vec<String>,
) -> (SwapSeverity, String) {
    if let Some(zram) = filename.strip_prefix("/dev/")
        && zram.starts_with("zram")
    {
        let backing_path = PathBuf::from(format!("/sys/block/{zram}/backing_dev"));
        // zram is RAM-only unless a backing device is explicitly configured;
        // the attribute reads `none` in that default case, and a kernel
        // without zram's writeback has no such attribute. One that is there
        // but cannot be read may name a disk.
        let backing = match fs.read_file_content(&backing_path) {
            Ok(value) => value.trim().to_string(),
            Err(error) if error.nothing_there() => "none".to_string(),
            Err(error) => {
                unread.push(backing_path.display().to_string());
                return (
                    SwapSeverity::Fail,
                    format!(
                        "NAILS cannot tell whether zram swap {filename} writes pages back to a \
                         disk: it cannot read {} ({error})",
                        backing_path.display()
                    ),
                );
            }
        };
        return if backing == "none" {
            (SwapSeverity::Pass, String::new())
        } else {
            (
                SwapSeverity::Fail,
                format!(
                    "zram swap {filename} is backed by a disk device ({backing}); \
                     paged-out memory can reach persistent storage"
                ),
            )
        };
    }

    if kind == "file" {
        return (
            SwapSeverity::Fail,
            format!("file-backed swap {filename} writes memory to the decoy disk"),
        );
    }

    // swapon resolves /dev/mapper/<name> to the node it links to, so a dm-crypt
    // swap usually shows up as /dev/dm-N; its mapper name is in sysfs.
    let mapper_name = match filename.strip_prefix("/dev/mapper/") {
        Some(name) => Some(name.to_string()),
        None => filename
            .strip_prefix("/dev/")
            .filter(|node| node.starts_with("dm-"))
            .and_then(|node| {
                fs.read_file_content(&PathBuf::from(format!("/sys/block/{node}/dm/name")))
                    .ok()
            })
            .map(|name| name.trim().to_string())
            .filter(|name| !name.is_empty()),
    };
    if let Some(name) = mapper_name.as_deref() {
        return if crypttab_random_key(fs, name) {
            (
                SwapSeverity::Warn,
                format!(
                    "encrypted swap {filename} is keyed from an ephemeral random source; \
                     its contents are unrecoverable after reboot but it is still active"
                ),
            )
        } else {
            (
                SwapSeverity::Fail,
                format!(
                    "swap device {filename} is not keyed from a random ephemeral source; \
                     paged-out memory may be recoverable from disk"
                ),
            )
        };
    }

    (
        SwapSeverity::Fail,
        format!("disk swap {filename} writes memory to persistent storage"),
    )
}

/// Whether the boot opens the crypttab line `entry` with a new random key each
/// time: `/dev/urandom` or `/dev/random` is its key file, and it is opened as
/// plain dm-crypt.
///
/// `swap` and `tmp` only choose plain dm-crypt and have swap or a filesystem
/// made on the mapping (systemd 255 to 262, `parse_one_option()` and the
/// crypttab generator). The key stays the one the line names. Where it names
/// none (`none`, `-` or no field), systemd takes `<name>.key` from
/// `/etc/cryptsetup-keys.d`, or else asks for a passphrase, and either opens
/// what the swap holds after a reboot. A LUKS volume has a key of its own in
/// its header, so a random key file does not open it and systemd asks for the
/// passphrase. With `keyscript=`, Debian's scripts take the key from that
/// program (`decrypt_derived` prints one made from another volume's key), and
/// a token option has systemd take it from the token. systemd knows
/// `/dev/hwrng` as a random source too, but where that is missing it asks for
/// a passphrase, so it does not count.
fn opened_with_a_random_key(entry: &CrypttabEntry) -> bool {
    matches!(entry.key.as_deref(), Some("/dev/urandom" | "/dev/random"))
        && opens_plain(entry)
        && !any_named(
            &entry.options,
            &["keyscript", "pkcs11-uri", "fido2-device", "tpm2-device"],
        )
}

/// Whether the crypttab entry for `name` is keyed from a random ephemeral
/// source ([`opened_with_a_random_key`]).
///
/// The initramfs may have opened the swap by a line of its own crypttab, so a
/// line there for `name` with another key makes it no random one, and so does
/// that file where it cannot be read. A random key there alone does not count.
fn crypttab_random_key<F: Filesystem>(fs: &F, name: &str) -> bool {
    let Ok(content) = fs.read_file_content(Path::new(CRYPTTAB)) else {
        return false;
    };
    let initramfs = match fs.read_file_content(Path::new(INITRAMFS_CRYPTTAB)) {
        Ok(content) => content,
        Err(error) if error.nothing_there() => String::new(),
        Err(_) => return false,
    };
    parse_crypttab(&content)
        .iter()
        .find(|entry| entry.name == name)
        .is_some_and(opened_with_a_random_key)
        && parse_crypttab(&initramfs)
            .iter()
            .filter(|entry| entry.name == name)
            .all(opened_with_a_random_key)
}

/// Hibernation findings: a configured resume device or a `resume=` kernel
/// argument, either of which lets a hibernation image write memory to disk,
/// and why NAILS cannot tell about either where it cannot read its file for
/// another reason than that it is not there (a kernel without hibernation has
/// no `/sys/power/resume`); such a file lands in `unread`.
fn hibernation_findings<F: Filesystem>(
    fs: &F,
    unread: &mut Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::new();
    let mut untold = Vec::new();
    let mut read = |path: &str, what: &str| match fs.read_file_content(Path::new(path)) {
        Ok(text) => Some(text),
        Err(error) if error.nothing_there() => None,
        Err(error) => {
            untold.push(format!(
                "NAILS cannot tell whether {what}: it cannot read {path} ({error})"
            ));
            unread.push(path.to_string());
            None
        }
    };

    if let Some(resume) = read(
        SYS_POWER_RESUME,
        "a hibernation resume device is configured",
    ) {
        let resume = resume.trim();
        if !resume.is_empty() && resume != "0:0" {
            out.push(format!(
                "hibernation resume device is configured ({resume}); \
                 a hibernation image can write memory to disk"
            ));
        }
    }

    if read(PROC_CMDLINE, "the kernel command line sets resume=")
        .is_some_and(|cmdline| cmdline.split_whitespace().any(|t| t.starts_with("resume=")))
    {
        out.push(
            "kernel command line sets resume=; hibernation can write memory to disk".to_string(),
        );
    }

    (out, untold)
}

/// Pre-flight check to validate swap cannot leak memory to persistent storage.
///
/// # Security
///
/// Swap and hibernation are the two channels through which RAM contents
/// (including encryption keys and traces of the hidden session) can reach the
/// decoy disk, defeating plausible deniability. RAM-only `zram` is permitted
/// because it never touches persistent storage.
///
/// # Example
///
/// ```rust
/// use nails_base::preflight::{SwapCheck, PreFlightCheck};
/// use nails_base::filesystem::MockFilesystem;
///
/// let fs = MockFilesystem::new();
/// let check = SwapCheck::new();
///
/// // No swap active: the check passes.
/// fs.mock_set_swap_enabled(false);
/// let result = check.run(&fs).unwrap();
/// assert!(result.is_pass());
/// ```
#[derive(Debug, Default)]
pub struct SwapCheck;

impl SwapCheck {
    /// Create a new SwapCheck
    pub fn new() -> Self {
        Self
    }
}

impl<F: Filesystem> PreFlightCheck<F> for SwapCheck {
    fn name(&self) -> &'static str {
        "swap"
    }

    fn description(&self) -> &'static str {
        "Validates swap cannot leak memory to persistent storage"
    }

    fn run(&self, fs: &F) -> Result<CheckResult> {
        let posture = classify_swap(fs);
        match posture.severity {
            SwapSeverity::Pass => Ok(CheckResult::Pass(
                "no swap can leak memory to persistent storage (RAM-only zram is permitted)".into(),
            )),
            SwapSeverity::Warn => Ok(CheckResult::Warn(format!(
                "swap posture warning: {}",
                posture.findings.join("; ")
            ))),
            SwapSeverity::Fail => {
                let remediation = fail_remediation(&posture);
                Ok(CheckResult::fail_with(
                    format!(
                        "swap can leak memory to persistent storage: {}",
                        posture.findings.join("; ")
                    ),
                    remediation,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::MockFilesystem;

    /// A `/proc/swaps` header plus the given device lines.
    fn proc_swaps(entries: &[&str]) -> String {
        let mut out = String::from("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
        for e in entries {
            out.push_str(e);
            out.push('\n');
        }
        out
    }

    #[test]
    fn test_swap_check_trait_metadata() {
        let check = SwapCheck::new();
        assert_eq!(
            <SwapCheck as PreFlightCheck<MockFilesystem>>::name(&check),
            "swap"
        );
        assert_eq!(
            <SwapCheck as PreFlightCheck<MockFilesystem>>::description(&check),
            "Validates swap cannot leak memory to persistent storage"
        );
    }

    #[test]
    fn no_swap_passes() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[]));
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_pass(), "{result:?}");
    }

    #[test]
    fn missing_proc_swaps_passes() {
        let fs = MockFilesystem::new();
        // /proc/swaps absent entirely: no swap is active.
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_pass(), "{result:?}");
    }

    /// A file that is there but cannot be read may hide a channel: a swap
    /// `/proc/swaps` would list, the disk a zram device writes pages back
    /// to, a resume device or a `resume=` on the command line. NAILS cannot
    /// tell, and the check fails as for the channel, naming the file in what
    /// it says and in the fix, where the read that failed passed as none.
    #[test]
    fn a_file_that_cannot_be_read_fails_as_a_channel_would() {
        let unread = |prepare: &dyn Fn(&MockFilesystem), path: &str, says: &str| {
            let fs = MockFilesystem::new();
            prepare(&fs);
            fs.mock_set_lookup_error(path, std::io::ErrorKind::Other);
            let posture = classify_swap(&fs);
            assert_eq!(posture.severity, SwapSeverity::Fail, "{path}: {posture:?}");
            assert_eq!(posture.unread, vec![path.to_string()], "{posture:?}");
            let result = SwapCheck::new().run(&fs).unwrap();
            assert!(result.is_fail(), "{path}: {result:?}");
            assert!(result.message().contains(says), "{path}: {result:?}");
            assert_eq!(
                result.remediation(),
                Some(format!("Make {path} readable to NAILS, then run the check again.").as_str()),
                "{path}"
            );
        };
        unread(
            &|_| {},
            PROC_SWAPS,
            "NAILS cannot tell which swap is active: it cannot read /proc/swaps (",
        );
        unread(
            &|fs| {
                fs.mock_add_file(
                    PROC_SWAPS,
                    &proc_swaps(&["/dev/zram0 partition 8388604 0 100"]),
                );
            },
            "/sys/block/zram0/backing_dev",
            "NAILS cannot tell whether zram swap /dev/zram0 writes pages back to a disk: it \
             cannot read /sys/block/zram0/backing_dev (",
        );
        unread(
            &|fs| fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[])),
            SYS_POWER_RESUME,
            "NAILS cannot tell whether a hibernation resume device is configured: it cannot \
             read /sys/power/resume (",
        );
        unread(
            &|fs| fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[])),
            PROC_CMDLINE,
            "NAILS cannot tell whether the kernel command line sets resume=: it cannot read \
             /proc/cmdline (",
        );
        // Not there is none: no swap table, no writeback, no hibernation.
        let fs = MockFilesystem::new();
        for path in [
            PROC_SWAPS,
            "/sys/block/zram0/backing_dev",
            SYS_POWER_RESUME,
            PROC_CMDLINE,
        ] {
            fs.mock_set_lookup_error(path, std::io::ErrorKind::NotFound);
        }
        assert!(SwapCheck::new().run(&fs).unwrap().is_pass());
    }

    /// A file NAILS cannot read beside a channel it found: the fix names both.
    #[test]
    fn the_fix_names_a_file_that_cannot_be_read_beside_the_swap_to_disable() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/sda2 partition 8388604 0 -2"]),
        );
        fs.mock_set_lookup_error(SYS_POWER_RESUME, std::io::ErrorKind::PermissionDenied);
        let result = SwapCheck::new().run(&fs).unwrap();
        assert_eq!(
            result.remediation(),
            Some(
                "Disable the active disk swap: sudo swapoff /dev/sda2. Keep only RAM-only zram. \
                 Make /sys/power/resume readable to NAILS, then run the check again."
            )
        );
    }

    #[test]
    fn zram_without_backing_passes() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/zram0 partition 8388604 0 100"]),
        );
        fs.mock_add_file("/sys/block/zram0/backing_dev", "none\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_pass(), "{result:?}");
    }

    #[test]
    fn zram_without_backing_dev_attribute_passes() {
        let fs = MockFilesystem::new();
        // The attribute is absent; a zram device is RAM-only by default.
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/zram0 partition 8388604 0 100"]),
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_pass(), "{result:?}");
    }

    #[test]
    fn zram_with_backing_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/zram0 partition 8388604 0 100"]),
        );
        fs.mock_add_file("/sys/block/zram0/backing_dev", "/dev/sda3\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
        assert!(result.message().contains("zram0"));
        assert!(result.remediation().is_some());
    }

    #[test]
    fn partition_swap_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/sda2 partition 8388604 0 -2"]),
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
        assert!(result.message().contains("/dev/sda2"));
    }

    #[test]
    fn file_swap_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(PROC_SWAPS, &proc_swaps(&["/swapfile file 2097148 0 -3"]));
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
        assert!(result.message().contains("/swapfile"));
    }

    #[test]
    fn dmcrypt_random_key_warns() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/mapper/cryptswap partition 8388604 0 -2"]),
        );
        fs.mock_add_file(CRYPTTAB, "cryptswap /dev/sda2 /dev/urandom swap\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_warn(), "{result:?}");
        assert!(result.message().contains("cryptswap"));
    }

    /// What the swap check says of the swap `cryptswap`, whose crypttab line
    /// ends in `rest`, its key field and its options.
    fn keyed_by(rest: &str) -> CheckResult {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/mapper/cryptswap partition 8388604 0 -2"]),
        );
        fs.mock_add_file(CRYPTTAB, &format!("cryptswap /dev/sda2 {rest}\n"));
        SwapCheck::new().run(&fs).unwrap()
    }

    #[test]
    fn plain_dmcrypt_swap_with_a_random_key_file_warns() {
        for rest in [
            "/dev/urandom swap",
            "/dev/random swap",
            "/dev/urandom tmp",
            "/dev/urandom tmp=ext2",
            "/dev/urandom plain,cipher=aes-xts-plain64",
            // Debian's README and archinstall write these.
            "/dev/urandom plain,cipher=aes-xts-plain64,size=256,swap",
            "/dev/urandom cipher=aes-xts-plain64,size=512,swap,discard,x-initrd.attach",
            // The last option that sets the type wins.
            "/dev/urandom luks,swap",
        ] {
            let result = keyed_by(rest);
            assert!(result.is_warn(), "{rest}: {result:?}");
        }
    }

    #[test]
    fn the_swap_option_makes_no_random_key() {
        for rest in [
            // A key that stays on a disk.
            "/etc/keys/swap.key swap",
            "/etc/keys/swap.key swap,cipher=aes-xts-plain64,size=512",
            "/etc/keys/swap.key tmp",
            "/etc/keys/swap.key plain",
            "/swap.key:UUID=0a1b swap",
            "/dev/sda9 swap",
            // No key file: the boot takes one from /etc/cryptsetup-keys.d or
            // asks for a passphrase.
            "none swap,cipher=aes-xts-plain64",
            "- swap",
            "none tmp",
            "",
            // A key file that is no absolute path is left out, and one on
            // another device is no random source.
            "dev/urandom swap",
            "/dev/urandom:/dev/sda9 swap",
            // Opened as LUKS, whose key lies in its header.
            "/dev/urandom",
            "/dev/urandom luks",
            "/dev/urandom swap,luks",
            "/dev/urandom cipher=aes-xts-plain64,size=512",
            // A program or a token gives the key. The first is Debian's own
            // line for hibernation to a swap.
            "cryptroot cipher=aes-xts-plain64,size=256,hash=sha1,keyscript=decrypt_derived,swap",
            "/dev/urandom swap,keyscript=/usr/local/bin/key",
            "/dev/urandom swap,tpm2-device=auto",
            "/dev/urandom swap,fido2-device=auto",
            "/dev/urandom swap,pkcs11-uri=auto",
            // Where it is missing, systemd asks for a passphrase.
            "/dev/hwrng swap",
        ] {
            let result = keyed_by(rest);
            assert!(result.is_fail(), "{rest}: {result:?}");
            assert!(
                result.message().contains("not keyed from a random"),
                "{rest}: {result:?}"
            );
        }
    }

    #[test]
    fn dmcrypt_fixed_key_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/mapper/cryptswap partition 8388604 0 -2"]),
        );
        fs.mock_add_file(CRYPTTAB, "cryptswap /dev/sda2 /etc/keys/swap.key luks\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
    }

    #[test]
    fn a_one_field_crypttab_line_is_skipped_as_systemd_skips_it() {
        // systemd ignores a line with fewer than two fields, so the full line
        // after it is the swap's entry.
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/mapper/cryptswap partition 8388604 0 -2"]),
        );
        fs.mock_add_file(
            CRYPTTAB,
            "cryptswap\ncryptswap /dev/sda2 /dev/urandom swap\n",
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_warn(), "{result:?}");
    }

    #[test]
    fn a_fixed_key_in_the_initramfs_crypttab_fails() {
        let run = |crypttab: Option<&str>, initramfs: Option<&str>| {
            let fs = MockFilesystem::new();
            fs.mock_add_file(
                PROC_SWAPS,
                &proc_swaps(&["/dev/mapper/cryptswap partition 8388604 0 -2"]),
            );
            if let Some(text) = crypttab {
                fs.mock_add_file(CRYPTTAB, text);
            }
            match initramfs {
                Some(text) => fs.mock_add_file(INITRAMFS_CRYPTTAB, text),
                // It is there, and reading it fails.
                None => fs.mock_set_lookup_error(INITRAMFS_CRYPTTAB, std::io::ErrorKind::Other),
            };
            SwapCheck::new().run(&fs).unwrap()
        };
        let random = "cryptswap /dev/sda2 /dev/urandom swap\n";
        let fixed = "cryptswap /dev/sda2 /etc/keys/swap.key luks\n";
        for initramfs in [Some(fixed), None] {
            let result = run(Some(random), initramfs);
            assert!(result.is_fail(), "{initramfs:?}: {result:?}");
        }
        for initramfs in [random, "other /dev/sda3 none luks\n"] {
            let result = run(Some(random), Some(initramfs));
            assert!(result.is_warn(), "{initramfs}: {result:?}");
        }
        let result = run(None, Some(random));
        assert!(result.is_fail(), "{result:?}");
    }

    #[test]
    fn dmcrypt_without_crypttab_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/mapper/cryptswap partition 8388604 0 -2"]),
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
    }

    #[test]
    fn hibernation_resume_device_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[]));
        fs.mock_add_file(SYS_POWER_RESUME, "259:2\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
        assert!(result.message().contains("hibernation"));
    }

    #[test]
    fn hibernation_resume_zero_passes() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[]));
        fs.mock_add_file(SYS_POWER_RESUME, "0:0\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_pass(), "{result:?}");
    }

    #[test]
    fn a_dm_node_resolves_to_its_crypttab_entry() {
        // swapon resolves /dev/mapper/cryptswap to /dev/dm-1 in /proc/swaps.
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/dm-1\tpartition\t1048572\t0\t-2"]),
        );
        fs.mock_add_file("/sys/block/dm-1/dm/name", "cryptswap\n");
        fs.mock_add_file(
            CRYPTTAB,
            "cryptswap /dev/sda3 /dev/urandom swap,cipher=aes-xts-plain64\n",
        );
        let posture = classify_swap(&fs);
        assert_eq!(
            posture.severity,
            SwapSeverity::Warn,
            "{:?}",
            posture.findings
        );
    }

    #[test]
    fn an_escaped_swap_file_path_is_decoded() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/swap\\040file\tfile\t1048572\t0\t-2"]),
        );
        let posture = classify_swap(&fs);
        assert_eq!(posture.disk_swap_devices, vec!["/swap file".to_string()]);
    }

    /// A swap file whose name is no UTF-8, which the kernel gives in
    /// `/proc/swaps` as it is, fails as file swap, where the table that holds
    /// it counted as one NAILS cannot read and the fix said to make it
    /// readable. No `swapoff` finds it by the name shown, so the fix turns
    /// every swap off.
    #[test]
    fn a_swap_file_whose_name_is_no_text_fails_as_file_swap() {
        let fs = MockFilesystem::new();
        let mut table = proc_swaps(&["/dev/sda2 partition 8388604 0 -2"]).into_bytes();
        table.extend_from_slice(b"/home/caf\xe9.swap file 1048572 0 -3\n");
        fs.mock_set_file_bytes(PROC_SWAPS, &table);
        let posture = classify_swap(&fs);
        assert_eq!(posture.severity, SwapSeverity::Fail);
        assert!(posture.unread.is_empty(), "{posture:?}");
        assert_eq!(posture.disk_swap_devices, vec!["/dev/sda2".to_string()]);
        assert!(posture.unnamed_disk_swap);
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(
            result.message().contains(
                "file-backed swap /home/caf\u{fffd}.swap writes memory to the decoy disk"
            ),
            "{result:?}"
        );
        assert_eq!(
            result.remediation(),
            Some("Disable the active disk swap: sudo swapoff -a. Keep only RAM-only zram.")
        );

        // Named, it is named in the fix.
        let fs = MockFilesystem::new();
        fs.mock_set_file_bytes(
            PROC_SWAPS,
            proc_swaps(&["/home/cafe.swap file 1048572 0 -3"]).as_bytes(),
        );
        assert!(!classify_swap(&fs).unnamed_disk_swap);
        assert_eq!(
            SwapCheck::new().run(&fs).unwrap().remediation(),
            Some(
                "Disable the active disk swap: sudo swapoff /home/cafe.swap. Keep only RAM-only zram."
            )
        );
    }

    #[test]
    fn hibernation_cmdline_resume_fails() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[]));
        fs.mock_add_file(
            PROC_CMDLINE,
            "BOOT_IMAGE=/vmlinuz root=UUID=abc resume=UUID=def quiet\n",
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
        assert!(result.message().contains("resume="));
    }

    #[test]
    fn worst_severity_wins() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&[
                "/dev/zram0 partition 8388604 0 100",
                "/dev/mapper/cryptswap partition 8388604 0 -2",
                "/dev/sda2 partition 8388604 0 -3",
            ]),
        );
        fs.mock_add_file("/sys/block/zram0/backing_dev", "none\n");
        fs.mock_add_file(CRYPTTAB, "cryptswap /dev/sdb2 /dev/urandom swap\n");
        // zram passes, cryptswap warns, sda2 fails => overall Fail.
        let result = SwapCheck::new().run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
    }

    #[test]
    fn fail_remediation_names_the_active_disk_device() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/sda2 partition 8388604 0 -2"]),
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        let remediation = result.remediation().expect("fail has remediation");
        assert!(
            remediation.contains("sudo swapoff /dev/sda2"),
            "remediation should name the device: {remediation}"
        );
        assert!(
            !remediation.contains("swapoff -a"),
            "a named device must not fall back to the blanket form: {remediation}"
        );
    }

    #[test]
    fn fail_remediation_names_every_active_disk_device() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&[
                "/dev/sda2 partition 8388604 0 -2",
                "/swapfile file 2097148 0 -3",
            ]),
        );
        let result = SwapCheck::new().run(&fs).unwrap();
        let remediation = result.remediation().expect("fail has remediation");
        assert!(remediation.contains("/dev/sda2"), "{remediation}");
        assert!(remediation.contains("/swapfile"), "{remediation}");
    }

    #[test]
    fn ram_only_zram_is_not_named_in_remediation() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&[
                "/dev/zram0 partition 8388604 0 100",
                "/dev/sda2 partition 8388604 0 -2",
            ]),
        );
        fs.mock_add_file("/sys/block/zram0/backing_dev", "none\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        let remediation = result.remediation().expect("fail has remediation");
        assert!(remediation.contains("/dev/sda2"), "{remediation}");
        assert!(
            !remediation.contains("zram0"),
            "RAM-only zram must not be sent to swapoff: {remediation}"
        );
    }

    #[test]
    fn hibernation_only_failure_does_not_suggest_swapoff() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(PROC_SWAPS, &proc_swaps(&[]));
        fs.mock_add_file(SYS_POWER_RESUME, "259:2\n");
        let result = SwapCheck::new().run(&fs).unwrap();
        let remediation = result.remediation().expect("fail has remediation");
        assert!(remediation.contains("hibernation"), "{remediation}");
        assert!(
            !remediation.contains("swapoff"),
            "no disk swap is active, so swapoff should not be suggested: {remediation}"
        );
    }

    #[test]
    fn classifier_performs_no_writes() {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            PROC_SWAPS,
            &proc_swaps(&["/dev/sda2 partition 8388604 0 -2"]),
        );
        fs.mock_add_file(SYS_POWER_RESUME, "259:2\n");
        let before = fs.mock_ops().len();
        let _ = classify_swap(&fs);
        assert!(fs.mock_written_paths().is_empty(), "nothing was written");
        assert_eq!(
            fs.read_file_content(Path::new(SYS_POWER_RESUME)).unwrap(),
            "259:2\n",
            "the resume device is left as it was"
        );
        assert_eq!(
            fs.mock_ops().len(),
            before,
            "swap classification must not write: {:?}",
            fs.mock_ops()
        );
    }
}

#[cfg(test)]
#[path = "swap_fixture_tests.rs"]
mod fixture_tests;
