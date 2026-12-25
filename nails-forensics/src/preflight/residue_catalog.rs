// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Pre-flight probes driven by the residue catalog.
//!
//! Every catalog row whose pre-flight probe is a [`Probe::Paths`] list is
//! checked here: a listed path that exists (a directory only when it has
//! entries) means the channel is live on this decoy, and the finding carries the
//! row's mitigation and doc section. Rows covered by a dedicated check name it
//! in the catalog instead, so this check never duplicates them.
//!
//! Warn-only: a channel being present is something to fix or accept, never a
//! reason to refuse activation on its own. A probe path the check cannot look
//! up, for another reason than that nothing is there, warns that it cannot
//! tell whether the channel is live, also for a row whose hit is only noted.
//! The check only tests existence, lists directories and reads LVM's backups
//! (without updating access times); it writes nothing.
//!
//! It asks the automount guard before each lookup ([`Guarded`]): a probe
//! path behind an automount point that nothing is mounted on yet (a `/var`
//! mounted on demand, or `/.snapshots` as an `x-systemd.automount` mount
//! point) is not looked up, which would mount it, and warns the same way,
//! naming the point and how to mount it. Without the mount table it looks up
//! nothing.
//!
//! One hit is let go after a look inside: a backup LVM keeps of the volume
//! group the decoy itself runs on ([`own_group_backup`]). Every install on
//! LVM has one, and there is nothing to do about it.

use crate::filesystem::automount::{Guarded, OnSkip, Snapshot, describe, settle};
use crate::residue_catalog::{self, Platforms, Probe, ProbeHit, ProbeSeverity};
use crate::{Filesystem, Result};
use nails_base::blockdev::{self, DmKind, LoopFollow};
use nails_base::preflight::{CheckResult, PreFlightCheck};
use std::path::{Path, PathBuf};

/// Where LVM keeps the current metadata of each volume group.
const LVM_BACKUP: &str = "/etc/lvm/backup";

/// Pre-flight check that runs the catalog's path probes.
#[derive(Debug)]
pub struct ResidueCatalogCheck {
    /// Root of the system tree to inspect; `/` outside tests.
    root: PathBuf,
}

impl Default for ResidueCatalogCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl ResidueCatalogCheck {
    /// Create the check for the live root.
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }

    /// Inspect the tree rooted at `root` instead of `/` (tests).
    #[cfg(test)]
    fn with_root(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// `path` under the inspected root.
    fn rebase(&self, path: &str) -> PathBuf {
        self.root
            .join(Path::new(path).strip_prefix("/").unwrap_or(Path::new(path)))
    }
}

/// One probe hit.
struct Hit {
    id: &'static str,
    path: &'static str,
    severity: ProbeSeverity,
    mitigation: &'static str,
    see_also: String,
}

/// A probe path the check could not look up.
struct Untold {
    id: &'static str,
    path: &'static str,
    /// Why, naming the path.
    sentence: String,
}

impl<F: Filesystem> PreFlightCheck<F> for ResidueCatalogCheck {
    fn name(&self) -> &'static str {
        "residue-catalog"
    }

    fn description(&self) -> &'static str {
        "Warns about residue channels from the catalog that are live on this decoy"
    }

    fn run(&self, fs: &F) -> Result<CheckResult> {
        // Without the table a lookup could mount an automount point, so none
        // is made.
        let snapshot = Snapshot::read(fs, &self.root);
        if let Some(error) = snapshot.unreadable() {
            return Ok(CheckResult::Warn(format!(
                "NAILS cannot tell whether a residue channel the catalog probes is live on this \
                 decoy: NAILS cannot read the mount table ({error}), which shows where a lookup \
                 would mount an automount point, so it looks up nothing"
            )));
        }
        let guarded = Guarded::new(fs.clone(), &snapshot);
        let result = self.probe(&guarded);
        Ok(settle(result, &guarded.skipped(), OnSkip::Warn))
    }
}

impl ResidueCatalogCheck {
    /// The result of the catalog's pre-flight path probes, read through `fs`.
    fn probe<F: Filesystem>(&self, fs: &F) -> CheckResult {
        let platform = crate::platform::detect(fs)
            .ok()
            .and_then(|profile| Platforms::for_host(&profile));
        let mut hits = Vec::new();
        let mut untold = Vec::new();
        let mut probed = 0usize;

        for row in residue_catalog::catalog() {
            let Probe::Paths { paths, severity } = row.preflight else {
                continue;
            };
            if !row.platforms.applies_to(platform) {
                continue;
            }
            probed += 1;
            for path in paths {
                match residue_catalog::path_probe_hit(fs, &self.rebase(path)) {
                    ProbeHit::NoHit => {}
                    ProbeHit::Hit
                        if *path == LVM_BACKUP && own_group_backup(fs, &self.rebase(path)) => {}
                    ProbeHit::Hit => hits.push(Hit {
                        id: row.id,
                        path,
                        severity,
                        mitigation: row.mitigation,
                        see_also: row.see_also(),
                    }),
                    // Whatever the row's hit would be, a channel NAILS cannot
                    // tell about warns.
                    ProbeHit::CannotTell(error) => untold.push(Untold {
                        id: row.id,
                        path,
                        sentence: describe(path, &error).sentence,
                    }),
                }
            }
        }
        judge(&hits, &untold, probed)
    }
}

/// Whether every file in `dir`, LVM's backup folder, is of the volume group
/// that holds the decoy's root file system.
///
/// Such a file names no volume of NAILS, since the entry takes none with LVM
/// above or below it (`stack-not-crypt`). The group is compared by its uuid
/// and not by its name, which a second group can share. Whatever cannot be
/// read or told counts as another group. `/etc/lvm/archive` is not asked: it
/// keeps what a group was before, with the command that changed it.
fn own_group_backup<F: Filesystem>(fs: &F, dir: &Path) -> bool {
    let Some(own) = root_group(fs) else {
        return false;
    };
    fs.list_directory(dir).is_ok_and(|files| {
        !files.is_empty()
            && files.iter().all(|file| {
                fs.read_file_content(file)
                    .is_ok_and(|text| group_of(&text).as_ref() == Some(&own))
            })
    })
}

/// The uuid of the volume group under the decoy's root file system, without
/// its dashes: a logical volume's own is `LVM-`, the group's 32 characters and
/// the volume's 32.
fn root_group<F: Filesystem>(fs: &F) -> Option<String> {
    let mounts = fs.mount_table().ok()?;
    let root = mounts.iter().rfind(|m| m.mount_point == Path::new("/"))?;
    let device = blockdev::device_of_mount(fs, root)?;
    let layers = blockdev::stack(fs, &device, LoopFollow::Never);
    let dm = layers.first()?.dm.as_ref()?;
    let ids = dm.uuid.trim().strip_prefix("LVM-")?;
    (dm.kind == DmKind::Lvm && ids.len() >= 64)
        .then(|| ids.get(..32))
        .flatten()
        .map(str::to_string)
}

/// The uuid of the one volume group a metadata file describes, without its
/// dashes. The group is the file's only block at the left edge, and its uuid
/// the first line in it.
fn group_of(text: &str) -> Option<String> {
    let mut lines = text.lines().skip_while(|line| !opens_block(line));
    lines.next()?;
    let id = lines.next()?.trim().strip_prefix("id = \"")?;
    let id = id.strip_suffix('"')?.replace('-', "");
    lines.all(|line| !opens_block(line)).then_some(id)
}

/// Whether a line of LVM metadata opens a block at the left edge.
fn opens_block(line: &str) -> bool {
    !line.starts_with([' ', '\t', '#']) && line.trim_end().ends_with('{')
}

/// The check's result for `hits` and the probe paths it could not look up,
/// `untold`, of `probed` catalog probes.
fn judge(hits: &[Hit], untold: &[Untold], probed: usize) -> CheckResult {
    let warnings: Vec<&Hit> = hits
        .iter()
        .filter(|hit| hit.severity != ProbeSeverity::Info)
        .collect();
    let notes: Vec<&Hit> = hits
        .iter()
        .filter(|hit| hit.severity == ProbeSeverity::Info)
        .collect();

    let entry = |hit: &&Hit| {
        format!(
            "{} ({}): {} ({})",
            hit.id, hit.path, hit.mitigation, hit.see_also
        )
    };

    if warnings.is_empty() && untold.is_empty() {
        let mut message = format!(
            "no warned residue channel is live ({})",
            nails_base::output::count_noun(probed, "catalog probe", "catalog probes")
        );
        if !notes.is_empty() {
            let lines: Vec<String> = notes.iter().map(entry).collect();
            message.push_str(&format!("; noted: {}", lines.join("; ")));
        }
        return CheckResult::Pass(message);
    }

    let mut lines = Vec::new();
    if !warnings.is_empty() {
        let mut found: Vec<String> = warnings.iter().map(entry).collect();
        found.extend(notes.iter().map(|hit| format!("note: {}", entry(hit))));
        let live = if warnings.len() == 1 {
            "1 residue channel is live".to_string()
        } else {
            format!("{} residue channels are live", warnings.len())
        };
        lines.push(format!("{live} on this decoy: {}", found.join("; ")));
    }
    lines.extend(untold.iter().map(|untold| {
        format!(
            "NAILS cannot tell whether the residue channel {} is live at {}: {}",
            untold.id, untold.path, untold.sentence
        )
    }));
    if warnings.is_empty() && !notes.is_empty() {
        let found: Vec<String> = notes.iter().map(entry).collect();
        lines.push(format!("Noted: {}", found.join("; ")));
    }
    CheckResult::Warn(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RealFilesystem;

    /// Every path under `root`, sorted, with its size: a cheap fingerprint
    /// that changes when anything is created, removed or rewritten.
    fn tree_listing(root: &Path) -> Vec<(PathBuf, u64)> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let meta = entry.metadata().unwrap();
                if meta.is_dir() {
                    stack.push(entry.path());
                }
                out.push((entry.path(), meta.len()));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn a_clean_tree_passes() {
        let root = tempfile::tempdir().unwrap();
        let result = ResidueCatalogCheck::with_root(root.path())
            .run(&RealFilesystem)
            .unwrap();
        assert!(result.is_pass(), "{}", result.message());
        assert!(
            result.message().ends_with(" catalog probes)"),
            "{}",
            result.message()
        );
    }

    #[test]
    fn a_populated_lvm_archive_warns_with_its_doc_section() {
        let root = tempfile::tempdir().unwrap();
        let archive = root.path().join("etc/lvm/archive");
        std::fs::create_dir_all(&archive).unwrap();
        std::fs::write(archive.join("vg0_00000-1.vg"), "contents").unwrap();

        let result = ResidueCatalogCheck::with_root(root.path())
            .run(&RealFilesystem)
            .unwrap();

        assert!(result.is_warn(), "{}", result.message());
        assert!(
            result
                .message()
                .starts_with("1 residue channel is live on this decoy: "),
            "{}",
            result.message()
        );
        assert!(result.message().contains("lvm-metadata-archive"));
        assert!(
            result
                .message()
                .contains("decoy-requirements.md#lvm-metadata-archives")
        );

        // A second live channel: the plural.
        let udisks = root.path().join("var/lib/udisks2");
        std::fs::create_dir_all(&udisks).unwrap();
        std::fs::write(udisks.join("drive.conf"), "x").unwrap();
        let result = ResidueCatalogCheck::with_root(root.path())
            .run(&RealFilesystem)
            .unwrap();
        assert!(
            result
                .message()
                .starts_with("2 residue channels are live on this decoy: "),
            "{}",
            result.message()
        );
    }

    /// A decoy on LVM with `files` in LVM's backup folder and its root on a
    /// logical volume of the group `GROUP`.
    fn on_lvm(files: &[(&str, &str)]) -> crate::MockFilesystem {
        let fs = crate::MockFilesystem::new();
        fs.mock_set_mount_table("1 0 254:1 / / rw - ext4 /dev/mapper/vg-root rw\n");
        let device = "/sys/devices/virtual/block/dm-1";
        fs.create_symlink(Path::new(device), Path::new("/sys/dev/block/254:1"))
            .unwrap();
        fs.mock_set_path_type(device, crate::filesystem::PathKind::Dir);
        fs.mock_add_file(&format!("{device}/dev"), "254:1\n");
        fs.mock_add_file(&format!("{device}/dm/name"), "vg-root\n");
        let uuid = format!("LVM-{}{}\n", GROUP.replace('-', ""), "r".repeat(32));
        fs.mock_add_file(&format!("{device}/dm/uuid"), &uuid);
        fs.mock_set_path_type(LVM_BACKUP, crate::filesystem::PathKind::Dir);
        let paths = files.iter().map(|(name, text)| {
            let path = format!("{LVM_BACKUP}/{name}");
            fs.mock_add_file(&path, text);
            PathBuf::from(path)
        });
        fs.mock_set_directory_contents(Path::new(LVM_BACKUP), paths.collect());
        fs
    }

    const GROUP: &str = "aaaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg";

    /// What LVM writes of a volume group `name` with the uuid `id`.
    fn backup(name: &str, id: &str) -> String {
        format!(
            "# Generated by LVM2\n\ncontents = \"Text Format Volume Group\"\nversion = 1\n\n\
             description = \"Created *after* executing 'vgchange -ay'\"\n\n\
             {name} {{\n\tid = \"{id}\"\n\tseqno = 3\n\n\tphysical_volumes {{\n\n\
             \t\tpv0 {{\n\t\t\tid = \"pppppp\"\n\t\t}}\n\t}}\n}}\n"
        )
    }

    /// Debian's installer puts the decoy on LVM, so every such install has a
    /// backup of its own group and nothing to do about it.
    #[test]
    fn a_backup_of_the_decoys_own_group_is_no_warning() {
        let own = backup("debian-vg", GROUP);
        let result = ResidueCatalogCheck::new()
            .run(&on_lvm(&[("debian-vg", &own)]))
            .unwrap();
        assert!(result.is_pass(), "{result:?}");
    }

    #[test]
    fn a_backup_that_may_be_of_another_group_warns() {
        let own = backup("debian-vg", GROUP);
        // The same name, and another uuid.
        let other = backup("debian-vg", "zzzzzz-bbbb-cccc-dddd-eeee-ffff-gggggg");
        let two = format!("{own}{other}");
        for files in [
            vec![("debian-vg", other.as_str())],
            vec![("debian-vg", own.as_str()), ("hidden", other.as_str())],
            vec![("debian-vg", two.as_str())],
            vec![("debian-vg", "")],
        ] {
            let result = ResidueCatalogCheck::new().run(&on_lvm(&files)).unwrap();
            assert!(result.is_warn(), "{files:?}: {result:?}");
            assert!(result.message().contains(LVM_BACKUP), "{result:?}");
        }

        // The root on no logical volume, and a uuid that is not whole.
        let device = "/sys/devices/virtual/block/dm-1/dm/uuid";
        for text in ["CRYPT-LUKS2-00-root\n", "LVM-aaaa\n", ""] {
            let fs = on_lvm(&[("debian-vg", &own)]);
            fs.mock_add_file(device, text);
            let result = ResidueCatalogCheck::new().run(&fs).unwrap();
            assert!(result.is_warn(), "{text:?}: {result:?}");
        }

        // What a group was before stays a warning.
        let fs = on_lvm(&[("debian-vg", &own)]);
        let old = "/etc/lvm/archive/debian-vg_00000-1.vg";
        fs.mock_add_file(old, &own);
        fs.mock_set_path_type("/etc/lvm/archive", crate::filesystem::PathKind::Dir);
        fs.mock_set_directory_contents(Path::new("/etc/lvm/archive"), vec![old.into()]);
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert!(
            result.message().contains("(/etc/lvm/archive)"),
            "{result:?}"
        );
        assert!(!result.message().contains(LVM_BACKUP), "{result:?}");
    }

    #[test]
    fn an_empty_directory_is_not_a_hit() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc/lvm/archive")).unwrap();
        std::fs::create_dir_all(root.path().join("var/lib/udisks2")).unwrap();

        let result = ResidueCatalogCheck::with_root(root.path())
            .run(&RealFilesystem)
            .unwrap();
        assert!(result.is_pass(), "{}", result.message());
    }

    #[test]
    fn an_info_channel_is_noted_without_warning() {
        let root = tempfile::tempdir().unwrap();
        let clock = root.path().join("var/lib/systemd/timesync");
        std::fs::create_dir_all(&clock).unwrap();
        std::fs::write(clock.join("clock"), "").unwrap();

        let result = ResidueCatalogCheck::with_root(root.path())
            .run(&RealFilesystem)
            .unwrap();
        assert!(result.is_pass(), "{}", result.message());
        assert!(result.message().contains("timesync-clock"));
    }

    #[test]
    fn the_check_writes_nothing() {
        let root = tempfile::tempdir().unwrap();
        let udisks = root.path().join("var/lib/udisks2");
        std::fs::create_dir_all(&udisks).unwrap();
        std::fs::write(udisks.join("drive.conf"), "x").unwrap();
        let before = tree_listing(root.path());

        let _ = ResidueCatalogCheck::with_root(root.path())
            .run(&RealFilesystem)
            .unwrap();

        assert_eq!(tree_listing(root.path()), before);
    }

    /// A probe path whose lookup fails for another reason than that nothing
    /// is there was taken for one that holds nothing, so the check passed on
    /// a path it never saw. It warns that it cannot tell, naming the path
    /// and why, for a row whose hit is only noted too.
    #[test]
    fn a_probe_path_nails_cannot_look_up_warns_for_every_row() {
        use crate::MockFilesystem;
        use std::io::ErrorKind;
        let fs = MockFilesystem::new();
        fs.mock_set_lookup_error("/var/lib/chrony", ErrorKind::PermissionDenied);
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert_eq!(
            result,
            CheckResult::Warn(
                "NAILS cannot tell whether the residue channel chrony-drift is live at \
                 /var/lib/chrony: NAILS cannot look up /var/lib/chrony; run the command again \
                 with sudo"
                    .to_string()
            )
        );

        // Beside a live channel and a noted one, the line comes after them;
        // an error other than a missing permission is named.
        fs.mock_set_lookup_error("/var/lib/chrony", ErrorKind::Other);
        fs.mock_add_file("/var/lib/udisks2/drive.conf", "x");
        fs.mock_set_path_type("/var/lib/udisks2", crate::filesystem::PathKind::Dir);
        fs.mock_set_directory_contents(
            Path::new("/var/lib/udisks2"),
            vec![PathBuf::from("/var/lib/udisks2/drive.conf")],
        );
        fs.mock_add_file("/var/lib/systemd/timesync/clock", "");
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert!(result.is_warn(), "{result:?}");
        let lines: Vec<&str> = result.message().lines().collect();
        assert_eq!(lines.len(), 2, "{result:?}");
        assert!(
            lines[0].starts_with("1 residue channel is live on this decoy: udisks2-state (")
                && lines[0].contains("; note: timesync-clock ("),
            "{result:?}"
        );
        assert!(
            lines[1].starts_with(
                "NAILS cannot tell whether the residue channel chrony-drift is live at \
                 /var/lib/chrony: NAILS cannot look up /var/lib/chrony (/var/lib/chrony: "
            ),
            "{result:?}"
        );

        // Without a live channel, the noted one follows the line.
        fs.mock_set_path_exists("/var/lib/udisks2", false);
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        let lines: Vec<&str> = result.message().lines().collect();
        assert_eq!(lines.len(), 2, "{result:?}");
        assert!(
            lines[0].starts_with("NAILS cannot tell whether the residue channel chrony-drift"),
            "{result:?}"
        );
        assert!(
            lines[1].starts_with("Noted: timesync-clock ("),
            "{result:?}"
        );
    }

    /// Give `fs` a mount table of the root and a direct automount point at
    /// each of `points`, as systemd makes one for `x-systemd.automount`,
    /// nothing mounted on any.
    fn with_automounts(fs: &crate::MockFilesystem, points: &[&str]) {
        let mut table = "1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n".to_string();
        for (id, point) in points.iter().enumerate() {
            table.push_str(&format!(
                "{} 1 0:{} / {point} rw,relatime - autofs systemd-1 \
                 rw,fd={id},pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino={id}\n",
                30 + id,
                50 + id
            ));
        }
        fs.mock_set_mount_table(&table);
    }

    /// Whether `fs` was asked to look up `point` or a path below it, its
    /// links on the way followed.
    fn reached(fs: &crate::MockFilesystem, point: &str) -> bool {
        fs.mock_reached(std::path::Path::new(point))
    }

    /// A probe path behind an automount point that nothing is mounted on yet,
    /// a `/var` mounted on demand or `/.snapshots` as an `x-systemd.automount`
    /// mount point, is not looked up, which would mount it: the check warns
    /// that it cannot tell, names the point and says once how to mount it.
    /// So for a path a link on the way leads behind one. Without the mount
    /// table it looks up nothing.
    #[test]
    fn a_probe_path_behind_an_automount_point_warns_without_a_lookup() {
        use crate::filesystem::automount::mount_fix;
        let fs = crate::MockFilesystem::new();
        with_automounts(&fs, &["/var", "/.snapshots"]);
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert!(result.is_warn(), "{result:?}");
        let message = result.message();
        for line in [
            "NAILS cannot tell whether the residue channel udisks2-state is live at \
             /var/lib/udisks2: NAILS does not look up /var/lib/udisks2, since the lookup would \
             mount the automount point /var",
            "NAILS cannot tell whether the residue channel snapper-timeline is live at \
             /.snapshots: NAILS does not look up /.snapshots, since the lookup would mount the \
             automount point /.snapshots",
            "NAILS cannot tell whether the residue channel snapper-timeline is live at \
             /var/lib/snapper: NAILS does not look up /var/lib/snapper, since the lookup would \
             mount the automount point /var",
        ] {
            assert!(
                message.lines().any(|seen| seen == line),
                "{line}: {message}"
            );
        }
        let fix = mount_fix(&[Path::new("/var"), Path::new("/.snapshots")]);
        assert_eq!(message.matches(fix.as_str()).count(), 1, "{message}");
        assert!(message.ends_with(&fix), "{message}");
        for point in ["/var", "/.snapshots"] {
            assert!(!reached(&fs, point), "{point}: {:?}", fs.mock_lookups());
        }

        // A link on the way that leads behind one is followed by the guard,
        // never by a lookup.
        let fs = crate::MockFilesystem::new();
        fs.create_symlink(Path::new("/srv/lvm"), Path::new("/etc/lvm"))
            .unwrap();
        with_automounts(&fs, &["/srv"]);
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert!(
            result.message().contains(
                "NAILS cannot tell whether the residue channel lvm-metadata-archive is live at \
                 /etc/lvm/archive: NAILS does not look up /etc/lvm/archive, since the lookup \
                 would mount the automount point /srv"
            ),
            "{result:?}"
        );
        assert!(!reached(&fs, "/srv"), "{:?}", fs.mock_lookups());

        // Mounted, the same tree is probed as before.
        fs.mock_set_mount_table("1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n");
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert!(result.is_pass(), "{result:?}");

        fs.mock_set_mount_table_error("no mountinfo");
        fs.mock_clear_lookups();
        let result = ResidueCatalogCheck::new().run(&fs).unwrap();
        assert_eq!(
            result,
            CheckResult::Warn(
                "NAILS cannot tell whether a residue channel the catalog probes is live on this \
                 decoy: NAILS cannot read the mount table (/proc/self/mountinfo: no mountinfo), \
                 which shows where a lookup would mount an automount point, so it looks up \
                 nothing"
                    .to_string()
            )
        );
        assert!(fs.mock_lookups().is_empty(), "{:?}", fs.mock_lookups());
    }
}
