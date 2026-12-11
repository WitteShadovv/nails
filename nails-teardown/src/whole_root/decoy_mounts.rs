// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's mounts, recorded at entry.
//!
//! [`record`] reads the decoy's tree at entry: every mount below the decoy
//! root, but the API filesystems below `/proc`, `/sys` and `/dev` (PID 1 moves
//! those into the next root itself), `/run` and what is below it, and the
//! hidden volume. It keeps each mount whose filesystem is the decoy root's or
//! a carried one ([`crate::whole_root::carry`]), through a directory that holds
//! the mount's own, on a parent it keeps too: its mount point, that directory,
//! its per-mount options and the ID that libmount's `utab` lines name it by,
//! in the order the decoy mounted them. The others it returns as lost, for the
//! entry to report: among them a bind of a file or directory that was deleted
//! since (the kernel shows its directory as `<path>//deleted`), and a mount on
//! an automount point.

use crate::mountinfo::{MountEntry, top_mount_at};
use crate::whole_root::nextroot;
use crate::whole_root::plan::{CarriedMount, DecoyMount, MountSource};
use std::collections::{HashMap, HashSet};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The trees below these mount points are not the decoy's own (see the
/// module docs).
const NOT_THE_TREE: [&str; 4] = ["/proc", "/sys", "/dev", "/run"];

/// What the kernel appends to the directory a mount shows once that file or
/// directory is deleted. A path it shows has no `//` otherwise.
const DELETED: &[u8] = b"//deleted";

/// Why the way back cannot make a decoy mount again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Neither the decoy root nor a carried mount shows its directory: its
    /// filesystem is not one the session carries, or the session carries
    /// another mount of it that does not reach the directory.
    NoWayBack,
    /// The mount it sits on does not come back.
    ParentLost,
    /// It has a per-mount flag a remount cannot set (an idmapped mount).
    Options,
    /// The file or directory it shows was deleted.
    Deleted,
    /// It sits on an automount point: the decoy's start sets the automount
    /// up again, and the next access mounts it again.
    Automounted,
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Why::NoWayBack => "the session carries no mount that reaches its filesystem",
            Why::ParentLost => "the mount it sits on does not come back",
            Why::Options => "its mount options cannot be set again",
            Why::Deleted => "the file or directory it shows was deleted",
            Why::Automounted => {
                "it sits on an automount point, which the decoy's start sets up again"
            }
        })
    }
}

/// A decoy mount the way back cannot make again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lost {
    /// Its mount ID in the decoy at entry.
    pub id: i32,
    /// Its mount point in the decoy root.
    pub target: PathBuf,
    /// Its filesystem type, as the mount table shows it.
    pub fstype: String,
    /// Its source, as the mount table shows it.
    pub source: PathBuf,
    /// Why.
    pub why: Why,
}

impl Lost {
    /// Whether a process of the decoy serves it (FUSE) or PID 1 does (an
    /// automount point, and what an access mounted on one): it ends with the
    /// decoy's userspace anyway, and the decoy's start sets up what it needs
    /// again.
    pub fn ends_with_its_server(&self) -> bool {
        self.why == Why::Automounted
            || self.fstype == "fuse"
            || self.fstype.starts_with("fuse.")
            || self.fstype == "autofs"
    }
}

/// What [`record`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    /// The mounts the way back makes again, the decoy root first.
    pub mounts: Vec<DecoyMount>,
    /// The decoy's mounts it cannot make again, in the order of the mount
    /// table.
    pub lost: Vec<Lost>,
}

/// Whether the mount point `point`, as the decoy sees it, is in the decoy's
/// tree (see the module docs) given its hidden volume at `hidden_root`.
pub fn in_tree(point: &Path, hidden_root: &Path) -> bool {
    !point.starts_with(hidden_root) && !NOT_THE_TREE.iter().any(|api| point.starts_with(api))
}

/// The mounts below `root`, found by their parents, in the order of the
/// mount table but each after the mount it sits on.
fn below<'a>(mounts: &'a [MountEntry], root: &MountEntry) -> Vec<&'a MountEntry> {
    let mut placed = HashSet::from([root.mount_id]);
    let mut pending: Vec<&MountEntry> = mounts
        .iter()
        .filter(|m| m.mount_id != root.mount_id)
        .collect();
    let mut ordered = Vec::new();
    while let Some(next) = pending.iter().position(|m| placed.contains(&m.parent_id)) {
        let mount = pending.remove(next);
        placed.insert(mount.mount_id);
        ordered.push(mount);
    }
    ordered
}

/// Where the way back takes `mount` from, and its directory relative to the
/// one that source shows: the decoy root, else a carried mount of its
/// filesystem whose directory holds the mount's own.
fn source_of(
    mount: &MountEntry,
    root: &MountEntry,
    carried: &[CarriedMount],
) -> Option<(MountSource, PathBuf)> {
    let within = |dev: &str, shown: &Path| {
        (mount.dev == dev)
            .then(|| mount.root.strip_prefix(shown).ok())
            .flatten()
            .map(Path::to_path_buf)
    };
    if let Some(path) = within(&root.dev, &root.root) {
        return Some((MountSource::Root, path));
    }
    carried.iter().enumerate().find_map(|(index, carried)| {
        let path = within(carried.dev.as_deref()?, carried.root.as_deref()?)?;
        Some((MountSource::Carried(index), path))
    })
}

/// Why the way back cannot make `mount` again, as far as its own line and
/// the mounts kept before it tell, or `None`. `by_id` holds the mount table by
/// mount ID. The top mount at a carried mount point is kept even when the
/// mount below it is lost, as long as the mount the stack there sits on is
/// kept: the way back puts it back on what is there, as it did before
/// anything else was recorded.
fn why_lost(
    mount: &MountEntry,
    by_id: &HashMap<i32, &MountEntry>,
    kept: &HashSet<i32>,
    carried_tops: &[i32],
) -> Option<Why> {
    let on_kept = || {
        carried_tops.contains(&mount.mount_id)
            && stack_base(mount, by_id).is_some_and(|base| kept.contains(&base))
    };
    if mount.root.as_os_str().as_bytes().ends_with(DELETED) {
        Some(Why::Deleted)
    } else if by_id
        .get(&mount.parent_id)
        .is_some_and(|parent| parent.fstype == "autofs")
    {
        Some(Why::Automounted)
    } else if !kept.contains(&mount.parent_id) && !on_kept() {
        Some(Why::ParentLost)
    } else if nextroot::per_mount_flags(&mount.mount_opts).is_none() {
        Some(Why::Options)
    } else {
        None
    }
}

/// The ID of the mount that the stack at `mount`'s mount point sits on: the
/// one its mount point lies on.
fn stack_base(mount: &MountEntry, by_id: &HashMap<i32, &MountEntry>) -> Option<i32> {
    let mut current = mount;
    // No stack is higher than the table is long.
    for _ in 0..by_id.len() {
        let parent = by_id.get(&current.parent_id)?;
        if parent.mount_point != current.mount_point {
            return Some(parent.mount_id);
        }
        current = parent;
    }
    None
}

/// Record the decoy's mounts that the way back makes again, and those it
/// cannot (see the module docs). `mounts` is the decoy's mount table with its
/// mount points as the decoy sees them, `hidden_root` the hidden volume as the
/// decoy sees it, and `carried` what the session carries, each with the
/// filesystem and the directory its mount shows.
pub fn record(mounts: &[MountEntry], hidden_root: &Path, carried: &[CarriedMount]) -> Record {
    let Some(root) = top_mount_at(mounts, Path::new("/")) else {
        return Record::default();
    };
    let by_id: HashMap<i32, &MountEntry> = mounts.iter().map(|m| (m.mount_id, m)).collect();
    let mut record = Record::default();
    record.mounts.push(DecoyMount {
        id: root.mount_id,
        target: PathBuf::from("/"),
        source: MountSource::Root,
        path: PathBuf::new(),
        // Options a remount cannot set stay as the device mount gives them.
        options: nextroot::per_mount_flags(&root.mount_opts)
            .map(|_| root.mount_opts.clone())
            .unwrap_or_default(),
        restored: None,
    });
    let carried_tops: Vec<i32> = carried
        .iter()
        .filter_map(|carried| top_mount_at(mounts, &carried.target))
        .map(|mount| mount.mount_id)
        .collect();
    let mut kept = HashSet::from([root.mount_id]);
    for mount in below(mounts, root) {
        if !in_tree(&mount.mount_point, hidden_root) {
            continue;
        }
        let lost = |why| Lost {
            id: mount.mount_id,
            target: mount.mount_point.clone(),
            fstype: mount.fstype.clone(),
            source: mount.source.clone(),
            why,
        };
        match (
            why_lost(mount, &by_id, &kept, &carried_tops),
            source_of(mount, root, carried),
        ) {
            (Some(why), _) => record.lost.push(lost(why)),
            (None, None) => record.lost.push(lost(Why::NoWayBack)),
            (None, Some((source, path))) => {
                kept.insert(mount.mount_id);
                record.mounts.push(DecoyMount {
                    id: mount.mount_id,
                    target: mount.mount_point.clone(),
                    source,
                    path,
                    options: mount.mount_opts.clone(),
                    restored: None,
                });
            }
        }
    }
    record
}

#[cfg(test)]
#[path = "decoy_mounts_tests.rs"]
mod tests;
