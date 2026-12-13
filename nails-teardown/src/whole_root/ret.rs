// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden backend's close and the root checks that `deactivate` and the
//! emergency share in the hidden session.

use crate::mountinfo::{MountEntry, parse_overlay_opts, top_mount_at};
use crate::whole_root::plan::{Plan, RootSide};
use crate::whole_root::tools;
use std::path::{Path, PathBuf};

/// Whether this process runs in the hidden root of `plan`: `/` is an overlay
/// whose upper is the plan's.
pub fn in_hidden_root(entries: &[MountEntry], plan: &Plan) -> bool {
    top_mount_at(entries, Path::new("/")).is_some_and(|root| {
        root.fstype == "overlay"
            && parse_overlay_opts(&root.super_opts).upperdir.as_deref()
                == Some(plan.upper.as_path())
    })
}

/// The init path of `side` as it resolves *before* `/run/current-system` is
/// repointed: on NixOS the init is reached through the link, which still names
/// the other side until the transition step repoints it.
pub fn init_before_repoint(side: &RootSide) -> PathBuf {
    match (&side.system, side.init.strip_prefix("/run/current-system")) {
        (Some(system), Ok(rest)) => system.join(rest),
        _ => side.init.clone(),
    }
}

/// Mark the plan's device-mapper stack for deferred removal, top first.
/// Returns each name with whether the mark took.
pub fn close_backend_deferred(plan: &Plan) -> Vec<(String, bool)> {
    let Some(dmsetup) = tools::find(plan.tools.dmsetup.as_deref(), "dmsetup") else {
        return plan.backend.iter().map(|n| (n.clone(), false)).collect();
    };
    plan.backend
        .iter()
        .map(|name| (name.clone(), tools::remove_deferred(&dmsetup, name)))
        .collect()
}

/// What became of one backend device when the decoy side closed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendClose {
    /// It is closed: its key has left kernel memory.
    Closed,
    /// It is still open, in use (mounted, or a device stacked on it).
    InUse,
}

/// On the decoy side, close the plan's device-mapper stack, top first, where
/// nothing uses it any more. A device in use is left open and reported: the
/// operator may have the hidden volume mounted on purpose. Devices that are
/// already gone are not listed.
pub fn close_idle_backend(plan: &Plan, mapper_dir: &Path) -> Vec<(String, BackendClose)> {
    let present: Vec<&String> = plan
        .backend
        .iter()
        .filter(|name| crate::nomount::exists(&mapper_dir.join(name)))
        .collect();
    if present.is_empty() {
        return Vec::new();
    }
    let dmsetup = tools::find(plan.tools.dmsetup.as_deref(), "dmsetup");
    present
        .into_iter()
        .map(|name| {
            let closed = dmsetup
                .as_deref()
                .is_some_and(|dmsetup| tools::remove_now(dmsetup, name));
            let state = if closed {
                BackendClose::Closed
            } else {
                BackendClose::InUse
            };
            (name.clone(), state)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mountinfo::parse_mountinfo;
    use crate::whole_root::plan::sample;

    #[test]
    fn the_hidden_root_is_recognised_by_its_upper() {
        let plan = sample();
        let hidden = parse_mountinfo(
            "30 1 0:30 / / rw - overlay overlay rw,lowerdir=/run/overlay-runtime/lower,upperdir=/mnt/data/root/upper,workdir=/mnt/data/root/work\n",
        );
        assert!(in_hidden_root(&hidden, &plan));
        let other = parse_mountinfo(
            "30 1 0:30 / / rw - overlay overlay rw,lowerdir=/x,upperdir=/elsewhere/upper,workdir=/w\n",
        );
        assert!(!in_hidden_root(&other, &plan));
        let decoy = parse_mountinfo("30 1 8:2 / / rw - ext4 /dev/vda2 rw\n");
        assert!(!in_hidden_root(&decoy, &plan));
    }

    #[test]
    fn a_nixos_init_is_checked_through_the_system_it_will_point_at() {
        let side = RootSide {
            init: PathBuf::from("/run/current-system/systemd/lib/systemd/systemd"),
            system: Some(PathBuf::from("/nix/store/aaa-nixos-system")),
        };
        assert_eq!(
            init_before_repoint(&side),
            Path::new("/nix/store/aaa-nixos-system/systemd/lib/systemd/systemd")
        );
        let fhs = RootSide {
            init: PathBuf::from("/usr/lib/systemd/systemd"),
            system: None,
        };
        assert_eq!(
            init_before_repoint(&fhs),
            Path::new("/usr/lib/systemd/systemd")
        );
    }

    #[test]
    fn an_idle_backend_is_closed_and_one_in_use_reported() {
        use crate::test_support::write_executable;
        let dir = tempfile::tempdir().unwrap();
        let mapper = dir.path().join("mapper");
        std::fs::create_dir(&mapper).unwrap();
        let mut plan = sample();
        plan.backend = vec!["top".to_string(), "gone".to_string()];
        assert!(close_idle_backend(&plan, &mapper).is_empty());

        std::fs::write(mapper.join("top"), "").unwrap();
        for (exit, expected) in [(0, BackendClose::Closed), (1, BackendClose::InUse)] {
            let tool = dir.path().join(format!("dmsetup-{exit}"));
            write_executable(&tool, format!("#!/bin/sh\nexit {exit}\n"), 0o755);
            plan.tools.dmsetup = Some(tool);
            assert_eq!(
                close_idle_backend(&plan, &mapper),
                vec![("top".to_string(), expected)]
            );
        }
    }
}
