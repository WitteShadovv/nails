// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The RAM disk's special filesystems. They are mounted first, with the
//! options systemd gives its own, so the hidden system's systemd finds them
//! as it would have mounted them, and they move into the hidden root last,
//! each with the mounts below it.

use crate::at;
use crate::exit::{Kernel, Why};
use rustix::mount::MountFlags;
use std::{os::unix::fs::DirBuilderExt, path::Path};

/// nails-init's own tmpfs: the probe nodes, the nodes it opens disks by,
/// and the counters' baseline. `/run` is mounted `nodev`, as systemd mounts
/// it, and a node there does not open, so nails-init's nodes live on a
/// tmpfs of their own, which only root may enter. It moves into the hidden
/// root with `/run`.
pub const NAILS: &str = "/run/nails";

/// What the hidden system's systemd labels again once it has loaded the
/// SELinux policy, as an initrd asks it to (systemd's `relabel-extra.d`):
/// it relabels `/run` itself but not the filesystems mounted below it, so
/// the ramfs `/run/keys` would keep the label every file of a RAM
/// filesystem gets before a policy is loaded (`tmpfs_t`, not the policy's
/// `var_run_t`). The clock step ([`crate::zone::apply`]) also writes
/// `/etc/localtime` and `/etc/adjtime` anew at every entry, before a policy
/// is loaded, so they would carry no label (`unlabeled_t`, which chronyd,
/// hostnamed and sshd may not read): they are asked for too, and get the
/// policy's (`locale_t`, `adjtime_t`). `/run/keys` is the hidden system's
/// own directory, where its services keep keys. [`NAILS`] is nails-init's,
/// mode 0700, used by nails-init alone (also at power-off, unconfined), so
/// its pre-policy label matters to no service. A system without SELinux
/// never reads the file; it stays in `/run`, which is RAM.
pub const RELABEL: (&str, &str) =
    ("/run/systemd/relabel-extra.d/nails.relabel", "/run/keys\n/etc/localtime\n/etc/adjtime\n");

/// The filesystems that move into the hidden root, in this order.
const MOVED: [&str; 4] = ["/dev", "/proc", "/sys", "/run"];

/// Mount `/proc`, `/sys`, devtmpfs, `/dev/pts`, `/dev/shm`, a tmpfs `/run`,
/// a ramfs `/run/keys` (a ramfs never swaps) and the cgroup2 hierarchy,
/// then [`NAILS`] on a directory it makes, and ask for `/run/keys` to be
/// labelled ([`RELABEL`]).
pub fn specials(k: &impl Kernel) -> Result<(), Why> {
    let (nosuid, nodev, noexec) = (MountFlags::NOSUID, MountFlags::NODEV, MountFlags::NOEXEC);
    let specials = [
        ("proc", "/proc", nosuid | nodev | noexec, ""),
        ("sysfs", "/sys", nosuid | nodev | noexec, ""),
        ("devtmpfs", "/dev", nosuid, "mode=0755"),
        ("devpts", "/dev/pts", nosuid | noexec, "mode=0620,gid=5"),
        ("tmpfs", "/dev/shm", nosuid | nodev, "mode=1777"),
        ("tmpfs", "/run", nosuid | nodev, "mode=0755"),
        ("ramfs", "/run/keys", nosuid | nodev, "mode=0750"),
        ("cgroup2", "/sys/fs/cgroup", nosuid | nodev | noexec, "nsdelegate,memory_recursiveprot"),
    ];
    for (fstype, target, flags, data) in specials {
        let target = at(k, target);
        std::fs::create_dir_all(&target).map_err(|_| Why::Mount)?;
        k.mount(fstype, &target, fstype, flags, data).map_err(|_| Why::Mount)?;
    }
    let nails = at(k, NAILS);
    let mut dir = std::fs::DirBuilder::new();
    dir.mode(0o700).create(&nails).map_err(|_| Why::Mount)?;
    k.mount("tmpfs", &nails, "tmpfs", nosuid | noexec, "mode=0700").map_err(|_| Why::Mount)?;
    let (file, text) = RELABEL;
    let file = at(k, file);
    let dir = file.parent().ok_or(Why::Mount)?;
    std::fs::create_dir_all(dir).map_err(|_| Why::Mount)?;
    std::fs::write(&file, text).map_err(|_| Why::Mount)
}

/// Move `/dev`, `/proc`, `/sys` and `/run` into `new_root`.
pub fn into(k: &impl Kernel, new_root: &Path) -> Result<(), Why> {
    for dir in MOVED {
        let to = new_root.join(dir.trim_start_matches('/'));
        std::fs::create_dir_all(&to).map_err(|_| Why::Switch)?;
        k.move_mount(&at(k, dir), &to).map_err(|_| Why::Switch)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "mounts_tests.rs"]
mod tests;
