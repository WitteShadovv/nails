// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The switch into the hidden root. `nails-root` mounts on `/sysroot` as
//! ext4 with `nodiscard`, so ext4 asks no discard of the blocks it frees on
//! its own. A trim asked in the session (`fstrim`, or `BLKDISCARD` on
//! `nails-root`) goes no further than `nails-root`: dm-crypt passes no
//! discard down without `allow_discards`, which the configuration refuses.
//! At the switch the RAM disk's files go, `/init` and the
//! modules among them, so their RAM is free before the hidden system
//! starts; the specials move into the hidden root, which becomes the root,
//! and its init is executed in place of nails-init, as PID 1.

use crate::exit::{Kernel, Why, stop_if};
use crate::{at, fence, mounts, node};
use nails_fence::sysfs::DevNum;
use rustix::mount::MountFlags;
use std::io;

/// Where the hidden root mounts.
pub const SYSROOT: &str = "/sysroot";

/// The one neutral line nails-init prints before the switch.
pub const MARKER: &str = "nails-init: switch_root";

/// What stays in the RAM disk's root: the mounts, which move.
const KEPT: [&str; 5] = ["dev", "proc", "sys", "run", "sysroot"];

/// Mount `root` on [`SYSROOT`], which the guard found empty.
pub fn mount_root(k: &impl Kernel, root: DevNum) -> Result<(), Why> {
    let sysroot = at(k, SYSROOT);
    std::fs::create_dir(&sysroot).map_err(|_| Why::Root)?;
    let node = node(k, true, root).map_err(|_| Why::Root)?;
    let source = node.to_str().ok_or(Why::Root)?;
    k.mount(source, &sysroot, "ext4", MountFlags::empty(), "nodiscard").map_err(|_| Why::Root)
}

/// Delete every file of the RAM disk but the mounts that move.
// the RAM disk's own root holds no automount points.
#[allow(clippy::disallowed_methods)]
fn delete(k: &impl Kernel) -> io::Result<()> {
    for entry in std::fs::read_dir(k.root())? {
        let entry = entry?;
        if KEPT.iter().any(|kept| entry.file_name() == *kept) {
            continue;
        }
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Delete the RAM disk's files, check that no device stays open, move the
/// specials into the hidden root, say [`MARKER`], and execute `init` in the
/// hidden root. It returns only why it failed. The check reads `/proc`, so
/// it comes before `/proc` moves; the moves open nothing.
pub fn switch(k: &impl Kernel, init: &str) -> Why {
    let sysroot = at(k, SYSROOT);
    let moved = delete(k).map_err(|_| Why::Switch);
    let moved = moved.and_then(|()| stop_if(!fence::no_device_fds(k), Why::Probe(9)));
    if let Err(why) = moved.and_then(|()| mounts::into(k, &sysroot)) {
        return why;
    }
    k.say(MARKER);
    k.switch_root(&sysroot, init);
    Why::Switch
}

#[cfg(test)]
#[path = "switch_tests.rs"]
mod tests;
