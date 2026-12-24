// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The note for a start in which nobody can log in.
//!
//! An offline update or an SELinux relabel that waits in the volume's system
//! runs at its next start, for which the tripwire gives two hours instead of
//! ten minutes ([`nails_tripwire::effects::limit`]). The volume is open all
//! that time, so `activate` and `check` say so first.

use crate::Refusal;
use crate::activate::unreadable;
use rustix::fd::BorrowedFd;
use rustix::fs::OFlags;
use std::io;

/// What waits at the root of a system, each with the target its generator
/// then boots: the links systemd's system-update generator reads
/// (PackageKit makes the first), and the file Fedora's
/// `selinux-autorelabel-generator.sh` looks for. The targets are those of
/// [`nails_tripwire::effects::LONG`].
pub const WAITING: [(&str, &str); 3] = [
    ("system-update", "system-update.target"),
    ("etc/system-update", "system-update.target"),
    (".autorelabel", "selinux-autorelabel.target"),
];

/// Whether one of [`WAITING`] is there in the system under the volume's root
/// `root`. Each is looked up as if `root` were `/`, so no link on the volume
/// leads out of it, and is not followed itself. Any error but its absence
/// refuses. One that is left over where nothing would run it counts too: the
/// note then says too much, never too little.
pub fn update_waiting(root: BorrowedFd<'_>) -> Result<bool, Refusal> {
    for (name, _) in WAITING {
        match nails_enter::kernel::open_in(root, name, OFlags::PATH | OFlags::NOFOLLOW) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(unreadable("whether an update waits on the volume")(e)),
        }
    }
    Ok(false)
}

/// What the operator is told when one waits: it runs at the next start, whose
/// end then powers off, at the tripwire's limit for it at the latest
/// ([`nails_tripwire::effects::UPDATE`]).
pub const UPDATE_NOTE: &str = "An update or an SELinux relabel is waiting. It runs during this start, then the computer turns off, after two hours at the latest, finished or not. The volume is open until then, so stay with the computer, and do not hold the power button, even if the screen stays dark. Start again after that.";

#[cfg(test)]
#[path = "waiting_tests.rs"]
mod tests;
