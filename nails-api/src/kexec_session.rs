// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether `/` is the root of a hidden session that `nails-kexec` entered:
//! the read both ends make, the window before it offers the session's pages
//! and the helper before it runs any of them.
//!
//! `nails-init` maps the volume's top crypt layer as the device-mapper device
//! `nails-root` and mounts it, ext4, as the root it switches to. So such a
//! session's `/` (the last mount on `/` in the mount table, the one in view)
//! is ext4 on a block device whose device-mapper name is `nails-root`. The
//! mount table gives the device's number; its name comes from
//! `/sys/dev/block/<major>:<minor>/dm/name`, which the caller reads. Anything
//! unexpected reads as no: a page of the session's is offered, and run, only
//! where both reads say yes.

use std::time::Duration;

/// The file in the tmpfs `/run` that is there once a power-off of `nails` has
/// begun: its limit runs (`nails_fence::limit`), so the computer is off or
/// restarts by the end of it. A power-off that returned an error takes the
/// file away again.
pub const POWER_OFF_BEGUN: &str = "/run/nails-power-off";

/// How long the window leaves a power-off that has begun alone. It is longer
/// than that limit: systemd's power-off beside it would end the program that
/// holds the limit.
pub const POWER_OFF_BEGUN_WAIT: Duration = Duration::from_secs(35);

/// The device-mapper name of the session's root.
pub const ROOT_NAME: &str = "nails-root";

/// The file that names a block device's device-mapper name, for its number.
#[must_use]
pub fn dm_name_path(major: u32, minor: u32) -> String {
    format!("/sys/dev/block/{major}:{minor}/dm/name")
}

/// The number of the device `/` is mounted from, when `/` (its last mount
/// in `mountinfo`, byte for byte) is ext4; `None` for anything else.
#[must_use]
pub fn ext4_root_device(mountinfo: &[u8]) -> Option<(u32, u32)> {
    let line = mountinfo
        .split(|&b| b == b'\n')
        .rfind(|line| field(line, 4) == Some(b"/".as_slice()))?;
    let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
    let separator = fields.iter().position(|&f| f == b"-")?;
    if separator < 6 || fields.get(separator + 1) != Some(&b"ext4".as_slice()) {
        return None;
    }
    let number = std::str::from_utf8(fields.get(2)?).ok()?;
    let (major, minor) = number.split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Field `index` of a mountinfo line.
fn field(line: &[u8], index: usize) -> Option<&[u8]> {
    line.split(|&b| b == b' ').nth(index)
}

/// Whether `mountinfo` and `dm_name` (the device-mapper name of a block
/// device by its number, `None` when it has none or it cannot be read) say
/// that `/` is a session's root.
#[must_use]
pub fn is_session(mountinfo: &[u8], dm_name: &dyn Fn(u32, u32) -> Option<String>) -> bool {
    ext4_root_device(mountinfo)
        .and_then(|(major, minor)| dm_name(major, minor))
        .is_some_and(|name| name.trim_end_matches('\n') == ROOT_NAME)
}

#[cfg(test)]
#[path = "kexec_session_tests.rs"]
mod tests;
