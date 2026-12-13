// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's network state, recorded at entry.
//!
//! The overlay shares the host's network state between the decoy and the
//! hidden session: the same links, hardware addresses and hostname, the same
//! routing policy, firewall tables and network settings
//! ([`network_policy`](crate::whole_root::network_policy)), and the per-link
//! state the service manager keeps in `/run`
//! ([`network_run`](crate::whole_root::network_run)).
//!
//! [The record](NetworkRecord), taken in the decoy before the first switch,
//! holds the decoy's links (index, name, whether the kernel made it, the
//! hardware address and, for a Wi-Fi interface, its radio), the decoy's live
//! hostname, its routing policy, tables and settings, and a copy of the
//! runtime-state directories. The rules and tables are asked of the kernel
//! itself, over netlink ([`NetKernel`]): no program starts on the decoy. The
//! links are read from sysfs and the hostname and the runtime directories are
//! plain files, so all of it is testable without a privileged network.
//!
//! Entry records each part on its own, and a part it cannot read (the list of
//! links, the copy of the runtime state, the kernel's list of rules or tables)
//! is recorded as unknown.

pub use crate::whole_root::net_kernel::{NetKernel, Netlink};
use crate::whole_root::network_policy::Policy;
use crate::whole_root::network_run;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The record's file name inside the runtime directory (neutral, no product
/// name, like the other runtime files).
pub const RECORD_NAME: &str = "net-identity";

/// The default location of the kernel's live hostname, read and written as a
/// plain file (a write sets the hostname as `sethostname(2)` would).
pub const PROC_HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// The default location the kernel lists the host's links under.
pub const SYS_CLASS_NET: &str = "/sys/class/net";

/// The default root of the kernel's settings, of which the record holds the
/// network ones.
pub const PROC_SYS: &str = "/proc/sys";

/// The fallback devices the kernel's tunnel modules make when they load
/// (`ipip` makes `tunl0`, `sit` makes `sit0`, `ip_gre` makes `gre0`, `gretap0`
/// and `erspan0`). The kernel keeps such a device when it is asked to delete
/// it: the deletion succeeds and the link stays, so the way back of a session
/// that loaded one of these modules powers off.
pub const KERNEL_KEPT_LINKS: [&str; 9] = [
    "tunl0", "sit0", "ip6tnl0", "gre0", "gretap0", "erspan0", "ip6gre0", "ip_vti0", "ip6_vti0",
];

/// Where the network state is read and written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Places {
    /// The `/run` root the per-link runtime state sits under.
    pub run: PathBuf,
    /// Where the kernel lists the links ([`SYS_CLASS_NET`]).
    pub sys_class_net: PathBuf,
    /// The kernel's live hostname ([`PROC_HOSTNAME`]).
    pub proc_hostname: PathBuf,
    /// The kernel's settings ([`PROC_SYS`]).
    pub proc_sys: PathBuf,
}

impl Places {
    /// The real system's places, with the runtime state below `run`.
    pub fn system(run: &Path) -> Self {
        Places {
            run: run.to_path_buf(),
            sys_class_net: PathBuf::from(SYS_CLASS_NET),
            proc_hostname: PathBuf::from(PROC_HOSTNAME),
            proc_sys: PathBuf::from(PROC_SYS),
        }
    }
}

/// A link as the kernel lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// The kernel's interface index.
    pub index: u32,
    /// The interface name.
    pub name: String,
    /// Whether the kernel made the link (no backing hardware device), so the
    /// way back may delete it.
    pub virtual_link: bool,
    /// The hardware address, lower-case and colon-separated as the kernel
    /// prints it, or `None` when the link has none.
    pub mac: Option<String>,
    /// The Wi-Fi radio the link is an interface of (`phy0`), or `None` for a
    /// link that is not a Wi-Fi interface.
    pub phy: Option<String>,
}

/// The decoy's network state, taken in the decoy before the first switch. A
/// part that could not be read is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRecord {
    /// The decoy's links.
    links: Option<Vec<Link>>,
    /// The decoy's live hostname, without a trailing newline; empty when it
    /// could not be read.
    hostname: Vec<u8>,
    /// The decoy's routing policy, firewall tables and network settings.
    policy: Policy,
    /// A copy of the runtime-state directories.
    run: Option<Vec<network_run::RunEntry>>,
}

impl NetworkRecord {
    /// Take the record at `places`, asking `kernel` for the rules and
    /// tables. Reading only; nothing is changed.
    pub fn capture(places: &Places, kernel: &dyn NetKernel) -> Self {
        NetworkRecord {
            links: observe_links(&places.sys_class_net),
            hostname: read_hostname(&places.proc_hostname),
            policy: Policy::capture(kernel, &places.proc_sys),
            run: network_run::snapshot(&places.run),
        }
    }

    /// The record as bytes for the runtime directory.
    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }
}

/// Read the links the kernel lists under `sys_class_net`; `None` when the list
/// or one of its links cannot be read.
pub fn observe_links(sys_class_net: &Path) -> Option<Vec<Link>> {
    let mut links = Vec::new();
    for entry in std::fs::read_dir(sys_class_net).ok()? {
        if let Some(link) = read_link(sys_class_net, &entry.ok()?.file_name()).ok()? {
            links.push(link);
        }
    }
    links.sort_by(|a, b| a.name.cmp(&b.name));
    Some(links)
}

/// Read one link's facts: `None` when the name is not a link (a file such as
/// `bonding_masters`, or a directory without an interface index) or the link
/// went away while it was read.
// sysfs holds no automount points.
#[allow(clippy::disallowed_methods)]
fn read_link(sys_class_net: &Path, name: &OsStr) -> std::io::Result<Option<Link>> {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let dir = sys_class_net.join(name);
    match std::fs::metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(None),
        Err(e) if gone(&e) => return Ok(None),
        Err(e) => return Err(e),
    }
    let index = match std::fs::read_to_string(dir.join("ifindex")) {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| std::io::Error::other("an interface index that is no number"))?,
        Err(e) if gone(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    // A hardware device has a `device` link to its backing bus device; a link
    // the kernel made (lo, a tunnel, a bridge) has none. A Wi-Fi interface
    // has a `phy80211` link to its radio as well.
    let virtual_link = std::fs::symlink_metadata(dir.join("device")).is_err();
    let mac = read_trimmed(&dir.join("address")).filter(|mac| !mac.is_empty());
    let phy = std::fs::read_link(dir.join("phy80211"))
        .ok()
        .and_then(|radio| radio.file_name().map(|n| n.to_string_lossy().into_owned()));
    Ok(Some(Link {
        index,
        name: name.to_string_lossy().into_owned(),
        virtual_link,
        mac,
        phy,
    }))
}

/// Read a one-line sysfs or proc file, trimmed of trailing whitespace.
fn read_trimmed(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim_end().to_string())
}

/// Read the live hostname, without a trailing newline.
pub fn read_hostname(proc_hostname: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(proc_hostname).unwrap_or_default();
    while bytes.last().is_some_and(|b| b.is_ascii_whitespace()) {
        bytes.pop();
    }
    bytes
}

#[cfg(test)]
#[path = "network_tests.rs"]
mod tests;
