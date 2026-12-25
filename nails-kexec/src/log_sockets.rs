// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The sockets that logs go through, and which process holds which, for the
//! checks of [`crate::pre_entry`].

use crate::pre_entry::Process;
use std::collections::{BTreeMap, BTreeSet};

/// The journal's own socket: its holder, other than systemd, is the journal.
pub const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";
/// The socket the journal forwards to a syslog daemon.
pub const SYSLOG_SOCKET: &str = "/run/systemd/journal/syslog";
/// The syslog sockets programs write to.
pub const DEV_LOG: [&str; 2] = ["/dev/log", "/run/systemd/journal/dev-log"];
/// `NETLINK_AUDIT`.
pub const NETLINK_AUDIT: u32 = 9;

/// The sockets that carry logs, by inode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    /// Unix sockets bound to a log path, with the path.
    pub unix: BTreeMap<u64, String>,
    /// Audit netlink sockets, each with whether it joined a group.
    pub audit: BTreeMap<u64, bool>,
    /// The process the kernel sends its audit records to, 0 for none, or
    /// `None` when the kernel did not say.
    pub audit_daemon: Option<u32>,
}

impl Inputs {
    /// The log paths `process` holds the sockets of.
    pub(crate) fn paths(&self, process: &Process) -> BTreeSet<&str> {
        process
            .fds
            .iter()
            .filter_map(|fd| socket_inode(&fd.target))
            .filter_map(|inode| self.unix.get(&inode).map(String::as_str))
            .collect()
    }

    /// Whether `process` holds an audit socket that may get records.
    pub(crate) fn audit(&self, process: &Process) -> bool {
        let mut inodes = process.fds.iter().filter_map(|fd| socket_inode(&fd.target));
        inodes.any(|inode| {
            self.audit.get(&inode).is_some_and(|joined| *joined || self.audit_daemon.is_none())
        })
    }
}

/// The inode of a socket's link target, `socket:[<inode>]`.
pub fn socket_inode(target: &str) -> Option<u64> {
    target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// The log sockets in `unix` (the text of `/proc/net/unix`) and `netlink`
/// (of `/proc/net/netlink`), with the kernel's answer about its audit
/// daemon. A socket whose groups do not read counts as one that joined.
pub fn inputs(unix: &str, netlink: &str, audit_daemon: Option<u32>) -> Inputs {
    let mut found = Inputs { audit_daemon, ..Inputs::default() };
    for line in unix.lines().skip(1) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let (Some(inode), Some(path)) = (fields.get(6), fields.get(7)) else { continue };
        let logs = DEV_LOG.contains(path) || [JOURNAL_SOCKET, SYSLOG_SOCKET].contains(path);
        if let (true, Ok(inode)) = (logs, inode.parse()) {
            found.unix.insert(inode, (*path).to_owned());
        }
    }
    for line in netlink.lines().skip(1) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let audit = fields.get(1).and_then(|eth| eth.parse::<u32>().ok()) == Some(NETLINK_AUDIT);
        if let (true, Some(Ok(inode))) = (audit, fields.last().map(|i| i.parse())) {
            let groups = fields.get(3).and_then(|g| u32::from_str_radix(g, 16).ok());
            found.audit.insert(inode, groups != Some(0));
        }
    }
    found
}
