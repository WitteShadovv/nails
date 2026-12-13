// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's routing policy, firewall tables and network settings,
//! recorded at entry.
//!
//! [The record](Policy) holds the decoy's rules of both address families,
//! each as the kernel lists it ([`Rule`]), its nftables tables with the handle
//! the kernel gave each, and its network settings for all devices and for new
//! ones: `net.ipv4.ip_forward` and every key of `net.ipv4.conf.all`,
//! `net.ipv4.conf.default`, `net.ipv6.conf.all` and `net.ipv6.conf.default`
//! that every user can read and root can write. The rules and tables are asked
//! of the kernel itself ([`NetKernel`]), with no program started; where
//! nf_tables is not in the kernel there is no table, and none is asked for, as
//! the question would make the kernel load it. A list the kernel cannot give
//! is recorded as unknown.
//!
//! Nothing here logs: a name written to `/dev/kmsg` would reach the decoy's
//! ring buffer.

use crate::whole_root::net_kernel::{Family, NetKernel, Rule, Table};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// The settings below `/proc/sys` recorded one by one.
const SETTING_KEYS: &[&str] = &["net/ipv4/ip_forward"];

/// The directories below `/proc/sys` whose every key is recorded.
const SETTING_DIRS: &[&str] = &[
    "net/ipv4/conf/all",
    "net/ipv4/conf/default",
    "net/ipv6/conf/all",
    "net/ipv6/conf/default",
];

/// The mode bits a recorded setting has: written by root, read by every user.
/// A key only root may read (`stable_secret`) or no one may write
/// (`mc_forwarding`) is left out.
const SETTING_MODE: u32 = 0o204;

/// One network setting: its key, relative to `/proc/sys`, and its value
/// without the newline the kernel prints after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    key: PathBuf,
    value: String,
}

/// The decoy's routing policy, firewall tables and network settings at entry.
/// A list that could not be read is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Policy {
    rules_v4: Option<Vec<Rule>>,
    rules_v6: Option<Vec<Rule>>,
    tables: Option<Vec<Table>>,
    settings: Vec<Setting>,
}

impl Policy {
    /// Ask `kernel` for the rules and tables and read the settings below
    /// `proc_sys`.
    pub fn capture(kernel: &dyn NetKernel, proc_sys: &Path) -> Self {
        Policy {
            rules_v4: kernel.rules(Family::V4),
            rules_v6: kernel.rules(Family::V6),
            tables: kernel.tables(),
            settings: read_settings(proc_sys),
        }
    }
}

/// The settings below `proc_sys` that the record holds and that can be read
/// now: [`SETTING_KEYS`], then the keys of each of [`SETTING_DIRS`] in name
/// order.
// procfs settings: procfs holds no automount point there.
#[allow(clippy::disallowed_methods)]
fn read_settings(proc_sys: &Path) -> Vec<Setting> {
    let mut keys: Vec<PathBuf> = SETTING_KEYS.iter().map(PathBuf::from).collect();
    for dir in SETTING_DIRS {
        let Ok(entries) = std::fs::read_dir(proc_sys.join(dir)) else {
            continue;
        };
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .filter(|entry| {
                entry.metadata().is_ok_and(|meta| {
                    meta.is_file() && meta.permissions().mode() & SETTING_MODE == SETTING_MODE
                })
            })
            .map(|entry| Path::new(dir).join(entry.file_name()))
            .collect();
        found.sort();
        keys.extend(found);
    }
    keys.into_iter()
        .filter_map(|key| {
            let value = read_value(&proc_sys.join(&key))?;
            Some(Setting { key, value })
        })
        .collect()
}

/// A setting's value without the newline the kernel prints after it, `None`
/// when it cannot be read.
fn read_value(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|text| text.trim_end_matches('\n').to_string())
}

#[cfg(test)]
#[path = "network_policy_tests.rs"]
mod tests;
