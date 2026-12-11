// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::netlink::route::{AF_INET, AF_INET6, rule_for_tests};
use crate::test_support::{FakeNet, FakeNetKernel};
use std::fs;

/// An IPv4 rule of `priority` that looks up `table`.
fn v4(priority: u32, table: u32) -> Rule {
    rule_for_tests(AF_INET, priority, table, 0)
}

/// An IPv6 rule of `priority` that looks up `table`.
fn v6(priority: u32, table: u32) -> Rule {
    rule_for_tests(AF_INET6, priority, table, 0)
}

fn table(family: &str, name: &str, handle: u64) -> Table {
    Table {
        family: family.to_string(),
        name: name.to_string(),
        handle,
    }
}

/// A fake `/proc/sys` with the network settings below `root`.
fn proc_sys(root: &Path) -> PathBuf {
    let sys = root.join("proc-sys");
    for (key, value, mode) in [
        ("net/ipv4/ip_forward", "0\n", 0o644),
        ("net/ipv4/conf/all/forwarding", "0\n", 0o644),
        ("net/ipv4/conf/all/arp_ignore", "0\n", 0o644),
        ("net/ipv4/conf/all/mc_forwarding", "0\n", 0o444),
        ("net/ipv4/conf/default/src_valid_mark", "0\n", 0o644),
        ("net/ipv6/conf/all/use_tempaddr", "-1\n", 0o644),
        ("net/ipv6/conf/all/stable_secret", "::1\n", 0o600),
        ("net/ipv6/conf/default/disable_ipv6", "0\n", 0o644),
        // Not a directory the record reads.
        ("net/ipv4/conf/eth0/arp_ignore", "0\n", 0o644),
    ] {
        let path = sys.join(key);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, value).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }
    sys
}

fn setting(key: &str, value: &str) -> Setting {
    Setting {
        key: PathBuf::from(key),
        value: value.to_string(),
    }
}

#[test]
fn the_settings_for_all_and_new_devices_are_read_that_every_user_reads_and_root_writes() {
    let dir = tempfile::tempdir().unwrap();
    let sys = proc_sys(dir.path());
    assert_eq!(
        read_settings(&sys),
        [
            setting("net/ipv4/ip_forward", "0"),
            setting("net/ipv4/conf/all/arp_ignore", "0"),
            setting("net/ipv4/conf/all/forwarding", "0"),
            setting("net/ipv4/conf/default/src_valid_mark", "0"),
            setting("net/ipv6/conf/all/use_tempaddr", "-1"),
            setting("net/ipv6/conf/default/disable_ipv6", "0"),
        ]
    );
    // Without IPv6 (or any of it) there is simply less to read.
    fs::remove_dir_all(sys.join("net/ipv6")).unwrap();
    assert_eq!(read_settings(&sys).len(), 4);
}

/// The kernel of a decoy with the kernel's own rules, a rule and a table of
/// a VPN of its own, and its settings below `dir`.
fn decoy(dir: &Path) -> (FakeNetKernel, PathBuf) {
    let net = FakeNet {
        rules: [
            Some(vec![
                v4(0, 255),
                v4(32765, 51820),
                v4(32766, 254),
                v4(32767, 253),
            ]),
            Some(vec![v6(0, 255), v6(32766, 254)]),
        ],
        tables: Some(vec![
            table("inet", "filter", 1),
            table("ip", "wg-quick-wg0", 2),
        ]),
        ..FakeNet::default()
    };
    (FakeNetKernel::new(None, net), proc_sys(dir))
}

/// Change the fake kernel's state.
fn with_state(kernel: &FakeNetKernel, change: impl FnOnce(&mut FakeNet)) {
    change(&mut kernel.state.lock().unwrap());
}

#[test]
fn a_list_the_kernel_cannot_give_is_recorded_as_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, sys) = decoy(dir.path());
    // No IPv6 at entry, and no list of tables.
    with_state(&kernel, |net| {
        net.rules[1] = None;
        net.tables = None;
    });
    let policy = Policy::capture(&kernel, &sys);
    assert_eq!(policy.rules_v6, None);
    assert_eq!(policy.tables, None);
}

#[test]
fn the_policy_holds_the_rules_tables_and_settings_the_kernel_gives() {
    let dir = tempfile::tempdir().unwrap();
    let (kernel, sys) = decoy(dir.path());
    let policy = Policy::capture(&kernel, &sys);
    assert_eq!(
        policy.rules_v4,
        Some(vec![
            v4(0, 255),
            v4(32765, 51820),
            v4(32766, 254),
            v4(32767, 253),
        ])
    );
    assert_eq!(policy.rules_v6, Some(vec![v6(0, 255), v6(32766, 254)]));
    assert_eq!(
        policy.tables,
        Some(vec![
            table("inet", "filter", 1),
            table("ip", "wg-quick-wg0", 2),
        ])
    );
    assert_eq!(policy.settings, read_settings(&sys));
    assert_eq!(policy.settings.len(), 6);
}
