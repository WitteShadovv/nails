// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Entry's record of the decoy's routing policy and firewall tables against a
//! real network namespace, without root.
//!
//! The record is unit-tested against a fake kernel; this proves what a fake
//! cannot show: that the netlink requests ask for each address family's own
//! rules, and that the kernel's list of nftables tables reads back with each
//! table's family, name and handle. It runs in a throwaway network namespace
//! of an unprivileged user namespace, so the host's own rules and tables are
//! out of reach.
//!
//! The test makes its tables with `nft`, taken only from the system locations
//! NAILS searches for tools, never from `PATH`, and needs nf_tables. The code
//! under test runs no program: it asks the kernel over netlink. CI provides
//! both, so either missing is a skip that `NAILS_REQUIRE_USERNS=1` turns into
//! a failure, as it does a missing user namespace and a network namespace the
//! run cannot create.

use nails_core::test_path;
use nails_core::test_support::{Rerun, skip};
use nails_teardown::whole_root::net_kernel::{Family, NetKernel, Netlink, Rule, Table};
use nails_teardown::whole_root::network;
use nails_teardown::whole_root::network_policy::Policy;
use nails_teardown::whole_root::tools;
use std::path::Path;
use std::process::{Command, Stdio};

/// Run `tool args…`, `true` when it succeeded.
fn ok(tool: &Path, args: &[&str]) -> bool {
    Command::new(tool)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The address family number at the head of each rule's `fib_rule_hdr`.
fn families(rules: &[Rule]) -> Vec<u64> {
    rules
        .iter()
        .map(|rule| {
            serde_json::to_value(rule).unwrap()["body"][0]
                .as_u64()
                .unwrap()
        })
        .collect()
}

#[test]
fn the_record_reads_a_namespace_s_rules_and_tables_over_netlink() {
    let _ = Rerun::new(test_path!(
        the_record_reads_a_namespace_s_rules_and_tables_over_netlink
    ))
    .in_user_mount_ns()
    .run(|| {
        let Some(nft) = tools::find(None, "nft") else {
            skip("nftables (nft) is in none of the system locations NAILS searches for tools");
        };
        if let Err(e) = nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET) {
            skip(&format!("cannot create a network namespace: {e}"));
        }
        if !ok(&nft, &["add", "table", "inet", "keep"]) {
            skip("nf_tables is unavailable in this namespace");
        }
        assert!(ok(&nft, &["add", "table", "ip", "wg-quick-wg0"]));
        let kernel = Netlink::system();

        // A new namespace has the kernel's own rules: three for IPv4 (local,
        // main, default) and two for IPv6 (local, main), each of its family.
        let v4 = kernel.rules(Family::V4).expect("the IPv4 rules");
        assert_eq!(families(&v4), [2, 2, 2]);
        let v6 = kernel.rules(Family::V6).expect("the IPv6 rules");
        assert_eq!(families(&v6), [10, 10]);

        let tables = kernel.tables().expect("the tables");
        let named: Vec<(&str, &str)> = tables
            .iter()
            .map(|Table { family, name, .. }| (family.as_str(), name.as_str()))
            .collect();
        assert_eq!(named, [("inet", "keep"), ("ip", "wg-quick-wg0")]);
        assert!(tables.iter().all(|table| table.handle > 0), "{tables:?}");

        // The record holds what the kernel listed.
        let policy = Policy::capture(&kernel, Path::new(network::PROC_SYS));
        let json = serde_json::to_value(&policy).unwrap();
        assert_eq!(json["rules_v4"], serde_json::to_value(&v4).unwrap());
        assert_eq!(json["rules_v6"], serde_json::to_value(&v6).unwrap());
        assert_eq!(json["tables"], serde_json::to_value(&tables).unwrap());
    });
}
