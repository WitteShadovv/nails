// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The plan reader takes what the old releases wrote and nothing damaged.

use super::*;
use serde_json::{Value, json};

/// A plan with every field, as the old releases wrote them.
fn full() -> Value {
    json!({
        "version": 2,
        "hidden_root": "/mnt/data",
        "hidden_dev": "253:0",
        "accepted_decoy_storage": "it is a folder on the filesystem mounted at /",
        "upper": "/mnt/data/root/upper",
        "work": "/mnt/data/root/work",
        "owner": {"pid": 42, "start_time": 7},
        "decoy_root": {"source": "/dev/vda2", "fstype": "btrfs", "data": "subvol=@"},
        "decoy": {"init": "/sbin/init", "system": "/nix/store/aaa"},
        "hidden": {"init": "/sbin/init", "system": "/nix/store/bbb"},
        "policy_mounts": [
            {"target": "/boot", "kind": "read-only-bind"},
            {"target": "/home", "kind": "overlay"},
            {"target": "/mnt/data", "kind": "hidden-volume"}
        ],
        "masks": ["dev-vda3.swap"],
        "boot_masks": ["systemd-boot-update.service"],
        "generator_masks": ["systemd-gpt-auto-generator"],
        "skips": [{"units": ["a.mount"], "pulled": ["b.service"], "device": "/dev/vdb1"}],
        "required_masks": [
            {"unit": "a.mount", "cause": "device_absent", "device": "/dev/vdb1"},
            {"unit": "b.mount", "cause": "undetermined"},
            {"unit": "c.mount", "cause": "conflicting_lines"},
            {"unit": "d.mount", "cause": "skip_undone"},
            {"unit": "e.mount", "cause": "pulls_in_mount"}
        ],
        "session_units": [{"name": "u.service", "content": "", "wanted_by": ["t.target"]}],
        "backend": ["mapping"],
        "tools": {"systemctl": "/s", "dmsetup": "/d", "busctl": "/b"},
        "armed": {"direction": "enter", "at": 1000},
        "entered_at": 1000,
        "run_noexec": true,
        "program_label": "system_u:object_r:bin_t:s0",
        "carried": [
            {"target": "/boot", "at": "/x", "read_only": true, "dev": "8:1", "root": "/"}
        ],
        "decoy_mounts": [
            {"id": 1, "target": "/", "source": "root", "path": "", "options": "rw"},
            {"id": 2, "target": "/boot", "source": {"carried": 0}, "path": "", "options": "rw",
             "restored": 9}
        ],
        "read_only_disks": true,
        "failed_at_entry": ["f.service"],
        "kernel_settings": [{"path": "/proc/sys/kernel/modprobe", "value": "/sbin/modprobe"}],
        "quiet_mounts": [
            {"mount_id": 1, "mount_point": "/", "dev": "8:2", "root": "/", "relatime": true}
        ],
        "pids": {
            "floor": 300,
            "anchors": [{"comm": "agetty", "tty": 1025, "pid": 700}],
            "at_switch": 1,
            "counter": 2
        },
        "fence": {
            "disks": [{"major": 8, "minor": 0}],
            "kept_devices": [{"major": 253, "minor": 0}],
            "kept_superblocks": ["253:0"],
            "shared_superblocks": ["8:2"],
            "unfound": ["a device"]
        }
    })
}

/// The fields a plan always had.
const REQUIRED: [&str; 7] = [
    "version",
    "hidden_root",
    "upper",
    "work",
    "decoy_root",
    "decoy",
    "hidden",
];

fn parse(plan: &Value) -> Result<Plan, PlanError> {
    Plan::from_json(&plan.to_string())
}

#[test]
fn a_full_plan_gives_the_four_fields_that_are_read() {
    let plan = parse(&full()).unwrap();
    assert_eq!(plan.hidden_dev.as_deref(), Some("253:0"));
    assert_eq!(
        plan.accepted_decoy_storage.as_deref(),
        Some("it is a folder on the filesystem mounted at /")
    );
    assert_eq!(plan.upper, Path::new("/mnt/data/root/upper"));
    assert!(plan.read_only_disks);
}

#[test]
fn a_plan_with_only_the_fields_every_release_wrote_still_loads() {
    let mut plan = full();
    plan.as_object_mut()
        .unwrap()
        .retain(|key, _| REQUIRED.contains(&key.as_str()));
    let plan = parse(&plan).unwrap();
    assert_eq!(plan.hidden_dev, None);
    assert_eq!(plan.accepted_decoy_storage, None);
    assert!(!plan.read_only_disks);
}

#[test]
fn a_plan_with_one_damaged_field_is_refused_whole() {
    for key in full().as_object().unwrap().keys() {
        let mut plan = full();
        // No field was ever a fraction.
        plan[key] = json!(1.5);
        assert!(
            matches!(parse(&plan), Err(PlanError::Corrupt(_))),
            "a damaged {key}"
        );
    }
    for key in REQUIRED {
        let mut plan = full();
        plan.as_object_mut().unwrap().remove(key);
        assert!(
            matches!(parse(&plan), Err(PlanError::Corrupt(_))),
            "no {key}"
        );
    }
    assert!(matches!(
        Plan::from_json("not json"),
        Err(PlanError::Corrupt(_))
    ));
}

#[test]
fn another_format_version_is_refused_not_guessed_at() {
    let mut plan = full();
    plan["version"] = json!(1);
    assert!(matches!(parse(&plan), Err(PlanError::Version(1))));
}

#[test]
fn the_runtime_names_carry_no_product_name() {
    let names = [
        RUNTIME_DIR,
        PLAN_NAME,
        DROPIN_NAME,
        RULE_NAME,
        SKIP_TEXT,
        QUIET_MOUNTS_TEXT,
    ];
    for name in names {
        assert!(!name.to_lowercase().contains("nails"), "{name}");
    }
}

/// An old session's files are recognised by these exact values, which no
/// program writes any more: a change here would hide the traces.
#[test]
fn the_old_session_s_values_are_the_ones_the_old_releases_wrote() {
    assert_eq!(SKIP_TEXT, "[Unit]\nConditionPathExists=!/\n");
    assert_eq!(
        GUARDED_UNITS,
        [
            "blk-availability.service",
            "network-addresses-.service",
            "dbus.service",
            "dbus.socket",
            "soft-reboot.target",
        ]
    );
}
