// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a session of a release before 0.4 leaves in the decoy's `/run`.
//!
//! Those releases entered the hidden root with a soft-reboot, which carries
//! `/run` along: the session plan, a unit, drop-ins and a udev rule lay
//! there until the power-off. No code writes any of them now. `nails verify`
//! still names each one it finds, and the attach gate still reads which
//! volume a plan records ([`Plan::hidden_dev`]).

use nails_sys::noatime::QuietRecord;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use unread::{
    Arm, CarriedMount, DecoyMount, DecoyRoot, Fence, KernelSetting, Owner, Pids, PolicyMount,
    RequiredMask, RootSide, RuntimeUnit, Skip, Tools,
};

/// Where PID 1 looks for the next root on a soft-reboot.
pub const NEXTROOT: &str = "/run/nextroot";

/// The session's runtime directory, under a neutral name.
pub const RUNTIME_DIR: &str = "/run/overlay-runtime";

/// The plan's file name inside [`RUNTIME_DIR`].
pub const PLAN_NAME: &str = "plan.json";

/// The directory of [`STEP_UNIT_NAME`], below `/run`.
pub const STEP_UNIT_DIR: &str = "systemd/system.control";
/// The unit that ran the last step before the switch.
pub const STEP_UNIT_NAME: &str = "systemd-soft-reboot.service";

/// The file name of every drop-in the session wrote.
pub const DROPIN_NAME: &str = "zz-overlay-runtime.conf";
/// The text of the drop-in that made systemd skip a unit.
pub const SKIP_TEXT: &str = "[Unit]\nConditionPathExists=!/\n";
/// The text of the drop-in that quieted the carried filesystems' mount units.
pub const QUIET_MOUNTS_TEXT: &str = "[Mount]\nLogLevelMax=notice\n";
/// The units the session changed for the switch, each with a drop-in in
/// `/run/systemd/system/<unit>.d`.
pub const GUARDED_UNITS: [&str; 5] = [
    "blk-availability.service",
    "network-addresses-.service",
    "dbus.service",
    "dbus.socket",
    "soft-reboot.target",
];

/// The directory of [`RULE_NAME`], below `/run`.
pub const RULE_DIR: &str = "udev/rules.d";
/// The udev rule that kept the disks the session did not use read-only.
pub const RULE_NAME: &str = "60-overlay-runtime.rules";

/// The plan format this build reads.
pub const PLAN_VERSION: u32 = 2;

/// The plan's path.
pub fn plan_path() -> PathBuf {
    Path::new(RUNTIME_DIR).join(PLAN_NAME)
}

/// Why a plan could not be used.
#[derive(Debug)]
pub enum PlanError {
    /// The file is not a valid plan.
    Corrupt(String),
    /// The plan was written in a format version this build does not read.
    Version(u32),
}

/// The session plan.
///
/// Four of its fields are read. The others are declared as they were
/// written, so that a damaged or foreign file is still refused as a whole
/// and never gives the attach gate a volume to trust.
#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct Plan {
    version: u32,
    hidden_root: PathBuf,
    /// The device (`major:minor`, as the mount table shows it) of the hidden
    /// volume when the entry began. Absent from a plan written before it was
    /// recorded.
    #[serde(default)]
    pub hidden_dev: Option<String>,
    /// Why the hidden root is not a volume of its own, when the operator
    /// accepted that with `activate --allow-decoy-storage`.
    #[serde(default)]
    pub accepted_decoy_storage: Option<String>,
    /// The root overlay's upper directory on the hidden volume.
    pub upper: PathBuf,
    work: PathBuf,
    #[serde(default)]
    owner: Option<Owner>,
    decoy_root: DecoyRoot,
    decoy: RootSide,
    hidden: RootSide,
    #[serde(default)]
    policy_mounts: Vec<PolicyMount>,
    #[serde(default)]
    masks: Vec<String>,
    #[serde(default)]
    boot_masks: Vec<String>,
    #[serde(default)]
    generator_masks: Vec<String>,
    #[serde(default)]
    skips: Vec<Skip>,
    #[serde(default)]
    required_masks: Vec<RequiredMask>,
    #[serde(default)]
    session_units: Vec<RuntimeUnit>,
    #[serde(default)]
    backend: Vec<String>,
    #[serde(default)]
    tools: Tools,
    #[serde(default)]
    armed: Option<Arm>,
    #[serde(default)]
    entered_at: Option<u64>,
    #[serde(default)]
    run_noexec: bool,
    #[serde(default)]
    program_label: Option<String>,
    #[serde(default)]
    carried: Vec<CarriedMount>,
    #[serde(default)]
    decoy_mounts: Vec<DecoyMount>,
    /// Whether the disks the session did not use were read-only
    /// (`[session_mounts] read_only`), by the rule [`RULE_NAME`].
    #[serde(default)]
    pub read_only_disks: bool,
    #[serde(default)]
    failed_at_entry: Vec<String>,
    #[serde(default)]
    kernel_settings: Vec<KernelSetting>,
    #[serde(default)]
    quiet_mounts: Vec<QuietRecord>,
    #[serde(default)]
    pids: Pids,
    #[serde(default)]
    fence: Option<Fence>,
}

#[derive(Deserialize)]
struct VersionProbe {
    version: u32,
}

impl Plan {
    /// Parse a plan, refusing another format version.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let corrupt = |e: serde_json::Error| PlanError::Corrupt(e.to_string());
        let probe: VersionProbe = serde_json::from_str(text).map_err(corrupt)?;
        if probe.version != PLAN_VERSION {
            return Err(PlanError::Version(probe.version));
        }
        serde_json::from_str(text).map_err(corrupt)
    }
}

/// The types of the plan's unread fields, declared only to be checked.
mod unread {
    #![allow(dead_code)]
    use serde::Deserialize;
    use std::path::PathBuf;

    #[derive(Debug, Clone, Deserialize)]
    pub struct Owner {
        pid: u32,
        start_time: u64,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct DecoyRoot {
        source: PathBuf,
        fstype: String,
        #[serde(default)]
        data: Option<String>,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct RootSide {
        init: PathBuf,
        #[serde(default)]
        system: Option<PathBuf>,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct PolicyMount {
        target: PathBuf,
        kind: PolicyMountKind,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum PolicyMountKind {
        ReadOnlyBind,
        Overlay,
        HiddenVolume,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct Skip {
        units: Vec<String>,
        #[serde(default)]
        pulled: Vec<String>,
        #[serde(default)]
        device: Option<PathBuf>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum MaskCause {
        DeviceAbsent,
        Undetermined,
        ConflictingLines,
        SkipUndone,
        PullsInMount,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct RequiredMask {
        unit: String,
        cause: MaskCause,
        #[serde(default)]
        device: Option<PathBuf>,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct RuntimeUnit {
        name: String,
        content: String,
        #[serde(default)]
        wanted_by: Vec<String>,
    }

    #[derive(Debug, Clone, Default, Deserialize)]
    pub struct Tools {
        #[serde(default)]
        systemctl: Option<PathBuf>,
        #[serde(default)]
        dmsetup: Option<PathBuf>,
        #[serde(default)]
        busctl: Option<PathBuf>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Direction {
        Enter,
        Leave,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct Arm {
        direction: Direction,
        at: u64,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct CarriedMount {
        target: PathBuf,
        at: PathBuf,
        read_only: bool,
        #[serde(default)]
        dev: Option<String>,
        #[serde(default)]
        root: Option<PathBuf>,
    }

    #[derive(Debug, Clone, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum MountSource {
        Root,
        Carried(usize),
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct DecoyMount {
        id: i32,
        target: PathBuf,
        source: MountSource,
        path: PathBuf,
        options: String,
        #[serde(default)]
        restored: Option<i32>,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct KernelSetting {
        path: PathBuf,
        value: String,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct Anchor {
        comm: String,
        tty: i32,
        pid: u32,
    }

    #[derive(Debug, Clone, Default, Deserialize)]
    pub struct Pids {
        #[serde(default)]
        floor: Option<u32>,
        #[serde(default)]
        anchors: Vec<Anchor>,
        #[serde(default)]
        at_switch: Option<u32>,
        #[serde(default)]
        counter: Option<u32>,
    }

    #[derive(Debug, Clone, Deserialize)]
    struct DevNum {
        major: u32,
        minor: u32,
    }

    #[derive(Debug, Clone, Deserialize)]
    pub struct Fence {
        disks: Vec<DevNum>,
        #[serde(default)]
        kept_devices: Vec<DevNum>,
        #[serde(default)]
        kept_superblocks: Vec<String>,
        #[serde(default)]
        shared_superblocks: Vec<String>,
        #[serde(default)]
        unfound: Vec<String>,
    }
}

#[cfg(test)]
#[path = "old_session_tests.rs"]
mod tests;
