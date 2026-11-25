// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Preparing the entry into the hidden root.
//!
//! [`prepare`] builds everything the soft-reboot needs and arms the plan; the
//! caller then commits the state and enqueues `soft-reboot.target`:
//!
//! 1. snapshot `/run` and save `utab`, before NAILS adds anything to `/run`;
//! 2. the runtime directory: the snapshot, the RAM copy of the binary and
//!    configuration, the plan; `noexec` cleared on `/run` when it is set
//!    (Debian, Ubuntu), recorded in the plan. Where the host may run SELinux
//!    the copy takes the label of the system's programs, from which the
//!    loaded policy must start it in the unconfined service domain, or the
//!    entry is refused before anything is written ([`super::program_label`]);
//! 3. the transition drop-in and the runtime guards installed and the service
//!    manager reloaded, before anything is mounted at `/run/nextroot`: an
//!    activation killed later leaves an unarmed next root that any soft-reboot
//!    disarms. From here on a switch that hangs until its job timeout powers
//!    the machine off ([`transition::SWITCH_TIMEOUT_ACTION`]); the entry is
//!    refused when a guard does not hold once loaded, or where the copy takes
//!    a label, when PID 1 starts `systemd-soft-reboot.service` in an
//!    `SELinuxContext=` of its own. From the reload to the end of step 9 the
//!    decoy's local disk mounts that keep access times are `noatime`
//!    ([`quiet_mounts`]), so nothing PID 1 reads on them for the entry gets a
//!    new access time;
//! 4. the root overlay at `/run/nextroot`: the decoy root as a read-only lower,
//!    the upper on the hidden volume. Before it is mounted the operator's home
//!    is made in the fresh-home persona, and in either persona the directories
//!    the upper holds on the way to that home take the SELinux labels of the
//!    decoy's ([`super::labels`]); the root of the upper takes the decoy root's
//!    mode, owner and label;
//! 5. the fstab policy on the decoy's fstab ([`super::policy`]): the hidden
//!    volume bound at its path, boot filesystems read-only, other decoy
//!    filesystems overlaid (the root of each upper labelled as in step 4), the
//!    rest masked at entry. This comes before the hidden build, because a
//!    separate `/nix` (or a VM's store share) must be in place before anything
//!    reads the next root's store. An entry without a build then decides the
//!    next root's own `/etc/fstab` too, which the hidden systemd reads: on
//!    NixOS the hidden `/etc` of the last activation of a hidden system, on
//!    another host one a hidden session wrote, each line the decoy's fstab
//!    does not hold decided by the same policy, but one at or below the
//!    hidden root kept off with a warning rather than refused, and a file
//!    with a line that the hidden systemd may read otherwise than NAILS
//!    refused ([`hidden_fstab`]);
//! 6. on NixOS with a hidden configuration ([`hidden_build`]): the hidden
//!    toplevel built into the next root's store, the fstab it brings decided,
//!    so that a line the policy refuses refuses the entry before anything runs
//!    from the build, its closure copied onto the hidden volume so a decoy
//!    garbage collection cannot break it ([`super::store`]), and activated
//!    chrooted (see [`super::nixos`]), then the policy applied to the hidden
//!    generation's own fstab, as the activated root resolves it, for what the
//!    decoy's did not cover; then the mount, swap and automount units outside
//!    the fstabs that the targets of the next root and of `/run` pull in,
//!    decided as fstab lines ([`super::mount_units`]);
//! 7. the masks and skips the entry transition writes at the switch: the
//!    fstab policy's (a skip for a unit a boot target requires, see
//!    [`super::policy`]), the units the hidden root does not need and the
//!    generators the hidden systemd must never run
//!    ([`super::hidden_masks`]); then, through the next root so that they land
//!    in an upper, the persona's masks ([`super::persona`]) and, from a build
//!    with the window, the window's menu entry and polkit action
//!    ([`super::window_launcher`]);
//! 8. the decoy filesystems the way back needs carried onto the hidden volume,
//!    and the decoy's mounts recorded for the way back to make again
//!    ([`super::way_back`]); `/run` bound in and everything below the next
//!    root made private (its own mount stays shared until the switch, so a
//!    rollback reaches the copies other mount namespaces hold; see
//!    [`nextroot`]); the init checked the way PID 1 will, and the soft-reboot
//!    units the way back needs found in the next root;
//! 9. the service manager reloaded once more, so that it has loaded the units
//!    of everything the entry mounted and wrote ([`settle`]), the mounts given
//!    their own access-time mode back, and the plan armed for the entry, where
//!    the copy takes a label once it has taken it again and the policy has
//!    been asked again.
//!
//! Any failure undoes all of it ([`rollback`]): a populated `/run/nextroot`
//! must never be left behind, or a later plain reboot would enter it. A
//! SIGINT or SIGTERM (Ctrl+C) is a failure too: each step boundary and the
//! store copy ask [`crate::cancel`], and the entry stops at the first one
//! after the signal.

use super::fstab::FstabEntry;
use super::hidden_masks;
use super::labels::{Labels, copy_label, copy_labels_along, copy_labels_along_existing};
use super::layout::{Layout, Paths};
use super::mount_units::{self, UnitDirs};
use super::network_state;
use super::nixos;
use super::policy::{self, Decision, Whose};
use super::store;
use crate::error::{NailsError, Result};
use crate::nixos::NixOSBuilder;
use crate::reporter::progress::{ActivationPhase, activation_step};
use nails_teardown::mountinfo::{MountEntry, SELF_MOUNTINFO, read_mountinfo, top_mount_at};
use nails_teardown::whole_root::nextroot;
use nails_teardown::whole_root::plan::{
    Arm, DecoyRoot, Direction, Owner, PLAN_VERSION, Plan, PolicyMount, PolicyMountKind, RootSide,
    SNAPSHOT_NAME, Tools, UTAB_MOUNTS_NAME, UTAB_NAME,
};
use nails_teardown::whole_root::run_scrub::Snapshot;
use nails_teardown::whole_root::runtime_units::{self, RuntimeUnit};
use nails_teardown::whole_root::{
    fresh_pids, kernel_helpers, logind, network, ret, skips, transition, utab,
};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use quiet::{give_modes_back, quiet_mounts, restore_recorded, settle};

use super::guards::{GuardHost, check_stop_guards, check_switch_step, check_switch_timeout};

/// The configuration copy's name in the runtime directory.
pub const CONFIG_COPY_NAME: &str = "settings.toml";

/// Inits an FHS root may run, in the order systemd's own build would pick.
const FHS_INITS: &[&str] = &["/usr/lib/systemd/systemd", "/lib/systemd/systemd"];

/// What the host does for the entry beyond mounts: tests replace it. It asks
/// the decoy's PID 1 whether the guards the entry checks hold as a
/// [`GuardHost`].
pub trait EntryHost: GuardHost {
    /// Reload the service manager after the drop-in is written.
    fn daemon_reload(&self) -> Result<()>;
    /// Build the hidden NixOS toplevel into the store under `store_root`.
    fn build_hidden_system(
        &self,
        builder: &NixOSBuilder,
        store_root: &Path,
        cache: &Path,
    ) -> Result<PathBuf>;
    /// Copy the closure of `system` that the store under `store_root` still
    /// reads from the decoy store onto the hidden volume (see
    /// [`super::store`]); `record` lists the paths kept before.
    fn keep_hidden_closure(
        &self,
        store_root: &Path,
        system: &Path,
        record: &Path,
    ) -> Result<store::KeepReport>;
    /// Activate `system` chrooted into `root`.
    fn activate_hidden_system(&self, root: &Path, system: &Path) -> Result<()>;
    /// The units PID 1 holds in the failed state now, recorded in the plan so
    /// the way back resets only the failures the session caused.
    fn failed_units(&self) -> Vec<String> {
        Vec::new()
    }
    /// The kernel's helper paths as the decoy has them now
    /// ([`kernel_helpers::HELPER_PATHS`]), which every way back writes back.
    fn kernel_settings(&self) -> Vec<kernel_helpers::KernelSetting> {
        kernel_helpers::read(&kernel_helpers::HELPER_PATHS)
    }
    /// The decoy's process numbers now ([`fresh_pids::record`]), which the
    /// way back numbers the decoy's units by again.
    fn pid_record(&self) -> fresh_pids::Record {
        fresh_pids::record(Path::new("/proc"))
    }
    /// Drop the soft-reboot logind still holds for an interrupted entry, before
    /// its leftovers go: `false` when one may still come (PID 1 has started
    /// it, logind holds it and cannot drop it, as on systemd 256 and older,
    /// or logind does not answer), so they must stay for it
    /// ([`logind::drop_soft_reboot`]).
    fn drop_pending_switch(&self) -> bool {
        true
    }
    /// Whether `device` is there now: the fstab policy skips a unit that
    /// waits for a device only while the device is there, its node and its
    /// active device unit ([`policy::device_present`]).
    fn device_present(&self, device: &Path) -> bool {
        policy::device_present(device)
    }
}

/// The real host.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealEntryHost;

/// The decoy's PID 1, through the system's `systemctl`.
impl GuardHost for RealEntryHost {
    fn unit_stop_commands(&self, unit: &str) -> Result<String> {
        show(Some(unit), "ExecStop")
    }

    fn job_timeout_action(&self, unit: &str) -> Result<String> {
        show(Some(unit), "JobTimeoutAction")
    }

    fn job_timeout(&self, unit: &str) -> Result<String> {
        show(Some(unit), "JobTimeoutUSec")
    }

    fn service_watchdogs(&self) -> Result<String> {
        show(None, "ServiceWatchdogs")
    }

    fn unit_dropins(&self, unit: &str) -> Result<String> {
        show(Some(unit), "DropInPaths")
    }

    fn selinux_context(&self, unit: &str) -> Result<String> {
        show(Some(unit), "SELinuxContext")
    }

    fn unit_property(&self, unit: &str, property: &str) -> Result<String> {
        show(Some(unit), property)
    }
}

/// `property` of `unit`, or of PID 1 itself, through the system's `systemctl`
/// ([`super::guards::show_property`]).
fn show(unit: Option<&str>, property: &str) -> Result<String> {
    let systemctl = nails_teardown::whole_root::tools::find(None, "systemctl");
    super::guards::show_property(systemctl.as_deref(), unit, property)
}

impl EntryHost for RealEntryHost {
    fn failed_units(&self) -> Vec<String> {
        nails_teardown::whole_root::tools::find(None, "systemctl")
            .and_then(|systemctl| nails_teardown::whole_root::tools::failed_units(&systemctl))
            .unwrap_or_default()
    }

    fn drop_pending_switch(&self) -> bool {
        let systemctl = nails_teardown::whole_root::tools::find(None, "systemctl");
        let busctl = nails_teardown::whole_root::tools::find(None, logind::BUSCTL);
        logind::drop_soft_reboot(systemctl.as_deref(), busctl.as_deref())
            == logind::Pending::Nothing
    }

    fn daemon_reload(&self) -> Result<()> {
        let systemctl = nails_teardown::whole_root::tools::find(None, "systemctl")
            .ok_or_else(|| NailsError::InvalidState("systemctl not found".to_string()))?;
        if nails_teardown::whole_root::tools::daemon_reload(&systemctl) {
            Ok(())
        } else {
            Err(NailsError::InvalidState(
                "systemctl daemon-reload failed".to_string(),
            ))
        }
    }

    fn build_hidden_system(
        &self,
        builder: &NixOSBuilder,
        store_root: &Path,
        cache: &Path,
    ) -> Result<PathBuf> {
        let runner = crate::process::RealProcessRunner;
        store::forget_vanished(&runner, store_root);
        nixos::build_into(&runner, builder, store_root, cache)
    }

    fn keep_hidden_closure(
        &self,
        store_root: &Path,
        system: &Path,
        record: &Path,
    ) -> Result<store::KeepReport> {
        let closure = store::closure(&crate::process::RealProcessRunner, store_root, system)?;
        let mounts = read_mountinfo().map_err(|e| io(Path::new("/proc/self/mountinfo"), e))?;
        store::keep_closure(store_root, &closure, record, &mounts)
    }

    fn activate_hidden_system(&self, root: &Path, system: &Path) -> Result<()> {
        nixos::activate_in(root, system)
    }
}

/// What the entry is built from.
pub struct EntryInputs<'a> {
    /// The hidden volume root.
    pub hidden_root: &'a Path,
    /// The decoy root device, as [`decoy_root_of`] reads it.
    pub decoy_root: DecoyRoot,
    /// Whether the host is NixOS.
    pub nixos: bool,
    /// The hidden NixOS configuration to build, if any. `None` on NixOS enters
    /// with the decoy's own system and the hidden `/etc` and home.
    pub builder: Option<&'a NixOSBuilder>,
    /// The running binary, copied to RAM.
    pub binary: &'a Path,
    /// The effective configuration as TOML, copied to RAM.
    pub config_toml: Option<String>,
    /// The hidden session's runtime units.
    pub session_units: Vec<RuntimeUnit>,
    /// The hidden backend's device-mapper names, top first.
    pub backend: Vec<String>,
    /// The persona: fresh home and masks of inherited entries.
    pub persona: crate::config::PersonaConfig,
    /// The operator (from `SUDO_UID`/`SUDO_USER`), whose home the persona
    /// applies to.
    pub operator: Option<crate::target_user::TargetUser>,
    /// Whether the roots of the uppers and the directories on the way to the
    /// operator's home must take the SELinux labels of the decoy directories
    /// they stand for: [`Labels::for_host`] of the detected host.
    pub labels: Labels,
    /// Why the RAM copies of the binary take the label of the system's
    /// programs, `None` where they take none:
    /// [`super::program_label::for_host`] of the detected host.
    pub program_label: Option<super::program_label::Why>,
    /// The free space a hidden NixOS build needs on the hidden volume, in MB.
    pub rebuild_space_mb: u64,
    /// Keep the disks the session does not use read-only for the session
    /// (`[session_mounts] read_only`).
    pub read_only_disks: bool,
    /// Why the hidden root is not a volume of its own, when the operator
    /// overrode that (recorded in the plan as `accepted_decoy_storage`).
    pub accepted_decoy_storage: Option<String>,
    /// The window's launcher to write into the hidden root
    /// ([`super::window_launcher`]): given by a build with the window whose
    /// program lies beside the engine, and `None` otherwise.
    pub window_launcher: Option<&'a super::window_launcher::WindowLauncher>,
}

/// The prepared entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The armed plan, as written.
    pub plan: Plan,
    /// The fstab decisions.
    pub decisions: Vec<Decision>,
    /// Things the operator should know (a hidden kernel mismatch).
    pub warnings: Vec<String>,
}

/// The decoy root device from the mount table, which the plan records. It
/// served the way back, which is gone; the refusals stay until a removal of
/// their own proves the entry on such roots. Refuses a root that cannot be
/// mounted again by device: a
/// RAM root (an impermanent decoy), an overlay, a ZFS dataset, or a bind of a
/// subdirectory other than a btrfs subvolume.
pub fn decoy_root_of(entries: &[MountEntry], root: &Path) -> Result<DecoyRoot> {
    let mount = top_mount_at(entries, root)
        .ok_or_else(|| NailsError::InvalidState("the root is not a mount point".to_string()))?;
    let refuse = |why: String| Err(NailsError::InvalidState(why));
    if !mount.source.starts_with("/dev/") {
        return refuse(format!(
            "the decoy root ({} on {}) is not on a block device, and NAILS supports a decoy root \
             only on one",
            mount.fstype,
            mount.source.display()
        ));
    }
    if matches!(
        mount.fstype.as_str(),
        "zfs" | "overlay" | "tmpfs" | "squashfs" | "erofs"
    ) {
        return refuse(format!(
            "a {} decoy root is not supported by the whole-root session",
            mount.fstype
        ));
    }
    let data = if mount.root == Path::new("/") {
        None
    } else if mount.fstype == "btrfs"
        && mount_subvol(mount).is_some_and(|subvol| subvol == mount.root)
    {
        // A btrfs mount whose root is exactly its `subvol=` is a subvolume: the
        // way back mounts it again with that `subvol=`. A mount root that is a
        // deeper path (a bind of a plain folder inside the subvolume) has no
        // `subvol=` of its own and cannot be mounted again that way, so it is
        // refused like any other bind below.
        // mount(2) splits its options at every comma, and the option text
        // NAILS builds for it (a String, as is the session plan's JSON) cannot
        // hold a name that is not valid UTF-8 unchanged, so the way back could
        // not name such a subvolume.
        let Some(subvol) = mount.root.to_str().filter(|subvol| !subvol.contains(',')) else {
            return refuse(format!(
                "the decoy root's btrfs subvolume {} has a comma or a byte that is not valid \
                 UTF-8 in its path, which the way back cannot pass to mount(2) to mount it again",
                mount.root.display()
            ));
        };
        Some(format!("subvol={subvol}"))
    } else {
        return refuse(format!(
            "the decoy root is a bind of {} on {}",
            mount.root.display(),
            mount.source.display()
        ));
    };
    Ok(DecoyRoot {
        source: mount.source.clone(),
        fstype: mount.fstype.clone(),
        data,
    })
}

/// The `subvol=` a btrfs mount's options name, if any, decoded. btrfs records
/// it in both the per-superblock and the per-mount option fields of the mount
/// table, where the kernel writes a space, tab, newline, comma or backslash in
/// it as an octal escape (`\040`); the mount root it is compared with is
/// decoded already.
fn mount_subvol(mount: &MountEntry) -> Option<PathBuf> {
    mount
        .super_opts
        .split(',')
        .chain(mount.mount_opts.split(','))
        .find_map(|opt| opt.strip_prefix("subvol="))
        .map(nails_teardown::mountinfo::unescape_octal_path)
}

fn io(path: &Path, e: std::io::Error) -> NailsError {
    NailsError::io(path, e)
}

/// Give `dir` the mode and owner of `like`: an overlay's root directory takes
/// its attributes from the upper, so the hidden `/` must look like the decoy's.
fn match_attributes(dir: &Path, like: &Path) -> Result<()> {
    let meta = std::fs::metadata(like).map_err(|e| io(like, e))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io(dir, e))?;
    std::os::unix::fs::chown(dir, Some(meta.uid()), Some(meta.gid())).map_err(|e| io(dir, e))
}

/// The upper and work directories of an overlay over `like`, made before the
/// overlay is mounted. The root of the upper becomes the overlay's root, so it
/// takes the mode and owner of `like` and, by `labels`, its SELinux label
/// ([`copy_label`]); a copy that fails refuses the entry.
fn make_layer(upper: &Path, work: &Path, like: &Path, labels: Labels) -> Result<()> {
    std::fs::create_dir_all(upper).map_err(|e| io(upper, e))?;
    std::fs::create_dir_all(work).map_err(|e| io(work, e))?;
    std::fs::set_permissions(work, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| io(work, e))?;
    match_attributes(upper, like)?;
    copy_label(like, upper, labels).map(drop)
}

/// The init PID 1 will execute in `root` on an FHS host.
fn fhs_init(root: &Path) -> PathBuf {
    FHS_INITS
        .iter()
        .map(PathBuf::from)
        .find(|init| nextroot::precheck(root, init).is_ok())
        .unwrap_or_else(|| PathBuf::from(FHS_INITS[0]))
}

/// Undo a failed or abandoned entry: detach `/run/nextroot`, remove the
/// drop-in, the masks and skips the entry transition wrote (an entry whose
/// switch failed) and the runtime directory, give the kernel back the helper
/// paths a hidden NixOS activation changed, and give the decoy's mounts an
/// entry that died made `noatime` their own access-time mode back
/// ([`quiet_mounts`]). Returns the mounts still left.
pub fn rollback(paths: &Paths) -> Vec<PathBuf> {
    let plan = Plan::load(&paths.plan()).ok();
    let kept = Snapshot::load(&paths.runtime().join(SNAPSHOT_NAME)).unwrap_or_default();
    let remaining = nextroot::detach_tree(&paths.nextroot());
    transition::remove_dropin(&paths.run, &kept);
    if let Some(plan) = &plan {
        runtime_units::remove_masks(
            &paths.run,
            &plan.masks,
            &plan.boot_masks,
            &plan.generator_masks,
            &kept,
        );
        skips::remove_skips(&paths.run, &plan.skips, &kept);
        kernel_helpers::restore(&plan.kernel_settings);
        restore_recorded(plan);
    }
    nextroot::remove_runtime_dir(&paths.runtime());
    if plan.is_some_and(|plan| plan.run_noexec) {
        let _ = nextroot::set_noexec(&paths.run, true);
    }
    remaining
}

/// Prepare the entry. See the module docs.
pub fn prepare(paths: &Paths, inputs: &EntryInputs<'_>, host: &dyn EntryHost) -> Result<Entry> {
    let mut dropin = false;
    let result = build(paths, inputs, host, &mut dropin);
    if result.is_err() {
        rollback(paths);
        if dropin {
            let _ = host.daemon_reload();
        }
    }
    // A Ctrl+C reaches the hidden build's processes too: their failure is
    // the cancel's doing.
    result.map_err(|e| {
        if crate::cancel::is_cancelled() {
            NailsError::Cancelled
        } else {
            e
        }
    })
}

fn write_runtime(
    paths: &Paths,
    inputs: &EntryInputs<'_>,
    snapshot: &Snapshot,
    selinux: &dyn nails_teardown::whole_root::selinux::Selinux,
    mountinfo: &Path,
) -> Result<()> {
    let runtime = paths.runtime();
    std::fs::create_dir_all(&runtime).map_err(|e| io(&runtime, e))?;
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| io(&runtime, e))?;
    let saved_utab = std::fs::read(paths.run.join(utab::UTAB)).unwrap_or_default();
    // Read after the copy, so every mount it names by ID is in it: the way
    // back finds each one again where it was (`utab::restored_lines`).
    // Byte for byte, and never taken for empty: without these lines the way
    // back could not give the decoy's utab lines back, so the entry stops.
    let table = std::fs::read(mountinfo).map_err(|e| io(mountinfo, e))?;
    let named = utab::named_mounts(&saved_utab, &table);
    for (name, bytes) in [
        (SNAPSHOT_NAME, snapshot.to_text()),
        (UTAB_NAME, saved_utab),
        (UTAB_MOUNTS_NAME, named),
    ] {
        nails_teardown::whole_root::plan::write_private_atomic(&runtime.join(name), &bytes)
            .map_err(|e| io(&runtime.join(name), e))?;
    }
    // The decoy's network state, for the way back. Best effort: a part that
    // cannot be read is recorded as unknown and left alone by the way back, and
    // a record that cannot be written leaves the network alone altogether.
    network_state::record(
        &network::Places::system(&paths.run),
        &runtime.join(network::RECORD_NAME),
    );
    let copy = paths.binary_copy();
    std::fs::copy(inputs.binary, &copy).map_err(|e| io(&copy, e))?;
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| io(&copy, e))?;
    super::program_label::label_copy(inputs.program_label, selinux, &copy)?;
    if let Some(toml) = &inputs.config_toml {
        let path = runtime.join(CONFIG_COPY_NAME);
        nails_teardown::whole_root::plan::write_private_atomic(&path, toml.as_bytes())
            .map_err(|e| io(&path, e))?;
    }
    Ok(())
}

fn skeleton(paths: &Paths, inputs: &EntryInputs<'_>, layout: &Layout) -> Plan {
    let pid = std::process::id();
    let owner = nails_teardown::proc::stat(pid).map(|s| Owner {
        pid,
        start_time: s.start_time,
    });
    let decoy = if inputs.nixos {
        RootSide {
            init: PathBuf::from(nixos::NIXOS_INIT),
            system: nixos::decoy_system(&paths.run),
        }
    } else {
        RootSide {
            init: fhs_init(&paths.root),
            system: None,
        }
    };
    Plan {
        version: PLAN_VERSION,
        hidden_root: inputs.hidden_root.to_path_buf(),
        hidden_dev: None,
        accepted_decoy_storage: inputs.accepted_decoy_storage.clone(),
        upper: layout.upper(),
        work: layout.work(),
        owner,
        decoy_root: inputs.decoy_root.clone(),
        hidden: decoy.clone(),
        decoy,
        policy_mounts: Vec::new(),
        masks: Vec::new(),
        boot_masks: Vec::new(),
        generator_masks: Vec::new(),
        skips: Vec::new(),
        required_masks: Vec::new(),
        session_units: inputs.session_units.clone(),
        backend: inputs.backend.clone(),
        tools: Tools {
            systemctl: nails_teardown::whole_root::tools::find(None, "systemctl")
                .and_then(|p| std::fs::canonicalize(p).ok()),
            dmsetup: nails_teardown::whole_root::tools::find(None, "dmsetup")
                .and_then(|p| std::fs::canonicalize(p).ok()),
            busctl: nails_teardown::whole_root::tools::find(None, logind::BUSCTL)
                .and_then(|p| std::fs::canonicalize(p).ok()),
        },
        armed: None,
        entered_at: None,
        run_noexec: false,
        program_label: inputs
            .program_label
            .map(|_| super::program_label::PROGRAM_LABEL.to_string()),
        carried: Vec::new(),
        decoy_mounts: Vec::new(),
        read_only_disks: inputs.read_only_disks,
        failed_at_entry: Vec::new(),
        kernel_settings: Vec::new(),
        quiet_mounts: Vec::new(),
        pids: Default::default(),
    }
}

/// The device (`major:minor`) of the mount a lookup of `hidden_root` reaches,
/// which the attach gate holds the session's hidden root to.
fn hidden_dev(mounts: &[MountEntry], hidden_root: &Path) -> Option<String> {
    let root = std::fs::canonicalize(hidden_root).unwrap_or_else(|_| hidden_root.to_path_buf());
    top_mount_at(mounts, &root).map(|mount| mount.dev.clone())
}

fn build(
    paths: &Paths,
    inputs: &EntryInputs<'_>,
    host: &dyn EntryHost,
    dropin: &mut bool,
) -> Result<Entry> {
    let nextroot = paths.nextroot();
    let mounts = read_mountinfo().map_err(|e| io(Path::new("/proc/self/mountinfo"), e))?;
    if nextroot::is_mount_point(&mounts, &nextroot) {
        use nails_base::next_step::{NextStep, sudo_line};
        return Err(NailsError::InvalidState(format!(
            "{} is already populated; run `{}` first",
            nextroot.display(),
            sudo_line(NextStep::Recover)
        )));
    }
    let building = inputs.builder.is_some();
    activation_step(ActivationPhase::Runtime, building);
    super::program_label::require(inputs.program_label, host.selinux())?;
    let snapshot = Snapshot::take(&paths.run);
    let mountinfo = Path::new(SELF_MOUNTINFO);
    write_runtime(paths, inputs, &snapshot, host.selinux(), mountinfo)?;
    let layout = Layout::new(inputs.hidden_root);
    let mut plan = skeleton(paths, inputs, &layout);
    plan.hidden_dev = hidden_dev(&mounts, inputs.hidden_root);
    plan.failed_at_entry = host.failed_units();
    // Recorded at every entry, before anything runs: a NixOS activation points
    // the kernel's module loader and firmware path at its own store, the
    // hidden build's as well as a `nixos-rebuild test` in a session entered
    // without one, and every way back writes the decoy's values back.
    plan.kernel_settings = host.kernel_settings();
    // Read in the decoy, while its own processes run: the hidden session's
    // processes, numbered on from the decoy's, say nothing about its boot.
    plan.pids = host.pid_record();
    // Recorded before it is cleared, so a rollback always knows to set it again.
    plan.run_noexec = nextroot::is_mount_point(&mounts, &paths.run)
        && nextroot::is_noexec(&paths.run).unwrap_or(false);
    plan.write_atomic(&paths.plan())
        .map_err(|e| io(&paths.plan(), e))?;
    if plan.run_noexec {
        nextroot::set_noexec(&paths.run, false).map_err(|e| io(&paths.run, e))?;
    }
    let quiet = quiet_mounts(paths, &mut plan)?;
    install_transition(paths, inputs, host, dropin)?;
    crate::cancel::checkpoint()?;

    activation_step(ActivationPhase::Overlay, building);
    let decoy_mounts = relative_mounts(&mounts, &paths.root);
    persona_home(paths, inputs, &layout, &decoy_mounts)?;
    make_layer(&layout.upper(), &layout.work(), &paths.root, inputs.labels)?;
    std::fs::create_dir_all(&nextroot).map_err(|e| io(&nextroot, e))?;
    nextroot::overlay_over(
        &paths.root,
        &paths.runtime().join("lower"),
        &layout.upper(),
        &layout.work(),
        &nextroot,
    )
    .map_err(|e| io(&nextroot, e))?;

    activation_step(ActivationPhase::MountPolicy, building);
    // The decoy's own fstab first, read and resolved the way the decoy resolves
    // it: its filesystems (a separate /nix, the VM store) must be in place
    // inside the next root before anything reads the next root's store.
    let decoy_text = super::fstab::read_in_root(&paths.root)
        .map_err(|e| io(&paths.root.join("etc/fstab"), e))?;
    let decoy_fstab = super::fstab::parse_in_root(&decoy_text, &paths.root);
    let present = |device: &Path| host.device_present(device);
    let hidden_root = inputs.hidden_root;
    let mut decided = Decided {
        decisions: decide_fstab(
            &decoy_fstab,
            &decoy_mounts,
            hidden_root,
            &present,
            Whose::Decoy,
        )?,
        fstab: decoy_fstab.clone(),
    };
    plan.policy_mounts = apply_mounts(paths, &layout, &decided.decisions, inputs, &[])?;
    // The hidden systemd resolves the same entries in the next root, where the
    // hidden session's own changes to a symlink on a mount point's path can
    // lead elsewhere: an entry that resolves to another mount point there is
    // decided at that one too, so what the hidden systemd would mount there is
    // masked or put in place as well. One led into the hidden volume is
    // masked: it still names a decoy filesystem.
    let elsewhere = resolved_elsewhere(
        &decoy_fstab,
        super::fstab::parse_in_root(&decoy_text, &nextroot),
    );
    let more = decide_elsewhere(&elsewhere, &decoy_mounts, inputs.hidden_root, &present)?;
    decided.add(paths, &layout, &mut plan, elsewhere, more, inputs)?;
    // Without a build the hidden systemd reads the next root's own fstab, the
    // hidden /etc's (a build's is decided with the build).
    let mut warnings = if inputs.builder.is_none() {
        let hidden = hidden_fstab::decide(
            &nextroot,
            &decoy_text,
            &decided.fstab,
            &decoy_mounts,
            hidden_root,
            &present,
            inputs.nixos,
        )?;
        decided.add(
            paths,
            &layout,
            &mut plan,
            hidden.entries,
            hidden.decisions,
            inputs,
        )?;
        hidden.warnings
    } else {
        Vec::new()
    };
    crate::cancel::checkpoint()?;

    warnings.extend(hidden_build::build(
        paths,
        inputs,
        host,
        &layout,
        &mut plan,
        &mut decided,
        &decoy_mounts,
    )?);
    if inputs.builder.is_none() && !inputs.nixos {
        plan.hidden.init = fhs_init(&nextroot);
    }
    activation_step(ActivationPhase::MaskUnits, building);
    warnings.extend(keep_units_off(
        paths,
        &layout,
        &mut plan,
        &mut decided,
        &decoy_mounts,
        inputs,
        &present,
    )?);
    plan.boot_masks = hidden_masks::units(&nextroot, &plan.masks);
    plan.generator_masks = hidden_masks::generators();
    if let Some(operator) = &inputs.operator {
        // The masks only ever add to the hidden upper: a place the inventory
        // cannot read is a warning, never a refusal.
        warnings.extend(super::persona::write_masks(&nextroot, &inputs.persona, operator).warning);
    }
    // Best effort, like the masks: a launcher that cannot be written costs
    // the menu entry, never the entry into the hidden root.
    if let Some(launcher) = inputs.window_launcher {
        super::window_launcher::put_in_place(
            &nextroot,
            inputs.nixos,
            inputs.operator.as_ref(),
            launcher,
        );
    }

    activation_step(ActivationPhase::WayBack, building);
    // What the way back could not mount again no longer reaches the decoy:
    // every session ends in a power-off, and the decoy boots afresh. The
    // carry still runs (a removal of its own needs a VM proof).
    let _not_made_again =
        super::way_back::keep(paths, &layout, &mut plan, &decoy_fstab, &decoy_mounts)?;
    nextroot::bind(&paths.run, &paths.in_nextroot(Path::new("/run")), false)
        .map_err(|e| io(&nextroot, e))?;
    nextroot::make_below_private(&nextroot).map_err(|e| io(&nextroot, e))?;
    nextroot::precheck(&nextroot, &ret::init_before_repoint(&plan.hidden))
        .map_err(|e| NailsError::InvalidState(e.to_string()))?;
    let missing = super::systemd::missing_soft_reboot_units(&nextroot);
    if !missing.is_empty() {
        return Err(NailsError::InvalidState(format!(
            "the hidden root lacks {}: NAILS requires the soft-reboot units in every hidden \
             root, so that a soft-reboot there runs its last step, which powers off. On NixOS \
             add:\n{}",
            missing.join(" and "),
            super::systemd::NIXOS_UNITS_SNIPPET
        )));
    }

    crate::cancel::checkpoint()?;
    settle(host)?;
    give_modes_back(quiet)?;
    activation_step(ActivationPhase::Arm, building);
    super::program_label::ready_for_entry(
        inputs.program_label,
        host.selinux(),
        &paths.binary_copy(),
    )?;
    plan.quiet_mounts.clear();
    plan.armed = Some(Arm::now(Direction::Enter));
    plan.write_atomic(&paths.plan())
        .map_err(|e| io(&paths.plan(), e))?;
    Ok(Entry {
        plan,
        decisions: decided.decisions,
        warnings,
    })
}

/// Decide the mount, swap and automount units outside the fstabs, as the
/// hidden systemd will find them in the next root (on NixOS the hidden
/// generation's) and in `/run` ([`mount_units`]), put in place what those
/// decisions call for, and record in `plan` what the hidden session keeps
/// from starting ([`mount_units::kept_off`]), each skip with the units it
/// pulls in that act on its device, and each unit a boot target requires
/// that is masked with why, for `status`. A directory of unit links that cannot be
/// listed refuses the entry, and so does a unit whose mount point lies at or
/// below the hidden root ([`policy`]). Returns the warnings of every decision.
///
/// The filesystems of these units are put in place after the fstabs': one
/// that is the parent of an fstab entry's mount point, both mounted now,
/// covers that entry's filesystem in the next root, as a later fstab batch
/// does an earlier one's. The hidden volume is bound again over one at its
/// own parent ([`apply_mounts`]).
fn keep_units_off(
    paths: &Paths,
    layout: &Layout,
    plan: &mut Plan,
    decided: &mut Decided,
    decoy_mounts: &[MountEntry],
    inputs: &EntryInputs<'_>,
    present: policy::Present<'_>,
) -> Result<Vec<String>> {
    let nextroot = paths.nextroot();
    // The next root is no tree of the running system's automount points.
    let dirs = UnitDirs {
        root: &nextroot,
        run: &paths.run,
        guard: None,
    };
    let refused = |decision: Decision| NailsError::InvalidState(decision.unit_refusal());
    let native = mount_units::read(dirs).map_err(|unlisted| refused(unlisted.refusal()))?;
    let more = mount_units::decide(
        dirs,
        &native,
        &decided.decisions,
        decoy_mounts,
        inputs.hidden_root,
        present,
        Path::new("/sys"),
    );
    if let Some(refusal) = more
        .iter()
        .find(|decision| matches!(decision, Decision::Refuse { .. }))
    {
        return Err(refused(refusal.clone()));
    }
    decided.add(paths, layout, plan, Vec::new(), more, inputs)?;
    let (kept_off, unskipped) =
        mount_units::kept_off(dirs, &decided.fstab, &decided.decisions, present);
    let decisions = decided.decisions.iter();
    let warnings = decisions
        .filter_map(|d| kept_off.warning(d))
        .chain(unskipped)
        .collect();
    plan.masks = kept_off.masks;
    plan.skips = kept_off.skips;
    plan.required_masks = kept_off.required_masks;
    Ok(warnings)
}

/// The operator's home in the upper that covers it, before any overlay is
/// mounted on that upper. The fresh-home persona makes the home there
/// ([`fresh_home`]). In the shared-home persona the way to the home takes the
/// decoy's SELinux labels as far as the upper holds it
/// ([`copy_labels_along_existing`]): a fresh-home entry refused at its labels
/// leaves the directories it made there, and the overlay shows them in the
/// hidden root. An entry without an operator has no home to prepare.
fn persona_home(
    paths: &Paths,
    inputs: &EntryInputs<'_>,
    layout: &Layout,
    decoy_mounts: &[MountEntry],
) -> Result<()> {
    if inputs.persona.mode == crate::config::PersonaMode::FreshHome {
        return fresh_home(paths, inputs, layout, decoy_mounts);
    }
    let Some(operator) = &inputs.operator else {
        return Ok(());
    };
    let way = HomeWay::of(paths, layout, decoy_mounts, operator);
    copy_labels_along_existing(&way.decoy, &way.upper, &way.rest, inputs.labels)
}

/// Fresh-home: the operator's home becomes an opaque directory in the upper
/// that covers it (the root upper, or the upper of the decoy filesystem it
/// lives on), created at the first entry. At every entry, whether it made the
/// home now or found it in place, each directory below the root of that upper
/// down to the home takes the SELinux label of the decoy's
/// ([`copy_labels_along`]), so one an earlier entry left unlabelled takes it
/// now.
fn fresh_home(
    paths: &Paths,
    inputs: &EntryInputs<'_>,
    layout: &Layout,
    decoy_mounts: &[MountEntry],
) -> Result<()> {
    let operator = inputs.operator.as_ref().ok_or_else(|| {
        NailsError::InvalidState(
            "persona mode fresh-home needs the operator (run through sudo)".to_string(),
        )
    })?;
    let way = HomeWay::of(paths, layout, decoy_mounts, operator);
    super::persona::prepare_fresh_home(
        &way.upper.join(&way.rest),
        &way.decoy.join(&way.rest),
        operator,
    )?;
    copy_labels_along(&way.decoy, &way.upper, &way.rest, inputs.labels)
}

/// Where the operator's home lies in the hidden root: below the root upper for
/// a home on the decoy root, else below the upper of the decoy filesystem it
/// lives on.
struct HomeWay {
    /// The root of the decoy filesystem the home lives on, as this system
    /// reaches it: the directory the root of `upper` stands for.
    decoy: PathBuf,
    /// The upper that covers that filesystem.
    upper: PathBuf,
    /// The home below both.
    rest: PathBuf,
}

impl HomeWay {
    /// The way to `operator`'s home. The home is resolved inside the decoy root
    /// first, so a `/home` the decoy keeps at `var/home` places it at
    /// `var/home/<user>`, and nothing is made where the decoy has a symlink.
    fn of(
        paths: &Paths,
        layout: &Layout,
        decoy_mounts: &[MountEntry],
        operator: &crate::target_user::TargetUser,
    ) -> Self {
        let home = nextroot::canonical_in_root(&paths.root, operator.passwd_home());
        let mount = decoy_mounts
            .iter()
            .filter(|m| home.starts_with(&m.mount_point))
            .max_by_key(|m| m.mount_point.components().count())
            .map_or(Path::new("/"), |m| m.mount_point.as_path());
        let upper = if mount == Path::new("/") {
            layout.upper()
        } else {
            layout.mount_layers(mount).0
        };
        Self {
            decoy: paths.decoy(mount),
            upper,
            rest: home.strip_prefix(mount).unwrap_or(&home).to_path_buf(),
        }
    }
}

/// Install the transition drop-in, reload the service manager and ask it
/// whether the guards hold, and refuse the entry when a guard does not hold
/// once loaded, or PID 1 starts the transition's unit outside the domain the
/// copy's label gives it ([`super::program_label::check_switch_unit`]). The
/// caller holds the decoy's local disk mounts `noatime` ([`quiet_mounts`]).
fn install_transition(
    paths: &Paths,
    inputs: &EntryInputs<'_>,
    host: &dyn EntryHost,
    dropin: &mut bool,
) -> Result<()> {
    let binary = if paths.is_system() {
        paths.binary_copy()
    } else {
        // Tests: the drop-in names the copy where the real system would run it.
        Path::new(nails_teardown::whole_root::plan::RUNTIME_DIR)
            .join(nails_teardown::whole_root::plan::BINARY_NAME)
    };
    transition::install_dropin(&paths.run, &binary).map_err(|e| io(&paths.run, e))?;
    *dropin = true;
    host.daemon_reload()?;
    check_stop_guards(host)?;
    check_switch_timeout(host)?;
    check_switch_step(host, &binary)?;
    super::program_label::check_switch_unit(inputs.program_label, host)
}

/// The mounts below `root`, with their mount points made relative to it (as
/// the fstab names them). The identity for the real root.
fn relative_mounts(mounts: &[MountEntry], root: &Path) -> Vec<MountEntry> {
    mounts
        .iter()
        .filter_map(|m| {
            let rest = m.mount_point.strip_prefix(root).ok()?;
            let mut entry = m.clone();
            entry.mount_point = Path::new("/").join(rest);
            Some(entry)
        })
        .collect()
}

/// Decide every entry; an entry with no safe decision refuses the entry. The
/// entries come resolved ([`super::fstab::parse_in_root`]), so a `/home` that
/// the decoy keeps at `var/home` is decided, mounted and masked as `var/home`
/// (`var-home.mount`), the way systemd mounts it. `present` tells whether a
/// device is there now. A refusal names `whose` fstab it is, and says what to
/// do about it ([`Decision::fstab_refusal`]): an entry of a hidden NixOS
/// generation's that lies below the hidden root is the hidden configuration's
/// to remove.
fn decide_fstab(
    entries: &[FstabEntry],
    mounts: &[MountEntry],
    hidden_root: &Path,
    present: policy::Present<'_>,
    whose: Whose,
) -> Result<Vec<Decision>> {
    refuse_undecided(
        policy::decide_all(entries, mounts, hidden_root, present),
        whose,
    )
}

/// [`decide_fstab`] for the entries the next root resolves elsewhere
/// ([`resolved_elsewhere`]), by [`policy::decide_redirected`]: one that a link
/// leads into the hidden volume is kept unmounted, never left to the hidden
/// systemd.
fn decide_elsewhere(
    entries: &[FstabEntry],
    mounts: &[MountEntry],
    hidden_root: &Path,
    present: policy::Present<'_>,
) -> Result<Vec<Decision>> {
    let decisions = policy::decide_all_redirected(entries, mounts, hidden_root, present);
    refuse_undecided(decisions, Whose::Decoy)
}

/// `decisions`, or the refusal of the first entry that has no safe decision
/// (`whose` fstab entry), with what to do about it where the decision says.
fn refuse_undecided(decisions: Vec<Decision>, whose: Whose) -> Result<Vec<Decision>> {
    match decisions.iter().find_map(|d| d.fstab_refusal(whose)) {
        Some(refusal) => Err(NailsError::InvalidState(refusal)),
        None => Ok(decisions),
    }
}

/// The entries of `in_nextroot`, the fstab `decoy` came from resolved in the
/// next root, whose mount point resolves elsewhere than in the decoy root.
fn resolved_elsewhere(decoy: &[FstabEntry], in_nextroot: Vec<FstabEntry>) -> Vec<FstabEntry> {
    in_nextroot
        .into_iter()
        .zip(decoy)
        .filter(|(there, here)| there.file != here.file)
        .map(|(there, _)| there)
        .collect()
}

/// The fstab decisions the entry made, and every entry the hidden systemd may
/// read, resolved: the decoy's, those the next root resolves elsewhere, and
/// those of the next root's own fstab, a hidden generation's or the hidden
/// session's. The masks are named from these.
struct Decided {
    decisions: Vec<Decision>,
    fstab: Vec<FstabEntry>,
}

impl Decided {
    /// Add `entries` and `more`, the decisions made for them, and put in place
    /// what those call for that is not in place yet, recording it in `plan`.
    fn add(
        &mut self,
        paths: &Paths,
        layout: &Layout,
        plan: &mut Plan,
        entries: Vec<FstabEntry>,
        more: Vec<Decision>,
        inputs: &EntryInputs<'_>,
    ) -> Result<()> {
        let done: Vec<PathBuf> = plan
            .policy_mounts
            .iter()
            .map(|m| m.target.clone())
            .collect();
        let added = apply_mounts(paths, layout, &more, inputs, &done)?;
        plan.policy_mounts.extend(added);
        for decision in more {
            if !self.decisions.contains(&decision) {
                self.decisions.push(decision);
            }
        }
        self.fstab.extend(entries);
        Ok(())
    }
}

/// The mount point `target` (absolute, as the hidden root sees it) inside the
/// next root, created where missing: resolved as the hidden root will resolve
/// it, so an absolute symlink on the way (a decoy whose `/mnt` links
/// elsewhere) stays inside the next root, and returned as a path without
/// symlinks for the mount calls. A plain path would follow such a link on the
/// running system and mount, or create a directory, on the decoy.
pub(super) fn target_in_nextroot(paths: &Paths, target: &Path) -> Result<PathBuf> {
    let nextroot = paths.nextroot();
    let shown = paths.in_nextroot(target);
    let real = nextroot::create_dir_all_in_root(&nextroot, target, &mut |_, _| Ok(()))
        .and_then(|fd| nextroot::real_path(&fd))
        .map_err(|e| io(&shown, e))?;
    let root = nextroot::open_dir_in_root(&nextroot, Path::new("/"))
        .and_then(|fd| nextroot::real_path(&fd))
        .map_err(|e| io(&nextroot, e))?;
    if !real.starts_with(&root) {
        return Err(NailsError::InvalidState(format!(
            "{} resolves to {}, outside the next root",
            shown.display(),
            real.display()
        )));
    }
    Ok(real)
}

/// Put the mounts `decisions` call for in place inside the next root, parents
/// first, skipping the targets in `done`, and return those put in place. The
/// hidden volume (`inputs.hidden_root`) is bound unless it is in `done`
/// already, and bound again when a mount put in place now is at one of its
/// parents: it would cover the hidden volume's bind in the next root, as a
/// later batch of decisions (the units outside the fstab) comes after the
/// bind. The upper of each overlay is labelled by `inputs.labels`
/// ([`make_layer`]).
fn apply_mounts(
    paths: &Paths,
    layout: &Layout,
    decisions: &[Decision],
    inputs: &EntryInputs<'_>,
    done: &[PathBuf],
) -> Result<Vec<PolicyMount>> {
    let mut wanted: Vec<PolicyMount> = decisions
        .iter()
        .filter_map(|d| match d {
            Decision::ReadOnlyBind { target } => Some(PolicyMount {
                target: target.clone(),
                kind: PolicyMountKind::ReadOnlyBind,
            }),
            Decision::Overlay { target } => Some(PolicyMount {
                target: target.clone(),
                kind: PolicyMountKind::Overlay,
            }),
            _ => None,
        })
        .collect();
    wanted.push(PolicyMount {
        target: inputs.hidden_root.to_path_buf(),
        kind: PolicyMountKind::HiddenVolume,
    });
    wanted.retain(|m| !done.contains(&m.target));
    wanted.sort_by_key(|m| m.target.components().count());
    let hidden_root = inputs.hidden_root;
    let covered = done.iter().any(|target| target == hidden_root)
        && wanted
            .iter()
            .any(|m| m.target != hidden_root && hidden_root.starts_with(&m.target));
    let mut placing: Vec<(Option<usize>, &PolicyMount)> = Vec::new();
    for (offset, mount) in wanted.iter().enumerate() {
        placing.push((Some(done.len() + offset), mount));
    }
    let rebind = PolicyMount {
        target: hidden_root.to_path_buf(),
        kind: PolicyMountKind::HiddenVolume,
    };
    if covered {
        // After every parent, before what is deeper: the order is stable.
        placing.push((None, &rebind));
        placing.sort_by_key(|(_, m)| m.target.components().count());
    }
    for (index, mount) in placing {
        let index = index.unwrap_or_default();
        let source = if mount.kind == PolicyMountKind::HiddenVolume {
            mount.target.clone()
        } else {
            paths.decoy(&mount.target)
        };
        let target = target_in_nextroot(paths, &mount.target)?;
        let done = match mount.kind {
            PolicyMountKind::ReadOnlyBind => nextroot::bind_read_only(&source, &target),
            PolicyMountKind::HiddenVolume => nextroot::bind(&source, &target, false),
            PolicyMountKind::Overlay => {
                let (upper, work) = layout.mount_layers(&mount.target);
                make_layer(&upper, &work, &source, inputs.labels)?;
                nextroot::overlay_over(
                    &source,
                    &paths.runtime().join(format!("lower-{index}")),
                    &upper,
                    &work,
                    &target,
                )
                .and_then(|()| nextroot::make_private(&target))
            }
        };
        done.map_err(|e| io(&target, e))?;
    }
    Ok(wanted)
}

mod hidden_build;
mod hidden_fstab;
mod quiet;

#[cfg(test)]
#[path = "entry_tests.rs"]
mod tests;
