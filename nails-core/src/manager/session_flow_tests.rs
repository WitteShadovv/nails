// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests for the whole-root session through the manager.
//!
//! Each test hands the flow a [`Machine`] of its own: a scratch `/` and `/run`
//! and a fixed mount table, so the live view (decoy, interrupted, entering,
//! hidden) is whatever the test lays out. The full entry runs in a private
//! user + mount namespace on scratch tmpfs. Kept in a sibling file so
//! `session_flow.rs` stays within the production line budget.

use super::*;
use crate::nixos::NixOSBuilder;
use crate::platform::{FakePlatform, Selinuxfs};
use crate::session::GuardHost;
use crate::test_support::{Rerun, ScratchTmpfs, write_executable};
use crate::{Config, PlatformState, RealFilesystem, StateFile};
use nails_teardown::mountinfo::parse_mountinfo;
use nails_teardown::whole_root::plan::{
    Arm, DecoyRoot, Direction, Owner, PLAN_VERSION, Plan, RootSide, Tools,
};
use std::cell::{Cell, RefCell};
use std::path::Path;

// The model-based test of the session flow and its reconciliation, on the
// scratch machines and fakes below.
#[path = "session_model_tests.rs"]
mod model;

// The SELinux label of the RAM copies of the binary, through the manager.
#[path = "session_flow_program_label_tests.rs"]
mod program_label;

/// The plain decoy: `/` is the decoy's own ext4.
const DECOY_TABLE: &str = "1 0 8:2 / / rw - ext4 /dev/vda2 rw\n";

/// Counts the reloads; nothing else is asked of it outside the namespace test.
#[derive(Default)]
struct FakeEntryHost {
    reloads: Cell<u32>,
    /// Request a cancel during the first reload, as a Ctrl+C would.
    cancel_at_reload: bool,
    /// A soft-reboot still comes that cannot be dropped.
    switch_coming: bool,
    /// The SELinux the RAM copy's label goes through, where not the running
    /// kernel's.
    selinux: Option<nails_teardown::test_support::FakeSelinux>,
    /// The `SELinuxContext=` PID 1 starts every unit with: none by default.
    unit_context: &'static str,
    /// A unit PID 1 lists once the entry's last reload loaded it, as one a
    /// decoy process wrote while the hidden root was built: its block of
    /// `systemctl show`.
    late_unit: Option<&'static str>,
}

impl EntryHost for FakeEntryHost {
    fn daemon_reload(&self) -> Result<()> {
        if self.cancel_at_reload && self.reloads.get() == 0 {
            crate::cancel::testing::request();
        }
        self.reloads.set(self.reloads.get() + 1);
        Ok(())
    }
    /// No real disks: no fence.
    fn fence_spec(
        &self,
        _: &[nails_teardown::mountinfo::MountEntry],
        _: &Path,
        _: &Path,
    ) -> Result<Option<nails_teardown::whole_root::fence::FenceSpec>> {
        Ok(None)
    }
    fn build_hidden_system(&self, _: &NixOSBuilder, _: &Path, _: &Path) -> Result<PathBuf> {
        Err(NailsError::NixOSError("not in this test".into()))
    }
    fn keep_hidden_closure(
        &self,
        _: &Path,
        _: &Path,
        _: &Path,
        _: &Path,
    ) -> Result<crate::session::store::KeepReport> {
        Err(NailsError::NixOSError("not in this test".into()))
    }
    fn activate_hidden_system(&self, _: &Path, _: &Path) -> Result<Option<String>> {
        Ok(None)
    }
    fn drop_pending_switch(&self) -> bool {
        !self.switch_coming
    }
}

/// Its PID 1 holds the guards the switch is checked for.
impl GuardHost for FakeEntryHost {
    fn unit_stop_commands(&self, _: &str) -> Result<String> {
        Ok(String::new())
    }
    fn job_timeout_action(&self, _: &str) -> Result<String> {
        Ok(nails_teardown::whole_root::transition::SWITCH_TIMEOUT_ACTION.to_string())
    }
    fn job_timeout(&self, _: &str) -> Result<String> {
        Ok("30min".to_string())
    }
    fn service_watchdogs(&self) -> Result<String> {
        Ok("yes".to_string())
    }
    fn unit_property(&self, unit: &str, property: &str) -> Result<String> {
        // The step's unit as NAILS installs it: the drop-in names the RAM copy
        // where the real system runs it.
        let binary = std::path::Path::new(nails_teardown::whole_root::plan::RUNTIME_DIR)
            .join(nails_teardown::whole_root::plan::BINARY_NAME);
        assert_eq!(unit, crate::session::guards::SWITCH_STEP_UNIT);
        Ok(crate::session::guards::loaded_switch_step(
            &binary, property,
        ))
    }
    fn switch_units(&self) -> Result<String> {
        let stock = crate::session::switch_units::stock_listing();
        Ok(match self.late_unit {
            Some(unit) if self.reloads.get() >= 2 => format!("{stock}\n{unit}"),
            _ => stock,
        })
    }
    fn selinux_context(&self, _: &str) -> Result<String> {
        Ok(self.unit_context.to_string())
    }
    fn selinux(&self) -> &dyn nails_teardown::whole_root::selinux::Selinux {
        fake_or_kernel(self.selinux.as_ref())
    }
}

/// The fake SELinux a host holds, or the running kernel's.
fn fake_or_kernel(
    selinux: Option<&nails_teardown::test_support::FakeSelinux>,
) -> &dyn nails_teardown::whole_root::selinux::Selinux {
    match selinux {
        Some(selinux) => selinux,
        None => &nails_teardown::whole_root::selinux::KERNEL,
    }
}

/// Records the targets started; refuses them when `refuse` is set, and
/// refuses any switch when `blocked` is (a program blocks shutdown). Its
/// PID 1 holds the guards the switch is checked for unless `unguarded` is
/// set.
#[derive(Default)]
struct FakeTarget {
    started: RefCell<Vec<String>>,
    refuse: bool,
    blocked: bool,
    unguarded: bool,
    /// The SELinux the RAM copy's label goes through, where not the running
    /// kernel's.
    selinux: Option<nails_teardown::test_support::FakeSelinux>,
}

/// Its PID 1 holds the guards as [`FakeEntryHost`]'s does, but has
/// service watchdogs off when `unguarded` is set, so that a switch's job
/// timeout would do nothing.
impl GuardHost for FakeTarget {
    fn unit_stop_commands(&self, unit: &str) -> Result<String> {
        FakeEntryHost::default().unit_stop_commands(unit)
    }
    fn job_timeout_action(&self, unit: &str) -> Result<String> {
        FakeEntryHost::default().job_timeout_action(unit)
    }
    fn job_timeout(&self, unit: &str) -> Result<String> {
        FakeEntryHost::default().job_timeout(unit)
    }
    fn service_watchdogs(&self) -> Result<String> {
        Ok(if self.unguarded { "no" } else { "yes" }.to_string())
    }
    fn selinux_context(&self, unit: &str) -> Result<String> {
        FakeEntryHost::default().selinux_context(unit)
    }
    fn selinux(&self) -> &dyn nails_teardown::whole_root::selinux::Selinux {
        fake_or_kernel(self.selinux.as_ref())
    }
}

impl TargetHost for FakeTarget {
    fn may_switch(&self) -> Result<()> {
        if self.blocked {
            return Err(NailsError::InvalidState("apt blocks shutdown".into()));
        }
        Ok(())
    }
    fn start_target(&self, target: &str) -> Result<()> {
        self.started.borrow_mut().push(target.to_string());
        if self.refuse {
            return Err(NailsError::InvalidState(format!("{target} refused")));
        }
        Ok(())
    }
}

/// A manager whose hidden volume (and state file) is `hidden`.
fn manager(hidden: &Path) -> NailsManager<RealFilesystem> {
    let config = Config {
        hidden_volume_root: hidden.to_path_buf(),
        state_file_path: hidden.join("state.json"),
        log_path: hidden.join("logs"),
        ..Config::test_default()
    };
    NailsManager::new(RealFilesystem, config, hidden.join("state.json"))
}

/// A scratch `/` and `/run` below `dir`, seen through `table`.
fn machine(dir: &Path, table: &str) -> Machine {
    let paths = Paths {
        root: dir.join("root"),
        run: dir.join("run"),
    };
    std::fs::create_dir_all(&paths.root).unwrap();
    std::fs::create_dir_all(&paths.run).unwrap();
    Machine {
        paths,
        mounts: Some(Ok(parse_mountinfo(table))),
    }
}

/// The table of a hidden root whose upper is `upper`.
fn hidden_table(upper: &Path) -> String {
    format!(
        "1 0 0:40 / / rw - overlay overlay rw,lowerdir=/x,upperdir={},workdir=/w\n",
        upper.display()
    )
}

fn plan(hidden: &Path) -> Plan {
    let side = RootSide {
        init: PathBuf::from("/usr/lib/systemd/systemd"),
        system: None,
    };
    Plan {
        version: PLAN_VERSION,
        hidden_root: hidden.to_path_buf(),
        hidden_dev: None,
        accepted_decoy_storage: None,
        upper: hidden.join("root/upper"),
        work: hidden.join("root/work"),
        owner: None,
        decoy_root: DecoyRoot {
            source: PathBuf::from("/dev/vda2"),
            fstype: "ext4".into(),
            data: None,
        },
        decoy: side.clone(),
        hidden: side,
        policy_mounts: Vec::new(),
        masks: Vec::new(),
        boot_masks: Vec::new(),
        generator_masks: Vec::new(),
        skips: Vec::new(),
        required_masks: Vec::new(),
        session_units: Vec::new(),
        backend: Vec::new(),
        tools: Tools::default(),
        armed: None,
        entered_at: None,
        run_noexec: false,
        program_label: None,
        carried: Vec::new(),
        decoy_mounts: Vec::new(),
        read_only_disks: false,
        failed_at_entry: Vec::new(),
        kernel_settings: Vec::new(),
        quiet_mounts: Vec::new(),
        pids: Default::default(),
        fence: None,
    }
}

fn write_plan(machine: &Machine, plan: &Plan) {
    std::fs::create_dir_all(machine.paths.runtime()).unwrap();
    plan.write_atomic(&machine.paths.plan()).unwrap();
}

fn record(hidden: &Path, state: SystemState) {
    StateFile {
        state,
        ..StateFile::default()
    }
    .save_with_custom_root(&hidden.join("state.json"), hidden)
    .unwrap();
}

fn recorded(hidden: &Path) -> StateFile {
    StateFile::load(&hidden.join("state.json")).unwrap()
}

fn active() -> SystemState {
    SystemState::Active {
        activated_at: Timestamp::now(),
    }
}

/// Install the transition's unit and the runtime guards below the machine's
/// `/run`, as the entry does before its reload.
fn install_dropins(machine: &Machine) {
    nails_teardown::whole_root::transition::install_dropin(
        &machine.paths.run,
        Path::new("/run/overlay-runtime/control"),
    )
    .unwrap();
}

/// The transition's unit and every runtime guard, the switch's timeout guard
/// among them, are gone with their directories.
fn assert_no_dropins(machine: &Machine) {
    use nails_teardown::whole_root::transition;

    assert!(
        !machine.paths.run.join(transition::STEP_UNIT_DIR).exists(),
        "the drop-in is left"
    );
    let units: Vec<_> = transition::runtime_guards().map(|(unit, _)| unit).collect();
    assert!(
        units.contains(&transition::SWITCH_TIMEOUT_UNIT),
        "{units:?}"
    );
    for unit in units {
        let dir = machine.paths.run.join(transition::stop_guard_dir(unit));
        assert!(!dir.exists(), "{} is left", dir.display());
    }
}

// ---------------------------------------------------------------------------
// recover
// ---------------------------------------------------------------------------

#[test]
fn recovering_the_plain_decoy_resets_an_active_record() {
    // A hard reset in the session leaves the record Active on the decoy.
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let mut m = manager(&hidden);
    let host = FakeEntryHost::default();

    let outcome = m
        .recover_session_on(&machine(dir.path(), DECOY_TABLE), &host)
        .unwrap();

    assert_eq!(outcome, SessionRecovery::Clean);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
    assert_eq!(host.reloads.get(), 0, "nothing to reload on a clean decoy");
}

#[test]
fn recovering_the_plain_decoy_resets_a_record_that_cannot_be_trusted() {
    // A damaged record leaves activation refusing until it is reset; on the
    // plain decoy no session is active, so it is.
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    let path = hidden.join("state.json");
    std::fs::write(&path, "{ not a record").unwrap();
    assert!(
        StateFile::load_with_outcome(&path)
            .unwrap()
            .outcome
            .is_unknown()
    );
    let mut m = manager(&hidden);
    let host = FakeEntryHost::default();

    let outcome = m
        .recover_session_on(&machine(dir.path(), DECOY_TABLE), &host)
        .unwrap();

    assert_eq!(outcome, SessionRecovery::RecordReset);
    let loaded = StateFile::load_with_outcome(&path).unwrap();
    assert_eq!(loaded.outcome, crate::LoadOutcome::Loaded);
    assert_eq!(loaded.state_file.state, SystemState::Inactive);
    assert_eq!(host.reloads.get(), 0, "nothing to reload on a clean decoy");
}

#[test]
fn a_record_that_cannot_be_trusted_stays_while_a_session_is_active() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let path = hidden.join("state.json");
    let table = hidden_table(&hidden.join("root/upper"));
    std::fs::create_dir_all(&hidden).unwrap();
    std::fs::write(&path, "{ not a record").unwrap();
    let mut m = manager(&hidden);

    let error = m
        .recover_session_on(&machine(dir.path(), &table), &FakeEntryHost::default())
        .unwrap_err();

    assert!(matches!(error, RecoverError::HiddenSession), "{error:?}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ not a record");
}

#[test]
fn recovering_the_plain_decoy_leaves_an_inactive_record_unwritten() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    let mut m = manager(&hidden);

    let outcome = m
        .recover_session_on(&machine(dir.path(), DECOY_TABLE), &FakeEntryHost::default())
        .unwrap();

    assert_eq!(outcome, SessionRecovery::Clean);
    assert!(
        !hidden.join("state.json").exists(),
        "an inactive record needs no write"
    );
}

/// `recover` removes what a killed activation left: the runtime directory,
/// and the drop-in and the runtime guards, the switch's timeout guard among
/// them, which the reload then drops from PID 1.
#[test]
fn an_interrupted_entry_is_rolled_back_and_the_record_reset() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let machine = machine(dir.path(), DECOY_TABLE);
    let mut leftover = plan(&hidden);
    // A device that is not open is not reported.
    leftover.backend = vec!["nails-test-never-open".into()];
    write_plan(&machine, &leftover);
    std::fs::write(machine.paths.runtime().join("nails"), b"binary copy").unwrap();
    install_dropins(&machine);
    let mut m = manager(&hidden);
    let host = FakeEntryHost::default();

    let outcome = m.recover_session_on(&machine, &host).unwrap();

    assert_eq!(
        outcome,
        SessionRecovery::RolledBack {
            remaining: Vec::new(),
            backend: Vec::new(),
        }
    );
    assert!(
        !machine.paths.runtime().exists(),
        "the runtime directory with the plan and the binary copy is removed"
    );
    assert_no_dropins(&machine);
    assert_eq!(host.reloads.get(), 1);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
}

#[test]
fn recovery_refuses_while_an_activation_is_still_entering() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    let machine = machine(dir.path(), DECOY_TABLE);
    // Armed just now by a live process: this test's own.
    let pid = std::process::id();
    let mut entering = plan(&hidden);
    entering.owner = Some(Owner {
        pid,
        start_time: nails_teardown::proc::stat(pid).unwrap().start_time,
    });
    entering.armed = Some(Arm::now(Direction::Enter));
    write_plan(&machine, &entering);
    let mut m = manager(&hidden);

    let error = m
        .recover_session_on(&machine, &FakeEntryHost::default())
        .unwrap_err();

    assert!(matches!(error, RecoverError::Entering), "{error:?}");
    assert!(
        error
            .to_string()
            .contains("entering the hidden root right now"),
        "{error}"
    );
    assert!(
        machine.paths.plan().exists(),
        "the live activation's plan stays"
    );
}

/// The activation is gone, but its soft-reboot may still come (PID 1 has
/// started it, or logind holds it and cannot drop it): recovering now would
/// leave it to soft-reboot the plain decoy, so the leftovers stay for it.
#[test]
fn recovery_refuses_while_the_interrupted_entry_soft_reboot_still_comes() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let machine = machine(dir.path(), DECOY_TABLE);
    write_plan(&machine, &plan(&hidden));
    let mut m = manager(&hidden);
    let host = FakeEntryHost {
        switch_coming: true,
        ..FakeEntryHost::default()
    };

    let error = m.recover_session_on(&machine, &host).unwrap_err();

    assert!(matches!(error, RecoverError::Switching), "{error:?}");
    assert!(error.to_string().contains("may still come"), "{error}");
    assert!(machine.paths.plan().exists(), "the leftovers stay");
    assert_eq!(host.reloads.get(), 0);
    assert!(
        recorded(&hidden).state.is_active(),
        "the record is untouched"
    );
}

#[test]
fn recovery_in_the_hidden_root_points_to_deactivate() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let table = hidden_table(&hidden.join("root/upper"));
    let mut m = manager(&hidden);

    let error = m
        .recover_session_on(&machine(dir.path(), &table), &FakeEntryHost::default())
        .unwrap_err();

    assert!(matches!(error, RecoverError::HiddenSession), "{error:?}");
    let error = error.to_string();
    assert!(
        error.contains("sudo ") && error.contains("deactivate"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// leave
// ---------------------------------------------------------------------------

#[test]
fn leaving_is_refused_outside_the_hidden_session() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let mut m = manager(&hidden);
    let target = FakeTarget::default();

    let error = m
        .leave_session_on(&machine(dir.path(), DECOY_TABLE), &target)
        .unwrap_err();

    assert!(
        error.to_string().contains("not in a hidden session"),
        "{error}"
    );
    assert!(target.started.borrow().is_empty());
}

/// A mount table that cannot be read leaves the side untold, where an empty
/// table would show a hidden session as the decoy: leave, recover and
/// enter each refuse before they write or remove anything, and the session
/// record stays as it is.
#[test]
fn a_mount_table_that_cannot_be_read_refuses_leave_recover_and_enter() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let mut machine = machine(dir.path(), DECOY_TABLE);
    machine.mounts = Some(Err(std::io::ErrorKind::PermissionDenied));
    let leftover = plan(&hidden);
    write_plan(&machine, &leftover);
    let mut m = manager(&hidden);

    let target = FakeTarget::default();
    let error = m.leave_session_on(&machine, &target).unwrap_err();
    assert!(error.to_string().contains("mountinfo"), "{error}");
    assert!(target.started.borrow().is_empty());

    let host = FakeEntryHost::default();
    let error = m.recover_session_on(&machine, &host).unwrap_err();
    assert!(matches!(error, RecoverError::Failed(_)), "{error:?}");
    assert!(machine.paths.plan().exists(), "nothing is rolled back");
    assert_eq!(host.reloads.get(), 0);

    let options = EnterOptions {
        binary: PathBuf::from("/proc/self/exe"),
        ..EnterOptions::default()
    };
    assert!(
        m.enter_session_no_preflight_on(&machine, &options, &host)
            .is_err()
    );
    assert!(
        recorded(&hidden).state.is_active(),
        "the record is untouched"
    );
}

/// A hidden root whose plan cannot be read ends the same way: the power-off
/// needs no plan.
#[test]
fn leaving_a_hidden_root_without_its_plan_powers_off() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let table = hidden_table(&hidden.join("root/upper"));
    let mut m = manager(&hidden);
    let target = FakeTarget::default();

    m.leave_session_on(&machine(dir.path(), &table), &target)
        .unwrap();

    assert_eq!(*target.started.borrow(), ["poweroff.target"]);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
}

/// A power-off PID 1 did not take leaves the session running: its record
/// stays active.
#[test]
fn a_power_off_that_did_not_start_keeps_the_session_record() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    let mut m = manager(&hidden);
    let target = FakeTarget {
        refuse: true,
        ..FakeTarget::default()
    };

    let error = m.leave_session_on(&machine, &target).unwrap_err();

    assert!(error.to_string().contains("refused"), "{error}");
    assert_eq!(*target.started.borrow(), ["poweroff.target"]);
    assert!(recorded(&hidden).state.is_active(), "the session goes on");
}

/// Deactivation asks about no guard of a switch: none comes. A session whose
/// guards do not hold ends in a power-off all the same.
#[test]
fn a_session_without_its_switch_guards_still_powers_off() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    let mut m = manager(&hidden);
    let target = FakeTarget {
        unguarded: true,
        ..FakeTarget::default()
    };

    m.leave_session_on(&machine, &target).unwrap();

    assert_eq!(*target.started.borrow(), ["poweroff.target"]);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
    assert!(
        Plan::load(&machine.paths.plan()).unwrap().armed.is_none(),
        "nothing is armed"
    );
    assert!(!machine.paths.nextroot().exists(), "nothing is mounted");
}

/// A power-off whose record cannot be written starts nothing, and the
/// session goes on: an invalid state that says so and why, which the front
/// end answers with the emergency.
#[test]
fn a_power_off_whose_record_fails_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    let mut m = manager(&hidden);
    let target = FakeTarget::default();
    // The state gate refuses the scratch directory, which is no mount point.
    let _gate = crate::hidden_root::state_attach_probe::enforce();

    let error = m.leave_session_on(&machine, &target).unwrap_err();

    assert!(
        matches!(&error, NailsError::InvalidState(why) if why.starts_with(
            "the power-off did not start: refusing to write state outside the mounted hidden \
             volume: "
        )),
        "{error}"
    );
    assert!(target.started.borrow().is_empty());
    assert!(recorded(&hidden).state.is_active(), "the session goes on");
}

/// A record that cannot be written for an I/O error, as a full or failing
/// disk gives one, starts nothing either: an invalid state that names the
/// error, which the front end answers with the emergency.
#[test]
fn a_power_off_whose_record_cannot_be_written_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    // A directory where the record goes: no file can take its place.
    let state = hidden.join("state.json");
    std::fs::remove_file(&state).unwrap();
    std::fs::create_dir_all(state.join("held")).unwrap();
    let mut m = manager(&hidden);
    let target = FakeTarget::default();

    let error = m.leave_session_on(&machine, &target).unwrap_err();

    assert!(
        matches!(&error, NailsError::InvalidState(why) if why.starts_with(
            "the power-off did not start: the state could not be recorded ("
        )),
        "{error}"
    );
    assert!(target.started.borrow().is_empty());
}

#[test]
fn powering_off_from_the_hidden_root_records_inactive_first() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    let mut m = manager(&hidden);
    let target = FakeTarget::default();

    m.leave_session_on(&machine, &target).unwrap();

    assert_eq!(*target.started.borrow(), ["poweroff.target"]);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
}

/// Keep a refused switch's record in `dir`, as the transition does.
fn refused_in(dir: &Path) {
    use nails_teardown::whole_root::switch_refusal::refusal_path;
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        refusal_path(dir),
        r#"{"reason":"failed init check","at":1}"#,
    )
    .unwrap();
}

/// Whether a refused switch's record is left in `dir`.
fn refusal_left(dir: &Path) -> bool {
    nails_teardown::whole_root::switch_refusal::refusal_path(dir).exists()
}

#[test]
fn leaving_forgets_the_last_refused_switch() {
    // A switch refused before kept its reason; the session's end supersedes
    // it, wherever a reason was kept.
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    refused_in(&machine.paths.runtime());
    refused_in(&hidden);
    let mut m = manager(&hidden);

    m.leave_session_on(&machine, &FakeTarget::default())
        .unwrap();

    assert!(!refusal_left(&machine.paths.runtime()));
    assert!(!refusal_left(&hidden));
}

// ---------------------------------------------------------------------------
// trigger
// ---------------------------------------------------------------------------

#[test]
fn a_started_soft_reboot_leaves_the_prepared_entry_alone() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let machine = machine(dir.path(), DECOY_TABLE);
    write_plan(&machine, &plan(&hidden));
    let mut m = manager(&hidden);
    let target = FakeTarget::default();
    let host = FakeEntryHost::default();

    let finishes = activation_finishes(|| {
        m.trigger_entry_on(&machine, &target, &host).unwrap();
    });

    assert_eq!(*target.started.borrow(), ["soft-reboot.target"]);
    assert!(machine.paths.plan().exists());
    assert_eq!(host.reloads.get(), 0);
    assert_eq!(
        finishes,
        vec![true],
        "the activation ends once its soft-reboot is enqueued"
    );
}

#[test]
fn a_refused_soft_reboot_rolls_the_entry_back_and_resets_the_record() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let machine = machine(dir.path(), DECOY_TABLE);
    write_plan(&machine, &plan(&hidden));
    install_dropins(&machine);
    let mut m = manager(&hidden);
    let target = FakeTarget {
        refuse: true,
        ..FakeTarget::default()
    };
    let host = FakeEntryHost::default();

    let mut result = None;
    let finishes = activation_finishes(|| {
        result = Some(m.trigger_entry_on(&machine, &target, &host));
    });
    let error = result.unwrap().unwrap_err();

    assert_eq!(
        error.to_string(),
        NailsError::InvalidState("soft-reboot.target refused".into()).to_string()
    );
    assert!(!machine.paths.runtime().exists());
    assert_no_dropins(&machine);
    assert_eq!(host.reloads.get(), 1);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
    assert_eq!(
        finishes,
        vec![false],
        "a soft-reboot PID 1 refused ends the activation as a failure"
    );
}

/// A program that blocks shutdown refuses the entry before its soft-reboot
/// is asked for: nothing is started, and the entry is rolled back.
#[test]
fn a_program_that_blocks_shutdown_refuses_the_entry_before_its_soft_reboot() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    record(&hidden, active());
    let machine = machine(dir.path(), DECOY_TABLE);
    write_plan(&machine, &plan(&hidden));
    install_dropins(&machine);
    let mut m = manager(&hidden);
    let target = FakeTarget {
        blocked: true,
        ..FakeTarget::default()
    };
    let host = FakeEntryHost::default();

    let error = m.trigger_entry_on(&machine, &target, &host).unwrap_err();

    assert!(error.to_string().contains("apt blocks shutdown"), "{error}");
    assert!(target.started.borrow().is_empty());
    assert!(!machine.paths.runtime().exists());
    assert_no_dropins(&machine);
    assert_eq!(host.reloads.get(), 1);
    assert_eq!(recorded(&hidden).state, SystemState::Inactive);
}

/// A daily unattended-upgrade run that started after the pre-flight checks
/// refuses the entry at its last look, before its soft-reboot is asked for:
/// nothing is started, and the entry is rolled back. So does a daily
/// download run, whose unattended-upgrade takes the same lock once its
/// `apt-get update` is done.
#[test]
fn a_daily_upgrade_run_refuses_the_entry_before_its_soft_reboot() {
    for (unit, sign) in [
        (
            "apt-daily-upgrade.service",
            "apt-daily-upgrade.service is active",
        ),
        (
            "apt-daily.service",
            "apt-daily.service is active, whose download run takes the lock",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let hidden = dir.path().join("hidden");
        std::fs::create_dir_all(&hidden).unwrap();
        record(&hidden, active());
        let machine = machine(dir.path(), DECOY_TABLE);
        write_plan(&machine, &plan(&hidden));
        // systemd's marker of the active unit: a link to its invocation id.
        let units = machine.paths.root.join("run/systemd/units");
        std::fs::create_dir_all(&units).unwrap();
        std::os::unix::fs::symlink(
            "8028a17235414b4e80c950b24a7487d7", // pragma: allowlist secret
            units.join(format!("invocation:{unit}")),
        )
        .unwrap();
        let mut m = manager(&hidden);
        let target = FakeTarget::default();
        let host = FakeEntryHost::default();

        let error = m.trigger_entry_on(&machine, &target, &host).unwrap_err();

        let error = error.to_string();
        assert!(
            error.contains("a daily unattended-upgrade run is in progress"),
            "{error}"
        );
        assert!(error.contains(sign), "{unit}: {error}");
        assert!(error.contains("Try again in a few minutes"), "{error}");
        assert!(target.started.borrow().is_empty());
        assert!(!machine.paths.runtime().exists());
        assert_eq!(host.reloads.get(), 1);
        assert_eq!(recorded(&hidden).state, SystemState::Inactive);
    }
}

// ---------------------------------------------------------------------------
// enter
// ---------------------------------------------------------------------------

#[test]
fn entering_from_the_hidden_root_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    let mut m = manager(&hidden);
    let host = FakeEntryHost::default();

    let outcome = m
        .enter_session_on(&machine, &EnterOptions::default(), &host)
        .unwrap();

    assert!(
        matches!(outcome, EnterOutcome::AlreadyActive),
        "{outcome:?}"
    );
    assert_eq!(host.reloads.get(), 0);
    assert!(!hidden.join("state.json").exists());
}

#[test]
fn an_unsupported_host_is_refused_before_anything_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let machine = machine(dir.path(), DECOY_TABLE);
    let mut m = manager(&hidden);
    let mut profile = FakePlatform::fhs().host_profile();
    profile.kind = PlatformKind::Unsupported;
    profile.unsupported_reason = Some("an immutable image-based host".into());
    m.set_host_profile(profile);

    let error = m
        .enter_session_on(
            &machine,
            &EnterOptions::default(),
            &FakeEntryHost::default(),
        )
        .unwrap_err();

    assert!(
        matches!(&error, NailsError::UnsupportedPlatform { reason } if reason == "an immutable image-based host"),
        "{error:?}"
    );
    assert!(!machine.paths.runtime().exists());
}

#[test]
fn without_a_profile_the_host_is_nixos_when_it_has_a_current_system() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine(dir.path(), DECOY_TABLE);
    let m = manager(&dir.path().join("hidden"));
    assert!(!m.require_supported_host(&machine).unwrap());
    std::os::unix::fs::symlink(
        "/nix/store/aaa-nixos-system",
        machine.paths.run.join("current-system"),
    )
    .unwrap();
    // `exists` follows the link; a dangling one is not a live generation.
    assert!(!m.require_supported_host(&machine).unwrap());
    std::fs::remove_file(machine.paths.run.join("current-system")).unwrap();
    std::fs::create_dir(machine.paths.run.join("current-system")).unwrap();
    assert!(m.require_supported_host(&machine).unwrap());
}

#[test]
fn a_detected_profile_decides_nixos_by_its_kind() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine(dir.path(), DECOY_TABLE);
    let mut m = manager(&dir.path().join("hidden"));
    m.set_host_profile(FakePlatform::nixos().host_profile());
    assert!(m.require_supported_host(&machine).unwrap());
    m.set_host_profile(FakePlatform::fhs().host_profile());
    assert!(!m.require_supported_host(&machine).unwrap());
}

/// What activation announces it will build is what the entry builds: a hidden
/// NixOS system only on NixOS, with a build target, without `--overlay-only`.
#[test]
fn a_hidden_system_is_built_only_on_nixos_with_a_target_and_without_overlay_only() {
    let dir = tempfile::tempdir().unwrap();
    let machine = machine(dir.path(), DECOY_TABLE);
    let mut m = manager(&dir.path().join("hidden"));
    let plain = EnterOptions::default();
    let overlay_only = EnterOptions {
        overlay_only: true,
        ..EnterOptions::default()
    };

    m.set_host_profile(FakePlatform::nixos().host_profile());
    assert!(
        !m.builds_hidden_system_on(&machine, &plain),
        "no build target"
    );
    m.set_nixos_builder(NixOSBuilder::new_legacy(PathBuf::from(
        "/etc/nixos/configuration.nix",
    )));
    assert!(m.builds_hidden_system_on(&machine, &plain));
    assert!(!m.builds_hidden_system_on(&machine, &overlay_only));

    m.set_host_profile(FakePlatform::fhs().host_profile());
    assert!(
        !m.builds_hidden_system_on(&machine, &plain),
        "Debian and Ubuntu build nothing"
    );
}

#[test]
fn a_ram_decoy_root_refuses_the_entry_before_anything_is_prepared() {
    // The way back mounts the decoy root again, so it must be a block device.
    let dir = tempfile::tempdir().unwrap();
    let machine = machine(dir.path(), "1 0 0:30 / / rw - tmpfs tmpfs rw\n");
    let mut m = manager(&dir.path().join("hidden"));
    m.set_host_profile(FakePlatform::fhs().host_profile());
    let options = EnterOptions::default();
    let host = FakeEntryHost::default();

    let error = m
        .enter_session_no_preflight_on(&machine, &options, &host)
        .unwrap_err();

    assert!(
        error.to_string().contains("is not on a block device"),
        "{error}"
    );
    assert!(!machine.paths.runtime().exists());
    assert_eq!(host.reloads.get(), 0);
}

#[test]
fn a_cancel_before_the_entry_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    let machine = machine(dir.path(), DECOY_TABLE);
    let mut m = manager(&hidden);
    m.set_host_profile(FakePlatform::fhs().host_profile());
    let options = EnterOptions::default();
    let host = FakeEntryHost::default();

    crate::cancel::testing::request();
    let result = m.enter_session_no_preflight_on(&machine, &options, &host);
    crate::cancel::testing::reset();

    assert!(matches!(result, Err(NailsError::Cancelled)), "{result:?}");
    assert!(!machine.paths.runtime().exists());
    assert_eq!(host.reloads.get(), 0);
    assert!(!hidden.join("state.json").exists());
}

#[test]
fn a_caller_s_cancel_token_before_the_entry_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    std::fs::create_dir_all(&hidden).unwrap();
    let machine = machine(dir.path(), DECOY_TABLE);
    let mut m = manager(&hidden);
    m.set_host_profile(FakePlatform::fhs().host_profile());
    let options = EnterOptions::default();
    let host = FakeEntryHost::default();

    // A caller — a window whose control pipe closed before the point of no
    // return — trips its token. The entry stops at a checkpoint and leaves the
    // decoy exactly as a SIGINT would, because the token feeds the same
    // checkpoint the signal flag does.
    let token = crate::cancel::CancelToken::new();
    let scope = token.install();
    token.cancel();
    let result = m.enter_session_no_preflight_on(&machine, &options, &host);
    drop(scope);

    assert!(matches!(result, Err(NailsError::Cancelled)), "{result:?}");
    assert!(!machine.paths.runtime().exists());
    assert_eq!(host.reloads.get(), 0);
    assert!(!hidden.join("state.json").exists());
}

#[test]
fn a_step_that_fails_while_a_cancel_is_pending_reports_the_cancel() {
    // A Ctrl+C from the terminal reaches the step's processes too.
    crate::cancel::testing::request();
    let result: Result<()> = cancellable(|| Err(NailsError::InvalidState("killed".into())));
    crate::cancel::testing::reset();
    assert!(matches!(result, Err(NailsError::Cancelled)), "{result:?}");
    assert_eq!(cancellable(|| Ok(7)).unwrap(), 7);
}

/// Run `body` with an event-collecting reporter installed on this thread and
/// return the `success` of each `finish` the session flow raised, in order.
/// The session flow alone calls `progress::finish`: at the end of an entry that
/// failed, and once the soft-reboot of a prepared one is enqueued or refused,
/// so this is precisely what a watching front end sees as the activation
/// ending.
fn activation_finishes(body: impl FnOnce()) -> Vec<bool> {
    let sink = crate::reporter::CollectingSink::new();
    {
        let reporter = crate::reporter::EventReporter::new(sink.clone());
        let _scope =
            crate::reporter::progress::install(crate::reporter::progress::shared(reporter));
        body();
    }
    sink.events()
        .into_iter()
        .filter_map(|event| match event {
            nails_api::Event::Finished { success } => Some(success),
            _ => None,
        })
        .collect()
}

#[test]
fn a_no_op_entry_in_the_hidden_root_raises_no_finish() {
    // Already in the hidden root: nothing was done, so a watcher must not be
    // told the activation finished.
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let session = plan(&hidden);
    let machine = machine(dir.path(), &hidden_table(&session.upper));
    write_plan(&machine, &session);
    let mut m = manager(&hidden);
    let host = FakeEntryHost::default();

    let mut outcome = None;
    let finishes = activation_finishes(|| {
        outcome = Some(
            m.enter_session_on(&machine, &EnterOptions::default(), &host)
                .unwrap(),
        );
    });

    assert!(
        matches!(outcome, Some(EnterOutcome::AlreadyActive)),
        "{outcome:?}"
    );
    assert!(
        finishes.is_empty(),
        "a no-op entry raises no finish, got {finishes:?}"
    );
}

#[test]
fn a_refused_entry_raises_exactly_one_failed_finish() {
    // A real activation that fails did do work, so it ends with one finish, and
    // that finish reports the failure.
    let dir = tempfile::tempdir().unwrap();
    let machine = machine(dir.path(), "1 0 0:30 / / rw - tmpfs tmpfs rw\n");
    let mut m = manager(&dir.path().join("hidden"));
    m.set_host_profile(FakePlatform::fhs().host_profile());
    let options = EnterOptions::default();
    let host = FakeEntryHost::default();

    let mut result = None;
    let finishes = activation_finishes(|| {
        result = Some(m.enter_session_no_preflight_on(&machine, &options, &host));
    });

    assert!(
        matches!(result, Some(Err(_))),
        "the RAM decoy root is refused: {result:?}"
    );
    assert_eq!(
        finishes,
        vec![false],
        "a failed activation raises one finish that reports the failure"
    );
}

// ---------------------------------------------------------------------------
// record
// ---------------------------------------------------------------------------

fn entry_with(hidden_system: Option<&str>, decoy_system: Option<&str>) -> entry::Entry {
    let mut plan = plan(Path::new("/mnt/data"));
    plan.hidden.system = hidden_system.map(PathBuf::from);
    plan.decoy.system = decoy_system.map(PathBuf::from);
    entry::Entry {
        plan,
        decisions: Vec::new(),
        warnings: Vec::new(),
        setup_failure: None,
    }
}

#[test]
fn a_recorded_nixos_entry_keeps_both_generations_and_its_timing() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = manager(dir.path());
    let mut entry = entry_with(
        Some("/nix/store/bbb-nixos-system"),
        Some("/nix/store/aaa-nixos-system"),
    );
    entry.setup_failure = Some("exited with status 4".into());

    m.record_entry(&entry, std::time::Duration::from_millis(1234))
        .unwrap();

    let state = recorded(dir.path());
    assert!(state.state.is_active(), "{:?}", state.state);
    assert_eq!(
        state.platform,
        Some(PlatformState::NixOs {
            generation: Some("/nix/store/bbb-nixos-system".into()),
            last_switch_warning: None,
        })
    );
    assert_eq!(
        state.decoy_system.as_deref(),
        Some("/nix/store/aaa-nixos-system")
    );
    let last = state.last_activation.unwrap();
    assert_eq!(last.duration_ms, 1234);
    // A failed setup script stays for `status`.
    assert_eq!(last.setup_failure.as_deref(), Some("exited with status 4"));
}

#[test]
fn a_recorded_fhs_entry_marks_the_debian_family() {
    let dir = tempfile::tempdir().unwrap();
    let mut m = manager(dir.path());

    m.record_entry(&entry_with(None, None), std::time::Duration::ZERO)
        .unwrap();

    let state = recorded(dir.path());
    assert!(state.state.is_active());
    assert_eq!(
        state.platform,
        Some(PlatformState::DebianFamily { family: None })
    );
    assert_eq!(state.decoy_system, None);
}

#[test]
fn an_overlay_only_entry_on_nixos_records_no_platform() {
    // The decoy's own NixOS system, no hidden build: nothing hidden to name.
    let dir = tempfile::tempdir().unwrap();
    let mut m = manager(dir.path());
    m.seed_cached_state(StateFile {
        platform: Some(PlatformState::DebianFamily { family: None }),
        ..StateFile::default()
    });

    m.record_entry(
        &entry_with(None, Some("/nix/store/aaa-nixos-system")),
        std::time::Duration::ZERO,
    )
    .unwrap();

    let state = recorded(dir.path());
    assert!(state.state.is_active());
    assert_eq!(state.platform, None);
    assert_eq!(
        state.decoy_system.as_deref(),
        Some("/nix/store/aaa-nixos-system")
    );
}

// ---------------------------------------------------------------------------
// the whole entry, against a real kernel
// ---------------------------------------------------------------------------

/// A minimal FHS decoy root: an os-release, an init, the soft-reboot units
/// and an fstab.
fn fhs_decoy() -> ScratchTmpfs {
    let decoy = ScratchTmpfs::new("");
    for dir in ["etc", "usr/lib/systemd/system", "run", "home"] {
        decoy.mkdir(dir);
    }
    for unit in ["soft-reboot.target", "systemd-soft-reboot.service"] {
        std::fs::write(decoy.path().join("usr/lib/systemd/system").join(unit), "").unwrap();
    }
    std::fs::write(decoy.path().join("etc/os-release"), "ID=debian\n").unwrap();
    std::fs::write(
        decoy.path().join("etc/fstab"),
        "/dev/vda2 / ext4 defaults 0 1\n",
    )
    .unwrap();
    write_executable(
        &decoy.path().join("usr/lib/systemd/systemd"),
        "#!/bin/sh\n",
        0o755,
    );
    decoy
}

/// A unit that a decoy process writes while the entry builds the hidden root
/// is loaded by the entry's last reload, and PID 1 is asked about it then: one
/// whose action would end the switch in a reboot refuses the entry, and the
/// rollback leaves nothing.
#[test]
fn a_unit_the_entry_s_last_reload_loads_is_asked_about() {
    let _ = Rerun::new(crate::test_path!(
        a_unit_the_entry_s_last_reload_loads_is_asked_about
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let mut m = manager(hidden.path());
        m.set_host_profile(FakePlatform::fhs().host_profile());
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        let host = FakeEntryHost {
            late_unit: Some("Id=late.service\nSuccessAction=reboot-force\n"),
            ..FakeEntryHost::default()
        };

        let error = m
            .enter_session_no_preflight_on(&machine, &options, &host)
            .unwrap_err();

        let NailsError::PreFlightCheckFailed(failures) = &error else {
            panic!("expected a refusal, got {error}");
        };
        assert_eq!(failures[0].0, "switch-units", "{error}");
        assert!(
            failures[0]
                .1
                .starts_with("late.service has SuccessAction=reboot-force "),
            "{error}"
        );
        // Nothing of the entry is left, and nothing was recorded.
        let mounts = read_mountinfo().unwrap();
        assert!(
            mounts
                .iter()
                .all(|e| !e.mount_point.starts_with(machine.paths.nextroot())),
            "the next root is detached"
        );
        assert!(!machine.paths.runtime().exists());
        assert!(!hidden.path().join("state.json").exists());
    });
}

#[test]
fn an_fhs_entry_is_prepared_recorded_active_and_rolled_back_when_the_reboot_is_refused() {
    let _ = Rerun::new(crate::test_path!(
        an_fhs_entry_is_prepared_recorded_active_and_rolled_back_when_the_reboot_is_refused
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let mut m = manager(hidden.path());
        m.set_host_profile(FakePlatform::fhs().host_profile());
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        let host = FakeEntryHost::default();
        // The last switch was refused, its reason kept on the hidden volume and
        // (a way back) in the runtime directory.
        refused_in(hidden.path());
        refused_in(&machine.paths.runtime());

        let mut outcome = None;
        let finishes = activation_finishes(|| {
            outcome = Some(
                m.enter_session_no_preflight_on(&machine, &options, &host)
                    .unwrap(),
            );
        });

        let Some(EnterOutcome::Prepared { entry, elapsed }) = outcome else {
            panic!("expected a prepared entry, got {outcome:?}");
        };
        // Prepared is not the end: the soft-reboot is still to be enqueued.
        assert!(finishes.is_empty(), "{finishes:?}");
        // The new switch supersedes the refused one.
        assert!(!refusal_left(hidden.path()));
        assert!(!refusal_left(&machine.paths.runtime()));
        // The plan is armed for the entry, read from the given mount table,
        // and written where the soft-reboot will find it.
        assert_eq!(entry.plan.decoy_root.source, Path::new("/dev/vda2"));
        assert_eq!(
            entry.plan.armed.map(|arm| arm.direction),
            Some(Direction::Enter)
        );
        assert_eq!(entry.plan.hidden_root, hidden.path());
        assert!(machine.paths.plan().is_file());
        assert!(
            machine
                .paths
                .nextroot()
                .join("usr/lib/systemd/systemd")
                .is_file()
        );
        assert!(host.reloads.get() >= 1, "the drop-in is loaded");
        // The record says Active before the soft-reboot kills this process.
        let state = recorded(hidden.path());
        assert!(state.state.is_active(), "{:?}", state.state);
        assert_eq!(
            state.platform,
            Some(PlatformState::DebianFamily { family: None })
        );
        // `activate` prints the outcome's time and `status` the recorded one:
        // one measurement.
        assert_eq!(
            state.last_activation.map(|last| last.duration_ms),
            Some(u64::try_from(elapsed.as_millis()).unwrap())
        );

        let target = FakeTarget {
            refuse: true,
            ..FakeTarget::default()
        };
        let finishes = activation_finishes(|| {
            assert!(m.trigger_entry_on(&machine, &target, &host).is_err());
        });
        assert_eq!(finishes, vec![false]);

        // Nothing of the entry is left, and the record is back to inactive.
        let mounts = read_mountinfo().unwrap();
        assert!(
            mounts
                .iter()
                .all(|e| !e.mount_point.starts_with(machine.paths.nextroot())),
            "the next root is detached"
        );
        assert!(!machine.paths.runtime().exists());
        assert_eq!(recorded(hidden.path()).state, SystemState::Inactive);
    });
}

/// A decoy below `decoy` whose dpkg record has libc6 2.41-13, and hidden
/// sessions on `hidden` whose copy of it still has 2.41-12.
fn drifted_debian(decoy: &Path, hidden: &Path) {
    let status = |version: &str| {
        format!(
            "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\n\
             Version: {version}\n"
        )
    };
    std::fs::create_dir_all(decoy.join("var/lib/dpkg")).unwrap();
    std::fs::write(decoy.join("var/lib/dpkg/status"), status("2.41-13")).unwrap();
    let copy = hidden.join("root/upper/var/lib/dpkg");
    std::fs::create_dir_all(&copy).unwrap();
    std::fs::write(copy.join("status"), status("2.41-12")).unwrap();
}

/// The advisories a front end asks for before its confirmation reach a
/// watching event stream as they are read.
#[test]
fn the_advisories_before_an_entry_reach_the_event_stream() {
    let dir = tempfile::tempdir().unwrap();
    let hidden = dir.path().join("hidden");
    let machine = machine(dir.path(), DECOY_TABLE);
    drifted_debian(&machine.paths.root, &hidden);
    let m = manager(&hidden);

    let sink = crate::reporter::CollectingSink::new();
    let advisories = {
        let reporter = crate::reporter::EventReporter::new(sink.clone());
        let _scope =
            crate::reporter::progress::install(crate::reporter::progress::shared(reporter));
        m.entry_advisories_on(&machine, &EnterOptions::default())
    };
    assert_eq!(advisories.len(), 1, "{advisories:?}");
    let advisory = &advisories[0];
    assert_eq!(advisory.name, "package-drift");
    assert!(
        advisory
            .message
            .contains("libc6 (2.41-13 on the decoy, 2.41-12 in hidden sessions)"),
        "{advisory:?}"
    );
    assert_eq!(
        sink.events(),
        vec![nails_api::Event::Advisory {
            name: advisory.name.to_string(),
            message: advisory.message.clone(),
            fix: advisory.fix.clone(),
        }]
    );

    // A copy that follows the decoy's record raises none.
    std::fs::remove_file(hidden.join("root/upper/var/lib/dpkg/status")).unwrap();
    assert!(
        m.entry_advisories_on(&machine, &EnterOptions::default())
            .is_empty()
    );
}

#[test]
fn an_entry_lists_the_package_drift_among_its_warnings() {
    let _ = Rerun::new(crate::test_path!(
        an_entry_lists_the_package_drift_among_its_warnings
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        drifted_debian(decoy.path(), hidden.path());
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let mut m = manager(hidden.path());
        m.set_host_profile(FakePlatform::fhs().host_profile());
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        let host = FakeEntryHost::default();

        let outcome = m
            .enter_session_no_preflight_on(&machine, &options, &host)
            .unwrap();
        let EnterOutcome::Prepared { entry, .. } = outcome else {
            panic!("expected a prepared entry, got {outcome:?}");
        };
        // The result lists the drift with its fix on a line of its own, so
        // `activate` exits 9 (a success with warnings).
        assert!(
            entry.warnings.iter().any(|warning| {
                warning.starts_with("the decoy installed, updated or removed 1 package")
                    && warning.contains("\nIn a hidden session, run `sudo apt-get update`")
            }),
            "{:?}",
            entry.warnings
        );

        let target = FakeTarget {
            refuse: true,
            ..FakeTarget::default()
        };
        assert!(m.trigger_entry_on(&machine, &target, &host).is_err());
    });
}

#[test]
fn a_cancel_during_the_entry_rolls_it_back_and_records_nothing() {
    let _ = Rerun::new(crate::test_path!(
        a_cancel_during_the_entry_rolls_it_back_and_records_nothing
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let mut m = manager(hidden.path());
        m.set_host_profile(FakePlatform::fhs().host_profile());
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        // The signal arrives while the service manager loads the drop-in.
        let host = FakeEntryHost {
            cancel_at_reload: true,
            ..FakeEntryHost::default()
        };

        let result = m.enter_session_no_preflight_on(&machine, &options, &host);
        crate::cancel::testing::reset();

        assert!(matches!(result, Err(NailsError::Cancelled)), "{result:?}");
        let mounts = read_mountinfo().unwrap();
        assert!(
            mounts
                .iter()
                .all(|e| !e.mount_point.starts_with(machine.paths.nextroot())),
            "the next root is detached"
        );
        assert!(!machine.paths.runtime().exists());
        assert!(
            !run.path()
                .join(nails_teardown::whole_root::transition::STEP_UNIT_DIR)
                .exists()
        );
        assert_eq!(host.reloads.get(), 2, "one loads the drop-in, one drops it");
        assert!(!hidden.path().join("state.json").exists());
    });
}

/// The SELinux label stored on `path` itself, or the kernel's error.
fn selinux_label(path: &Path) -> std::result::Result<Vec<u8>, rustix::io::Errno> {
    let mut value = vec![0; 4096];
    let len = rustix::fs::lgetxattr(path, crate::session::labels::LABEL_XATTR, &mut value[..])?;
    value.truncate(len);
    Ok(value)
}

/// [`fhs_decoy`], whose directories carry no SELinux label. Skips on a host
/// whose kernel labels every file itself (SELinux active): the label copy
/// under a loaded policy needs a VM.
fn unlabelled_fhs_decoy() -> ScratchTmpfs {
    let decoy = fhs_decoy();
    match selinux_label(decoy.path()) {
        Err(rustix::io::Errno::NODATA) => decoy,
        Ok(_) => crate::test_support::skip_host(
            "the kernel labels new files on this host: SELinux is active, and the label copy \
             under a loaded policy needs a VM",
        ),
        Err(errno) => panic!("the SELinux label of a fresh tmpfs: {errno}"),
    }
}

#[test]
fn an_entry_that_needs_a_label_the_decoy_lacks_is_refused_and_undone() {
    // Where SELinux runs, where the host facts report it and the mount table
    // that would tell whether it runs could not be read, and where there are no
    // facts to rule it out, the root of the upper must take the decoy root's
    // label, and this decoy root has none.
    let _ = Rerun::new(crate::test_path!(
        an_entry_that_needs_a_label_the_decoy_lacks_is_refused_and_undone
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = unlabelled_fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        let with = |selinuxfs| {
            let mut profile = FakePlatform::fhs().host_profile();
            profile.selinux = Some(crate::platform::SelinuxStatus {
                selinuxfs,
                enforce: Some(crate::platform::SelinuxMode::Enforcing),
                config_mode: Some("enforcing".to_string()),
                config_policy: Some("targeted".to_string()),
            });
            profile
        };
        for (profile, why) in [
            (
                Some(with(Selinuxfs::Mounted)),
                "SELinux runs on this host (selinuxfs is mounted)",
            ),
            (
                Some(with(Selinuxfs::Unknown)),
                "/proc/self/mounts could not be read to tell whether selinuxfs is mounted",
            ),
            (None, "the host could not be detected and may run SELinux"),
        ] {
            let mut m = manager(hidden.path());
            if let Some(profile) = profile {
                m.set_host_profile(profile);
            }
            let host = FakeEntryHost::default();

            let error = m
                .enter_session_no_preflight_on(&machine, &options, &host)
                .unwrap_err();

            let text = error.to_string();
            assert!(text.contains(why), "{text}");
            assert!(
                text.ends_with(&format!(
                    "must carry the SELinux label of {0}, but {0} has no label",
                    decoy.path().display()
                )),
                "{text}"
            );
            // Nothing of the entry is left, and nothing was recorded.
            let mounts = read_mountinfo().unwrap();
            assert!(
                mounts
                    .iter()
                    .all(|e| !e.mount_point.starts_with(machine.paths.nextroot())),
                "the next root is detached"
            );
            assert!(!machine.paths.runtime().exists());
            assert_eq!(host.reloads.get(), 2, "one loads the drop-in, one drops it");
            assert!(!hidden.path().join("state.json").exists());
        }
    });
}

#[test]
#[tracing_test::traced_test]
fn an_entry_on_a_host_configured_for_selinux_without_selinuxfs_goes_on_and_says_so() {
    // A host that keeps /etc/selinux/config from packages installed once, while
    // its mount table lists no selinuxfs: no policy reads a label, so the entry
    // goes on without the labels this decoy lacks, and says why in one line.
    let _ = Rerun::new(crate::test_path!(
        an_entry_on_a_host_configured_for_selinux_without_selinuxfs_goes_on_and_says_so
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = unlabelled_fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let mut m = manager(hidden.path());
        let mut profile = FakePlatform::fhs().host_profile();
        profile.selinux = Some(crate::platform::SelinuxStatus {
            selinuxfs: Selinuxfs::NotMounted,
            enforce: None,
            config_mode: Some("permissive".to_string()),
            config_policy: Some("default".to_string()),
        });
        m.set_host_profile(profile);
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        let host = FakeEntryHost::default();

        let outcome = m
            .enter_session_no_preflight_on(&machine, &options, &host)
            .unwrap();

        assert!(
            matches!(outcome, EnterOutcome::Prepared { .. }),
            "{outcome:?}"
        );
        let upper = crate::session::Layout::new(hidden.path()).upper();
        assert_eq!(selinux_label(&upper), Err(rustix::io::Errno::NODATA));
        assert!(logs_contain(
            "SELinux is configured on this host but selinuxfs is not mounted"
        ));
        entry::rollback(&machine.paths);
    });
}

#[test]
fn an_entry_on_a_host_whose_facts_report_no_selinux_writes_no_label() {
    // The decoy's directories carry no label, as on a host without SELinux:
    // the hidden root is made as it was before the label copy.
    let _ = Rerun::new(crate::test_path!(
        an_entry_on_a_host_whose_facts_report_no_selinux_writes_no_label
    ))
    .in_user_mount_ns()
    .run(|| {
        let decoy = unlabelled_fhs_decoy();
        let hidden = ScratchTmpfs::new("");
        let run = ScratchTmpfs::new("");
        let machine = Machine {
            paths: Paths {
                root: decoy.path().to_path_buf(),
                run: run.path().to_path_buf(),
            },
            mounts: Some(Ok(parse_mountinfo(DECOY_TABLE))),
        };
        let mut m = manager(hidden.path());
        let profile = FakePlatform::fhs().host_profile();
        assert_eq!(profile.selinux, None);
        m.set_host_profile(profile);
        let options = EnterOptions {
            binary: PathBuf::from("/proc/self/exe"),
            ..EnterOptions::default()
        };
        let host = FakeEntryHost::default();

        let outcome = m
            .enter_session_no_preflight_on(&machine, &options, &host)
            .unwrap();

        assert!(
            matches!(outcome, EnterOutcome::Prepared { .. }),
            "{outcome:?}"
        );
        let upper = crate::session::Layout::new(hidden.path()).upper();
        for dir in [upper, machine.paths.nextroot()] {
            assert_eq!(
                selinux_label(&dir),
                Err(rustix::io::Errno::NODATA),
                "{}",
                dir.display()
            );
        }
        entry::rollback(&machine.paths);
    });
}

#[test]
fn the_plan_records_only_what_the_override_alone_accepted() {
    use crate::filesystem::MockFilesystem;
    use crate::hidden_root::Allow;
    use std::path::Path;

    // A folder of the decoy's /srv bound at /mnt/data.
    let fs = MockFilesystem::new();
    fs.mock_set_path_exists("/mnt/data", true);
    fs.mock_set_mount_table(
        "1 0 8:1 / / rw - ext4 /dev/vda1 rw\n\
         2 1 8:2 / /srv rw - ext4 /dev/vda2 rw\n\
         3 1 8:2 /x /mnt/data rw - ext4 /dev/vda2 rw\n",
    );
    let bind = Path::new("/mnt/data");
    assert_eq!(
        accepted_decoy_storage(&fs, bind, Allow::DecoyStorage)
            .unwrap()
            .as_deref(),
        Some("/mnt/data is not a volume of its own: it is a bind mount of a folder of /srv")
    );
    // Without the override the bind is refused, which the entry never
    // reaches; nothing is recorded either way.
    assert_eq!(
        accepted_decoy_storage(&fs, bind, Allow::Nothing).unwrap(),
        None
    );
    // A folder is refused with the override too.
    fs.mock_set_path_exists("/srv/x", true);
    assert_eq!(
        accepted_decoy_storage(&fs, Path::new("/srv/x"), Allow::DecoyStorage).unwrap(),
        None
    );

    // A volume of its own needs no override.
    let volume = Path::new("/mnt/data");
    let mounted = MockFilesystem::new();
    mounted.mock_set_path_exists("/mnt/data", true);
    mounted.mock_set_mounted(volume, true);
    assert_eq!(
        accepted_decoy_storage(&mounted, volume, Allow::DecoyStorage).unwrap(),
        None
    );
}

/// A mock host whose hidden root `/mnt/data` is mounted from the mapping
/// `data` (`/dev/dm-0`).
fn hidden_on_mapping() -> crate::filesystem::MockFilesystem {
    let fs = crate::filesystem::MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        "36 35 254:0 / /mnt/data rw,relatime shared:1 - ext4 /dev/dm-0 rw\n",
    );
    fs.mock_add_file("/sys/block/dm-0/dm/name", "data\n");
    fs.mock_set_directory_contents(Path::new("/sys/block/dm-0/slaves"), Vec::new());
    fs
}

#[test]
fn activation_records_the_mappings_behind_the_hidden_root() {
    let recorded = recorded_backend(&hidden_on_mapping(), Path::new("/mnt/data")).unwrap();
    assert_eq!(recorded, vec!["data".to_string()]);
    let unmounted = crate::filesystem::MockFilesystem::new();
    unmounted.mock_add_file(
        "/proc/self/mountinfo",
        "1 0 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n",
    );
    assert!(
        recorded_backend(&unmounted, Path::new("/mnt/data"))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn activation_refuses_where_a_place_of_the_hidden_stack_cannot_be_read() {
    // The plan would lack a mapping the way back must mark for deferred
    // removal, which would stay open with its key on the decoy.
    for place in [
        "/proc/self/mountinfo",
        "/sys/block/dm-0/dm/name",
        "/sys/block/dm-0/slaves",
    ] {
        let fs = hidden_on_mapping();
        fs.mock_set_lookup_error(place, std::io::ErrorKind::PermissionDenied);
        let error = recorded_backend(&fs, Path::new("/mnt/data")).unwrap_err();
        assert!(error.to_string().contains(place), "{place}: {error}");
    }
}

/// Activation itself, not only the reader: where a place of the stack below
/// the hidden root cannot be read, the entry stops with the place named
/// before anything is prepared, and never goes on with a plan that records
/// no mapping for the way back to close.
#[test]
fn activation_stops_before_anything_is_prepared_where_it_cannot_read_the_hidden_stack() {
    for place in ["/sys/block/dm-0/dm/name", "/sys/block/dm-0/slaves"] {
        let dir = tempfile::tempdir().unwrap();
        let machine = machine(dir.path(), DECOY_TABLE);
        let fs = hidden_on_mapping();
        fs.mock_set_lookup_error(place, std::io::ErrorKind::PermissionDenied);
        let hidden = Path::new("/mnt/data");
        let config = Config {
            hidden_volume_root: hidden.to_path_buf(),
            state_file_path: hidden.join("state.json"),
            log_path: hidden.join("logs"),
            ..Config::test_default()
        };
        let mut m = NailsManager::new(fs, config, hidden.join("state.json"));
        m.set_host_profile(FakePlatform::fhs().host_profile());
        let host = FakeEntryHost::default();

        let error = m
            .enter_session_no_preflight_on(&machine, &EnterOptions::default(), &host)
            .unwrap_err();

        let text = error.to_string();
        assert!(text.contains(place), "{place}: {text}");
        assert!(
            text.contains("cannot tell which device-mapper devices hold the hidden volume"),
            "{place}: {text}"
        );
        assert!(!machine.paths.runtime().exists(), "{place}");
        assert_eq!(host.reloads.get(), 0, "{place}");
    }
}
