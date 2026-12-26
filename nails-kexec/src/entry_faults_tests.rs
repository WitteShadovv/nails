// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Faults in what each step of `enter` before the close depends on: a file
//! that does not read (EACCES, EISDIR, EIO), a write that finds no space
//! (ENOSPC), a tool killed by a signal and a tool that overruns its time.
//! Each must refuse while the volume is still open, and never go on.
//!
//! `enter` needs the real machine, so it has no unit test: the faults go
//! into the functions it calls, and [`FAULTS`] holds where each of those
//! calls stands in its body, before `close::close(`. A step that cannot be
//! faulted without the real machine (a kernel load, the device-mapper
//! control) has its row all the same, held by the order alone.

use super::*;
use crate::tests_child::tool;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::time::Duration;

/// A row: the call in `enter` (a piece of its line), what it depends on,
/// the fault, the refusal's id, and the test of this file that injects
/// it; `None` where only the order holds it.
type Row = (&'static str, &'static str, &'static str, &'static str, Option<&'static str>);

/// Every line of `enter` before the close that can return early (a `?`)
/// has a row, so a step added there without one fails
/// [`every_early_return_before_the_close_has_a_row`].
const FAULTS: &[Row] = &[
    ("Cancel::install()?", "signal handlers", "order only", "-", None),
    ("set_current_dir(\"/\")", "the root directory", "order only", "unreadable", None),
    ("Refusal::new(\"memory\"", "mlockall", "order only", "memory", None),
    ("let quiet = quiet()?", "a copy of the mounts", "order only", "unreadable", None),
    ("volume::of_program(origin)?", "the mount table", "order only", "-", None),
    ("on_a_disk(volume.dev)?", "the device-mapper tables", "order only", "stack-disk", None),
    ("volume::init_beside(origin)?", "the init file", "order only", "init-missing", None),
    ("initrd::check_init(&init)?", "the init bytes", "order only", "-", None),
    (
        "check(&volume)?",
        "kexec facts files",
        "EIO, EISDIR, EACCES",
        "unreadable",
        Some("a_kexec_fact_that_does_not_read_refuses"),
    ),
    (
        "check(&volume)?",
        "systemctl for the kexec units",
        "killed, overrun, not executable",
        "kexec-target",
        Some("a_systemctl_that_does_not_answer_refuses_the_power_off_units"),
    ),
    (
        "check(&volume)?",
        "the watchdog class",
        "EIO, ENOTDIR",
        "hardware-watchdog",
        Some("watchdogs_that_do_not_read_refuse"),
    ),
    (
        "check(&volume)?",
        "busctl for the login",
        "killed",
        "unit",
        Some("a_busctl_killed_while_asked_for_the_login_refuses"),
    ),
    (
        "check(&volume)?",
        "the pid namespace link",
        "EINVAL",
        "unreadable",
        Some("a_kexec_fact_that_does_not_read_refuses"),
    ),
    (
        "clock_unread(&e))?",
        "the hardware clock",
        "ENOTTY, EIO",
        "clock",
        Some("a_clock_that_does_not_read_refuses"),
    ),
    (
        "firmware::check(Path::new(\"/sys\"))?",
        "the SMBIOS table",
        "EIO, EISDIR, ENOENT",
        "unreadable",
        Some("firmware_tables_that_do_not_read_refuse"),
    ),
    ("cancel.checkpoint()?", "SIGINT or SIGTERM", "a signal", "cancelled", None),
    (
        "mute_crashes()?",
        "the crash stores",
        "ENOSPC, EISDIR",
        "crash-collector",
        Some("a_crash_store_that_does_not_take_the_mute_refuses"),
    ),
    (
        "mute_crashes()?",
        "systemctl for the crash reporters",
        "killed, overrun",
        "crash-reporter",
        Some("a_systemctl_that_does_not_answer_for_the_crash_reporters_refuses"),
    ),
    (
        "unreadable(\"the device-mapper control\"))?",
        "the device-mapper control",
        "order only",
        "unreadable",
        None,
    ),
    (
        "stack::refresh(",
        "cryptsetup refresh",
        "EIO, killed",
        "crypt-keyring",
        Some("a_keyring_refresh_that_fails_refuses"),
    ),
    ("stack::read(&sys, table, volume.dev)?", "the device-mapper tables", "order only", "-", None),
    ("unreadable(\"the volume\"))?", "the volume's root", "order only", "unreadable", None),
    (
        "to_accept(&sys, (stack.disk, stack.range.partition), &root)?",
        "the NVMe drives, the SMBIOS table and the volume's first bytes on the disk",
        "order only: reads the real disk",
        "drive",
        None,
    ),
    (
        "accepts.refuse(&volume.root, say)?",
        "what the settings do not accept",
        "the tests of accepts.rs",
        "-",
        None,
    ),
    ("settings::read(&text)?", "the settings' lines", "order only", "settings-line", None),
    (
        "network::check(root.as_fd(), settings.network, &start)?",
        "the booted system's network-mode marker",
        "order only",
        "network-mode",
        None,
    ),
    (
        "volume::settings(root.as_fd())?",
        "the volume's settings file",
        "EISDIR",
        "settings-unreadable",
        Some("volume_settings_that_do_not_read_refuse"),
    ),
    (
        "attached::check(&sys, stack.disk)?",
        "the block devices",
        "ENOENT",
        "storage-unreadable",
        Some("attached_storage_that_does_not_read_refuses"),
    ),
    (
        "iommu::check(",
        "the IOMMU units",
        "ENOTDIR, ENOENT",
        "iommu-off",
        Some("iommu_units_that_do_not_read_refuse"),
    ),
    (
        "gpu::check(&sys.root)?",
        "the PCI functions",
        "EIO, ENOENT",
        "unreadable",
        Some("pci_functions_that_do_not_read_refuse_the_graphics"),
    ),
    (
        "nobind.extend(nvidia(&sys.root)?)",
        "the PCI functions, for NVIDIA",
        "EIO, ENOENT",
        "unreadable",
        Some("pci_functions_that_do_not_read_refuse_the_nvidia_list"),
    ),
    (
        "read_opt(\"/sys/kernel/security/lockdown\")?",
        "the lockdown file",
        "EIO, EISDIR",
        "unreadable",
        Some("a_kexec_fact_that_does_not_read_refuses"),
    ),
    ("kernel::lockdown_on(", "the lockdown text", "order only", "-", None),
    (
        "let picked = pick(&root, locked, wanted, running_kernel)?",
        "the volume's kernel",
        "order only",
        "-",
        None,
    ),
    (
        "offer::kernel(&root, (locked, wanted), &past, picked, running_kernel)?",
        "standard input, for the offer",
        "no answer",
        "not-confirmed",
        None,
    ),
    (
        "clone_lockdown(",
        "the volume kernel's configuration",
        "order only: needs a kernel tree",
        "-",
        None,
    ),
    (
        "kernel_age::check(&k.release)?",
        "the kernel's release",
        "order only",
        "kernel-too-old",
        None,
    ),
    (
        "iommu::check_volume(",
        "the IOMMU units and the PCI functions",
        "ENOTDIR, ENOENT",
        "kernel-amd-graphics",
        Some("a_volume_s_kernel_is_refused_where_the_iommu_units_do_not_read"),
    ),
    (
        "clock_for(&start, decoy_clock)?",
        "the decoy's clock file",
        "any refusal of the read",
        "unreadable",
        Some("a_clock_file_that_does_not_read_refuses"),
    ),
    (
        "installed::check_finished(",
        "the link init makes last",
        "ENOENT, EINVAL",
        "init-unfinished",
        Some("a_volume_without_the_last_link_refuses"),
    ),
    (
        "identity::decide(root.as_fd(), &start, settings.identity)?",
        "the network settings",
        "order only: identity_tests.rs has its faults",
        "identity",
        None,
    ),
    (
        "identity.write(root.as_fd())?",
        "the volume's network settings",
        "order only: identity_tests.rs has its faults",
        "identity",
        None,
    ),
    (
        "check_hook(root.as_fd(), &init, ",
        "nails-init and the hook",
        "EISDIR, EACCES",
        "kernel-hook",
        Some("a_hook_that_does_not_read_refuses"),
    ),
    (
        "installed::check_program(",
        "the installed program",
        "EISDIR, ENOENT",
        "kernel-hook",
        Some("an_installed_program_that_does_not_read_refuses"),
    ),
    ("resolve(view.as_ref()", "the module tree", "order only", "unreadable", None),
    ("unreadable(\"the RAM disk\"))?", "a memory file", "order only", "unreadable", None),
    (
        "let decoy = read(\"/proc/cmdline\")?",
        "the command line",
        "EIO, EISDIR, EACCES",
        "unreadable",
        Some("a_kexec_fact_that_does_not_read_refuses"),
    ),
    (
        "words::with_loaded(",
        "the storage drivers' parameters",
        "order only: words_tests.rs has its fault",
        "unreadable",
        None,
    ),
    (
        "load::dry_run(",
        "the kernel's load",
        "EIO and the rest",
        "kexec-load",
        Some("a_trial_load_the_kernel_refuses_refuses"),
    ),
    ("Refusal::new(\"tools\", \"no busctl\"))?", "busctl", "missing", "tools", None),
    (
        "close::check_alignment(",
        "the disk's block size",
        "EIO, ENOENT",
        "close-align",
        Some("a_block_size_that_does_not_read_refuses"),
    ),
    ("unreadable(\"the disks\"))?", "the block devices", "order only", "unreadable", None),
    ("the disk has no name\"))?", "the disk's name", "order only", "unreadable", None),
    (
        "unreadable(\"the entry journal\"))?",
        "the entry journal",
        "EISDIR",
        "unreadable",
        Some("an_entry_journal_that_does_not_read_or_write_refuses"),
    ),
    (
        "read(\"/proc/sys/kernel/osrelease\")?",
        "the running release",
        "EIO",
        "unreadable",
        Some("a_kexec_fact_that_does_not_read_refuses"),
    ),
    (
        "read_opt(\"/sys/class/dmi/id/bios_version\")?",
        "the firmware version",
        "EIO",
        "unreadable",
        Some("a_kexec_fact_that_does_not_read_refuses"),
    ),
    ("report::notices(", "the volume's notices", "order only", "-", None),
    (
        "platform::check_posture(",
        "the wake alarm and the volume",
        "order only: reads the real RTC",
        "-",
        None,
    ),
    (
        "update_waiting(root.as_fd())?",
        "the volume's update link",
        "EACCES",
        "unreadable",
        Some("an_update_link_that_does_not_read_refuses"),
    ),
    (
        "confirm(&decoy, &listed, &MODPROBE_DIRS, update)?",
        "standard input",
        "no answer",
        "not-confirmed",
        None,
    ),
    (
        "again::ask(&busctl, systemctl.as_deref())?",
        "busctl for logind",
        "killed, overrun",
        "logind-silent",
        Some("a_logind_that_does_not_answer_refuses_before_the_close"),
    ),
    (
        "pre_entry::target(&volume.root, volume.dev)?",
        "the volume's mount point",
        "ENOENT",
        "unreadable",
        Some("a_volume_root_that_does_not_open_refuses_the_marks"),
    ),
    (
        "pre_entry::marks(target)?",
        "the processes in /proc",
        "order only: reads the real /proc",
        "-",
        None,
    ),
    (
        "journal::write_attempt(root.as_fd(), &key)?",
        "the entry journal's write",
        "ENOTDIR, EISDIR",
        "journal-write",
        Some("an_entry_journal_that_does_not_read_or_write_refuses"),
    ),
    (
        "journal::write_attempt(root.as_fd(), &key)?",
        "the entry journal's write",
        "ENOSPC",
        "volume-full",
        Some("an_entry_journal_on_a_full_filesystem_refuses"),
    ),
];

/// `enter`'s body up to the close.
fn before_close() -> String {
    let source = include_str!("activate.rs");
    let start = source.find("\nfn enter(").expect("enter");
    let body = source.get(start..).expect("the body");
    let close = body.find("close::close(&ctl, &volume.root, &names)").expect("the close");
    body.get(..close).expect("before the close").to_string()
}

#[test]
fn every_faulted_step_comes_before_the_close() {
    let body = before_close();
    for (call, dependency, ..) in FAULTS {
        assert!(body.contains(call), "{call} ({dependency}) is not in enter before the close");
    }
}

#[test]
fn every_early_return_before_the_close_has_a_row() {
    let body = before_close();
    let lines = body.lines().map(str::trim).filter(|line| !line.starts_with("//"));
    for line in lines.filter(|line| line.contains('?')) {
        let covered = FAULTS.iter().any(|(call, ..)| line.contains(call));
        assert!(covered, "no row of FAULTS for enter's line {line:?}");
    }
}

#[test]
fn every_row_names_a_test_of_this_file() {
    let source = include_str!("entry_faults_tests.rs");
    for (call, _, _, _, test) in FAULTS {
        if let Some(test) = test {
            let defined = format!("fn {test}()");
            assert!(source.contains(&defined), "{call}: no test {test}");
        }
    }
}

/// Whether this process runs as root, which reads a file of mode 000.
fn as_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// A path as text.
fn text(path: &Path) -> String {
    path.to_str().expect("a path").to_string()
}

/// `/proc/self/mem` read from its start: the first page is not mapped, so
/// a read fails with EIO, a real one without a device.
const EIO_FILE: &str = "/proc/self/mem";

/// A link at `at` to [`EIO_FILE`].
fn eio_link(at: &Path) {
    std::fs::create_dir_all(at.parent().expect("a parent")).expect("mkdir");
    symlink(EIO_FILE, at).expect("a link");
}

#[test]
fn a_kexec_fact_that_does_not_read_refuses() {
    let eio = read_opt(EIO_FILE).expect_err("EIO");
    assert_eq!(eio.id, "unreadable");
    assert!(eio.text.contains(&io::Error::from_raw_os_error(libc::EIO).to_string()), "{eio}");
    assert_eq!(read(EIO_FILE).expect_err("EIO").id, "unreadable");
    let dir = tempfile::tempdir().expect("a directory");
    let linked = dir.path().join("osrelease");
    eio_link(&linked);
    assert_eq!(read(&text(&linked)).expect_err("EIO").id, "unreadable");
    assert_eq!(read(&text(dir.path())).expect_err("EISDIR").id, "unreadable");
    assert_eq!(read_link(EIO_FILE).expect_err("no link").id, "unreadable");
    let closed = dir.path().join("cmdline");
    std::fs::write(&closed, "quiet\n").expect("write");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if !as_root() {
        assert_eq!(read(&text(&closed)).expect_err("EACCES").id, "unreadable");
        assert_eq!(read_opt(&text(&closed)).expect_err("EACCES").id, "unreadable");
    }
}

/// A fake tool in `dir` that kills itself on every call.
fn killed(dir: &Path, name: &str) -> PathBuf {
    tool(dir, name, "kill -9 $$")
}

/// A fake tool in `dir` that outlives the tool budget, as the tool itself
/// (`exec`), so the kill at the budget ends it and its output.
fn overrun(dir: &Path, name: &str) -> PathBuf {
    let secs = tools::TOOL_BUDGET.as_secs() + 7;
    tool(dir, name, &format!("exec sleep {secs}"))
}

/// The kexec facts of a system where everything else passes.
fn passing() -> Facts {
    Facts {
        load_disabled: "0".into(),
        loaded: "0".into(),
        power_off_units: Some("loaded\nloaded\n".into()),
        watchdogs: Some(Vec::new()),
        ..Facts::default()
    }
}

/// The ids `judge` refuses `facts` with.
fn refused(facts: &Facts) -> Vec<&'static str> {
    checks::judge(facts).into_iter().map(|refusal| refusal.id).collect()
}

#[test]
fn a_systemctl_that_does_not_answer_refuses_the_power_off_units() {
    let dir = tempfile::tempdir().expect("a directory");
    let base = passing();
    assert!(!refused(&base).contains(&"kexec-target"), "{:?}", refused(&base));
    let plain = dir.path().join("plain");
    std::fs::create_dir(&plain).expect("mkdir");
    let not_executable = tool(&plain, "systemctl", "echo loaded; echo loaded");
    std::fs::set_permissions(&not_executable, std::fs::Permissions::from_mode(0o644))
        .expect("chmod");
    for systemctl in [killed(dir.path(), "systemctl"), overrun(dir.path(), "slow"), not_executable]
    {
        let units = checks::power_off_units(Some(&systemctl));
        assert_eq!(units, None, "{}", systemctl.display());
        let facts = Facts { power_off_units: units, ..base.clone() };
        assert!(refused(&facts).contains(&"kexec-target"), "{}", systemctl.display());
    }
}

#[test]
fn watchdogs_that_do_not_read_refuse() {
    let dir = tempfile::tempdir().expect("a directory");
    let class = dir.path().join("watchdog");
    eio_link(&class.join("watchdog0/identity"));
    let file = dir.path().join("file");
    std::fs::write(&file, "").expect("write");
    for class in [class, file] {
        let dogs = checks::watchdogs(&class);
        assert!(dogs.is_err(), "{}: {dogs:?}", class.display());
        let facts = Facts { watchdogs: dogs.ok(), ..passing() };
        assert!(refused(&facts).contains(&"hardware-watchdog"), "{}", class.display());
    }
}

#[test]
fn a_busctl_killed_while_asked_for_the_login_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let busctl = killed(dir.path(), "busctl");
    let cgroup = "0::/user.slice/user-0.slice/session-3.scope\n";
    let login = login_of(cgroup, Some(&busctl));
    assert_eq!(login, None);
    let refusal = checks::judge_unit(cgroup, login.as_ref()).expect("refused");
    assert_eq!(refusal.id, "unit");
}

#[test]
fn a_clock_that_does_not_read_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let plain = dir.path().join("rtc0");
    std::fs::write(&plain, "").expect("write");
    for node in [plain.as_path(), dir.path(), Path::new("/dev/null")] {
        let e = clock::read(node).expect_err("no clock");
        assert_eq!(clock_unread(&e).id, "clock", "{}", node.display());
    }
    assert_eq!(clock_unread(&io::Error::from_raw_os_error(libc::EIO)).id, "clock");
    let eio = formed(0, Duration::ZERO, Err(io::Error::from_raw_os_error(libc::EIO)));
    assert_eq!(eio.expect_err("EIO").id, "clock");
}

#[test]
fn firmware_tables_that_do_not_read_refuse() {
    let eio = tempfile::tempdir().expect("a directory");
    eio_link(&eio.path().join("firmware/dmi/tables/DMI"));
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("firmware/dmi/tables/DMI")).expect("mkdir");
    let missing = tempfile::tempdir().expect("a directory");
    for sys in [eio.path(), dir.path(), missing.path()] {
        let refusal = firmware::check(sys).expect_err("refused");
        assert_eq!(refusal.id, "unreadable", "{}", sys.display());
    }
}

#[test]
fn a_crash_store_that_does_not_take_the_mute_refuses() {
    let full = Path::new("/dev/full");
    let proc = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(proc.path().join("sys/kernel/tainted")).expect("mkdir");
    let sys = tempfile::tempdir().expect("a directory");
    let switch = sys.path().join("module/efi_pstore/parameters/pstore_disable");
    std::fs::create_dir_all(switch.parent().expect("a parent")).expect("mkdir");
    if !rustix::process::geteuid().is_root() {
        // The switch reads N and takes no write from this process, though its
        // mode has a write bit: EACCES. `check` refuses with the same words.
        std::fs::write(&switch, "N\n").expect("write");
        std::fs::set_permissions(&switch, std::fs::Permissions::from_mode(0o464)).expect("chmod");
        let refusal = mute_stores(sys.path(), proc.path()).expect_err("EACCES");
        assert_eq!(refusal.id, "crash-collector");
        let report = crate::readiness::judge_stores(sys.path(), proc.path()).expect_err("EACCES");
        assert_eq!((report.id, &report.text), (refusal.id, &refusal.text));
        let eacces = io::Error::from_raw_os_error(libc::EACCES).to_string();
        assert!(refusal.text.contains(&eacces), "{refusal}");
        std::fs::remove_file(&switch).expect("remove");
    }
    if full.exists() {
        // A device in the switch's place reads without end: refused, not
        // read until memory runs out.
        symlink(full, &switch).expect("a link");
        let refusal = mute_stores(sys.path(), proc.path()).expect_err("too long");
        assert_eq!(refusal.id, "crash-collector");
    }
    // No store, but the taint flags do not read: EISDIR.
    let bare = tempfile::tempdir().expect("a directory");
    let refusal = mute_stores(bare.path(), proc.path()).expect_err("EISDIR");
    assert_eq!(refusal.id, "crash-collector");
}

#[test]
fn a_systemctl_that_does_not_answer_for_the_crash_reporters_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let restrict = dir.path().join("dmesg_restrict");
    std::fs::write(&restrict, "1\n").expect("write");
    let restrict = text(&restrict);
    for systemctl in [killed(dir.path(), "systemctl"), overrun(dir.path(), "slow")] {
        let refusal = reporters(&systemctl, &restrict, true).expect_err("no answer");
        assert_eq!(refusal.id, "crash-reporter", "{}", systemctl.display());
    }
    // abrt runs, and the stop is killed: whether it stopped is unknown.
    let stop_killed = tool(
        dir.path(),
        "abrt",
        "case \"$1\" in\nlist-units) echo abrtd.service loaded active running A;;\n\
         stop) kill -9 $$;;\nesac",
    );
    let refusal = reporters(&stop_killed, &restrict, true).expect_err("the stop died");
    assert_eq!(refusal.id, "crash-reporter");
    // The restriction does not read (EIO): refused before kerneloops is asked.
    let oops = tool(dir.path(), "oops", "echo kerneloops.service loaded active running K");
    let refusal = reporters(&oops, EIO_FILE, true).expect_err("EIO");
    assert_eq!(refusal.id, "unreadable");
}

#[test]
fn a_keyring_refresh_that_fails_refuses() {
    let names = ["crypt-top".to_string()];
    let eio = stack::refresh(&names, |_| Err(io::Error::from_raw_os_error(libc::EIO)));
    assert_eq!(eio.expect_err("EIO").id, "crypt-keyring");
    let dir = tempfile::tempdir().expect("a directory");
    let cryptsetup = killed(dir.path(), "cryptsetup");
    let killed = stack::refresh(&names, |name| {
        let input = std::os::fd::OwnedFd::from(File::open("/dev/null")?);
        let (mut command, terminal) = refresh_command(&cryptsetup, name, input);
        refreshed(&mut command, terminal)
    });
    assert_eq!(killed.expect_err("killed").id, "crypt-keyring");
}

/// A sysfs in a new directory whose disk 8:0 has a directory of its own.
fn sysfs() -> (tempfile::TempDir, Sysfs, nails_fence::sysfs::DevNum) {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join("dev/block/8:0")).expect("mkdir");
    let sys = Sysfs { root: dir.path().to_path_buf() };
    (dir, sys, nails_fence::sysfs::DevNum { major: 8, minor: 0 })
}

#[test]
fn attached_storage_that_does_not_read_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let sys = Sysfs { root: dir.path().to_path_buf() };
    let disk = nails_fence::sysfs::DevNum { major: 8, minor: 0 };
    assert_eq!(attached::check(&sys, disk).expect_err("ENOENT").id, "storage-unreadable");
}

#[test]
fn iommu_units_that_do_not_read_refuse() {
    let file = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(file.path().join("class")).expect("mkdir");
    std::fs::write(file.path().join("class/iommu"), "").expect("write");
    let no_functions = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(no_functions.path().join("class/iommu/dmar0")).expect("mkdir");
    for sys in [file.path(), no_functions.path()] {
        let refusal = iommu::check(sys, sys).expect_err("refused");
        assert_eq!(refusal.id, "iommu-off", "{}", sys.display());
    }
}

#[test]
fn a_volume_s_kernel_is_refused_where_the_iommu_units_do_not_read() {
    let file = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(file.path().join("class")).expect("mkdir");
    std::fs::write(file.path().join("class/iommu"), "").expect("write");
    let none = tempfile::tempdir().expect("a directory");
    let no_functions = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(no_functions.path().join("class/iommu/ivhd0")).expect("mkdir");
    for sys in [file.path(), none.path(), no_functions.path()] {
        let refusal = iommu::check_volume(sys, "7.4.0").expect_err("refused");
        assert_eq!(refusal.id, "kernel-amd-graphics", "{}", sys.display());
    }
}

#[test]
fn pci_functions_that_do_not_read_refuse_the_graphics() {
    let eio = tempfile::tempdir().expect("a directory");
    eio_link(&eio.path().join("bus/pci/devices/0000:00:02.0/vendor"));
    let missing = tempfile::tempdir().expect("a directory");
    for sys in [eio.path(), missing.path()] {
        assert_eq!(gpu::check(sys).expect_err("refused").id, "unreadable", "{}", sys.display());
    }
}

#[test]
fn pci_functions_that_do_not_read_refuse_the_nvidia_list() {
    let eio = tempfile::tempdir().expect("a directory");
    eio_link(&eio.path().join("bus/pci/devices/0000:01:00.0/vendor"));
    let missing = tempfile::tempdir().expect("a directory");
    for sys in [eio.path(), missing.path()] {
        assert_eq!(nvidia(sys).expect_err("refused").id, "unreadable", "{}", sys.display());
    }
}

#[test]
fn a_volume_root_that_does_not_open_refuses_the_marks() {
    let dir = tempfile::tempdir().expect("a directory");
    let gone = dir.path().join("gone");
    let disk = nails_fence::sysfs::DevNum { major: 8, minor: 0 };
    let refusal = crate::pre_entry::target(&gone, disk).expect_err("ENOENT");
    assert_eq!(refusal.id, "unreadable");
}

#[test]
fn a_hook_that_does_not_read_refuses() {
    let init = b"nails-init";
    let dir = tempfile::tempdir().expect("a directory");
    let nails_init = dir.path().join(NAILS_INIT.trim_start_matches('/'));
    std::fs::create_dir_all(&nails_init).expect("mkdir");
    let root = File::open(dir.path()).expect("the root");
    assert_eq!(check_hook(root.as_fd(), init, HOOK).expect_err("EISDIR").id, "kernel-hook");
    std::fs::remove_dir(&nails_init).expect("rmdir");
    std::fs::write(&nails_init, init).expect("write");
    std::fs::set_permissions(&nails_init, std::fs::Permissions::from_mode(0o111)).expect("chmod");
    if !as_root() {
        assert_eq!(check_hook(root.as_fd(), init, HOOK).expect_err("EACCES").id, "kernel-hook");
    }
}

#[test]
fn a_volume_without_the_last_link_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let root = File::open(dir.path()).expect("the root");
    let refused = || crate::installed::check_finished(root.as_fd()).expect_err("refused");
    assert_eq!(refused().id, "init-unfinished", "ENOENT");
    std::fs::write(dir.path().join(crate::init_nixos::LINK), b"program").expect("write");
    assert_eq!(refused().id, "init-unfinished", "EINVAL");
}

#[test]
fn an_installed_program_that_does_not_read_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let root = File::open(dir.path()).expect("the root");
    let running = Path::new(memfd::SELF_EXE);
    let refused = || crate::installed::check_program(root.as_fd(), running).expect_err("refused");
    assert_eq!(refused().id, "kernel-hook", "ENOENT");
    std::fs::create_dir_all(dir.path().join(crate::init_nixos::LINK_TARGET)).expect("mkdir");
    assert_eq!(refused().id, "kernel-hook", "EISDIR");
}

#[test]
fn a_trial_load_the_kernel_refuses_refuses() {
    // The load itself needs the real machine; each error it can end with
    // maps to the refusal.
    for errno in [libc::EIO, libc::ENOMEM, libc::EPERM, libc::ENOEXEC, libc::EBUSY] {
        let refusal = load::refusal(&io::Error::from_raw_os_error(errno));
        assert_eq!(refusal.id, "kexec-load", "{errno}");
    }
}

#[test]
fn a_block_size_that_does_not_read_refuses() {
    let (_dir, sys, disk) = sysfs();
    assert_eq!(close::check_alignment(&sys, disk, 0).expect_err("ENOENT").id, "close-align");
    eio_link(&sys.root.join("dev/block/8:0/queue/logical_block_size"));
    assert_eq!(close::check_alignment(&sys, disk, 0).expect_err("EIO").id, "close-align");
}

/// A key for the entry journal.
fn key() -> journal::Key {
    journal::Key { running: "6.1".into(), entered: "6.12".into(), firmware: "1.0".into() }
}

#[test]
fn an_entry_journal_that_does_not_read_or_write_refuses() {
    // The journal's directory is a file: the write cannot open it.
    let dir = tempfile::tempdir().expect("a directory");
    let parent = Path::new(journal::PATH).parent().expect("a directory");
    let entry = dir.path().join(parent);
    std::fs::create_dir_all(entry.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&entry, "").expect("write");
    let root = File::open(dir.path()).expect("the root");
    assert_eq!(
        journal::write_attempt(root.as_fd(), &key()).expect_err("ENOTDIR").id,
        "journal-write"
    );
    // The journal is a directory: it neither reads nor takes the attempt.
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join(journal::PATH)).expect("mkdir");
    let root = File::open(dir.path()).expect("the root");
    assert!(journal::read(root.as_fd()).is_err());
    assert_eq!(
        journal::write_attempt(root.as_fd(), &key()).expect_err("no file").id,
        "journal-write"
    );
}

#[test]
fn a_logind_that_does_not_answer_refuses_before_the_close() {
    let dir = tempfile::tempdir().expect("a directory");
    let systemctl = tool(dir.path(), "systemctl", "echo running");
    let busctl = killed(dir.path(), "busctl");
    assert_eq!(ready(&busctl, Some(&systemctl)).expect_err("killed").id, "logind-silent");
    // logind lists no blocker, but its flags overrun.
    let script = format!(
        "case \"$*\" in\n*ListInhibitors*) printf '%s\\n' '{{\"type\":\"a(ssssuu)\",\"data\":[[]]}}';;\n\
         *) exec sleep {};;\nesac",
        tools::TOOL_BUDGET.as_secs() + 7
    );
    let slow = tool(dir.path(), "slow", &script);
    assert_eq!(ready(&slow, Some(&systemctl)).expect_err("overrun").id, "logind-silent");
}

#[test]
fn volume_settings_that_do_not_read_refuse() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(dir.path().join(nails_enter::drive::SETTINGS)).expect("mkdir");
    let root = File::open(dir.path()).expect("the root");
    assert_eq!(volume::settings(root.as_fd()).expect_err("EISDIR").id, "settings-unreadable");
}

#[test]
fn a_clock_file_that_does_not_read_refuses() {
    let unread = || Err(Refusal::new("unreadable", "cannot read /etc/adjtime: EIO"));
    assert_eq!(clock_for("/sbin/init", unread).expect_err("EIO").id, "unreadable");
}

#[test]
fn an_update_link_that_does_not_read_refuses() {
    let dir = tempfile::tempdir().expect("a directory");
    let root = File::open(dir.path()).expect("the root");
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(dir.path(), mode(0o600)).expect("chmod");
    let answer = update_waiting(root.as_fd());
    std::fs::set_permissions(dir.path(), mode(0o700)).expect("chmod");
    if !as_root() {
        assert_eq!(answer.expect_err("EACCES").id, "unreadable");
    }
}

/// A full filesystem, on a real kernel: a tmpfs of one page in a user and
/// mount namespace.
mod kernel_tests {
    use super::*;
    use nails_core::test_path;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    #[test]
    fn an_entry_journal_on_a_full_filesystem_refuses() {
        let _ = Rerun::new(test_path!(an_entry_journal_on_a_full_filesystem_refuses))
            .in_user_mount_ns()
            .run(|| {
                let tmpfs = ScratchTmpfs::new("size=4k");
                std::fs::write(tmpfs.path().join("filler"), [0u8; 4096]).expect("fill");
                let root = File::open(tmpfs.path()).expect("the root");
                assert_eq!(journal::room(tmpfs.path()).expect_err("full").id, "volume-full");
                let refusal = journal::write_attempt(root.as_fd(), &key()).expect_err("ENOSPC");
                assert_eq!(refusal.id, "volume-full");
                let enospc = io::Error::from_raw_os_error(libc::ENOSPC).to_string();
                assert!(refusal.text.contains(&enospc), "{refusal}");
            });
    }
}
