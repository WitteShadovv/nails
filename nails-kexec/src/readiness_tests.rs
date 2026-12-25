// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::init_nixos::{TEXTS, WRAPPER};

/// The identifiers a check of the report can refuse with.
const CHECKED: &[&str] = &[
    "root",
    "memory",
    "volume-mount",
    "copy",
    "binary-location",
    "init-missing",
    "init-version",
    "platform",
    "unreadable",
    "kexec-disabled",
    "kexec-loaded",
    "crash-kernel",
    "kexec-limit",
    "load-kexec",
    "kexec-target",
    "systemd-version",
    "watchdog",
    "hardware-watchdog",
    "pid-namespace",
    "unit",
    "clock",
    "firmware-log",
    "crash-collector",
    "crash-reporter",
    "crypt-keyring",
    "crypt-cipher",
    "crypt-feature",
    "crypt-iv",
    "stack-disk",
    "stack-not-crypt",
    "stack-unreadable",
    "drive",
    "drive-log",
    "management-log",
    "log-accounting",
    "core-dump",
    "terminal-recorded",
    "settings-line",
    "settings-unreadable",
    "nvme-other",
    "storage-attached",
    "storage-unreadable",
    "disk-tunnel",
    "iommu-off",
    "display-no-reset",
    "display-nvidia-only",
    "kernel-lockdown",
    "kernel-release",
    "kernel-none",
    "kernel-header",
    "kernel-modules",
    "kernel-init",
    "kernel-unreadable",
    "kernel-amd-graphics",
    "init-evaluate",
    "init-jobs",
    "init-option",
    "init-unfinished",
    "kernel-hook",
    "kernel-storage",
    "disk-driver",
    "module-missing",
    "module-name",
    "module-unreadable",
    "mount-elsewhere",
    "vmd",
    "kexec-load",
    "kexec-unload",
    "close-align",
    "journal-write",
    "volume-full",
    "tools",
    "shutdown-blockers",
    "shutdown-under-way",
    "fapolicyd",
    "kernel-lockdown-lsm",
    "signals",
    "cancelled",
    "log-audit",
    "log-journal",
    "log-syslog",
    "secret-store",
    "smartd-log",
    "watch-mark",
];

#[test]
fn every_refusal_the_report_can_give_has_a_remedy_of_its_own() {
    let fallback = remedy("no-such-check");
    for id in CHECKED {
        assert!(remedy(id) != fallback, "{id} has no remedy");
        assert!(!remedy(id).shown().is_empty(), "{id}");
    }
}

#[test]
fn a_volumes_system_that_another_version_built_is_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    let warns = || {
        let mut report = Report::default();
        version(&mut report, dir.path());
        report.0.iter().any(|line| line.mark == Mark::Warning && line.id == "module")
    };
    assert!(!warns(), "no system that `init` built");
    let wrapper = dir.path().join(WRAPPER);
    std::fs::create_dir_all(&wrapper).unwrap();
    for (name, text) in TEXTS {
        assert!(warns(), "without {name}");
        std::fs::write(wrapper.join(name), text).unwrap();
    }
    assert!(!warns(), "this version built it");
    std::fs::write(wrapper.join("module.nix"), "another").unwrap();
    assert!(warns(), "another version's module");
}

#[test]
fn a_drive_that_cannot_be_asked_is_not_told_to_accept_an_event_log() {
    assert!(!remedy("drive").shown().contains("event log"), "{}", remedy("drive").shown());
    assert!(remedy("drive").shown().contains("did not answer"), "{}", remedy("drive").shown());
    assert!(remedy("drive-log").shown().contains("event log"), "{}", remedy("drive-log").shown());
}

/// An editor on the decoy keeps the names of the files it opened, so a fix
/// that changes a file of the volume's configuration says where to do it.
#[test]
fn a_fix_in_the_configuration_says_where_to_change_it() {
    for id in ["platform", "settings-line", "init-evaluate", "init-jobs", "init-option"] {
        let fix = remedy(id).shown();
        assert!(fix.contains("on another computer"), "{id}: {fix}");
        assert!(fix.contains("no editor on this one"), "{id}: {fix}");
        assert!(fix_line(id) == Some(remedy(id)), "{id}");
    }
    // These stop the entry, so there is no session to change them in.
    for id in ["platform", "settings-line"] {
        assert!(!remedy(id).shown().contains("in a session"), "{id}");
    }
}

#[test]
fn a_refusal_carries_its_id_text_and_remedy() {
    let mut report = Report::default();
    report.refused(&Refusal::new("crash-kernel", "a crash kernel is loaded"));
    let line = &report.0[0];
    assert_eq!(line.mark, Mark::Refused);
    assert_eq!(line.id, "crash-kernel");
    assert_eq!(line.text, "a crash kernel is loaded");
    assert!(line.remedy == Some(Fix::Own(remedy("crash-kernel"))));
    let shown = report.render(None);
    assert!(shown.contains("refused  crash-kernel: a crash kernel is loaded\n"), "{shown}");
    assert!(shown.contains(&format!("fix: {}\n", remedy("crash-kernel").shown())), "{shown}");
    assert!(
        shown.ends_with(
            "Not ready: 1 refused, 0 not checked. Fix what is refused, then check again.\n"
        ),
        "{shown}"
    );
}

#[test]
fn only_ready_and_warning_lines_are_ready_and_a_skip_is_not() {
    let mut report = Report::default();
    assert!(report.is_ready(), "an empty report has nothing against it");
    report.ready("clock", "the hardware clock reads");
    report.warn("crash-reporter", "abrt runs");
    assert!(report.is_ready());
    assert!(report.render(None).ends_with(
        "Ready: every check passed; `activate` may still refuse on what changes before it runs.\n"
    ));
    assert!(report.render(Some("6.18.2")).ends_with(
        "Ready: every check passed; `activate --kernel 6.18.2` may still refuse on what changes before it runs.\n"
    ));
    let mut skipped = Report::default();
    skipped.ready("clock", "reads");
    skipped.skipped("the checks after it", "stack-disk");
    assert!(!skipped.is_ready(), "a check not made fails closed");
    assert_eq!(skipped.0[1].text, "not checked, since stack-disk refused");
    assert!(skipped.render(None).contains("Not ready: 0 refused, 1 not checked."));
    let mut refused = Report::default();
    refused.refused(&Refusal::new("clock", "no"));
    assert!(!refused.is_ready());
}

#[test]
fn a_refusal_of_activate_has_the_reports_fix_under_it() {
    assert!(fix_line("iommu-off") == Some(remedy("iommu-off")));
    // The operator's own answer, a step after the close, what was printed
    // with its fixes, and an identifier with no remedy of its own.
    for id in ["not-confirmed", "cancelled", "end", "cancel", "kept-check", "no-such-check"] {
        assert!(fix_line(id).is_none(), "{id}");
    }
}

#[test]
fn a_step_is_ready_with_its_text_or_the_refusal() {
    let mut report = Report::default();
    assert_eq!(report.step("clock", "reads", Ok::<_, Refusal>(7)), Some(7));
    assert_eq!(report.step::<u8>("clock", "reads", Err(Refusal::new("clock", "busy"))), None);
    let marks: Vec<_> = report.0.iter().map(|l| (l.mark, l.text.as_str())).collect();
    assert_eq!(marks, [(Mark::Ready, "reads"), (Mark::Refused, "busy")]);
}

/// A sysfs that holds nothing: each check that cannot read refuses on its
/// own, and all are in one report.
#[test]
fn a_refusal_of_the_hardware_hides_no_other() {
    let empty = tempfile::tempdir().expect("a directory");
    let sys = Sysfs { root: empty.path().to_path_buf() };
    let root = File::open(empty.path()).expect("open the volume");
    let mut report = Report::default();
    let disk = nails_fence::sysfs::DevNum { major: 8, minor: 0 };
    computer_checks(&mut report, &sys, (disk, 1), &root, empty.path());
    assert_eq!(report.0.len(), 4, "{report:?}");
    let refused = report.0.iter().filter(|line| line.mark == Mark::Refused).count();
    assert!(refused >= 3, "{report:?}");
    assert!(!report.is_ready());
}

/// A remedy that does the opposite, or gives up a computer that can be used,
/// is worse than none.
#[test]
fn the_remedies_name_the_step_that_helps() {
    assert!(remedy("kexec-target").shown().contains("unmask"));
    assert!(remedy("vmd").shown().contains("firmware"));
    assert!(remedy("display-nvidia-only").shown().contains("hybrid"));
    assert!(remedy("kernel-none").shown().contains("`init --clone`"));
    assert!(remedy("visible-header").shown().starts_with("`init --clone` asks about this"));
    assert!(remedy("kernel-hook").shown().contains("Do not empty the volume"));
    assert!(remedy("init-unfinished").shown().contains("do not empty the volume"));
    for id in ["drive-log", "settings-line", "visible-header"] {
        assert!(
            remedy(id).shown().contains(nails_enter::drive::SETTINGS),
            "{id}: {}",
            remedy(id).shown()
        );
    }
}

#[test]
fn a_kept_check_keeps_its_name_and_remediation() {
    let mut report = Report::default();
    report.kept("locate-db", &CheckResult::fail_with("a database", "turn it off"));
    report.kept("history", &CheckResult::Warn("a history".into()));
    report.kept("layer", &CheckResult::skipped("no layer"));
    report.kept("shell", &CheckResult::Pass("fine".into()));
    report.kept("other", &CheckResult::fail("bad"));
    let lines: Vec<_> =
        report.0.iter().map(|l| (l.mark, l.id.as_str(), l.remedy.clone())).collect();
    let kept = Fix::Kept("turn it off".into());
    let wanted = [
        (Mark::Refused, "locate-db", Some(kept)),
        (Mark::Warning, "history", None),
        (Mark::Warning, "layer", None),
        (Mark::Ready, "shell", None),
        (Mark::Refused, "other", Some(Fix::Own(remedy("other")))),
    ];
    assert!(lines == wanted, "{lines:?}");
    assert!(report.render(None).contains("fix: turn it off\n"));
}

#[test]
fn the_crash_stores_are_judged_as_the_mute_leaves_them() {
    let store = |backend: Option<&str>, efi: Option<&str>| crash_store::Facts {
        kmsg_bytes: backend.map(|_| "10240".into()),
        backend: backend.map(String::from),
        console_size: Some("4096".into()),
        efi_disable: efi.map(String::from),
        efi_fixed: false,
        erst_open: false,
        ipmi_panic_op: None,
        mtdoops_dev: None,
        hyperv: false,
    };
    let muted = as_muted(store(Some("efi_pstore"), Some("N")), "0\n".into());
    assert_eq!(muted.store.kmsg_bytes.as_deref(), Some("0"));
    assert_eq!(muted.store.efi_disable.as_deref(), Some("Y"));
    assert_eq!(muted.tainted, "0\n");
    assert_eq!(crashlog::judge(&muted), Ok(None));
    // A switch the kernel lets nobody set stays as it is.
    let kept = crash_store::Facts { efi_fixed: true, ..store(Some("efi_pstore"), Some("N")) };
    let kept = as_muted(kept, "0\n".into());
    assert_eq!(kept.store.efi_disable.as_deref(), Some("N"));
    assert_eq!(crashlog::judge(&kept), Ok(None));
    let none = as_muted(store(None, None), "0".into());
    assert_eq!((none.store.kmsg_bytes, none.store.efi_disable), (None, None));
    let ramoops = as_muted(store(Some("ramoops"), None), "0".into());
    assert_eq!(crashlog::judge(&ramoops).map_err(|r| r.id), Err("crash-collector"));
    let oops = as_muted(store(None, None), "128".into());
    assert_eq!(crashlog::judge(&oops).map_err(|r| r.id), Err("crash-collector"));
}

#[test]
fn the_trial_load_runs_only_on_a_clean_report() {
    let mut clean = Report::default();
    clean.ready("clock", "reads");
    clean.warn("crash-reporter", "abrt runs");
    let mut loads = 0;
    trial(&mut clean, || {
        loads += 1;
        Ok(())
    })
    .expect("loaded");
    assert_eq!(loads, 1);
    assert_eq!(clean.0.last().map(|l| (l.mark, l.id.as_str())), Some((Mark::Ready, "kexec-load")));
    for id in ["kexec-loaded", "kexec-limit"] {
        let mut refused = Report::default();
        refused.refused(&Refusal::new(id, "no"));
        trial(&mut refused, || panic!("{id}: no trial load after a refusal")).expect("skipped");
        let last = refused.0.last().map(|l| (l.mark, l.id.as_str()));
        assert_eq!(last, Some((Mark::Skipped, "kexec-load")));
    }
    let mut skipped = Report::default();
    skipped.skipped("stack", "init-missing");
    trial(&mut skipped, || panic!("no trial load after a skip")).expect("skipped");
    let mut failing = Report::default();
    let refused = trial(&mut failing, || Err(Refusal::new("kexec-load", "refused")));
    assert_eq!(refused.map_err(|r| r.id), Err("kexec-load"));
}

/// Tests that mount a tmpfs in a user and mount namespace.
mod kernel_tests {
    use super::*;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    /// The names and contents of the files at the top of `dir`.
    fn files(dir: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
        let mut all: Vec<_> = std::fs::read_dir(dir)
            .expect("list the volume")
            .map(|entry| {
                let entry = entry.expect("an entry");
                let bytes = std::fs::read(entry.path()).unwrap_or_default();
                (entry.file_name(), bytes)
            })
            .collect();
        all.sort();
        all
    }

    #[test]
    fn the_journal_check_writes_nothing_and_refuses_a_volume_mounted_read_only() {
        let _ = Rerun::new(nails_core::test_path!(
            the_journal_check_writes_nothing_and_refuses_a_volume_mounted_read_only
        ))
        .in_user_mount_ns()
        .run(|| {
            let volume = ScratchTmpfs::new("");
            // Writable: the journal reads, the write is judged possible, and
            // the check leaves the volume as it found it.
            let before = files(volume.path());
            let root = File::open(volume.path()).expect("open the volume");
            let mut report = Report::default();
            journal_checks(&mut report, &root, "6.18.2").expect("the journal reads");
            journal_room(&mut report, volume.path());
            assert!(
                report.0.iter().any(|l| l.id == "journal-write" && l.mark == Mark::Ready),
                "{report:?}"
            );
            assert_eq!(files(volume.path()), before, "the check wrote to the volume");
            drop(root);
            nix::mount::mount(
                None::<&str>,
                volume.path(),
                None::<&str>,
                nix::mount::MsFlags::MS_REMOUNT | nix::mount::MsFlags::MS_RDONLY,
                None::<&str>,
            )
            .expect("remount the volume read-only");
            // Read-only: refused, as `activate` would refuse at its attempt.
            let mut report = Report::default();
            journal_room(&mut report, volume.path());
            let [line] = report.0.as_slice() else { panic!("{report:?}") };
            assert_eq!((line.id.as_str(), line.mark), ("journal-write", Mark::Refused));
            assert!(line.text.contains("read-only"), "{line:?}");
            assert_eq!(files(volume.path()), before);
        });
    }
}

#[test]
fn the_settings_line_is_ready_only_with_nothing_left_to_accept() {
    let mut report = Report::default();
    assert!(report.accepts(&Accepts::default(), Path::new("/mnt/data")));
    assert!(report.is_ready());
    let refused = vec![Refusal::new("drive-log", "a drive keeps a log")];
    let accepts = Accepts { refused, lines: vec!["accept-drive-log x".into()] };
    assert!(!report.accepts(&accepts, Path::new("/mnt/data")));
    assert!(!report.is_ready());
}

/// A text of the terminal's leaves only through a printer, so not here.
#[test]
fn a_fix_does_not_show_its_words_when_debugged() {
    assert_eq!(format!("{:?}", Fix::Own(remedy("clock"))), "Fix");
}

#[test]
fn what_another_kernel_settles_names_the_option_of_both_commands() {
    for id in ["kernel-storage", "kernel-amd-graphics", "kernel-lockdown-lsm", "kernel-pci-stub"] {
        let fix = remedy(id).shown();
        for command in ["`check --kernel <release>`", "`activate --kernel <release>`"] {
            assert!(fix.contains(command), "{id}: {fix}");
        }
    }
}
