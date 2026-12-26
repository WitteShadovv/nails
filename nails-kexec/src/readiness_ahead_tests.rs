// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_core::preflight::CheckResult;
use std::cell::RefCell;

/// [`judge`]'s answer for the report `fill` makes, and what it said.
fn judged(fill: impl FnOnce(&mut Report)) -> (Result<(), Refusal>, String) {
    let mut report = Report::default();
    fill(&mut report);
    let said = RefCell::new(String::new());
    let answer = judge(report, |line| {
        said.borrow_mut().push_str(line);
        said.borrow_mut().push('\n');
    });
    (answer, said.into_inner())
}

/// The kept checks, this system's facts, the computer, the kernel: a refusal
/// of each stops the set up, with `check`'s own line and fix.
#[test]
fn a_refusal_of_every_kind_stops_the_set_up_with_the_lines_of_check() {
    let swap = CheckResult::fail_with("a swap is on", "swapoff -a");
    let (answer, said) = judged(|report| report.kept("swap", &swap));
    assert_eq!(answer.expect_err("a swap").id, "init-not-ready");
    assert!(said.contains("refused  swap: a swap is on\n"), "{said}");
    assert!(said.contains("fix: swapoff -a\n"), "{said}");
    for id in ["log-journal", "systemd-version", "crash-reporter", "iommu-off", "module-missing"] {
        let (answer, said) = judged(|report| report.refused(&Refusal::new(id, "why")));
        assert_eq!(answer.expect_err(id).id, "init-not-ready");
        assert!(said.contains(&format!("refused  {id}: why\n")), "{said}");
        assert!(said.contains(&format!("fix: {}\n", remedy(id).shown())), "{said}");
    }
    let (answer, _) = judged(|report| report.refused(&Refusal::new("a-new-check", "why")));
    assert!(answer.is_err(), "a check nobody sorted stops it");
}

#[test]
fn what_may_be_over_at_the_entry_is_only_a_warning() {
    for id in ENTRY_ONLY {
        let (answer, said) = judged(|report| report.refused(&Refusal::new(id, "why")));
        assert_eq!(answer, Ok(()), "{id}");
        let line = format!("warning  {id}: why (this stops `activate`, not the set up)\n");
        assert!(said.contains(&line), "{said}");
    }
    let (answer, said) = judged(|report| {
        report.ready("clock", "the hardware clock reads");
        report.push(Mark::Skipped, "kernel", "later", None);
    });
    assert_eq!((answer, said.as_str()), (Ok(()), "skipped  kernel: later\n"));
}

/// Every name in [`ENTRY_ONLY`] is one the shared checks give, so a renamed
/// one is found here.
#[test]
fn the_rows_of_the_entry_alone_are_checks_that_exist() {
    let sources = [
        include_str!("checks.rs"),
        include_str!("activate.rs"),
        include_str!("holders.rs"),
        include_str!("pre_entry.rs"),
        include_str!("../../nails-enter/src/attached.rs"),
        include_str!("../../nails-enter/src/clock.rs"),
    ];
    for id in ENTRY_ONLY {
        assert!(sources.iter().any(|text| text.contains(&format!("\"{id}\""))), "{id}");
    }
}

/// The logs hold the unlock only where a logger writes to a disk. The
/// history of the terminal gets the commands in every case.
#[test]
fn the_text_names_the_logs_only_where_one_refused() {
    let text = |id| {
        let (answer, _) = judged(|report| report.refused(&Refusal::new(id, "why")));
        answer.expect_err(id).text
    };
    for id in ["log-journal", "log-syslog", "log-audit", "log-accounting"] {
        assert!(text(id).contains("logs hold the unlock, the mount and this command"), "{id}");
        assert!(text(id).contains("after the restart delete the logs"), "{id}");
    }
    assert!(!text("iommu-off").contains("logs hold"));
    for id in ["log-journal", "iommu-off"] {
        assert!(text(id).contains("unset HISTFILE"), "{id}");
        assert!(text(id).contains("the volume is as it was"), "{id}");
    }
}

/// A system with the kernels `releases`, each with an image and a module
/// index, and the configuration's text of each.
fn system_of(releases: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(dir.path().join("boot")).expect("mkdir");
    for (release, config) in releases {
        let tree = dir.path().join("usr/lib/modules").join(release);
        std::fs::create_dir_all(&tree).expect("mkdir");
        std::fs::write(tree.join("modules.dep"), "").expect("write");
        std::fs::write(tree.join("config"), config).expect("write");
        let mut image = vec![0u8; 0x400];
        image[0x202..0x206].copy_from_slice(b"HdrS");
        image[0x20e..0x210].copy_from_slice(&0x100_u16.to_le_bytes());
        image[0x300..0x300 + release.len()].copy_from_slice(release.as_bytes());
        std::fs::write(dir.path().join(format!("boot/vmlinuz-{release}")), image).expect("write");
    }
    dir
}

const GOOD: &str = "CONFIG_SECURITY_LOCKDOWN_LSM=y\nCONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y\n";

fn newest_of(dir: &tempfile::TempDir) -> Result<Option<String>, Refusal> {
    let view = kernel::open_root(dir.path()).expect("open");
    newest(Some(view)).map(|found| found.map(|(release, _)| release))
}

/// The copy starts the newest kernel it holds, so that one is judged, not the
/// one that runs and not whether any would do.
#[test]
fn the_newest_installed_kernel_is_judged() {
    let both = system_of(&[("6.8.0-31-generic", ""), ("6.8.0-155-generic", GOOD)]);
    assert_eq!(newest_of(&both), Ok(Some("6.8.0-155-generic".into())));
    let init = both.path().join("usr/lib/systemd/systemd");
    std::fs::create_dir_all(init.parent().expect("a parent")).expect("mkdir");
    nails_sys::test_support::write_executable(&init, "", 0o755);
    let copy = kernel::open_root(both.path()).expect("open");
    let (copied, _) = kernel::volume_kernel(copy.as_fd(), None).expect("the copy's kernel");
    assert_eq!(copied.release, "6.8.0-155-generic", "the finished copy picks the same");
    std::fs::remove_file(both.path().join("boot/vmlinuz-6.8.0-155-generic")).expect("remove");
    let refused = newest_of(&both).expect_err("one without an image is none");
    assert!(refused.text.contains("6.8.0-31-generic"), "{}", refused.text);
    let both = system_of(&[("6.8.0-31-generic", GOOD), ("6.8.0-155-generic", "")]);
    let refused = newest_of(&both).expect_err("the newest does not lock down");
    assert_eq!(refused.id, "kernel-lockdown-lsm");
    assert!(refused.text.contains("this system's kernel 6.8.0-155-generic"), "{}", refused.text);
}

#[test]
fn a_kernel_only_the_finished_copy_can_tell_is_left_to_it() {
    assert!(matches!(newest(None), Ok(None)));
    let dir = system_of(&[]);
    std::fs::create_dir_all(dir.path().join("usr/lib")).expect("mkdir");
    std::fs::write(dir.path().join("usr/lib/modules"), "").expect("write");
    assert_eq!(newest_of(&dir), Ok(None), "a tree that does not read");
    let dir = system_of(&[("6.1", GOOD)]);
    std::fs::rename(dir.path().join("boot"), dir.path().join("elsewhere")).expect("rename");
    std::os::unix::fs::symlink("elsewhere", dir.path().join("boot")).expect("symlink");
    assert_eq!(newest_of(&dir), Ok(None), "a boot that does not read");
    let none = system_of(&[]);
    let refused = newest_of(&none).expect_err("no kernel at all");
    assert_eq!(refused.id, "kernel-none");
    assert!(refused.text.starts_with("this system has no kernel"), "{}", refused.text);
}

/// The kernel is found on a separate `/boot` too, as Fedora has one.
mod kernel_tests {
    use super::*;
    use nails_core::test_path;
    use nails_core::test_support::{Rerun, ScratchTmpfs};

    #[test]
    fn the_newest_kernel_is_found_on_a_separate_boot() {
        let test = test_path!(the_newest_kernel_is_found_on_a_separate_boot);
        let _ = Rerun::new(test).in_user_mount_ns().run(|| {
            let root = ScratchTmpfs::new("");
            let boot = root.mkdir("boot");
            let flags = nix::mount::MsFlags::empty();
            nix::mount::mount(Some("tmpfs"), &boot, Some("tmpfs"), flags, None::<&str>)
                .expect("mount a tmpfs");
            std::fs::write(boot.join("vmlinuz-6.1"), "").expect("write");
            std::fs::write(boot.join("config-6.1"), "CONFIG_X=y\n").expect("write");
            let tree = root.mkdir("usr/lib/modules/6.1");
            std::fs::write(tree.join("modules.dep"), "").expect("write");
            let view = || Some(kernel::open_root(root.path()).expect("open"));
            let refused = newest(view()).expect_err("its configuration is read there");
            assert_eq!(refused.id, "kernel-lockdown-lsm");
            std::fs::write(boot.join("config-6.1"), GOOD).expect("write");
            let (release, _) = newest(view()).expect("a kernel").expect("on the mount");
            assert_eq!(release, "6.1");
        });
    }
}

/// No system is on the volume yet, so no fix sends the reader to one there.
#[test]
fn the_fix_of_a_kernel_is_one_for_this_system() {
    for id in [
        "kernel-storage",
        "kernel-pci-stub",
        "kernel-lockdown-lsm",
        "kernel-amd-graphics",
        "kernel-too-old",
    ] {
        assert!(remedy(id).shown().contains("check --kernel"), "{id}");
        assert!(kernel_remedy(id).shown().contains("this system's newest kernel"), "{id}");
    }
    assert!(kernel_remedy("module-missing") == remedy("module-missing"));
}

/// The rows of `check` itself run here, whatever they say of the machine the
/// test runs on: a volume that is none has no crypt stack.
#[test]
fn a_volume_without_a_stack_refuses_after_the_rows_of_this_system() {
    let dir = tempfile::tempdir().expect("a directory");
    let volume = Volume {
        root: dir.path().to_path_buf(),
        dev: nails_fence::sysfs::DevNum { major: 0, minor: 0 },
    };
    let origin = dir.path().join("program");
    let refused = before_init(&origin, &volume, true).expect_err("no volume");
    assert_eq!(refused.id, "init-not-ready");
    assert_eq!(std::fs::read_dir(dir.path()).expect("read").count(), 0, "it wrote something");
}

/// Both set ups run it before they open the volume to write, ask or copy.
#[test]
fn both_set_ups_check_first() {
    let copy = include_str!("clone.rs");
    let at = |text: &str| copy.find(text).unwrap_or_else(|| panic!("{text}"));
    let checked = at("crate::readiness::before_init(origin, &volume, true)?;");
    for later in [
        "crate::volume_files::Top::open(&root)",
        "only_run(&top)?;",
        "check_empty(&root)?;",
        "ahead::header_question(kind",
        "new_password(&shadow, ask)?;",
        "copy(tar, &list,",
    ] {
        assert!(checked < at(later), "{later}");
    }
    let nixos = include_str!("init_nixos.rs");
    let at = |text: &str| nixos.find(text).unwrap_or_else(|| panic!("{text}"));
    assert!(at("(sys.ready)(origin, &volume)?;") < at("    init_on(&volume.root, origin,"));
    assert!(nixos.contains("crate::readiness::before_init(origin, volume, false)"));
    // What the settings must accept is said there too, once nothing refuses.
    let ahead = include_str!("readiness_ahead.rs");
    let at = |text: &str| ahead.find(text).unwrap_or_else(|| panic!("{text}"));
    assert!(at("judge(report, say)?;") < at("accepts.warn(&volume.root, say);"));
}
