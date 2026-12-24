// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::RealFilesystem;
use crate::filesystem::{MockFilesystem, PathKind};

/// An invocation id as systemd writes it: 32 hex digits.
const INVOCATION_ID: &str = "8028a17235414b4e80c950b24a7487d7";

/// Mark a systemd unit active by creating its runtime invocation marker, as
/// systemd does: a link to the invocation id.
fn set_unit_active(fs: &MockFilesystem, unit: &str) {
    let marker = format!("/{}/invocation:{unit}", loggers::INVOCATION_DIR);
    fs.create_symlink(Path::new(INVOCATION_ID), Path::new(&marker))
        .unwrap();
}

/// Mark a systemd unit active under the scratch `root` the way systemd marks
/// it: a link to the bare invocation id, which names no file, so the link
/// dangles.
fn mark_active(root: &Path, unit: &str) {
    let dir = root.join(loggers::INVOCATION_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    let marker = dir.join(format!("invocation:{unit}"));
    std::os::unix::fs::symlink(INVOCATION_ID, &marker).unwrap();
    assert!(!marker.exists(), "the marker dangles, as systemd's does");
}

/// A mountinfo with a single `/` entry of the given fstype and options.
fn root_mountinfo(fstype: &str, opts: &str) -> String {
    format!("36 35 0:32 / / {opts} shared:1 - {fstype} /dev/sda1 rw\n")
}

#[test]
fn clean_decoy_on_a_disk_root_passes() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_pass(), "clean decoy must pass: {result:?}");
}

#[test]
fn a_sudo_log_file_warns() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_add_file(
        "/etc/sudoers",
        "Defaults env_reset\nDefaults logfile=/var/log/sudo.log\n",
    );

    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_warn(), "a sudo log file must warn: {result:?}");
    assert!(result.message().contains("/var/log/sudo.log"), "{result:?}");
}

#[test]
fn persistent_journal_fails_closed() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=persistent\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_fail(), "persistent journal must fail: {result:?}");
    assert!(result.remediation().is_some());
    // It names the override that accepts it for one run.
    assert_eq!(
        result.allowable(),
        Some(nails_api::Allowable::PersistentDecoy)
    );
}

#[test]
fn journald_auto_without_dir_passes() {
    let fs = MockFilesystem::new();
    fs.mock_add_file("/etc/systemd/journald.conf", "[Journal]\nStorage=auto\n");
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));

    let check = DecoyPersistenceCheck::new(false, true);
    assert!(check.run(&fs).unwrap().is_pass());
}

#[test]
fn journald_auto_with_disk_dir_fails() {
    let fs = MockFilesystem::new();
    fs.mock_add_file("/etc/systemd/journald.conf", "[Journal]\nStorage=auto\n");
    fs.mock_set_path_type("/var/log/journal", PathKind::Dir);
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));

    let check = DecoyPersistenceCheck::new(false, true);
    assert!(check.run(&fs).unwrap().is_fail());
}

#[test]
fn journald_auto_with_tmpfs_dir_passes() {
    let fs = MockFilesystem::new();
    fs.mock_add_file("/etc/systemd/journald.conf", "[Journal]\nStorage=auto\n");
    fs.mock_set_path_type("/var/log/journal", PathKind::Dir);
    fs.mock_set_filesystem_type(Path::new("/var/log/journal"), "tmpfs");
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));

    let check = DecoyPersistenceCheck::new(false, true);
    assert!(check.run(&fs).unwrap().is_pass());
}

#[test]
fn active_rsyslog_fails_closed() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&fs, "rsyslog.service");

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_fail(), "active rsyslog must fail: {result:?}");
    assert!(result.message().contains("rsyslog"));
    let fix = result.remediation().unwrap();
    assert!(fix.contains("elete what those kept"), "{fix}");
}

#[test]
fn a_syslog_service_named_syslog_fails_closed() {
    // NixOS's services.rsyslogd runs the daemon as syslog.service.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&fs, "syslog.service");

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(
        result.is_fail(),
        "an active syslog.service must fail: {result:?}"
    );
    assert!(result.message().contains("syslog.service"));
}

#[test]
fn active_syslog_ng_fails_closed() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&fs, "syslog-ng.service");

    let check = DecoyPersistenceCheck::new(false, true);
    assert!(check.run(&fs).unwrap().is_fail());
}

#[test]
fn active_auditd_fails_closed() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&fs, "auditd.service");

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_fail());
    assert!(result.message().contains("auditd"));
    let fix = result.remediation().unwrap();
    assert!(fix.contains("elete what those kept"), "{fix}");
}

/// Fedora 44's `auditd.service` as its audit package ships it: it refuses a
/// manual stop, which the Fedora 44 probe recorded too.
const AUDITD_UNIT: &str = "[Unit]\nDescription=Security Audit Logging Service\n\
                           DefaultDependencies=no\nRefuseManualStop=yes\n\n[Service]\n\
                           Type=forking\nPIDFile=/run/audit/auditd.pid\n\
                           ExecStart=/usr/bin/auditd\nRestart=on-failure\n\n[Install]\n\
                           WantedBy=multi-user.target\n";

#[test]
fn the_auditd_fix_stops_the_daemon_without_systemctl_stop_or_a_reboot() {
    // auditd.service refuses `systemctl stop` on Fedora and Arch, so a plain
    // stop and `disable --now` leave it running there: the fix disables and
    // masks the unit and has the daemon stop itself.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&fs, "auditd.service");
    for (nixos, fix) in [
        (
            false,
            "Turn auditd off for good, without a reboot (systemctl disable auditd.service and \
             systemctl mask auditd.service, then auditctl --signal stop, which has the daemon \
             stop itself: on Fedora and Arch its unit refuses a plain systemctl stop)",
        ),
        (
            true,
            "Turn auditd off for good (set security.auditd.enable = false in the decoy \
             configuration, stop the running daemon with auditctl --signal stop, then run \
             nixos-rebuild switch)",
        ),
    ] {
        let result = DecoyPersistenceCheck::new(false, nixos).run(&fs).unwrap();
        assert!(result.is_fail(), "{result:?}");
        let remediation = result.remediation().unwrap();
        assert!(remediation.starts_with(fix), "{remediation}");
        assert!(!remediation.contains("syslog daemon"), "{remediation}");
        assert!(
            !remediation.contains("disable --now auditd"),
            "{remediation}"
        );
    }
}

#[test]
fn an_enabled_auditd_that_does_not_run_is_refused_until_it_is_masked() {
    // `auditctl --signal stop` alone stops the daemon and leaves its unit
    // enabled: the decoy starts it again after the way back.
    let tmp = amnesic_tree();
    let root = tmp.path();
    write(root, "usr/lib/systemd/system/auditd.service", AUDITD_UNIT);
    let check = DecoyPersistenceCheck::new(false, false).with_root(root);
    assert!(!check.run(&RealFilesystem).unwrap().is_fail());

    link(
        root,
        "etc/systemd/system/multi-user.target.wants/auditd.service",
        "/usr/lib/systemd/system/auditd.service",
    );
    let result = check.run(&RealFilesystem).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(
        result.message().contains(
            "auditd is enabled, though it does not run now: the service manager starts it again \
             at the decoy's next boot, and it writes audit records to the decoy \
             disk from then on"
        ),
        "{result:?}"
    );
    assert!(
        result
            .remediation()
            .unwrap()
            .contains("then auditctl --signal stop"),
        "{result:?}"
    );
    // The window's launcher and status count only a running auditd.
    assert!(DecoyPersistenceCheck::log_blockers(&RealFilesystem, root).is_empty());
    // A running one is named once, as running.
    mark_active(root, "auditd.service");
    let result = check.run(&RealFilesystem).unwrap();
    assert_eq!(result.message().matches("auditd").count(), 1, "{result:?}");
    assert!(
        result
            .message()
            .contains("auditd is active and writes audit records to the decoy disk"),
        "{result:?}"
    );
    std::fs::remove_file(root.join("run/systemd/units/invocation:auditd.service")).unwrap();

    // The mask outranks the link that `systemctl mask` leaves.
    link(root, "etc/systemd/system/auditd.service", "/dev/null");
    assert!(!check.run(&RealFilesystem).unwrap().is_fail());
}

/// The `[Unit]` section of Fedora 44's `auditd.service` (audit-4.1.4-1.fc44),
/// comments left out, which Debian 13's and Ubuntu 24.04's share but for
/// `RefuseManualStop=`.
const AUDITD_UNIT_F44: &str = "[Unit]\nDescription=Security Audit Logging Service\n\
                               ConditionKernelCommandLine=!audit=0\n\
                               ConditionKernelCommandLine=!audit=off\n\
                               DefaultDependencies=no\nWants=audit-rules.service\n\
                               Conflicts=shutdown.target\nRefuseManualStop=yes\n\n\
                               [Service]\nType=forking\nExecStart=/usr/bin/auditd\n\n\
                               [Install]\nWantedBy=multi-user.target\n";

#[test]
fn an_enabled_auditd_counts_only_where_the_service_manager_can_start_it() {
    let tmp = amnesic_tree();
    let root = tmp.path();
    write(
        root,
        "usr/lib/systemd/system/auditd.service",
        AUDITD_UNIT_F44,
    );
    link(
        root,
        "etc/systemd/system/multi-user.target.wants/auditd.service",
        "/usr/lib/systemd/system/auditd.service",
    );
    let check = DecoyPersistenceCheck::new(false, false).with_root(root);
    let refused = |cmdline: &str| {
        write(root, "proc/cmdline", cmdline);
        check.run(&RealFilesystem).unwrap()
    };
    let enabled = "auditd is enabled, though it does not run now: the service manager starts it \
                   again at the decoy's next boot";
    let result = refused("BOOT_IMAGE=/vmlinuz-6.19.10-300.fc44.x86_64 root=UUID=x ro rhgb quiet\n");
    assert!(result.message().contains(enabled), "{result:?}");
    // A soft-reboot keeps the kernel's command line, where audit=0 or
    // audit=off keeps auditd.service from starting.
    for cmdline in ["root=UUID=x ro audit=0\n", "audit=off quiet\n"] {
        assert!(!refused(cmdline).is_fail(), "{cmdline}");
    }
    assert!(refused("root=UUID=x audit=1\n").is_fail());
    // What NAILS does not split as systemd does, or cannot read, counts.
    let result = refused("root=UUID=x \"audit=0\"\n");
    assert!(
        result.message().contains(
            "auditd is enabled, though it does not run now, and NAILS cannot tell whether the \
             service manager starts it again at the decoy's next boot (NAILS \
             does not split /proc/cmdline with a quote or a backslash as systemd does)"
        ),
        "{result:?}"
    );
    std::fs::remove_file(root.join("proc/cmdline")).unwrap();
    let result = check.run(&RealFilesystem).unwrap();
    assert!(
        result
            .message()
            .contains("(NAILS cannot read /proc/cmdline"),
        "{result:?}"
    );
    // A drop-in that empties the conditions drops them.
    write(
        root,
        "etc/systemd/system/auditd.service.d/50-always.conf",
        "[Unit]\nConditionKernelCommandLine=\n",
    );
    assert!(refused("audit=0\n").message().contains(enabled));
    std::fs::remove_file(root.join("etc/systemd/system/auditd.service.d/50-always.conf")).unwrap();

    // The override says what it lets happen: no record before the overlays
    // are mounted, but auditd's start after the way back.
    write(root, "proc/cmdline", "root=UUID=x ro\n");
    let allowed = DecoyPersistenceCheck::new(true, false)
        .with_root(root)
        .run(&RealFilesystem)
        .unwrap();
    assert!(allowed.is_warn(), "{allowed:?}");
    assert!(
        allowed.message().contains(
            "At the decoy's next boot, auditd starts with it and writes audit \
             records to /var/log/audit on the decoy disk."
        ),
        "{allowed:?}"
    );
    assert!(
        !allowed
            .message()
            .contains("before the overlays are mounted"),
        "{allowed:?}"
    );

    // `systemctl mask --runtime` masks it in /run, which the way back keeps.
    link(root, "run/systemd/system/auditd.service", "/dev/null");
    assert!(!check.run(&RealFilesystem).unwrap().is_fail());
    std::fs::remove_file(root.join("run/systemd/system/auditd.service")).unwrap();
    // A link left behind by a removed package starts nothing.
    std::fs::remove_file(root.join("usr/lib/systemd/system/auditd.service")).unwrap();
    assert!(!check.run(&RealFilesystem).unwrap().is_fail());
}

#[test]
fn override_turns_blocker_into_warning() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=persistent\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));

    let check = DecoyPersistenceCheck::new(true, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_warn(), "override must warn, not fail: {result:?}");
    assert_eq!(result.allowable(), None);
}

#[test]
fn a_disk_root_alone_does_not_warn() {
    // decoy-root accepts only a root on a block device, so a disk root is the
    // only kind a supported decoy has: its type is no finding.
    for fstype in ["ext4", "xfs", "btrfs", "f2fs"] {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            "/etc/systemd/journald.conf",
            "[Journal]\nStorage=volatile\n",
        );
        fs.mock_add_file(MOUNTINFO, &root_mountinfo(fstype, "rw,relatime"));

        let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
        assert!(result.is_pass(), "{fstype}: {result:?}");
    }
}

#[test]
fn strictatime_root_warns() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,strictatime"));

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_warn());
    assert!(result.message().contains("atime"));
}

#[test]
fn core_pattern_disk_path_warns() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_add_file(CORE_PATTERN, "/var/crash/core.%e.%p\n");

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_warn());
    assert!(result.message().contains("core_pattern"));
}

/// A clean decoy on a disk root whose kernel pipes core dumps to
/// systemd-coredump, with `coredump.conf` set to `text` (none when empty).
fn coredump_decoy(text: &str) -> MockFilesystem {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_add_file(
        CORE_PATTERN,
        "|/run/current-system/sw/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d\n",
    );
    if !text.is_empty() {
        fs.mock_add_file("/etc/systemd/coredump.conf", text);
    }
    fs
}

#[test]
fn coredump_with_storage_none_and_no_processing_passes() {
    let fs = coredump_decoy("[Coredump]\nStorage=none\nProcessSizeMax=0\n");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_pass(), "{result:?}");
}

#[test]
fn coredump_with_storage_none_alone_still_warns_and_names_process_size_max() {
    let fs = coredump_decoy("[Coredump]\nStorage=none\n");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_warn(), "{result:?}");
    let message = result.message();
    assert_eq!(message.matches("systemd-coredump").count(), 1, "{message}");
    assert!(message.contains("ProcessSizeMax"), "{message}");
    assert!(message.contains("/var/lib/systemd/coredump"), "{message}");
}

#[test]
fn coredump_external_warns_once() {
    let fs = coredump_decoy("[Coredump]\nStorage=external\n");
    let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
    assert!(result.is_warn(), "{result:?}");
    let message = result.message();
    assert_eq!(message.matches("systemd-coredump").count(), 1, "{message}");
    assert!(message.contains("Storage=external"), "{message}");
    assert!(
        message.contains("/etc/systemd/coredump.conf.d/"),
        "outside NixOS the fix is a drop-in: {message}"
    );
}

#[test]
fn coredump_without_any_configuration_takes_the_defaults_and_warns() {
    // The pipe shows systemd-coredump is installed; with no coredump.conf at
    // all it keeps every core (Storage=external by default).
    let fs = coredump_decoy("");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_warn(), "{result:?}");
    assert!(
        result
            .message()
            .contains("systemd.coredump.settings.Coredump"),
        "on NixOS the fix is the option: {result:?}"
    );
}

#[test]
fn coredump_settings_count_only_while_the_kernel_pipes_to_it() {
    // A coredump.conf left behind while the kernel pipes elsewhere, or the
    // pattern is the plain `core`, raises nothing about systemd-coredump.
    // Another handler warns of its own.
    let fs = coredump_decoy("[Coredump]\nStorage=external\n");
    fs.mock_add_file(CORE_PATTERN, "core\n");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_pass(), "{result:?}");
    fs.mock_add_file(CORE_PATTERN, "|/usr/local/bin/crash-mailer %p\n");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_warn(), "{result:?}");
    let message = result.message();
    assert!(!message.contains("Storage=external"), "{message}");
    assert!(
        message.contains(
            "kernel.core_pattern hands core dumps to a handler other than systemd-coredump \
             (|/usr/local/bin/crash-mailer %p), which NAILS does not judge"
        ),
        "{message}"
    );
}

#[test]
fn a_pipe_to_a_program_that_only_discards_core_dumps_passes() {
    // Kicksecure's security-misc sets kernel.core_pattern=|/bin/false in
    // /usr/lib/sysctl.d/990-security-misc.conf: the program exits without
    // reading, and the kernel drops the dump.
    for pattern in [
        "|/bin/false",
        "|/usr/bin/false",
        "|/bin/true",
        "|/usr/bin/true %p",
        "| /bin/false",
    ] {
        let fs = coredump_decoy("[Coredump]\nStorage=external\n");
        fs.mock_add_file(CORE_PATTERN, &format!("{pattern}\n"));
        fs.mock_add_file(
            "/usr/lib/sysctl.d/990-security-misc.conf",
            &format!("kernel.core_pattern={pattern}\nfs.suid_dumpable=0\n"),
        );
        let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
        assert!(result.is_pass(), "{pattern}: {result:?}");
    }
    // Only those programs: one of another name is judged as a handler.
    let fs = coredump_decoy("");
    fs.mock_add_file(CORE_PATTERN, "|/usr/local/bin/false\n");
    assert!(
        DecoyPersistenceCheck::new(false, false)
            .run(&fs)
            .unwrap()
            .is_warn()
    );
}

#[test]
fn a_core_pattern_to_another_handler_warns_and_names_the_way_back_to_core() {
    // Ubuntu 24.04's and 26.04's apport, which their cloud images run, ABRT's
    // old hook and another program's socket: none is systemd-coredump.
    for pattern in [
        "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E",
        "|/usr/libexec/abrt-hook-ccpp %s %c %p %u %g %t %e %P %I %h",
        "@/run/apport/apport.socket",
    ] {
        let fs = coredump_decoy("");
        fs.mock_add_file(CORE_PATTERN, &format!("{pattern}\n"));
        let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
        assert!(result.is_warn(), "{pattern}: {result:?}");
        let message = result.message();
        assert!(message.contains(&format!("({pattern})")), "{message}");
        assert!(
            message.contains(
                "or discard them with kernel.core_pattern=|/bin/false (for Ubuntu's apport, first \
                 systemctl disable --now apport.service, which sets the pattern back to core)"
            ),
            "{message}"
        );
        assert!(!message.contains("/var/lib/systemd/coredump"), "{message}");
    }
}

fn write(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

#[test]
fn coredump_drop_ins_override_the_main_file() {
    use super::coredump::CoredumpSettings;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    assert!(
        !CoredumpSettings::read(&RealFilesystem, root).keeps_cores_off_disk(),
        "the defaults keep cores"
    );
    write(
        root,
        "usr/lib/systemd/coredump.conf",
        "[Coredump]\n#Storage=external\n#ProcessSizeMax=32G\n",
    );
    write(
        root,
        "etc/systemd/coredump.conf.d/50-discard.conf",
        "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
    );
    assert!(CoredumpSettings::read(&RealFilesystem, root).keeps_cores_off_disk());
    // A later drop-in that turns processing back on wins again.
    write(
        root,
        "etc/systemd/coredump.conf.d/60-size.conf",
        "[Coredump]\nProcessSizeMax=2G\n",
    );
    assert!(!CoredumpSettings::read(&RealFilesystem, root).keeps_cores_off_disk());
}

#[test]
fn persistent_journald_drop_in_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    write(
        root,
        "etc/systemd/journald.conf.d/90-persist.conf",
        "[Journal]\nStorage=persistent\n",
    );
    let result = DecoyPersistenceCheck::new(false, false)
        .with_root(root)
        .run(&RealFilesystem)
        .unwrap();
    assert!(result.is_fail(), "{}", result.message());
    assert!(result.message().contains("journald"));
    assert!(result.message().contains("journald.conf.d"));
}

/// A journald configuration NAILS cannot read as journald does is refused,
/// naming its entry, however volatile the files around it are: a drop-in
/// linked to `/dev/null` reads as empty up to systemd 259, and from 260 it
/// leaves the whole configuration unread, the main file included.
#[test]
fn an_unread_journald_configuration_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    let entry = root.join("etc/systemd/journald.conf.d/10-vendor.conf");
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/dev/null", &entry).unwrap();
    let result = DecoyPersistenceCheck::new(false, false)
        .with_root(root)
        .run(&RealFilesystem)
        .unwrap();
    assert!(result.is_fail(), "{}", result.message());
    let expected = format!(
        "NAILS cannot tell where systemd-journald keeps the journal, so it counts as \
         persistent: {} is not a regular file; systemd releases",
        entry.display()
    );
    assert!(result.message().contains(&expected), "{}", result.message());
}

/// Before 256 systemd-coredump reads its main file from `/etc` alone, so a
/// vendor `coredump.conf` that keeps every core off the disk counts only from
/// 256 on.
#[test]
fn a_vendor_coredump_main_file_counts_only_from_256() {
    use super::coredump::CoredumpSettings;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "usr/lib/systemd/coredump.conf",
        "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
    );
    assert!(!CoredumpSettings::read_under(&RealFilesystem, root, Some(255)).keeps_cores_off_disk());
    assert!(CoredumpSettings::read_under(&RealFilesystem, root, Some(256)).keeps_cores_off_disk());
}

/// A coredump configuration NAILS cannot read as systemd-coredump does keeps
/// no core off the disk, whatever its files set, and the warning names it.
#[test]
fn an_unread_coredump_configuration_keeps_no_core_off_the_disk() {
    use super::coredump::CoredumpSettings;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "etc/systemd/coredump.conf",
        "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
    );
    let entry = root.join("etc/systemd/coredump.conf.d/50-discard.conf");
    std::fs::create_dir_all(&entry).unwrap();
    let settings = CoredumpSettings::read(&RealFilesystem, root);
    assert!(!settings.keeps_cores_off_disk(), "{settings:?}");
    let finding = settings
        .finding(false)
        .expect("an unread configuration is a finding");
    let expected = format!(
        "NAILS cannot tell whether systemd-coredump keeps core dumps on the decoy disk: {} \
         is not a regular file; systemd releases",
        entry.display()
    );
    assert!(finding.starts_with(&expected), "{finding}");
}

#[test]
fn volatile_journald_drop_in_passes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // Debian/Ubuntu: the vendor main file keeps auto, the journal
    // directory exists, and a drop-in makes the journal volatile.
    write(
        root,
        "usr/lib/systemd/journald.conf",
        "[Journal]\n#Storage=auto\n",
    );
    write(
        root,
        "etc/systemd/journald.conf.d/50-volatile.conf",
        "[Journal]\nStorage=volatile\n",
    );
    std::fs::create_dir_all(root.join("var/log/journal")).unwrap();
    let result = DecoyPersistenceCheck::new(false, false)
        .with_root(root)
        .run(&RealFilesystem)
        .unwrap();
    assert!(!result.is_fail(), "{}", result.message());
    assert!(DecoyPersistenceCheck::log_blockers(&RealFilesystem, root).is_empty());
    assert!(DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root).is_none());
}

#[test]
fn pstore_records_warn() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_set_directory_contents(
        Path::new(PSTORE_DIR),
        vec![std::path::PathBuf::from(format!(
            "{PSTORE_DIR}/dmesg-efi-1"
        ))],
    );

    let check = DecoyPersistenceCheck::new(false, true);
    let result = check.run(&fs).unwrap();
    assert!(result.is_warn());
    assert!(result.message().contains("pstore"));
}

/// A decoy that is clean apart from what a test adds: a volatile journal and a
/// `noatime` disk root.
fn amnesic_decoy() -> MockFilesystem {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs
}

#[test]
fn armed_kdump_without_the_override_is_refused() {
    let fs = amnesic_decoy();
    fs.mock_add_file(KEXEC_CRASH_LOADED, "1\n");

    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "armed kdump must refuse: {result:?}");
    let message = result.message();
    assert!(message.contains("kdump is armed"), "{message}");
    assert!(message.contains("a crash kernel is loaded"), "{message}");
    // The finding says where the crash kernel writes, and that the session's
    // overlay does not catch it.
    assert!(
        message.contains("/var/crash on the decoy disk"),
        "{message}"
    );
    assert!(
        message.contains("outside the session's overlay"),
        "{message}"
    );
    assert!(message.contains("encryption key"), "{message}");
    let remediation = result.remediation().expect("a refusal names its fix");
    assert!(remediation.starts_with("Disarm kdump"), "{remediation}");
    assert!(!remediation.contains("--allow"), "{remediation}");
    // Only the kdump fix is offered: the logs are already amnesic.
    assert!(!remediation.contains("journald"), "{remediation}");
}

#[test]
fn armed_kdump_with_the_override_proceeds_with_a_warning() {
    let fs = amnesic_decoy();
    fs.mock_add_file(KEXEC_CRASH_LOADED, "1\n");

    let result = DecoyPersistenceCheck::new(true, true).run(&fs).unwrap();
    assert!(
        result.is_warn(),
        "the override turns it into a warning: {result:?}"
    );
    let message = result.message();
    assert!(
        message.contains("persistent decoy posture allowed"),
        "{message}"
    );
    assert!(message.contains("kdump is armed"), "{message}");
    assert!(
        message.contains("dump of its memory in /var/crash"),
        "{message}"
    );
    // No log sink was found, so the log sentence stays out.
    assert!(!message.contains("Records written before"), "{message}");
}

#[test]
fn unloaded_crash_kernel_is_clean() {
    let fs = amnesic_decoy();
    fs.mock_add_file(KEXEC_CRASH_LOADED, "0\n");

    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_pass(), "{result:?}");
    assert!(!DecoyPersistenceCheck::decoy_kdump_armed(&fs));
}

#[test]
fn a_kernel_without_crash_kernel_support_is_clean() {
    // No kexec_crash_loaded at all: the kernel cannot load a crash kernel.
    let fs = amnesic_decoy();
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_pass(), "{result:?}");
}

#[test]
fn unreadable_kexec_crash_loaded_fails_closed() {
    // The file exists but cannot be read: whether kdump is armed is unknown,
    // and the check refuses as if it were.
    let fs = amnesic_decoy();
    fs.mock_set_path_exists(KEXEC_CRASH_LOADED, true);

    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(
        result.is_fail(),
        "an unknown kdump state must refuse: {result:?}"
    );
    let message = result.message();
    assert!(
        message.contains("cannot tell whether kdump is armed"),
        "{message}"
    );
    assert!(message.contains("cannot be read"), "{message}");
    assert!(DecoyPersistenceCheck::decoy_kdump_armed(&fs));

    // The same override accepts it for one run.
    let accepted = DecoyPersistenceCheck::new(true, true).run(&fs).unwrap();
    assert!(accepted.is_warn(), "{accepted:?}");
}

#[test]
fn unexpected_kexec_crash_loaded_content_fails_closed() {
    let fs = amnesic_decoy();
    fs.mock_add_file(KEXEC_CRASH_LOADED, "yes\n");

    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(result.message().contains("not 0 or 1"), "{result:?}");
}

#[test]
fn kdump_and_a_log_sink_offer_both_fixes() {
    let fs = amnesic_decoy();
    fs.mock_add_file(KEXEC_CRASH_LOADED, "1\n");
    set_unit_active(&fs, "rsyslog.service");

    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    let remediation = result.remediation().unwrap();
    assert!(
        remediation.starts_with("Make the decoy amnesic"),
        "{remediation}"
    );
    assert!(remediation.contains("and disarm kdump"), "{remediation}");

    let accepted = DecoyPersistenceCheck::new(true, true).run(&fs).unwrap();
    let message = accepted.message();
    assert!(message.contains("Records written before"), "{message}");
    assert!(message.contains("dump of its memory"), "{message}");
}

#[test]
fn a_syslog_ng_template_instance_fails_closed() {
    // systemd runs syslog-ng from a template; only the instance is active, so
    // the fixed-name check must match the stem and name it.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_set_directory_contents(
        Path::new("/run/systemd/units"),
        vec![std::path::PathBuf::from(
            "/run/systemd/units/invocation:syslog-ng@default.service",
        )],
    );
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(result.message().contains("syslog-ng"), "{result:?}");
}

#[test]
fn a_logger_running_only_as_a_process_fails_closed() {
    // A daemon started outside systemd, which leaves no marker, is caught by its
    // process name.
    for (comm, needle) in [
        ("rsyslogd", "rsyslog"),
        ("syslog-ng", "syslog-ng"),
        ("metalog", "metalog"),
        ("auditd", "auditd"),
    ] {
        let fs = MockFilesystem::new();
        fs.mock_add_file(
            "/etc/systemd/journald.conf",
            "[Journal]\nStorage=volatile\n",
        );
        fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
        fs.mock_set_directory_contents(
            Path::new("/proc"),
            vec![std::path::PathBuf::from("/proc/907")],
        );
        fs.mock_add_file("/proc/907/comm", &format!("{comm}\n"));
        let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
        assert!(result.is_fail(), "{comm}: {result:?}");
        assert!(result.message().contains(needle), "{comm}: {result:?}");
    }
}

#[test]
fn a_logger_matched_by_unit_and_process_is_reported_once() {
    // NixOS runs rsyslogd as syslog.service, and its process is rsyslogd: both
    // routes fire, but the decoy keeps one syslog finding, which names the
    // daemon. The decoy-persistence-preflight VM test, whose node is this
    // decoy, looks for that wording.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&fs, "syslog.service");
    fs.mock_set_directory_contents(
        Path::new("/proc"),
        vec![std::path::PathBuf::from("/proc/513")],
    );
    fs.mock_add_file("/proc/513/comm", "rsyslogd\n");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    let message = result.message();
    assert_eq!(
        message.matches("writes logs to the decoy disk").count(),
        1,
        "{message}"
    );
    assert!(
        message.contains("rsyslog is active and writes logs to the decoy disk"),
        "{message}"
    );
}

/// A clean decoy on a disk root: a volatile journal and nothing else.
fn clean_decoy() -> MockFilesystem {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs
}

/// Run one process named `comm` on `fs`.
fn run_process(fs: &MockFilesystem, comm: &str) {
    fs.mock_set_directory_contents(
        Path::new("/proc"),
        vec![std::path::PathBuf::from("/proc/731")],
    );
    fs.mock_add_file("/proc/731/comm", &format!("{comm}\n"));
}

#[test]
fn a_classic_syslogd_fails_closed_by_its_unit_or_its_process() {
    // inetutils-syslogd, busybox-syslogd and sysklogd run a `syslogd` under a
    // unit of their own, which systemd also calls syslog.service.
    for unit in [
        "inetutils-syslogd.service",
        "busybox-syslogd.service",
        "sysklogd.service",
        "syslogd.service",
    ] {
        let fs = clean_decoy();
        set_unit_active(&fs, unit);
        let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
        assert!(result.is_fail(), "{unit}: {result:?}");
        assert!(result.message().contains("syslogd"), "{unit}: {result:?}");
    }
    for (comm, needle) in [("syslogd", "syslogd"), ("socklog", "socklog")] {
        let fs = clean_decoy();
        run_process(&fs, comm);
        let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
        assert!(result.is_fail(), "{comm}: {result:?}");
        assert!(result.message().contains(needle), "{comm}: {result:?}");
    }
}

#[test]
fn klogd_alone_is_not_a_logger() {
    // klogd only hands kernel messages on to the syslog daemon.
    let fs = clean_decoy();
    run_process(&fs, "klogd");
    let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
    assert!(result.is_pass(), "{result:?}");
}

#[test]
fn the_syslog_alias_is_followed_to_the_unit_it_names() {
    // A syslog daemon this check has no name for, enabled under the alias:
    // systemd marks it active only as itself.
    let fs = clean_decoy();
    fs.create_symlink(
        Path::new("/usr/lib/systemd/system/nanolog.service"),
        Path::new("/etc/systemd/system/syslog.service"),
    )
    .unwrap();
    let before = fs.mock_ops().len();
    // Installed and enabled, but stopped: nothing to refuse.
    let stopped = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
    assert!(stopped.is_pass(), "{stopped:?}");

    set_unit_active(&fs, "nanolog.service");
    let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(
        result
            .message()
            .contains("a syslog daemon (nanolog.service, enabled as syslog.service) is active"),
        "{result:?}"
    );
    assert_eq!(fs.mock_ops().len(), before, "the probe writes nothing");
}

#[test]
fn a_known_daemon_behind_the_alias_is_reported_once() {
    // Debian's inetutils-syslogd: its unit, the alias that names it and its
    // `syslogd` process are one daemon and one finding.
    let fs = clean_decoy();
    fs.create_symlink(
        Path::new("/lib/systemd/system/inetutils-syslogd.service"),
        Path::new("/etc/systemd/system/syslog.service"),
    )
    .unwrap();
    set_unit_active(&fs, "inetutils-syslogd.service");
    run_process(&fs, "syslogd");
    let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    let message = result.message();
    assert_eq!(
        message.matches("writes logs to the decoy disk").count(),
        1,
        "{message}"
    );
    assert!(message.contains("syslogd"), "{message}");
    assert!(!message.contains("enabled as syslog.service"), "{message}");
}

#[test]
fn nixos_syslogd_under_its_own_syslog_service_is_reported_once() {
    // NixOS's services.syslogd runs sysklogd's syslogd as syslog.service.
    let fs = clean_decoy();
    set_unit_active(&fs, "syslog.service");
    run_process(&fs, "syslogd");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert_eq!(
        result
            .message()
            .matches("writes logs to the decoy disk")
            .count(),
        1,
        "{result:?}"
    );
}

#[test]
fn a_masked_syslog_service_that_still_runs_fails_closed() {
    // `systemctl mask --runtime syslog.service` without `--now` links the unit
    // to /dev/null and leaves the daemon running. A link that names no service
    // unit is not followed, so syslog.service is still probed as itself.
    let fs = clean_decoy();
    fs.create_symlink(
        Path::new("/dev/null"),
        Path::new("/run/systemd/system/syslog.service"),
    )
    .unwrap();
    set_unit_active(&fs, "syslog.service");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(
        result
            .message()
            .contains("a syslog daemon (syslog.service) is active"),
        "{result:?}"
    );
}

#[test]
fn the_syslog_alias_is_resolved_on_a_real_unit_directory() {
    // The alias as `systemctl enable` leaves it: a link in /etc/systemd/system
    // to the package's unit file. Relative here, so it resolves inside the
    // scratch root.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "usr/lib/systemd/system/nanolog.service",
        "[Service]\nExecStart=/usr/sbin/nanolog\n",
    );
    std::fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
    std::os::unix::fs::symlink(
        "../../../usr/lib/systemd/system/nanolog.service",
        root.join("etc/systemd/system/syslog.service"),
    )
    .unwrap();
    assert!(loggers::active_syslog_blockers(&RealFilesystem, root).is_empty());

    mark_active(root, "nanolog.service");
    let found = loggers::active_syslog_blockers(&RealFilesystem, root);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].sentence.contains("nanolog.service"), "{found:?}");
}

#[test]
fn an_argv0_without_a_matching_comm_still_counts() {
    // comm can be truncated or renamed; argv[0]'s basename catches the daemon.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_set_directory_contents(
        Path::new("/proc"),
        vec![std::path::PathBuf::from("/proc/42")],
    );
    fs.mock_add_file("/proc/42/comm", "renamed\n");
    fs.mock_add_file("/proc/42/cmdline", "/usr/sbin/rsyslogd\0-n\0");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(result.message().contains("rsyslog"), "{result:?}");
}

#[test]
fn kdump_service_is_refused_without_a_loaded_crash_kernel() {
    // Ubuntu arms kdump-tools by default (24.10+). An active unit counts even
    // with no crash kernel loaded yet: its marker does not tell whether it is
    // still loading one.
    for unit in ["kdump-tools.service", "kdump.service"] {
        let fs = amnesic_decoy();
        fs.mock_add_file(KEXEC_CRASH_LOADED, "0\n");
        set_unit_active(&fs, unit);
        let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
        assert!(result.is_fail(), "{unit}: {result:?}");
        assert!(
            result.message().contains(&format!("({unit} is active)")),
            "{result:?}"
        );
    }

    let both = amnesic_decoy();
    both.mock_add_file(KEXEC_CRASH_LOADED, "1\n");
    set_unit_active(&both, "kdump-tools.service");
    let result = DecoyPersistenceCheck::new(false, false).run(&both).unwrap();
    assert!(
        result
            .message()
            .contains("a crash kernel is loaded and kdump-tools.service is active"),
        "{result:?}"
    );
}

/// A scratch decoy tree that keeps no journal and has no crash kernel loaded.
/// The journal is set volatile outright: a test runs without the host's
/// systemd version, so journald's built-in default would count as persistent.
fn amnesic_tree() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    write(
        tmp.path(),
        "etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    write(tmp.path(), "sys/kernel/kexec_crash_loaded", "0\n");
    tmp
}

#[test]
fn an_exited_kdump_unit_is_seen_by_the_marker_systemd_leaves() {
    // kdump-tools.service and kdump.service are oneshot units that stay active
    // once they have run: no process and no populated cgroup, only systemd's
    // invocation marker, a link that dangles. A probe that follows the link
    // never sees the unit.
    for unit in ["kdump-tools.service", "kdump.service"] {
        let tmp = amnesic_tree();
        let root = tmp.path();
        let check = DecoyPersistenceCheck::new(false, false).with_root(root);
        let clean = check.run(&RealFilesystem).unwrap();
        assert!(!clean.is_fail(), "{unit}: {clean:?}");

        mark_active(root, unit);
        let result = check.run(&RealFilesystem).unwrap();
        assert!(result.is_fail(), "{unit}: {result:?}");
        assert!(
            result.message().contains(&format!("({unit} is active)")),
            "{unit}: {result:?}"
        );
    }
}

/// Make `rel` under `root` a symlink to `target`, as `systemctl enable` and
/// `systemctl mask` make their links.
fn link(root: &Path, rel: &str, target: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target, path).unwrap();
}

#[test]
fn an_enabled_kdump_unit_that_is_stopped_is_refused() {
    // `systemctl stop kdump-tools` unloads the crash kernel and leaves the
    // unit enabled. The soft-reboot into the hidden session starts the decoy's
    // enabled units, so the unit loads the crash kernel again there.
    for (unit, wants) in [
        ("kdump-tools.service", "basic.target.wants"),
        ("kdump.service", "multi-user.target.wants"),
    ] {
        let tmp = amnesic_tree();
        let root = tmp.path();
        write(
            root,
            &format!("usr/lib/systemd/system/{unit}"),
            "[Service]\nType=oneshot\nRemainAfterExit=yes\n",
        );
        let check = DecoyPersistenceCheck::new(false, false).with_root(root);
        assert!(!check.run(&RealFilesystem).unwrap().is_fail(), "{unit}");

        link(
            root,
            &format!("etc/systemd/system/{wants}/{unit}"),
            &format!("/usr/lib/systemd/system/{unit}"),
        );
        let result = check.run(&RealFilesystem).unwrap();
        assert!(result.is_fail(), "{unit}: {result:?}");
        assert!(
            result.message().contains(&format!("({unit} is enabled)")),
            "{unit}: {result:?}"
        );
        let remediation = result.remediation().unwrap();
        assert!(
            remediation.contains("systemctl disable --now"),
            "{remediation}"
        );
    }
}

#[test]
fn a_kdump_unit_counts_as_enabled_by_any_link_that_pulls_it_in() {
    // A link in a .wants, .requires or .upholds directory of any unit
    // directory systemd reads, whatever unit the directory belongs to: the
    // generators' and /usr/local's among them.
    for rel in [
        "etc/systemd/system/sysinit.target.wants/kdump-tools.service",
        "run/systemd/system/multi-user.target.requires/kdump-tools.service",
        "usr/lib/systemd/system/basic.target.wants/kdump-tools.service",
        "lib/systemd/system/default.target.upholds/kdump-tools.service",
        "usr/local/lib/systemd/system/multi-user.target.wants/kdump-tools.service",
        "run/systemd/generator.early/default.target.wants/kdump-tools.service",
        "run/systemd/generator/multi-user.target.wants/kdump-tools.service",
        "run/systemd/generator.late/multi-user.target.wants/kdump-tools.service",
        "etc/systemd/system.attached/multi-user.target.wants/kdump-tools.service",
        "etc/systemd/system.control/multi-user.target.wants/kdump-tools.service",
        "run/systemd/transient/multi-user.target.wants/kdump-tools.service",
    ] {
        let tmp = amnesic_tree();
        let root = tmp.path();
        link(root, rel, "/lib/systemd/system/kdump-tools.service");
        let finding = DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root);
        assert!(
            finding
                .as_ref()
                .is_some_and(|f| f.sentence.contains("(kdump-tools.service is enabled)")),
            "{rel}: {finding:?}"
        );
    }
    // A systemd.wants= on the kernel's command line, which the generator
    // links again at each start of the manager.
    let tmp = amnesic_tree();
    let root = tmp.path();
    write(
        root,
        "proc/cmdline",
        "BOOT_IMAGE=/vmlinuz root=/dev/vda3 systemd.wants=kdump-tools quiet\n",
    );
    let finding = DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root);
    assert!(
        finding
            .as_ref()
            .is_some_and(|f| f.sentence.contains("(kdump-tools.service is enabled)")),
        "{finding:?}"
    );
    // systemd takes only links from those directories, and only those
    // directories pull a unit in: a drop-in directory does not.
    let tmp = amnesic_tree();
    let root = tmp.path();
    write(
        root,
        "etc/systemd/system/basic.target.wants/kdump-tools.service",
        "",
    );
    link(
        root,
        "etc/systemd/system/basic.target.d/kdump-tools.service",
        "/lib/systemd/system/kdump-tools.service",
    );
    let finding = DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root);
    assert!(finding.is_none(), "{finding:?}");
}

#[test]
fn a_kdump_unit_masked_in_etc_is_not_enabled_by_a_stale_link() {
    // `systemctl mask kdump-tools` without `disable` leaves the wants link; the
    // mask in /etc/systemd/system keeps the unit from starting anywhere.
    let tmp = amnesic_tree();
    let root = tmp.path();
    link(
        root,
        "etc/systemd/system/basic.target.wants/kdump-tools.service",
        "/lib/systemd/system/kdump-tools.service",
    );
    link(root, "etc/systemd/system/kdump-tools.service", "/dev/null");
    let result = DecoyPersistenceCheck::new(false, false)
        .with_root(root)
        .run(&RealFilesystem)
        .unwrap();
    assert!(!result.is_fail(), "{result:?}");
    assert!(DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root).is_none());

    // A mask that lives only in /run is not taken for one, and neither is an
    // admin unit file that is no link to /dev/null.
    for (rel, target) in [
        ("run/systemd/system/kdump-tools.service", "/dev/null"),
        (
            "etc/systemd/system/kdump-tools.service",
            "/lib/systemd/system/kdump-tools.service",
        ),
    ] {
        let tmp = amnesic_tree();
        let root = tmp.path();
        link(
            root,
            "etc/systemd/system/basic.target.wants/kdump-tools.service",
            "/lib/systemd/system/kdump-tools.service",
        );
        link(root, rel, target);
        let finding = DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root);
        assert!(finding.is_some(), "{rel} -> {target}");
    }
}

#[test]
fn a_loaded_crash_kernel_and_an_enabled_active_unit_are_named_together() {
    let tmp = amnesic_tree();
    let root = tmp.path();
    write(root, "sys/kernel/kexec_crash_loaded", "1\n");
    link(
        root,
        "etc/systemd/system/basic.target.wants/kdump-tools.service",
        "/lib/systemd/system/kdump-tools.service",
    );
    mark_active(root, "kdump-tools.service");
    let finding = DecoyPersistenceCheck::kdump_finding(&RealFilesystem, root)
        .unwrap()
        .sentence;
    assert!(
        finding
            .contains("(a crash kernel is loaded and kdump-tools.service is enabled and active)"),
        "{finding}"
    );
}

#[test]
fn coredump_socket_form_is_read_as_systemd_coredump() {
    // systemd 262 / Linux 6.17+: the kernel sends dumps to a socket, not a pipe.
    // The pattern must be understood, not misreported as a raw disk path.
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_add_file(CORE_PATTERN, "@@/run/systemd/coredumpd/kernel\n");
    fs.mock_add_file(
        "/etc/systemd/coredump.conf",
        "[Coredump]\nStorage=external\n",
    );
    let result = DecoyPersistenceCheck::new(false, false).run(&fs).unwrap();
    assert!(result.is_warn(), "{result:?}");
    assert!(result.message().contains("systemd-coredump"), "{result:?}");
    assert!(
        !result
            .message()
            .contains("writes core dumps to the decoy disk (@@"),
        "the socket form must not be misread as a plain path: {result:?}"
    );

    // With Storage=none and no processing, the socket decoy keeps nothing.
    fs.mock_add_file(
        "/etc/systemd/coredump.conf",
        "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
    );
    assert!(
        DecoyPersistenceCheck::new(false, false)
            .run(&fs)
            .unwrap()
            .is_pass()
    );
}

#[test]
fn sudo_rs_ignores_the_sudoers_log_settings() {
    // sudo-rs (Ubuntu's default from 25.10) does not write a logfile or I/O log;
    // the same sudoers settings must be judged for the original sudo but not for
    // sudo-rs, selected through update-alternatives.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write(
        root,
        "etc/sudoers",
        "Defaults logfile=/var/log/sudo.log\nDefaults log_output\n",
    );

    write(root, "usr/bin/sudo", "original sudo");
    let classic = sudo_logging::decoy_sudo_findings(&RealFilesystem, root);
    assert!(
        !classic.is_empty(),
        "the original sudo's settings must be judged: {classic:?}"
    );

    std::fs::remove_file(root.join("usr/bin/sudo")).unwrap();
    write(root, "usr/lib/cargo/bin/sudo", "sudo-rs");
    std::os::unix::fs::symlink("../lib/cargo/bin/sudo", root.join("usr/bin/sudo")).unwrap();
    let sudo_rs = sudo_logging::decoy_sudo_findings(&RealFilesystem, root);
    assert!(
        sudo_rs.is_empty(),
        "sudo-rs ignores these settings, so nothing is reported: {sudo_rs:?}"
    );
}

#[test]
fn nixos_upgrade_timer_warns_only_on_nixos() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_set_path_exists(NIXOS_UPGRADE_TIMER, true);

    // On NixOS the timer warns.
    let nixos = DecoyPersistenceCheck::new(false, true);
    assert!(nixos.run(&fs).unwrap().is_warn());

    // On a non-NixOS host the same marker is ignored.
    let other = DecoyPersistenceCheck::new(false, false);
    assert!(other.run(&fs).unwrap().is_pass());
}

#[test]
fn check_performs_no_writes() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=persistent\n",
    );
    fs.mock_set_path_type("/var/log/journal", PathKind::Dir);
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,strictatime"));
    fs.mock_add_file(CORE_PATTERN, "/var/crash/core\n");
    fs.mock_add_file(KEXEC_CRASH_LOADED, "1\n");
    set_unit_active(&fs, "rsyslog.service");

    let before = fs.mock_ops().len();
    let check = DecoyPersistenceCheck::new(false, true);
    let _ = check.run(&fs).unwrap();
    assert!(fs.mock_written_paths().is_empty(), "nothing was written");
    assert_eq!(
        fs.read_file_content(Path::new("/etc/systemd/journald.conf"))
            .unwrap(),
        "[Journal]\nStorage=persistent\n",
        "the journald configuration is left as it was"
    );
    let after = fs.mock_ops();
    assert_eq!(
        after.len(),
        before,
        "decoy-persistence check must not write: {after:?}"
    );
}

#[test]
fn decoy_is_persistent_tracks_blockers_and_writes_nothing() {
    // Volatile journal, no syslog/auditd: the decoy keeps no durable trace.
    let volatile = MockFilesystem::new();
    volatile.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    volatile.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    let before = volatile.mock_ops().len();
    assert!(!DecoyPersistenceCheck::decoy_is_persistent(&volatile));
    assert_eq!(
        volatile.mock_ops().len(),
        before,
        "persistence probe must not write"
    );

    // A persistent journal makes the decoy persistent regardless of override.
    let persistent = MockFilesystem::new();
    persistent.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=persistent\n",
    );
    persistent.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    assert!(DecoyPersistenceCheck::decoy_is_persistent(&persistent));

    // Active auditd alone is enough to count as a persistent decoy.
    let auditd = MockFilesystem::new();
    auditd.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    auditd.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&auditd, "auditd.service");
    assert!(DecoyPersistenceCheck::decoy_is_persistent(&auditd));

    // An armed kdump is reported on its own: it is no persistent log store.
    let kdump = amnesic_decoy();
    kdump.mock_add_file(KEXEC_CRASH_LOADED, "1\n");
    let before = kdump.mock_ops().len();
    assert!(!DecoyPersistenceCheck::decoy_is_persistent(&kdump));
    assert!(DecoyPersistenceCheck::decoy_kdump_armed(&kdump));
    assert_eq!(kdump.mock_ops().len(), before, "kdump probe must not write");
}

/// The findings the window's launcher names: none on an amnesic decoy, and
/// one sentence for each persistent store, its fix included.
#[test]
fn persistence_findings_name_each_store_and_its_fix() {
    let volatile = MockFilesystem::new();
    volatile.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    volatile.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    assert_eq!(
        DecoyPersistenceCheck::persistence(&volatile),
        Vec::<PersistenceFinding>::new()
    );

    let both = MockFilesystem::new();
    both.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=persistent\n",
    );
    both.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    set_unit_active(&both, "auditd.service");
    let findings = DecoyPersistenceCheck::persistence(&both);
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(
        findings[0].sentence.contains("Storage=volatile"),
        "{findings:?}"
    );
    assert!(findings[1].sentence.contains("auditd"), "{findings:?}");
    // Both are records the decoy keeps.
    assert!(findings.iter().all(|finding| finding.untold.is_none()));
}

#[test]
fn a_unit_with_a_populated_cgroup_counts_as_active_without_a_marker() {
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_add_file(
        "/sys/fs/cgroup/system.slice/auditd.service/cgroup.events",
        "populated 1\nfrozen 0\n",
    );
    fs.mock_add_file(
        "/sys/fs/cgroup/system.slice/syslog.service/cgroup.events",
        "populated 0\nfrozen 0\n",
    );
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(result.is_fail(), "{result:?}");
    assert!(result.message().contains("auditd"));
    assert!(!result.message().contains("syslog.service"));
}

#[test]
fn a_template_socket_instance_is_not_a_running_service() {
    // A template instance counts as active only when it is a `.service`: the
    // marker must both start with the stem's `invocation:<stem>@` prefix and end
    // in `.service`. The activation `.socket` of the same stem is not the running
    // daemon, so an instance marker that only matches the prefix leaves the decoy
    // clean. (If the prefix match alone sufficed, this socket marker would fail.)
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_set_directory_contents(
        Path::new("/run/systemd/units"),
        vec![std::path::PathBuf::from(
            "/run/systemd/units/invocation:syslog-ng@default.socket",
        )],
    );
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(
        result.is_pass(),
        "a `.socket` template instance is not an active daemon: {result:?}"
    );
    assert!(!result.message().contains("syslog-ng"), "{result:?}");
}

#[test]
fn a_non_numeric_proc_entry_is_not_read_as_a_process() {
    // `/proc` holds non-numeric entries (`self`, `cpuinfo`, ...) beside the
    // numbered process directories. A pid entry is one whose name is non-empty
    // *and* all ASCII digits; a non-numeric name is not a process, so a
    // logger-named `comm` found under it must be ignored. (If a non-empty name
    // alone counted as a pid, this `self/comm` would be misread as rsyslogd.)
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/etc/systemd/journald.conf",
        "[Journal]\nStorage=volatile\n",
    );
    fs.mock_add_file(MOUNTINFO, &root_mountinfo("ext4", "rw,noatime"));
    fs.mock_set_directory_contents(
        Path::new("/proc"),
        vec![std::path::PathBuf::from("/proc/self")],
    );
    fs.mock_add_file("/proc/self/comm", "rsyslogd\n");
    let result = DecoyPersistenceCheck::new(false, true).run(&fs).unwrap();
    assert!(
        result.is_pass(),
        "a non-numeric /proc entry must not be read as a process: {result:?}"
    );
    assert!(!result.message().contains("rsyslog"), "{result:?}");
}

/// The decoy's unit files are read through no link onto the hidden volume:
/// an enabled auditd whose unit file lies there is one NAILS cannot tell
/// about, which counts, and its file is not read.
#[test]
fn a_unit_file_on_the_hidden_volume_is_not_read() {
    let tmp = amnesic_tree();
    let root = tmp.path();
    write(root, "mnt/data/auditd.service", AUDITD_UNIT);
    link(
        root,
        "usr/lib/systemd/system/auditd.service",
        "../../../../mnt/data/auditd.service",
    );
    link(
        root,
        "etc/systemd/system/multi-user.target.wants/auditd.service",
        "/usr/lib/systemd/system/auditd.service",
    );
    let result = DecoyPersistenceCheck::new(false, false)
        .with_root(root)
        .with_hidden_root(root.join("mnt/data"))
        .run(&RealFilesystem)
        .unwrap();
    assert!(result.is_fail(), "{result:?}");
    // NAILS cannot tell what the unit says, so it counts: read, the unit
    // would say the service manager starts it.
    assert!(
        result.message().contains(
            "auditd is enabled, though it does not run now, and NAILS cannot tell whether the \
             service manager starts it again"
        ),
        "{result:?}"
    );
    assert!(
        result.message().contains("leads onto the hidden volume"),
        "{result:?}"
    );
    assert!(
        !result
            .message()
            .contains("auditd is enabled, though it does not run now: the service manager"),
        "{result:?}"
    );
}
