// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// `poweroff.target`, golden.
const TARGET: &str = "\
[Unit]
Description=Power-Off
Documentation=man:systemd.special(7)
DefaultDependencies=no
Requires=systemd-poweroff.service
After=systemd-poweroff.service
AllowIsolate=yes
JobTimeoutSec=30s
JobTimeoutAction=poweroff-force
";

/// Every file of the posture, golden: its path below `/run` and its bytes,
/// or `-> target` for a link.
fn golden() -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let control = "systemd/system.control";
    for target in ["reboot", "kexec", "halt", "soft-reboot", "ctrl-alt-del"] {
        files.insert(format!("{control}/{target}.target"), TARGET.to_string());
    }
    for unit in [
        "fwupd.service",
        "fwupd-refresh.service",
        "fwupd-refresh.timer",
        "fwupd-offline-update.service",
        "smartd.service",
        "smartmontools.service",
        "kdump.service",
        "kdump-tools.service",
        "blk-availability.service",
        "multipathd.service",
        "multipathd.socket",
        "cron.service",
        "crond.service",
        "cronie.service",
        "anacron.service",
        "anacron.timer",
        "atd.service",
        "fprintd.service",
        "bolt.service",
        "timers.target",
        "tlp.service",
        "tlp-sleep.service",
        "tlp-pd.service",
        "thinkfan.service",
        "asusd.service",
        "com.system76.PowerDaemon.service",
        "tuned.service",
        "tuned-ppd.service",
        "power-profiles-daemon.service",
        "snap.auto-cpufreq.service.service",
        "asus-shutdown.service",
        "supergfxd.service",
        "system76-power.service",
        "auto-cpufreq.service",
        "nbfc_service.service",
    ] {
        files.insert(format!("{control}/{unit}"), "-> /dev/null".to_string());
    }
    for (unit, path) in [
        ("var-lib-systemd-backlight.mount", "/var/lib/systemd/backlight"),
        ("var-lib-systemd-rfkill.mount", "/var/lib/systemd/rfkill"),
        ("var-lib-power\\x2dprofiles\\x2ddaemon.mount", "/var/lib/power-profiles-daemon"),
        ("var-lib-upower.mount", "/var/lib/upower"),
    ] {
        let text = format!(
            "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\n[Mount]\nWhat=tmpfs\n\
             Where={path}\nType=tmpfs\nOptions=mode=0755\n"
        );
        files.insert(format!("{control}/{unit}"), text);
        files.insert(format!("{control}/local-fs.target.wants/{unit}"), format!("-> ../{unit}"));
    }
    files.insert(
        format!("{control}/poweroff.target.d/zz-nails.conf"),
        "[Unit]\nJobTimeoutSec=30s\nJobTimeoutAction=poweroff-force\n".to_string(),
    );
    files.insert(
        format!("{control}/nails-tripwire.service"),
        crate::tripwire::UNIT_TEXT.to_string(),
    );
    files.insert(
        format!("{control}/sysinit.target.wants/nails-tripwire.service"),
        "-> ../nails-tripwire.service".to_string(),
    );
    files.insert(
        format!("{control}/nails-endings.service"),
        "[Unit]\nDescription=Quick endings\nDefaultDependencies=no\nFailureAction=poweroff-force\n\
         SuccessAction=poweroff-force\n[Service]\nExecStart=/usr/local/sbin/nails listen\n\
         Restart=no\nStandardOutput=null\nStandardError=journal\nTimeoutStopSec=40s\n"
            .to_string(),
    );
    files.insert(
        format!("{control}/sysinit.target.wants/nails-endings.service"),
        "-> ../nails-endings.service".to_string(),
    );
    files.insert("systemd/user/timers.target".to_string(), "-> /dev/null".to_string());
    let drop_ins = [
        (
            "systemd/logind.conf.d",
            "[Login]\nHandleLidSwitch=poweroff\nHandleLidSwitchExternalPower=poweroff\n\
             HandleSuspendKey=poweroff\nHandleHibernateKey=poweroff\nHandleRebootKey=poweroff\n",
        ),
        (
            "systemd/sleep.conf.d",
            "[Sleep]\nAllowSuspend=no\nAllowHibernation=no\nAllowSuspendThenHibernate=no\n\
             AllowHybridSleep=no\n",
        ),
        (
            "systemd/system.conf.d",
            "[Manager]\nRuntimeWatchdogSec=off\nRebootWatchdogSec=off\n\
             CtrlAltDelBurstAction=poweroff-immediate\nDefaultTimeoutStopSec=10s\n\
             CrashAction=poweroff\n",
        ),
        ("sysctl.d", "kernel.sysrq = 176\nkernel.kexec_load_disabled = 1\nkernel.panic = 0\n"),
    ];
    for (dir, text) in drop_ins {
        files.insert(format!("{dir}/zz-nails.conf"), text.to_string());
    }
    files.insert(
        "udev/rules.d/90-nails-refence.rules".to_string(),
        "SUBSYSTEM==\"block\", ENV{DEVTYPE}==\"disk|partition\", \
         KERNEL!=\"loop*|ram*|zram*|dm-*|md*|sr*|nbd*|zd*\", TAG+=\"systemd\", \
         ENV{SYSTEMD_WANTS}+=\"nails-refence@%k.service\"\n\
         ACTION==\"add\", SUBSYSTEM==\"scsi_disk\", SUBSYSTEMS==\"usb\", ATTR{manage_shutdown}=\"1\"\n"
            .to_string(),
    );
    files.insert(
        format!("{control}/nails-refence@.service"),
        "[Unit]\nDefaultDependencies=no\nStopPropagatedFrom=dev-%i.device\n\
         ReloadPropagatedFrom=dev-%i.device\nFailureAction=poweroff-force\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\n\
         ExecReload=-/usr/local/sbin/nails refence\n\
         ExecStop=/usr/local/sbin/nails refence\n\
         ExecStopPost=/usr/local/sbin/nails refence\n\
         TimeoutStopSec=40s\n"
            .to_string(),
    );
    files
}

/// Every file and link below `dir`, as [`golden`] lists them.
fn tree(dir: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    let mut queue = vec![dir.to_path_buf()];
    while let Some(at) = queue.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            let name = path.strip_prefix(dir).unwrap().display().to_string();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                files.insert(name, format!("-> {}", target.display()));
            } else if meta.is_dir() {
                queue.push(path);
            } else {
                files.insert(name, std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    files
}

#[test]
fn the_posture_is_exactly_the_golden_files() {
    let run = tempfile::tempdir().unwrap();
    write(run.path()).unwrap();
    assert_eq!(tree(run.path()), golden());
}

#[test]
fn a_docked_lid_keeps_logind_s_default() {
    let run = tempfile::tempdir().unwrap();
    write(run.path()).unwrap();
    let logind = std::fs::read_to_string(run.path().join("systemd/logind.conf.d/zz-nails.conf"));
    assert!(!logind.unwrap().contains("Docked"));
}

#[test]
fn no_file_of_the_posture_ignores_a_failed_command() {
    let run = tempfile::tempdir().unwrap();
    write(run.path()).unwrap();
    for (name, text) in tree(run.path()) {
        assert!(!text.contains("ExecStart=-"), "{name}");
    }
}

#[test]
fn a_posture_written_twice_or_into_a_file_fails() {
    let run = tempfile::tempdir().unwrap();
    write(run.path()).unwrap();
    assert_eq!(write(run.path()), Err(Why::Posture));
    let file = run.path().join("file");
    std::fs::write(&file, "").unwrap();
    assert_eq!(write(&file), Err(Why::Posture));
}

/// A hidden root whose `/etc/systemd/system.control` holds `entries`.
fn sysroot(entries: &[&str]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let control = dir.path().join("etc/systemd/system.control");
    std::fs::create_dir_all(&control).unwrap();
    for entry in entries {
        std::fs::write(control.join(entry), "").unwrap();
    }
    let root = dir.path().to_path_buf();
    (dir, root)
}

#[test]
fn a_hidden_root_that_overrides_a_unit_of_the_posture_stops() {
    let (_dir, root) = sysroot(&["other.service", "reboot.target.wants"]);
    refuse_overrides(&root).unwrap();
    for entry in [
        "reboot.target",
        "kexec.target.d",
        "smartd.service",
        "multipathd.socket.d",
        "cron.service",
        "anacron.timer.d",
        "fprintd.service",
        "bolt.service",
        "timers.target",
        "timers.target.d",
        "poweroff.target",
        "poweroff.target.d",
        "nails-tripwire.service",
        "nails-tripwire.service.d",
        "nails-endings.service",
        "nails-endings.service.d",
    ] {
        let (_dir, root) = sysroot(&[entry]);
        assert_eq!(refuse_overrides(&root), Err(Why::Posture), "{entry}");
    }
    let (_dir, root) = sysroot(&[]);
    std::os::unix::fs::symlink("/nowhere", root.join("etc/systemd/system.control/halt.target"))
        .unwrap();
    assert_eq!(refuse_overrides(&root), Err(Why::Posture));
}

#[test]
fn a_hidden_root_without_the_directory_passes_and_an_odd_one_stops() {
    let dir = tempfile::tempdir().unwrap();
    refuse_overrides(dir.path()).unwrap();
    std::fs::create_dir_all(dir.path().join("etc")).unwrap();
    std::fs::write(dir.path().join("etc/systemd"), "").unwrap();
    assert_eq!(refuse_overrides(dir.path()), Err(Why::Posture));
    assert_eq!(refuse_overrides(&dir.path().join("missing")), Err(Why::Posture));
}

#[test]
fn a_hidden_root_that_is_a_link_stops() {
    let (_dir, root) = sysroot(&[]);
    refuse_overrides(&root).unwrap();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("sysroot");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    assert_eq!(refuse_overrides(&link), Err(Why::Posture));
}

#[test]
fn a_link_out_of_the_hidden_root_is_followed_inside_it() {
    // An absolute link to /etc resolves to the hidden root's /etc, not the
    // RAM disk's, so the unit it would reach outside is not seen.
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(outside.path().join("etc/systemd/system.control")).unwrap();
    std::fs::write(outside.path().join("etc/systemd/system.control/reboot.target"), "").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let link = outside.path().join("etc");
    std::os::unix::fs::symlink(&link, dir.path().join("etc")).unwrap();
    refuse_overrides(dir.path()).unwrap();
}

#[test]
fn a_hidden_root_with_a_drop_in_of_the_tripwire_stops() {
    for (path, stops) in [
        ("etc/systemd/system/nails-tripwire.service.d", true),
        ("usr/lib/systemd/system/nails-tripwire.service.d", true),
        ("etc/systemd/system/nails-endings.service.d", true),
        ("usr/lib/systemd/system/nails-endings.service.d", true),
        ("lib/systemd/system/nails-.service.d", true),
        ("etc/systemd/system/service.d", true),
        ("usr/local/lib/systemd/system/service.d", true),
        ("etc/systemd/system.attached/nails-.service.d", true),
        // A distribution's own: a named limit.
        ("usr/lib/systemd/system/service.d", false),
        ("etc/systemd/system/other.service.d", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(path)).unwrap();
        let want = if stops { Err(Why::Posture) } else { Ok(()) };
        assert_eq!(refuse_overrides(dir.path()), want, "{path}");
    }
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(refuse_overrides(dir.path()), Ok(()));
}

#[test]
fn a_drop_in_that_is_a_dangling_link_stops_too() {
    let dir = tempfile::tempdir().unwrap();
    let unit_dir = dir.path().join("etc/systemd/system");
    std::fs::create_dir_all(&unit_dir).unwrap();
    std::os::unix::fs::symlink("/nowhere", unit_dir.join("nails-tripwire.service.d")).unwrap();
    assert_eq!(refuse_overrides(dir.path()), Err(Why::Posture));
}

/// The listener the posture starts is the one the NixOS module defines: the
/// same command, and every end of the unit a power-off.
#[test]
fn the_endings_unit_is_the_modules() {
    let module = include_str!("../../nails-kexec/src/hidden-module.nix");
    let text = ENDINGS_UNIT.1;
    for (key, value) in [
        ("ExecStart", "/usr/local/sbin/nails listen"),
        ("FailureAction", "poweroff-force"),
        ("SuccessAction", "poweroff-force"),
        ("Restart", "no"),
        ("StandardOutput", "null"),
        ("StandardError", "journal"),
        ("TimeoutStopSec", "40s"),
    ] {
        assert!(text.contains(&format!("\n{key}={value}\n")), "{key}");
        assert!(module.contains(&format!("{key} = lib.mkForce \"{value}\";")), "{key}");
    }
    assert!(text.contains("\nDefaultDependencies=no\n"));
    assert!(module.contains("DefaultDependencies = lib.mkForce false;"));
}

/// A power-off that hangs restarts the computer from a thread of the program
/// that asked for it, so systemd may send its SIGKILL only after the limit.
/// It waits `TimeoutStopSec` after a stop and `TimeoutAbortSec` after a
/// watchdog's SIGABRT, and only the tripwire has a watchdog. The ten seconds
/// more are for what that program does before its power-off begins.
#[test]
fn systemd_kills_no_unit_that_powers_off_before_the_limit() {
    let least = nails_fence::limit::LIMIT + std::time::Duration::from_secs(10);
    for (text, key) in [
        (crate::tripwire::UNIT_TEXT, "TimeoutAbortSec="),
        (crate::tripwire::UNIT_TEXT, "TimeoutStopSec="),
        (REFENCE_UNIT.1, "TimeoutStopSec="),
        (ENDINGS_UNIT.1, "TimeoutStopSec="),
    ] {
        let value = text.lines().find_map(|line| line.strip_prefix(key));
        let seconds = value.and_then(|v| v.strip_suffix('s')).expect(key).parse().unwrap();
        assert!(std::time::Duration::from_secs(seconds) >= least, "{key} in {text}");
    }
}

#[test]
fn the_tripwire_runs_the_hidden_roots_copy_of_nails_init() {
    let exec = format!("ExecStart={} tripwire\n", crate::hook::NAILS_INIT);
    assert!(crate::tripwire::UNIT_TEXT.contains(&exec));
}

#[test]
fn vendor_daemons_udev_rules_are_masked_in_run_and_one_in_etc_stops() {
    let (root, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let rules = root.path().join("usr/lib/udev/rules.d");
    std::fs::create_dir_all(&rules).unwrap();
    for name in ["85-tlp.rules", "99-asusd.rules", "60-block.rules"] {
        std::fs::write(rules.join(name), "").unwrap();
    }
    mask_rules(root.path(), run.path()).unwrap();
    let masks = run.path().join("udev/rules.d");
    for name in ["85-tlp.rules", "99-asusd.rules"] {
        assert_eq!(std::fs::read_link(masks.join(name)).unwrap(), Path::new("/dev/null"), "{name}");
    }
    assert!(!masks.join("60-block.rules").exists());
    let etc = root.path().join("etc/udev/rules.d");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("85-tlp.rules"), "").unwrap();
    let run = tempfile::tempdir().unwrap();
    assert_eq!(mask_rules(root.path(), run.path()), Err(Why::Posture));
}

#[test]
fn a_hidden_root_that_overrides_a_tmpfs_unit_stops() {
    for entry in ["var-lib-upower.mount", "var-lib-upower.mount.d", "local-fs.target.wants"] {
        let (_dir, root) = sysroot(&[entry]);
        assert_eq!(refuse_overrides(&root), Err(Why::Posture), "{entry}");
    }
}

#[test]
fn rules_directories_resolve_inside_the_root_and_a_missing_set_or_an_odd_one_stops() {
    // NixOS: the rules directory is an absolute link, looked up inside the root.
    let (root, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = root.path().join("store/rules.d");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join("85-tlp.rules"), "").unwrap();
    std::fs::create_dir_all(root.path().join("usr/lib/udev")).unwrap();
    std::os::unix::fs::symlink("/store/rules.d", root.path().join("usr/lib/udev/rules.d")).unwrap();
    mask_rules(root.path(), run.path()).unwrap();
    assert!(std::fs::read_link(run.path().join("udev/rules.d/85-tlp.rules")).is_ok());
    // No rules directory at all stops: nothing would be masked.
    let (empty, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    assert_eq!(mask_rules(empty.path(), run.path()), Err(Why::Posture));
    // A file in a rules directory's place is no missing directory.
    let (odd, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::create_dir_all(odd.path().join("usr/lib/udev")).unwrap();
    std::fs::write(odd.path().join("usr/lib/udev/rules.d"), "").unwrap();
    std::fs::create_dir_all(odd.path().join("lib/udev/rules.d")).unwrap();
    assert_eq!(mask_rules(odd.path(), run.path()), Err(Why::Posture));
}

#[test]
fn a_rule_name_that_is_no_text_is_masked_by_its_own_bytes() {
    use std::os::unix::ffi::OsStrExt;
    let (root, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let rules = root.path().join("usr/local/lib/udev/rules.d");
    std::fs::create_dir_all(&rules).unwrap();
    let name = std::ffi::OsStr::from_bytes(b"85-tlp\xff.rules");
    std::fs::write(rules.join(name), "").unwrap();
    mask_rules(root.path(), run.path()).unwrap();
    let mask = run.path().join("udev/rules.d").join(name);
    assert_eq!(std::fs::read_link(mask).unwrap(), Path::new("/dev/null"));
}

#[test]
fn on_nixos_the_profiles_rules_rank_as_etc() {
    let (root, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let udev = root.path().join("store/sys/etc/udev/rules.d");
    std::fs::create_dir_all(&udev).unwrap();
    std::fs::write(udev.join("60-block.rules"), "").unwrap();
    std::fs::create_dir_all(root.path().join("nix/var/nix/profiles")).unwrap();
    std::os::unix::fs::symlink("/store/sys", root.path().join("nix/var/nix/profiles/system"))
        .unwrap();
    // A root that never booted: no /etc, the profile's rules read.
    mask_rules(root.path(), run.path()).unwrap();
    std::fs::write(udev.join("85-tlp.rules"), "").unwrap();
    assert_eq!(mask_rules(root.path(), run.path()), Err(Why::Posture));
}

/// A FIFO where a rules directory would be stops at once: without
/// `O_DIRECTORY` its open would wait for a writer.
#[test]
fn a_fifo_for_a_rules_directory_stops_without_waiting() {
    use rustix::fs::{CWD, FileType, Mode, mknodat};
    let (root, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let udev = root.path().join("usr/lib/udev");
    std::fs::create_dir_all(&udev).unwrap();
    mknodat(CWD, udev.join("rules.d"), FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    let (done, answer) = std::sync::mpsc::channel();
    let (sysroot, masks) = (root.path().to_path_buf(), run.path().to_path_buf());
    std::thread::spawn(move || done.send(mask_rules(&sysroot, &masks)));
    let answer = answer.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(answer, Ok(Err(Why::Posture)));
}

/// A hidden root that is no directory stops before anything is made in
/// `run`.
#[test]
fn a_hidden_root_that_is_a_file_stops_before_any_mask_directory() {
    let (dir, run) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let file = dir.path().join("root");
    std::fs::write(&file, "").unwrap();
    assert_eq!(mask_rules(&file, run.path()), Err(Why::Posture));
    assert!(!run.path().join("udev").exists());
}
