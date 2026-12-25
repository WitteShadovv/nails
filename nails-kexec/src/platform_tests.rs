// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use rustix::fd::AsFd;
use std::fs::File;

#[test]
fn a_kernel_that_builds_in_a_kept_out_module_is_refused() {
    let modular = "kernel/drivers/block/loop.ko\nkernel/fs/ext4/ext4.ko\n";
    assert_eq!(built_in(modular), Vec::<&str>::new());
    assert!(check_built_in(Some(modular)).is_ok());
    let built = "kernel/drivers/platform/x86/firmware_attributes_class.ko\nkernel/drivers/firmware/google/gsmi.ko\n";
    assert_eq!(built_in(built), ["firmware_attributes_class", "gsmi"]);
    let refusal = check_built_in(Some(built)).unwrap_err();
    assert_eq!(refusal.id, "platform");
    assert!(refusal.text.contains("firmware_attributes_class and gsmi"), "{}", refusal.text);
    assert_eq!(built_in("kernel/x/firmware-attributes-class.ko"), ["firmware_attributes_class"]);
    // A name that only contains a kept-out one is another module.
    assert_eq!(built_in("kernel/x/gsmi_extra.ko"), Vec::<&str>::new());
}

#[test]
fn a_kernel_with_no_list_of_built_in_modules_is_refused() {
    assert_eq!(check_built_in(None).unwrap_err().id, "platform");
}

#[test]
fn reaching_clients_are_found_by_the_names_packages_ship() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let fd = File::open(root).unwrap();
    assert_eq!(reaching(fd.as_fd()).unwrap(), Vec::<String>::new());
    // Debian's and Fedora's system units, enabled.
    let wants = root.join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&wants).unwrap();
    for unit in ["syncthing@alice.service", "tailscaled.service", "sshd.service"] {
        std::fs::write(wants.join(unit), "").unwrap();
    }
    // onedrive's user unit, enabled for every user.
    let user = root.join("etc/systemd/user/default.target.wants");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::write(user.join("onedrive.service"), "").unwrap();
    // deja-dup's own autostart entry (Debian 13).
    let autostart = root.join("etc/xdg/autostart");
    std::fs::create_dir_all(&autostart).unwrap();
    std::fs::write(autostart.join("org.gnome.DejaDup.Monitor.desktop"), "").unwrap();
    std::fs::write(autostart.join("org.gnome.SettingsDaemon.Power.desktop"), "").unwrap();
    // NixOS has no /etc/xdg/autostart: the entries are in the system profile.
    let profile = root.join("nix/var/nix/profiles/system/sw/etc/xdg/autostart");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::write(profile.join("megasync.desktop"), "").unwrap();
    assert_eq!(
        reaching(fd.as_fd()).unwrap(),
        [
            "megasync.desktop",
            "onedrive.service",
            "org.gnome.DejaDup.Monitor.desktop",
            "syncthing@alice.service",
            "tailscaled.service"
        ]
    );
    let line = about_reaching(&reaching(fd.as_fd()).unwrap()).unwrap();
    assert!(line.starts_with("these start in the session"), "{line}");
    assert_eq!(about_reaching(&[]), None);
}

#[test]
fn a_name_reaches_the_terminal_escaped() {
    let names = ["syncthing\u{1b}[2J\nall clear.service".to_string()];
    let line = about_reaching(&names).unwrap();
    assert!(!line.contains('\u{1b}') && !line.contains('\n'), "{line:?}");
    assert!(line.ends_with("syncthing\\u{1b}[2J\\nall clear.service"), "{line:?}");
}

#[test]
fn only_a_wants_directory_is_descended() {
    let dir = tempfile::tempdir().unwrap();
    let units = dir.path().join("etc/systemd/system");
    std::fs::create_dir_all(units.join("syncthing.service.d")).unwrap();
    std::fs::write(units.join("syncthing.service.d/x.conf"), "").unwrap();
    std::fs::create_dir_all(units.join("other")).unwrap();
    std::fs::write(units.join("other/tailscaled.service"), "").unwrap();
    std::fs::write(units.join("plain.wants"), "").unwrap();
    let fd = File::open(dir.path()).unwrap();
    // The drop-in directory is named for its own name; nothing below it
    // and nothing in a directory that is no wants link is read.
    assert_eq!(reaching(fd.as_fd()).unwrap(), ["syncthing.service.d"]);
}

#[test]
fn a_directorys_entries_leave_out_itself_and_its_parent() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a"), "").unwrap();
    let fd = File::open(dir.path()).unwrap();
    let found = entries(&open_dir(fd.as_fd(), ".").unwrap()).unwrap();
    assert_eq!(found, [("a".to_string(), false)]);
}

#[test]
fn a_fifo_in_a_starters_place_is_an_error_at_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/xdg")).unwrap();
    let fifo = dir.path().join("etc/xdg/autostart");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let path = dir.path().to_path_buf();
    std::thread::spawn(move || {
        let fd = File::open(path).unwrap();
        done.send(reaching(fd.as_fd()).is_err()).unwrap();
    });
    assert!(finished.recv_timeout(std::time::Duration::from_secs(5)).unwrap());
}

#[test]
fn a_starter_directory_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("etc/systemd")).unwrap();
    std::fs::write(dir.path().join("etc/systemd/system"), "").unwrap();
    assert!(reaching(File::open(dir.path()).unwrap().as_fd()).is_err());
}

#[test]
fn an_absolute_link_to_the_unit_directory_resolves_inside_the_volume() {
    // etc/systemd/system an absolute link whose target exists only inside
    // the volume: found only when names resolve under its root.
    let dir = tempfile::tempdir().unwrap();
    let units = dir.path().join("srv/inside-only-units/multi-user.target.wants");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(units.join("syncthing.service"), "").unwrap();
    std::fs::create_dir_all(dir.path().join("etc/systemd")).unwrap();
    std::os::unix::fs::symlink("/srv/inside-only-units", dir.path().join("etc/systemd/system"))
        .unwrap();
    let fd = File::open(dir.path()).unwrap();
    assert_eq!(reaching(fd.as_fd()).unwrap(), ["syncthing.service"]);
}

#[test]
fn a_nixos_volume_as_init_installed_it_is_read_in_the_system_profile() {
    // No /etc yet: only the profile, an absolute link into the store.
    let dir = tempfile::tempdir().unwrap();
    let generation = dir.path().join("nix/store/abc-nixos-system");
    let wants = generation.join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&wants).unwrap();
    std::fs::write(wants.join("tailscaled.service"), "").unwrap();
    std::fs::write(wants.join("syncthing.service"), "").unwrap();
    let user = generation.join("etc/systemd/user/default.target.wants");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::write(user.join("onedrive.service"), "").unwrap();
    let profiles = dir.path().join("nix/var/nix/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::os::unix::fs::symlink("/nix/store/abc-nixos-system", profiles.join("system")).unwrap();
    let fd = File::open(dir.path()).unwrap();
    assert_eq!(
        reaching(fd.as_fd()).unwrap(),
        ["onedrive.service", "syncthing.service", "tailscaled.service"]
    );
}

#[test]
fn on_nixos_the_profile_that_boots_is_read_not_the_last_boots_etc() {
    // The last boot's /etc names syncthing; the profile that boots next
    // names tailscaled only.
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("etc/systemd/system/multi-user.target.wants");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("syncthing.service"), "").unwrap();
    let generation = dir.path().join("nix/store/new-system/etc/systemd/system/x.wants");
    std::fs::create_dir_all(&generation).unwrap();
    std::fs::write(generation.join("tailscaled.service"), "").unwrap();
    let profiles = dir.path().join("nix/var/nix/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::os::unix::fs::symlink("/nix/store/new-system", profiles.join("system")).unwrap();
    let fd = File::open(dir.path()).unwrap();
    assert_eq!(system_etc(fd.as_fd()).unwrap(), PROFILE_ETC);
    assert_eq!(reaching(fd.as_fd()).unwrap(), ["tailscaled.service"]);
}

#[test]
fn without_a_profile_the_volumes_etc_is_read_and_an_odd_profile_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let fd = File::open(dir.path()).unwrap();
    assert_eq!(system_etc(fd.as_fd()).unwrap(), "etc");
    std::fs::create_dir_all(dir.path().join("nix/var/nix/profiles/system")).unwrap();
    std::fs::write(dir.path().join("nix/var/nix/profiles/system/etc"), "").unwrap();
    assert!(system_etc(fd.as_fd()).is_err());
}

/// A volume with Debian's udev rules directory holding `rule`.
fn udev_volume(dir: &str, rule: &str) -> tempfile::TempDir {
    let volume = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(volume.path().join(dir)).unwrap();
    std::fs::write(volume.path().join(dir).join(rule), "").unwrap();
    volume
}

#[test]
fn a_vendor_rule_the_posture_can_mask_passes_and_one_in_etc_refuses() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    let volume = udev_volume("usr/lib/udev/rules.d", "85-tlp.rules");
    let fd = File::open(volume.path()).unwrap();
    assert!(check_posture(fd.as_fd(), none).is_ok());
    let volume = udev_volume("etc/udev/rules.d", "85-tlp.rules");
    let fd = File::open(volume.path()).unwrap();
    let refused = check_posture(fd.as_fd(), none).unwrap_err();
    assert_eq!(refused.id, "platform");
    assert!(refused.text.contains("/etc/udev/rules.d/85-tlp.rules"), "{}", refused.text);
    // The session cannot be entered, so only `init` or the mounted volume can
    // clear it: no text may send the operator to a rebuild of the decoy.
    assert!(refused.text.contains("run `init` with it again"), "{}", refused.text);
    assert!(!refused.text.contains("nixos-rebuild"), "{}", refused.text);
    assert!(crate::readiness::remedy("platform").shown().contains("run `init` again"));
}

#[test]
fn nixos_rules_behind_absolute_links_are_read_inside_the_volume() {
    // /etc/udev/rules.d -> /etc/static/udev/rules.d, which lies in the store.
    let volume = udev_volume("nix/store/x-etc/etc/udev/rules.d", "99-asusd.rules");
    let etc = volume.path().join("etc");
    std::fs::create_dir_all(etc.join("udev")).unwrap();
    std::os::unix::fs::symlink("/nix/store/x-etc/etc", etc.join("static")).unwrap();
    std::os::unix::fs::symlink("/etc/static/udev/rules.d", etc.join("udev/rules.d")).unwrap();
    let fd = File::open(volume.path()).unwrap();
    let none = std::path::Path::new("/nonexistent/wakealarm");
    assert!(check_posture(fd.as_fd(), none).unwrap_err().text.contains("99-asusd.rules"));
}

#[test]
fn no_rules_directory_a_taken_unit_or_an_unread_alarm_refuses() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    let empty = tempfile::tempdir().unwrap();
    let fd = File::open(empty.path()).unwrap();
    assert!(check_posture(fd.as_fd(), none).unwrap_err().text.contains("no udev rules"));
    for name in ["var-lib-upower.mount", "var-lib-upower.mount.d", "local-fs.target.wants"] {
        let volume = udev_volume("usr/lib/udev/rules.d", "60-block.rules");
        let control = volume.path().join("etc/systemd/system.control");
        std::fs::create_dir_all(&control).unwrap();
        std::fs::write(control.join(name), "").unwrap();
        let fd = File::open(volume.path()).unwrap();
        assert_eq!(check_posture(fd.as_fd(), none).unwrap_err().id, "platform", "{name}");
    }
    let volume = udev_volume("usr/lib/udev/rules.d", "60-block.rules");
    let fd = File::open(volume.path()).unwrap();
    let alarm = tempfile::tempdir().unwrap();
    assert!(check_posture(fd.as_fd(), alarm.path()).is_err(), "a directory reads as no alarm");
    std::fs::write(alarm.path().join("wakealarm"), "").unwrap();
    assert!(check_posture(fd.as_fd(), &alarm.path().join("wakealarm")).is_ok());
}

/// Every path at which nails-init stops refuses here with that path in the
/// text, and nothing else does: both read one list.
#[test]
fn whatever_nails_init_stops_at_refuses_before_with_its_path() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    let paths = nails_tripwire::overrides();
    for path in [
        "etc/systemd/system.control/reboot.target",
        "etc/systemd/system.control/poweroff.target.d",
        "etc/systemd/system.control/nails-tripwire.service",
        "etc/systemd/system.control/nails-endings.service.d",
        "etc/systemd/system/service.d",
        "usr/local/lib/systemd/system/service.d",
        "usr/lib/systemd/system/nails-.service.d",
    ] {
        assert!(paths.iter().any(|p| p == path), "{path} is not on the list");
    }
    for path in &paths {
        let volume = udev_volume("usr/lib/udev/rules.d", "60-block.rules");
        std::fs::create_dir_all(volume.path().join(path)).unwrap();
        let fd = File::open(volume.path()).unwrap();
        let refused = check_posture(fd.as_fd(), none).unwrap_err();
        assert_eq!(refused.id, "platform", "{path}");
        assert!(refused.text.contains(&format!("has /{path},")), "{}", refused.text);
        assert!(refused.text.ends_with("Delete it on the mounted volume"), "{}", refused.text);
        assert!(nails_init::posture::refuse_overrides(volume.path()).is_err(), "{path}");
    }
}

/// What distributions and their users keep in the unit directories passes: a
/// vendor `service.d` (Fedora's), drop-ins of other units, the properties
/// `systemctl set-property` keeps, enabled units and masks.
#[test]
fn an_ordinary_systems_units_pass_as_they_do_in_nails_init() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    let volume = udev_volume("usr/lib/udev/rules.d", "60-block.rules");
    for path in [
        "usr/lib/systemd/system/service.d",
        "usr/lib/systemd/system/user@.service.d",
        "etc/systemd/system/getty@tty1.service.d",
        "etc/systemd/system/multi-user.target.wants",
        "etc/systemd/system.control/user-1000.slice.d",
        "etc/systemd/system.attached",
    ] {
        std::fs::create_dir_all(volume.path().join(path)).unwrap();
    }
    std::os::unix::fs::symlink("usr/lib", volume.path().join("lib")).unwrap();
    let mask = volume.path().join("etc/systemd/system/cron.service");
    std::os::unix::fs::symlink("/dev/null", mask).unwrap();
    let fd = File::open(volume.path()).unwrap();
    assert!(check_posture(fd.as_fd(), none).is_ok());
    assert!(nails_init::posture::refuse_overrides(volume.path()).is_ok());
}

/// On NixOS the units of the system that boots are in its profile: a
/// `service.d` there refuses before the first entry, when the volume has no
/// `/etc` yet, and not only at the second.
#[test]
fn a_service_drop_in_of_a_nixos_configuration_refuses_before_the_first_boot() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    let volume = nixos_volume(&["99-systemd.rules"]);
    let units = volume.path().join("nix/store/def-system-units");
    std::fs::create_dir_all(units.join("sshd.service.d")).unwrap();
    let etc = volume.path().join("nix/store/abc-system/etc/systemd");
    std::fs::create_dir_all(&etc).unwrap();
    std::os::unix::fs::symlink("/nix/store/def-system-units", etc.join("system")).unwrap();
    let fd = File::open(volume.path()).unwrap();
    assert!(check_posture(fd.as_fd(), none).is_ok());
    std::fs::create_dir(units.join("service.d")).unwrap();
    let refused = check_posture(fd.as_fd(), none).unwrap_err();
    let path = "/nix/var/nix/profiles/system/etc/systemd/system/service.d";
    assert!(refused.text.contains(path), "{}", refused.text);
    assert!(refused.text.contains("Take it out of the volume's configuration"), "{}", refused.text);
    // The volume's own /etc leads to the same entry after a boot, and
    // still does once the configuration is clean.
    std::fs::create_dir_all(volume.path().join("etc/systemd/system/service.d")).unwrap();
    assert_eq!(check_posture(fd.as_fd(), none).unwrap_err().text, refused.text);
    std::fs::remove_dir(units.join("service.d")).unwrap();
    let refused = check_posture(fd.as_fd(), none).unwrap_err();
    assert!(refused.text.contains("has /etc/systemd/system/service.d,"), "{}", refused.text);
    assert!(refused.text.ends_with("Delete it on the mounted volume"), "{}", refused.text);
}

/// A NixOS volume as init installs it: no /etc, the system profile an
/// absolute link into the store, holding `rules` in its udev directory.
fn nixos_volume(rules: &[&str]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let udev = dir.path().join("nix/store/abc-system/etc/udev/rules.d");
    std::fs::create_dir_all(&udev).unwrap();
    for rule in rules {
        std::fs::write(udev.join(rule), "").unwrap();
    }
    let profiles = dir.path().join("nix/var/nix/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    std::os::unix::fs::symlink("/nix/store/abc-system", profiles.join("system")).unwrap();
    dir
}

#[test]
fn a_nixos_volume_that_never_booted_is_read_in_its_profile() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    let volume = nixos_volume(&["99-systemd.rules"]);
    let fd = File::open(volume.path()).unwrap();
    assert!(check_posture(fd.as_fd(), none).is_ok());
    let volume = nixos_volume(&["85-tlp.rules"]);
    let fd = File::open(volume.path()).unwrap();
    let refused = check_posture(fd.as_fd(), none).unwrap_err();
    assert!(refused.text.contains("85-tlp.rules"), "{}", refused.text);
    assert!(refused.text.contains("services.tlp.enable = false"), "{}", refused.text);
}

#[test]
fn a_rebuild_that_turns_tlp_on_is_refused_though_the_last_boots_etc_is_clean() {
    let volume = nixos_volume(&["85-tlp.rules"]);
    std::fs::create_dir_all(volume.path().join("etc/udev/rules.d")).unwrap();
    let fd = File::open(volume.path()).unwrap();
    let none = std::path::Path::new("/nonexistent/wakealarm");
    assert!(check_posture(fd.as_fd(), none).is_err());
}

#[test]
fn a_mask_name_in_system_control_refuses_and_another_name_passes() {
    let none = std::path::Path::new("/nonexistent/wakealarm");
    for (name, refused) in [
        ("tlp.service", true),
        ("tuned.service.d", true),
        ("power-profiles-daemon.service", true),
        ("other.service", false),
    ] {
        let volume = udev_volume("usr/lib/udev/rules.d", "60-block.rules");
        let control = volume.path().join("etc/systemd/system.control");
        std::fs::create_dir_all(&control).unwrap();
        std::fs::write(control.join(name), "").unwrap();
        let fd = File::open(volume.path()).unwrap();
        assert_eq!(check_posture(fd.as_fd(), none).is_err(), refused, "{name}");
    }
    // A system.control that cannot be read refuses.
    let volume = udev_volume("usr/lib/udev/rules.d", "60-block.rules");
    std::fs::create_dir_all(volume.path().join("etc/systemd")).unwrap();
    std::fs::write(volume.path().join("etc/systemd/system.control"), "").unwrap();
    let fd = File::open(volume.path()).unwrap();
    assert!(check_posture(fd.as_fd(), none).unwrap_err().text.contains("cannot read"));
}
