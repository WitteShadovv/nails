// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{Fake, dev, halts, key, reading};

/// The steps from the guard's token to the baseline.
fn through_baseline(k: &Fake) -> Result<Baselined, Why> {
    let configured = configure(k, check(k, Booted::new())?)?;
    let found = find(k, load(k, fresh(k, configured)?)?)?;
    let fenced = fence(k, map(k, claim(k, found)?)?)?;
    baseline(k, verify(k, fenced)?)
}

/// The first act of each kind, in the order the steps make them.
fn kinds(log: &[String]) -> Vec<String> {
    let mut kinds: Vec<String> = Vec::new();
    for act in log {
        let kind = act.split(' ').next().unwrap().to_string();
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    kinds
}

#[test]
fn the_steps_run_in_their_order() {
    let fake = Fake::booted();
    let baselined = through_baseline(&fake).unwrap();
    assert_eq!(baselined.0.hidden.disk, dev(253, 0));
    assert_eq!((baselined.0.claim.d0, baselined.0.root), (dev(254, 0), dev(254, 1)));
    let kinds = kinds(&fake.log());
    let want =
        ["mount", "module", "rtc", "mknod", "read", "dm", "ro", "attach", "open", "kexec", "fds"];
    assert_eq!(kinds, want);
    let log = fake.log();
    let place = |act: &str| log.iter().position(|line| line == act).unwrap();
    // The clock's driver alone loads before the clock is read.
    assert_eq!(place("module lib/modules/rtc-cmos.ko") + 1, place("rtc"));
    assert!(place("rtc") < place("module lib/modules/virtio_blk.ko"));
    assert!(place("dm resume d0") < place("ro 253:0"));
    assert!(place("ro 253:0") < place("dm create nails-root"));
    assert!(place("ro 254:0") < place("attach sys/fs/cgroup"));
    assert!(place("attach sys/fs/cgroup") < place("open b254:1"));
    let table = format!("dm load nails-root secure 0 2064384 crypt aes-xts-plain64 {}", key());
    assert!(log.iter().any(|line| line.starts_with(&table)));
    assert!(at(&fake, crate::disk::BASELINE).exists());
}

#[test]
fn the_configuration_is_gone_once_read() {
    let fake = Fake::booted();
    let configured = configure(&fake, check(&fake, Booted::new()).unwrap()).unwrap();
    assert!(!at(&fake, "/nails.conf").exists());
    assert_eq!(configured.0.init, "/nix/var/nix/profiles/system/init");
}

#[test]
fn the_command_line_comes_first_after_the_mounts() {
    for line in [
        format!("{} dm-mod.create=x\n", nails_fence::cmdline::HIDDEN),
        "quiet\n".to_string(),
        String::new(),
    ] {
        let fake = Fake::booted();
        fake.put("/proc/cmdline", line);
        assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Cmdline));
        assert!(fake.log().iter().all(|act| act.starts_with("mount ")));
    }
    let fake = Fake::booted();
    std::fs::remove_file(at(&fake, "/proc/cmdline")).unwrap();
    assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Cmdline));
    let fake = Fake::booted();
    fake.fail("mount proc");
    assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Mount));
}

/// A booted fake whose configuration loads `modules` and whose command line
/// ends in the storage form `storage`.
fn storage_world(modules: &[&str], storage: &str) -> Fake {
    let fake = Fake::booted();
    let mut conf = crate::tests_fake::conf();
    conf.modules = modules.iter().map(|module| module.to_string()).collect();
    fake.put("/nails.conf", nails_fence::conf::write(&conf).unwrap().expose());
    let line = format!("{}{storage} console=ttyS0\n", nails_fence::cmdline::HIDDEN);
    fake.put("/proc/cmdline", line);
    fake
}

#[test]
fn the_storage_form_must_fit_the_configuration_s_modules() {
    let none = ["/lib/modules/virtio_blk.ko", "/lib/modules/dm-mod.ko"];
    let core = ["/lib/modules/nvme-core.ko", "/lib/modules/nvme-auth.ko", "/lib/modules/dm-mod.ko"];
    let nvme = ["/lib/modules/nvme-core.ko", "/lib/modules/nvme.ko", "/lib/modules/dm-mod.ko"];
    let xz = ["/lib/modules/nvme-core.ko.xz", "/lib/modules/nvme.ko.xz"];
    let vmd = ["/lib/modules/vmd.ko", "/lib/modules/nvme.ko"];
    for (modules, fits) in [
        (&none[..], ",nvme,vmd"),
        (&core[..], ",nvme,vmd"),
        (&nvme[..], ",vmd"),
        (&xz[..], ",vmd"),
        (&vmd[..], ""),
    ] {
        for storage in nails_fence::cmdline::STORAGE {
            let fake = storage_world(modules, storage);
            let configured = configure(&fake, check(&fake, Booted::new()).unwrap());
            let want = if storage == fits { None } else { Some(Why::Storage) };
            assert_eq!(configured.err(), want, "{modules:?} under {storage:?}");
        }
    }
}

/// A clone's init boots only with `lockdown=integrity` on the command
/// line, a Nix profile's only without it: either mismatch stops.
#[test]
fn the_kernel_is_locked_down_exactly_for_an_init_that_is_no_nix_profile_s() {
    let nix = nails_fence::cmdline::PROFILE_INIT;
    for (init, word, fits) in [
        (nix, false, true),
        (nix, true, false),
        ("/usr/lib/systemd/systemd", true, true),
        ("/usr/lib/systemd/systemd", false, false),
    ] {
        let fake = Fake::booted();
        let mut conf = crate::tests_fake::conf();
        conf.init = init.to_string();
        fake.put("/nails.conf", nails_fence::conf::write(&conf).unwrap().expose());
        let lockdown = if word { " lockdown=integrity" } else { "" };
        let line = format!("{},nvme,vmd{lockdown} console=ttyS0\n", nails_fence::cmdline::HIDDEN);
        fake.put("/proc/cmdline", line);
        fake.put("/sys/kernel/security/lockdown", "none [integrity] confidentiality\n");
        fake.put("/sys/kernel/security/lsm", "capability,landlock,lockdown,yama,bpf\n");
        let configured = configure(&fake, check(&fake, Booted::new()).unwrap());
        let want = if fits { None } else { Some(Why::Cmdline) };
        assert_eq!(configured.err(), want, "{init} with the word {word}");
        // securityfs, with these flags, for a clone only.
        let mounted = fake.log().iter().filter(|line| line.starts_with("mount securityfs")).count();
        assert_eq!(mounted, usize::from(word && init != nix), "{init} with the word {word}");
        if mounted == 1 {
            use rustix::mount::MountFlags as F;
            let flags = (F::NOSUID | F::NODEV | F::NOEXEC).bits();
            let want = format!("mount securityfs securityfs sys/kernel/security {flags:#x} ");
            assert!(fake.log().contains(&want), "{:?}", fake.log());
        }
    }
}

/// The word is not enough: a clone's kernel must say it is in lockdown, or
/// nails-init stops before it loads a module or looks at a disk.
#[test]
fn a_clone_stops_unless_its_kernel_is_in_lockdown() {
    let clone = |mode: Option<&str>, lsm: &str, mount_fails: bool| {
        let fake = Fake::booted();
        let mut conf = crate::tests_fake::conf();
        conf.init = "/usr/lib/systemd/systemd".to_string();
        fake.put("/nails.conf", nails_fence::conf::write(&conf).unwrap().expose());
        let line = format!("{},nvme,vmd lockdown=integrity\n", nails_fence::cmdline::HIDDEN);
        fake.put("/proc/cmdline", line);
        std::fs::create_dir_all(at(&fake, "/sys/kernel/security")).unwrap();
        if let Some(mode) = mode {
            fake.put("/sys/kernel/security/lockdown", mode);
        }
        if !lsm.is_empty() {
            fake.put("/sys/kernel/security/lsm", lsm);
        }
        if mount_fails {
            fake.fail_with("mount securityfs", libc::ENODEV);
        }
        configure(&fake, check(&fake, Booted::new()).unwrap()).err()
    };
    let (on, lsm) = (Some("none [integrity] confidentiality\n"), "capability,lockdown,yama\n");
    assert_eq!(clone(on, lsm, false), None);
    assert_eq!(clone(Some("none integrity [confidentiality]\n"), lsm, false), None);
    for (mode, lsm, fails) in [
        (Some("[none] integrity confidentiality\n"), lsm, false),
        (None, lsm, false),
        (on, lsm, true),
        // Built in but not started: the file shows the mode all the same.
        (on, "capability,landlock,yama,bpf\n", false),
        (on, "capability,nolockdown\n", false),
        (on, "", false),
    ] {
        assert_eq!(clone(mode, lsm, fails), Some(Why::Cmdline), "{mode:?} {lsm:?} {fails}");
    }
}

#[test]
fn a_missing_or_malformed_configuration_stops() {
    let fake = Fake::booted();
    std::fs::remove_file(at(&fake, "/nails.conf")).unwrap();
    let checked = check(&fake, Booted::new()).unwrap();
    assert_eq!(configure(&fake, checked).err(), Some(Why::Conf));
    let fake = Fake::booted();
    fake.put("/nails.conf", "nails.conf 1\nend 13\n");
    let checked = check(&fake, Booted::new()).unwrap();
    assert_eq!(configure(&fake, checked).err(), Some(Why::Conf));
    assert!(!at(&fake, "/nails.conf").exists(), "a malformed file is gone too");
}

#[test]
fn each_step_stops_with_its_own_reason() {
    for (failing, why) in [
        ("module lib/modules/dm-mod.ko", Why::Module(2)),
        ("read 253:0", Why::NoDisk),
        ("dm create d0", Why::Claim),
        ("dm load nails-root", Why::Map),
        ("attach", Why::Program),
        ("open b254:1", Why::Probe(3)),
    ] {
        let fake = Fake::booted();
        fake.fail(failing);
        assert_eq!(through_baseline(&fake).err(), Some(why), "{failing}");
    }
    let fake = Fake::booted();
    std::fs::remove_dir_all(at(&fake, "/sys/devices/pci0/virtio1/block/vda")).unwrap();
    assert_eq!(through_baseline(&fake).err(), Some(Why::NoDisk));
}

#[test]
fn a_line_stands_only_once_the_configuration_is_gone_and_before_anything_is_mapped() {
    for (failing, stop) in [("module lib/modules/dm-mod.ko", "4.2"), ("read 253:0", "6")] {
        let fake = Fake::booted();
        fake.fail(failing);
        let log = halts(&fake, || {
            let why = run(&fake, Booted::new());
            crate::exit::power_off(&fake, why)
        });
        let line = format!("say nails-init: stop {stop}");
        assert_eq!(log[log.len() - 4..], [&line, "sleep 10000ms", "sync", "halt"]);
        assert!(!at(&fake, "/nails.conf").exists());
        let touched = |act: &&String| act.starts_with("dm ") || act.starts_with("mount ext4");
        assert_eq!(log.iter().find(touched), None, "{failing}");
    }
}

#[test]
fn the_whole_run_ends_in_the_switch_with_the_posture_written() {
    let fake = Fake::booted();
    fake.hidden_root();
    assert_eq!(run(&fake, Booted::new()), Why::Switch, "the fake cannot execute");
    let log = fake.log();
    let tail: Vec<&str> = log[log.len() - 3..].iter().map(String::as_str).collect();
    let switch = "switch_root sysroot /nix/var/nix/profiles/system/init";
    assert_eq!(tail, ["move run sysroot/run", "say nails-init: switch_root", switch]);
    assert!(log.contains(&"fds".to_string()));
    assert!(log.contains(&"mount ext4 run/nails/b254:1 sysroot 0x0 nodiscard".to_string()));
    assert!(at(&fake, "/run/systemd/system.control/reboot.target").is_file());
    assert!(!at(&fake, "/init").exists() && !at(&fake, "/nails.conf").exists());
}

#[test]
fn the_root_step_stops_on_another_binary_an_override_or_no_posture() {
    let fake = Fake::booted();
    fake.hidden_root();
    fake.put("/.hidden/usr/local/sbin/nails-init", b"\x7fELF other");
    assert_eq!(run(&fake, Booted::new()), Why::Binary);
    let fake = Fake::booted();
    fake.hidden_root();
    fake.put("/.hidden/etc/systemd/system.control/halt.target", "");
    assert_eq!(run(&fake, Booted::new()), Why::Posture);
    let fake = Fake::booted();
    fake.hidden_root();
    fake.fail("mount ext4");
    assert_eq!(run(&fake, Booted::new()), Why::Root);
    let fake = Fake::booted();
    assert_eq!(run(&fake, Booted::new()), Why::Binary, "no hidden root's binary to compare");
}

#[test]
fn a_stale_image_or_an_unread_clock_stops_before_any_disk_or_key() {
    for (clock, why) in [
        (Ok(reading(2026, 1, 1, 1, 0, 0)), Why::Stale),
        (Ok(reading(2025, 12, 31, 23, 0, 0)), Why::Stale),
        (Err(libc::ENOENT), Why::Clock),
    ] {
        let fake = Fake::booted();
        fake.hidden_root();
        *fake.clock.lock().unwrap() = clock;
        assert_eq!(run(&fake, Booted::new()), why, "{clock:?}");
        // Only the specials were mounted and the clock's driver loaded: no
        // other module, no node, no read of a disk, no device-mapper table.
        let log = fake.log();
        let acts: Vec<&str> =
            log.iter().filter(|a| !a.starts_with("mount ")).map(String::as_str).collect();
        assert_eq!(acts, ["module lib/modules/rtc-cmos.ko", "rtc"], "{clock:?}");
        assert!(log.iter().all(|act| !act.starts_with("mount ext4")));
        assert!(!at(&fake, "/nails.conf").exists(), "the configuration is gone");
    }
}

#[test]
fn a_failure_before_the_root_returns_its_reason_and_never_switches() {
    let fake = Fake::booted();
    fake.put("/proc/cmdline", "quiet\n");
    assert_eq!(run(&fake, Booted::new()), Why::Cmdline);
    assert!(!fake.log().iter().any(|act| act.starts_with("switch_root")));
}

#[test]
fn a_kernel_before_6_3_stops_after_the_command_line() {
    for (release, ok) in [
        ("6.12.41\n", true),
        ("6.3.0", true),
        ("7.3.7-arch1-1", true),
        ("6.2.16", false),
        ("6.1.0-57-amd64", false),
        ("5.15.0", false),
        ("6", false),
        ("x.y", false),
        ("", false),
    ] {
        assert_eq!(at_least_6_3(release), ok, "{release}");
    }
    let fake = Fake::booted();
    fake.put("/proc/sys/kernel/osrelease", "6.1.0-57-amd64\n");
    assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Kernel));
    let fake = Fake::booted();
    std::fs::remove_file(at(&fake, "/proc/sys/kernel/osrelease")).unwrap();
    assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Kernel));
}

#[test]
fn the_root_step_keeps_the_wake_alarm_and_masks_the_vendor_rules() {
    let fake = Fake::booted();
    fake.hidden_root();
    fake.put(crate::hook::WAKEALARM, "1800000000\n");
    fake.put("/.hidden/usr/lib/udev/rules.d/85-tlp.rules", "");
    assert_eq!(run(&fake, Booted::new()), Why::Switch, "the fake cannot execute");
    let kept = std::fs::read_to_string(at(&fake, crate::hook::KEPT_ALARM)).unwrap();
    assert_eq!(kept, "1800000000\n");
    let mask = std::fs::read_link(at(&fake, "/run/udev/rules.d/85-tlp.rules")).unwrap();
    assert_eq!(mask, std::path::Path::new("/dev/null"));
}

/// A booted fake whose RAM disk carries the decoy's clock convention.
fn with_clock() -> Fake {
    let fake = Fake::booted();
    fake.put(crate::zone::FILE, "local Europe/Zurich\n");
    fake.hidden_root();
    fake.put("/.hidden/etc/adjtime", "0.5 1 2.0\n3\nUTC\n");
    fake.put("/.hidden/usr/share/zoneinfo/Europe/Zurich", "TZif");
    fake
}

#[test]
fn the_root_step_carries_the_clock_convention_into_the_hidden_root() {
    let fake = with_clock();
    assert_eq!(run(&fake, Booted::new()), Why::Switch, "the fake cannot execute");
    // The fake's mount moves the staged root to the sysroot.
    let adjtime = std::fs::read_to_string(at(&fake, "/sysroot/etc/adjtime")).unwrap();
    assert_eq!(adjtime, "0.5 1 2.0\n3\nLOCAL\n");
    let link = std::fs::read_link(at(&fake, "/sysroot/etc/localtime")).unwrap();
    assert_eq!(link, std::path::Path::new("../usr/share/zoneinfo/Europe/Zurich"));
    let fake = with_clock();
    std::fs::remove_file(at(&fake, "/.hidden/etc/adjtime")).unwrap();
    std::os::unix::fs::symlink("static/adjtime", at(&fake, "/.hidden/etc/adjtime")).unwrap();
    assert_eq!(run(&fake, Booted::new()), Why::Zone, "it stops before the switch");
    assert!(!fake.log().iter().any(|act| act.starts_with("switch_root")));
}

#[test]
fn a_clock_file_that_does_not_parse_stops_before_the_switch() {
    let fake = with_clock();
    fake.put(crate::zone::FILE, "cmos\n");
    assert_eq!(run(&fake, Booted::new()), Why::Zone);
    assert!(!fake.log().iter().any(|act| act.starts_with("switch_root")));
}

/// The address of the PCI function every booted fake has.
const FUNCTION: &str = "0000:00:02.0";

/// Where the fake's IOMMU says how it treats that function.
const KIND: &str = "/sys/bus/pci/devices/0000:00:02.0/iommu_group/type";

/// How often the log says nails-init waited.
fn waits(fake: &Fake) -> usize {
    fake.log().iter().filter(|act| *act == "sleep 100ms").count()
}

#[test]
fn a_kernel_that_leaves_a_function_out_of_the_iommu_stops() {
    let checked = |kind: Option<&str>, class: &str| {
        let fake = Fake::booted();
        fake.function("0000:00:14.0", class, kind);
        check(&fake, Booted::new()).err()
    };
    // Graphics, a USB controller, a camera unit and a system peripheral.
    for class in ["0x030000", "0x0c0330", "0x048000", "0x088000"] {
        for kind in ["DMA", "DMA-FQ"] {
            assert_eq!(checked(Some(kind), class), None, "{class} {kind}");
        }
        for kind in ["identity", "blocked", "unmanaged", "unknown", "DMA-", "dma", ""] {
            assert_eq!(checked(Some(kind), class), Some(Why::Iommu), "{class} {kind}");
        }
        assert_eq!(checked(None, class), Some(Why::Iommu), "{class} in no group");
    }
}

#[test]
fn a_bridge_and_an_iommu_are_not_judged_and_hide_no_function_that_is() {
    let fake = Fake::booted();
    fake.function("0000:00:00.0", "0x060000", None);
    fake.function("0000:00:00.2", "0x080600", None);
    fake.function("0000:00:1c.0", "0x060400", Some("identity"));
    check(&fake, Booted::new()).unwrap();
    assert_eq!(waits(&fake), 0, "a clean first look waits for nothing");
    let fake = Fake::booted();
    fake.function("0000:00:1c.0", "0x060400", None);
    fake.function("0000:00:14.0", "0x0c0330", None);
    assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Iommu));
}

#[test]
fn what_does_not_say_whether_a_function_is_guarded_stops() {
    let function = "/sys/bus/pci/devices/0000:00:02.0";
    for missing in ["/sys/bus/pci/devices", &format!("{function}/class"), KIND] {
        let fake = Fake::booted();
        let path = at(&fake, missing);
        if path.is_dir() {
            std::fs::remove_dir_all(&path).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
        assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Iommu), "no {missing}");
        // Something else in its place does not read either.
        if missing == "/sys/bus/pci/devices" {
            std::fs::write(&path, "").unwrap();
        } else {
            std::fs::create_dir(&path).unwrap();
        }
        assert!(translated(&at(&fake, "/sys")).is_err(), "{missing}");
    }
}

/// A function that is being added has no group, or one of type `unknown`,
/// for a moment.
#[test]
fn a_function_that_gets_its_group_while_nails_init_looks_goes_on() {
    let fake = Fake::booted();
    fake.put(KIND, "unknown\n");
    fake.on_sleep(|fake, count| {
        if count == 2 {
            fake.put(KIND, "DMA\n");
        }
    });
    check(&fake, Booted::new()).unwrap();
    assert_eq!(waits(&fake), 2);
    let fake = Fake::booted();
    fake.function("0000:00:14.0", "0x0c0330", None);
    fake.on_sleep(|fake, count| {
        if count == 19 {
            fake.function("0000:00:14.0", "0x0c0330", Some("DMA-FQ"));
        }
    });
    check(&fake, Booted::new()).unwrap();
    assert_eq!(waits(&fake), 19, "the twentieth look counts");
}

#[test]
fn a_function_that_stays_out_stops_after_twenty_looks() {
    let fake = Fake::booted();
    fake.function(FUNCTION, "0x030000", Some("identity"));
    assert_eq!(check(&fake, Booted::new()).err(), Some(Why::Iommu));
    assert_eq!(waits(&fake), 20);
}

#[test]
fn the_devices_are_judged_after_the_command_line_and_before_the_configuration() {
    let fake = Fake::booted();
    fake.put(KIND, "identity\n");
    fake.put("/proc/cmdline", "quiet\n");
    assert_eq!(run(&fake, Booted::new()), Why::Cmdline);
    let fake = Fake::booted();
    fake.put(KIND, "identity\n");
    fake.put("/proc/sys/kernel/osrelease", "6.1.0\n");
    assert_eq!(run(&fake, Booted::new()), Why::Kernel);
    let fake = Fake::booted();
    fake.put(KIND, "identity\n");
    std::fs::remove_file(at(&fake, "/nails.conf")).unwrap();
    assert_eq!(run(&fake, Booted::new()), Why::Iommu);
    let acts = fake.log();
    let early = |act: &String| act.starts_with("mount ") || act == "sleep 100ms";
    assert!(acts.iter().all(early), "{acts:?}");
}

/// The functions behind a VMD controller come with its driver, so nails-init
/// looks again once the disk is there, and before it touches one.
#[test]
fn a_function_left_out_after_the_first_look_stops_before_any_disk_is_touched() {
    let fake = Fake::booted();
    fake.put("/sys/devices/pci0/virtio1/block/vda/size", "1\n");
    fake.on_sleep(|fake, count| {
        if count == 1 {
            fake.function("10000:01:00.0", "0x010802", Some("identity"));
            fake.put("/sys/devices/pci0/virtio1/block/vda/size", "4194304\n");
        }
    });
    assert_eq!(run(&fake, Booted::new()), Why::Iommu);
    let log = fake.log();
    assert!(log.iter().any(|act| act.starts_with("read 253:0 ")), "the disk was found");
    let touched = |act: &&String| act.starts_with("dm ") || act.starts_with("ro ");
    assert_eq!(log.iter().find(touched), None);
    assert!(!at(&fake, "/nails.conf").exists());
}
