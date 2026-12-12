// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_fake::{Fake, dev, key};

/// The steps from the guard's token to the baseline.
fn through_baseline(k: &Fake) -> Result<Baselined, Why> {
    let configured = configure(k, check(k, Booted::new())?)?;
    let found = find(k, load(k, configured)?)?;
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
    assert_eq!((baselined.0.d0, baselined.0.root), (dev(254, 0), dev(254, 1)));
    let kinds = kinds(&fake.log());
    let want = ["mount", "module", "mknod", "read", "dm", "ro", "attach", "open", "kexec", "fds"];
    assert_eq!(kinds, want);
    let log = fake.log();
    let place = |act: &str| log.iter().position(|line| line == act).unwrap();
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
        let configured = configure(&fake, check(&fake, Booted::new()).unwrap());
        let want = if fits { None } else { Some(Why::Cmdline) };
        assert_eq!(configured.err(), want, "{init} with the word {word}");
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
fn a_failure_before_the_root_returns_its_reason_and_never_switches() {
    let fake = Fake::booted();
    fake.put("/proc/cmdline", "quiet\n");
    assert_eq!(run(&fake, Booted::new()), Why::Cmdline);
    assert!(!fake.log().iter().any(|act| act.starts_with("switch_root")));
}
