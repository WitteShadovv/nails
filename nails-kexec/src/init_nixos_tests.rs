// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::PermissionsExt;

fn source() -> Source {
    Source::parse("/etc/nixos#laptop").unwrap()
}

#[test]
fn a_source_is_an_absolute_directory_and_a_name_of_safe_bytes() {
    let parsed = source();
    assert_eq!(parsed.dir, Path::new("/etc/nixos"));
    assert_eq!(parsed.name, "laptop");
    let dotted = Source::parse("/home/op/sys-1.2_x/#my-host.v2").unwrap();
    assert_eq!(dotted.dir, Path::new("/home/op/sys-1.2_x"));
    assert_eq!(dotted.name, "my-host.v2");
    for refused in [
        "",
        "/etc/nixos",
        "/etc/nixos#",
        "#laptop",
        "etc/nixos#laptop",
        "./nixos#laptop",
        "/etc/nix os#laptop",
        "/etc/ni\"xos#laptop",
        "/etc/${x}#laptop",
        "/etc/../nixos#laptop",
        "/etc/./nixos#laptop",
        "/#laptop",
        "/etc/nixos#lap\"top",
        "/etc/nixos#lap top",
        "/etc/nixos#-x",
        "/etc/nixos#a#b",
        "/etc/nixos?dir=x#laptop",
        "github:o/r#laptop",
    ] {
        let refusal = Source::parse(refused).unwrap_err();
        assert_eq!(refusal.id, "init-source", "{refused:?}");
    }
}

#[test]
fn the_wrapper_flake_is_the_template_with_the_source_filled_in() {
    let text = flake(&source());
    assert!(text.contains("inputs.operator.url = \"path:/etc/nixos\";"), "{text}");
    assert!(text.contains("operator.nixosConfigurations.\"laptop\".extendModules"), "{text}");
    assert!(text.contains("modules = [ ./module.nix ];"), "{text}");
    assert!(!text.contains('@'), "every placeholder filled: {text}");
    assert_eq!(text, FLAKE.replace("@DIR@", "/etc/nixos").replace("@NAME@", "laptop"));
}

#[test]
fn the_module_forces_every_setting_the_check_reads() {
    for forced in [
        "grub.enable = lib.mkForce false;",
        "systemd-boot.enable = lib.mkForce false;",
        "generic-extlinux-compatible.enable = lib.mkForce false;",
        "initrd.enable = lib.mkForce false;",
        "etc.overlay.enable = lib.mkForce false;",
        "nixos-init.enable = lib.mkForce false;",
        "fileSystems = lib.mkOverride 0 {",
        "swapDevices = lib.mkOverride 0 [ ];",
        "systemd.user.units.\"timers.target\".enable = lib.mkForce false;",
    ] {
        assert!(MODULE.contains(forced), "{forced}");
    }
    for read in ["boot.initrd.enable", "system.etc.overlay.enable", "system.nixos-init.enable"] {
        assert!(FLAKE.contains(&format!("\"{read}\" = config.{read};")), "{read}");
    }
    for row in [
        "\"fileSystems\" =",
        "\"swapDevices\" = config.swapDevices != [ ];",
        "\"specialisation\" = config.specialisation != { };",
        "\"system.build.installBootLoader\" =",
        "\"systemd.shutdown\" =",
        "\"systemd.user.units.timers.target\" =",
    ] {
        assert!(FLAKE.contains(row), "{row}");
    }
}

#[test]
fn only_an_empty_list_that_ends_passes_the_check() {
    assert_eq!(options_on("end\n"), Ok(()));
    assert_eq!(options_on("end"), Ok(()));
    for (output, named) in [
        ("boot.loader.grub.enable\nend\n", Some("boot.loader.grub.enable")),
        (
            "boot.initrd.enable\nboot.loader.limine.enable\nend\n",
            Some("boot.initrd.enable, boot.loader.limine.enable"),
        ),
        ("", None),
        ("boot.loader.grub.enable\n", None),
        ("end\nend\n", None),
        ("end\nx\n", None),
    ] {
        let refusal = options_on(output).unwrap_err();
        assert_eq!(refusal.id, "init-option", "{output:?}");
        if let Some(named) = named {
            assert!(refusal.text.contains(named), "{}", refusal.text);
        }
    }
}

#[test]
fn every_store_cache_and_temporary_path_lies_in_the_volume() {
    let nix = Nix::new(Path::new("/mnt/v")).unwrap();
    assert_eq!(nix.store(), "local?root=/mnt/v");
    for (name, path) in nix.env() {
        assert!(path.starts_with("/mnt/v/"), "{name}={}", path.display());
    }
    let env = nix.env();
    let names: Vec<&str> = env.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        [
            "HOME",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_STATE_HOME",
            "TMPDIR",
            "NIX_CONF_DIR",
            "NIX_STATE_DIR"
        ]
    );
    assert!(env.contains(&("NIX_STATE_DIR", PathBuf::from("/mnt/v/nix/var/nix"))));
    assert!(env.contains(&("NIX_CONF_DIR", PathBuf::from("/mnt/v/etc/nails/init-state/conf"))));
    let stores = ["--store", "local?root=/mnt/v", "--eval-store", "local?root=/mnt/v"];
    for args in [nix.eval_args(), nix.build_args()] {
        assert!(args.windows(4).any(|w| w == stores), "{args:?}");
        assert_eq!(args[..2], ["--extra-experimental-features", "nix-command flakes"]);
    }
    assert_eq!(nix.eval_args().last().unwrap(), "path:/mnt/v/etc/nails/init#optionsOn");
    let build = nix.build_args();
    assert!(build.windows(2).any(|w| w == ["--profile", "/mnt/v/nix/var/nix/profiles/system"]));
    assert!(build.iter().any(|arg| arg == "--no-link"), "{build:?}");
    assert_eq!(
        build.last().unwrap(),
        "path:/mnt/v/etc/nails/init#nixosConfigurations.volume.config.system.build.toplevel"
    );
    assert!(Nix::new(Path::new("/mnt/a b")).is_err());
    assert!(Nix::new(Path::new("/mnt/v?x=1")).is_err());
}

#[test]
fn the_command_carries_only_the_path_and_the_volume_paths() {
    let nix = Nix::new(Path::new("/mnt/v")).unwrap();
    let command = nix.command(&nix.eval_args(), Some(OsString::from("/run/current-system/sw/bin")));
    assert_eq!(command.get_program(), "nix");
    let envs: Vec<(String, Option<String>)> = command
        .get_envs()
        .map(|(k, v)| (k.to_string_lossy().into(), v.map(|v| v.to_string_lossy().into())))
        .collect();
    assert_eq!(envs.len(), 9, "{envs:?}");
    assert_eq!(command.get_current_dir(), Some(Path::new("/mnt/v")));
    assert!(envs.contains(&("PATH".into(), Some("/run/current-system/sw/bin".into()))));
    assert!(envs.contains(&("TMPDIR".into(), Some("/mnt/v/etc/nails/init-state/tmp".into()))));
}

#[test]
fn the_built_path_is_the_last_line_and_a_store_path() {
    let out = "/nix/store/0123abcd-nixos-system-laptop-26.11\n";
    assert_eq!(toplevel(out).unwrap(), "/nix/store/0123abcd-nixos-system-laptop-26.11");
    for refused in
        ["", "\n", "/tmp/x\n", "/nix/store/a b\n", "/nix/store/../etc\n", "/nix/store/\n"]
    {
        assert_eq!(toplevel(refused).unwrap_err().id, "init-build", "{refused:?}");
    }
}

#[test]
fn writing_the_wrapper_makes_its_directory_and_the_state_directories() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    std::fs::create_dir(&root).unwrap();
    let nix = Nix::new(&root).unwrap();
    write_wrapper(&root, &source(), &nix).unwrap();
    let wrapper = root.join(WRAPPER);
    assert_eq!(std::fs::read_to_string(wrapper.join("flake.nix")).unwrap(), flake(&source()));
    assert_eq!(std::fs::read_to_string(wrapper.join("module.nix")).unwrap(), MODULE);
    for (_, path) in nix.env() {
        assert!(path.is_dir(), "{}", path.display());
    }
    // Again: a second run overwrites, and drops the lock of the first.
    std::fs::write(wrapper.join("flake.lock"), "{}").unwrap();
    write_wrapper(&root, &source(), &nix).unwrap();
    assert!(!wrapper.join("flake.lock").exists());
}

#[test]
fn install_copies_both_programs_and_links_what_a_first_boot_needs() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    std::fs::create_dir(&root).unwrap();
    let origin = dir.path().join("nails-kexec");
    std::fs::write(&origin, b"kexec program").unwrap();
    std::fs::write(dir.path().join("nails-init"), b"init program").unwrap();
    let top = "/nix/store/0123abcd-nixos-system-x";
    for _ in 0..2 {
        install(&root, &origin, b"init program", top).unwrap();
        let sbin = root.join(SBIN);
        assert_eq!(std::fs::read(sbin.join("nails-kexec")).unwrap(), b"kexec program");
        assert_eq!(std::fs::read(sbin.join("nails-init")).unwrap(), b"init program");
        for program in ["nails-kexec", "nails-init"] {
            let mode = std::fs::metadata(sbin.join(program)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{program}");
        }
        let link = |p: &str| std::fs::read_link(root.join(p)).unwrap();
        assert_eq!(link("nails"), Path::new("usr/local/sbin/nails-kexec"));
        assert_eq!(link("etc/static"), Path::new("/nix/store/0123abcd-nixos-system-x/etc"));
        assert_eq!(
            link("etc/systemd/system-shutdown"),
            Path::new("/etc/static/systemd/system-shutdown")
        );
        assert!(root.join("etc/NIXOS").is_file());
    }
}

#[test]
fn install_from_the_installed_copy_keeps_it() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let sbin = root.join(SBIN);
    std::fs::create_dir_all(&sbin).unwrap();
    std::fs::write(sbin.join("nails-kexec"), b"kexec program").unwrap();
    std::fs::write(sbin.join("nails-init"), b"init program").unwrap();
    install(&root, &sbin.join("nails-kexec"), b"init program", "/nix/store/0123abcd-x").unwrap();
    assert_eq!(std::fs::read(sbin.join("nails-kexec")).unwrap(), b"kexec program");
    assert_eq!(std::fs::read(sbin.join("nails-init")).unwrap(), b"init program");
}

/// A volume, this program and nails-init on it, and a fake `nix` that logs
/// its working directory, environment and arguments, then answers `eval`
/// with `eval_out` and `build` with a store path.
struct Fake {
    _dir: tempfile::TempDir,
    root: PathBuf,
    bin: PathBuf,
    log: PathBuf,
}

fn fake(eval_out: &str, with_init: bool) -> Fake {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    let bin = dir.path().join("bin");
    for d in [&root, &bin] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::write(root.join("nails-kexec"), b"kexec program").unwrap();
    if with_init {
        std::fs::write(root.join("nails-init"), b"init program").unwrap();
    }
    let log = dir.path().join("log");
    let script = format!(
        "#!/bin/sh\n\
         {{ echo \"cwd=$(pwd)\"; env | sort; echo \"args=$*\"; }} >> {log}\n\
         case \" $* \" in\n\
         *\" eval \"*) printf '{eval_out}' ;;\n\
         *\" build \"*) touch result; echo /nix/store/0123abcd-nixos-system-x ;;\n\
         esac\n",
        log = log.display()
    );
    let nix = bin.join("nix");
    std::fs::write(&nix, script).unwrap();
    std::fs::set_permissions(&nix, std::fs::Permissions::from_mode(0o755)).unwrap();
    Fake { _dir: dir, root, bin, log }
}

impl Fake {
    fn run(&self) -> Result<(), Refusal> {
        let path = Some(OsString::from(format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        )));
        init_on(&self.root, &self.root.join("nails-kexec"), &source(), path)
    }
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

#[test]
fn init_runs_nix_in_the_volume_with_only_the_volume_paths() {
    let f = fake("end\\n", true);
    f.run().unwrap();
    let log = f.log();
    let root = f.root.display().to_string();
    assert_eq!(log.matches("cwd=").count(), 2, "{log}");
    for line in log.lines() {
        if let Some(cwd) = line.strip_prefix("cwd=") {
            assert_eq!(cwd, root);
        }
    }
    for set in [
        format!("NIX_STATE_DIR={root}/nix/var/nix"),
        format!("NIX_CONF_DIR={root}/etc/nails/init-state/conf"),
        format!("HOME={root}/etc/nails/init-state/home"),
        format!("TMPDIR={root}/etc/nails/init-state/tmp"),
    ] {
        assert!(log.contains(&set), "{set}: {log}");
    }
    assert!(log.contains("--no-link"), "{log}");
    assert!(log.find(" eval ").unwrap() < log.find(" build ").unwrap(), "{log}");
    // The volume's settings empty.
    let conf = f.root.join("etc/nails/init-state/conf");
    assert_eq!(std::fs::read_dir(conf).unwrap().count(), 0);
    assert_eq!(std::fs::read(f.root.join(SBIN).join("nails-init")).unwrap(), b"init program");
}

#[test]
fn init_refuses_before_any_nix_run_without_the_init_program() {
    let f = fake("end\\n", false);
    assert_eq!(f.run().unwrap_err().id, "init-missing");
    assert_eq!(f.log(), "");
}

#[test]
fn init_does_not_build_when_a_setting_is_on() {
    let f = fake("boot.loader.grub.enable\\nend\\n", true);
    assert_eq!(f.run().unwrap_err().id, "init-option");
    assert!(!f.log().contains(" build "), "{}", f.log());
    assert!(!f.root.join(SBIN).exists());
}
