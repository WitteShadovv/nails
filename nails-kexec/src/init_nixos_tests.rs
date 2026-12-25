// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn a_volume_that_does_not_read_is_never_said_to_be_accepted() {
    let none = (DevNum { major: 0, minor: 0 }, 0);
    let refused = warn_to_accept(none, Path::new("/nonexistent-volume"), |all| all);
    assert_eq!(refused.expect_err("nothing there").id, "unreadable");
}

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
    assert!(text.contains("own = operator.nixosConfigurations.\"laptop\";"), "{text}");
    assert!(text.contains("configuration = own.extendModules"), "{text}");
    assert!(text.contains("(import ./jobs.nix (import ./jobs-list.nix))"), "{text}");
    assert!(text.contains("inherit (import ./check.nix own settings) jobs;"), "{text}");
    assert!(text.contains("./module.nix"), "{text}");
    assert!(text.contains("(import ./passwords.nix (import ./accounts.nix))"), "{text}");
    assert!(text.contains("check = import ./check.nix configuration settings;"), "{text}");
    assert!(text.contains("inherit (check) optionsOn accounts;"), "{text}");
    assert!(text.contains("settings = import ./settings.nix;"), "{text}");
    assert!(text.contains("./tor-module.nix\n"), "{text}");
    assert!(text.contains("{ nails.network = settings.network; }"), "{text}");
    assert!(!text.contains('@'), "every placeholder filled: {text}");
    assert_eq!(text, FLAKE.replace("@DIR@", "/etc/nixos").replace("@NAME@", "laptop"));
}

// The module and the check are evaluated against real configurations by the
// flake check `kexec-init-check` (nix/kexec-tests/init-check.nix).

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
            "NIX_USER_CONF_FILES",
            "NIX_STATE_DIR"
        ]
    );
    assert!(env.contains(&("NIX_STATE_DIR", PathBuf::from("/mnt/v/nix/var/nix"))));
    assert!(env.contains(&("NIX_CONF_DIR", PathBuf::from("/mnt/v/etc/nails/init-state/conf"))));
    let files = PathBuf::from("/mnt/v/etc/nails/init-state/conf/nix.conf");
    assert!(env.contains(&("NIX_USER_CONF_FILES", files)));
    let stores = ["--store", "local?root=/mnt/v", "--eval-store", "local?root=/mnt/v"];
    for args in [nix.eval_args(), nix.build_args()] {
        assert!(args.windows(4).any(|w| w == stores), "{args:?}");
        assert_eq!(
            args[..2],
            ["--extra-experimental-features", "nix-command flakes auto-allocate-uids"]
        );
        let own_uids = ["--option", "auto-allocate-uids", "true"];
        assert!(args.windows(3).any(|w| w == own_uids), "{args:?}");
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
    let own = Path::new("/usr/bin/nix");
    let path = Some(OsString::from("/run/current-system/sw/bin"));
    let command = nix.command(own, &nix.eval_args(), path);
    assert_eq!(command.get_program(), "/usr/bin/nix");
    let envs: Vec<(String, Option<String>)> = command
        .get_envs()
        .map(|(k, v)| (k.to_string_lossy().into(), v.map(|v| v.to_string_lossy().into())))
        .collect();
    assert_eq!(envs.len(), 10, "{envs:?}");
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
    write_wrapper(&Top::open(&root).unwrap(), &root, &source(), &nix, Default::default()).unwrap();
    let wrapper = root.join(WRAPPER);
    assert_eq!(std::fs::read_to_string(wrapper.join("flake.nix")).unwrap(), flake(&source()));
    assert_eq!(std::fs::read_to_string(wrapper.join("module.nix")).unwrap(), MODULE);
    assert_eq!(std::fs::read_to_string(wrapper.join("check.nix")).unwrap(), CHECK);
    assert_eq!(std::fs::read_to_string(wrapper.join("tor-module.nix")).unwrap(), TOR_MODULE);
    assert_eq!(std::fs::read_to_string(wrapper.join("tor-ferm.conf")).unwrap(), TOR_FERM);
    assert_eq!(std::fs::read_to_string(wrapper.join("tor-polkit.rules")).unwrap(), TOR_POLKIT);
    let settings = std::fs::read_to_string(wrapper.join("settings.nix")).unwrap();
    assert_eq!(settings, "{ network = \"none\"; identity = \"shared\"; }\n");
    for (name, path) in nix.env() {
        if name == "NIX_USER_CONF_FILES" {
            assert_eq!(std::fs::read_to_string(&path).unwrap(), NIX_CONF);
        } else {
            assert!(path.is_dir(), "{}", path.display());
        }
    }
    // Again: a second run overwrites, and drops the lock of the first.
    std::fs::write(wrapper.join("flake.lock"), "{}").unwrap();
    write_wrapper(
        &Top::open(&root).unwrap(),
        &root,
        &source(),
        &nix,
        (Network::Tor, Identity::Own),
    )
    .unwrap();
    assert!(!wrapper.join("flake.lock").exists());
    let settings = std::fs::read_to_string(wrapper.join("settings.nix")).unwrap();
    assert_eq!(settings, "{ network = \"tor\"; identity = \"own\"; }\n");
}

#[test]
fn the_wrapper_imports_both_modules_and_sets_the_mode_from_settings_nix() {
    for line in [
        "./module.nix",
        "./tor-module.nix",
        "settings = import ./settings.nix;",
        "{ nails.network = settings.network; }",
        "{ nails.identity = settings.identity; }",
        "import ./check.nix configuration settings",
    ] {
        assert!(FLAKE.contains(line), "{line}");
    }
    assert!(CHECK.contains("configuration: settings:"));
    assert!(CHECK.contains("\"nails.network\" = config.nails.network != settings.network;"));
    assert!(CHECK.contains("\"nails.identity\" = config.nails.identity != settings.identity;"));
    // The module reads its rules beside itself, where init writes them.
    assert!(TOR_MODULE.contains("builtins.readFile ./tor-ferm.conf"));
    assert!(TOR_MODULE.contains("= ./tor-polkit.rules;"));
    assert!(CHECK.contains("\"${./tor-polkit.rules}\""));
    assert!(TOR_MODULE.contains("\"nails/network-mode\".text = \"tor\\n\";"));
    assert_eq!(
        settings_nix(Network::Tor, Identity::Own),
        "{ network = \"tor\"; identity = \"own\"; }\n"
    );
}

#[test]
fn init_writes_the_mode_the_volume_s_settings_ask_for() {
    let f = fake("end\\n", true);
    std::fs::create_dir_all(f.root.join("etc/nails")).unwrap();
    std::fs::write(f.root.join("etc/nails/kexec.conf"), "network tor\n").unwrap();
    f.run().unwrap();
    let settings = std::fs::read_to_string(f.root.join(WRAPPER).join("settings.nix")).unwrap();
    assert_eq!(settings, "{ network = \"tor\"; identity = \"shared\"; }\n");
}

#[test]
fn init_refuses_a_settings_line_it_does_not_read_before_any_nix_run() {
    let f = fake("end\\n", true);
    std::fs::create_dir_all(f.root.join("etc/nails")).unwrap();
    std::fs::write(f.root.join("etc/nails/kexec.conf"), "network i2p\n").unwrap();
    assert_eq!(f.run().unwrap_err().id, "settings-line");
    assert_eq!(f.log(), "", "nix never ran");
    assert!(!f.root.join(WRAPPER).exists(), "nothing was written");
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
        install(&Top::open(&root).unwrap(), &origin, b"init program", top).unwrap();
        let sbin = root.join(SBIN);
        assert_eq!(std::fs::read(sbin.join("nails")).unwrap(), b"kexec program");
        assert_eq!(std::fs::read(sbin.join("nails-init")).unwrap(), b"init program");
        for program in ["nails", "nails-init"] {
            let mode = std::fs::metadata(sbin.join(program)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755, "{program}");
        }
        let link = |p: &str| std::fs::read_link(root.join(p)).unwrap();
        assert_eq!(link("nails"), Path::new("usr/local/sbin/nails"));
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
    std::fs::write(sbin.join("nails"), b"kexec program").unwrap();
    std::fs::write(sbin.join("nails-init"), b"init program").unwrap();
    install(
        &Top::open(&root).unwrap(),
        &sbin.join("nails"),
        b"init program",
        "/nix/store/0123abcd-x",
    )
    .unwrap();
    assert_eq!(std::fs::read(sbin.join("nails")).unwrap(), b"kexec program");
    assert_eq!(std::fs::read(sbin.join("nails-init")).unwrap(), b"init program");
}

/// A volume with this program beside it, and `<volume>/nails` made by `make`.
fn taken(make: fn(&Path)) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    std::fs::create_dir(&root).unwrap();
    let origin = dir.path().join("nails-kexec");
    std::fs::write(&origin, b"kexec program").unwrap();
    make(&root.join(LINK));
    (dir, root, origin)
}

/// A thing at `<volume>/nails`: its name, how to make it, and whether it is
/// still there unchanged.
type Shape = (&'static str, fn(&Path), fn(&Path) -> bool);

/// Each thing but init's own link at `<volume>/nails`. The FIFO comes last: a
/// look that would open it blocks, and the shapes before it fail first.
fn shapes() -> Vec<Shape> {
    use std::os::unix::fs::FileTypeExt;
    vec![
        (
            "the engine",
            |p| std::fs::write(p, b"engine").unwrap(),
            |p| std::fs::read(p).unwrap() == b"engine",
        ),
        (
            "a directory",
            |p| std::fs::create_dir(p).unwrap(),
            |p| std::fs::symlink_metadata(p).unwrap().is_dir(),
        ),
        (
            "a link elsewhere",
            |p| std::os::unix::fs::symlink("engine/nails", p).unwrap(),
            |p| std::fs::read_link(p).unwrap() == Path::new("engine/nails"),
        ),
        (
            "a link to the absolute program",
            |p| std::os::unix::fs::symlink("/usr/local/sbin/nails", p).unwrap(),
            |p| std::fs::read_link(p).unwrap() == Path::new("/usr/local/sbin/nails"),
        ),
        (
            "a FIFO",
            |p| {
                let fifo = rustix::fs::FileType::Fifo;
                let mode = rustix::fs::Mode::from(0o600);
                rustix::fs::mknodat(rustix::fs::CWD, p, fifo, mode, 0).unwrap();
            },
            |p| std::fs::symlink_metadata(p).unwrap().file_type().is_fifo(),
        ),
    ]
}

#[test]
fn install_refuses_to_replace_anything_at_nails_but_its_own_link() {
    for (what, make, intact) in shapes() {
        let (_dir, root, origin) = taken(make);
        let refusal =
            install(&Top::open(&root).unwrap(), &origin, b"init program", "/nix/store/0-x")
                .unwrap_err();
        assert_eq!(refusal.id, "init-link-taken", "{what}: {refusal}");
        assert!(refusal.text.contains("Move it aside"), "{what}: {refusal}");
        assert!(!refusal.text.to_lowercase().contains("nails"), "{refusal}");
        assert!(intact(&root.join(LINK)), "{what} was changed");
        // Refused before anything was written.
        assert!(!root.join(SBIN).exists(), "{what}");
        assert!(!root.join("etc").exists(), "{what}");
    }
}

#[test]
fn init_refuses_a_taken_nails_before_any_write_or_nix_run() {
    for (what, make, intact) in shapes() {
        let f = fake("end\\n", true);
        make(&f.root.join(LINK));
        assert_eq!(f.run().unwrap_err().id, "init-link-taken", "{what}");
        assert_eq!(f.log(), "", "{what}");
        assert!(!f.root.join(WRAPPER).exists(), "{what}");
        assert!(!f.root.join(SBIN).exists(), "{what}");
        assert!(intact(&f.root.join(LINK)), "{what} was changed");
    }
}

#[test]
fn install_leaves_its_own_link_in_place() {
    use std::os::unix::fs::MetadataExt;
    let (_dir, root, origin) =
        taken(|p| std::os::unix::fs::symlink("usr/local/sbin/nails", p).unwrap());
    // A descriptor on the link itself keeps its inode alive, so a link removed
    // and made again cannot get the same number back.
    let flags = rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW;
    let held = rustix::fs::open(root.join(LINK), flags, rustix::fs::Mode::empty()).unwrap();
    let before = rustix::fs::fstat(&held).unwrap();
    assert_eq!(link_slot(&Top::open(&root).unwrap(), (0, 0)).unwrap(), Slot::Ours);
    install(&Top::open(&root).unwrap(), &origin, b"init program", "/nix/store/0-x").unwrap();
    let after = std::fs::symlink_metadata(root.join(LINK)).unwrap();
    assert_eq!((before.st_dev, before.st_ino), (after.dev(), after.ino()), "the link was replaced");
    assert_eq!(std::fs::read_link(root.join(LINK)).unwrap(), Path::new(LINK_TARGET));
    assert_eq!(std::fs::read(root.join(LINK)).unwrap(), b"kexec program");
}

#[test]
fn the_program_at_the_volumes_nails_gives_its_name_to_the_link() {
    // The documented first run: both programs copied to the volume's top.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let origin = root.join(LINK);
    std::fs::write(&origin, b"kexec program").unwrap();
    std::fs::write(root.join("nails-init"), b"init program").unwrap();
    let volume = Top::open(root).unwrap();
    assert_eq!(link_slot(&volume, program_id(&origin).unwrap()).unwrap(), Slot::Program);
    install(&volume, &origin, b"init program", "/nix/store/0-x").unwrap();
    assert_eq!(std::fs::read_link(&origin).unwrap(), Path::new(LINK_TARGET));
    assert_eq!(std::fs::read(&origin).unwrap(), b"kexec program");
    assert_eq!(std::fs::read(root.join(SBIN).join("nails-init")).unwrap(), b"init program");
    assert!(!root.join("nails-init").exists(), "one copy is left");
    // The next run is the installed program's, through the link.
    let installed = std::fs::canonicalize(&origin).unwrap();
    assert_eq!(installed, std::fs::canonicalize(root.join(SBIN).join("nails")).unwrap());
    install(&volume, &installed, b"init program", "/nix/store/0-x").unwrap();
    assert_eq!(std::fs::read(&origin).unwrap(), b"kexec program");
}

#[test]
fn a_new_version_copied_over_the_link_replaces_the_installed_one() {
    let (_dir, root, origin) = taken(|p| std::os::unix::fs::symlink(LINK_TARGET, p).unwrap());
    let volume = Top::open(&root).unwrap();
    install(&volume, &origin, b"init program", "/nix/store/0-x").unwrap();
    // install(1) removes the link and writes a file.
    let top = root.join(LINK);
    std::fs::remove_file(&top).unwrap();
    std::fs::write(&top, b"next program").unwrap();
    std::fs::write(root.join("nails-init"), b"next init").unwrap();
    install(&volume, &top, b"next init", "/nix/store/0-x").unwrap();
    assert_eq!(std::fs::read_link(&top).unwrap(), Path::new(LINK_TARGET));
    assert_eq!(std::fs::read(&top).unwrap(), b"next program");
    assert_eq!(std::fs::read(root.join(SBIN).join("nails-init")).unwrap(), b"next init");
}

#[test]
fn a_volume_of_the_earlier_preview_gets_the_one_name() {
    let (_dir, root, origin) = taken(|p| std::os::unix::fs::symlink(OLD_TARGET, p).unwrap());
    let sbin = root.join(SBIN);
    std::fs::create_dir_all(&sbin).unwrap();
    std::fs::write(sbin.join(OLD_PROGRAM), b"earlier program").unwrap();
    let volume = Top::open(&root).unwrap();
    assert_eq!(link_slot(&volume, (0, 0)).unwrap(), Slot::Old);
    install(&volume, &origin, b"init program", "/nix/store/0-x").unwrap();
    assert_eq!(std::fs::read_link(root.join(LINK)).unwrap(), Path::new(LINK_TARGET));
    assert_eq!(std::fs::read(root.join(LINK)).unwrap(), b"kexec program");
    assert!(!sbin.join(OLD_PROGRAM).exists(), "one name is left");
}

/// `activate` takes the link for the word that the volume is set up, so an
/// `init` that fails at any step before it leaves none, an old one included.
#[test]
fn an_install_that_fails_at_any_step_leaves_no_link() {
    use rustix::fd::AsFd;
    let finished = |root: &Path| {
        let root = nails_enter::kernel::open_root(root).unwrap();
        crate::installed::check_finished(root.as_fd()).map_err(|refusal| refusal.id)
    };
    // A directory where each step writes a file or a link stops that step.
    let steps = [
        "usr/local/sbin/nails",
        "usr/local/sbin/nails-init",
        "etc/static",
        "etc/systemd/system-shutdown",
        "etc/NIXOS",
        "usr/local/sbin/nails-kexec",
    ];
    let earlier: [fn(&Path); 2] = [|_| {}, |p| std::os::unix::fs::symlink(OLD_TARGET, p).unwrap()];
    for step in steps {
        for make in earlier {
            let (_dir, root, origin) = taken(make);
            let blocked = root.join(step);
            std::fs::create_dir_all(blocked.join("full")).unwrap();
            let volume = Top::open(&root).unwrap();
            let refused = install(&volume, &origin, b"init program", "/nix/store/0-x").unwrap_err();
            assert_eq!(refused.id, "init-install", "{step}");
            assert_eq!(finished(&root), Err("init-unfinished"), "{step}");
            std::fs::remove_dir_all(&blocked).unwrap();
            install(&volume, &origin, b"init program", "/nix/store/0-x").unwrap();
            assert_eq!(finished(&root), Ok(()), "{step}");
        }
    }
}

/// Once the link is there the volume is set up, so a clean-up that fails does
/// not refuse.
#[test]
fn a_clean_up_that_fails_after_the_link_is_no_refusal() {
    let (_dir, root, origin) = taken(|_| {});
    // Nothing to compare this copy with: the clean-up fails on it.
    std::fs::write(root.join("nails-init"), b"init program").unwrap();
    let volume = Top::open(&root).unwrap();
    assert!(crate::installed::tidy(&volume).is_err());
    put_nails_link(&volume, program_id(&origin).unwrap(), |_| Ok(())).unwrap();
    assert_eq!(std::fs::read_link(root.join(LINK)).unwrap(), Path::new(LINK_TARGET));
    assert!(root.join("nails-init").exists());
}

#[test]
fn a_name_that_appears_after_the_look_is_never_replaced() {
    // take_free_name runs once the look found the name free: what appeared in
    // between passes only when it is init's own link.
    for (what, make, intact) in shapes() {
        let (_dir, root, _) = taken(make);
        let volume = Top::open(&root).unwrap();
        let new = volume.new_link("", LINK, LINK_TARGET).unwrap();
        let refused = take_free_name(&volume, &new, (0, 0)).unwrap_err();
        assert_eq!(refused.id, "init-link-taken", "{what}");
        assert!(!root.join(&new).is_symlink(), "{what}: the new link is left");
        assert!(intact(&root.join(LINK)), "{what} was changed");
    }
    let (_dir, root, _) = taken(|p| std::os::unix::fs::symlink("usr/local/sbin/nails", p).unwrap());
    let volume = Top::open(&root).unwrap();
    let new = volume.new_link("", LINK, LINK_TARGET).unwrap();
    take_free_name(&volume, &new, (0, 0)).unwrap();
    assert_eq!(std::fs::read_link(root.join(LINK)).unwrap(), Path::new(LINK_TARGET));
}

#[test]
fn link_slot_reads_an_absent_name_as_free_and_refuses_an_unreadable_one() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(link_slot(&Top::open(dir.path()).unwrap(), (0, 0)).unwrap(), Slot::Free);
    // A top it may not search cannot be looked into: refused, not free.
    // Root searches any directory, so only another user sees the refusal.
    if rustix::process::geteuid().is_root() {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let closed = dir.path().join("closed");
    std::fs::create_dir(&closed).unwrap();
    let top = Top::open(&closed).unwrap();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let refused = link_slot(&top, (0, 0));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(refused.unwrap_err().id, "init-install");
}

/// A volume, this program and nails-init on it, and a fake `nix` that logs
/// its working directory, the names of its environment and its arguments,
/// then answers `eval` with `eval_out` (or fails, for `FAIL`) and `build`
/// with a store path.
const DECOY: &str = "$y$j9T$RUKAk59GJzIqv3KCLQGQa/$NaaU0pT01waSJjxRwLsJ92UyR0G.fDFm/xTnOPMSNM1";

struct Fake {
    _dir: tempfile::TempDir,
    root: PathBuf,
    shadow: PathBuf,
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
    let shadow = dir.path().join("shadow");
    // The decoy's root password is "decoy-pass".
    std::fs::write(&shadow, format!("root:{}:1::::::\nnobody:!:1::::::\n", DECOY)).unwrap();
    let script = format!(
        "#!/bin/sh\n\
         {{ echo \"cwd=$(pwd)\"; env | sed 's/^/env:/'; echo \"args=$*\"; }} >> {log}\n\
         case \" $* \" in\n\
         *\"#accounts \"*) [ -e {root}/failaccounts ] && exit 1; printf 'root\\nop\\n' ;;\n\
         *\"#jobs \"*) [ -e {root}/failjobs ] && exit 1; printf 'timer restic-backups-remote\\nuser-timer sync\\ndaemon cron\\n' ;;\n\
         *\" eval \"*) [ '{eval_out}' = FAIL ] && {{ echo end; exit 1; }}; printf '{eval_out}' ;;\n\
         *\" build \"*) [ -e {root}/failbuild ] && exit 1; touch result; echo /nix/store/0123abcd-nixos-system-x ;;\n\
         esac\n",
        log = log.display(),
        root = root.display()
    );
    let nix = bin.join("nix");
    nails_sys::test_support::write_executable(&nix, script, 0o755);
    Fake { _dir: dir, root, shadow, bin, log }
}

/// Marks a command as started without access times.
fn mark(command: &mut Command) {
    command.env("ISOLATED", "1");
}

impl Fake {
    /// A system whose volume is this fake's, where every step passes.
    fn system(&self) -> System {
        let root = self.root.clone();
        let volume = move |_: &Path| {
            Ok(crate::volume::Volume {
                root: root.clone(),
                dev: nails_fence::sysfs::DevNum::from_raw(0),
            })
        };
        System {
            harden: Box::new(|| Ok(())),
            may_isolate: Box::new(|| true),
            volume: Box::new(volume),
            crypt_only: Box::new(|dev| Ok((dev, 1))),
            drive: Box::new(|_, _| Ok(())),
            isolate: mark,
            signals: Box::new(|| Ok(Stop::default())),
            nix: Some(self.bin.join("nix")),
            path: Some(OsString::from(format!(
                "{}:{}",
                self.bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ))),
            space: Box::new(|_| Ok(Space { free: 20_000_000_000, total: 100_000_000_000 })),
            every: EVERY,
            ask: Box::new(|_, _| Ok(crate::password::Secret::new(b"hidden".to_vec()))),
            shadow: self.shadow.clone(),
        }
    }
    fn run_on(&self, sys: &System) -> Result<(), Refusal> {
        init_with(sys, &self.root.join("nails-kexec"), "/etc/nixos#laptop")
    }
    fn run(&self) -> Result<(), Refusal> {
        self.run_on(&self.system())
    }
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

/// A system without Nix is one to copy, and the clone takes only an empty
/// volume: the refusal comes before a byte is written.
#[test]
fn a_system_without_nix_is_refused_before_anything_is_written() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.nix = None;
    let refused = f.run_on(&sys).unwrap_err();
    assert_eq!(refused.id, "init-source");
    assert!(refused.text.contains("`init --clone`"), "{}", refused.text);
    assert!(!f.root.join(WRAPPER).exists(), "the volume was written to");
    assert_eq!(f.log(), "");
}

#[test]
fn init_runs_nix_in_the_volume_with_only_the_volume_paths() {
    let f = fake("end\\n", true);
    f.run().unwrap();
    let log = f.log();
    let root = f.root.display().to_string();
    assert_eq!(log.matches("cwd=").count(), 4, "{log}");
    for line in log.lines() {
        if let Some(cwd) = line.strip_prefix("cwd=") {
            assert_eq!(cwd, root);
        }
    }
    // Only these variables, and those the shell sets itself.
    let allowed = [
        "HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "TMPDIR",
        "NIX_CONF_DIR",
        "NIX_USER_CONF_FILES",
        "NIX_STATE_DIR",
        "PATH",
        "ISOLATED",
        "PWD",
        "OLDPWD",
        "SHLVL",
        "_",
    ];
    for line in log.lines().filter_map(|line| line.strip_prefix("env:")) {
        let name = line.split('=').next().unwrap();
        assert!(allowed.contains(&name), "{name} reached nix");
    }
    for set in [
        format!("env:NIX_STATE_DIR={root}/nix/var/nix"),
        format!("env:NIX_CONF_DIR={root}/etc/nails/init-state/conf"),
        format!("env:NIX_USER_CONF_FILES={root}/etc/nails/init-state/conf/nix.conf"),
        format!("env:HOME={root}/etc/nails/init-state/home"),
        format!("env:TMPDIR={root}/etc/nails/init-state/tmp"),
    ] {
        assert!(log.contains(&set), "{set}: {log}");
    }
    // Both runs started without access times.
    assert_eq!(log.matches("env:ISOLATED=1").count(), 4, "{log}");
    assert!(log.contains("--no-link"), "{log}");
    assert_eq!(log.matches("--option auto-allocate-uids true").count(), 4, "{log}");
    assert!(log.find(" eval ").unwrap() < log.find(" build ").unwrap(), "{log}");
    // The volume's settings NAILS' alone.
    let conf = f.root.join("etc/nails/init-state/conf");
    assert_eq!(std::fs::read_dir(&conf).unwrap().count(), 1);
    assert_eq!(std::fs::read_to_string(conf.join("nix.conf")).unwrap(), NIX_CONF);
    assert_eq!(std::fs::read(f.root.join(SBIN).join("nails-init")).unwrap(), b"init program");
}

#[test]
fn init_refuses_before_any_nix_run_without_the_init_program() {
    let f = fake("end\\n", false);
    assert_eq!(f.run().unwrap_err().id, "init-missing");
    assert_eq!(f.log(), "");
}

#[test]
fn init_does_not_build_when_a_setting_is_on_or_the_check_fails() {
    for (out, id) in
        [("boot.loader.grub.enable\\nend\\n", "init-option"), ("FAIL", "init-evaluate")]
    {
        let f = fake(out, true);
        assert_eq!(f.run().unwrap_err().id, id, "{out}");
        assert!(!f.log().contains(" build "), "{}", f.log());
        assert!(!f.root.join(SBIN).exists());
    }
}

#[test]
fn a_configuration_that_does_not_evaluate_says_so_whichever_question_met_it() {
    for mark in ["failjobs", "failaccounts"] {
        let f = fake("end\\n", true);
        std::fs::write(f.root.join(mark), b"").unwrap();
        assert_eq!(f.run().unwrap_err().id, "init-evaluate", "{mark}");
        assert!(!f.log().contains(" build "), "{}", f.log());
    }
}

#[test]
fn init_refuses_in_a_user_namespace_of_its_own_before_reading_the_volume() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.may_isolate = Box::new(|| false);
    sys.volume = Box::new(|_| panic!("the volume read"));
    assert_eq!(f.run_on(&sys).unwrap_err().id, "init-namespace");
    assert_eq!(f.log(), "");
}

#[test]
fn init_refuses_a_volume_that_is_not_dm_crypt_before_any_nix_run() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.crypt_only = Box::new(|_| Err(Refusal::new("stack-not-crypt", "plain")));
    assert_eq!(f.run_on(&sys).unwrap_err().id, "stack-not-crypt");
    assert_eq!(f.log(), "");
    assert!(!f.root.join(WRAPPER).exists());
}

#[test]
fn init_checks_the_volumes_drive_as_activate_does_before_any_nix_run() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    let disk = (nails_fence::sysfs::DevNum::from_raw(0x0103), 2);
    sys.crypt_only = Box::new(move |_| Ok(disk));
    let root = f.root.clone();
    sys.drive = Box::new(move |seen, at| {
        assert_eq!((seen, at), (disk, root.as_path()), "the stack's disk, in the volume");
        Err(Refusal::new("drive", "did not answer"))
    });
    assert_eq!(f.run_on(&sys).unwrap_err().id, "drive");
    assert_eq!(f.log(), "");
    assert!(!f.root.join(WRAPPER).exists());
}

#[test]
fn init_hardens_first_and_refuses_when_it_cannot() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.harden = Box::new(|| Err(io::Error::from(io::ErrorKind::PermissionDenied)));
    sys.may_isolate = Box::new(|| panic!("a step after the hardening"));
    assert_eq!(f.run_on(&sys).unwrap_err().id, "memory");
    assert!(System::real().path == std::env::var_os("PATH"));
}

/// Nothing on the decoy knows where the program is, so the last line of a
/// set-up names all of the command.
#[test]
fn a_set_up_ends_with_the_whole_check_command() {
    assert_eq!(check_line(Path::new("/mnt/data")), "sudo /mnt/data/nails check");
    let labelled = check_line(Path::new("/run/media/a/My Disk"));
    assert_eq!(labelled, "sudo '/run/media/a/My Disk/nails' check");
    for (source, last) in [
        (include_str!("init_nixos.rs"), "say(&format!(\"Next: run {}\", check_line(root)));"),
        (
            include_str!("clone.rs"),
            "say(&format!(\"next: run {}\", crate::init_nixos::check_line(&root)));",
        ),
    ] {
        assert!(source.contains(last), "{last}");
    }
}

#[test]
fn the_real_system_reads_the_running_one() {
    let real = System::real();
    // Unprivileged here: no namespace without access times, no device-mapper
    // control to read the volume's stack with.
    assert!(!(real.may_isolate)());
    assert!((real.crypt_only)(nails_fence::sysfs::DevNum::from_raw(0)).is_err());
    let isolate = real.isolate as *const () as usize;
    let expected: fn(&mut Command) = nails_sys::noatime::spawn_without_access_times;
    let expected = expected as *const () as usize;
    assert_eq!(isolate, expected);
}

#[test]
fn the_real_init_turns_core_files_off_first() {
    let output = crate::tests_child::child("init_nixos::tests::child_inits", "");
    assert!(output.status.success(), "{output:?}");
}

#[test]
#[ignore = "the_real_init_turns_core_files_off_first runs it in a child"]
fn child_inits() {
    if crate::tests_child::is_child() {
        let refused = init(Path::new("/nonexistent/nails-kexec"), "/etc/nixos#laptop");
        assert!(refused.is_err());
        let core = rustix::process::getrlimit(rustix::process::Resource::Core);
        assert_eq!((core.current, core.maximum), (Some(0), Some(0)));
    }
}

#[test]
fn sizes_read_in_megabytes_then_gigabytes_with_one_decimal() {
    assert_eq!(size(0), "0 MB");
    assert_eq!(size(350_000_000), "350 MB");
    assert_eq!(size(999_999_999), "999 MB");
    assert_eq!(size(1_000_000_000), "1.0 GB");
    assert_eq!(size(2_450_000_000), "2.4 GB");
    assert_eq!(size(FLOOR), "8.0 GB");
}

#[test]
fn a_volume_below_the_floor_is_refused_with_its_free_space() {
    let at = |free| enough(Space { free, total: 100_000_000_000 });
    assert!(at(FLOOR).is_ok());
    let refused = at(FLOOR - 1).unwrap_err();
    assert_eq!(refused.id, "init-space");
    assert_eq!(refused.text, "the volume has 7.9 GB free; a system needs at least 8.0 GB");
    assert_eq!(
        at(3_100_000_000).unwrap_err().text.split(';').next(),
        Some("the volume has 3.1 GB free")
    );
}

#[test]
fn a_volume_is_full_under_the_floor_or_one_percent() {
    let total = 100_000_000_000;
    assert!(full(Space { free: FULL - 1, total: 1 }));
    assert!(!full(Space { free: FULL, total: FULL }));
    assert!(full(Space { free: total / 100 - 1, total }));
    assert!(!full(Space { free: total / 100, total }));
}

/// What `f` returns, unless it runs longer than ten seconds: a loop that
/// never ends fails its test rather than hang the run.
fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(f()));
    result.recv_timeout(std::time::Duration::from_secs(10)).expect("it ended in time")
}

#[test]
fn progress_says_how_much_the_free_space_fell_until_stopped() {
    within(progress_lines);
}

fn progress_lines() {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let free = AtomicU64::new(10_000_000_000);
    let lines = Mutex::new(Vec::new());
    let read = || {
        let now = free.fetch_sub(1_200_000_000, Ordering::SeqCst) - 1_200_000_000;
        if now < 7_000_000_000 {
            stop.send(()).unwrap();
            return Err(io::Error::other("skipped"));
        }
        Ok(now)
    };
    progress(&stopped, std::time::Duration::from_millis(1), 10_000_000_000, read, |line| {
        lines.lock().unwrap().push(line.to_string())
    });
    assert_eq!(*lines.lock().unwrap(), ["  1.2 GB so far", "  2.4 GB so far"]);
    // A closed channel ends it too.
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    drop(stop);
    progress(&stopped, std::time::Duration::from_secs(3600), 0, || Ok(0), |_| panic!("a line"));
}

#[test]
fn init_refuses_a_small_volume_before_any_write_or_nix_run() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.space = Box::new(|_| Ok(Space { free: FLOOR - 1, total: FLOOR * 2 }));
    assert_eq!(f.run_on(&sys).unwrap_err().id, "init-space");
    assert_eq!(has_store(&f.root).map_err(|r| r.id), Ok(false));
    sys.space = Box::new(|_| Err(io::Error::other("no statvfs")));
    let refused = f.run_on(&sys).unwrap_err();
    assert_eq!((refused.id, refused.text.contains("no statvfs")), ("init-space", true));
    assert_eq!(f.log(), "");
    assert!(!f.root.join(WRAPPER).exists());
}

#[test]
fn a_failed_build_on_a_full_volume_says_the_space_ran_out() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let f = fake("end\\n", true);
    std::fs::write(f.root.join("failbuild"), b"").unwrap();
    assert_eq!(f.run().unwrap_err().id, "init-build");
    let mut sys = f.system();
    let first = AtomicBool::new(true);
    sys.space = Box::new(move |_| {
        let free = if first.swap(false, Ordering::SeqCst) { 9_500_000_000 } else { 1 };
        Ok(Space { free, total: 20_000_000_000 })
    });
    let refused = f.run_on(&sys).unwrap_err();
    assert_eq!(refused.id, "init-space");
    assert_eq!(refused.text, "the volume ran out of space; it had 9.5 GB free at the start");
    assert!(!f.root.join(SBIN).exists());
}

#[test]
fn the_real_system_reads_the_space_every_ten_seconds() {
    let real = System::real();
    assert_eq!(real.every, std::time::Duration::from_secs(10));
    let here = (real.space)(Path::new("/")).unwrap();
    assert!(here.total > 0 && here.free <= here.total);
    assert!((real.space)(Path::new("/nonexistent/volume")).is_err());
}

#[test]
fn a_volume_that_holds_a_store_is_not_held_to_the_floor() {
    let f = fake("end\\n", true);
    std::fs::create_dir_all(f.root.join("nix/store")).unwrap();
    assert_eq!(has_store(&f.root).map_err(|r| r.id), Ok(true));
    let mut sys = f.system();
    sys.space = Box::new(|_| Ok(Space { free: FLOOR - 1, total: FLOOR * 2 }));
    assert_ne!(f.run_on(&sys).map_err(|r| r.id), Err("init-space"));
    // A store that cannot be looked at refuses.
    let file = f.root.join("file");
    std::fs::write(&file, b"").unwrap();
    assert_eq!(has_store(&file).map_err(|r| r.id), Err("init-space"));
}

#[test]
fn init_writes_each_accounts_hash_and_lists_them_before_the_check() {
    let f = fake("end\\n", true);
    let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut sys = f.system();
    let seen = asked.clone();
    sys.ask = Box::new(move |prompt, _| {
        seen.borrow_mut().push(prompt.to_string());
        Ok(crate::password::Secret::new(b"hidden".to_vec()))
    });
    f.run_on(&sys).unwrap();
    assert_eq!(asked.borrow().len(), 4, "twice for each of root and op: {:?}", asked.borrow());
    assert!(asked.borrow()[0].contains("root") && asked.borrow()[2].contains("op"));
    for name in ["root", "op"] {
        let text = std::fs::read_to_string(f.root.join(crate::password::DIR).join(name)).unwrap();
        let hash = text.trim_end();
        assert_eq!(
            crate::password::opens(&crate::password::tests::typed("hidden"), hash),
            Some(true),
            "{name}"
        );
        assert!(!text.contains("hidden"));
    }
    let list = std::fs::read_to_string(f.root.join(WRAPPER).join("accounts.nix")).unwrap();
    assert_eq!(list, "[ \"root\" \"op\" ]\n");
    assert_eq!(
        std::fs::read_to_string(f.root.join(WRAPPER).join("passwords.nix")).unwrap(),
        PASSWORDS
    );
    let log = f.log();
    let accounts = log.find("#accounts").unwrap();
    assert!(accounts < log.find("#optionsOn").unwrap(), "{log}");
}

#[test]
fn init_refuses_the_decoys_password_a_mismatch_and_no_answer_before_any_build() {
    let answers: [&[&[u8]]; 3] = [&[b"decoy-pass", b"decoy-pass"], &[b"a", b"b"], &[]];
    for given in answers {
        let f = fake("end\\n", true);
        let mut sys = f.system();
        let queue = std::cell::RefCell::new(given.iter().map(|a| a.to_vec()).collect::<Vec<_>>());
        sys.ask = Box::new(move |_, _| {
            let mut queue = queue.borrow_mut();
            if queue.is_empty() {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            Ok(crate::password::Secret::new(queue.remove(0)))
        });
        assert_eq!(f.run_on(&sys).unwrap_err().id, "init-password", "{given:?}");
        assert!(!f.log().contains(" build "), "{}", f.log());
        assert!(!f.root.join(crate::password::DIR).join("root").exists());
    }
}

/// A repeated `init` that is refused or fails leaves the system that is there,
/// so it must leave the passwords that open it too.
#[test]
fn an_init_that_does_not_finish_leaves_the_passwords_that_are_there() {
    for (out, mark, id) in [
        ("boot.loader.grub.enable\\nend\\n", None, "init-option"),
        ("FAIL", None, "init-evaluate"),
        ("end\\n", Some("failbuild"), "init-build"),
    ] {
        let f = fake(out, true);
        let dir = f.root.join(crate::password::DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root"), b"earlier\n").unwrap();
        if let Some(mark) = mark {
            std::fs::write(f.root.join(mark), b"").unwrap();
        }
        assert_eq!(f.run().unwrap_err().id, id);
        assert_eq!(std::fs::read(dir.join("root")).unwrap(), b"earlier\n", "{id}");
        assert!(!dir.join("op").exists(), "{id}");
    }
}

/// A second `init` writes the wrapper anew, with no account and no job turned
/// off: one that starts while the first waits must not reach it.
#[test]
fn a_second_init_on_the_volume_is_refused_until_the_first_ends() {
    let f = std::rc::Rc::new(fake("end\\n", true));
    let mut sys = f.system();
    let second = f.clone();
    let seen = std::rc::Rc::new(std::cell::Cell::new(0));
    let count = seen.clone();
    sys.ask = Box::new(move |_, _| {
        let jobs = second.root.join(WRAPPER).join("jobs-list.nix");
        let before = std::fs::read(&jobs).unwrap();
        let mut other = second.system();
        other.ask = Box::new(|_, _| Err(io::Error::from(io::ErrorKind::Interrupted)));
        let refused = second.run_on(&other).unwrap_err();
        assert_eq!(refused.id, "init-write", "{refused}");
        assert!(refused.text.contains("another `init`"), "{refused}");
        assert_eq!(std::fs::read(&jobs).unwrap(), before);
        count.set(count.get() + 1);
        Ok(crate::password::Secret::new(b"hidden".to_vec()))
    });
    f.run_on(&sys).unwrap();
    assert_eq!(seen.get(), 4);
    // The first run is over, and the next one starts from what it installed.
    init_with(&f.system(), &f.root.join(LINK_TARGET), "/etc/nixos#laptop").unwrap();
}

#[test]
fn init_refuses_without_the_decoys_shadow() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.shadow = f.root.join("no-shadow");
    assert_eq!(f.run_on(&sys).unwrap_err().id, "init-password");
    assert!(!f.log().contains(" build "));
}

#[test]
fn jobs_are_read_by_kind_and_named_with_their_reason() {
    let listed = "timer restic-backups-remote\nuser-timer sync\ndaemon cron\ndaemon atd\n";
    let jobs = Jobs::parse(listed).unwrap();
    assert_eq!(jobs.timers, ["restic-backups-remote"]);
    assert_eq!(jobs.user_timers, ["sync"]);
    assert_eq!(jobs.daemons, ["cron", "atd"]);
    assert_eq!(
        jobs.nix(),
        "{ timers = [ \"restic-backups-remote\" ]; userTimers = [ \"sync\" ]; }\n"
    );
    let said = jobs.said();
    assert_eq!(said.len(), 4);
    assert!(said[0].starts_with("turned off: the timer restic-backups-remote.timer ("), "{said:?}");
    assert!(said[1].starts_with("turned off: the user timer sync.timer ("), "{said:?}");
    assert!(said[2].starts_with("turned off: cron ("), "{said:?}");
    assert!(said.iter().all(|line| line.ends_with(')')), "{said:?}");
    assert_eq!(Jobs::parse("").unwrap().nix(), "{ timers = [ ]; userTimers = [ ]; }\n");
    for bad in
        ["timer\n", "timer a b\n", "timer a\"b\n", "daemon systemd\n", "cron x\n", "timer ${x}\n"]
    {
        assert_eq!(Jobs::parse(bad).unwrap_err().id, "init-jobs", "{bad:?}");
    }
}

#[test]
fn init_names_the_jobs_and_writes_their_list_before_the_check() {
    let f = fake("end\\n", true);
    f.run().unwrap();
    let list = std::fs::read_to_string(f.root.join(WRAPPER).join("jobs-list.nix")).unwrap();
    assert_eq!(list, "{ timers = [ \"restic-backups-remote\" ]; userTimers = [ \"sync\" ]; }\n");
    assert_eq!(std::fs::read_to_string(f.root.join(WRAPPER).join("jobs.nix")).unwrap(), JOBS);
    let log = f.log();
    assert!(log.find("#jobs").unwrap() < log.find("#optionsOn").unwrap(), "{log}");
}

#[test]
fn a_refused_password_is_asked_again_and_nothing_is_written_until_all_are_taken() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    let count = std::rc::Rc::new(std::cell::Cell::new(0));
    let seen = count.clone();
    sys.ask = Box::new(move |_, _| {
        seen.set(seen.get() + 1);
        let answer: &[u8] = if seen.get() <= 2 { b"decoy-pass" } else { b"hidden" };
        Ok(crate::password::Secret::new(answer.to_vec()))
    });
    f.run_on(&sys).unwrap();
    assert_eq!(count.get(), 6, "root twice twice, op twice");
    for limit in [TRIES, TRIES + 1] {
        let f = fake("end\\n", true);
        let mut sys = f.system();
        let count = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let seen = count.clone();
        // root's answers are refused `limit` times, op's never.
        sys.ask = Box::new(move |_, _| {
            seen.set(seen.get() + 1);
            let answer: &[u8] = if seen.get() <= 2 * limit { b"decoy-pass" } else { b"hidden" };
            Ok(crate::password::Secret::new(answer.to_vec()))
        });
        let ran = f.run_on(&sys);
        assert_eq!(ran.is_ok(), limit < TRIES, "{limit}");
        if ran.is_err() {
            assert_eq!(count.get(), 2 * TRIES);
            assert!(!f.root.join(crate::password::DIR).exists());
        }
    }
}

#[test]
fn a_job_that_cannot_be_read_is_named() {
    let refusal = Jobs::parse("timer ok\ntimer a\"b\n").unwrap_err();
    assert!(refusal.text.contains("timer a\\\"b"), "{}", refusal.text);
}

#[test]
fn an_unreadable_decoy_hash_refuses_before_any_password_is_asked() {
    let f = fake("end\\n", true);
    std::fs::write(&f.shadow, "root:$1$abc$def:1::::::\n").unwrap();
    let mut sys = f.system();
    sys.ask = Box::new(|_, _| panic!("asked for a password"));
    assert_eq!(f.run_on(&sys).unwrap_err().id, "init-password");
}

#[path = "init_nixos_real_tests.rs"]
mod real;

#[test]
fn install_and_the_wrapper_never_write_through_a_link_of_the_volume() {
    for planted in ["usr", "usr/local", "etc", "etc/systemd", "etc/nails"] {
        let (dir, root, origin) = taken(|_| {});
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let path = root.join(planted);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        let installed =
            install(&Top::open(&root).unwrap(), &origin, b"init program", "/nix/store/0-x");
        let nix = Nix::new(&root).unwrap();
        let wrapped =
            write_wrapper(&Top::open(&root).unwrap(), &root, &source(), &nix, Default::default());
        assert!(installed.is_err() || wrapped.is_err(), "{planted}");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "{planted}");
    }
}

#[test]
fn install_replaces_no_file_at_a_link_of_the_system() {
    for name in ["etc/static", "etc/systemd/system-shutdown"] {
        let (_dir, root, origin) = taken(|_| {});
        std::fs::create_dir_all(root.join("etc/systemd")).unwrap();
        std::fs::write(root.join(name), b"mine").unwrap();
        let refusal =
            install(&Top::open(&root).unwrap(), &origin, b"init program", "/nix/store/0-x")
                .unwrap_err();
        assert_eq!(refusal.id, "init-install", "{name}");
        assert_eq!(std::fs::read(root.join(name)).unwrap(), b"mine", "{name}");
    }
    // A link init would not have made stays too, whatever it points at.
    for (name, text) in [
        ("etc/static", "/home/op/private"),
        ("etc/static", "../somewhere"),
        ("etc/systemd/system-shutdown", "/somewhere/else"),
        ("etc/systemd/system-shutdown", "/etc/static/systemd/system-shutdown/"),
    ] {
        let (_dir, root, origin) = taken(|_| {});
        std::fs::create_dir_all(root.join("etc/systemd")).unwrap();
        std::os::unix::fs::symlink(text, root.join(name)).unwrap();
        let refusal =
            install(&Top::open(&root).unwrap(), &origin, b"init program", "/nix/store/0-x")
                .unwrap_err();
        assert_eq!(refusal.id, "init-install", "{name} -> {text}");
        assert_eq!(std::fs::read_link(root.join(name)).unwrap(), Path::new(text));
    }
    // A second init after the system booted: its activation's etc is ours.
    let (_dir, root, origin) = taken(|_| {});
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::os::unix::fs::symlink("/nix/store/abc-etc/etc", root.join("etc/static")).unwrap();
    install(&Top::open(&root).unwrap(), &origin, b"init program", "/nix/store/0-x").unwrap();
    assert_eq!(
        std::fs::read_link(root.join("etc/static")).unwrap(),
        Path::new("/nix/store/0-x/etc")
    );
}

#[test]
fn a_signal_stops_init_with_nix_before_anything_is_installed() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.signals = Box::new(|| {
        let stop = Stop::default();
        stop.set();
        Ok(stop)
    });
    assert_eq!(f.run_on(&sys).unwrap_err().id, "cancelled");
    assert!(!f.root.join(SBIN).exists());
    let mut sys = f.system();
    sys.signals = Box::new(|| Err(io::Error::other("no handler")));
    assert_eq!(f.run_on(&sys).unwrap_err().id, "signals");
}

#[test]
fn a_signal_at_a_password_prompt_stops_init_before_the_build() {
    let f = fake("end\\n", true);
    let mut sys = f.system();
    sys.ask = Box::new(|_, stop| {
        stop.set();
        Err(io::Error::from(io::ErrorKind::Interrupted))
    });
    assert_eq!(f.run_on(&sys).unwrap_err().id, "cancelled");
    assert!(!f.log().contains(" build "), "{}", f.log());
}

/// Real mounts in a user and mount namespace (the kernel lane).
mod kernel_tests {
    use super::*;
    use nails_core::test_support::Rerun;

    /// Detaches the mount at its path when dropped, so the temporary
    /// directory beneath can be removed even after a failed assertion.
    struct Detach(PathBuf);

    impl Drop for Detach {
        fn drop(&mut self) {
            let _ = nix::mount::umount2(&self.0, nix::mount::MntFlags::MNT_DETACH);
        }
    }

    /// Red team 12-23: the volume unmounted lazily (`umount -l`) while
    /// `init` waits for the passwords. The accounts' list goes to the volume
    /// `init` holds open, the next Nix run refuses to start, and the directory
    /// under the mount point takes nothing at all, the `nails` link
    /// included. The fake Nix writes into its working directory and its
    /// state directory each run, as the real one does, so a run on the
    /// decoy would show.
    #[test]
    fn a_volume_unmounted_meanwhile_takes_the_accounts_and_the_decoy_none() {
        let name = nails_core::test_path!(
            a_volume_unmounted_meanwhile_takes_the_accounts_and_the_decoy_none
        );
        let _ = Rerun::new(name).in_user_mount_ns().run(|| {
            let f = fake("end\\n", true);
            let fake_nix = f.bin.join("nix");
            let script = std::fs::read_to_string(&fake_nix).unwrap();
            let writes = "mkdir -p \"$NIX_STATE_DIR/db\" && : > \"$NIX_STATE_DIR/db/db.sqlite\" && : > ./ran\n";
            let script = script.replacen("#!/bin/sh\n", &format!("#!/bin/sh\n{writes}"), 1);
            nails_sys::test_support::write_executable(&fake_nix, script, 0o755);
            for program in ["nails-kexec", "nails-init"] {
                std::fs::remove_file(f.root.join(program)).unwrap();
            }
            let flags = nix::mount::MsFlags::empty();
            nix::mount::mount(Some("tmpfs"), &f.root, Some("tmpfs"), flags, None::<&str>)
                .expect("a tmpfs volume");
            // The ask detaches it; this guard does when a step before fails.
            let _mounted = Detach(f.root.clone());
            let held = rustix::fs::open(&f.root, rustix::fs::OFlags::PATH, rustix::fs::Mode::empty())
                .expect("hold the volume");
            std::fs::write(f.root.join("nails-kexec"), b"kexec program").unwrap();
            std::fs::write(f.root.join("nails-init"), b"init program").unwrap();
            let mut sys = f.system();
            let root = f.root.clone();
            sys.ask = Box::new(move |_, _| {
                // The first ask unmounts; the later ones find no mount.
                let _ = nix::mount::umount2(&root, nix::mount::MntFlags::MNT_DETACH);
                Ok(crate::password::Secret::new(b"hidden".to_vec()))
            });
            let refused = f.run_on(&sys).expect_err("a Nix run on the decoy");
            assert_eq!(refused.id, "init-evaluate", "{refused}");
            let left: Vec<_> = std::fs::read_dir(&f.root).unwrap().map(|e| e.unwrap().path()).collect();
            assert!(left.is_empty(), "the decoy took {left:?}");
            use std::os::fd::AsRawFd;
            let volume = format!("/proc/self/fd/{}", held.as_raw_fd());
            let list = Path::new(&volume).join(WRAPPER).join("accounts.nix");
            let list = std::fs::read_to_string(list).expect("the volume holds the list");
            assert_eq!(list, "[ \"root\" \"op\" ]\n", "the volume took the list");
            assert!(!Path::new(&volume).join(crate::password::DIR).exists(), "no hash yet");
            let ran = Path::new(&volume).join("ran");
            assert!(ran.exists(), "the fake Nix never wrote: the test proves nothing");
        });
    }
}
