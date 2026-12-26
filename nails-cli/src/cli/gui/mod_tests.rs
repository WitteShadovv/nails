// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::OsString;
use std::path::Path;

use super::gate::{ADMITTED_DESKTOPS, Admitted, DecoyFacts, decide_on_decoy};
use super::*;
use crate::cli::{Cli, Commands};

const ENGINE: &str = "/mnt/nails";

fn decoy(persistence: &[&str], desktop: Option<&str>) -> DecoyFacts {
    DecoyFacts {
        persistence: persistence
            .iter()
            .map(|sentence| nails_core::preflight::PersistenceFinding {
                sentence: (*sentence).to_string(),
                untold: None,
            })
            .collect(),
        desktop: desktop.map(str::to_string),
        other_desktop: None,
        session_type: Some("wayland".to_string()),
        distribution: Some("debian".to_string()),
        release: Some("13".to_string()),
        unsupported: None,
        wayland_socket: true,
        disk_swaps: Vec::new(),
        noatime: true,
    }
}

/// GNOME, admitted on Debian 13 alone.
const GNOME_ON_DEBIAN: &[Admitted] = &[Admitted {
    desktop: "GNOME",
    distribution: "debian",
    release: "13",
    runs: &["1"],
}];

fn refusal(facts: &DecoyFacts, admitted: &[Admitted]) -> Refusal {
    decide_on_decoy(facts, admitted, Path::new(ENGINE)).expect_err("refused")
}

#[test]
fn the_launcher_is_a_hidden_root_command_without_arguments() {
    let cli = Cli::try_parse_checked_from(["nails", "gui"]).unwrap();
    assert!(matches!(cli.command, Commands::Gui));
    assert!(crate::cli::main_guard::requires_root(&cli.command));
    assert!(
        !super::super::command_is_mutating(&cli.command),
        "the launcher itself changes nothing"
    );
    assert!(Cli::try_parse_checked_from(["nails", "gui", "x"]).is_err());
}

#[test]
fn a_desktop_without_a_trace_test_does_not_open_on_the_decoy() {
    let mut facts = decoy(&[], Some("GNOME"));
    assert!(decide_on_decoy(&facts, ADMITTED_DESKTOPS, Path::new(ENGINE)).is_ok());
    facts.release = Some("12".to_string());
    let refused = refusal(&facts, ADMITTED_DESKTOPS);
    assert_eq!(refused.status, ExitStatus::Unsupported);
    assert_eq!(refused.status.code(), 8);
    assert_eq!(refused.body.code, "desktop_unsupported");
    assert_eq!(
        refused.body.message,
        "The window does not open on this desktop yet (GNOME in a wayland session on debian \
         12). On the decoy it opens on GNOME in a wayland session on debian 13, GNOME in a \
         wayland session on fedora 44, KDE in a wayland session on fedora 44, GNOME in a \
         wayland session on nixos 26.11, KDE in a wayland session on nixos 26.11, \
         ubuntu:GNOME in a wayland session on ubuntu 26.04. You can do everything in the \
         terminal instead.\n\
         Use: sudo /mnt/nails activate"
    );
}

#[test]
fn every_admitted_desktop_names_the_run_its_trace_test_passed_in() {
    for admitted in ADMITTED_DESKTOPS {
        assert!(
            !admitted.runs.is_empty()
                && admitted
                    .runs
                    .iter()
                    .all(|run| !run.is_empty() && run.bytes().all(|b| b.is_ascii_digit())),
            "{admitted:?} names no run id"
        );
        assert!(
            !admitted.release.is_empty() && !admitted.desktop.is_empty(),
            "{admitted:?}"
        );
    }
}

#[test]
fn an_admitted_desktop_on_an_amnesic_decoy_opens() {
    let engine = Path::new(ENGINE);
    assert!(decide_on_decoy(&decoy(&[], Some("GNOME")), GNOME_ON_DEBIAN, engine).is_ok());
    assert!(decide_on_decoy(&decoy(&[], Some("KDE")), GNOME_ON_DEBIAN, engine).is_err());
}

#[test]
fn only_exactly_what_was_tested_opens() {
    let engine = Path::new(ENGINE);
    let refused = |change: &dyn Fn(&mut DecoyFacts)| {
        let mut facts = decoy(&[], Some("GNOME"));
        change(&mut facts);
        decide_on_decoy(&facts, GNOME_ON_DEBIAN, engine).expect_err("refused")
    };
    // Another session that names GNOME too, another case, an X11 session,
    // another distribution and another release of it are all other desktops.
    for desktop in ["GNOME-Classic:GNOME", "ubuntu:GNOME", "gnome"] {
        let refusal = refused(&|f| f.desktop = Some(desktop.to_string()));
        assert!(
            refusal
                .body
                .message
                .contains(&format!("({desktop} in a wayland")),
            "{desktop}"
        );
    }
    let refusal = refused(&|f| f.session_type = Some("x11".to_string()));
    assert!(
        refusal
            .body
            .message
            .contains("GNOME in a x11 session on debian 13")
    );
    let refusal = refused(&|f| f.session_type = None);
    assert!(
        refusal
            .body
            .message
            .contains("in a XDG_SESSION_TYPE is not set session")
    );
    let refusal = refused(&|f| f.distribution = Some("ubuntu".to_string()));
    assert!(refusal.body.message.contains("on ubuntu 13"));
    let refusal = refused(&|f| f.release = Some("12".to_string()));
    assert!(refusal.body.message.contains("on debian 12"));
    assert!(
        refusal
            .body
            .message
            .contains("On the decoy it opens on GNOME in a wayland session on debian 13."),
        "{}",
        refusal.body.message
    );
    let refusal = refused(&|f| f.distribution = None);
    assert!(
        refusal
            .body
            .message
            .contains("on os-release names no ID 13")
    );
}

/// The whole `VERSION_ID` counts: a release of the same year is another one.
#[test]
fn another_release_of_the_same_year_is_not_admitted() {
    let admitted = [Admitted {
        desktop: "KDE",
        distribution: "nixos",
        release: "26.11",
        runs: &["1"],
    }];
    let mut facts = decoy(&[], Some("KDE"));
    facts.distribution = Some("nixos".to_string());
    facts.release = Some("26.11".to_string());
    assert!(decide_on_decoy(&facts, &admitted, Path::new(ENGINE)).is_ok());
    for release in ["26.05", "26", "27.05"] {
        facts.release = Some(release.to_string());
        let refused = refusal(&facts, &admitted);
        assert_eq!(refused.body.code, "desktop_unsupported");
        assert!(
            refused
                .body
                .message
                .contains(&format!("on nixos {release})")),
            "{}",
            refused.body.message
        );
    }
}

#[test]
fn an_admitted_desktop_without_a_wayland_socket_is_refused() {
    let mut facts = decoy(&[], Some("GNOME"));
    facts.wayland_socket = false;
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert_eq!(refused.status, ExitStatus::Unsupported);
    assert_eq!(refused.body.code, "no_wayland");
    assert!(refused.body.message.contains("no Wayland socket of yours"));
}

#[test]
fn an_image_based_system_is_refused_whatever_its_release() {
    let mut facts = decoy(&[], Some("GNOME"));
    facts.unsupported = Some("its VARIANT_ID, kinoite, is an image-based edition.".to_string());
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert_eq!(refused.status, ExitStatus::Unsupported);
    assert_eq!(refused.body.code, "desktop_unsupported");
    assert!(
        refused
            .body
            .message
            .contains("does not open on this kind of system: its VARIANT_ID, kinoite"),
        "{}",
        refused.body.message
    );
}

#[test]
fn only_a_hidden_session_passes_the_window_a_way_to_x11() {
    use super::gate::{Place, passes};
    for name in ["DISPLAY", "XAUTHORITY"] {
        assert!(!passes(Place::Decoy, name.as_ref()), "{name}");
        assert!(passes(Place::HiddenSession, name.as_ref()), "{name}");
    }
    assert!(passes(Place::Decoy, "WAYLAND_DISPLAY".as_ref()));
}

#[test]
fn a_swap_on_a_disk_refuses_even_an_admitted_desktop() {
    let mut facts = decoy(&[], Some("GNOME"));
    facts.disk_swaps = vec!["/dev/sda3".to_string()];
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert_eq!(refused.body.code, "decoy_swap");
    assert_eq!(refused.status, ExitStatus::PreflightRefused);
    assert_eq!(
        refused.body.message,
        "A swap on a disk is on (/dev/sda3), so the window's memory could be written to this \
         disk. Turn swap off (sudo swapoff -a) or use zram without a backing device.\nUse: sudo /mnt/nails activate"
    );
}

#[test]
fn a_launcher_that_cannot_make_the_noatime_namespace_refuses() {
    let mut facts = decoy(&[], Some("GNOME"));
    facts.noatime = false;
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert_eq!(refused.body.code, "no_noatime");
    assert!(refused.body.message.contains("every mount noatime"));
}

#[test]
fn a_persistent_decoy_refuses_even_an_admitted_desktop_and_names_each_record() {
    let facts = decoy(
        &["journald keeps a journal", "auditd is active"],
        Some("GNOME"),
    );
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert_eq!(refused.status, ExitStatus::PreflightRefused);
    assert_eq!(refused.body.code, "decoy_persistent");
    assert_eq!(
        refused.body.message,
        "This decoy keeps a record on its disk, so the window does not open here:\n\
         - journald keeps a journal\n\
         - auditd is active\n\
         Fix this first: sudo /mnt/nails check lists every finding.\n\
         Use: sudo /mnt/nails activate"
    );
}

/// A record NAILS cannot tell about refuses the window as one it found, and
/// the heading says the decoy keeps, or may keep, a record.
#[test]
fn a_record_nails_cannot_tell_about_refuses_and_says_the_decoy_may_keep_it() {
    let mut facts = decoy(&["auditd is active"], Some("GNOME"));
    facts
        .persistence
        .push(nails_core::preflight::PersistenceFinding {
            sentence: "NAILS cannot tell where systemd-journald keeps the journal".to_string(),
            untold: Some("NAILS cannot read /var/log/journal".to_string()),
        });
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert_eq!(refused.status, ExitStatus::PreflightRefused);
    assert_eq!(refused.body.code, "decoy_persistent");
    assert_eq!(
        refused.body.message,
        "This decoy keeps, or may keep, a record on its disk, so the window does not open \
         here:\n\
         - auditd is active\n\
         - NAILS cannot tell where systemd-journald keeps the journal\n\
         Fix this first: sudo /mnt/nails check lists every finding.\n\
         Use: sudo /mnt/nails activate"
    );
}

#[test]
fn a_refusal_names_every_reason_and_an_unset_desktop() {
    let mut facts = decoy(&["auditd is active"], None);
    facts.disk_swaps = vec!["/swapfile".to_string()];
    let refused = refusal(&facts, ADMITTED_DESKTOPS);
    assert_eq!(refused.body.code, "decoy_persistent");
    let message = &refused.body.message;
    assert!(
        message.contains("(XDG_CURRENT_DESKTOP is not set in a wayland"),
        "{message}"
    );
    assert!(message.contains("- auditd is active"), "{message}");
    assert!(
        message.contains("A swap on a disk is on (/swapfile)"),
        "{message}"
    );
}

#[test]
fn a_desktop_name_is_printed_without_control_characters() {
    let refused = refusal(&decoy(&[], Some("GNOME\x1b[2J")), ADMITTED_DESKTOPS);
    assert!(
        refused.body.message.contains("(GNOME?[2J in a"),
        "{}",
        refused.body.message
    );
}

#[test]
fn the_window_never_runs_as_root() {
    let root = TargetUser::for_test(0, 0, "root", "/root", "/bin/sh");
    let refused = refuse_root(root, Path::new("/mnt/my data/nails")).unwrap_err();
    assert_eq!(refused.status, ExitStatus::Config);
    assert_eq!(refused.body.code, "operator_is_root");
    assert!(
        refused
            .body
            .message
            .ends_with("Start it from your own account: sudo '/mnt/my data/nails' gui"),
        "{}",
        refused.body.message
    );
    let operator = TargetUser::for_test(1000, 100, "operator", "/home/operator", "/bin/sh");
    assert_eq!(refuse_root(operator, Path::new(ENGINE)).unwrap().uid, 1000);
}

#[test]
fn a_shell_older_than_the_session_does_not_name_its_desktop() {
    let mut facts = decoy(&[], Some("GNOME"));
    assert!(decide_on_decoy(&facts, GNOME_ON_DEBIAN, Path::new(ENGINE)).is_ok());
    facts.other_desktop = Some("KDE".to_string());
    let refused = refusal(&facts, GNOME_ON_DEBIAN);
    assert!(
        refused.body.message.contains("(KDE)"),
        "{}",
        refused.body.message
    );
}

#[test]
fn an_operator_in_the_windows_group_is_refused() {
    let of = |gid| TargetUser::for_test(1000, gid, "operator", "/home/operator", "/bin/sh");
    let groups = |text: &str| Ok(text.as_bytes().to_vec());
    let refused = refuse_window_group(of(WINDOW_GID), groups("")).unwrap_err();
    assert_eq!(refused.status, ExitStatus::Config);
    assert_eq!(refused.body.code, "operator_group");
    assert!(refused.body.message.contains("of operator is 65534"));
    let others = "root:x:0:\noperator:x:100:\nnogroup:x:65534:operators,oper\n\
                  wheel:x:10:operator\nbroken\n";
    assert_eq!(
        refuse_window_group(of(100), groups(others)).unwrap().gid,
        100
    );
    // A member may enter the group with `newgrp` and no password.
    for members in ["operator", "other,operator", "operator,other"] {
        let listed = format!("{others}nobody:x:65534:{members}\n");
        let refused = refuse_window_group(of(100), groups(&listed)).unwrap_err();
        assert_eq!(refused.body.code, "operator_group");
        assert!(refused.body.message.contains("is a member of the group"));
    }
    let unread = RealFilesystem.read_file_bytes(Path::new("/nonexistent/group"));
    let refused = refuse_window_group(of(100), unread).unwrap_err();
    assert!(refused.body.message.contains("/nonexistent/group"));
}

/// `init` moves the engine to `usr/local/sbin` of the volume and leaves a link
/// at its top, where the window's folder stays.
#[test]
fn an_installed_engine_finds_the_window_at_the_volumes_top() {
    let volume = tempfile::tempdir().unwrap();
    let engine = volume.path().join("usr/local/sbin/nails");
    let at_top = volume.path().join(WINDOW_PROGRAM);
    std::fs::create_dir_all(engine.parent().unwrap()).unwrap();
    std::fs::create_dir_all(at_top.parent().unwrap()).unwrap();
    std::fs::write(&at_top, b"").unwrap();
    assert_eq!(window_program(&engine).unwrap(), at_top);
    // One beside the engine comes first.
    let beside = engine.parent().unwrap().join(WINDOW_PROGRAM);
    std::fs::create_dir_all(beside.parent().unwrap()).unwrap();
    std::fs::write(&beside, b"").unwrap();
    assert_eq!(window_program(&engine).unwrap(), beside);
    // An engine anywhere else looks beside itself alone.
    let elsewhere = volume.path().join("usr/local/other/nails");
    assert!(window_program(&elsewhere).is_err());
}

#[test]
fn the_window_program_lies_beside_the_engine() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("nails");
    let missing = window_program(&engine).unwrap_err();
    assert_eq!(missing.body.code, "window_missing");
    assert!(
        missing
            .body
            .message
            .contains(&dir.path().join("gui/bin/session").display().to_string()),
        "{}",
        missing.body.message
    );

    std::fs::create_dir_all(dir.path().join("gui/bin/session")).unwrap();
    let not_a_file = window_program(&engine).unwrap_err();
    assert!(not_a_file.body.message.contains("it is not a file"));

    std::fs::remove_dir(dir.path().join("gui/bin/session")).unwrap();
    std::fs::write(dir.path().join("gui/bin/session"), "").unwrap();
    assert_eq!(
        window_program(&engine).unwrap(),
        dir.path().join("gui/bin/session")
    );
}

/// A link on the way to the window's program is judged where it leads, so the
/// window has to start there too: the link can be turned in between.
#[test]
fn the_window_starts_by_the_judged_path_and_not_by_a_link_to_it() {
    use crate::cli::trust::Trusted;
    let root = tempfile::tempdir().unwrap();
    let engine = root.path().join("nails");
    std::fs::write(&engine, "").unwrap();
    let judged = root.path().join("session");
    std::fs::write(&judged, "").unwrap();
    std::fs::create_dir_all(root.path().join("gui/bin")).unwrap();
    std::os::unix::fs::symlink(&judged, root.path().join(WINDOW_PROGRAM)).unwrap();
    let named = window_program(&engine).unwrap();
    assert_ne!(named, judged, "the program is found at its link");

    let files = Files::Judged {
        engine: Trusted::unjudged(&engine),
        window: vec![Trusted::unjudged(&judged)],
    };
    assert_eq!(files.window_program(named), judged);
}

#[test]
fn a_kernel_that_leaves_unreadable_programs_dumpable_is_refused() {
    for closed in ["0\n", "2\n"] {
        assert_eq!(no_dumpable_execs(&Ok(closed.to_string())), Ok(()));
    }
    for open in ["1\n", "3\n", ""] {
        let why = no_dumpable_execs(&Ok(open.to_string())).unwrap_err();
        assert!(why.contains("sysctl fs.suid_dumpable=2"), "{why}");
    }
    let unread = Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    assert!(
        no_dumpable_execs(&unread)
            .unwrap_err()
            .contains("cannot be read")
    );
}

#[test]
fn every_file_of_a_bundle_is_judged_with_its_entry() {
    let dir = tempfile::tempdir().unwrap();
    let gui = dir.path().join("gui");
    let entry = gui.join("bin/session");
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::fs::write(&entry, "").unwrap();
    // A window installed as one file has nothing else to judge.
    assert_eq!(
        bundle_files(&entry).unwrap(),
        Vec::<std::path::PathBuf>::new()
    );

    std::fs::create_dir_all(gui.join("libexec")).unwrap();
    std::fs::create_dir_all(gui.join("lib")).unwrap();
    std::fs::write(gui.join("libexec/session"), "").unwrap();
    std::fs::write(gui.join("lib/ld-linux-x86-64.so.2"), "").unwrap();
    std::fs::write(gui.join("lib/libc.so.6"), "").unwrap();
    // A link is listed too, and the judgement refuses it.
    std::os::unix::fs::symlink("/etc/passwd", gui.join("lib/libX11.so.6")).unwrap();
    assert_eq!(
        bundle_files(&entry).unwrap(),
        vec![
            gui.join("lib/ld-linux-x86-64.so.2"),
            gui.join("lib/libX11.so.6"),
            gui.join("lib/libc.so.6"),
            gui.join("libexec/session"),
        ]
    );
}

#[test]
fn the_action_written_for_the_window_matches_the_helper_command() {
    // The word of the hidden system's polkit action (`helper`).
    const HELPER_COMMAND: &str = "helper";
    // pkexec compares the action's argv1 with the word after the engine: the
    // command line the window runs must be the helper's, with no global
    // option before it.
    let cli = Cli::try_parse_checked_from(["nails", HELPER_COMMAND, "--stdio"]).unwrap();
    assert!(matches!(cli.command, Commands::Helper(ref args) if args.stdio));
    assert_eq!(
        helper_args(HelperOptions {
            config: None,
            no_log_file: false,
        })[0],
        HELPER_COMMAND
    );
}

#[test]
fn the_helper_reads_the_launchers_configuration() {
    let config = Path::new("/mnt/config/nails.toml");
    let args = helper_args(HelperOptions {
        config: Some(config),
        no_log_file: true,
    });
    assert_eq!(
        args,
        [
            "--no-log-file",
            "--config",
            "/mnt/config/nails.toml",
            "helper",
            "--stdio"
        ]
        .map(OsString::from)
    );
    let plain = helper_args(HelperOptions {
        config: None,
        no_log_file: false,
    });
    assert_eq!(plain, ["helper", "--stdio"].map(OsString::from));
}

/// The helper starts in `/`: a relative `--config` reaches it made absolute
/// against the launcher's working directory, so both ends read one file.
#[test]
fn a_relative_configuration_reaches_the_helper_as_the_launcher_read_it() {
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        absolute_config(Some(Path::new("config/nails.toml"))).unwrap(),
        Some(cwd.join("config/nails.toml"))
    );
    assert_eq!(
        absolute_config(Some(Path::new("/mnt/config/nails.toml"))).unwrap(),
        Some(PathBuf::from("/mnt/config/nails.toml"))
    );
    assert_eq!(absolute_config(None).unwrap(), None);
    let empty = absolute_config(Some(Path::new(""))).unwrap_err();
    assert_eq!(empty.status, ExitStatus::Config);
    assert_eq!(empty.body.code, "config");
}

#[test]
fn a_missing_runtime_directory_names_the_operator_and_the_way_in() {
    let operator = TargetUser::for_test(4242, 100, "operator", "/home/operator", "/bin/sh");
    let dir = tempfile::tempdir().unwrap();
    let env = RuntimeEnv::default().with_test_hooks(nails_core::runtime_env::TestHooks {
        user_runtime_base: Some(dir.path().as_os_str().to_owned()),
        ..Default::default()
    });
    let refused = runtime_dir::find(&env, &operator).unwrap_err();
    assert_eq!(refused.status, ExitStatus::Config);
    assert_eq!(refused.body.code, "no_desktop_session");
    assert!(
        refused.body.message.starts_with(&format!(
            "No desktop session of operator to open the window in: {} cannot be used (",
            dir.path().join("4242").display()
        )),
        "the message names the operator and the directory"
    );
}

#[test]
fn the_windows_own_directory_is_fresh_private_and_the_operators() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let runtime = tempfile::tempdir().unwrap();
    let operator = TargetUser::for_test(
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw(),
        "operator",
        "/home/operator",
        "/bin/sh",
    );
    let made = runtime_dir::make_own_dir(runtime.path(), &operator).unwrap();
    let other = runtime_dir::make_own_dir(runtime.path(), &operator).unwrap();
    let (first, second) = (made.path.clone(), other.path.clone());
    assert_ne!(first, second, "each window gets a directory of its own");
    assert_eq!(first.parent(), Some(runtime.path()));
    let name = first.file_name().unwrap().to_string_lossy().into_owned();
    assert_eq!(name.len(), 16, "{name}");
    assert!(name.bytes().all(|b| b.is_ascii_hexdigit()), "{name}");
    let meta = std::fs::metadata(&first).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    assert_eq!((meta.uid(), meta.gid()), (operator.uid, operator.gid));

    // A window that did not start leaves none. One that is not empty, or
    // that another directory replaced, is not the launcher's to delete.
    made.remove();
    assert!(!first.exists());
    std::fs::write(second.join("file"), "").unwrap();
    other.remove();
    assert!(second.join("file").exists());
    std::fs::rename(&second, runtime.path().join("moved")).unwrap();
    std::fs::create_dir(&second).unwrap();
    other.remove();
    assert!(second.exists());

    let gone = runtime_dir::make_own_dir(&runtime.path().join("missing"), &operator).unwrap_err();
    assert_eq!(gone.body.code, "launch_failed");
}

/// The window's directory goes to the operator: made by the launcher, handed
/// over through a handle that follows no link. An unprivileged launcher cannot
/// give it to another account, says so and leaves nothing behind; as root the
/// other account owns it.
#[test]
fn the_windows_directory_is_handed_to_the_operator_or_not_made() {
    use std::os::unix::fs::MetadataExt;
    let runtime = tempfile::tempdir().unwrap();
    let other = TargetUser::for_test(4242, 4242, "operator", "/home/operator", "/bin/sh");
    match runtime_dir::make_own_dir(runtime.path(), &other) {
        Ok(dir) => {
            assert!(nix::unistd::geteuid().is_root(), "only root hands it over");
            let meta = std::fs::metadata(&dir.path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (4242, 4242));
        }
        Err(refused) => {
            assert!(
                !nix::unistd::geteuid().is_root(),
                "{}",
                refused.body.message
            );
            assert_eq!(refused.body.code, "launch_failed");
            assert_eq!(
                std::fs::read_dir(runtime.path()).unwrap().count(),
                0,
                "a directory that was not handed over is not left behind"
            );
        }
    }
}

/// A link put where the window's directory was is never followed: the hand
/// over refuses it, so root changes the owner of nothing it points at.
#[test]
fn the_hand_over_follows_no_link() {
    let runtime = tempfile::tempdir().unwrap();
    let target = runtime.path().join("elsewhere");
    std::fs::create_dir(&target).unwrap();
    let link = runtime.path().join("swapped");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let me = TargetUser::for_test(
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw(),
        "operator",
        "/home/operator",
        "/bin/sh",
    );
    assert!(runtime_dir::hand_over(&link, &me).is_err());
    assert!(runtime_dir::hand_over(&target, &me).is_ok());
}

/// Files the desktop session could swap never start: the engine and the
/// window's program are judged before anything starts, and only a test
/// build's hook waives that.
#[test]
fn an_engine_or_window_root_does_not_own_refuses() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("nails");
    let program = dir.path().join("session");
    for file in [&engine, &program] {
        std::fs::write(file, b"").unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let refusal = trusted_files(&engine, &program, false).unwrap_err();
    assert_eq!(refusal.body.code, "untrusted_file");
    assert_eq!(refusal.status, ExitStatus::Failed);
    let missing = dir.path().join("absent");
    assert!(trusted_files(&missing, &program, false).is_err());
    let Ok(Files::Waived(waived)) = trusted_files(&engine, &program, true) else {
        panic!("a waived judgement starts the engine by its path");
    };
    assert_eq!(waived.get_program(), engine.as_os_str());
}

/// Every file of the window is judged before it opens, its two programs must
/// be closed to the account that runs them, and the kernel must keep to that.
#[test]
fn a_window_its_account_could_read_or_swap_is_refused_by_the_launcher() {
    use crate::cli::trust::Trusted;
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mode = |file: &Path, mode| {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let [engine, entry, window, loader] = [
        ("nails", 0o755),
        ("gui/bin/session", 0o711),
        ("gui/libexec/session", 0o711),
        ("gui/lib/ld-linux-x86-64.so.2", 0o755),
    ]
    .map(|(name, bits)| {
        let file = root.join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"").unwrap();
        mode(&file, bits);
        file
    });
    let judge = |swappable: Option<&Path>, dumpable: &str| {
        let open = |path: &Path| {
            if Some(path) == swappable {
                return Err(format!("{} must belong to root", path.display()));
            }
            Ok(Trusted::unjudged(path))
        };
        judged_files(&engine, &entry, open, &Ok(dumpable.to_string()))
    };
    let refused = |swappable: Option<&Path>, dumpable: &str| {
        let refusal = judge(swappable, dumpable).unwrap_err();
        assert_eq!(refusal.body.code, "untrusted_file");
        refusal.body.message
    };
    let Ok(Files::Judged { window: files, .. }) = judge(None, "2\n") else {
        panic!("root's own files, closed to the account, open");
    };
    assert_eq!(files.len(), 3);
    for file in [&engine, &entry, &window, &loader] {
        let why = refused(Some(file.as_path()), "2\n");
        assert!(why.contains(&file.display().to_string()), "{why}");
    }
    assert!(refused(None, "1\n").contains("fs.suid_dumpable=2"));
    for file in [&entry, &window] {
        mode(file, 0o755);
        let why = refused(None, "2\n");
        let fix = format!("sudo chmod go-r {}", file.display());
        assert!(why.contains(&fix), "{why}");
        mode(file, 0o711);
    }
}
