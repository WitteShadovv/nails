// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

use std::os::unix::fs::PermissionsExt;

use super::*;

fn program(root: &str) -> PathBuf {
    Path::new(root).join("gui/bin/session")
}

#[test]
fn the_install_root_is_two_levels_above_the_gui_directory() {
    assert_eq!(
        install_root(&program("/mnt/data")),
        Some(PathBuf::from("/mnt/data"))
    );
    // A bundled loader in gui/lib lies under the same root.
    assert_eq!(
        install_root(Path::new("/mnt/data/gui/lib/ld-linux-x86-64.so.2")),
        Some(PathBuf::from("/mnt/data"))
    );
    for elsewhere in [
        "/usr/bin/session",
        "/session",
        "/target/debug/session",
        "session",
    ] {
        assert_eq!(install_root(Path::new(elsewhere)), None, "{elsewhere}");
    }
    assert_eq!(
        engine_of(Path::new("/mnt/data")),
        PathBuf::from("/mnt/data/nails")
    );
}

#[test]
fn the_launchers_socket_is_used_wherever_the_window_runs() {
    let (stream, _other) = UnixStream::pair().unwrap();
    match decide(None, Some(stream), &program("/mnt/data")) {
        Start::Launcher { engine, .. } => {
            assert_eq!(engine, Some(PathBuf::from("/mnt/data/nails")))
        }
        other => panic!("{other:?}"),
    }
    // Outside a NAILS tree the pages name no engine.
    let (stream, _other) = UnixStream::pair().unwrap();
    assert!(matches!(
        decide(None, Some(stream), Path::new("/anywhere"),),
        Start::Launcher { engine: None, .. }
    ));
}

#[test]
fn a_named_engine_never_takes_standard_input_for_the_launchers_socket() {
    // On the decoy a named engine is refused: only a hidden session's menu
    // entry starts pkexec.
    let (stream, _other) = UnixStream::pair().unwrap();
    let start = decide(
        Some(PathBuf::from("/mnt/data/nails")),
        Some(stream),
        &program("/mnt/data"),
    );
    match start {
        Start::Refuse(_) => {}
        Start::Pkexec { .. } => panic!("pkexec on the decoy"),
        Start::Launcher { .. } => panic!("the socket was taken with an engine named"),
    }
}

#[test]
fn without_the_launcher_or_an_engine_the_window_opens_nothing() {
    assert!(matches!(
        decide(None, None, &program("/mnt/data")),
        Start::Refuse(_)
    ));
    assert!(matches!(
        decide_in_kexec_session(None, None, &program("/mnt/data")),
        Start::Refuse(_)
    ));
}

#[test]
fn the_refusal_names_the_line_that_opens_the_window() {
    let Start::Refuse(line) = decide(None, None, &program("/mnt/data")) else {
        panic!("not refused");
    };
    assert_eq!(
        line,
        "The window opens from a terminal: sudo /mnt/data/nails gui"
    );
    let Start::Refuse(line) = decide(
        Some(PathBuf::from("/mnt/x/nails")),
        None,
        &program("/mnt/data"),
    ) else {
        panic!("not refused");
    };
    assert_eq!(
        line,
        "The window opens from a terminal: sudo /mnt/x/nails gui"
    );
    assert_eq!(gui_line(None), "sudo <hidden volume>/nails gui");
    assert_eq!(
        gui_line(Some(Path::new("/mnt/my drive/nails"))),
        "sudo '/mnt/my drive/nails' gui"
    );
    assert_eq!(
        sudo_line(Some(Path::new("/mnt/data/nails")), "activate"),
        "sudo /mnt/data/nails activate"
    );
    assert_eq!(shell_word("it's"), r"'it'\''s'");
}

#[test]
fn pkexecs_own_exit_codes_tell_a_dismissed_dialog_from_a_missing_agent() {
    use std::os::unix::process::ExitStatusExt;
    let status = |code: i32| ExitStatus::from_raw(code << 8);
    assert_eq!(pkexec_end(status(126)), PkexecEnd::Dismissed);
    assert_eq!(pkexec_end(status(127)), PkexecEnd::NotAuthorized);
    assert_eq!(pkexec_end(status(1)), PkexecEnd::Other(Some(1)));
    assert_eq!(pkexec_end(ExitStatus::from_raw(9)), PkexecEnd::Other(None));
}

#[test]
fn only_a_set_user_id_program_of_roots_runs_as_root() {
    let pkexec = ProgramFacts {
        is_file: true,
        owner: 0,
        mode: 0o4755,
    };
    assert!(runs_as_root(pkexec));
    // NixOS's wrapper: set-user-ID, executable by everyone, readable by none.
    assert!(runs_as_root(ProgramFacts {
        mode: 0o4511,
        ..pkexec
    }));
    for (facts, why) in [
        (
            ProgramFacts {
                mode: 0o555,
                ..pkexec
            },
            "NixOS's pkexec in the store: not set-user-ID",
        ),
        (
            ProgramFacts {
                owner: 1000,
                ..pkexec
            },
            "set-user-ID to another account",
        ),
        (
            ProgramFacts {
                is_file: false,
                ..pkexec
            },
            "not a file",
        ),
        (
            ProgramFacts {
                mode: 0o4000,
                ..pkexec
            },
            "not executable",
        ),
    ] {
        assert!(!runs_as_root(facts), "{why}");
    }
}

#[test]
fn pkexec_is_looked_for_by_its_set_user_id_path_only() {
    assert_eq!(
        PKEXEC_PATHS,
        ["/run/wrappers/bin/pkexec", "/usr/bin/pkexec"]
    );
    // A program of the test's own account, even set-user-ID, and a missing
    // one are passed over, and the error names where the window looked.
    let dir = std::env::temp_dir().join(format!("nails-gui-find-pkexec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let own = dir.join("pkexec");
    std::fs::write(&own, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&own, std::fs::Permissions::from_mode(0o4755)).unwrap();
    let missing = dir.join("missing");
    let refused = find_pkexec_in(&[&own, &missing]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        refused,
        Err(format!(
            "no set-user-ID pkexec was found ({}, {})",
            own.display(),
            missing.display()
        ))
    );
    // The first that runs as root is the one: su is set-user-ID root on
    // every host the tests run on, at one of these paths.
    let su: Vec<&Path> = ["/run/wrappers/bin/su", "/usr/bin/su", "/bin/su"]
        .into_iter()
        .map(Path::new)
        .filter(|path| {
            std::fs::metadata(path).is_ok_and(|meta| meta.mode() & 0o4000 != 0 && meta.uid() == 0)
        })
        .collect();
    let first = su.first().expect("a set-user-ID su");
    assert_eq!(find_pkexec_in(&[&missing, first]), Ok(first.to_path_buf()));
}

/// The clipboard is kept only where the window's own reading at the start
/// says it runs in a hidden session: never beside the decoy's desktop.
#[test]
fn the_decoy_side_window_has_no_clipboard() {
    assert!(keeps_clipboard(true));
    assert!(!keeps_clipboard(false));
}

/// Asking the backend for no clipboard holds for the backend that starts
/// after it.
#[test]
fn a_backend_asked_for_no_clipboard_makes_none() {
    i_slint_backend_winit::without_clipboard();
    assert!(!i_slint_backend_winit::makes_clipboard());
}

/// Beside the decoy's desktop the window asks for no clipboard before it
/// opens, and the backend asked for none connects to none.
#[test]
fn the_window_opens_without_a_clipboard_where_it_keeps_none() {
    let main = include_str!("main.rs");
    let at = |text: &str| main.find(text).unwrap_or_else(|| panic!("{text}"));
    let asked = "if !launch::keeps_clipboard(kexec_session) {\n        \
                 i_slint_backend_winit::without_clipboard();";
    assert!(at(asked) < at("match open(connect, engine, kexec_session)"));
    let backend = include_str!("../../patches/i-slint-backend-winit/clipboard.rs");
    let at = |text: &str| backend.find(text).unwrap_or_else(|| panic!("{text}"));
    let none = "if !makes_clipboard() {\n        \
                return (Box::new(SilentClipboardContext), Box::new(SilentClipboardContext));";
    assert!(at(none) < at("arboard::Clipboard::new()"));
}

/// In a hidden session either, the backend's part of a copy, a cut or a
/// selection does nothing, and no other part of it calls the writer that
/// clipboard.rs defines.
#[test]
fn the_backend_writes_no_clipboard() {
    let backend = include_str!("../../patches/i-slint-backend-winit/lib.rs");
    assert!(backend.contains(
        "fn set_clipboard_text(&self, _text: &str, \
         _clipboard: i_slint_core::platform::Clipboard) {}"
    ));
    for part in [
        backend,
        include_str!("../../patches/i-slint-backend-winit/clipboard.rs"),
        include_str!("../../patches/i-slint-backend-winit/event_loop.rs"),
        include_str!("../../patches/i-slint-backend-winit/winitwindowadapter.rs"),
    ] {
        assert!(!part.contains(".set_contents("));
    }
}

/// pkexec is never asked to run an engine the desktop session could swap.
#[test]
fn an_engine_root_does_not_own_alone_is_not_handed_to_pkexec() {
    let dir = std::env::temp_dir().join(format!("nails-gui-trust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let engine = dir.join("nails");
    std::fs::write(&engine, b"").unwrap();
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o755)).unwrap();
    let own = rustix::process::getuid().as_raw();
    if own != 0 {
        let error = engine_trusted(&engine).unwrap_err();
        assert!(error.contains("must belong to root"), "{error}");
    }
    // Owned by the caller, under a directory others can write.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let error = engine_trusted_by(&engine, own).unwrap_err();
    let absent = engine_trusted(&dir.join("absent"));
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(error.starts_with(&dir.display().to_string()), "{error}");
    assert!(absent.is_err());
}

#[test]
fn in_a_kexec_session_the_menu_entry_gets_pkexec_and_the_launcher_its_socket() {
    let engine = PathBuf::from("/engine/nails");
    assert!(matches!(
        decide_in_kexec_session(Some(engine.clone()), None, &program("/engine")),
        Start::Pkexec { engine: named } if named == engine
    ));
    assert!(matches!(
        decide_in_kexec_session(
            Some(PathBuf::from("engine/nails")),
            None,
            &program("/engine")
        ),
        Start::Refuse(_)
    ));
    let (stream, _other) = UnixStream::pair().unwrap();
    assert!(matches!(
        decide_in_kexec_session(None, Some(stream), &program("/engine")),
        Start::Launcher { engine: Some(beside), .. } if beside == engine
    ));
    assert!(matches!(
        decide_in_kexec_session(None, None, &program("/engine")),
        Start::Refuse(_)
    ));
}

#[test]
fn an_unreadable_mount_table_is_no_kexec_session() {
    assert!(!kexec_session(Err("Permission denied")));
    // This test host's own root is never the session's.
    let mountinfo = std::fs::read("/proc/self/mountinfo").unwrap();
    assert!(!kexec_session(Ok(&mountinfo)));
}
