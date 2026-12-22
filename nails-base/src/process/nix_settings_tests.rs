// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::process::{ProcessRunner, RealProcessRunner};

/// Settings as a hostile decoy would have them: a hook that sees every built
/// path, remote builders and an extra cache.
const HOSTILE: &str = "post-build-hook = /evil/hook\n\
                       builders = ssh://evil\n\
                       extra-substituters = https://evil.example\n";

#[test]
fn writing_replaces_the_file_whole_and_the_variables_name_only_it() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir(&conf).unwrap();
    std::fs::write(conf.join(FILE), HOSTILE).unwrap();
    write(&conf).unwrap();
    assert_eq!(std::fs::read_to_string(conf.join(FILE)).unwrap(), NIX_CONF);
    let names: Vec<_> = std::fs::read_dir(&conf)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [FILE]);
    assert_eq!(
        env(&conf),
        [
            ("NIX_CONF_DIR", conf.clone()),
            ("NIX_USER_CONF_FILES", conf.join(FILE))
        ]
    );
    for hook in ["hook", "plugin", "netrc", "substituters"] {
        assert!(!NIX_CONF.contains(hook), "{hook}");
    }
}

#[test]
fn writing_fails_where_the_directory_cannot_be_made() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a-file");
    std::fs::write(&file, "").unwrap();
    assert!(write(&file.join("conf")).is_err());
}

/// The caller's `nix`, or `None` where there is none.
fn caller_nix() -> Option<std::ffi::OsString> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .any(|dir| dir.join("nix").is_file())
        .then_some(path)
}

/// `nix config show <key>` as `command` runs it, through the real runner.
fn shown(command: ProcessCommand, key: &str) -> String {
    let command = command
        .args([
            "--extra-experimental-features",
            "nix-command",
            "config",
            "show",
            key,
        ])
        .allow_in_test_runtime();
    let (ok, stdout, stderr) = RealProcessRunner.run_text(&command).unwrap();
    assert!(ok, "{stderr}");
    stdout.trim().to_string()
}

/// The real Nix, given a hostile nix.conf in every place it reads one from
/// that the runner leaves to the caller's machine (the home, the XDG
/// directories), does not honour it under NAILS' settings. Without them the
/// same files are read: the hostile settings are live, the test sees them.
#[test]
fn real_nix_does_not_honour_a_hostile_nix_conf_under_the_nails_settings() {
    let Some(path) = caller_nix() else {
        eprintln!("skipped: no nix on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let hostile = dir.path().join("hostile");
    std::fs::create_dir_all(hostile.join("nix")).unwrap();
    std::fs::write(hostile.join("nix").join(FILE), HOSTILE).unwrap();
    std::fs::write(hostile.join(FILE), HOSTILE).unwrap();
    let ours = dir.path().join("ours");
    write(&ours).unwrap();
    let decoy = || {
        ProcessCommand::caller_path("nix")
            .search_path(path.clone())
            .set_env("HOME", &hostile)
            .set_env("XDG_CONFIG_HOME", &hostile)
            .set_env("XDG_CONFIG_DIRS", &hostile)
    };
    // The controls: the decoy's /etc/nix, and the decoy's XDG directories.
    let etc = || decoy().set_env("NIX_CONF_DIR", &hostile);
    assert_eq!(shown(etc(), "post-build-hook"), "/evil/hook");
    let xdg = || decoy().set_env("NIX_CONF_DIR", &ours);
    assert_eq!(shown(xdg(), "post-build-hook"), "/evil/hook");
    // NAILS' settings: neither is read.
    for start in [etc(), xdg()] {
        let isolated = start.nix_settings(&ours);
        assert_eq!(shown(isolated.clone(), "post-build-hook"), "");
        assert_eq!(shown(isolated.clone(), "builders"), "");
        assert!(!shown(isolated, "substituters").contains("evil"));
    }
}
