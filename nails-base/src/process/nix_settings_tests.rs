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

/// A registry as NixOS writes it for a flake-built system.
fn registry(dir: &Path, id: &str, to: &str) -> PathBuf {
    let file = dir.join(format!("{id}-registry.json"));
    let text = format!(
        r#"{{"version":2,"flakes":[{{"exact":true,"from":{{"id":"{id}","type":"indirect"}},"to":{to}}}]}}"#
    );
    std::fs::write(&file, text).unwrap();
    file
}

#[test]
fn the_search_path_is_split_as_nix_splits_it() {
    assert_eq!(
        nix_path_entries("nixpkgs=flake:nixpkgs:/a/b:x=https://h.example/t.tgz:flake:y"),
        [
            "nixpkgs=flake:nixpkgs",
            "/a/b",
            "x=https://h.example/t.tgz",
            "flake:y"
        ]
    );
    assert_eq!(
        nix_path_entries("a=channel:nixos-26.05"),
        ["a=channel:nixos-26.05"]
    );
}

#[test]
fn flake_entries_resolve_to_the_registry_path_and_the_rest_stays() {
    let lookup = |id: &str| match id {
        "nixpkgs" => Ok(PathBuf::from("/nix/store/abc-source")),
        other => Err(format!("no {other}")),
    };
    assert_eq!(
        resolve_nix_path("nixpkgs=flake:nixpkgs:/etc/x:y=/z", lookup).unwrap(),
        "nixpkgs=/nix/store/abc-source:/etc/x:y=/z"
    );
    assert_eq!(
        resolve_nix_path("a=flake:other", lookup).unwrap_err(),
        "no other"
    );
    for refused in ["flake:nixpkgs", "n=flake:github:NixOS/nixpkgs", "n=flake:"] {
        assert!(resolve_nix_path(refused, lookup).is_err(), "{refused}");
    }
}

#[test]
fn the_registry_gives_a_local_path_or_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let local = registry(
        dir.path(),
        "nixpkgs",
        r#"{"path":"/nix/store/abc-source","type":"path"}"#,
    );
    let remote = registry(
        dir.path(),
        "remote",
        r#"{"owner":"o","repo":"r","type":"github"}"#,
    );
    let missing = dir.path().join("missing.json");
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{").unwrap();
    let files = [missing.as_path(), local.as_path(), remote.as_path()];
    assert_eq!(
        registry_path(&files, "nixpkgs").unwrap(),
        PathBuf::from("/nix/store/abc-source")
    );
    assert!(
        registry_path(&files, "remote")
            .unwrap_err()
            .contains("fetch")
    );
    assert!(
        registry_path(&files, "absent")
            .unwrap_err()
            .contains("no flake registry")
    );
    assert!(registry_path(&[bad.as_path(), local.as_path()], "nixpkgs").is_err());
}

/// A flake-built decoy's `NIX_PATH=nixpkgs=flake:nixpkgs` does not resolve
/// under NAILS' settings (and reaches no network registry); resolved through
/// the decoy's registry first, the real Nix finds `<nixpkgs/nixos>` there.
#[test]
fn real_nix_finds_nixpkgs_through_a_resolved_flake_search_path() {
    let Some(path) = caller_nix() else {
        eprintln!("skipped: no nix on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let pkgs = dir.path().join("pkgs");
    std::fs::create_dir_all(pkgs.join("nixos")).unwrap();
    std::fs::write(pkgs.join("nixos/default.nix"), "{ }").unwrap();
    let to = format!(r#"{{"path":"{}","type":"path"}}"#, pkgs.display());
    let file = registry(dir.path(), "nixpkgs", &to);
    let ours = dir.path().join("ours");
    write(&ours).unwrap();
    let find = |nix_path: &str| {
        let command = ProcessCommand::caller_path("nix-instantiate")
            .search_path(path.clone())
            .args(["--find-file", "nixpkgs/nixos"])
            .set_env("HOME", dir.path())
            .set_env("NIX_PATH", nix_path)
            .nix_settings(&ours)
            .allow_in_test_runtime();
        RealProcessRunner.run_text(&command).unwrap()
    };
    let (ok, _, stderr) = find("nixpkgs=flake:nixpkgs");
    assert!(!ok, "an unresolved flake entry must not resolve: {stderr}");
    let resolved = resolve_nix_path("nixpkgs=flake:nixpkgs", |id| {
        registry_path(&[file.as_path()], id)
    })
    .unwrap();
    let (ok, stdout, stderr) = find(&resolved);
    assert!(ok, "{stderr}");
    assert_eq!(stdout.trim(), pkgs.join("nixos").display().to_string());
}
