//! Tests that start the real `nix` of the caller, where there is one.

use super::*;

/// The caller's `PATH` when it holds a `nix`.
fn caller_nix() -> Option<OsString> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).any(|dir| dir.join("nix").is_file()).then_some(path)
}

/// The value of `key` the real Nix shows when started as `command` is.
fn shown(mut command: Command, key: &str) -> String {
    let output = command.arg(key).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn no_isolation(_: &mut Command) {}

/// The real Nix, started as `init` starts it, does not honour a hostile
/// nix.conf where the decoy keeps one (`XDG_CONFIG_DIRS` stands in for the
/// decoy's `/etc/xdg`, which Nix reads when the variable is unset). Without
/// `NIX_USER_CONF_FILES` the same file is read: the control.
#[test]
fn real_nix_does_not_honour_a_hostile_nix_conf_in_the_decoy_places() {
    let Some(path) = caller_nix() else {
        eprintln!("skipped: no nix on PATH");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    std::fs::create_dir(&root).unwrap();
    let hostile = dir.path().join("hostile");
    std::fs::create_dir_all(hostile.join("nix")).unwrap();
    let text = "post-build-hook = /evil/hook\nbuilders = ssh://evil\n";
    std::fs::write(hostile.join("nix/nix.conf"), text).unwrap();
    let mut nix = Nix::new(&root).unwrap();
    nix.isolate = no_isolation;
    write_wrapper(&Top::open(&root).unwrap(), &root, &source(), &nix, Default::default()).unwrap();
    let args: Vec<String> = ["--extra-experimental-features", "nix-command", "config", "show"]
        .map(str::to_string)
        .to_vec();
    let started = |nix: &Nix| {
        let mut command = nix.command(Path::new("nix"), &args, Some(path.clone()));
        command.env("XDG_CONFIG_DIRS", &hostile);
        command
    };
    let mut control = started(&nix);
    control.env_remove("NIX_USER_CONF_FILES");
    assert_eq!(shown(control, "post-build-hook"), "/evil/hook");
    assert_eq!(shown(started(&nix), "post-build-hook"), "");
    assert_eq!(shown(started(&nix), "builders"), "");
    // A setting this Nix did not know would fail here.
    for synced in ["fsync-store-paths", "sync-before-registering"] {
        assert_eq!(shown(started(&nix), synced), "true", "{synced}");
    }
}
