// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Entering a hidden NixOS toplevel without touching the bootloader.
//!
//! A soft-reboot executes `/run/current-system/systemd/lib/systemd/systemd`
//! directly; NixOS's stage-2 activation does not run again. So before the
//! switch, NAILS:
//!
//! 1. builds the hidden toplevel **into the next root's store**
//!    (`nix build --store /run/nextroot`): the build reads the decoy store
//!    through the overlay's lower and writes every new path, the database
//!    included, into the overlay's upper on the hidden volume. Nothing reaches
//!    the decoy's `/nix`; the evaluation cache, the build's temporary
//!    directories and the locks of its build users (Nix's own range, locked
//!    in the next root's state) go to the hidden volume too.
//!    Nix reads only the settings NAILS writes on the hidden volume
//!    ([`settings_dir`]), never the decoy's `/etc/nix`, `/etc/xdg` or
//!    `NIX_CONFIG`: a decoy hook would otherwise see every built path. The
//!    store is local (`--store` a path, run as root): no daemon, whose
//!    settings would be the decoy's, takes part;
//! 2. runs the toplevel's `activate` chrooted into the next root, in a private
//!    mount namespace with `/dev`, `/proc` and `/sys` bound and a **fresh tmpfs
//!    at `/run`**, the way `nixos-enter` does. It writes the hidden `/etc`,
//!    users and groups into the upper and never touches the real `/run`;
//! 3. leaves the last step to the transition (in `nails-teardown`): it repoints
//!    `/run/current-system` to the hidden toplevel after every decoy unit has
//!    stopped, so PID 1 executes the hidden systemd against the hidden `/etc`.
//!    One grey-out, and the greeter already belongs to the hidden configuration.
//!
//! The way back repoints the link to the decoy toplevel recorded here. Only
//! `activate` ever runs: no `switch-to-configuration boot`, no bootloader
//! install. The hidden toplevel must run on the decoy's kernel, because the
//! modules come from `/run/booted-system`.

use crate::error::{NailsError, Result};
use crate::nixos::NixOSBuilder;
use crate::process::{ProcessCommand, ProcessRunner};
use nails_base::process::nix_settings;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The init PID 1 executes on NixOS (`SYSTEMD_BINARY_PATH`).
pub const NIXOS_INIT: &str = "/run/current-system/systemd/lib/systemd/systemd";

/// The decoy's running toplevel: where `/run/current-system` points now.
pub fn decoy_system(run: &Path) -> Option<PathBuf> {
    let link = run.join("current-system");
    std::fs::canonicalize(&link)
        .ok()
        .filter(|p| p.starts_with("/nix/store"))
}

/// The `nixpkgs=` search-path entry for a legacy build whose caller has no
/// `NIX_PATH`: root's `nixos` channel, which NixOS's default `nix.nixPath`
/// names. A login shell sets `NIX_PATH`; a systemd unit (a panic key,
/// `systemd-run`) does not, and `<nixpkgs/nixos>` would not resolve.
fn default_nixpkgs(caller_nix_path: bool, root_channel: &Path) -> Option<String> {
    (!caller_nix_path && nails_teardown::nomount::is_dir(root_channel))
        .then(|| format!("nixpkgs={}", root_channel.display()))
}

/// Where the settings Nix reads for the hidden system lie, under the hidden
/// volume's cache directory (see [`nails_base::process::nix_settings`]).
pub fn settings_dir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("nix-settings")
}

/// Write NAILS' Nix settings under `cache_dir` and return their directory.
/// Fail-closed: no Nix run for the hidden system without them.
pub fn write_settings(cache_dir: &Path) -> Result<PathBuf> {
    let dir = settings_dir(cache_dir);
    nails_base::process::nix_settings::write(&dir).map_err(|e| NailsError::io(&dir, e))?;
    Ok(dir)
}

/// The caller's `NIX_PATH`, when it holds one that is not empty.
fn caller_nix_path() -> Option<String> {
    nails_base::runtime_env::current()
        .inherited
        .iter()
        .find(|(key, value)| *key == "NIX_PATH" && !value.is_empty())
        .map(|(_, value)| value.to_string_lossy().into_owned())
}

/// The kernel image a toplevel boots, to compare the hidden toplevel's kernel
/// with the running one.
pub fn kernel_of(store_root: &Path, system: &Path) -> Option<PathBuf> {
    let inner = store_root.join(system.strip_prefix("/").unwrap_or(system));
    std::fs::read_link(inner.join("kernel")).ok()
}

/// Build users from Nix's own range: as root Nix locks a build user in its
/// state directory (`NIX_STATE_DIR`, `/nix/var/nix` when unset), which
/// `--store` does not move. The decoy's `nixbld` users would be locked in the
/// decoy's `/nix/var/nix/userpool`; these are locked in the next root's state,
/// in the overlay's upper on the hidden volume, the way `init` locks them in
/// the volume's.
const OWN_UIDS: [&str; 3] = ["--option", "auto-allocate-uids", "true"];

/// The build's temporary directory, `tmp` under `cache_dir` on the hidden
/// volume, made root's alone: Nix makes each build's directory under
/// `TMPDIR` (`/tmp` when unset, the decoy's).
fn build_tmp(cache_dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let tmp = cache_dir.join("tmp");
    match std::fs::DirBuilder::new().mode(0o700).create(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(NailsError::io(&tmp, e)),
    }
    let kind =
        nails_teardown::nomount::file_type(&tmp, false).map_err(|e| NailsError::io(&tmp, e))?;
    if kind != Some(rustix::fs::FileType::Directory) {
        return Err(NailsError::InvalidState(format!(
            "{} is no directory: the hidden build needs it for its temporary files",
            tmp.display()
        )));
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| NailsError::io(&tmp, e))?;
    Ok(tmp)
}

/// Build the hidden toplevel described by `builder` into the store of the
/// next root at `store_root`, with the settings in `settings` (see
/// [`write_settings`]) only. Returns the toplevel's store path.
pub fn build_into(
    runner: &dyn ProcessRunner,
    builder: &NixOSBuilder,
    store_root: &Path,
    cache_dir: &Path,
    settings: &Path,
) -> Result<PathBuf> {
    std::fs::create_dir_all(cache_dir).map_err(|e| NailsError::io(cache_dir, e))?;
    let tmp = build_tmp(cache_dir)?;
    let store = store_root.to_string_lossy().into_owned();
    let command = match builder.legacy_config() {
        None => {
            let installable = builder.toplevel_installable()?;
            ProcessCommand::caller_path("nix").args([
                "--extra-experimental-features",
                "nix-command flakes auto-allocate-uids",
                "build",
                "--store",
                &store,
                &installable,
                "--no-link",
                "--print-out-paths",
                "--no-update-lock-file",
                "--impure",
            ])
        }
        Some(config) => {
            // The configuration as the hidden root will see it: the decoy's
            // file through the overlay, its hardware-configuration.nix the
            // hidden one in the upper.
            let in_root = store_root.join(config.strip_prefix("/").unwrap_or(config));
            let command = ProcessCommand::caller_path("nix-build")
                .args([
                    "--extra-experimental-features",
                    "auto-allocate-uids",
                    "--store",
                    &store,
                    "<nixpkgs/nixos>",
                    "-A",
                    "system",
                    "--no-out-link",
                ])
                .arg("-I")
                .arg(format!("nixos-config={}", in_root.display()));
            // The caller's search path, its `flake:` entries resolved through
            // the decoy's registry: Nix runs without the decoy's settings,
            // so it could not resolve them itself (see `nix_settings`).
            let caller_nix_path = caller_nix_path();
            let command = match &caller_nix_path {
                Some(nix_path) => {
                    let registries: Vec<&Path> = nix_settings::DECOY_REGISTRIES
                        .iter()
                        .map(Path::new)
                        .collect();
                    let resolved = nix_settings::resolve_nix_path(nix_path, |id| {
                        nix_settings::registry_path(&registries, id)
                    })
                    .map_err(|e| {
                        NailsError::NixOSError(format!(
                            "building the hidden NixOS system needs its search path: {e}"
                        ))
                    })?;
                    command.set_env("NIX_PATH", resolved)
                }
                None => command,
            };
            match default_nixpkgs(
                caller_nix_path.is_some(),
                Path::new(nails_base::constants::NIXOS_ROOT_CHANNEL),
            ) {
                Some(nixpkgs) => command.arg("-I").arg(nixpkgs),
                None => command,
            }
        }
    }
    .args(OWN_UIDS)
    .set_env("XDG_CACHE_HOME", cache_dir)
    .set_env("HOME", cache_dir)
    .set_env("TMPDIR", &tmp)
    .set_env("NIX_STATE_DIR", store_root.join("nix/var/nix"))
    .nix_settings(settings)
    .allow_in_test_runtime();
    let (ok, stdout, stderr) = runner.run_streaming_text(
        &command,
        crate::process::run::BUILD_PROGRESS_INTERVAL,
        &mut |elapsed, last| crate::reporter::progress::heartbeat("building", elapsed, last),
    )?;
    if !ok {
        return Err(NailsError::NixOSError(format!(
            "building the hidden NixOS system failed: {}",
            build_error(&stderr)
        )));
    }
    stdout
        .lines()
        .map(str::trim)
        .rfind(|l| l.starts_with("/nix/store/"))
        .map(PathBuf::from)
        .ok_or_else(|| NailsError::NixOSError("the build printed no store path".to_string()))
}

/// Refuse a hidden NixOS build when the hidden volume holding `upper` has less
/// than `floor_mb` free: the store delta of a full build is often several GB.
pub fn ensure_build_space(upper: &Path, floor_mb: u64) -> Result<()> {
    let stat = rustix::fs::statvfs(upper).map_err(|e| NailsError::io(upper, e.into()))?;
    let available_mb = stat.f_bavail.saturating_mul(stat.f_frsize) / (1024 * 1024);
    if available_mb < floor_mb {
        return Err(NailsError::InvalidState(format!(
            "the hidden volume has {available_mb} MB free; the hidden NixOS build needs \
             {floor_mb} MB (rebuild_space_mb)"
        )));
    }
    Ok(())
}

/// Why a build failed, from its output: nix's last `error:` and what
/// follows it up to the `nix log` hint (the build log tail included), else the
/// last line.
fn build_error(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    match lines.iter().rposition(|l| l.starts_with("error:")) {
        Some(start) => lines[start..]
            .iter()
            .take_while(|l| !l.starts_with("For full logs"))
            .copied()
            .collect::<Vec<_>>()
            .join(" / "),
        None => lines.last().copied().unwrap_or("no output").to_string(),
    }
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| NailsError::InvalidArgument(format!("NUL in {}", path.display())))
}

/// Run `<system>/activate` chrooted into `root`, in a private mount namespace
/// with `/dev`, `/proc`, `/sys` bound and a fresh tmpfs at `/run`. Nothing it
/// mounts is visible outside the child.
///
/// The script runs in a process group of its own with SIGINT, SIGTERM and
/// SIGHUP ignored: a Ctrl+C on the terminal reaches the whole foreground
/// group, and an activation killed halfway would leave the hidden `/etc` half
/// written. It runs to its end; the cancel takes effect at the next step.
///
/// A script that fails does not refuse the entry, as `nixos-enter` tolerates
/// it too, but its failure comes back ([`setup_failure`]) for the operator to
/// see: some of the hidden system may not be set up.
#[allow(unsafe_code)]
pub fn activate_in(root: &Path, system: &Path) -> Result<Option<String>> {
    use std::os::unix::process::CommandExt;
    let activate = system.join("activate");
    let inner = root.join(activate.strip_prefix("/").unwrap_or(&activate));
    if !nails_teardown::nomount::is_file(&inner) {
        return Err(NailsError::NixOSError(format!(
            "{} has no activate script in the next root",
            system.display()
        )));
    }
    // Everything the child touches is prepared here: no allocation after fork.
    let root_c = c_path(root)?;
    let binds: Vec<(CString, CString)> = ["dev", "proc", "sys"]
        .iter()
        .map(|d| Ok((c_path(&Path::new("/").join(d))?, c_path(&root.join(d))?)))
        .collect::<Result<_>>()?;
    let run_c = c_path(&root.join("run"))?;
    let slash = c_path(Path::new("/"))?;
    let tmpfs = c_path(Path::new("tmpfs"))?;
    let mode = c_path(Path::new("mode=0755"))?;

    let mut command = std::process::Command::new(&activate);
    command
        .env_clear()
        .env("PATH", system.join("sw/bin"))
        .env(
            "LOCALE_ARCHIVE",
            system.join("sw/lib/locale/locale-archive"),
        )
        .env("IN_NIXOS_ENTER", "1")
        .stdin(std::process::Stdio::null())
        .process_group(0);
    nails_teardown::whole_root::tools::ignore_stop_signals(&mut command);
    // SAFETY: the closure runs in the forked child before exec and only makes
    // raw syscalls (unshare, mount, chroot, chdir) on CStrings prepared above.
    unsafe {
        command.pre_exec(move || {
            use rustix::mount::{MountFlags, MountPropagationFlags};
            rustix::thread::unshare_unsafe(rustix::thread::UnshareFlags::NEWNS)?;
            rustix::mount::mount_change(
                slash.as_c_str(),
                MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
            )?;
            for (source, target) in &binds {
                rustix::mount::mount_bind_recursive(source.as_c_str(), target.as_c_str())?;
            }
            rustix::mount::mount(
                tmpfs.as_c_str(),
                run_c.as_c_str(),
                tmpfs.as_c_str(),
                MountFlags::NOSUID | MountFlags::NODEV,
                mode.as_c_str(),
            )?;
            rustix::process::chroot(root_c.as_c_str())?;
            rustix::process::chdir(slash.as_c_str())?;
            Ok(())
        });
    }
    let output = command.output().map_err(|e| NailsError::io(&activate, e))?;
    if output.status.success() {
        return Ok(None);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    tracing::warn!(
        status = ?output.status.code(),
        stderr = %stderr.lines().rev().take(5).collect::<Vec<_>>().join(" | "),
        "the hidden system's activation reported errors (as nixos-enter tolerates)"
    );
    Ok(Some(setup_failure(output.status.code(), &stderr)))
}

/// The most characters of the script's last line a failure quotes.
const FAILURE_QUOTE: usize = 200;

/// Why the hidden system's setup script (`activate`) failed: its exit status
/// (or the signal that ended it) and its last non-empty line of output, cut
/// to [`FAILURE_QUOTE`] characters.
pub fn setup_failure(code: Option<i32>, stderr: &str) -> String {
    let status = code.map_or_else(
        || "was ended by a signal".to_string(),
        |code| format!("exited with status {code}"),
    );
    match stderr.lines().map(str::trim).rfind(|l| !l.is_empty()) {
        Some(last) => {
            let mut quote: String = last.chars().take(FAILURE_QUOTE).collect();
            if quote.len() < last.len() {
                quote.push_str("...");
            }
            format!("{status}, last saying: {quote}")
        }
        None => status,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_is_refused_below_the_space_floor() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_build_space(dir.path(), 0).is_ok());
        let error = ensure_build_space(dir.path(), u64::MAX).unwrap_err();
        assert!(error.to_string().contains("rebuild_space_mb"), "{error}");
    }

    #[test]
    fn a_failed_build_reports_nix_error_line_not_the_log_hint() {
        let stderr = "error: Cannot build '/nix/store/x.drv'.\n       Reason: builder failed with exit code 127.\n       > bash: sleep: command not found\n       For full logs, run:\n         nix log /nix/store/x.drv\n";
        assert_eq!(
            build_error(stderr),
            "error: Cannot build '/nix/store/x.drv'. / Reason: builder failed with exit code \
             127. / > bash: sleep: command not found"
        );
        assert_eq!(build_error("warning: a\nlast\n\n"), "last");
        assert_eq!(build_error(""), "no output");
    }

    #[test]
    fn the_decoy_system_is_the_resolved_current_system_link_in_the_store_only() {
        let run = tempfile::tempdir().unwrap();
        assert_eq!(decoy_system(run.path()), None);
        let target = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(target.path(), run.path().join("current-system")).unwrap();
        // Outside /nix/store: not a NixOS toplevel.
        assert_eq!(decoy_system(run.path()), None);
    }

    #[test]
    fn without_a_caller_nix_path_the_root_channel_supplies_nixpkgs() {
        let channel = tempfile::tempdir().unwrap();
        assert_eq!(
            default_nixpkgs(false, channel.path()),
            Some(format!("nixpkgs={}", channel.path().display()))
        );
        // The caller's NIX_PATH wins, and a host without the channel adds nothing.
        assert_eq!(default_nixpkgs(true, channel.path()), None);
        assert_eq!(
            default_nixpkgs(false, &channel.path().join("missing")),
            None
        );
    }

    /// Records every command and fails it.
    #[derive(Default)]
    struct Recorder(std::cell::RefCell<Vec<String>>);

    impl ProcessRunner for Recorder {
        fn run(&self, command: &ProcessCommand) -> Result<std::process::Output> {
            use std::os::unix::process::ExitStatusExt;
            self.0.borrow_mut().push(format!("{command:?}"));
            Ok(std::process::Output {
                status: std::process::ExitStatus::from_raw(1 << 8),
                stdout: Vec::new(),
                stderr: b"error: recorded".to_vec(),
            })
        }
    }

    /// Every Nix run for the hidden system, the build in both modes, the
    /// store check and the closure query, reads NAILS' settings on the hidden
    /// volume only: the decoy's `/etc/nix`, `/etc/xdg` and `NIX_CONFIG` never.
    #[test]
    fn every_nix_run_for_the_hidden_system_reads_only_the_nails_settings() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let settings = write_settings(&cache).unwrap();
        assert_eq!(settings, cache.join("nix-settings"));
        let conf = nails_base::process::nix_settings::file(&settings);
        assert_eq!(
            std::fs::read_to_string(&conf).unwrap(),
            nails_base::process::nix_settings::NIX_CONF
        );
        let runner = Recorder::default();
        let root = dir.path().join("nextroot");
        let flake = NixOSBuilder::new_with_flake_ref("/etc/nixos#host".to_string());
        let legacy = NixOSBuilder::new_legacy(PathBuf::from("/etc/nixos/configuration.nix"));
        for builder in [flake, legacy] {
            assert!(build_into(&runner, &builder, &root, &cache, &settings).is_err());
        }
        assert!(!super::super::store::forget_vanished(
            &runner, &root, &settings
        ));
        assert!(
            super::super::store::closure(&runner, &root, Path::new("/nix/store/x"), &settings)
                .is_err()
        );
        let calls = runner.0.borrow();
        assert_eq!(calls.len(), 4, "{calls:?}");
        let dir_set = format!("(\"NIX_CONF_DIR\", {:?})", settings.as_os_str());
        let files_set = format!("(\"NIX_USER_CONF_FILES\", {:?})", conf.as_os_str());
        for call in calls.iter() {
            assert!(call.contains(&dir_set), "{call}");
            assert!(call.contains(&files_set), "{call}");
            assert!(!call.contains("NIX_CONFIG"), "{call}");
        }
    }

    /// Red team 12-23: Nix made `/nix/var/nix/userpool/<uid>` and
    /// `/tmp/nix-build-*` on the decoy. Both builds lock their build users
    /// in the next root's state and make their directories on the hidden
    /// volume.
    #[test]
    fn the_hidden_build_keeps_its_build_users_and_directories_off_the_decoy() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let settings = write_settings(&cache).unwrap();
        let runner = Recorder::default();
        let root = dir.path().join("nextroot");
        let flake = NixOSBuilder::new_with_flake_ref("/etc/nixos#host".to_string());
        let legacy = NixOSBuilder::new_legacy(PathBuf::from("/etc/nixos/configuration.nix"));
        for builder in [flake, legacy] {
            assert!(build_into(&runner, &builder, &root, &cache, &settings).is_err());
        }
        let tmp = cache.join("tmp");
        let mode = std::fs::metadata(&tmp).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let tmp_set = format!("(\"TMPDIR\", {:?})", tmp.as_os_str());
        let state = root.join("nix/var/nix");
        let state_set = format!("(\"NIX_STATE_DIR\", {:?})", state.as_os_str());
        let calls = runner.0.borrow();
        assert_eq!(calls.len(), 2, "{calls:?}");
        for call in calls.iter() {
            assert!(call.contains(&tmp_set), "{call}");
            assert!(call.contains(&state_set), "{call}");
            assert!(call.contains("auto-allocate-uids"), "{call}");
            assert!(
                call.contains("\"--option\", \"auto-allocate-uids\", \"true\""),
                "{call}"
            );
        }
        // Whatever stands at the directory's name refuses before any run.
        let linked = dir.path().join("linked-cache");
        std::fs::create_dir(&linked).unwrap();
        std::os::unix::fs::symlink(dir.path(), linked.join("tmp")).unwrap();
        let builder = NixOSBuilder::new_with_flake_ref("/etc/nixos#host".to_string());
        assert!(build_into(&runner, &builder, &root, &linked, &settings).is_err());
        assert_eq!(
            runner.0.borrow().len(),
            2,
            "no run with a link for its directory"
        );
    }

    #[test]
    fn the_settings_are_refused_where_they_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cache");
        std::fs::write(&file, "").unwrap();
        assert!(write_settings(&file).is_err());
    }

    #[test]
    fn an_activation_without_a_script_is_refused_before_any_fork() {
        let root = tempfile::tempdir().unwrap();
        let error = activate_in(root.path(), Path::new("/nix/store/x-nixos-system")).unwrap_err();
        assert!(error.to_string().contains("no activate script"), "{error}");
    }

    #[test]
    fn a_setup_failure_names_the_status_and_the_last_line() {
        assert_eq!(
            setup_failure(Some(4), "one\nwarning: two\n\n"),
            "exited with status 4, last saying: warning: two"
        );
        assert_eq!(setup_failure(None, ""), "was ended by a signal");
        let long = "x".repeat(FAILURE_QUOTE + 5);
        assert_eq!(
            setup_failure(Some(1), &long),
            format!(
                "exited with status 1, last saying: {}...",
                "x".repeat(FAILURE_QUOTE)
            )
        );
    }
}
