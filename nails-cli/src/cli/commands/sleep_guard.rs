// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Hidden `sleep-guard` command: hold a logind inhibitor for the session.
//!
//! Not an operator-facing command. It runs from the RAM-backed runtime copy as
//! a runtime unit of the hidden session (installed in `/run` by the entry
//! transition) when `sleep_policy.mode` is `block` or `teardown`, and runs for
//! the life of the session. In `teardown` mode an imminent sleep powers the
//! machine off instead: a session kept in RAM behind a lock screen is what the
//! policy exists to prevent. It is marked `hide = true` so it never
//! appears in help, and it reads its configuration from the `/run` copy so it
//! keeps working even after the hidden volume is gone. A copy that cannot be
//! read leaves the mode untold, and so does a copy that is not there where
//! the guard runs from the runtime copy, as the session's unit runs it: the
//! guard then does what both modes do ([`sleep_guard::run_untold_guard`]).
//! In a session the guard is supervised: restarted whenever it ends, with a
//! watchdog, and powered off when it cannot be restored
//! ([`sleep_guard::supervision`]).

use std::path::{Path, PathBuf};

use nails_core::config::{Config, SleepPolicyMode};
use nails_core::preflight::checks::sleep_policy::effective_logind_sleep;
use nails_core::sleep_guard::LidSwitch;
use nails_core::{NailsError, RealFilesystem, runtime_copy, sleep_guard};

use crate::cli::output::{ExitStatus, OutputSettings};

/// What the guard guards by.
#[derive(Debug)]
enum Guarding {
    /// The mode the settings name.
    Mode(SleepPolicyMode),
    /// The settings copy cannot be read, for this reason: the mode the
    /// operator chose, `block` or `teardown` (the guard runs for no other),
    /// cannot be told.
    Untold(NailsError),
}

/// What the guard guards by, from what reading the settings copy in `/run`
/// gave: the copy's mode. A copy that is there but cannot be read leaves
/// the mode untold, and so does one that is not there where the guard runs
/// from the runtime copy (`in_session`): the session's unit runs it from
/// there, and activation installs that unit only for `block` and
/// `teardown`. A guard run elsewhere without a copy takes the mode of
/// `fallback`, the configuration file or the defaults.
fn guarding(
    copy: nails_core::Result<Option<Config>>,
    in_session: bool,
    fallback: impl FnOnce() -> Config,
) -> Guarding {
    match copy {
        Ok(Some(config)) => Guarding::Mode(config.sleep_policy.mode),
        Ok(None) if in_session => Guarding::Untold(NailsError::io(
            runtime_copy::config_copy_path(),
            std::io::Error::from(std::io::ErrorKind::NotFound),
        )),
        Ok(None) => Guarding::Mode(fallback().sleep_policy.mode),
        Err(e) => Guarding::Untold(e),
    }
}

/// Whether the guard runs from the runtime copy, as the session's unit runs
/// it, by `exe`, the running binary as the kernel names it: a binary in the
/// runtime directory, or one the kernel cannot name, since the guard then
/// cannot tell that it runs outside a session.
fn from_runtime_copy(exe: std::io::Result<PathBuf>) -> bool {
    match exe {
        Ok(exe) => exe.parent() == Some(Path::new(runtime_copy::RUNTIME_COPY_DIR)),
        Err(_) => true,
    }
}

/// What a supervised start of the guard goes on to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Supervised {
    /// Guard the session.
    Run,
    /// Guard the session, and alert the operator that the guard was down.
    RunAndAlert,
    /// The guard cannot be restored: fail closed.
    PowerOff,
}

/// What a start of the guard in a session goes on to do, by what recording
/// it in the ledger gave: the first start and a restart guard the session,
/// a restart also alerting the operator that the guard was down; a guard
/// that keeps ending is lost and powers off. A ledger that cannot be read or
/// written fails closed the same way: without its count, a guard that keeps
/// ending would be restarted for ever.
fn supervised_start(recorded: std::io::Result<sleep_guard::supervision::Start>) -> Supervised {
    use sleep_guard::supervision::Start;
    match recorded {
        Ok(Start::First) => Supervised::Run,
        Ok(Start::Restarted { before }) => {
            tracing::warn!(
                starts_before = before,
                "The sleep guard had stopped and was started again"
            );
            Supervised::RunAndAlert
        }
        Ok(Start::Lost { before }) => {
            tracing::warn!(
                starts_before = before,
                "The sleep guard keeps stopping and cannot be restored; powering off"
            );
            Supervised::PowerOff
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "Could not record the sleep guard's start; powering off"
            );
            Supervised::PowerOff
        }
    }
}

/// Alert the operator that the guard was down, through `send`, from a
/// thread of its own: the alert starts a program of the session, which may
/// wait on its storage, so it is never in the guard's way.
fn alert_restart<S>(env: &nails_core::RuntimeEnv, send: S)
where
    S: FnOnce(
            &nails_core::notification::Notification,
            &nails_core::RuntimeEnv,
        ) -> nails_core::Result<()>
        + Send
        + 'static,
{
    let env = env.clone();
    let _ = std::thread::Builder::new()
        .name("restart-alert".to_string())
        .spawn(move || {
            if let Err(e) = send(&restarted_alert(), &env) {
                tracing::warn!(error = %e, "Could not deliver the restart alert");
            }
        });
}

/// The alert for a guard started again: neutral, as every alert.
fn restarted_alert() -> nails_core::notification::Notification {
    nails_core::notification::Notification {
        title: "Sleep protection restarted".to_string(),
        body: "Sleep protection stopped for a moment and is back on. Do not suspend \
               this machine."
            .to_string(),
        urgency: "critical".to_string(),
        icon: Some("dialog-warning".to_string()),
        created_at: nails_core::time::Timestamp::now().to_rfc3339(),
    }
}

/// The time now in Unix seconds; 0 where the clock is before 1970.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Execute the sleep guard.
///
/// Reads the mirrored configuration from the `/run` copy, then holds the logind
/// inhibitors the configured mode calls for: in `block` mode the lid switch's
/// too when the session's logind would sleep on a closed lid. In `teardown`
/// mode the guard runs the bounded emergency teardown and powers the machine
/// off when the host is about to sleep. When the copy cannot be read, or is
/// not there in a session, it holds `block`'s inhibitors, and powers the
/// machine off if a sleep starts anyway, as `teardown` does.
///
/// Always exits [`ExitStatus::Ok`]. In a session its unit starts it again
/// whenever it ends, and each start is recorded
/// ([`sleep_guard::supervision`]): a restart is logged, alerted on the
/// desktop and counted in `status`, and a guard that keeps ending (an
/// unreachable bus, inhibitors logind refuses) is lost and powers off.
/// Outside a session a missing copy or an unreachable bus is a logged no-op.
pub fn execute(
    _settings: &OutputSettings,
    env: &nails_core::RuntimeEnv,
    config_override: Option<&Path>,
) -> ExitStatus {
    let filesystem = RealFilesystem;
    let in_session = from_runtime_copy(std::env::current_exe());

    // A start that hangs guards nothing and is restarted by nothing: it has a
    // deadline, from before anything that could hang it.
    let deadline = in_session.then(|| {
        use sleep_guard::supervision::{START_DEADLINE, StartDeadline};
        StartDeadline::arm(START_DEADLINE, || {
            tracing::warn!("The sleep guard did not start in time; powering off");
            super::emergency::run_hot_path_with(
                nails_teardown::whole_root::emergency::Finish::Poweroff,
            );
        })
    });
    // A start reported too late waits for the power-off under way.
    let started = move || {
        if deadline.is_some_and(|deadline| !deadline.started()) {
            loop {
                std::thread::park();
            }
        }
    };

    // In a session the guard is supervised: a frozen guard stops pinging the
    // watchdog and is restarted, and each start is recorded, so a restart is
    // told and a guard that cannot be restored powers off.
    if in_session {
        sleep_guard::supervision::ping_watchdog();
        let ledger =
            sleep_guard::supervision::starts_path(Path::new(runtime_copy::RUNTIME_COPY_DIR));
        match supervised_start(sleep_guard::supervision::record_start(&ledger, unix_now())) {
            Supervised::Run => {}
            Supervised::RunAndAlert => alert_restart(env, |alert, env| {
                nails_core::notification::send_immediate(alert, env)
            }),
            Supervised::PowerOff => {
                super::emergency::run_hot_path_with(
                    nails_teardown::whole_root::emergency::Finish::Poweroff,
                );
                return ExitStatus::Ok;
            }
        }
    }

    // Prefer the configuration mirrored into the runtime copy; the real config
    // file lives on the hidden volume, which a teardown may be racing against.
    let guarding = guarding(
        runtime_copy::read_config_copy(&filesystem),
        in_session,
        || super::load_config_or_defaults(config_override).into_config(),
    );
    match &guarding {
        Guarding::Mode(mode) if !mode.runs_guard() => {
            if in_session {
                // The unit restarts a guard that ends, and one that keeps
                // ending powers off: one with nothing to guard waits instead.
                tracing::debug!("Sleep policy runs no guard; waiting");
                started();
                loop {
                    std::thread::park();
                }
            }
            tracing::debug!("Sleep policy runs no guard; exiting");
            return ExitStatus::Ok;
        }
        Guarding::Mode(_) => {}
        Guarding::Untold(e) => tracing::warn!(
            error = %e,
            "Could not read the session's settings; holding the block inhibitors, and powering \
             off if a sleep starts anyway"
        ),
    }

    // The session's own logind configuration decides whether a closed lid
    // would sleep, and so whether `block` takes the lid switch from logind.
    let lid = if effective_logind_sleep(&filesystem).lid_switch_sleeps() {
        LidSwitch::Take
    } else {
        LidSwitch::Leave
    };

    tracing::info!(?guarding, ?lid, "Sleep guard started");

    let on_prepare_for_sleep = || {
        tracing::warn!("The host is about to sleep; powering off instead");
        super::emergency::run_hot_path_with(
            nails_teardown::whole_root::emergency::Finish::Poweroff,
        );
    };

    // Kept here too: a start that fails ends the process, which must not cut
    // short a deadline's power-off.
    let started = std::cell::Cell::new(Some(started));
    let report = || {
        if let Some(started) = started.take() {
            started();
        }
    };
    let guarded = match guarding {
        Guarding::Mode(mode) => {
            sleep_guard::run_guard(mode, lid, report, on_prepare_for_sleep)
        }
        Guarding::Untold(_) => {
            sleep_guard::run_untold_guard(lid, report, on_prepare_for_sleep)
        }
    };
    report();
    if let Err(e) = guarded {
        tracing::warn!(error = %e, "Sleep guard exiting; the session runs without sleep protection");
    }

    ExitStatus::Ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_mode(mode: SleepPolicyMode) -> Config {
        let mut config = Config::test_default();
        config.sleep_policy.mode = mode;
        config
    }

    /// The copy's mode decides, in a session or not; a guard run outside
    /// one without a copy takes the file's or the defaults', as before.
    #[test]
    fn the_copy_decides_and_outside_a_session_the_fallback_does() {
        for mode in [
            SleepPolicyMode::Warn,
            SleepPolicyMode::Block,
            SleepPolicyMode::Teardown,
        ] {
            for in_session in [true, false] {
                let read = guarding(Ok(Some(in_mode(mode))), in_session, || {
                    panic!("no fallback when the copy is read")
                });
                assert!(matches!(read, Guarding::Mode(m) if m == mode), "{read:?}");
            }
            let none = guarding(Ok(None), false, || in_mode(mode));
            assert!(matches!(none, Guarding::Mode(m) if m == mode), "{none:?}");
        }
    }

    /// The untold mode's error names the settings copy.
    fn names_the_copy(guarding: Guarding) {
        let Guarding::Untold(error) = guarding else {
            panic!("{guarding:?}");
        };
        assert!(
            error
                .to_string()
                .contains(&runtime_copy::config_copy_path().display().to_string()),
            "{error}"
        );
    }

    /// A copy that is there but cannot be read leaves the mode untold, never
    /// the defaults' warn-only mode, which runs no guard at all.
    #[test]
    fn a_copy_that_cannot_be_read_leaves_the_mode_untold() {
        for in_session in [true, false] {
            let error = NailsError::io(
                runtime_copy::config_copy_path(),
                std::io::Error::from_raw_os_error(nix::libc::EIO),
            );
            names_the_copy(guarding(Err(error), in_session, || {
                panic!("not the defaults")
            }));
        }
    }

    /// The session's unit runs the guard only for `block` and `teardown`, so
    /// in a session a copy that is not there leaves the mode untold too: the
    /// configuration beside the runtime copy is never there, and the
    /// defaults would run no guard.
    #[test]
    fn a_copy_that_is_not_there_in_a_session_leaves_the_mode_untold() {
        names_the_copy(guarding(Ok(None), true, || panic!("not the defaults")));
    }

    /// The first start and a restart guard the session; a lost guard powers
    /// off, and so does a ledger that cannot be read or written.
    #[test]
    fn a_supervised_start_guards_unless_the_guard_is_lost() {
        use sleep_guard::supervision::Start;
        assert_eq!(supervised_start(Ok(Start::First)), Supervised::Run);
        assert_eq!(
            supervised_start(Ok(Start::Restarted { before: 1 })),
            Supervised::RunAndAlert
        );
        assert_eq!(
            supervised_start(Ok(Start::Lost { before: 5 })),
            Supervised::PowerOff
        );
        assert_eq!(
            supervised_start(Err(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied
            ))),
            Supervised::PowerOff
        );
    }

    /// A full `/run`: the ledger's write fails, at the first start or a later
    /// one, and the guard powers off instead of being restarted uncounted.
    #[test]
    fn a_ledger_write_error_powers_off() {
        use sleep_guard::supervision::{record_start, record_start_with, starts_path};
        let full = |_: &Path, _: &str| Err(std::io::Error::from_raw_os_error(nix::libc::ENOSPC));
        let dir = tempfile::tempdir().unwrap();
        let ledger = starts_path(dir.path());
        assert_eq!(
            supervised_start(record_start_with(&ledger, 1000, full)),
            Supervised::PowerOff
        );
        record_start(&ledger, 1000).unwrap();
        assert_eq!(
            supervised_start(record_start_with(&ledger, 1002, full)),
            Supervised::PowerOff
        );
    }

    /// A guard that ends at once is started again every `RestartSec` (2 s):
    /// the loop ends in a power-off after at most `RESTART_LIMIT` restarts.
    #[test]
    fn the_restart_loop_is_bounded() {
        use sleep_guard::supervision::{RESTART_LIMIT, record_start, starts_path};
        let dir = tempfile::tempdir().unwrap();
        let ledger = starts_path(dir.path());
        let power_off = (0..100u64).position(|n| {
            supervised_start(record_start(&ledger, 1000 + 2 * n)) == Supervised::PowerOff
        });
        assert_eq!(power_off, Some(RESTART_LIMIT));
    }

    /// The restart alert goes through the sender it is given, once, and
    /// never reaches the host here.
    #[test]
    fn the_restart_alert_goes_through_the_given_sender() {
        let (tx, rx) = std::sync::mpsc::channel();
        alert_restart(&nails_core::RuntimeEnv::default(), move |alert, _env| {
            tx.send(alert.title.clone()).unwrap();
            Ok(())
        });
        let title = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        assert_eq!(title, "Sleep protection restarted");
    }

    /// The restart alert names nothing about the tool or the session.
    #[test]
    fn the_restart_alert_is_neutral() {
        let alert = restarted_alert();
        let text = format!("{} {}", alert.title, alert.body).to_lowercase();
        for word in ["nails", "hidden", "decoy", "emergency", "overlay", "guard"] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    /// The guard runs from the runtime copy where its binary is in the
    /// runtime directory, also once that file is replaced, and where the
    /// kernel cannot name its binary; not from anywhere else.
    #[test]
    fn the_runtime_copy_is_told_by_the_binarys_directory() {
        let runtime = Path::new(runtime_copy::RUNTIME_COPY_DIR);
        assert!(from_runtime_copy(Ok(runtime_copy::binary_copy_path())));
        assert!(from_runtime_copy(Ok(runtime.join("control (deleted)"))));
        assert!(from_runtime_copy(Err(std::io::Error::from(
            std::io::ErrorKind::NotFound
        ))));
        assert!(!from_runtime_copy(Ok(PathBuf::from("/mnt/data/nails"))));
        assert!(!from_runtime_copy(Ok(PathBuf::from(
            "/run/overlay-runtime-other/control"
        ))));
    }
}
