// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

pub mod args;
pub(crate) mod chokepoint;
pub mod commands;
pub mod early;
#[cfg(feature = "gui")]
pub mod gui;
#[cfg(feature = "gui")]
pub mod helper;
pub(crate) mod interrupt;
pub mod logging;
pub mod main_guard;
pub mod output;

// Re-export main types for convenience
pub use args::{Cli, Commands, ConfigCommand, GlobalArgs};
pub use chokepoint::{exit_code_catching_panics, install_panic_hook};
pub use logging::init_subscriber;
pub use output::{ExitStatus, OutputSettings};

/// Whether a command mutates the system and so must survive interrupting signals
/// and OOM pressure.
///
/// The mutating commands take overlays up or down and run a chain of rollback
/// guards that a signal's default action would skip, or replace the
/// configuration (`config set`, `config unset`), which must either remove its
/// new file or report the change it made; for them we install the cancellation
/// handlers and bias the process away from the OOM killer. Read-only commands
/// (`status`, `verify`, `check` and its alias `activate --dry-run`, the other
/// `config` commands) and `init` touch no live overlay, so they keep the
/// default signal behaviour, which `--json` replaces with the cancel envelope
/// ([`interrupt::report_signals_as_cancel`]).
fn command_is_mutating(command: &Commands) -> bool {
    match command {
        Commands::Activate(args) => !args.dry_run,
        Commands::Deactivate(_)
        | Commands::Emergency(_)
        | Commands::Recover(_)
        | Commands::Discard(_)
        | Commands::Config(ConfigCommand::Set { .. } | ConfigCommand::Unset { .. }) => true,
        // The window's helper runs mutating operations for as long as the
        // window lives, so it must outlive a terminal's hangup too.
        #[cfg(feature = "gui")]
        Commands::Helper(_) => true,
        _ => false,
    }
}

/// The `command` of the envelope a command that keeps the default signal
/// behaviour prints under `--json`, or `None` for one that prints none (the
/// completion script and the runtime units). `activate --dry-run` runs `check`
/// and prints its envelope.
fn envelope_command(command: &Commands) -> Option<&'static str> {
    match command {
        Commands::Activate(args) if args.dry_run => Some(output::check::COMMAND),
        Commands::Status(_) => Some("status"),
        Commands::Verify(_) => Some("verify"),
        Commands::Rehearse(_) => Some("rehearse"),
        Commands::Check(_) => Some(output::check::COMMAND),
        Commands::Init(_) => Some("init"),
        Commands::Config(_) => Some("config"),
        _ => None,
    }
}

/// Bias this process away from the OOM killer, best-effort.
///
/// Writes a negative `oom_score_adj` so that under memory pressure the kernel
/// prefers to kill a child (such as the nix evaluator) over the nails process
/// that is mid-activation; children are reset to a neutral score when they are
/// spawned. Negative values need `CAP_SYS_RESOURCE`, which a mutating command run
/// under `sudo` has, but a denial is not fatal — it only means the default
/// scoring applies — so a failure is logged and ignored.
fn lower_oom_score() {
    const PROTECTED_OOM_SCORE_ADJ: &str = "-500";
    if let Err(err) = std::fs::write("/proc/self/oom_score_adj", PROTECTED_OOM_SCORE_ADJ) {
        tracing::debug!(error = %err, "could not lower oom_score_adj; default OOM scoring applies");
    }
}

/// Disable core dumps for this process and every child it spawns, best-effort.
///
/// `main` calls this before anything else: a crash before `/var` is overlaid
/// would otherwise dump the process memory onto the decoy disk (a `core` file or
/// a systemd-coredump entry). Returns the error, if any, so `main` can log it
/// once the subscriber exists; a failure never stops the command.
pub fn disable_core_dumps() -> Option<std::io::Error> {
    nails_core::process::hardening::disable_core_dumps().err()
}

/// Execute the CLI command - extracted for testability.
///
/// `settings` are the output settings `main` resolved once from the global
/// flags; every handler renders with them and returns an [`ExitStatus`] that
/// `main` turns into the process exit code. `env` is the environment snapshot
/// `main` read once; handlers that build a manager, resolve the operator, detect
/// the session or detach take their values from it.
pub fn execute_command(
    cli: Cli,
    settings: &OutputSettings,
    env: &nails_core::RuntimeEnv,
) -> ExitStatus {
    let config = cli.global.config.as_deref();
    #[cfg(feature = "gui")]
    let no_log_file = cli.global.no_log_file;

    // Before dispatching a mutating command, install the signal handlers so an
    // interrupt rolls back cleanly instead of killing the process mid-teardown,
    // and bias the process away from the OOM killer. Both are process-wide and
    // best-effort; every other command keeps the default behaviour, except
    // that under --json a signal ends it with the one cancel envelope.
    if command_is_mutating(&cli.command) {
        nails_core::cancel::install_handlers();
        lower_oom_score();
    } else if settings.is_json()
        && let Some(command) = envelope_command(&cli.command)
    {
        interrupt::report_signals_as_cancel(command);
    }

    match cli.command {
        Commands::Activate(args) => commands::activate::execute(settings, env, &args, config),
        Commands::Deactivate(args) => commands::deactivate::execute(settings, env, &args, config),
        Commands::Emergency(args) => commands::emergency::execute(settings, env, &args, config),
        Commands::Recover(args) => commands::recover::execute(settings, env, &args, config),
        Commands::Status(args) => commands::status::execute(settings, &args, config),
        Commands::Verify(args) => commands::verify::execute(settings, env, &args, config),
        Commands::Rehearse(args) => commands::rehearse::execute(settings, env, &args, config),
        Commands::Check(args) => commands::check::execute(settings, env, &args, config),
        Commands::Init(args) => commands::init::execute(settings, &args, config),
        Commands::Discard(args) => commands::discard::execute(settings, env, &args, config),
        Commands::Config(command) => commands::config::execute(settings, config, &command),
        Commands::Completions(args) => commands::completions::execute(&args),
        Commands::Watch => commands::watch::execute(settings, env, config),
        Commands::SleepGuard => commands::sleep_guard::execute(settings, env, config),
        #[cfg(feature = "gui")]
        Commands::Helper(_) => helper::execute(env, config),
        #[cfg(feature = "gui")]
        Commands::Gui => gui::execute(
            settings,
            env,
            gui::HelperOptions {
                config,
                no_log_file,
            },
        ),
        // The transition step runs in `early::dispatch` as root; reaching clap
        // means it was not run as root (a test-hooks build has no root gate
        // before it), so it is not the step PID 1 starts. It does nothing,
        // and fails: a unit that starts it as another user then powers off
        // through its `FailureAction=` instead of switching.
        Commands::Transition => ExitStatus::NeedsRoot,
        // Likewise the read-only guard, which udev runs as root.
        Commands::GuardDevice { .. } => ExitStatus::Ok,
        // Likewise the boot-record reconcile step, which its one-shot unit runs
        // as root on the decoy's first start, and the wtmpdb writer's start.
        Commands::ReconcileRecords { .. } | Commands::BootWriter { .. } => ExitStatus::Ok,
    }
}

#[cfg(test)]
mod tests_activate;
#[cfg(test)]
mod tests_commands;
