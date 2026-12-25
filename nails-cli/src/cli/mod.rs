// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

pub mod args;
pub(crate) mod chokepoint;
pub mod commands;
#[cfg(feature = "gui")]
pub mod gui;
#[cfg(feature = "gui")]
pub mod helper;
pub(crate) mod interrupt;
pub mod logging;
pub mod main_guard;
pub mod output;
#[cfg(feature = "gui")]
pub(crate) mod trust;

// Re-export main types for convenience
pub use args::{Cli, Commands, ConfigCommand, GlobalArgs};
pub use chokepoint::{exit_code_catching_panics, install_panic_hook};
pub use logging::init_subscriber;
pub use output::{ExitStatus, OutputSettings};
#[cfg(feature = "gui")]
pub use trust::find_own_file;

/// Whether a command mutates the system and so must survive interrupting signals
/// and OOM pressure: `config set` and `config unset`, which must either remove
/// their new file or report the change they made, and the window's helper,
/// which runs operations for as long as the window lives. Every other command
/// keeps the default signal behaviour, which `--json` replaces with the cancel
/// envelope ([`interrupt::report_signals_as_cancel`]).
fn command_is_mutating(command: &Commands) -> bool {
    match command {
        Commands::Config(ConfigCommand::Set { .. } | ConfigCommand::Unset { .. }) => true,
        #[cfg(feature = "gui")]
        Commands::Helper(_) => true,
        _ => false,
    }
}

/// The `command` of the envelope a command that keeps the default signal
/// behaviour prints under `--json`, or `None` for one that prints none.
fn envelope_command(command: &Commands) -> Option<&'static str> {
    match command {
        Commands::Verify(_) => Some("verify"),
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
/// once the subscriber exists; the entry's verbs refuse on it
/// (`nails_kexec::entry::run`), and it stops no other command.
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
        // The entry reads its own lines before clap runs (main.rs): one that
        // reaches here is a line the entry did not take.
        Commands::Activate(_)
        | Commands::Check(_)
        | Commands::Deactivate
        | Commands::Emergency
        | Commands::Status
        | Commands::Init(_)
        | Commands::Media
        | Commands::Unfence { .. }
        | Commands::Update(_)
        | Commands::Listen
        | Commands::Guard
        | Commands::Refence => {
            eprintln!("{}", nails_kexec::cli::USAGE);
            ExitStatus::Usage
        }
        Commands::Verify(args) => commands::verify::execute(settings, env, &args, config),
        Commands::Config(command) => commands::config::execute(settings, config, &command),
        Commands::Completions(args) => commands::completions::execute(&args),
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
    }
}

#[cfg(test)]
mod tests_commands;
