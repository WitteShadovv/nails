// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Logging initialization for NAILS CLI
//!
//! This module initializes the tracing subscriber with a console layer on
//! stderr, filtered by the resolved verbosity and compact at the default
//! verbosity (see the `console` module). No command writes a log file.
//!
//! The console never writes to stdout, which carries the command's own output:
//! under `--json` that is the documented JSON and nothing else.

use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::cli::output::OutputSettings;

mod console;
#[cfg(test)]
mod tests;

pub(crate) use console::PANIC_TARGET;

/// Initialize the tracing subscriber from the resolved output settings: the
/// console layer on stderr, filtered by `settings.verbosity` (`-q` errors
/// only, default INFO, `-v` DEBUG, `-vv` TRACE), compact at the default
/// verbosity and full records with `-v` and `-vv`.
///
/// ANSI colour on the console layer follows `settings.color_stderr`, so pipes
/// and the journal never receive escape sequences unless `--color always` is
/// given.
pub fn init_subscriber(settings: &OutputSettings) {
    tracing_subscriber::registry()
        .with(console::layer(settings, || {
            nails_core::reporter::progress::ProgressAwareStderr
        }))
        .init();
}
