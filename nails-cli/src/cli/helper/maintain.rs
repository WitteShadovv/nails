// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `verify` for the window.
//!
//! It runs the CLI's own handler under `--json`, so the window gets the
//! CLI's envelope and exit code. The paths it takes come from the window and
//! reach the engine as the CLI's arguments would; the decoder has checked that
//! each is absolute and holds no control character.

use std::path::{Path, PathBuf};

use nails_api::protocol::VerifyArgs;
use nails_core::RuntimeEnv;

use super::ops::{captured, json_settings};
use super::session::Answer;
use crate::cli::commands;

/// `nails verify`.
pub(super) fn verify(env: &RuntimeEnv, args: &VerifyArgs, config: Option<&Path>) -> Answer {
    let settings = json_settings();
    let args = crate::cli::args::VerifyArgs {
        deep: args.deep,
        offline: args.offline,
        root: args.root.as_ref().map(PathBuf::from),
        examiner: args.examiner,
        disk: args.disk.as_ref().map(PathBuf::from),
    };
    captured("verify", || {
        commands::verify::execute(&settings, env, &args, config)
    })
}

#[cfg(test)]
#[path = "maintain_tests.rs"]
mod tests;
