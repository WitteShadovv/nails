// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! # The engine facade
//!
//! One function per operation that clap runs, so every front end drives the
//! same code: the configuration (resolve, view, edit) and `verify`. The
//! entry's verbs are the kexec entry's own (`nails_kexec::entry`).
//!
//! Each function takes the already-resolved inputs (a [`Config`](crate::Config),
//! the [`RuntimeEnv`](crate::RuntimeEnv) and the operation's own options) and
//! returns a typed outcome. Nothing here prints, prompts or reads an exit
//! code: those are the front end's.

pub mod config;
pub mod config_edit;
pub mod config_view;
pub mod refusal;
pub mod verify;

pub use config::{config_error_line, load_config_or_defaults, resolve_config};
pub use config_view::config_view;
