// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The log file's name and its rotation limits, as the configuration and the
//! artifact registry name them. No command writes a log file any more.

mod rotation;

// Public re-exports
pub use rotation::{DEFAULT_MAX_LOG_SIZE_MB, DEFAULT_RETENTION_DAYS, LOG_FILE_NAME};
