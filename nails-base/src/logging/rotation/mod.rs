// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Log file rotation and retention management
//!
//! Provides automatic log rotation based on file size limits and
//! enforcement of retention policies based on file age.

/// Default maximum log file size in megabytes
pub const DEFAULT_MAX_LOG_SIZE_MB: u64 = 10;

/// Default log retention period in days
pub const DEFAULT_RETENTION_DAYS: u64 = 7;

/// Log file name within the log directory
pub const LOG_FILE_NAME: &str = "nails.log";
