// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The names of the hidden session's own units, which nails-session writes
//! and nails-forensics looks for: here, below both, so verification can find
//! them without linking the session code.

/// The watcher's unit name.
pub const WATCH_UNIT: &str = "overlay-runtime-monitor.service";

/// Transient systemd unit name for the sleep guard.
///
/// Neutral for the same reason as the runtime-copy names: it shows up in
/// `systemctl` and the journal.
pub const SLEEP_GUARD_UNIT_NAME: &str = "overlay-runtime-power";
