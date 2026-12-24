// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The names of the hidden session's own units in the releases that entered
//! with a soft-reboot. No code writes them now; `nails verify` looks for them.

/// The watcher's unit name.
pub const WATCH_UNIT: &str = "overlay-runtime-monitor.service";

/// Transient systemd unit name for the sleep guard.
///
/// Neutral for the same reason as the runtime-copy names: it shows up in
/// `systemctl` and the journal.
pub const SLEEP_GUARD_UNIT_NAME: &str = "overlay-runtime-power";
