// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a package manager's own files say.
//!
//! [`apt_conf`] reads apt's configuration files, where unattended-upgrades
//! takes its settings from, the way apt reads them. It reads a file whole or
//! not at all: a line apt refuses, or one NAILS does not read the way apt
//! does, is an error, which the check that reads the setting refuses on. The
//! `apt_conf` fuzz target drives it.

pub mod apt_conf;
