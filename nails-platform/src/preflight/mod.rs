// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The pre-flight check of a NixOS decoy: its base configuration names no
//! NAILS path and nothing of the hidden volume. The framework is
//! `nails_base::preflight`.

pub use nails_base::preflight::{CheckResult, PreFlightCheck, PreFlightRegistry};

pub mod suspicious_nails_reference;

pub use suspicious_nails_reference::SuspiciousNailsReferenceCheck;
