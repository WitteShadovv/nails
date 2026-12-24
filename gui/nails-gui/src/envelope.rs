// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! Reading the envelopes the window shows.
//!
//! The helper answers each request with the envelope the CLI prints under
//! `--json` (`docs/schemas/`). The engine's own envelope types only
//! serialize: they borrow their codes and much of their data from the
//! engine. So the window reads them through owned types of its own here, as
//! strictly as the schemas are where they are strict: the envelope and its
//! error body take no unknown field, and a contract version other than
//! [`SCHEMA_VERSION`] is refused. A command's data is read for the fields the
//! window shows, and the fields it does not show are left alone.

use nails_api::{Allowable, SCHEMA_VERSION};
use serde::Deserialize;
use serde::de::DeserializeOwned;

/// A machine-readable result.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope<T> {
    /// The contract version.
    pub schema_version: u32,
    /// The command that answered.
    pub command: String,
    /// Whether it succeeded (exit 0 or 9).
    pub ok: bool,
    /// Its data, when it has any.
    #[serde(default = "none")]
    pub data: Option<T>,
    /// Its failure, when it failed.
    #[serde(default)]
    pub error: Option<ErrorBody>,
}

fn none<T>() -> Option<T> {
    None
}

/// Why a command failed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    /// A stable code.
    pub code: String,
    /// The sentence a person reads, which may run to several lines.
    pub message: String,
    /// The NAILS command to run next, when the fix is one. Always present,
    /// `null` when there is none.
    #[serde(deserialize_with = "Option::deserialize")]
    pub next: Option<NextStep>,
    /// The override that accepts the refusal for one run, when the command
    /// takes the flag that covers it.
    #[serde(default)]
    pub allowable: Option<Allowable>,
}

/// The command to run next: the words after the binary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NextStep {
    /// The subcommand words (`recover`, `deactivate`).
    pub command: String,
}

/// Why an envelope could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError(pub String);

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Read `value` as the envelope of `command`.
///
/// # Errors
///
/// A [`ReadError`] for a value that is not such an envelope: another shape,
/// another contract version or another command.
pub fn read<T: DeserializeOwned>(
    value: &serde_json::Value,
    command: &str,
) -> Result<Envelope<T>, ReadError> {
    let envelope: Envelope<T> = serde_json::from_value(value.clone())
        .map_err(|error| ReadError(format!("the {command} answer is not an envelope: {error}")))?;
    if envelope.schema_version != SCHEMA_VERSION {
        return Err(ReadError(format!(
            "the {command} answer follows contract {}, the window reads {SCHEMA_VERSION}",
            envelope.schema_version
        )));
    }
    if envelope.command != command {
        return Err(ReadError(format!(
            "the answer to {command} came from {}",
            envelope.command
        )));
    }
    Ok(envelope)
}

/// The data of `verify` the window shows (`docs/schemas/verify.schema.json`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VerifyData {
    /// The verdict.
    pub status: VerifyStatus,
    /// What it found, notes included.
    pub findings: Vec<Finding>,
    /// A standard or a deep scan.
    pub scan_depth: ScanDepth,
    /// How many checks ran.
    pub checks_run: usize,
    /// What this run did not look at, one sentence each.
    pub areas_not_checked: Vec<String>,
    /// The examiner's view of an image scan that asked for it: setup traces
    /// grouped by what they suggest. It never changes the verdict.
    #[serde(default)]
    pub examiner: Option<ExaminerView>,
}

/// What an examiner would conclude from an image (`verify --offline
/// --examiner`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExaminerView {
    /// The traces, grouped by what they suggest.
    pub groups: Vec<ExaminerGroup>,
    /// What the examiner's view did not look at, one sentence each.
    #[serde(default)]
    pub not_checked: Vec<String>,
}

/// Traces that suggest one conclusion.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExaminerGroup {
    /// What they suggest, as a sentence.
    pub conclusion: String,
    /// Each trace.
    pub findings: Vec<ExaminerFinding>,
}

/// One trace an examiner looks for.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExaminerFinding {
    /// How much it weighs.
    pub severity: Severity,
    /// Where it lies.
    pub location: String,
    /// What it is.
    pub evidence: String,
}

/// A verdict of `verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// No known trace was found.
    Secure,
    /// A possible trace was found.
    Warning,
    /// A trace was found.
    Critical,
}

/// How deep `verify` looked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanDepth {
    /// The standard checks.
    Standard,
    /// `--deep`: homes, histories, temporary folders and the journal too.
    Deep,
}

/// One finding of `verify`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Finding {
    /// How much it weighs.
    pub severity: Severity,
    /// What kind of thing it is.
    pub category: String,
    /// What was found.
    pub message: String,
    /// How to deal with it, when the engine says.
    #[serde(default)]
    pub fix_guidance: Option<String>,
}

/// The weight of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// A note: not a trace.
    Info,
    /// A possible trace.
    Warn,
    /// A trace.
    Critical,
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
