// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The arguments of the window's operations and the data of their plans.
//!
//! Each argument type holds the options of one CLI command a window can give,
//! by the same names, each absent flag off. A path is a string the decoder
//! checks for shape ([`super::validate`]): absolute, with no control
//! character. The data of a plan is what the window shows before it asks; its
//! token is what the apply request carries back.

use serde::{Deserialize, Serialize};

/// The options of `nails config show` a window can give. The commented
/// example (`--example`) is not one: the CLI prints it only as TOML.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConfigShowArgs {
    /// `--nixos-flake`.
    pub nixos_flake: Option<String>,
}

/// The options of `nails emergency`. The countdown (`--countdown`) is the
/// window's to show; the helper acts at once.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmergencyArgs {
    /// `--poweroff`.
    pub poweroff: bool,
    /// `--reboot`.
    pub reboot: bool,
}

/// The options of `nails verify`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerifyArgs {
    /// `--deep`.
    pub deep: bool,
    /// `--offline`.
    pub offline: bool,
    /// `--root`: the mounted decoy image an offline scan reads.
    pub root: Option<String>,
    /// `--examiner`.
    pub examiner: bool,
    /// `--disk`: the device the examiner's view reads.
    pub disk: Option<String>,
}

/// The changes a configuration plan makes: the keys to set, each with its
/// value, and the keys to remove so their defaults apply, as `nails config
/// set` and `nails config unset` take them. A window's settings screen sends
/// every key it changes in one plan, which writes them together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigEditArgs {
    /// The keys to set.
    #[serde(default)]
    pub set: Vec<SettingArg>,
    /// The keys to remove.
    #[serde(default)]
    pub unset: Vec<String>,
}

/// One key and the value to give it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingArg {
    /// The key as docs/configuration.md lists it (`persona.mode`).
    pub key: String,
    /// Its value.
    pub value: SettingValue,
}

/// A value for a key, as JSON writes it: a boolean, a whole number, a
/// string, or a list of strings. The engine checks it against what the key
/// takes, as the CLI does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SettingValue {
    /// `true` or `false`.
    Bool(bool),
    /// A whole number.
    Integer(u64),
    /// A string: a path, a flake reference or a choice.
    Text(String),
    /// A list of strings (`persona.mask_inherited`).
    List(Vec<String>),
}

/// The data of the answer to [`super::Op::ConfigEditPlan`] when the change
/// writes the file: the file, what each key holds before and after, and the
/// token that writes it. (A change the file already holds answers with the
/// envelope `nails config set` prints, which says nothing was written, and
/// there is no token.)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigEditPlanData {
    /// The file the apply writes.
    pub path: String,
    /// One entry per key named, in the order given.
    pub changes: Vec<ConfigChange>,
    /// The token the apply request carries back.
    pub token: String,
}

/// One key's value as the file writes it, before and after a change: `None`
/// where the file does not set it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigChange {
    /// The key.
    pub key: String,
    /// The value the file holds now.
    pub before: Option<serde_json::Value>,
    /// The value the file holds after the apply.
    pub after: Option<serde_json::Value>,
}

/// The token of a plan, which its apply request carries back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Token {
    /// [`super::TOKEN_HEX_DIGITS`] lowercase hexadecimal digits.
    pub token: String,
}

/// The arguments of `nails-kexec activate`, which the helper runs from the
/// file `nails-kexec` beside the engine.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KexecArgs {
    /// `--kernel <release>`: the kernel release to enter.
    #[serde(default)]
    pub kernel: Option<String>,
}

/// The arguments of `nails-kexec init`: the NixOS configuration whose
/// system it installs onto the volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KexecInitArgs {
    /// `<flake directory>#<configuration>`, the directory absolute.
    pub source: String,
}

/// The arguments of `nails-kexec unfence`: the identity of the disk, as
/// `nails-kexec media` printed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnfenceArgs {
    /// `<major>:<minor>:<diskseq>`.
    pub identity: String,
}

/// What the plan half of a kexec entry answers: `nails-kexec activate` ran up
/// to its question and waits for the answer, which only the apply carrying
/// `token` gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KexecPlanData {
    /// Every line it printed before the question, in order.
    pub lines: Vec<String>,
    /// The question, as it asked it.
    pub question: String,
    /// The token the apply request carries back.
    pub token: String,
}

/// How a run of `nails-kexec` ended: its lines and its exit code (`None` when
/// a signal ended it). Only a code of 0 passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KexecRunData {
    /// Every line it printed, in order (also streamed as they came).
    pub lines: Vec<String>,
    /// Its exit code.
    pub code: Option<i32>,
}

/// The folders `nails-kexec init --clone --with` may add.
pub const CLONE_WITH: [&str; 3] = ["/opt", "/usr/local", "/var/lib/sss"];

/// The longest password a clone takes, in bytes (`clone::PASSWORD_MAX`).
pub const CLONE_PASSWORD_MAX: usize = 512;

/// The arguments of `nails-kexec init --clone`: the folders to add, and the
/// password the copy's accounts get, which the helper gives the program on
/// its input when it asks. The password is never printed: this type's
/// `Debug` leaves it out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KexecCloneArgs {
    /// Each a folder of [`CLONE_WITH`], once.
    #[serde(default)]
    pub with: Vec<String>,
    /// The new password of the copy's accounts.
    pub password: String,
}

impl std::fmt::Debug for KexecCloneArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KexecCloneArgs")
            .field("with", &self.with)
            .field("password", &"<not shown>")
            .finish()
    }
}
