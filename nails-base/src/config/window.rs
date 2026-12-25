// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `[window]` configuration: what the window does in a hidden session.
//!
//! The window's Emergency control always powers the computer off, as `nails
//! emergency` does. The key stays, so that a file of an older release loads.

use serde::{Deserialize, Serialize};
use std::path::Path;
use toml::de::{DeTable, DeValue};

/// How the window's Emergency control ends a hidden session. It always powers
/// off, as every end of a hidden session does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WindowEmergency {
    /// Power off, as `nails emergency`. The two other values of older
    /// releases read as this, with a warning ([`OLD_ENDINGS`]).
    #[default]
    #[serde(alias = "return", alias = "reboot")]
    Poweroff,
}

/// The values of `window.emergency` that older releases had. A file that has
/// one still loads. A return to the decoy is gone, and a restart can leave the
/// volume's keys in memory.
pub(super) const OLD_ENDINGS: &[&str] = &["return", "reboot"];

/// The value of [`OLD_ENDINGS`] a file's table has for `window.emergency`.
pub(super) fn old_ending(table: &DeTable<'_>) -> Option<&'static str> {
    let DeValue::Table(window) = table.get("window")?.get_ref() else {
        return None;
    };
    let DeValue::String(value) = window.get("emergency")?.get_ref() else {
        return None;
    };
    OLD_ENDINGS.iter().copied().find(|old| *old == &**value)
}

/// The warning for a file at `path` whose `window.emergency` is `old`.
pub(super) fn old_ending_warning(path: &Path, old: &str) -> String {
    format!(
        "{}: `window.emergency` is `{old}`, which this release does not have, so Emergency powers \
         the computer off; to clean the file: `{}`",
        path.display(),
        super::retired::unset_line(path, &["window.emergency".to_string()]),
    )
}

/// `[window]` configuration table.
///
/// Every key is optional and unknown keys are rejected, like the other tables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowConfig {
    /// How the window's Emergency control ends a hidden session. Defaults to
    /// [`WindowEmergency::Poweroff`].
    #[serde(default)]
    pub emergency: WindowEmergency,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_powers_off() {
        assert_eq!(WindowConfig::default().emergency, WindowEmergency::Poweroff);
        let config: WindowConfig = toml::from_str("").unwrap();
        assert_eq!(config, WindowConfig::default());
    }

    #[test]
    fn the_power_off_and_the_older_values_read_as_a_power_off() {
        for value in ["poweroff"].iter().chain(OLD_ENDINGS) {
            let text = format!("emergency = \"{value}\"");
            let config: WindowConfig = toml::from_str(&text).unwrap();
            assert_eq!(config.emergency, WindowEmergency::Poweroff, "{text}");
            assert_eq!(
                toml::to_string(&config).unwrap().trim(),
                "emergency = \"poweroff\""
            );
        }
    }

    #[test]
    fn only_an_older_value_gets_the_warning() {
        let old = |text: &str| old_ending(DeTable::parse(text).unwrap().get_ref());
        assert_eq!(old("window.emergency = \"reboot\""), Some("reboot"));
        assert_eq!(old("[window]\nemergency = 'return'"), Some("return"));
        for text in [
            "",
            "window = 1",
            "[window]",
            "window.emergency = true",
            "window.emergency = \"poweroff\"",
            "window.emergency = \"halt\"",
        ] {
            assert_eq!(old(text), None, "{text}");
        }
        let warning = old_ending_warning(Path::new("/x/nails.toml"), "reboot");
        assert!(
            warning.starts_with("/x/nails.toml: `window.emergency` is `reboot`, "),
            "{warning}"
        );
        assert!(
            warning.ends_with(" config unset --config /x/nails.toml window.emergency`"),
            "{warning}"
        );
    }

    #[test]
    fn an_unknown_ending_or_key_is_refused() {
        for text in [
            "emergency = \"power-off\"",
            "emergency = \"halt\"",
            "emergency = true",
            "emergancy = \"poweroff\"",
        ] {
            assert!(toml::from_str::<WindowConfig>(text).is_err(), "{text}");
        }
    }
}
