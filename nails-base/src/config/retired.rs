// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The keys of `nails.toml` that nothing reads any more.
//!
//! They set up the session of the releases before 0.4. A file that still has
//! one loads: the key is left out, whatever its value, and a warning names
//! it. `config unset` takes it out of the file
//! ([`RETIRED`](super::edit::RETIRED)).

use crate::next_step::{NextStep, sudo_line};
use toml::de::{DeTable, DeValue};

/// The tables every key of which is retired.
const TABLES: &[&str] = &["persona", "backend_watch", "sleep_policy"];

/// Take the retired keys out of a file's table and name them, each written as
/// docs/configuration.md writes a key. A table of theirs that is empty, as an
/// unset leaves it, goes without a word.
pub(super) fn take(table: &mut DeTable<'_>) -> Vec<String> {
    let mut taken = Vec::new();
    for name in TABLES {
        match table.remove(*name).map(toml::Spanned::into_inner) {
            Some(DeValue::Table(keys)) => {
                taken.extend(keys.keys().map(|key| format!("{name}.{}", key.get_ref())));
            }
            Some(_) => taken.push((*name).to_string()),
            None => {}
        }
    }
    for setting in super::edit::RETIRED {
        let removed = match setting.table() {
            None => table.remove(setting.name()).is_some(),
            Some(holder) => match table.get_mut(holder).map(toml::Spanned::get_mut) {
                Some(DeValue::Table(keys)) => keys.remove(setting.name()).is_some(),
                _ => false,
            },
        };
        if removed {
            taken.push(setting.key.to_string());
        }
    }
    taken
}

/// The warning for the retired keys of the file at `path`, with the command
/// that takes them out. A name the retired tables never had is not one
/// `config unset` knows, so the command leaves it out.
pub(super) fn warning(path: &std::path::Path, keys: &[String]) -> String {
    let named: Vec<String> = keys.iter().map(|key| format!("`{key}`")).collect();
    let known: Vec<&str> = keys
        .iter()
        .map(String::as_str)
        .filter(|key| super::edit::retired(key).is_some())
        .collect();
    let has = if keys.len() == 1 {
        "it has"
    } else {
        "they have"
    };
    let mut text = format!(
        "{}: nothing reads {} any more, so {has} no effect",
        path.display(),
        named.join(", "),
    );
    if !known.is_empty() {
        let unset = sudo_line(NextStep::ConfigUnset);
        text.push_str(&format!(
            "; to clean the file: `{unset} {}`",
            known.join(" ")
        ));
    }
    text
}
