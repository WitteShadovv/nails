// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests for strict TOML parsing, error messages and value sources

use crate::config::{Config, LoadedConfig, ValueSource};
use crate::error::NailsError;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

fn write_config(contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file
}

/// Load `contents` strictly and return the one-line error message.
fn load_error(contents: &str) -> String {
    let file = write_config(contents);
    match Config::load(file.path()) {
        Err(NailsError::ConfigError(message)) => message,
        other => panic!("expected ConfigError, got {other:?}"),
    }
}

#[test]
fn unknown_top_level_key_is_rejected_with_hint() {
    let message = load_error("hidden_volume_root = \"/mnt/hv\"\nlog_pth = \"/x\"\n");

    assert!(message.contains("line 2, column 1"), "{message}");
    assert!(
        message.contains("unknown key `log_pth` (did you mean `log_path`?)"),
        "{message}"
    );
    assert!(
        !message.contains('\n'),
        "message must be one line: {message}"
    );
}

#[test]
fn misspelt_root_key_is_rejected_instead_of_falling_back() {
    let message = load_error("hiden_volume_root = \"/mnt/hv\"\n");

    assert!(
        message.contains("did you mean `hidden_volume_root`?"),
        "{message}"
    );
}

#[test]
fn unknown_key_without_close_match_lists_valid_keys() {
    let message = load_error("[session_mounts]\nzzz = true\n");

    assert!(message.contains("line 2"), "{message}");
    assert!(message.contains("unknown key `zzz`"), "{message}");
    assert!(message.contains("expected one of: read_only"), "{message}");
}

#[test]
fn unknown_nested_key_is_rejected() {
    let message = load_error("[session_mounts]\nread_onli = false\n");

    assert!(
        message.contains("unknown key `read_onli` (did you mean `read_only`?)"),
        "{message}"
    );
}

/// Every key an older release read and nothing reads now: the file loads,
/// whatever the value, and each key is named.
#[test]
fn a_file_with_retired_keys_loads_and_names_them() {
    use crate::config::edit::RETIRED;
    for retired in RETIRED {
        let text = match retired.table() {
            None => format!("{} = \"any value\"\n", retired.key),
            Some(table) => format!("[{table}]\n{} = [1, \"any\"]\n", retired.name()),
        };
        let file = write_config(&text);
        let loaded = LoadedConfig::load(file.path()).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(loaded.retired(), [retired.key], "{text}");
        assert_eq!(loaded.source(retired.key), ValueSource::Default);
    }
    let file = write_config(
        "minimum_space_mb = 750\nlog_path = \"/mnt/hv/l\"\nhidden_volume_root = \"/mnt/hv\"\n\
         persona.mode = \"fresh-home\"\nsession_mounts = { alert = false, read_only = true }\n\
         [backend_watch]\nmade_up = 1\n[sleep_policy]\n",
    );
    let loaded = LoadedConfig::load(file.path()).unwrap();
    assert_eq!(
        loaded.retired(),
        [
            "persona.mode",
            "backend_watch.made_up",
            "minimum_space_mb",
            "session_mounts.alert"
        ]
    );
    assert_eq!(loaded.config.log_path, PathBuf::from("/mnt/hv/l"));
    assert!(loaded.config.session_mounts.read_only);
    let warning = crate::config::retired::warning(Path::new("/x/nails.toml"), loaded.retired());
    assert!(
        warning.starts_with(
            "/x/nails.toml: nothing reads `persona.mode`, `backend_watch.made_up`, \
             `minimum_space_mb`, `session_mounts.alert` any more, so they have no effect; "
        ),
        "{warning}"
    );
    assert!(
        warning.ends_with(
            " config unset --config /x/nails.toml persona.mode backend_watch.made_up \
             minimum_space_mb session_mounts.alert`"
        ),
        "{warning}"
    );
}

/// The line leaves the file out only when the command finds it by itself, and
/// every word of it is one word for a shell.
#[test]
fn the_unset_line_names_the_file_it_is_about() {
    use crate::config::{discover_config_path, retired::unset_line};
    let keys = ["persona.a b".to_string()];
    let line = unset_line(&discover_config_path(None), &keys);
    assert!(line.ends_with(" config unset 'persona.a b'"), "{line}");
    let line = unset_line(Path::new("/x/my nails.toml"), &keys);
    assert!(
        line.ends_with(" config unset --config '/x/my nails.toml' 'persona.a b'"),
        "{line}"
    );
    let line = unset_line(Path::new("nails.toml"), &keys);
    let here = std::env::current_dir().unwrap().join("nails.toml");
    let here = crate::next_step::shell_word(here.as_os_str());
    assert!(line.contains(&format!(" --config {here} ")), "{line}");
}

/// An error beside a retired key still names its own line and column.
#[test]
fn an_error_after_a_retired_key_keeps_its_place() {
    let message = load_error("nixos_flake = \"/a#b\"\n[persona]\nmode = 5\n[window]\nx = 1\n");
    assert!(message.contains("line 5, column 1"), "{message}");
    assert!(message.contains("unknown key `x`"), "{message}");
}

/// An older file without any of them says nothing.
#[test]
fn a_file_without_retired_keys_names_none() {
    let file = write_config("[window]\nemergency = \"poweroff\"\n[persona]\n");
    let loaded = LoadedConfig::load(file.path()).unwrap();
    assert!(loaded.retired().is_empty(), "an empty table is no key");
}

#[test]
fn a_retired_key_says_it_was_removed() {
    let message = load_error("[[overlays]]\nname = \"home\"\n");

    assert!(message.contains("key `overlays` was removed"), "{message}");
}

#[test]
fn keys_without_an_effect_are_rejected() {
    // Nothing ever read these: there is no stored pre-flight switch, and log
    // rotation is not wired up.
    for key in [
        "preflight_checks = false",
        "max_log_size_mb = 20",
        "retention_days = 3",
    ] {
        let message = load_error(&format!("{key}\n"));
        let name = key.split(' ').next().unwrap();

        assert!(
            message.contains(&format!("unknown key `{name}`")),
            "{message}"
        );
    }
}

/// A file of an older release loads and powers off, and the loader keeps its
/// old value for the warning.
#[test]
fn an_older_ending_loads_as_a_power_off_and_is_named() {
    use crate::config::{WindowEmergency, loading::parse_config_file};
    let path = Path::new("/x/nails.toml");
    for (value, old) in [
        ("return", Some("return")),
        ("reboot", Some("reboot")),
        ("poweroff", None),
    ] {
        let text = format!("[window]\nemergency = \"{value}\"\n");
        let parsed = parse_config_file(path, &text).unwrap();
        assert_eq!(parsed.config.window.emergency, WindowEmergency::Poweroff);
        assert_eq!(parsed.old_ending, old);
    }
}

/// A setting the window reads is checked as strictly as the others: a value
/// it does not take never reaches the window as a choice it cannot know.
#[test]
fn unknown_window_key_or_ending_is_rejected_with_hint() {
    let message = load_error("[window]\nemergancy = \"return\"\n");
    assert!(message.contains("did you mean `emergency`?"), "{message}");

    let message = load_error("[window]\nemergency = \"powerof\"\n");
    assert!(
        message.contains("unknown value `powerof` (did you mean `poweroff`?)"),
        "{message}"
    );
}

#[test]
fn wrong_type_is_rejected_with_location() {
    let message = load_error("log_path = \"/mnt/hv/l\"\nstate_file_path = 500\n");

    assert!(message.contains("line 2"), "{message}");
    assert!(message.contains("invalid type"), "{message}");
}

#[test]
fn syntax_error_is_rejected_with_location() {
    let message = load_error("clear_history = true\n\nlog_path = \n");

    assert!(message.starts_with("invalid config "), "{message}");
    assert!(message.contains("line 3"), "{message}");
}

#[test]
fn yaml_syntax_is_not_accepted() {
    let message = load_error("hidden_volume_root: /mnt/hidden-volume\n");

    assert!(message.contains("line 1"), "{message}");
}

#[test]
fn runtime_only_field_cannot_be_set_from_the_file() {
    let message = load_error("loaded_config_path = \"/elsewhere\"\n");

    assert!(
        message.contains("unknown key `loaded_config_path`"),
        "{message}"
    );
}

#[test]
fn error_names_the_file() {
    let file = write_config("bogus = 1\n");
    let message = Config::load(file.path()).unwrap_err().to_string();

    assert!(
        message.contains(&file.path().display().to_string()),
        "{message}"
    );
}

#[test]
fn line_and_column_count_characters_not_bytes() {
    let message = load_error("log_path = \"é\"\nzzz = 1\n");
    assert!(message.contains("line 2, column 1"), "{message}");

    let message = load_error("log_path = \"é\" zzz\n");
    assert!(message.contains("line 1"), "{message}");
}

/// Uncomment every `# key = value` and `# [table]` line of a template.
fn uncomment_assignments(template: &str) -> String {
    template
        .lines()
        .map(|line| {
            let body = line.strip_prefix("# ").unwrap_or("");
            let first = body.split_whitespace().next().unwrap_or("");
            let is_assignment = body.contains(" = ")
                && !first.is_empty()
                && first.chars().all(|c| c.is_ascii_lowercase() || c == '_');
            if is_assignment || body.starts_with('[') {
                body
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn example_config_mentions_every_key() {
    let example = Config::example_config();
    for key in crate::config::CONFIG_KEYS {
        assert!(example.contains(key), "example misses {key}");
    }
}

#[test]
fn example_config_says_that_window_emergency_has_no_effect() {
    let example = Config::example_config();
    let (above, _) = example.split_once("# [window]").expect("the table");
    let (_, about) = above.rsplit_once("\n\n").expect("its comment");
    assert!(about.contains("has no effect"), "{about}");
    assert!(!about.contains("a full reboot"), "{about}");
}

#[test]
fn init_template_escapes_unusual_paths() {
    let template = Config::init_template(Path::new("/media/my \"hv\""));
    let file = write_config(&uncomment_assignments(&template));

    let config = Config::load(file.path()).unwrap();
    assert_eq!(config.hidden_volume_root, PathBuf::from("/media/my \"hv\""));
}

#[test]
fn explicit_root_is_a_file_source() {
    let file = write_config("hidden_volume_root = \"/mnt/hv\"\n");
    let loaded = LoadedConfig::load(file.path()).unwrap();

    assert_eq!(loaded.source("hidden_volume_root"), ValueSource::File);
    assert_eq!(loaded.source("log_path"), ValueSource::Derived);
}

#[test]
fn load_or_default_reports_missing_file() {
    let loaded = LoadedConfig::load_or_default(Path::new("/nonexistent/nails.toml")).unwrap();

    assert!(!loaded.file_found);
    assert_eq!(loaded.path, PathBuf::from("/nonexistent/nails.toml"));
    assert!(
        loaded
            .sources()
            .iter()
            .all(|(_, source)| matches!(source, ValueSource::Default | ValueSource::Derived))
    );
}

#[test]
fn strict_load_reports_missing_file() {
    let result = LoadedConfig::load(Path::new("/nonexistent/nails.toml"));
    assert!(matches!(result, Err(NailsError::ConfigNotFound { .. })));
}

/// A file that cannot be read keeps the kind of its error, so the CLI can
/// tell a refused read (it then names the `sudo` line) from the others. A
/// directory stands in for the file: it fails the read for root as well.
#[test]
fn strict_load_keeps_the_kind_of_a_read_error() {
    let dir = tempfile::tempdir().unwrap();
    match LoadedConfig::load(dir.path()) {
        Err(error @ NailsError::IoError { .. }) => {
            assert_eq!(error.io_kind(), Some(std::io::ErrorKind::IsADirectory));
            assert!(
                error
                    .to_string()
                    .contains(&dir.path().display().to_string())
            );
        }
        other => panic!("expected an I/O error, got {other:?}"),
    }
}

#[test]
fn annotated_toml_notes_unset_optional_keys_and_missing_file() {
    let loaded = LoadedConfig::defaults(Path::new("/nonexistent/nails.toml"));

    let rendered = loaded.to_annotated_toml().unwrap();
    assert!(
        rendered.contains("/nonexistent/nails.toml (not found, using defaults)"),
        "{rendered}"
    );
}

#[test]
fn json_rendering_carries_path_existence_config_and_sources() {
    let file = write_config("[window]\nemergency = \"poweroff\"\n");
    let loaded = LoadedConfig::load(file.path()).unwrap();

    let json = loaded.to_json().unwrap();
    assert_eq!(json["path"], file.path().display().to_string());
    assert_eq!(json["exists"], true);
    assert_eq!(json["config"]["window"]["emergency"], "poweroff");
    assert_eq!(json["sources"]["window"], "file");
    assert_eq!(json["sources"]["hidden_volume_root"], "derived");
    assert_eq!(json["sources"]["session_mounts"], "default");
    assert!(json["config"].get("loaded_config_path").is_none());
}

#[test]
fn json_sources_name_each_key_of_a_table() {
    let file = write_config("[window]\nemergency = \"poweroff\"\n\n[session_mounts]\n");
    let loaded = LoadedConfig::load(file.path()).unwrap();

    let sources = &loaded.to_json().unwrap()["sources"];
    assert_eq!(sources["window"], "file");
    assert_eq!(sources["window.emergency"], "file");
    assert_eq!(sources["session_mounts"], "file");
    assert_eq!(sources["session_mounts.read_only"], "default");
    // Every key of every table has one.
    let config = &loaded.to_json().unwrap()["config"];
    for (table, keys) in config.as_object().unwrap() {
        for key in keys.as_object().into_iter().flat_map(serde_json::Map::keys) {
            let key = format!("{table}.{key}");
            assert!(sources[&key].is_string(), "{key}");
        }
    }
    assert_eq!(loaded.source("window.emergency"), ValueSource::File);
}

#[test]
fn example_config_is_valid_as_is_and_fully_uncommented() {
    let example = Config::example_config();
    let as_is = write_config(&example);
    Config::load(as_is.path()).expect("commented example parses");

    let uncommented = uncomment_assignments(&example);
    let file = write_config(&uncommented);
    let config = Config::load(file.path()).expect("every example key is a real key");
    assert_eq!(config.log_path, PathBuf::from("/mnt/data/logs"));
}

#[test]
fn init_template_derives_root_and_uses_given_paths() {
    let template = Config::init_template(Path::new("/media/hv"));
    assert!(template.contains("# hidden_volume_root = \"/media/hv\""));
    assert!(
        !template
            .lines()
            .any(|line| line.starts_with("hidden_volume_root")),
        "root must stay commented out so it is derived from the binary"
    );
    let as_is = write_config(&template);
    let config = Config::load(as_is.path()).unwrap();
    assert_eq!(
        config.hidden_volume_root,
        crate::config::derive_hidden_volume_root()
    );
    let uncommented = write_config(&uncomment_assignments(&template));
    let config = Config::load(uncommented.path()).unwrap();
    assert_eq!(config.hidden_volume_root, PathBuf::from("/media/hv"));
}

#[test]
fn sources_distinguish_file_default_and_derived() {
    let file = write_config("[window]\nemergency = \"poweroff\"\n");
    let loaded = LoadedConfig::load(file.path()).unwrap();
    assert!(loaded.file_found);
    assert_eq!(loaded.source("window.emergency"), ValueSource::File);
    assert_eq!(loaded.source("hidden_volume_root"), ValueSource::Derived);
    assert_eq!(loaded.source("state_file_path"), ValueSource::Derived);
    assert_eq!(loaded.source("session_mounts"), ValueSource::Default);
}

#[test]
fn annotated_toml_marks_sources_and_parses_back() {
    let file = write_config("hidden_volume_root = \"/mnt/hv\"\n");
    let loaded = LoadedConfig::load(file.path()).unwrap();
    let rendered = loaded.to_annotated_toml().unwrap();
    assert!(
        rendered.contains("hidden_volume_root = \"/mnt/hv\"  # file"),
        "{rendered}"
    );
    assert!(
        rendered.contains("state_file_path = \"/mnt/hv/state.json\"  # derived"),
        "{rendered}"
    );
    assert!(rendered.contains("# window: default"), "{rendered}");
    let reparsed = write_config(&rendered);
    let config = Config::load(reparsed.path()).expect("annotated output is valid config");
    let mut expected = loaded.config.clone();
    expected.loaded_config_path = config.loaded_config_path.clone();
    assert_eq!(config, expected);
}
