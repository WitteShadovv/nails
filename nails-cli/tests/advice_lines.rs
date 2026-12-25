// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! No text NAILS prints tells the reader to run a line the program refuses.
//!
//! The strings of every crate's source (test code and comments left out) are
//! read for the two ways a text names one: a command in backticks, which must
//! parse as the program parses it, and an option, which must be one of the
//! program's or stand in [`FOREIGN`], the options of other programs. The next
//! steps `nails_base::next_step` renders are parsed too.

use clap::{CommandFactory, Parser};
use nails::cli::Cli;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The options of other programs that a string names, by program.
const FOREIGN: &[(&str, &[&str])] = &[
    (
        "systemctl, busctl, loginctl, systemd-run",
        &[
            "--all",
            "--full",
            "--global",
            "--no-legend",
            "--no-pager",
            "--no-ask-password",
            "--now",
            "--plain",
            "--scope",
            "--timeout",
            "--user",
            "--value",
        ],
    ),
    (
        "journalctl",
        &[
            "--case-sensitive",
            "--grep",
            "--output",
            "--rotate",
            "--vacuum-time",
        ],
    ),
    ("tar", &["--no-same-owner", "--strip-components"]),
    (
        "curl",
        &[
            "--connect-timeout",
            "--fail",
            "--location",
            "--max-time",
            "--proto",
            "--proto-redir",
            "--show-error",
            "--silent",
            "--speed-limit",
            "--speed-time",
        ],
    ),
    (
        "cryptsetup, veracrypt",
        &[
            "--allow-discards",
            "--cipher",
            "--disable-keyring",
            "--dismount",
            "--hash",
            "--header",
            "--key-file",
            "--key-size",
            "--mount-options",
            "--offset",
            "--persistent",
            "--sector-size",
            "--skip",
            "--tcrypt-hidden",
            "--tcrypt-system",
            "--token-id",
            "--type",
            "--veracrypt-pim",
            "--wipe-slot",
        ],
    ),
    ("dmsetup", &["--readonly"]),
    (
        "blockdev, losetup, sgdisk",
        &[
            "--find",
            "--read-only",
            "--setro",
            "--setrw",
            "--show",
            "--sizelimit",
            "--typecode",
        ],
    ),
    (
        "tar",
        &[
            "--acls",
            "--files-from",
            "--group",
            "--no-recursion",
            "--null",
            "--numeric-owner",
            "--one-file-system",
            "--owner",
            "--same-permissions",
            "--sparse",
            "--verbatim-files-from",
            "--warning",
            "--xattrs",
            "--xattrs-include",
        ],
    ),
    (
        "nix, nix-instantiate",
        &[
            "--eval-store",
            "--extra-experimental-features",
            "--no-link",
            "--option",
            "--print-out-paths",
            "--profile",
            "--raw",
            "--store",
        ],
    ),
    ("notify-send", &["--app-name", "--icon", "--urgency"]),
    ("grubby", &["--args", "--update-kernel"]),
    (
        "smartd, auditctl, tuned, firewalld, python",
        &[
            "--attributelog",
            "--check-hash-based-pycs",
            "--debug",
            "--jsonstate",
            "--log-file",
            "--log-target",
            "--savestates",
            "--signal",
        ],
    ),
    (
        "the shells (fish, nushell and others) whose command lines are read",
        &[
            "--commands",
            "--env-config",
            "--error-style",
            "--execute",
            "--experimental-options",
            "--ide-check",
            "--ide-complete",
            "--ide-goto-def",
            "--ide-hover",
            "--include-path",
            "--interactive",
            "--log-exclude",
            "--log-include",
            "--log-level",
            "--plugin-config",
            "--plugins",
            "--private",
            "--table-mode",
            "--testbin",
            "--threads",
        ],
    ),
    ("the window's own program", &["--engine"]),
    (
        "cargo test, in the artifact registry's note",
        &["--ignored"],
    ),
];

/// Commands and options of the soft-reboot engine, which [`FOREIGN`] may
/// never take in to quiet this test.
const RETIRED_OPTIONS: &[&str] = &[
    "--allow-persistent-decoy",
    "--allow-decoy-storage",
    "--overlay-only",
    "--poweroff",
    "--reboot",
    "--countdown",
];
const RETIRED_COMMANDS: &[&str] = &[
    "recover",
    "rehearse",
    "discard",
    "watch",
    "sleep-guard",
    "transition",
    "guard-device",
];

/// Strings that name a retired option and that no reader sees, each with why.
///
/// The `--allow-decoy-storage` ones are texts only a caller that accepts decoy
/// storage reaches, and there is none ([`nothing_accepts_decoy_storage`]).
const UNREACHED: &[(&str, &str, &str)] = &[
    (
        "nails-base/src/hidden_root/refusal.rs",
        "--allow-decoy-storage",
        "no caller accepts it",
    ),
    (
        "nails-base/src/catalog/entries.rs",
        "--allow-decoy-storage",
        "no caller accepts it",
    ),
    (
        "nails-core/src/preflight/checks/backend_entries.rs",
        "--allow-decoy-storage",
        "no caller accepts it",
    ),
    (
        "nails-api/src/protocol.rs",
        "--poweroff",
        "a field of the window's request, not a line",
    ),
    (
        "nails-api/src/protocol.rs",
        "--reboot",
        "a field of the window's request, not a line",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn is_test_source(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    ["/tests/", "/mock/", "/test_support", "/fuzz/"]
        .iter()
        .any(|part| relative.contains(part))
        || name.ends_with("tests.rs")
        || name.starts_with("tests_")
        || name == "fake.rs"
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Every source file that is no test, by its path below the repository, with
/// its text up to an inline `mod tests {`. The oracle is a program of its own.
fn sources() -> Vec<(String, String)> {
    let root = root();
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with("nails-") && name != "nails-oracle" && path.join("src").is_dir() {
            collect(&path.join("src"), &mut files);
        }
    }
    collect(&root.join("gui/nails-gui/src"), &mut files);
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let relative = path.strip_prefix(&root).unwrap().display().to_string();
        if is_test_source(&relative) {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let end = text.find("\nmod tests {").unwrap_or(text.len());
        out.push((relative, text[..end].to_string()));
    }
    assert!(out.len() > 200, "the sources were found: {}", out.len());
    out
}

/// The string literals of the Rust source `text`, their `\`-newline
/// continuations joined, comments left out.
fn strings(text: &str) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let at = |i: usize| c.get(i).copied().unwrap_or('\0');
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        if at(i) == '/' && at(i + 1) == '/' {
            while i < c.len() && at(i) != '\n' {
                i += 1;
            }
        } else if at(i) == '\'' && (at(i + 2) == '\'' || at(i + 1) == '\\') {
            // A character, not a lifetime.
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < c.len() && at(i) != '\'' {
                i += 1;
            }
            i += 1;
        } else if at(i) == 'r'
            && (at(i + 1) == '"' || (at(i + 1) == '#' && matches!(at(i + 2), '"' | '#')))
            && (i == 0 || !(at(i - 1).is_alphanumeric() || at(i - 1) == '_'))
        {
            let mut hashes = 0;
            while at(i + 1 + hashes) == '#' {
                hashes += 1;
            }
            let mut j = i + 2 + hashes;
            let start = j;
            while j < c.len() && !(at(j) == '"' && (0..hashes).all(|h| at(j + 1 + h) == '#')) {
                j += 1;
            }
            out.push(c[start..j.min(c.len())].iter().collect());
            i = j + 1 + hashes;
        } else if at(i) == '"' {
            let mut literal = String::new();
            i += 1;
            while i < c.len() && at(i) != '"' {
                if at(i) != '\\' {
                    literal.push(at(i));
                    i += 1;
                } else if at(i + 1) == '\n' {
                    i += 2;
                    while at(i).is_whitespace() {
                        i += 1;
                    }
                } else {
                    literal.push(if at(i + 1) == 'n' { '\n' } else { at(i + 1) });
                    i += 2;
                }
            }
            out.push(literal);
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

/// The long options `text` names.
fn options_in(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut rest = text;
    let mut before = ' ';
    while let Some(at) = rest.find("--") {
        let previous = rest[..at].chars().next_back().unwrap_or(before);
        let tail = &rest[at + 2..];
        let name: String = tail
            .chars()
            .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
            .collect();
        let starts = !(previous.is_alphanumeric() || previous == '-');
        if starts && name.starts_with(|c: char| c.is_ascii_lowercase()) {
            found.insert(format!("--{}", name.trim_end_matches('-')));
        }
        before = '-';
        rest = &tail[name.len()..];
    }
    found
}

fn own_options(command: &clap::Command, out: &mut BTreeSet<String>) {
    for arg in command.get_arguments() {
        out.extend(arg.get_long().map(|long| format!("--{long}")));
    }
    for sub in command.get_subcommands() {
        own_options(sub, out);
    }
}

fn commands() -> BTreeSet<String> {
    let command = Cli::command();
    let names = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_string());
    names.collect()
}

/// Whether the program takes `words`, the arguments after its name: a line of
/// the entry by the entry's own parser, any other by clap.
fn takes(words: &[&str]) -> bool {
    let line: Vec<OsString> = words.iter().map(|word| OsString::from(*word)).collect();
    let entry = [
        "activate",
        "check",
        "deactivate",
        "emergency",
        "status",
        "listen",
        "guard",
        "media",
        "unfence",
        "refence",
        "init",
        "update",
    ];
    if words.first().is_some_and(|verb| entry.contains(verb)) {
        return nails_kexec::entry::is_entry_line(&line);
    }
    let with_name = std::iter::once(OsString::from("nails")).chain(line);
    Cli::try_parse_from(with_name).is_ok()
}

/// Whether `words` are a command's name and nothing more.
fn names_a_command(words: &[&str]) -> bool {
    let mut command = Cli::command();
    words.iter().all(|word| {
        let found = command.find_subcommand(word).cloned();
        found.is_some_and(|sub| {
            command = sub;
            true
        })
    })
}

/// `line` with its placeholders filled in as a reader would.
fn filled(line: &str) -> String {
    line.replace("<flake>#<configuration>", "/mnt/data/nixos#laptop")
        .replace("<flake directory>", "/mnt/data/nixos")
        .replace("<volume>", "/mnt/data")
        .replace("<configuration>", "laptop")
        .replace("<name>", "laptop")
        .replace("<release>", "6.18.2")
        .replace("<mount>", "/mnt")
        .replace("<image>", "/mnt")
        .replace("<directory>", "/srv")
        .replace("<key>", "window.emergency")
}

/// The command lines of the program that `text` names in backticks: the words
/// after `sudo` and the program, from its verb on.
fn lines_in(text: &str, verbs: &BTreeSet<String>) -> Vec<String> {
    let mut found = Vec::new();
    for span in text.split('`').skip(1).step_by(2) {
        if span.contains('{') || span.contains('\n') {
            continue;
        }
        let mut words: Vec<&str> = span.split_whitespace().collect();
        while words
            .first()
            .is_some_and(|w| *w == "sudo" || *w == "nails" || w.ends_with("/nails"))
        {
            words.remove(0);
        }
        let ours = words
            .first()
            .is_some_and(|w| verbs.contains(*w) || RETIRED_COMMANDS.contains(w));
        if ours {
            found.push(words.join(" "));
        }
    }
    found
}

#[test]
fn every_command_a_text_names_is_one_the_program_takes() {
    let verbs = commands();
    let mut wrong = Vec::new();
    let mut read = 0;
    for (file, text) in sources() {
        for string in strings(&text) {
            for line in lines_in(&string, &verbs) {
                read += 1;
                let line = filled(&line);
                let words: Vec<&str> = line.split_whitespace().collect();
                // Verbs alone, such as `check` or `config set`, name a command.
                let named = names_a_command(&words);
                if !named && !takes(&words) {
                    wrong.push(format!("{file}: `{line}`"));
                }
            }
        }
    }
    assert!(read > 5, "the texts were read: {read}");
    assert!(
        wrong.is_empty(),
        "the program refuses:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn every_option_a_text_names_exists() {
    // `--stdio` is the window's helper's, in a build with the window only.
    let mut own: BTreeSet<String> = ["--help", "--version", "--stdio"].map(String::from).into();
    own_options(&Cli::command(), &mut own);
    let foreign: BTreeSet<&str> = FOREIGN
        .iter()
        .flat_map(|(_, names)| *names)
        .copied()
        .collect();
    for retired in RETIRED_OPTIONS {
        assert!(
            !own.contains(*retired) && !foreign.contains(retired),
            "{retired}"
        );
    }
    let mut wrong = Vec::new();
    let mut seen = BTreeSet::new();
    for (file, text) in sources() {
        for string in strings(&text) {
            for option in options_in(&string) {
                if own.contains(&option) {
                    continue;
                }
                let unreached = UNREACHED
                    .iter()
                    .any(|(at, name, _)| *at == file && *name == option);
                if !unreached && !foreign.contains(option.as_str()) {
                    wrong.push(format!("{file}: {option}"));
                }
                seen.insert(option);
            }
        }
    }
    wrong.dedup();
    assert!(
        wrong.is_empty(),
        "no option of the program, nor of another one that FOREIGN lists:\n{}",
        wrong.join("\n")
    );
    let stale: Vec<&&str> = foreign
        .iter()
        .filter(|name| !seen.contains(**name))
        .collect();
    assert!(
        stale.is_empty(),
        "FOREIGN names options no string does: {stale:?}"
    );
}

/// No code hands a check or the gate `Allow::DecoyStorage`, so the texts of
/// [`UNREACHED`] are never printed.
#[test]
fn nothing_accepts_decoy_storage() {
    for (file, text) in sources() {
        if file.starts_with("nails-base/src/hidden_root/") {
            continue;
        }
        let code: Vec<&str> = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect();
        for line in code {
            assert!(
                !line.contains(".allowing(") && !line.contains("Allow::DecoyStorage)"),
                "{file}: {line}"
            );
        }
    }
}

#[test]
fn every_next_step_is_a_line_the_program_takes() {
    for step in nails_core::next_step::NextStep::ALL {
        let line = filled(step.command());
        let words: Vec<&str> = line.split_whitespace().collect();
        assert!(takes(&words), "{step:?}: {line}");
    }
}

#[test]
fn the_reader_finds_strings_options_and_commands() {
    let text = "// \"--comment\"\nlet a = 'x'; let b: &'a str = \"run `sudo nails recover`, \\\n    or \
                --with\"; let c = r#\"a \"--raw\" b\"#;";
    assert_eq!(
        strings(text),
        ["run `sudo nails recover`, or --with", "a \"--raw\" b"]
    );
    assert_eq!(
        options_in("(--no-pager) a--b --x-y, `--z=1`"),
        BTreeSet::from(["--no-pager", "--x-y", "--z"].map(String::from))
    );
    let verbs = commands();
    assert_eq!(
        lines_in(
            "`sudo /mnt/data/nails activate --cancel` or `recover`, `lsblk -o`",
            &verbs
        ),
        ["activate --cancel", "recover"]
    );
    assert!(takes(&["activate", "--cancel"]) && takes(&["verify", "--deep"]));
    assert!(names_a_command(&["config", "set"]) && !names_a_command(&["recover"]));
    assert!(!takes(&["recover"]) && !takes(&["check", "--allow-persistent-decoy"]));
}
