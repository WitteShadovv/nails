// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! CLI reference staleness guard.
//!
//! The shipped man page (`nails.1`) and Markdown CLI reference (`docs/cli.md`)
//! are generated from the clap command tree, not written by hand, so they cannot
//! drift from the real flags. This test regenerates both into memory and fails
//! when a committed file differs. Regenerate and review the diff with:
//!
//!   REGENERATE_CLI_DOCS=1 cargo test -p nails-cli --test cli_reference
//!
//! The man page's date is pinned (see `render_man`) so the output depends only on
//! the command definition, never on the day the test runs.

use std::path::{Path, PathBuf};

use clap::CommandFactory;
use nails::cli::Cli;

/// The repository root (the workspace directory above `nails-cli`).
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("nails-cli has a parent workspace directory")
        .to_path_buf()
}

/// Render the man page for the whole CLI with a pinned date, so the committed
/// `nails.1` changes only when the command definition changes.
fn render_man() -> String {
    let command = Cli::command();
    // Pin every volatile field: the release epoch's date, a fixed manual title
    // and the project name as the source. Without this clap_mangen stamps the
    // current date and the file would go stale every day.
    let man = clap_mangen::Man::new(command)
        .date("1980-01-01")
        .manual("NAILS Manual")
        .source("nails");
    let mut buffer: Vec<u8> = Vec::new();
    man.render(&mut buffer).expect("man page renders");
    String::from_utf8(buffer).expect("man page is UTF-8")
}

/// Render the Markdown CLI reference, with an exit-status table and the window's
/// command appended.
fn render_markdown() -> String {
    let mut markdown = clap_markdown::help_markdown::<Cli>();
    markdown.push_str(EXIT_STATUS_TABLE);
    markdown.push_str(WINDOW_COMMAND);
    markdown
}

/// The command clap-markdown does not render, appended to `docs/cli.md`:
/// `nails gui`, which is hidden and built only with the `gui` feature. Kept in
/// step with it by hand.
const WINDOW_COMMAND: &str = r"
## `nails gui`

**Usage:** `sudo <root>/nails gui`

Open the window, with its root helper behind it. It is built with
the `gui` cargo feature, which the release enables, and the release archive
carries the window in `gui/` (see [docs/gui.md](gui.md#installing-the-window)).
It is hidden from `--help` and takes no arguments.

As root, the launcher refuses to run the window as root, decides whether the
window may open here, and starts the root helper (`nails helper --stdio`) and
the window (`<root>/gui/bin/session`, as the calling user) on one socket pair.
Its prompt comes back at once. In a hidden session the window always opens. On
the decoy it opens only where the decoy keeps no persistent record and the
desktop is on the [list of tested ones](gui.md#on-the-decoy). With `--json` it
reports the two process ids. [docs/gui.md](gui.md) describes the window.
";

/// The per-command exit-status reference appended to `docs/cli.md`. clap-markdown
/// does not know the process exit codes, so they are documented here and kept in
/// step with the `ExitStatus` enum and the `--help` EXIT STATUS section.
const EXIT_STATUS_TABLE: &str = "\
## Exit status

A code means the same for every command, and each command returns only its own.

| Command | Codes |
|---|---|
| `activate`, `check`, `deactivate`, `emergency`, `status`, `init`, `media`, `unfence` | 0, 1, 2 |
| `verify` | 0, 1, 2, 3, 10, 11, 130 |
| `config path`, `config show`, `config validate` | 0, 1, 2, 3, 130 |
| `config set`, `config unset` | 0, 1, 2, 3, 4, 130 |
| `completions` | 0, 1, 2 |
| `gui` | 0, 1, 2, 3, 4, 5, 8 |

| Code | Meaning |
|---|---|
| 0 | Success. For `check`: `activate` would go on. For `verify`: no trace found but notes |
| 1 | The operation failed or was refused. A refusal of the first row's commands has an identifier ([how it reads](kexec-refusals.md#how-a-refusal-reads)) |
| 2 | Command-line usage error |
| 3 | The configuration file or the environment could not be used |
| 4 | Refused: for `config`, for where the file lies. For `gui`, because this computer keeps records |
| 5 | `gui` was not started as root |
| 8 | `gui` does not open on this desktop yet |
| 10 | `verify` found warnings. The setup traces of `--examiner` count |
| 11 | `verify` found critical artifacts |
| 130 | Stopped by Ctrl+C |

A command that a signal kills has no code of its own: the shell shows 128 plus
the signal's number, so 130 for Ctrl+C.
";

/// Compare generated content against a committed file, or rewrite it when
/// `REGENERATE_CLI_DOCS=1` is set.
fn check_or_regenerate(relative: &str, generated: &str) {
    let path = repo_root().join(relative);
    if std::env::var_os("REGENERATE_CLI_DOCS").is_some() {
        std::fs::write(&path, generated)
            .unwrap_or_else(|e| panic!("could not write {}: {e}", path.display()));
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()));
    assert!(
        committed == generated,
        "{} is stale. Regenerate it with:\n  \
         REGENERATE_CLI_DOCS=1 cargo test -p nails-cli --test cli_reference",
        path.display()
    );
}

#[test]
fn man_page_is_current() {
    check_or_regenerate("nails.1", &render_man());
}

#[test]
fn cli_markdown_reference_is_current() {
    check_or_regenerate("docs/cli.md", &render_markdown());
}

/// The `nails -h` capture of docs/using-nails.md, `docs/assets/screenshots/help.txt`: its
/// body (below the `---` that ends the front matter) is the short help as
/// clap renders it. `render-terminal-svg.py --check` compares each SVG with
/// its capture only, so without this the capture would drift from the help.
/// `REGENERATE_CLI_DOCS=1` rewrites the body; render the SVG again after it.
#[test]
fn the_help_capture_is_current() {
    let relative = "docs/assets/screenshots/help.txt";
    let committed = std::fs::read_to_string(repo_root().join(relative))
        .unwrap_or_else(|e| panic!("could not read {relative}: {e}"));
    let (front, _) = committed
        .split_once("\n---\n")
        .unwrap_or_else(|| panic!("{relative} has no front matter"));
    let help = Cli::command().render_help().to_string();
    check_or_regenerate(relative, &format!("{front}\n---\n{help}"));
}

/// The files below `dir` whose text an operator reads: the docs and the
/// sources, without the tests.
fn texts(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let entry = entry.expect("an entry");
        let (path, name) = (
            entry.path(),
            entry.file_name().to_string_lossy().into_owned(),
        );
        if entry.file_type().expect("a file type").is_dir() {
            if !matches!(name.as_str(), "target" | "tests" | "fuzz") && !name.starts_with('.') {
                texts(&path, found);
            }
        } else if [".rs", ".md", ".slint", ".txt", ".svg", ".1"]
            .iter()
            .any(|end| name.ends_with(end))
            && !name.ends_with("_tests.rs")
        {
            found.push(path);
        }
    }
}

/// Whether `text` names a configuration of a flake in `/etc/nixos`.
fn names_a_decoy_configuration(text: &str) -> bool {
    text.match_indices("/etc/nixos").any(|(at, folder)| {
        let rest = &text[at + folder.len()..];
        let end = rest
            .find(|c: char| c.is_whitespace() || "`\"'".contains(c))
            .unwrap_or(rest.len());
        rest[..end].contains('#')
    })
}

/// No text shows a configuration to install under `/etc/nixos`: that folder
/// is the decoy's, and an operator who follows the text leaves the hidden
/// system's configuration there.
#[test]
fn no_text_shows_a_hidden_configuration_on_the_decoy() {
    for bad in [
        "init /etc/nixos#hidden",
        "`/etc/nixos/#a`",
        "path:/etc/nixos/x?dir=y#a",
    ] {
        assert!(names_a_decoy_configuration(bad), "{bad}");
    }
    for good in [
        "/mnt/data/nixos#a",
        "`/etc/nixos` # the decoy's",
        "/etc/nixos/flake.nix",
    ] {
        assert!(!names_a_decoy_configuration(good), "{good}");
    }
    let root = repo_root();
    let mut found = vec![root.join("README.md"), root.join("nails.1")];
    for dir in [
        "docs",
        "gui",
        "nails-api",
        "nails-base",
        "nails-cli",
        "nails-core",
        "nails-enter",
        "nails-init",
        "nails-kexec",
        "nails-platform",
    ] {
        texts(&root.join(dir), &mut found);
    }
    assert!(found.len() > 100, "only {} files read", found.len());
    for path in found {
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for line in text.lines() {
            // docs/configuration.md lists the forms that are refused.
            let refused = line.contains("Naming the decoy's own flake");
            assert!(
                refused || !names_a_decoy_configuration(line),
                "{}: {line}",
                path.display()
            );
        }
    }
}
