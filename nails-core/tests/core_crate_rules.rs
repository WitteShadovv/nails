// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The rules of the kexec preview's core crates, `nails-fence`, `nails-init`
//! and the entry's decoy side `nails-enter`, as tests: one mechanism for every
//! rule, so a change to a rule is a change to this file.
//!
//! - Each crate depends on its allowlist only, and defines no cargo feature
//!   and no build script: the binary that is tested is the one that runs.
//! - `unsafe` appears only in the files pinned below, as often as pinned.
//! - Production code holds none of the shapes that turn an error into a
//!   default and go on (`unwrap_or(`, `.ok()?`, `let _ =` and the rest).
//! - Production code names no distribution: it branches on facts.
//! - Each crate stays within its code-line budget. A budget only goes down,
//!   unless the commit that raises it says why.
//!
//! Two rules cover the entry's decoy side, `nails-enter` and the development
//! binary `nails-kexec`: the identifiers of the refusals `activate` can give
//! are pinned, and no text either crate holds names what the entry is for.
//!
//! A code line is a line that is neither blank nor a `//` comment, as
//! `scripts/check-line-count.sh` counts them. Production code is what a
//! release would build: not a test file (`tests.rs`, `tests_*.rs`,
//! `*_tests.rs`), not a Kani proof file (`*_proofs.rs`), and not the lines
//! that declare a test or proof module (`#[cfg(test)]` or `#[cfg(kani)]`,
//! its attributes and its `mod name;`).

// Tests look at their own temporary directories, never at the decoy.
#![allow(clippy::disallowed_methods)]
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// A core crate.
struct Core {
    /// Its directory in the workspace.
    name: &'static str,
    /// The crates its `[dependencies]` may name, exactly.
    dependencies: &'static [&'static str],
    /// The most code lines its production files may hold.
    budget: usize,
}

const CORES: &[Core] = &[
    // Raised from 1,000 for the entry's decoy side: the NVMe Identify read
    // and its pinned `unsafe` (whether the hidden disk's drive keeps a
    // persistent event log), the version marker nails-init carries, the
    // command line's DMA translation and oops words, and, later, the lines
    // that keep named PCI functions unbound and the carried command-line
    // words' grammar.
    // Raised from 1,100 to 1,130 as an exception: this crate is the only
    // home for unsafe code, and the tripwire's signal block and wait
    // (block_term, wait_term) need it. 1,140 for the lockdown a clone boots
    // with, 1,155 for the carried command-line words' table and grammar (at
    // most 1,160 was allowed), after a refactor freed 8 lines first. 1,160
    // (the limit allowed) for the claim of every NVIDIA function by pci-stub.
    // 1,230 for `nails-kexec unfence`, which changes the session's device
    // program in one step: the program query, the descriptor by identifier
    // and the attach with `BPF_F_REPLACE` are bpf calls, which live only here.
    // 1,272 for the limit of a power-off (`limit.rs`), which nails-init, the
    // tripwire and the entry share: this is the one crate all of them use.
    // Three copies of the wait for a sync went away for it.
    Core {
        name: "nails-fence",
        dependencies: &["libc", "rustix"],
        budget: 1_272,
    },
    // Lowered from 1,500 when the tripwire moved to its own crate: the init
    // path's size then, with the session's posture, plus about 5%.
    // Raised to 1,300 for the clone path (#312), the hook's verbs (#359),
    // the profile reading (#332, #337) and nomount (#338).
    // 1,310 for the /run/keys relabel request of an SELinux copy (#329).
    // 1,331 for the fence's revocation (#379): the udev rule and the
    // `nails-refence@.service` unit the posture writes for every family, on
    // top of next's nails-init as it was when #379 was rebased onto it.
    // Lowered to 1,260 by a trim (1,251 lines): duplicated logic merged,
    // `zone_name` moved to nails-fence, which the entry shares.
    // Lowered to 1,242: the hook reads no verb, and the waits of a power-off
    // moved to nails-fence.
    Core {
        name: "nails-init",
        dependencies: &["libc", "nails-fence", "nails-tripwire", "rustix"],
        budget: 1_242,
    },
    // The session's tripwire, a process of its own that nails-init's binary
    // starts: its own crate and budget, so nails-init's number stays the
    // init path's. Its size when it moved out (the counter rule, the effect
    // rows, the arrival and the records) plus about 5%.
    Core {
        name: "nails-tripwire",
        dependencies: &["libc", "nails-fence"],
        // +13 for nvmem write bits on every kernel and the compat files.
        budget: 495,
    },
    // The entry's decoy side reads nails-sys's leaf modules (the mountinfo
    // parser, the process and shell readers, the bounded tool runner and the
    // access-time rule), and serde_json for busctl's JSON output.
    Core {
        name: "nails-enter",
        dependencies: &["libc", "nails-fence", "nails-sys", "rustix", "serde_json"],
        budget: 1_900,
    },
];

/// The files of the core crates that hold `unsafe`, and how many of each
/// one's code lines hold the word. No other file holds it.
/// 18 for the signals a program ignores before its power-off, which rustix
/// does not offer.
const UNSAFE: &[(&str, usize)] = &[("nails-fence/src/sys.rs", 18)];

/// Shapes that turn an error into a default and go on.
const FAIL_OPEN: &[&str] = &[
    "unwrap_or(",
    "unwrap_or_default(",
    ".ok()?",
    ".ok();",
    "let _ =",
    "is_ok_and",
    "ExecStart=-",
];

/// Distribution names, matched as whole words in any case.
const DISTRIBUTIONS: &[&str] = &["os-release", "debian", "ubuntu", "fedora", "arch", "nixos"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("nails-core sits in the workspace directory")
        .to_path_buf()
}

fn manifest(core: &Core) -> toml::Table {
    let path = workspace_root().join(core.name).join("Cargo.toml");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.parse()
        .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// Every `.rs` file below `dir`, sorted.
fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut queue = vec![dir.to_path_buf()];
    while let Some(dir) = queue.pop() {
        let entries =
            std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                queue.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Every `.rs` file of the crate: its sources, tests and benchmarks.
fn all_files(core: &Core) -> Vec<PathBuf> {
    let root = workspace_root().join(core.name);
    ["src", "tests", "benches"]
        .iter()
        .map(|dir| root.join(dir))
        .filter(|dir| dir.is_dir())
        .flat_map(|dir| rust_files(&dir))
        .collect()
}

/// Whether the file holds tests or Kani proofs only.
fn is_test_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .expect("a file name");
    name == "tests.rs"
        || name.starts_with("tests_")
        || name.ends_with("_tests.rs")
        || name.ends_with("_proofs.rs")
}

/// The production files of the crate: its sources but the test files.
fn production_files(core: &Core) -> Vec<PathBuf> {
    rust_files(&workspace_root().join(core.name).join("src"))
        .into_iter()
        .filter(|path| !is_test_file(path))
        .collect()
}

/// The code lines of a file: neither blank nor a `//` comment.
fn code_lines(path: &Path) -> Vec<(usize, String)> {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let line = line.trim_start();
            !line.is_empty() && !line.starts_with("//")
        })
        .map(|(at, line)| (at + 1, line.to_string()))
        .collect()
}

/// The code lines of a production file that a release builds: without the
/// declarations of its test and proof modules.
fn shipped_lines(path: &Path) -> Vec<(usize, String)> {
    let mut shipped = Vec::new();
    let mut declaring = false;
    for (at, line) in code_lines(path) {
        let code = line.trim_start();
        if code.starts_with("#[cfg(test)]") || code.starts_with("#[cfg(kani)]") {
            declaring = true;
            continue;
        }
        if declaring && code.starts_with("#[") {
            continue;
        }
        let module = code.starts_with("mod ") && code.ends_with(';');
        if std::mem::take(&mut declaring) && module {
            continue;
        }
        shipped.push((at, line));
    }
    shipped
}

fn relative(path: &Path) -> String {
    path.strip_prefix(workspace_root())
        .expect("a path in the workspace")
        .to_string_lossy()
        .into_owned()
}

/// Whether `word` appears in `line` with no letter, digit or underscore
/// right before or after it (for `unsafe`), or no letter or digit (for a
/// distribution name, so `debian_release` matches too).
fn has_word(line: &str, word: &str, underscore_joins: bool) -> bool {
    let joins = |c: char| c.is_ascii_alphanumeric() || (underscore_joins && c == '_');
    line.match_indices(word).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + word.len()..].chars().next();
        !before.is_some_and(joins) && !after.is_some_and(joins)
    })
}

#[test]
fn each_core_crate_depends_on_its_allowlist_only() {
    for core in CORES {
        let manifest = manifest(core);
        let dependencies: BTreeSet<&str> = manifest
            .get("dependencies")
            .and_then(toml::Value::as_table)
            .map(|deps| deps.keys().map(String::as_str).collect())
            .unwrap_or_default();
        let allowed: BTreeSet<&str> = core.dependencies.iter().copied().collect();
        assert_eq!(dependencies, allowed, "{}", core.name);
        for table in ["build-dependencies", "features", "target"] {
            assert!(
                !manifest.contains_key(table),
                "{} has a [{table}] table",
                core.name
            );
        }
        let package = manifest["package"].as_table().expect("[package]");
        assert!(
            !package.contains_key("build"),
            "{} has a build script",
            core.name
        );
    }
}

#[test]
fn unsafe_code_sits_only_in_the_pinned_files() {
    let mut seen = BTreeSet::new();
    for core in CORES {
        for path in all_files(core) {
            let name = relative(&path);
            let count = code_lines(&path)
                .iter()
                .filter(|(_, line)| has_word(line, "unsafe", true))
                .count();
            let pinned = UNSAFE
                .iter()
                .find(|(file, _)| *file == name)
                .map_or(0, |(_, count)| *count);
            assert_eq!(count, pinned, "lines with `unsafe` in {name}");
            seen.insert(name);
        }
    }
    for (file, _) in UNSAFE {
        assert!(seen.contains(*file), "{file} is pinned but missing");
    }
}

#[test]
fn production_code_holds_no_fail_open_shape() {
    for core in CORES {
        for path in production_files(core) {
            for (at, line) in code_lines(&path) {
                for shape in FAIL_OPEN {
                    assert!(
                        !line.contains(shape),
                        "{}:{at} holds `{shape}`: {line}",
                        relative(&path)
                    );
                }
            }
        }
    }
}

#[test]
fn production_code_names_no_distribution() {
    for core in CORES {
        for path in production_files(core) {
            for (at, line) in code_lines(&path) {
                let lower = line.to_ascii_lowercase();
                for name in DISTRIBUTIONS {
                    assert!(
                        !has_word(&lower, name, false),
                        "{}:{at} names `{name}`: {line}",
                        relative(&path)
                    );
                }
            }
        }
    }
}

#[test]
fn each_core_crate_fits_its_budget() {
    for core in CORES {
        let lines: usize = production_files(core)
            .iter()
            .map(|path| shipped_lines(path).len())
            .sum();
        assert!(
            lines <= core.budget,
            "{} holds {lines} code lines, over its budget of {}",
            core.name,
            core.budget
        );
    }
}

#[test]
fn the_word_matchers_see_whole_words_only() {
    assert!(has_word("unsafe {", "unsafe", true));
    assert!(has_word("pub unsafe fn f()", "unsafe", true));
    assert!(!has_word("#[allow(unsafe_code)]", "unsafe", true));
    assert!(!has_word("deny(unsafe_op)", "unsafe", true));
    assert!(has_word("is_debian_like()", "debian", false));
    assert!(has_word("\"/etc/os-release\"", "os-release", false));
    assert!(!has_word("search", "arch", false));
    assert!(!has_word("architecture", "arch", false));
}

#[test]
fn test_files_are_told_apart_from_production_files() {
    for (name, test) in [
        ("src/tests.rs", true),
        ("src/tests_dm.rs", true),
        ("src/dm_tests.rs", true),
        ("src/dm.rs", false),
        ("src/contests.rs", false),
        ("src/range_proofs.rs", true),
    ] {
        assert_eq!(is_test_file(Path::new(name)), test, "{name}");
    }
}

#[test]
fn a_test_or_proof_module_declaration_is_not_shipped() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let file = dir.path().join("lib.rs");
    let text = "fn a() {}\n#[cfg(test)]\n#[path = \"a_tests.rs\"]\nmod tests;\n\
                #[cfg(kani)]\nmod proofs;\n#[cfg(test)]\nfn helper() {}\nmod real;\n";
    std::fs::write(&file, text).expect("write");
    let shipped: Vec<String> = shipped_lines(&file).into_iter().map(|(_, l)| l).collect();
    assert_eq!(shipped, ["fn a() {}", "fn helper() {}", "mod real;"]);
}

/// The NVMe admin commands the core crates may send: Identify (06h) only.
/// Get Log Page (02h) would carry the SMART log and the persistent event
/// log (0Dh) alike, and reading the event log opens a reporting context the
/// drive counts, so no other opcode may be built, and every command is
/// built in one place.
#[test]
fn the_only_nvme_admin_command_is_identify() {
    let mut builds = Vec::new();
    for core in CORES {
        for path in production_files(core) {
            for (at, line) in code_lines(&path) {
                let name = relative(&path);
                assert!(!line.contains("nvme_passthru"), "{name}:{at}: {line}");
                if line.contains("NvmeAdmin {") && !line.contains("struct NvmeAdmin") {
                    builds.push(format!("{name}:{at}"));
                }
                let field = line.trim_start().starts_with("opcode: ");
                if field && !line.contains("opcode: u8") {
                    assert!(
                        line.contains("opcode: NVME_IDENTIFY"),
                        "{name}:{at}: {line}"
                    );
                }
                if line.contains("pub const NVME_IDENTIFY") {
                    assert!(line.ends_with("= 0x06;"), "{name}:{at}: {line}");
                }
            }
        }
    }
    assert_eq!(
        builds.len(),
        1,
        "one NVMe admin command is built: {builds:?}"
    );
}

/// The decoy side of the entry: the crates whose texts `activate` prints.
const DECOY_SIDE: &[&str] = &["nails-enter", "nails-kexec"];

/// Every refusal identifier `activate` and the other verbs can give. A new
/// refusal adds its identifier here, and a removed one takes it out.
const REFUSAL_IDS: &[&str] = &[
    "cancel",
    "cancelled",
    "clock",
    "clone-busy",
    "clone-check",
    "clone-copy",
    "clone-image-based",
    "clone-not-empty",
    "clone-source",
    "clone-password",
    "close",
    "close-align",
    "copy",
    "core-dump",
    "crash-collector",
    "crash-kernel",
    "crash-reporter",
    "crypt-cipher",
    "crypt-feature",
    "crypt-iv",
    "crypt-keyring",
    "deactivate",
    "disk-driver",
    "disk-tunnel",
    "display-no-reset",
    "display-nvidia-only",
    "drive",
    "drive-log",
    "emergency",
    "end",
    "ending",
    "fapolicyd",
    "firmware-log",
    "guard",
    "hardware-watchdog",
    "init-build",
    "init-evaluate",
    "init-install",
    "init-jobs",
    "init-link-taken",
    "init-missing",
    "init-namespace",
    "init-not-ready",
    "init-option",
    "init-password",
    "init-source",
    "init-space",
    "init-unfinished",
    "init-version",
    "init-write",
    "iommu-off",
    "journal-write",
    "identity",
    "kept-check",
    "kernel-amd-graphics",
    "kernel-header",
    "kernel-hook",
    "kernel-init",
    "kernel-lockdown",
    "kernel-lockdown-lsm",
    "kernel-modules",
    "kernel-none",
    "kernel-pci-stub",
    "kernel-release",
    "kernel-storage",
    "kernel-too-old",
    "kernel-unreadable",
    "kexec-disabled",
    "kexec-limit",
    "kexec-load",
    "kexec-loaded",
    "kexec-target",
    "kexec-unload",
    "load-kexec",
    "log-accounting",
    "log-audit",
    "log-journal",
    "log-syslog",
    "logind-silent",
    "management-log",
    "media-changed",
    "media-empty",
    "media-entry",
    "media-fence",
    "media-fixed",
    "media-identity",
    "media-node",
    "media-partition",
    "media-revoke",
    "media-unreadable",
    "memory",
    "module-missing",
    "module-name",
    "module-unreadable",
    "mount-elsewhere",
    "network-mode",
    "no-diskseq",
    "not-confirmed",
    "not-session",
    "nvme-other",
    "pid-namespace",
    "platform",
    "root",
    "secret-store",
    "selinux",
    "settings-line",
    "settings-unreadable",
    "shutdown-blockers",
    "shutdown-under-way",
    "signals",
    "smartd-log",
    "stack-disk",
    "stack-not-crypt",
    "stack-unreadable",
    "storage-attached",
    "storage-unreadable",
    "systemd-version",
    "terminal-recorded",
    "tools",
    "unit",
    "unreadable",
    "visible-header",
    "vmd",
    "watch-mark",
    "volume-busy",
    "volume-filesystem",
    "volume-full",
    "volume-mount",
    "watchdog",
];

/// Words no text of the decoy side may hold, in any case: what the entry is
/// for, and the tool's name.
const DENIED: &[&str] = &[
    "other system",
    "hidden",
    "protected",
    "written",
    "nails",
    "decoy",
];

/// The decoy side's string literals that are no text it prints, each with
/// why.
const NOT_PRINTED: &[&str] = &[
    // The configuration's file name inside the RAM disk.
    "nails.conf",
    // The settings file's path in the volume: named only as the file to add
    // the accepting lines to, on a terminal nothing records.
    "etc/nails/kexec.conf",
    // The power-off hook's path in the volume's system, written into the
    // configuration.
    "/etc/systemd/system-shutdown/nails-power-off",
    // The same hook where upstream systemd-shutdown runs it.
    "/usr/lib/systemd/system-shutdown/nails-power-off",
    // The file name of the init program beside this one, which is read.
    "nails-init",
    // The init program's path in the volume's system, compared with the
    // one beside this program and never named.
    "/usr/local/sbin/nails-init",
    // A kept check's identifier, pinned against nails-core's registry, whose
    // checks and texts are the soft-reboot entry's. The operator's terminal
    // shows it as docs/kexec-refusals.md lists it.
    "hidden-volume",
    "decoy-persistence",
    "suspicious-nails-reference",
    // `init`'s files in the volume, written and never named: the shared
    // module's source file, the wrapper flake's and Nix's directories, the
    // program's own file name and its link.
    "hidden-module.nix",
    "etc/nails/init",
    "etc/nails/init-state",
    "etc/nails/passwords",
    "nails",
    "usr/local/sbin/nails",
    // The same two names on a volume an earlier preview set up, replaced.
    "nails-kexec",
    "usr/local/sbin/nails-kexec",
    // The wake alarm nails-init keeps in a session's `/run`, which the quick
    // endings read and never name.
    "run/nails-wakealarm",
    // The network mode's marker in the volume's system, read and never
    // named.
    "etc/nails/network-mode",
    // The list of the network settings the last entry put on the volume,
    // read and never named.
    "etc/nails/identity",
    // The device-mapper name of the session's root, compared with the one
    // `/` is mounted from and never named.
    "nails-root",
    // The revocation's rule and unit below `/run`, named only in a session.
    "udev/rules.d/90-nails-refence.rules",
    "systemd/system.control/nails-refence@.service",
];

/// The production files of the decoy side.
fn decoy_side_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for crate_dir in DECOY_SIDE {
        let dir = workspace_root().join(crate_dir).join("src");
        files.extend(
            rust_files(&dir)
                .into_iter()
                .filter(|path| !is_test_file(path)),
        );
    }
    files
}

/// The string literals of `text`, outside comments and character literals:
/// plain, byte and raw strings, read across lines, with a line's
/// continuation (`\` before the line break) and the escapes taken as the
/// compiler takes them, so a word split over two source lines is still
/// seen whole.
fn string_literals(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let at = |i: usize| chars.get(i).copied();
    let mut found = Vec::new();
    let mut i = 0;
    while let Some(c) = at(i) {
        let ident_before = i > 0 && at(i - 1).is_some_and(|p| p.is_alphanumeric() || p == '_');
        match c {
            '/' if at(i + 1) == Some('/') => {
                while at(i).is_some_and(|c| c != '\n') {
                    i += 1;
                }
            }
            '/' if at(i + 1) == Some('*') => {
                i += 2;
                while at(i).is_some() && !(at(i) == Some('*') && at(i + 1) == Some('/')) {
                    i += 1;
                }
                i += 2;
            }
            '\'' => {
                // A character literal ('x', '\n', '\'', '\u{..}'), or a
                // lifetime, which has no closing quote.
                if at(i + 1) == Some('\\') {
                    i += 2;
                    while at(i + 1).is_some_and(|c| c != '\'') {
                        i += 1;
                    }
                    i += 2;
                } else if at(i + 2) == Some('\'') {
                    i += 3;
                } else {
                    i += 1;
                }
            }
            'r' | 'b' if !ident_before => {
                // r"..", r#".."#, br"..": raw; b"..": a byte string.
                let mut j = i + 1;
                if c == 'b' && at(j) == Some('r') {
                    j += 1;
                }
                let raw = c == 'r' || j == i + 2;
                let mut hashes = 0;
                while raw && at(j) == Some('#') {
                    hashes += 1;
                    j += 1;
                }
                if at(j) != Some('"') {
                    i += 1;
                } else if raw {
                    let mut literal = String::new();
                    j += 1;
                    loop {
                        match at(j) {
                            None => break,
                            Some('"') if (1..=hashes).all(|k| at(j + k) == Some('#')) => {
                                j += 1 + hashes;
                                break;
                            }
                            Some(c) => literal.push(c),
                        }
                        j += 1;
                    }
                    found.push(literal);
                    i = j;
                } else {
                    i = j;
                }
            }
            '"' => {
                let mut literal = String::new();
                i += 1;
                while let Some(c) = at(i) {
                    i += 1;
                    match c {
                        '"' => break,
                        '\\' => {
                            let escaped = at(i);
                            i += 1;
                            match escaped {
                                Some('\n') => {
                                    while at(i).is_some_and(char::is_whitespace) {
                                        i += 1;
                                    }
                                }
                                Some('n') => literal.push('\n'),
                                Some('t') => literal.push('\t'),
                                Some('r') => literal.push('\r'),
                                Some('0') => literal.push('\0'),
                                Some('x') => i += 2,
                                Some('u') => {
                                    while at(i).is_some_and(|c| c != '}') {
                                        i += 1;
                                    }
                                    i += 1;
                                }
                                Some(other) => literal.push(other),
                                None => {}
                            }
                        }
                        c => literal.push(c),
                    }
                }
                found.push(literal);
                continue;
            }
            _ => i += 1,
        }
    }
    found
}

/// The identifiers `text` gives its refusals: the literals passed to
/// `Refusal::new`, and those passed to a private helper of the same file
/// that hands its `id` on to it. A forwarded `.id` is another refusal's. An
/// identifier given any other way (a constant, a local) would escape the
/// pinned list, so it is an error.
fn refusal_ids(text: &str) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    let mut helpers = BTreeSet::new();
    for (at, _) in text.match_indices("Refusal::new(") {
        let args = arguments(&text[at + "Refusal::new(".len()..]);
        let first = args.first().copied().unwrap_or_default();
        if first.starts_with('"') {
            ids.extend(string_literals(first).into_iter().next());
        } else if first == "id" {
            helpers.insert(id_helper(&text[..at])?);
        } else if !first.ends_with(".id") {
            return Err(format!("`Refusal::new({first}, ..)`"));
        }
    }
    for (name, position) in helpers {
        let call = format!("{name}(");
        for (at, _) in text.match_indices(&call) {
            let before = &text[..at];
            let part_of_name = before.ends_with(|c: char| c.is_alphanumeric() || c == '_');
            if part_of_name || before.ends_with('.') || before.ends_with("fn ") {
                continue;
            }
            let args = arguments(&text[at + call.len()..]);
            match args.get(position) {
                Some(arg) if arg.starts_with('"') => {
                    ids.extend(string_literals(arg).into_iter().next());
                }
                arg => return Err(format!("`{name}` is given {arg:?} as its identifier")),
            }
        }
    }
    Ok(ids)
}

/// The function that `before` ends in, which hands on its `id`: its name and
/// the position of `id` among its parameters. It must be private, so that
/// every call of it is in the same file.
fn id_helper(before: &str) -> Result<(String, usize), String> {
    let at = before.rfind("fn ").ok_or("an `id` outside a function")?;
    let line = before[..at].rsplit('\n').next().unwrap_or_default();
    let after = &before[at + "fn ".len()..];
    let (name, parameters) = after.split_once('(').ok_or("a function without `(`")?;
    let position = arguments(parameters)
        .iter()
        .position(|parameter| *parameter == "id: &'static str");
    match position {
        Some(position) if line.trim().is_empty() => Ok((name.to_string(), position)),
        _ => Err(format!(
            "`{name}` is not a private helper with `id: &'static str`"
        )),
    }
}

/// The comma-separated parts of `text` up to the bracket that closes the list
/// it starts in, each trimmed. Brackets and commas inside a string literal do
/// not count.
fn arguments(text: &str) -> Vec<&str> {
    let (mut parts, mut start, mut depth) = (Vec::new(), 0, 0_usize);
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in text.char_indices() {
        if quoted {
            quoted = escaped || c != '"';
            escaped = !escaped && c == '\\';
            continue;
        }
        match c {
            '"' => quoted = true,
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => {
                parts.push(text[start..i].trim());
                break;
            }
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.retain(|part| !part.is_empty());
    parts
}

#[test]
fn refusal_ids_are_seen_through_a_helper_and_nowhere_else_hidden() {
    let helper = "fn refused(id: &'static str) -> F {\n    Refusal::new(id, text)\n}\n";
    let text = format!("{helper}a.map_err(refused(\"one-id\"))?; Refusal::new(\n \"two\", t);");
    assert_eq!(refusal_ids(&text).unwrap(), ["two", "one-id"]);
    for hidden in [
        format!("{helper}refused(NAME);"),
        format!("pub {helper}"),
        "Refusal::new(NAME, t)".to_string(),
        "Refusal::new(&format!(\"a-{b}\"), t)".to_string(),
    ] {
        assert!(refusal_ids(&hidden).is_err(), "{hidden}");
    }
}

/// `activate`'s refusals keep their identifiers, which tests, the harness
/// and the operator's notes match on, and each is listed once.
#[test]
fn kexec_refusal_ids_are_pinned() {
    let mut found = BTreeSet::new();
    for path in decoy_side_files() {
        let text = std::fs::read_to_string(&path).expect("a source file");
        let ids = refusal_ids(&text).unwrap_or_else(|why| panic!("{}: {why}", relative(&path)));
        found.extend(ids);
    }
    let pinned: BTreeSet<String> = REFUSAL_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(
        pinned.len(),
        REFUSAL_IDS.len(),
        "an identifier is pinned twice"
    );
    assert_eq!(found, pinned, "the refusal identifiers changed");
}

/// The files and programs a text for the operator's own terminal may name:
/// the documented ones a fix is about.
const TERMINAL_NAMES: &[&str] = &[
    "etc/nails/kexec.conf",
    "nails-power-off",
    "nails-init",
    "nails-kexec",
];

/// The files of the decoy side that may take the words out of a text for the
/// terminal, and how often: its printer, the readiness report's, and the block
/// of settings lines.
const TERMINAL_PRINTERS: &[(&str, usize)] = &[
    // The settings file's name in the block of lines to add, which is said only
    // after the check that refuses a recorded terminal.
    ("nails-kexec/src/accepts.rs", 1),
    ("nails-kexec/src/readiness.rs", 1),
    ("nails-kexec/src/terminal.rs", 2),
];

/// `text` without the string literals given to `terminal!`, and those
/// literals as written: the only ones of the operator's terminal. Whatever
/// else is written after the macro's name stays, and so counts as the rest.
fn split_terminal(text: &str) -> (String, Vec<String>) {
    let (mut rest, mut shown) = (String::new(), Vec::new());
    let mut left = text;
    while let Some(at) = left.find("terminal!(") {
        let (before, call) = left.split_at(at + "terminal!(".len());
        rest.push_str(before);
        // Another macro whose name only ends like this one.
        if left[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            left = call;
            continue;
        }
        let literal = call.trim_start();
        let mut escaped = false;
        let end = literal.char_indices().skip(1).find(|(_, c)| {
            let ends = *c == '"' && !escaped;
            escaped = *c == '\\' && !escaped;
            ends
        });
        left = match end {
            Some((end, _)) if literal.starts_with('"') => {
                shown.push(literal[..=end].to_string());
                &literal[end + 1..]
            }
            _ => call,
        };
    }
    rest.push_str(left);
    (rest, shown)
}

/// The first word of [`DENIED`] in `text`, in any case.
fn denied(text: &str) -> Option<&'static str> {
    let lower = text.to_lowercase();
    DENIED.iter().copied().find(|word| lower.contains(word))
}

/// [`denied`] for a text of the operator's terminal, where
/// [`TERMINAL_NAMES`] may stand.
fn denied_on_the_terminal(text: &str) -> Option<&'static str> {
    let bare = TERMINAL_NAMES
        .iter()
        .fold(text.to_string(), |text, name| text.replace(name, ""));
    denied(&bare)
}

/// No text the decoy side holds names what the entry is for: the decoy's
/// logs, files, units and process list are the decoy's. The test covers the
/// string literals of `nails-enter` and `nails-kexec`, in two classes.
/// A literal is taken for one that can outlive the terminal or be seen by
/// others, and holds no denied word at all. Only a literal given to
/// `nails-kexec`'s `terminal!`, whose type reaches nothing but the operator's
/// own terminal, may name the documented files. The kept checks print the
/// texts of `nails-core`, which go to that terminal alone.
#[test]
fn decoy_visible_strings_name_nothing_denied() {
    let (mut named, mut seen) = (Vec::new(), 0);
    for path in decoy_side_files() {
        let mut text = std::fs::read_to_string(&path).expect("a source file");
        if relative(&path) == "nails-kexec/src/checks.rs" {
            // The entry's own copy of this list, compared and never printed.
            let list = format!(
                "pub const WITHHELD: [&str; {}] =\n    {DENIED:?};",
                DENIED.len()
            );
            assert_eq!(text.matches(&list).count(), 1, "WITHHELD is not DENIED");
            text = text.replace(&list, "");
        }
        let (rest, shown) = split_terminal(&text);
        for literal in string_literals(&rest) {
            if NOT_PRINTED.contains(&literal.as_str()) {
                continue;
            }
            if let Some(word) = denied(&literal) {
                named.push(format!("{}: {literal:?} holds {word:?}", relative(&path)));
            }
        }
        for literal in shown.iter().flat_map(|literal| string_literals(literal)) {
            seen += 1;
            if let Some(word) = denied_on_the_terminal(&literal) {
                named.push(format!(
                    "{}: {literal:?}, on the terminal, holds {word:?}",
                    relative(&path)
                ));
            }
        }
    }
    assert!(named.is_empty(), "{named:#?}");
    assert!(seen > 30, "the terminal's texts are not found: {seen}");
}

/// A text for the terminal leaves its type only in the terminal's printers,
/// and is made only by the macro the test above reads.
#[test]
fn a_terminal_text_reaches_only_the_terminals_printers() {
    let (mut leaves, mut made, mut macros) = (Vec::new(), Vec::new(), 0);
    for path in decoy_side_files() {
        let text = std::fs::read_to_string(&path).expect("a source file");
        let count = |what: &str| text.matches(what).count();
        if count(".shown()") > 0 {
            leaves.push((relative(&path), count(".shown()")));
        }
        macros += count("macro_rules! terminal");
        if count("of_macro(") > 0 {
            made.push((relative(&path), count("of_macro(")));
        }
    }
    leaves.sort();
    let printers: Vec<(String, usize)> = TERMINAL_PRINTERS
        .iter()
        .map(|(path, count)| (path.to_string(), *count))
        .collect();
    assert_eq!(leaves, printers);
    assert_eq!(made, [("nails-kexec/src/terminal.rs".to_string(), 2)]);
    assert_eq!(macros, 1, "one macro of that name");
    let terminal = workspace_root().join("nails-kexec/src/terminal.rs");
    let terminal = std::fs::read_to_string(terminal).expect("the printer's source");
    assert!(terminal.contains("#[derive(Clone, Copy, PartialEq, Eq)]\npub struct Text("));
    for way in [
        "Display for Text",
        "Debug for Text",
        "Deref for Text",
        "AsRef<",
        "From<Text>",
    ] {
        assert!(!terminal.contains(way), "{way}");
    }
}

#[test]
fn only_a_literal_of_the_terminal_macro_may_name_a_documented_file() {
    let text =
        "arg(\"nails-init\"); say(terminal!(\n    \"copy \\\"nails-init\\\" there\"\n)); f(\"x\")";
    let (rest, shown) = split_terminal(text);
    assert_eq!(string_literals(&rest), ["nails-init", "x"]);
    assert_eq!(shown, ["\"copy \\\"nails-init\\\" there\""]);
    // Another macro: its literal is of the first class.
    let (rest, shown) = split_terminal("my_terminal!(\"nails-init\")");
    assert_eq!(
        (string_literals(&rest), shown.len()),
        (vec!["nails-init".to_string()], 0)
    );
    // Not a literal: it stays with the rest.
    let (rest, shown) = split_terminal("terminal!(concat!(\"nails\"))");
    assert_eq!(
        (string_literals(&rest), shown.len()),
        (vec!["nails".to_string()], 0)
    );
    assert_eq!(denied("put nails-init there"), Some("nails"));
    assert_eq!(
        denied_on_the_terminal("put nails-init over etc/nails/kexec.conf"),
        None
    );
    assert_eq!(
        denied_on_the_terminal("the Hidden nails-init"),
        Some("hidden")
    );
    assert_eq!(denied_on_the_terminal("run nails again"), Some("nails"));
}

#[test]
fn the_string_scanner_reads_across_lines_and_raw_strings() {
    let text = "let a = \"one \\\n         two\\n\"; /* \"block\" */\n\
                let b = r#\"say \"hi\"\"#; let c = br\"raw\"; let d = b\"bytes\";\n\
                let e = b'x'; let f = '\\u{41}'; let g = \"after\";\n";
    assert_eq!(
        string_literals(text),
        ["one two\n", "say \"hi\"", "raw", "bytes", "after"]
    );
    let split = "say(\"the hid\\\n    den one\")";
    assert_eq!(string_literals(split), ["the hidden one"]);
}

#[test]
fn the_string_scanner_sees_literals_and_skips_comments_and_characters() {
    let text = "let a = \"one \\\"two\\\"\"; // \"comment\"\n\
                let b = '\"'; let c = '\\''; let d: &'a str = \"three\";\n\
                Refusal::new(\n    \"an-id\", \"a text\");\n";
    assert_eq!(
        string_literals(text),
        ["one \"two\"", "three", "an-id", "a text"]
    );
    assert_eq!(refusal_ids(text).unwrap(), ["an-id"]);
    let denied = string_literals("say(\"the Hidden one\")")
        .into_iter()
        .next()
        .expect("one");
    assert!(
        DENIED
            .iter()
            .any(|word| denied.to_lowercase().contains(word))
    );
}
