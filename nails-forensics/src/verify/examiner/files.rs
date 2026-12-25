// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The examiner checks that read files on the mounted decoy root.

use super::{ExaminerFinding, ExaminerOptions, NOT_RESOLVED, in_root, in_root_entry};
use crate::filesystem::real::{OpenKind, open_noatime, read_dir_noatime, read_start_noatime};
use crate::forensic::entropy;
use crate::forensic::tree::{WalkLimits, walk_files};
use crate::verify::Severity;
use crate::verify::verifier::login_account;
use nails_base::crypttab::parse_crypttab;
use nails_base::hidden_root::separation::{CRYPTTABS, TABLES, table_lines};
use nails_sys::nomount;
use rustix::fs::FileType;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::ErrorKind;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// Most bytes read from a configuration or history file.
const TEXT_LIMIT: u64 = 4 << 20;
/// Bytes per entropy sample of a container candidate.
const SAMPLE: usize = 64 << 10;
/// Directories the container walk never enters: pseudo filesystems, the
/// read-only Nix store, whose build outputs are not where a container hides,
/// and the firmware directories, whose blobs (Intel microcode among them) are
/// encrypted by their vendors and read as random. On a real Debian install the
/// microcode alone put seven "containers" in every report.
const WALK_SKIP: &[&str] = &[
    "proc",
    "sys",
    "dev",
    "run",
    "nix/store",
    "usr/lib/firmware",
    "lib/firmware",
];

/// Read at most `limit` bytes of a regular file without following a final
/// symlink or touching its access time, and whether the file holds more.
fn read_text(path: &Path, limit: u64) -> std::io::Result<(String, bool)> {
    let (bytes, more) = read_start_noatime(path, OpenKind::FileNoFollow, limit)?;
    Ok((String::from_utf8_lossy(&bytes).into_owned(), more))
}

/// The text of the decoy's file `rel`, read inside the root ([`in_root`])
/// with [`read_text`]. A file that is there but cannot be read, a link that
/// leads to no readable file inside the root among them, goes to
/// `not_checked`, with what it is read `for` and, for a link, where it leads.
/// A link to `/dev/null`, as a history kept from being written is, holds
/// nothing by design and is passed over. A file that does not resolve inside
/// the root is not read at all. One longer than [`TEXT_LIMIT`] is read up to
/// there and goes to `not_checked` for the rest.
fn read_decoy(
    root: &Path,
    rel: impl AsRef<Path>,
    purpose: &str,
    not_checked: &mut Vec<String>,
) -> Option<String> {
    let path = rel.as_ref();
    let rel = path.display();
    let Some(place) = in_root(root, path) else {
        not_checked.push(format!("{rel}, read for {purpose} ({NOT_RESOLVED})"));
        return None;
    };
    let error = match read_text(&place, TEXT_LIMIT) {
        Ok((text, more)) => {
            if more {
                not_checked.push(format!(
                    "{rel} beyond its first {} MiB, read for {purpose}",
                    TEXT_LIMIT >> 20
                ));
            }
            return Some(text);
        }
        Err(error) => error,
    };
    if place == root.join("dev/null") {
        return None;
    }
    let found = in_root_entry(root, path).map(|entry| nomount::file_type(&entry, false));
    // Below a folder this user may not search, say. Below a file nothing is.
    if let Some(Err(error)) = &found
        && error.kind() != ErrorKind::NotADirectory
    {
        let why = format!("it could not be looked at: {error}");
        not_checked.push(format!("{rel}, read for {purpose} ({why})"));
    }
    if let Some(Ok(Some(kind))) = found {
        let why = if kind == FileType::Symlink {
            let target = place.strip_prefix(root).unwrap_or(&place);
            format!(
                "a link that leads to /{} inside the root, where no file can be read",
                target.display()
            )
        } else {
            format!("it could not be read: {error}")
        };
        not_checked.push(format!("{rel}, read for {purpose} ({why})"));
    }
    None
}

/// The decoy paths of what lies in the decoy's folder `dir`, sorted, the
/// folder looked up inside the root ([`in_root`]). A folder that is there but
/// cannot be listed goes to `not_checked`, as does a link that leads to none,
/// with what it is listed `for`. Where nothing is, nothing is left unread.
fn list_decoy(
    root: &Path,
    dir: &str,
    purpose: &str,
    not_checked: &mut Vec<String>,
) -> Vec<PathBuf> {
    let why = match in_root(root, dir) {
        None => NOT_RESOLVED.to_string(),
        Some(place) => match read_dir_noatime(&place) {
            Ok(entries) => {
                let mut paths: Vec<_> = entries
                    .into_iter()
                    .map(|entry| Path::new(dir).join(entry.name))
                    .collect();
                paths.sort();
                return paths;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let link = in_root_entry(root, dir)
                    .is_some_and(|entry| nomount::look(&entry, false).is_ok());
                if !link {
                    return Vec::new();
                }
                let target = place.strip_prefix(root).unwrap_or(&place);
                format!(
                    "a link that leads to /{} inside the root, where nothing is",
                    target.display()
                )
            }
            Err(error) => format!("it could not be listed: {error}"),
        },
    };
    not_checked.push(format!("{dir}, listed for {purpose} ({why})"));
    Vec::new()
}

fn finding(
    id: &'static str,
    severity: Severity,
    location: impl Into<String>,
    evidence: impl Into<String>,
) -> ExaminerFinding {
    ExaminerFinding {
        catalog_id: id,
        severity,
        location: location.into(),
        evidence: evidence.into(),
    }
}

/// Lines of a config file without comments and blank lines.
fn config_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The entries of both crypttabs, every line of the clonetab, veritytab and
/// integritytab, and fstab entries that mount a mapper or a loop file.
///
/// A crypttab entry warns when it opens a TrueCrypt or VeraCrypt volume (by
/// any option systemd opens as one,
/// [`is_tcrypt`](nails_base::crypttab::CrypttabEntry::is_tcrypt)), a
/// headerless `plain` mapping or a file. A line of the other three tables
/// warns when it names a file.
pub(super) fn config_entries(root: &Path, not_checked: &mut Vec<String>) -> Vec<ExaminerFinding> {
    const PURPOSE: &str = "the crypttab and fstab entries";
    let mut out = Vec::new();
    for file in CRYPTTABS {
        let Some(text) = read_decoy(root, file, PURPOSE, not_checked) else {
            continue;
        };
        for entry in parse_crypttab(&text) {
            let deniable = entry.is_tcrypt() || entry.has_option("plain");
            let source = entry.source.as_str();
            let file_backed = source.starts_with('/') && !source.starts_with("/dev/");
            let severity = if deniable || file_backed {
                Severity::Warn
            } else {
                Severity::Info
            };
            let mut evidence = format!("encrypted mapping {} from {source}", entry.name);
            if !entry.options.is_empty() {
                evidence.push_str(&format!(" ({})", entry.options.join(",")));
            }
            out.push(finding("crypttab-fstab", severity, file, evidence));
        }
    }
    for file in TABLES {
        let Some(text) = read_decoy(root, file, PURPOSE, not_checked) else {
            continue;
        };
        for line in table_lines(&text) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let names_a_file = fields
                .iter()
                .any(|field| field.starts_with('/') && !field.starts_with("/dev/"));
            let severity = if names_a_file {
                Severity::Warn
            } else {
                Severity::Info
            };
            out.push(finding(
                "crypttab-fstab",
                severity,
                file,
                format!("device mapping {}", fields.join(" ")),
            ));
        }
    }
    if let Some(text) = read_decoy(root, "/etc/fstab", PURPOSE, not_checked) {
        for line in config_lines(&text) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let source = fields.first().copied().unwrap_or("");
            let target = fields.get(1).copied().unwrap_or("");
            let options = fields.get(3).copied().unwrap_or("");
            let loop_mount = options
                .split(',')
                .any(|opt| opt == "loop" || opt.starts_with("loop="));
            if source.starts_with("/dev/mapper/") || loop_mount {
                let severity = if loop_mount {
                    Severity::Warn
                } else {
                    Severity::Info
                };
                out.push(finding(
                    "crypttab-fstab",
                    severity,
                    "/etc/fstab",
                    format!("{source} mounted on {target} ({options})"),
                ));
            }
        }
    }
    out
}

/// The value of `key = "..."` (or `key = N`) in LVM metadata text.
fn lvm_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().map(str::trim).find_map(|line| {
        let rest = line
            .strip_prefix(key)?
            .trim_start()
            .strip_prefix('=')?
            .trim();
        let value = rest.split('#').next()?.trim();
        Some(value.trim_matches('"'))
    })
}

/// The volume group name: the first top-level `name {` block.
fn lvm_vg_name(text: &str) -> Option<&str> {
    text.lines().find_map(|line| {
        let trimmed = line.trim_end();
        if line.starts_with(char::is_whitespace) {
            return None;
        }
        trimmed.strip_suffix('{').map(str::trim)
    })
}

/// Every metadata file under /etc/lvm/archive and /etc/lvm/backup.
pub(super) fn lvm_metadata(root: &Path, not_checked: &mut Vec<String>) -> Vec<ExaminerFinding> {
    const PURPOSE: &str = "the LVM metadata";
    let mut out = Vec::new();
    for dir in ["/etc/lvm/archive", "/etc/lvm/backup"] {
        for file in list_decoy(root, dir, PURPOSE, not_checked) {
            let Some(text) = read_decoy(root, &file, PURPOSE, not_checked) else {
                continue;
            };
            let vg = lvm_vg_name(&text).unwrap_or("?");
            let mut evidence = format!("volume group {vg}");
            if let Some(description) = lvm_value(&text, "description") {
                evidence.push_str(&format!(": {description}"));
            }
            if let Some(host) = lvm_value(&text, "creation_host") {
                evidence.push_str(&format!(" on host {host}"));
            }
            if let Some(time) = lvm_value(&text, "creation_time")
                .and_then(|value| value.parse::<i64>().ok())
                .and_then(nails_base::time::utc_seconds)
            {
                evidence.push_str(&format!(" at {time}"));
            }
            out.push(finding(
                "lvm-metadata-archive",
                Severity::Warn,
                file.display().to_string(),
                evidence,
            ));
        }
    }
    out
}

/// The encryption tools whose presence and use an examiner reads.
const TOOLS: &[(&str, Severity)] = &[
    ("veracrypt", Severity::Warn),
    ("truecrypt", Severity::Warn),
    ("tcplay", Severity::Warn),
    ("zuluCrypt-cli", Severity::Warn),
    ("cryptsetup", Severity::Info),
];
/// Where the tools are installed on an FHS system.
const TOOL_DIRS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/opt/veracrypt/bin",
];

/// Installed encryption tools and their access times.
///
/// On an FHS root the usual bin directories are probed; on a NixOS root the
/// store directory names are listed (without reading the store) and the tool
/// binary inside each matching store path is probed.
///
/// A decoy whose `/nix` is a filesystem of its own that is not mounted under
/// the root shows an empty store, and the store reads clean then: see
/// [`store_unread`].
pub(super) fn tooling(root: &Path) -> Vec<ExaminerFinding> {
    let mut found: Vec<(String, PathBuf, Severity)> = Vec::new();
    for (tool, severity) in TOOLS {
        for dir in TOOL_DIRS {
            let rel = format!("{dir}/{tool}");
            if let Some(path) = in_root_entry(root, &rel)
                && nomount::look(&path, false).is_ok()
            {
                found.push((rel, path, *severity));
            }
        }
    }
    if let Some(store) = in_root(root, "/nix/store")
        && let Ok(entries) = read_dir_noatime(&store)
    {
        for entry in entries {
            let name = entry.name.to_string_lossy();
            for (tool, severity) in TOOLS {
                let marker = format!("-{}-", tool.to_lowercase());
                if name.to_lowercase().contains(&marker) && !name.ends_with(".drv") {
                    for sub in ["bin", "sbin"] {
                        let rel = format!("/nix/store/{name}/{sub}/{tool}");
                        if let Some(path) = in_root_entry(root, &rel)
                            && nomount::look(&path, false).is_ok()
                        {
                            found.push((rel, path, *severity));
                        }
                    }
                }
            }
        }
    }
    found
        .into_iter()
        .map(|(rel, path, severity)| {
            let evidence = match nomount::look(&path, false) {
                Ok(meta) if FileType::from_raw_mode(meta.stx_mode.into()) == FileType::Symlink => {
                    "installed (a link)".to_string()
                }
                Ok(meta) => {
                    let (read, written) = (meta.stx_atime.tv_sec, meta.stx_mtime.tv_sec);
                    let atime = stamp(read);
                    let used = if read > written.max(meta.stx_ctime.tv_sec) {
                        format!(", read after it was installed (last access {atime})")
                    } else {
                        format!(", last access {atime}")
                    };
                    format!("installed{used}")
                }
                Err(_) => "installed".to_string(),
            };
            finding("backend-tooling", severity, rel, evidence)
        })
        .collect()
}

/// Whether the decoy keeps a Nix store the tool check had nothing to read in:
/// `/nix` is a folder under `root`, but `/nix/store` is missing, empty or
/// cannot be listed, as when the decoy's `/nix` is a filesystem of its own
/// that is not mounted there. A root without `/nix` keeps no store.
pub(super) fn store_unread(root: &Path) -> bool {
    in_root(root, "/nix").is_some_and(|nix| nomount::is_dir(&nix))
        && in_root(root, "/nix/store")
            .is_none_or(|store| read_dir_noatime(&store).map_or(true, |entries| entries.is_empty()))
}

fn stamp(secs: i64) -> String {
    nails_base::time::utc_seconds(secs).unwrap_or_else(|| secs.to_string())
}

/// Leading bytes of the formats a container candidate must not start with.
const FILE_MAGICS: &[(usize, &[u8])] = &[
    (0, b"\x1f\x8b"),
    (0, b"\xfd7zXZ\x00"),
    (0, b"\x28\xb5\x2f\xfd"),
    (0, b"BZh"),
    (0, b"7z\xbc\xaf\x27\x1c"),
    (0, b"PK\x03\x04"),
    (0, b"Rar!"),
    (0, b"\x89PNG"),
    (0, b"\xff\xd8\xff"),
    (0, b"GIF8"),
    (0, b"%PDF"),
    (0, b"\x7fELF"),
    (0, b"OggS"),
    (0, b"RIFF"),
    (4, b"ftyp"),
    (0, b"\x1a\x45\xdf\xa3"),
    (0, b"SQLite format 3"),
    (0, b"hsqs"),
    (0, b"\x04\x22\x4d\x18"),
    (0, b"MSCF"),
    (0, b"!<arch>"),
    (0, b"fLaC"),
    (0, b"ID3"),
    (0, b"QFI\xfb"),
    (0, b"KDMV"),
    (0, b"LPKSHHRH"),
    (0, b"PACK"),
    (0, b"\xca\xfe\xba\xbe"),
    (0, b"\x00asm"),
    (0, b"-----BEGIN"),
];

/// What the container walk found.
pub(super) struct Containers {
    /// The findings.
    pub findings: Vec<ExaminerFinding>,
    /// Decoy paths of the candidates, for the history check.
    pub candidates: Vec<String>,
    /// What the walk could not cover.
    pub not_checked: Vec<String>,
}

/// The most places one line of the areas not checked names; the rest are
/// counted.
const NAMED_PLACES: usize = 8;

/// `paths`, places under `root` the container walk left out for `why`, as one
/// line of the areas not checked, by their decoy paths. `None` for none.
fn left_out(root: &Path, mut paths: Vec<PathBuf>, why: &str) -> Option<String> {
    paths.sort();
    let mut names: Vec<String> = paths
        .iter()
        .take(NAMED_PLACES)
        .map(|path| format!("/{}", path.strip_prefix(root).unwrap_or(path).display()))
        .collect();
    if paths.len() > NAMED_PLACES {
        names.push(format!("{} more", paths.len() - NAMED_PLACES));
    }
    (!names.is_empty()).then(|| format!("container files in {} ({why})", names.join(", ")))
}

/// The TCHunt heuristic: a file at least `container_min_size` long whose size
/// is a multiple of 512, that starts with no known format and whose samples
/// all read as random. A file that starts with a LUKS header is a LUKS
/// container and is reported as such. What the walk leaves out, a filesystem
/// mounted below the root among it, goes to `not_checked`.
pub(super) fn containers(root: &Path, options: &ExaminerOptions) -> Containers {
    let mut findings = Vec::new();
    let mut unopened = Vec::new();
    let mut candidates = Vec::new();
    let limits = WalkLimits {
        max_entries: options.max_walk_entries,
        ..WalkLimits::default()
    };
    let summary = walk_files(root, WALK_SKIP, limits, |path, meta| {
        let size = meta.stx_size;
        if size < options.container_min_size || size % 512 != 0 {
            return;
        }
        let Ok(fd) = open_noatime(path, OpenKind::FileNoFollow) else {
            unopened.push(path.to_path_buf());
            return;
        };
        let file = File::from(fd);
        let mut head = vec![0u8; SAMPLE];
        let Ok(read) = file.read_at(&mut head, 0) else {
            unopened.push(path.to_path_buf());
            return;
        };
        head.truncate(read);
        let decoy_path = format!("/{}", path.strip_prefix(root).unwrap_or(path).display());
        if head.starts_with(b"LUKS\xba\xbe") {
            findings.push(finding(
                "container-candidates",
                Severity::Warn,
                decoy_path.clone(),
                format!("LUKS container file ({size} bytes)"),
            ));
            candidates.push(decoy_path);
            return;
        }
        if FILE_MAGICS.iter().any(|(at, magic)| {
            head.len() >= at + magic.len() && &head[*at..at + magic.len()] == *magic
        }) {
            return;
        }
        let mut samples = vec![entropy::bits_per_byte(&head)];
        for offset in [size / 2, size.saturating_sub(SAMPLE as u64)] {
            let mut buf = vec![0u8; SAMPLE];
            if let Ok(read) = file.read_at(&mut buf, offset) {
                buf.truncate(read);
                samples.push(entropy::bits_per_byte(&buf));
            }
        }
        if entropy::all_high(&samples) {
            let lowest = samples.iter().copied().fold(f64::INFINITY, f64::min);
            findings.push(finding(
                "container-candidates",
                Severity::Warn,
                decoy_path.clone(),
                format!(
                    "{size} bytes, a multiple of 512, no known header, random-looking ({lowest:.3} bits/byte or more)"
                ),
            ));
            candidates.push(decoy_path);
        }
    });
    let mut not_checked = vec![format!(
        "container files under {} (skipped by the container walk)",
        WALK_SKIP
            .iter()
            .map(|dir| format!("/{dir}"))
            .collect::<Vec<_>>()
            .join(", ")
    )];
    if summary.truncated {
        not_checked.push(format!(
            "files beyond the first {} entries of the container walk",
            options.max_walk_entries
        ));
    }
    unopened.extend(summary.unreadable);
    not_checked.extend(
        [
            left_out(
                root,
                summary.other_filesystems,
                "on another filesystem, which the container walk does not enter",
            ),
            left_out(root, summary.too_deep, "too deep for the container walk"),
            left_out(root, unopened, "could not be read"),
        ]
        .into_iter()
        .flatten(),
    );
    Containers {
        findings,
        candidates,
        not_checked,
    }
}

/// The homes to read history from, as the decoy names them: /root, every
/// passwd home below /home, the home of every other account that
/// [`login_account`] takes, and every folder of /home. Two of them can name
/// one folder, as /home/alice and /var/home/alice do where /home is a link to
/// var/home.
fn homes(root: &Path, not_checked: &mut Vec<String>) -> Vec<PathBuf> {
    const PURPOSE: &str = "the homes whose history is read";
    let mut homes = vec![PathBuf::from("/root")];
    let passwd = read_decoy(root, "/etc/passwd", PURPOSE, not_checked).unwrap_or_default();
    homes.extend(passwd.lines().filter_map(|line| {
        let below_home = line.split(':').nth(5);
        below_home
            .filter(|home| home.starts_with("/home/"))
            .or_else(|| Some(login_account(line)?.1).filter(|home| home.starts_with('/')))
            .map(PathBuf::from)
    }));
    homes.extend(list_decoy(root, "/home", PURPOSE, not_checked));
    let mut seen = BTreeSet::new();
    homes.retain(|home| seen.insert(home.clone()));
    homes
}

/// Shell commands that open encrypted storage.
const UNLOCK_COMMANDS: &[&str] = &[
    "cryptsetup",
    "veracrypt",
    "truecrypt",
    "tcplay",
    "udisksctl unlock",
    "zulucrypt",
];
/// File-name endings conventionally used for containers.
const CONTAINER_SUFFIXES: &[&str] = &[".hc", ".tc", ".vc", ".luks"];

/// Recent-files entries, VeraCrypt history and shell lines that name a
/// container or an unlock.
pub(super) fn history(
    root: &Path,
    candidates: &[String],
    not_checked: &mut Vec<String>,
) -> Vec<ExaminerFinding> {
    const PURPOSE: &str = "history naming a container or unlock";
    let mut out = Vec::new();
    let names_container = |text: &str| {
        candidates.iter().any(|path| text.contains(path.as_str()))
            || CONTAINER_SUFFIXES.iter().any(|suffix| {
                text.split(['"', '\'', ' ', '<', '>'])
                    .any(|word| word.to_lowercase().ends_with(suffix))
            })
    };
    let mut read = BTreeSet::new();
    for home in homes(root, not_checked) {
        // Each file of a home that does not resolve inside the root would
        // say so: the home says it once.
        let Some(place) = in_root(root, &home) else {
            let home = home.display();
            not_checked.push(format!("{home}, read for {PURPOSE} ({NOT_RESOLVED})"));
            continue;
        };
        // One folder under two names is one home.
        if !read.insert(place) {
            continue;
        }
        let recent = home.join(".local/share/recently-used.xbel");
        if let Some(text) = read_decoy(root, &recent, PURPOSE, not_checked) {
            for line in text.lines().filter(|line| line.contains("href=")) {
                if names_container(line) {
                    let href = line
                        .split("href=\"")
                        .nth(1)
                        .and_then(|rest| rest.split('"').next())
                        .unwrap_or(line.trim());
                    out.push(finding(
                        "container-history",
                        Severity::Warn,
                        recent.display().to_string(),
                        format!("recently used: {href}"),
                    ));
                }
            }
        }
        for name in ["History.xml", "Favorite Volumes.xml"] {
            let rel = home.join(".config/VeraCrypt").join(name);
            if let Some(text) = read_decoy(root, &rel, PURPOSE, not_checked) {
                let volumes: Vec<&str> = text
                    .split("<volume")
                    .skip(1)
                    .filter_map(|rest| rest.split_once('>').map(|(_, tail)| tail))
                    .filter_map(|tail| tail.split("</volume>").next())
                    .collect();
                for volume in volumes {
                    out.push(finding(
                        "container-history",
                        Severity::Warn,
                        rel.display().to_string(),
                        format!("VeraCrypt volume: {}", volume.trim()),
                    ));
                }
            }
        }
        for name in [
            ".bash_history",
            ".zsh_history",
            ".local/share/fish/fish_history",
        ] {
            let rel = home.join(name);
            if let Some(text) = read_decoy(root, &rel, PURPOSE, not_checked) {
                for line in text.lines() {
                    let lower = line.to_lowercase();
                    if UNLOCK_COMMANDS.iter().any(|cmd| lower.contains(cmd))
                        || names_container(line)
                    {
                        out.push(finding(
                            "container-history",
                            Severity::Warn,
                            rel.display().to_string(),
                            format!("command: {}", line.trim()),
                        ));
                    }
                }
            }
        }
    }
    out
}
