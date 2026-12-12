// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What on the decoy may run updatedb: its units, the units the system
//! manager has loaded, its cron and `at` jobs, its processes, and the
//! updatedb programs a person may start ([`super`] says what each counts
//! for).

use super::exec::unquoted;
use super::files::{DecoyFile, DecoyFiles};
use super::unit::{SYSTEM_UNIT_PATH, template};
use crate::Filesystem;
use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The words that name updatedb: `updatedb` (plocate's, mlocate's and
/// findutils' program, `updatedb.plocate`, `plocate-updatedb.timer`) and
/// `locatedb` (NixOS's `update-locatedb.service`, whose command is a script
/// of that name).
const NAMES: [&[u8]; 2] = [b"updatedb", b"locatedb"];

/// The directories every user's manager reads units from, relative to the
/// root.
const SHARED_USER_UNIT_PATH: &[&str] = &[
    "etc/xdg/systemd/user",
    "etc/systemd/user",
    "run/systemd/user",
    "usr/local/share/systemd/user",
    "usr/share/systemd/user",
    "usr/local/lib/systemd/user",
    "usr/lib/systemd/user",
];

/// A user's own unit directories, relative to the home.
const HOME_UNIT_PATH: &[&str] = &[
    ".config/systemd/user.control",
    ".config/systemd/user",
    ".local/share/systemd/user",
];

/// A user's runtime unit directories, relative to `/run/user/<uid>/systemd`:
/// `systemd-run --user` writes its units to `transient`.
const RUNTIME_USER_UNIT_PATH: &[&str] = &[
    "user.control",
    "transient",
    "generator.early",
    "user",
    "generator",
    "generator.late",
];

/// The cron and `at` tables read, relative to the root: system crontabs, the
/// anacrontab, the cron scripts run-parts and anacron run, the users'
/// crontabs (Debian's `/var/spool/cron/crontabs`, cronie's `/var/spool/cron`,
/// NixOS's `/var/cron/tabs`, fcron's `/var/spool/fcron`) and the `at` jobs
/// (Debian's `/var/spool/cron/atjobs`, Fedora's `/var/spool/at`, Arch
/// Linux's `/var/spool/atd`, NixOS's `/var/spool/atjobs`).
const CRON_PATHS: &[&str] = &[
    "etc/crontab",
    "etc/anacrontab",
    "etc/cron.d",
    "etc/cron.hourly",
    "etc/cron.daily",
    "etc/cron.weekly",
    "etc/cron.monthly",
    "etc/cron.yearly",
    "var/spool/cron",
    "var/cron/tabs",
    "var/spool/fcron",
    "var/spool/at",
    "var/spool/atd",
    "var/spool/atjobs",
];

/// Where an updatedb program a person may run is installed, relative to the
/// root.
const PROGRAM_DIRS: &[&str] = &[
    "usr/bin",
    "usr/sbin",
    "bin",
    "sbin",
    "usr/local/bin",
    "usr/local/sbin",
    "run/current-system/sw/bin",
];

/// The names of the updatedb programs.
const PROGRAMS: &[&str] = &[
    "updatedb",
    "updatedb.plocate",
    "updatedb.mlocate",
    "updatedb.findutils",
];

/// Whether `bytes` names updatedb, in any case.
pub(in crate::preflight::checks) fn names_updatedb(bytes: &[u8]) -> bool {
    bytes
        .windows(8)
        .any(|window| NAMES.iter().any(|name| window.eq_ignore_ascii_case(name)))
}

/// Whether the text of a unit file names updatedb as written, as systemd
/// reads its words, with the quotes dropped and the escapes decoded
/// (`ExecStart=/usr/sbin/up\x64atedb`), or as a shell reads those words then
/// ([`job_names_updatedb`]): `ExecStart=/bin/sh -c "up\\datedb"` runs
/// `up\datedb`, which the shell runs as updatedb.
fn unit_names_updatedb(text: &[u8]) -> bool {
    job_names_updatedb(text) || job_names_updatedb(&unquoted(text))
}

/// Whether the text of a cron or `at` job names updatedb as written, or with
/// the quotes and backslashes taken out that the shell takes out of a word
/// (`up''datedb`, `up\datedb`) and the lines joined where a backslash ends
/// one (`up\` at the end of a line, `datedb` on the next).
fn job_names_updatedb(text: &[u8]) -> bool {
    let mut bare = Vec::with_capacity(text.len());
    let mut bytes = text.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\'' | b'"' => {}
            b'\\' => {
                bytes.next_if_eq(&b'\n');
            }
            other => bare.push(other),
        }
    }
    names_updatedb(text) || names_updatedb(&bare)
}

/// How to stop one thing that may run updatedb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Fix {
    /// The fix, as the remediation names it.
    pub(super) text: String,
    /// The fix on NixOS, or `None` where the general fix is the way. NixOS
    /// builds `/etc` from its configuration, so no mask can be written
    /// there and a file there is the configuration's.
    pub(super) nixos: Option<String>,
}

impl Fix {
    fn new(text: String, nixos: Option<String>) -> Self {
        Self { text, nixos }
    }

    /// A fix that works on NixOS too.
    fn everywhere(text: String) -> Self {
        Self {
            nixos: Some(text.clone()),
            text,
        }
    }
}

/// One thing that may run updatedb, and how to stop it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Finding {
    /// What it is, as the message names it.
    pub(super) what: String,
    /// How to stop it; `None` where the general fix is the way.
    pub(super) fix: Option<Fix>,
}

impl Finding {
    fn new(what: impl Into<String>, fix: Option<Fix>) -> Self {
        Self {
            what: what.into(),
            fix,
        }
    }

    /// What NAILS cannot read, which may hold or be an updatedb.
    fn unread(what: &str, why: String) -> Self {
        Self::new(
            format!("NAILS cannot tell whether {what} runs updatedb: {why}"),
            None,
        )
    }
}

/// What the check found.
#[derive(Default)]
pub(super) struct Found {
    /// What may run updatedb, which refuses.
    pub(super) runs: Vec<Finding>,
    /// The updatedb programs a person may start, which warn.
    pub(super) by_hand: Vec<String>,
}

impl Found {
    fn run(&mut self, finding: Finding) {
        if !self.runs.contains(&finding) {
            self.runs.push(finding);
        }
    }
}

/// A service manager's unit directories, highest priority first, and whether
/// it is the system manager's, whose units `systemctl mask` masks.
struct Tree {
    dirs: Vec<PathBuf>,
    system: bool,
}

/// How to stop `unit`, whose file `path` names updatedb, in `tree`.
///
/// A transient unit, which goes once it stops and nothing starts it, is
/// stopped. What a generator writes comes back at every reload until what
/// has the generator write it is gone. A drop-in, which no mask of its own
/// reaches, is removed. A dependency entry is stopped as the unit it names
/// is, or removed where it names none. A unit of the system manager's is
/// masked and stopped, but for one whose file lies in `/etc/systemd/system`,
/// where `systemctl mask` cannot write its link over the file, or in a
/// `.control` directory, which systemd reads before `/etc`: that one is
/// disabled, stopped and removed. A unit every user shares is masked for
/// every user (`--global`), but for one in `/etc/systemd/user`, where the
/// mask would go, or `/etc/xdg/systemd/user`, which systemd reads before it,
/// which is disabled and removed. A unit in a user's own directories is
/// disabled, stopped and removed. A manager runs what it loaded until it
/// loads its units again, so each removal ends in a reload, and a mask for
/// every user too, as no user's manager reloads on its own. On NixOS, where
/// no mask can be written, a unit outside `/etc` is stopped and removed. A
/// template, which systemctl cannot stop by its own name, is masked or
/// disabled, and its instances are stopped by a pattern ([`running`]).
fn unit_fix<F: Filesystem>(files: &DecoyFiles<'_, F>, tree: &Tree, unit: &str, path: &Path) -> Fix {
    let root = files.root();
    let shown = files.shown(path);
    let parent = path.parent().unwrap_or(root);
    let dir = tree.dirs.iter().find(|dir| path.starts_with(dir));
    let dir_name = dir.map(|dir| file_name(dir)).unwrap_or_default();
    // A file in a subdirectory of a unit directory: a drop-in or a
    // dependency entry.
    let below = dir.is_some_and(|dir| parent != dir.as_path());
    let subdir = Subdir::of(&file_name(parent));
    if below
        && matches!(subdir, Subdir::Dependencies)
        && let Some((fragment, _)) = loaded_file(files, tree, unit)
        && fragment != path
    {
        return unit_fix(files, tree, unit, &fragment);
    }
    let in_etc = path.starts_with(root.join("etc"));
    let outside_etc = |text: String| (!in_etc).then_some(text);
    // A drop-in, or a dependency entry that names no unit file.
    let remove = below;
    let stop = running(unit);
    if tree.system {
        let reload = "`sudo systemctl daemon-reload`";
        let stop_remove =
            format!("`sudo systemctl stop {stop}`, then remove {shown} and run {reload}");
        if dir_name == "transient" {
            Fix::everywhere(format!("`sudo systemctl stop {stop}` and what starts it"))
        } else if dir_name.starts_with("generator") {
            Fix::everywhere(format!(
                "take out what has a generator write {shown}, then run {reload} and `sudo \
                 systemctl stop {stop}`"
            ))
        } else if remove {
            let text = format!("remove {shown}, then {reload}");
            Fix::new(text.clone(), outside_etc(text))
        } else if dir_name.ends_with(".control") || parent == root.join("etc/systemd/system") {
            Fix::new(
                format!(
                    "{}, then remove {shown} and run {reload}",
                    now("sudo systemctl", "disable", unit)
                ),
                outside_etc(stop_remove),
            )
        } else {
            Fix::new(
                now("sudo systemctl", "mask", unit),
                outside_etc(stop_remove),
            )
        }
    } else {
        let shared = SHARED_USER_UNIT_PATH
            .iter()
            .any(|dir| path.starts_with(root.join(dir)));
        let then = format!(
            "run `systemctl --user daemon-reload` and `systemctl --user stop {stop}` as each user"
        );
        if dir_name == "transient" {
            Fix::everywhere(format!(
                "`systemctl --user stop {stop}` and what starts it, as its user"
            ))
        } else if dir_name.starts_with("generator") {
            Fix::everywhere(format!(
                "take out what has a generator write {shown}, then run `systemctl --user \
                 daemon-reload` and `systemctl --user stop {stop}` as its user"
            ))
        } else if remove && shared {
            let text =
                format!("remove {shown}, then `systemctl --user daemon-reload` as each user");
            Fix::new(text.clone(), outside_etc(text))
        } else if remove {
            Fix::everywhere(format!(
                "remove {shown}, then `systemctl --user daemon-reload` as its user"
            ))
        } else if shared
            && (parent == root.join("etc/systemd/user")
                || path.starts_with(root.join("etc/xdg/systemd/user")))
        {
            Fix::new(
                format!("`sudo systemctl --global disable {unit}`, remove {shown}, then {then}"),
                None,
            )
        } else if shared {
            Fix::new(
                format!("`sudo systemctl --global mask {unit}`, then {then}"),
                outside_etc(format!("remove {shown}, then {then}")),
            )
        } else {
            Fix::everywhere(format!(
                "{} as its user, then remove {shown} and run `systemctl --user daemon-reload` as \
                 that user",
                now("systemctl --user", "disable", unit)
            ))
        }
    }
}

/// What `systemctl stop` stops `unit` by: its name, or for a template, which
/// no unit runs as and whose own name systemctl refuses to stop, a pattern
/// that systemctl matches against the units it has loaded, and so names each
/// instance that runs (`'index@*.service'`).
fn running(unit: &str) -> String {
    match unit.rsplit_once('.') {
        Some((stem, kind)) if stem.ends_with('@') => format!("'{stem}*.{kind}'"),
        _ => unit.to_string(),
    }
}

/// `systemctl` with `verb` and `--now` for `unit`, or for a template the
/// verb alone and a stop of its instances ([`running`]).
fn now(systemctl: &str, verb: &str, unit: &str) -> String {
    let stop = running(unit);
    if stop == unit {
        format!("`{systemctl} {verb} --now {unit}`")
    } else {
        format!("`{systemctl} {verb} {unit}` and `{systemctl} stop {stop}`")
    }
}

/// The file of `unit` that `tree` loads first, with what
/// [`DecoyFiles::read`] reads of it, or `None` where no directory holds the
/// name: for an instance, its template's.
fn loaded_file<F: Filesystem>(
    files: &DecoyFiles<'_, F>,
    tree: &Tree,
    unit: &str,
) -> Option<(PathBuf, DecoyFile)> {
    for dir in &tree.dirs {
        let path = dir.join(unit);
        match files.read(&path) {
            DecoyFile::Absent => {}
            other => return Some((path, other)),
        }
    }
    template(unit).and_then(|template| loaded_file(files, tree, &template))
}

/// Whether `unit` is masked in `tree`: the file systemd loads for it is a
/// link to `/dev/null` or empty.
fn masked<F: Filesystem>(files: &DecoyFiles<'_, F>, tree: &Tree, unit: &str) -> bool {
    match loaded_file(files, tree, unit) {
        Some((_, DecoyFile::Null)) => true,
        Some((_, DecoyFile::Text(text))) => text.is_empty(),
        _ => false,
    }
}

/// The file name of `path`, lossily.
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The kind of a subdirectory of a unit directory, by its name, as systemd
/// reads it: a drop-in directory (`<unit>.d`, of which only `.conf` files
/// count), a dependency directory (`<unit>.wants`, `.requires`, `.upholds`,
/// whose entries name the units they pull in), or one systemd loads nothing
/// from, such as `/usr/lib/systemd/user/portable`.
enum Subdir {
    DropIns,
    Dependencies,
    Ignored,
}

impl Subdir {
    fn of(name: &str) -> Self {
        if name.ends_with(".d") {
            Self::DropIns
        } else if [".wants", ".requires", ".upholds"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        {
            Self::Dependencies
        } else {
            Self::Ignored
        }
    }
}

/// The units of `tree` that name updatedb and are not masked: every file in
/// its directories, and in the drop-in and dependency directories among their
/// subdirectories ([`Subdir`]).
fn read_tree<F: Filesystem>(fs: &F, files: &DecoyFiles<'_, F>, tree: &Tree, found: &mut Found) {
    for dir in &tree.dirs {
        let entries = match files.list(dir) {
            Ok(entries) => entries,
            Err(why) => {
                found.run(Finding::unread(
                    &format!("a unit in {}", files.shown(dir)),
                    why,
                ));
                continue;
            }
        };
        for entry in entries {
            let name = file_name(&entry);
            if fs.is_directory(&entry).unwrap_or(false) {
                let subdir = Subdir::of(&name);
                if matches!(subdir, Subdir::Ignored) {
                    continue;
                }
                let inner = match files.list(&entry) {
                    Ok(inner) => inner,
                    Err(why) => {
                        found.run(Finding::unread(
                            &format!("a unit in {}", files.shown(&entry)),
                            why,
                        ));
                        continue;
                    }
                };
                for file in inner {
                    let inner_name = file_name(&file);
                    // systemd reads the files and links of these directories
                    // alone, and of a drop-in directory its `.conf` files.
                    if fs.is_directory(&file).unwrap_or(false)
                        || (matches!(subdir, Subdir::DropIns) && !inner_name.ends_with(".conf"))
                    {
                        continue;
                    }
                    // A drop-in belongs to the unit its directory names; a
                    // dependency entry is the unit it names.
                    let unit = match subdir {
                        Subdir::DropIns => name.strip_suffix(".d").unwrap_or(&name).to_string(),
                        _ => inner_name,
                    };
                    read_unit_file(files, tree, &unit, &file, found);
                }
            } else {
                read_unit_file(files, tree, &name, &entry, found);
            }
        }
    }
}

/// `path`, a file of `unit` in `tree`: a finding where it names updatedb and
/// the unit is not masked, or where NAILS cannot read it.
fn read_unit_file<F: Filesystem>(
    files: &DecoyFiles<'_, F>,
    tree: &Tree,
    unit: &str,
    path: &Path,
    found: &mut Found,
) {
    let shown = files.shown(path);
    let names = match files.read(path) {
        DecoyFile::Absent | DecoyFile::Null => names_updatedb(unit.as_bytes()),
        DecoyFile::Text(text) => names_updatedb(unit.as_bytes()) || unit_names_updatedb(&text),
        DecoyFile::Unread(why) => {
            found.run(Finding::unread(&shown, why));
            return;
        }
    };
    if !names || masked(files, tree, unit) {
        return;
    }
    let fix = unit_fix(files, tree, unit, path);
    found.run(Finding::new(
        format!("{shown} names updatedb, and {unit} is not masked"),
        Some(fix),
    ));
}

/// The homes whose users' managers may run units: each `/etc/passwd` names,
/// and the directories of `/home`. What NAILS cannot read goes to `found`.
fn homes<F: Filesystem>(files: &DecoyFiles<'_, F>, found: &mut Found) -> BTreeSet<PathBuf> {
    let root = files.root();
    let mut out = BTreeSet::new();
    match files.read(&root.join("etc/passwd")) {
        DecoyFile::Text(text) => {
            for line in String::from_utf8_lossy(&text).lines() {
                if let Some(home) = line.split(':').nth(5)
                    && home.starts_with('/')
                    && home != "/"
                {
                    out.insert(root.join(home.trim_start_matches('/')));
                }
            }
        }
        DecoyFile::Absent | DecoyFile::Null => {}
        DecoyFile::Unread(why) => found.run(Finding::unread("a user's unit", why)),
    }
    match files.list(&root.join("home")) {
        Ok(entries) => out.extend(entries),
        Err(why) => found.run(Finding::unread("a user's unit", why)),
    }
    out
}

/// The unit trees: the system manager's, every user's own with the shared
/// directories, and the runtime directories of each user in `/run/user`.
fn trees<F: Filesystem>(files: &DecoyFiles<'_, F>, found: &mut Found) -> Vec<Tree> {
    let root = files.root();
    let shared: Vec<PathBuf> = SHARED_USER_UNIT_PATH
        .iter()
        .map(|dir| root.join(dir))
        .collect();
    let mut out = vec![
        Tree {
            dirs: SYSTEM_UNIT_PATH.iter().map(|dir| root.join(dir)).collect(),
            system: true,
        },
        // The shared directories alone, which a user's mask in a home does
        // not reach.
        Tree {
            dirs: shared.clone(),
            system: false,
        },
    ];
    for home in homes(files, found) {
        let mut dirs: Vec<PathBuf> = HOME_UNIT_PATH.iter().map(|dir| home.join(dir)).collect();
        dirs.extend(shared.iter().cloned());
        out.push(Tree {
            dirs,
            system: false,
        });
    }
    match files.list(&root.join("run/user")) {
        Ok(entries) => {
            for runtime in entries {
                let systemd = runtime.join("systemd");
                out.push(Tree {
                    dirs: RUNTIME_USER_UNIT_PATH
                        .iter()
                        .map(|dir| systemd.join(dir))
                        .collect(),
                    system: false,
                });
            }
        }
        Err(why) => found.run(Finding::unread("a user's unit", why)),
    }
    out
}

/// The cron and `at` tables of [`CRON_PATHS`] below `path`, `depth` levels
/// of directories deep, that name updatedb.
fn read_cron<F: Filesystem>(
    fs: &F,
    files: &DecoyFiles<'_, F>,
    path: &Path,
    depth: usize,
    found: &mut Found,
) {
    let shown = files.shown(path);
    if fs.is_directory(path).unwrap_or(false) {
        if depth == 0 {
            found.run(Finding::unread(&shown, format!("{shown} is not a file")));
            return;
        }
        match files.list(path) {
            Ok(entries) => {
                for entry in entries {
                    read_cron(fs, files, &entry, depth - 1, found);
                }
            }
            Err(why) => found.run(Finding::unread(&format!("a job in {shown}"), why)),
        }
        return;
    }
    match files.read(path) {
        DecoyFile::Absent | DecoyFile::Null => {}
        DecoyFile::Text(text) => {
            if names_updatedb(file_name(path).as_bytes()) || job_names_updatedb(&text) {
                let fix = cron_fix(files, path, &text);
                let nixos = (!path.starts_with(files.root().join("etc"))).then(|| fix.clone());
                found.run(Finding::new(
                    format!("{shown} names updatedb"),
                    Some(Fix::new(fix, nixos)),
                ));
            }
        }
        DecoyFile::Unread(why) => found.run(Finding::unread(&shown, why)),
    }
}

/// The cron scripts and `at` jobs, relative to the root: each file holds one
/// job.
const ONE_JOB_PATHS: &[&str] = &[
    "etc/cron.hourly",
    "etc/cron.daily",
    "etc/cron.weekly",
    "etc/cron.monthly",
    "etc/cron.yearly",
    "var/spool/cron/atjobs",
    "var/spool/cron/atspool",
    "var/spool/at",
    "var/spool/atd",
    "var/spool/atjobs",
];

/// How to stop the cron or `at` job in `path`, whose text is `text`. A cron
/// script or an `at` job is removed. A table holds other jobs too, and the
/// system's crontab is one, so the fix names the lines to take out of it: of
/// `/etc/crontab`, `/etc/anacrontab` or a `cron.d` file, and of a user's
/// crontab with `crontab -e`, or `fcrontab -e` for fcron's, whose spool
/// keeps the text in `<user>.orig` and a binary copy, whose lines mean
/// nothing, beside it. The lines are counted as `crontab -e` shows them
/// ([`hidden_header_lines`]). A table whose name names updatedb is removed or
/// renamed, and removed where a line names it too, and so is one whose only
/// lines that name updatedb are those that `crontab -e` hides.
fn cron_fix<F: Filesystem>(files: &DecoyFiles<'_, F>, path: &Path, text: &[u8]) -> String {
    let shown = files.shown(path);
    let relative = path.strip_prefix(files.root()).unwrap_or(path);
    let under = |dirs: &[&str]| dirs.iter().any(|dir| relative.starts_with(dir));
    if under(ONE_JOB_PATHS) {
        return format!("remove {shown}");
    }
    let name = file_name(path);
    let (editor, hidden) = if under(&["var/spool/fcron"]) {
        match name.strip_suffix(".orig") {
            Some(user) => (Some(format!("`sudo fcrontab -u {user} -e`")), 0),
            None => {
                return format!(
                    "take out the jobs of {shown} that run updatedb with `sudo fcrontab -u \
                     {name} -e`"
                );
            }
        }
    } else if under(&["var/spool/cron/crontabs", "var/cron/tabs"]) {
        (
            Some(format!("`sudo crontab -u {name} -e`")),
            hidden_header_lines(text),
        )
    } else if under(&["var/spool/cron"]) {
        (Some(format!("`sudo crontab -u {name} -e`")), 0)
    } else {
        (None, 0)
    };
    let named = lines_naming_updatedb(text);
    if names_updatedb(name.as_bytes()) {
        return if named.is_empty() {
            format!("remove or rename {shown}")
        } else {
            format!("remove {shown}")
        };
    }
    let lines: Vec<String> = named
        .iter()
        .filter(|&&line| line > hidden)
        .map(|line| (line - hidden).to_string())
        .collect();
    let what = match lines.as_slice() {
        [] => return format!("remove {shown}"),
        [line] => format!("line {line} of {shown}"),
        [first @ .., last] if lines.len() <= LISTED_LINES => {
            format!("lines {} and {last} of {shown}", first.join(", "))
        }
        _ => format!(
            "lines {} and {} more of {shown}",
            lines[..LISTED_LINES].join(", "),
            lines.len() - LISTED_LINES
        ),
    };
    match editor {
        Some(editor) => format!("take out {what} with {editor}"),
        None => format!("take out {what}"),
    }
}

/// The most line numbers that a fix lists: a table may name updatedb on
/// thousands of lines.
const LISTED_LINES: usize = 10;

/// The lines at the top of a user's crontab that vixie cron's `crontab -e`
/// (Debian's, Ubuntu's, NixOS's) hides from the editor: `crontab` writes a
/// header of three comment lines above the table (`# DO NOT EDIT THIS FILE`,
/// then `# (<file> installed on <date>)` and `# (Cron version ...)`), and
/// `crontab -e` drops them before the editor runs. A table that does not
/// start with that header, such as cronie's (Fedora, Arch Linux; also
/// installable on Debian) in the same spool, hides no line.
fn hidden_header_lines(text: &[u8]) -> usize {
    let mut lines = text.split(|&byte| byte == b'\n');
    if !lines
        .next()
        .is_some_and(|line| line.starts_with(b"# DO NOT EDIT THIS FILE"))
    {
        return 0;
    }
    1 + lines
        .take(2)
        .take_while(|line| line.starts_with(b"# ("))
        .count()
}

/// The lines of `text` that name updatedb as [`job_names_updatedb`] reads
/// them, counted from 1: a line that a backslash ends is read with the next,
/// and both are named. A newline that ends the text starts no line.
fn lines_naming_updatedb(text: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    // The lines read together so far, and their numbers.
    let mut joined = Vec::new();
    let mut numbers = Vec::new();
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    for (number, line) in (1..).zip(text.split(|&byte| byte == b'\n')) {
        joined.extend_from_slice(line);
        numbers.push(number);
        if line.ends_with(b"\\") {
            joined.push(b'\n');
            continue;
        }
        if job_names_updatedb(&joined) {
            out.append(&mut numbers);
        }
        joined.clear();
        numbers.clear();
    }
    // The last line ends in a backslash.
    if job_names_updatedb(&joined) {
        out.append(&mut numbers);
    }
    out
}

/// The processes whose name, or the first word of whose command line
/// (`argv[0]`), names updatedb: a program can change its name (`prctl`), and
/// `exec -a` naming updatedb starts one under another name. A program started
/// through a link of another name carries the link's name in both, so it is
/// not seen. A `/proc` that hides process 1, or a process NAILS cannot read,
/// may hide one.
fn read_processes<F: Filesystem>(fs: &F, root: &Path, found: &mut Found) {
    let proc = root.join("proc");
    let entries = match fs.list_directory(&proc) {
        Ok(entries) => entries,
        Err(e) => {
            found.run(Finding::unread(
                "a process",
                format!("NAILS cannot list /proc ({e})"),
            ));
            return;
        }
    };
    let pids: Vec<PathBuf> = entries
        .into_iter()
        .filter(|entry| {
            entry.file_name().is_some_and(|name| {
                !name.is_empty() && name.as_bytes().iter().all(u8::is_ascii_digit)
            })
        })
        .collect();
    if !pids.contains(&proc.join("1")) {
        found.run(Finding::unread(
            "a process",
            "/proc hides process 1 from NAILS, and so other users' processes; run the command \
             again with sudo"
                .to_string(),
        ));
    }
    for dir in pids {
        let pid = file_name(&dir);
        // A process that ended since the listing is gone; one NAILS may not
        // read may run anything.
        let read = |name: &str| match fs.read_file_bytes(&dir.join(name)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.io_kind() == Some(std::io::ErrorKind::NotFound) => Ok(None),
            Err(e) => Err(format!(
                "NAILS cannot read /proc/{pid}/{name} ({e}); run the command again with sudo"
            )),
        };
        let comm = match read("comm") {
            Ok(Some(comm)) => comm,
            Ok(None) => continue,
            Err(why) => {
                found.run(Finding::unread(&format!("process {pid}"), why));
                continue;
            }
        };
        let name = String::from_utf8_lossy(comm.strip_suffix(b"\n").unwrap_or(&comm)).into_owned();
        let what = if names_updatedb(&comm) {
            name
        } else {
            let cmdline = match read("cmdline") {
                Ok(Some(cmdline)) => cmdline,
                Ok(None) => continue,
                Err(why) => {
                    found.run(Finding::unread(&format!("process {pid}"), why));
                    continue;
                }
            };
            let first = cmdline.split(|&byte| byte == 0).next().unwrap_or_default();
            if !names_updatedb(first) {
                continue;
            }
            format!(
                "{name}, whose command line starts with {}",
                String::from_utf8_lossy(first)
            )
        };
        found.run(Finding::new(
            format!("an updatedb runs now (process {pid}, {what})"),
            Some(Fix::everywhere(format!("wait for process {pid} to end"))),
        ));
    }
}

/// The units `listed`, the text of `systemctl list-units --all`, gives whose
/// name names updatedb and that are active, or loaded and not masked. An
/// answer that lists no `init.scope`, which every system manager runs, is
/// none NAILS can read.
fn read_loaded(listed: std::result::Result<String, String>, found: &mut Found) {
    let text = match listed {
        Ok(text) => text,
        Err(why) => {
            found.run(Finding::unread("a unit the system manager has loaded", why));
            return;
        }
    };
    // Each line: the unit's name, its load state, its active state, its
    // sub-state and its description.
    let units: Vec<Vec<&str>> = text
        .lines()
        .map(|line| line.split_whitespace().collect())
        .filter(|fields: &Vec<&str>| !fields.is_empty())
        .collect();
    if !units.iter().any(|fields| fields[0] == "init.scope") {
        found.run(Finding::unread(
            "a unit the system manager has loaded",
            "`systemctl list-units` lists no init.scope".to_string(),
        ));
        return;
    }
    for fields in units {
        let id = fields[0];
        if !names_updatedb(id.as_bytes()) {
            continue;
        }
        let load = fields.get(1).copied().unwrap_or("");
        // A unit whose state the answer leaves out counts as running.
        let active = !matches!(fields.get(2).copied(), Some("inactive" | "failed"));
        if active {
            found.run(Finding::new(
                format!("the system manager runs {id}, which names updatedb"),
                Some(Fix::everywhere(format!("`sudo systemctl stop {id}`"))),
            ));
        } else if !matches!(load, "masked" | "not-found") {
            found.run(Finding::new(
                format!(
                    "the system manager has {id} loaded, which names updatedb, and it is not masked"
                ),
                Some(Fix::new(format!("`sudo systemctl mask --now {id}`"), None)),
            ));
        }
    }
}

/// The updatedb programs a person may start.
fn read_programs<F: Filesystem>(fs: &F, files: &DecoyFiles<'_, F>, found: &mut Found) {
    for dir in PROGRAM_DIRS {
        for program in PROGRAMS {
            let path = files.root().join(dir).join(program);
            match fs.path_exists(&path) {
                Ok(true) => {
                    let shown = files.shown(&path);
                    if !found.by_hand.contains(&shown) {
                        found.by_hand.push(shown);
                    }
                }
                Ok(false) => {}
                Err(e) => found.run(Finding::unread(
                    &files.shown(&path),
                    format!("NAILS cannot look it up ({e})"),
                )),
            }
        }
    }
}

/// What on the decoy under the root of `files` may run updatedb, read
/// through `fs`; `shown` is what `systemctl list-units --all` gives, or why
/// NAILS cannot ask.
pub(super) fn scan<F: Filesystem>(
    fs: &F,
    files: &DecoyFiles<'_, F>,
    shown: std::result::Result<String, String>,
) -> Found {
    let mut found = Found::default();
    for tree in trees(files, &mut found) {
        read_tree(fs, files, &tree, &mut found);
    }
    read_loaded(shown, &mut found);
    for path in CRON_PATHS {
        read_cron(fs, files, &files.root().join(path), 2, &mut found);
    }
    read_processes(fs, files.root(), &mut found);
    read_programs(fs, files, &mut found);
    found
}
