// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! sudo logging settings that record the hidden session on the decoy disk.
//!
//! sudo can keep two kinds of record of its own: a log file of every command
//! line it runs (`Defaults logfile=`), and I/O logs that capture the whole
//! terminal session of a command, keystrokes and screen output included
//! (`log_input`, `log_output`, the finer `log_stdin`/`log_ttyout`/... flags of
//! sudo 1.9, or the `LOG_INPUT:`/`LOG_OUTPUT:` command tags), written under
//! `iolog_dir`. Activation itself runs through sudo, so either one lands on the
//! decoy before any overlay is mounted, and an I/O log can hold the whole
//! hidden session typed into a `sudo -s` shell.
//!
//! A log file holds what the journal holds of a command, its line, and warns.
//! An I/O log holds every word NAILS prints, so [`sudo_records`] refuses it,
//! and the entry asks that before it prints anything else.
//!
//! The scan reads `/etc/sudoers` and follows `@include`/`@includedir` (and the
//! legacy `#include`/`#includedir`) the way sudo does. A setting that may apply
//! to the operator counts. One with a scope (`Defaults:user`, `Defaults!cmnd`,
//! a user specification's tag) is passed over only where its list plainly
//! names others, and a negation with a scope cancels a setting only where its
//! list plainly names the user, or the command, that runs now ([`Who`]). A
//! list with a group, an alias, a wildcard or a negation in it, a host's or a
//! runas user's, plainly names nobody. A `NOLOG_OUTPUT:` tag cancels nothing.

use crate::Filesystem;
use crate::filesystem::automount::{Guarded, Snapshot, describe};
use std::path::{Path, PathBuf};

/// The main sudoers file, relative to the inspected root.
const SUDOERS_REL: &str = "etc/sudoers";

/// sudo's own configuration, which names its plugins.
const SUDO_CONF_REL: &str = "etc/sudo.conf";

/// The active `sudo` binary, relative to the inspected root.
const SUDO_BIN_REL: &str = "usr/bin/sudo";

/// The host name `%h` stands for in an include, before its first dot.
const HOSTNAME: &str = "/proc/sys/kernel/hostname";

/// Include nesting limit: it stops an include cycle from looping. sudo goes
/// deeper, so NAILS cannot tell what a file past it sets.
const MAX_INCLUDE_DEPTH: usize = 8;

/// The I/O logging flags (sudo 1.8 and 1.9).
const IO_FLAGS: &[&str] = &[
    "log_input",
    "log_output",
    "log_stdin",
    "log_stdout",
    "log_stderr",
    "log_ttyin",
    "log_ttyout",
];

/// Whom sudo runs for now, as sudo's own variables say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Who {
    /// The user that called sudo (`SUDO_USER`).
    pub user: Option<String>,
    /// The program sudo runs (the first word of `SUDO_COMMAND`).
    pub command: Option<String>,
}

/// Whom a setting is for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Scope {
    /// Everyone (`Defaults`).
    All,
    /// The users of a list (`Defaults:`, a user specification).
    Users(Vec<String>),
    /// The commands of a list (`Defaults!`), which sudo applies last.
    Commands(Vec<String>),
    /// A host's or a runas user's (`Defaults@`, `Defaults>`).
    Unjudged,
}

/// Whether a scope covers the user and the command that run now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Covers {
    Yes,
    No,
    Maybe,
}

impl Scope {
    fn covers(&self, who: &Who) -> Covers {
        let (list, now, plain): (_, _, fn(&str) -> bool) = match self {
            Scope::All => return Covers::Yes,
            Scope::Unjudged => return Covers::Maybe,
            Scope::Users(list) => (list, &who.user, plain_user),
            Scope::Commands(list) => (list, &who.command, plain_command),
        };
        let Some(now) = now else {
            return Covers::Maybe;
        };
        if list.is_empty() || !list.iter().all(|member| plain(member)) {
            return Covers::Maybe;
        }
        if list.contains(now) {
            return Covers::Yes;
        }
        // sudo takes a command by another path to the same file, whose last
        // part is the same.
        let last = |path: &str| path.rsplit('/').next().map(str::to_string);
        let same_file = matches!(self, Scope::Commands(_))
            && list.iter().any(|member| last(member) == last(now));
        if same_file { Covers::Maybe } else { Covers::No }
    }
}

/// A user's name: no group (`%`), netgroup (`+`), uid (`#`), negation,
/// quoting or alias (which begins with a capital and has no small letter).
fn plain_user(member: &str) -> bool {
    member.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && member
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// A command's full path: no alias, directory, wildcard, negation or quoting.
fn plain_command(member: &str) -> bool {
    member.starts_with('/')
        && !member.ends_with('/')
        && !member.contains(['*', '?', '[', '\\', '"', '^'])
}

/// An I/O logging flag or tag as one line sets it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Setting {
    name: String,
    on: bool,
    scope: Scope,
}

/// A place that may set sudo's logging and that NAILS cannot tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Untold {
    /// What it is, in a few words.
    pub what: String,
    /// Why NAILS cannot tell.
    pub why: String,
}

/// What the sudoers files configure for sudo's own logging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SudoLogging {
    /// `Defaults logfile=` target, when set.
    pub logfile: Option<String>,
    /// I/O logging flags and `LOG_INPUT:`/`LOG_OUTPUT:` tags that may record
    /// somebody ([`Self::records`]).
    pub io_logging: Vec<String>,
    /// `Defaults iolog_dir=` target, when set. Alone it records nothing.
    pub iolog_dir: Option<String>,
    /// What NAILS cannot tell: a sudoers file or include directory that is
    /// there but could not be read, or lies too deep, one each.
    pub unread: Vec<Untold>,
    settings: Vec<Setting>,
}

impl SudoLogging {
    /// One warning per finding, empty when sudo keeps no log file and NAILS
    /// can tell. I/O logging is [`sudo_records`]'s to refuse.
    pub fn findings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(dir) = &self.iolog_dir {
            out.push(format!(
                "sudoers sets iolog_dir={dir}; any sudo I/O logging records whole terminal \
                 sessions there on the decoy disk"
            ));
        }
        if let Some(file) = &self.logfile {
            out.push(format!(
                "sudoers sets logfile={file}; sudo writes every command line it runs to that \
                 file on the decoy disk"
            ));
        }
        if !self.unread.is_empty() {
            let why: Vec<&str> = self
                .unread
                .iter()
                .map(|untold| untold.why.as_str())
                .collect();
            out.push(format!(
                "NAILS cannot tell whether sudoers sets a log file or I/O logging, which record \
                 sudo's commands or whole terminal sessions on the decoy disk: {}",
                why.join("; ")
            ));
        }
        out
    }

    /// The I/O logging flags and tags that may record what `who` runs, in
    /// sudo's order: the lines in turn, those with a command's scope last.
    pub fn records(&self, who: &Who) -> Vec<String> {
        let last = |setting: &&Setting| matches!(setting.scope, Scope::Commands(_));
        let ordered = self
            .settings
            .iter()
            .filter(|setting| !last(setting))
            .chain(self.settings.iter().filter(last));
        let mut on: Vec<String> = Vec::new();
        for setting in ordered {
            let covers = setting.scope.covers(who);
            if setting.on && covers != Covers::No {
                on.push(setting.name.clone());
            } else if !setting.on && covers == Covers::Yes {
                on.retain(|name| *name != setting.name);
            }
        }
        on.sort();
        on.dedup();
        on
    }
}

/// Whether sudo records the terminal it runs a command on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SudoRecords {
    /// These flags and tags have it do so.
    On(Vec<String>),
    /// NAILS cannot tell, for what these name.
    Untold(Vec<String>),
}

/// Whether the decoy's sudo, by its settings, records the input or output of
/// what it runs for `who`: by a flag or a tag of the sudoers files, or, where
/// NAILS cannot tell, by a file it cannot read, a plugin in `/etc/sudo.conf`
/// other than sudo's own, or sudoers kept in a directory service. Read
/// through the automount guard. `None` where it records nothing, and for
/// sudo-rs, which has no I/O logging.
pub fn sudo_records<F: Filesystem>(fs: &F, who: &Who) -> Option<SudoRecords> {
    let root = Path::new("/");
    let snapshot = Snapshot::read(fs, root);
    if snapshot.unreadable().is_some() {
        return Some(SudoRecords::Untold(vec!["the mount table".to_string()]));
    }
    let guarded = Guarded::new(fs.clone(), &snapshot);
    let found = records_on(&guarded, root, who);
    if found.is_none() && !guarded.skipped().is_empty() {
        return Some(SudoRecords::Untold(vec![
            "a file on an automount point".to_string(),
        ]));
    }
    found
}

/// [`sudo_records`] of the system under `root`.
fn records_on<F: Filesystem>(fs: &F, root: &Path, who: &Who) -> Option<SudoRecords> {
    if active_sudo_is_sudo_rs(fs, root) {
        return None;
    }
    let (files, mut untold) = plugins(fs, root);
    let mut on = Vec::new();
    for file in files {
        let logging = scan_sudoers(fs, &file);
        on.extend(logging.records(who));
        untold.extend(logging.unread.into_iter().map(|untold| untold.what));
    }
    untold.extend(directory_service(fs, root));
    if !on.is_empty() {
        on.sort();
        on.dedup();
        return Some(SudoRecords::On(on));
    }
    (!untold.is_empty()).then_some(SudoRecords::Untold(untold))
}

/// The sudoers files sudo's plugins read, by `/etc/sudo.conf`, and what
/// there NAILS cannot tell: a plugin other than `sudoers.so`, or a plugin
/// directory of its own.
fn plugins<F: Filesystem>(fs: &F, root: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut files = vec![root.join(SUDOERS_REL)];
    let mut untold = Vec::new();
    let content = match fs.read_file_bytes(&root.join(SUDO_CONF_REL)) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if passed_over(&error) => return (files, untold),
        Err(_) => return (files, vec!["/etc/sudo.conf".to_string()]),
    };
    for line in logical_lines(&content) {
        let line = line.split('#').next().unwrap_or_default();
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["Plugin", _, path, args @ ..] => {
                if Path::new(path).file_name() != Some("sudoers.so".as_ref()) {
                    untold.push("a plugin in /etc/sudo.conf".to_string());
                }
                let named = args
                    .iter()
                    .filter_map(|arg| arg.strip_prefix("sudoers_file="));
                files.extend(named.map(|file| root.join(file.trim_start_matches('/'))));
            }
            ["Path", "plugin_dir", ..] => {
                untold.push("a plugin directory in /etc/sudo.conf".to_string());
            }
            _ => {}
        }
    }
    files.dedup();
    untold.dedup();
    (files, untold)
}

/// The directory service `/etc/nsswitch.conf` has sudo take sudoers from,
/// whose settings NAILS does not read: LDAP, or sssd where it has a
/// configuration (Debian and Ubuntu name it with none).
fn directory_service<F: Filesystem>(fs: &F, root: &Path) -> Option<String> {
    let content = match fs.read_file_bytes(&root.join("etc/nsswitch.conf")) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if passed_over(&error) => return None,
        Err(_) => return Some("/etc/nsswitch.conf".to_string()),
    };
    let sources = content.lines().find_map(|line| {
        let line = line.split('#').next().unwrap_or_default();
        line.trim()
            .strip_prefix("sudoers")?
            .trim_start()
            .strip_prefix(':')
    })?;
    let sssd = || {
        let conf = fs.path_exists(&root.join("etc/sssd/sssd.conf"));
        conf.unwrap_or(true)
    };
    let names = |name: &str| sources.split_whitespace().any(|source| source == name);
    (names("ldap") || names("sss") && sssd())
        .then(|| "sudoers from a directory service".to_string())
}

/// The decoy's sudo-logging findings for the system rooted at `root`, empty
/// when the active sudo keeps no log of its own on the decoy disk.
///
/// sudo-rs — Ubuntu's default sudo since 25.10 — supports neither `logfile=` nor
/// I/O logging: "logging is always done via syslog" (sudo-rs README, "Differences
/// from original sudo"). Where sudo-rs is the active sudo those sudoers settings
/// are inert, so warning about an on-disk sudo log would be a false positive; the
/// syslog sink it uses instead is judged by the journald and syslog probes. So
/// the sudoers scan runs only for the original sudo.
pub(super) fn decoy_sudo_findings<F: Filesystem>(fs: &F, root: &Path) -> Vec<String> {
    if active_sudo_is_sudo_rs(fs, root) {
        return Vec::new();
    }
    scan_sudoers(fs, &root.join(SUDOERS_REL)).findings()
}

/// Whether the active `sudo` under `root` is sudo-rs rather than the original
/// sudo.
///
/// Ubuntu 25.10+ ships sudo-rs as the default and selects it through
/// update-alternatives: `/usr/bin/sudo` resolves to sudo-rs's
/// `/usr/lib/cargo/bin/sudo`, while the original sudo, kept as `/usr/bin/sudo.ws`,
/// is selected by pointing the alternative back at it. Resolving the binary (not
/// the mere presence of either package) tracks which one actually runs, so a
/// decoy switched back to the original sudo is still judged as the original and
/// keeps its warnings.
fn active_sudo_is_sudo_rs<F: Filesystem>(fs: &F, root: &Path) -> bool {
    let Ok(target) = fs.canonicalize(&root.join(SUDO_BIN_REL)) else {
        return false;
    };
    let target = target.to_string_lossy();
    target.contains("/cargo/bin/sudo") || target.contains("sudo-rs")
}

/// Read the sudoers configuration rooted at `main` and collect its logging
/// settings. A file or include directory that is not there contributes
/// nothing, and one the automount guard did not read is left to its
/// ledger; one that is there but cannot be read (sudoers is mode 0440, so an
/// unprivileged `nails check` cannot read it) is named in
/// [`SudoLogging::unread`], since it may set either.
pub fn scan_sudoers<F: Filesystem>(fs: &F, main: &Path) -> SudoLogging {
    let mut logging = SudoLogging::default();
    scan_file(fs, main, 0, &mut logging);
    logging.io_logging = logging.records(&Who::default());
    logging
}

fn scan_file<F: Filesystem>(fs: &F, path: &Path, depth: usize, logging: &mut SudoLogging) {
    if depth > MAX_INCLUDE_DEPTH {
        let what = "includes too deep in /etc/sudoers".to_string();
        if !logging.unread.iter().any(|untold| untold.what == what) {
            let why = format!(
                "{} lies more than {MAX_INCLUDE_DEPTH} includes deep",
                path.display()
            );
            logging.unread.push(Untold { what, why });
        }
        return;
    }
    // sudo reads sudoers as bytes: a comment or a value that is no UTF-8
    // does not keep it from reading the rest.
    let content = match fs.read_file_bytes(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if passed_over(&error) => return,
        Err(error) => {
            logging.unread.push(unread(path, &error));
            return;
        }
    };
    let base = path.parent().unwrap_or(Path::new("/"));
    for line in logical_lines(&content) {
        match parse_line(&line) {
            Line::Include(target) => match with_host(fs, &target) {
                Some(target) => scan_file(fs, &base.join(target), depth + 1, logging),
                None => logging.unread.push(no_host(&target)),
            },
            Line::IncludeDir(dir) => match with_host(fs, &dir) {
                Some(dir) => {
                    for file in include_dir_files(fs, &base.join(dir), logging) {
                        scan_file(fs, &file, depth + 1, logging);
                    }
                }
                None => logging.unread.push(no_host(&dir)),
            },
            Line::Defaults(scope, params) => {
                for param in params {
                    apply_param(&param, &scope, logging);
                }
            }
            Line::UserSpec(scope, tags) => {
                for tag in tags {
                    let (name, scope) = (format!("{tag}: tag"), scope.clone());
                    logging.settings.push(Setting {
                        name,
                        on: true,
                        scope,
                    });
                }
            }
            Line::Other => {}
        }
    }
}

/// `target` with sudo's `%h` replaced by the short host name, `None` where
/// that name does not read.
fn with_host<F: Filesystem>(fs: &F, target: &str) -> Option<String> {
    if !target.contains("%h") {
        return Some(target.to_string());
    }
    let name = fs.read_file_content(Path::new(HOSTNAME)).ok()?;
    let short = name
        .trim()
        .split('.')
        .next()
        .filter(|name| !name.is_empty())?;
    Some(target.replace("%h", short))
}

fn no_host(target: &str) -> Untold {
    Untold {
        what: "an include by host name in /etc/sudoers".to_string(),
        why: format!("the host name that {target} asks for does not read"),
    }
}

/// Whether a read or listing that failed with `error` adds nothing: nothing
/// is there, or the automount guard did not make it, which its ledger keeps
/// and the check names as it settles.
fn passed_over(error: &crate::NailsError) -> bool {
    error.nothing_there() || error.not_looked_up().is_some()
}

/// Why NAILS cannot tell what the sudoers file or include directory `path`
/// sets: its read or listing failed with `error`.
fn unread(path: &Path, error: &crate::NailsError) -> Untold {
    let what = path.display().to_string();
    let why = describe(&what, error).sentence;
    Untold { what, why }
}

/// The files sudo reads from an include directory: regular names that neither
/// end in `~` nor contain a `.`, in lexical order. One that cannot be listed
/// for another reason than that it is not there is named in `logging`.
fn include_dir_files<F: Filesystem>(fs: &F, dir: &Path, logging: &mut SudoLogging) -> Vec<PathBuf> {
    let mut entries = match fs.list_directory(dir) {
        Ok(entries) => entries,
        Err(error) if passed_over(&error) => return Vec::new(),
        Err(error) => {
            logging.unread.push(unread(dir, &error));
            return Vec::new();
        }
    };
    entries.retain(|path| {
        path.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| !name.ends_with('~') && !name.contains('.'))
    });
    entries.sort();
    entries
}

/// Join backslash-continued lines.
fn logical_lines(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw in content.lines() {
        if let Some(stripped) = raw.strip_suffix('\\') {
            current.push_str(stripped);
            current.push(' ');
            continue;
        }
        current.push_str(raw);
        out.push(std::mem::take(&mut current));
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// One parsed sudoers line, reduced to what the scan needs.
#[derive(Debug, PartialEq, Eq)]
enum Line {
    Include(String),
    IncludeDir(String),
    Defaults(Scope, Vec<String>),
    /// A user specification carrying `LOG_INPUT:`/`LOG_OUTPUT:` tags.
    UserSpec(Scope, Vec<&'static str>),
    Other,
}

fn parse_line(line: &str) -> Line {
    let trimmed = line.trim();
    for (prefix, dir) in [
        ("@includedir", true),
        ("#includedir", true),
        ("@include", false),
        ("#include", false),
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix)
            && rest.starts_with(char::is_whitespace)
        {
            let target = include_target(rest.trim());
            return if dir {
                Line::IncludeDir(target)
            } else {
                Line::Include(target)
            };
        }
    }
    let content = strip_comment(trimmed);
    if content.is_empty() {
        return Line::Other;
    }
    let (first, rest) = content
        .split_once(char::is_whitespace)
        .unwrap_or((content, ""));
    if first == "Defaults" || first.starts_with("Defaults") && is_scoped_defaults(first) {
        let after = content.strip_prefix("Defaults").unwrap_or_default();
        let kind = after.chars().next().filter(|c| !c.is_whitespace());
        let Some(kind) = kind else {
            return Line::Defaults(Scope::All, split_params(rest));
        };
        let (list, params) = take_list(after.get(1..).unwrap_or_default());
        let scope = match kind {
            ':' => Scope::Users(list),
            '!' => Scope::Commands(list),
            _ => Scope::Unjudged,
        };
        return Line::Defaults(scope, split_params(params));
    }
    // Aliases cannot carry tags; anything else may be a user specification.
    if matches!(
        first,
        "User_Alias" | "Runas_Alias" | "Host_Alias" | "Cmnd_Alias" | "Cmd_Alias"
    ) {
        return Line::Other;
    }
    let tags: Vec<&'static str> = ["LOG_INPUT", "LOG_OUTPUT"]
        .into_iter()
        .filter(|tag| {
            content
                .split(|c: char| c.is_whitespace() || c == ',' || c == '=' || c == ')')
                .any(|token| {
                    token
                        .strip_prefix(tag)
                        .is_some_and(|rest| rest.starts_with(':'))
                })
        })
        .collect();
    if tags.is_empty() {
        Line::Other
    } else {
        Line::UserSpec(Scope::Users(take_list(content).0), tags)
    }
}

/// The path an include names: quoted, or up to the first blank that no
/// backslash escapes.
fn include_target(rest: &str) -> String {
    if rest.starts_with('"') {
        return unquote(rest).to_string();
    }
    let (mut out, mut chars) = (String::new(), rest.chars());
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            c if c.is_whitespace() => break,
            c => out.push(c),
        }
    }
    out
}

/// The comma-separated list `text` begins with, and what follows it: a blank
/// ends the list unless a comma stands before or after it.
fn take_list(text: &str) -> (Vec<String>, &str) {
    let (mut list, mut rest) = (Vec::new(), text.trim_start());
    loop {
        let end = rest
            .find(|c: char| c.is_whitespace() || c == ',')
            .unwrap_or(rest.len());
        let (member, after) = rest.split_at(end);
        list.push(member.to_string());
        match after.trim_start().strip_prefix(',') {
            Some(more) => rest = more.trim_start(),
            None => return (list, after.trim_start()),
        }
    }
}

/// `Defaults:user`, `Defaults@host`, `Defaults!cmnd`, `Defaults>runas`.
fn is_scoped_defaults(word: &str) -> bool {
    word.strip_prefix("Defaults")
        .and_then(|rest| rest.chars().next())
        .is_some_and(|c| matches!(c, ':' | '@' | '!' | '>'))
}

/// Drop a `#` comment that is outside double quotes. A `#` followed by a digit
/// is a numeric uid in a user list, not a comment.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => {
                let uid = chars.peek().is_some_and(|(_, next)| next.is_ascii_digit());
                if !uid {
                    return line[..i].trim_end();
                }
            }
            _ => {}
        }
    }
    line
}

/// Split a `Defaults` parameter list on commas outside double quotes.
fn split_params(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for c in list.chars() {
        if escaped {
            current.push(c);
            escaped = false;
            continue;
        }
        match c {
            '\\' => {
                current.push(c);
                escaped = true;
            }
            '"' => {
                current.push(c);
                in_quotes = !in_quotes;
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    out.push(current);
    out.into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

fn apply_param(param: &str, scope: &Scope, logging: &mut SudoLogging) {
    // `name=value`, `name += value`, `name -= value`, `name` or `!name`.
    let (left, value) = match param.split_once('=') {
        Some((left, value)) => (left.trim_end_matches(['+', '-']), Some(value.trim())),
        None => (param, None),
    };
    let word = left.split_whitespace().last().unwrap_or_default();
    let (negated, name) = match word.strip_prefix('!') {
        Some(name) => (true, name),
        None => (false, word),
    };
    // A value's negation cancels it for everyone only without a scope.
    let for_all = *scope == Scope::All;
    let set = |now: &mut Option<String>| match (negated, value) {
        (true, _) if for_all => *now = None,
        (false, Some(value)) if !value.is_empty() => *now = Some(unquote(value).to_string()),
        _ => {}
    };
    match name {
        "logfile" => set(&mut logging.logfile),
        "iolog_dir" => set(&mut logging.iolog_dir),
        flag if IO_FLAGS.contains(&flag) => logging.settings.push(Setting {
            name: flag.to_string(),
            on: !negated,
            scope: scope.clone(),
        }),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RealFilesystem;

    fn scan_text(main: &str) -> SudoLogging {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sudoers");
        std::fs::write(&path, main).unwrap();
        scan_sudoers(&RealFilesystem, &path)
    }

    #[test]
    fn a_stock_sudoers_has_no_findings() {
        let logging = scan_text(
            "# sudoers\nDefaults env_reset\nDefaults secure_path=\"/usr/bin:/bin\"\n\
             root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) ALL\n@includedir /nonexistent\n",
        );
        assert_eq!(logging, SudoLogging::default());
        assert!(logging.findings().is_empty());
    }

    #[test]
    fn detects_logfile_and_io_logging() {
        let logging = scan_text(
            "Defaults logfile=\"/var/log/sudo.log\"\n\
             Defaults log_output, log_input\n\
             Defaults iolog_dir=/var/log/sudo-io/%{user}\n",
        );
        assert_eq!(logging.logfile.as_deref(), Some("/var/log/sudo.log"));
        assert_eq!(logging.io_logging, vec!["log_input", "log_output"]);
        assert_eq!(
            logging.iolog_dir.as_deref(),
            Some("/var/log/sudo-io/%{user}")
        );
        let findings = logging.findings();
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings[0].contains("iolog_dir=/var/log/sudo-io/%{user}"));
        assert!(findings[1].contains("/var/log/sudo.log"));
    }

    #[test]
    fn a_later_negation_without_a_scope_cancels() {
        let logging = scan_text("Defaults log_output\nDefaults !log_output\n");
        assert!(logging.io_logging.is_empty(), "{logging:?}");
        let logging = scan_text("Defaults !log_output\nDefaults log_output\n");
        assert_eq!(logging.io_logging, vec!["log_output"]);
        let logging = scan_text("Defaults logfile=/x\nDefaults:alice !logfile\n");
        assert_eq!(logging.logfile.as_deref(), Some("/x"));
        let logging = scan_text("Defaults logfile=/x\nDefaults !logfile\n");
        assert_eq!(logging.logfile, None);
        let logging = scan_text("Defaults !logfile\nDefaults logfile = /x\n");
        assert_eq!(logging.logfile.as_deref(), Some("/x"));
        let logging = scan_text("Defaults:alice, bob !log_input\nDefaults:%wheel, bob log_input\n");
        assert_eq!(logging.io_logging, vec!["log_input"]);
    }

    #[test]
    fn scoped_defaults_and_continuations_count() {
        let logging =
            scan_text("Defaults>root log_ttyout\nDefaults@host1 env_reset, \\\n  log_stdin\n");
        assert_eq!(logging.io_logging, vec!["log_stdin", "log_ttyout"]);
    }

    #[test]
    fn command_tags_count_as_io_logging() {
        let logging = scan_text("alice ALL = (root) NOPASSWD: LOG_OUTPUT: /usr/bin/bash\n");
        assert_eq!(logging.io_logging, vec!["LOG_OUTPUT: tag"]);
        let logging = scan_text("alice ALL = (root) NOLOG_OUTPUT: ALL\n");
        assert!(logging.io_logging.is_empty());
        let logging = scan_text("alice ALL=(root)LOG_INPUT:ALL\n");
        assert_eq!(logging.io_logging, vec!["LOG_INPUT: tag"]);
    }

    #[test]
    fn comments_and_uids_are_told_apart() {
        let logging = scan_text(
            "# Defaults log_output\nDefaults env_reset # log_input\n#1000 ALL=(ALL) LOG_INPUT: ALL\n",
        );
        assert_eq!(logging.io_logging, vec!["LOG_INPUT: tag"]);
    }

    #[test]
    fn iolog_dir_alone_is_reported() {
        let findings = scan_text("Defaults iolog_dir=/srv/io\n").findings();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].contains("iolog_dir=/srv/io"));
    }

    /// What `main` records of alice running `/mnt/data/tool`.
    fn records(main: &str) -> Vec<String> {
        scan_text(main).records(&Who {
            user: Some("alice".into()),
            command: Some("/mnt/data/tool".into()),
        })
    }

    #[test]
    fn a_scoped_negation_counts_only_for_the_user_and_command_that_run() {
        let global = "Defaults log_output\n";
        for covers in [
            "Defaults:alice !log_output",
            "Defaults: bob , alice !log_output",
            "Defaults!/mnt/data/tool !log_output",
            "Defaults !log_output",
        ] {
            assert!(
                records(&format!("{global}{covers}\n")).is_empty(),
                "{covers}"
            );
        }
        for not in [
            "Defaults:bob !log_output",
            "Defaults:%wheel !log_output",
            "Defaults:ADMINS !log_output",
            "Defaults:ALL, !alice !log_output",
            "Defaults@host !log_output",
            "Defaults>root !log_output",
            "Defaults!/usr/bin/tool !log_output",
            "Defaults!/mnt/data/* !log_output",
            "Defaults:alice !log_input",
            "alice ALL = NOLOG_OUTPUT: ALL",
        ] {
            let found = records(&format!("{global}{not}\n"));
            assert_eq!(found, ["log_output"], "{not}");
        }
        // The lines go in turn, and a command's come last.
        assert!(!records("Defaults:alice !log_output\nDefaults log_output\n").is_empty());
        assert!(records("Defaults!/mnt/data/tool !log_output\nDefaults log_output\n").is_empty());
        // Nobody known: no scoped negation counts.
        let unknown = scan_text(&format!("{global}Defaults:alice !log_output\n"));
        assert_eq!(unknown.records(&Who::default()), ["log_output"]);
    }

    #[test]
    fn a_setting_for_plainly_named_others_is_not_the_operators() {
        for others in [
            "Defaults:bob log_output",
            "Defaults:bob, carol log_input, log_output",
            "Defaults!/usr/bin/passwd log_output",
            "bob ALL = (root) LOG_OUTPUT: ALL",
        ] {
            assert!(records(&format!("{others}\n")).is_empty(), "{others}");
        }
        for maybe in [
            "Defaults:alice log_output",
            "Defaults:%wheel log_output",
            "Defaults:bob, OPS log_output",
            "Defaults@host log_output",
            "Defaults!SHELLS log_output",
            "Defaults!/usr/local/tool log_output",
            "%sudo ALL = LOG_OUTPUT: ALL",
            "bob, alice ALL = LOG_OUTPUT: ALL",
        ] {
            assert!(!records(&format!("{maybe}\n")).is_empty(), "{maybe}");
        }
    }

    /// A system root with these files.
    fn system(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let at = dir.path().join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, text).unwrap();
        }
        dir
    }

    fn on_system(files: &[(&str, &str)]) -> Option<SudoRecords> {
        records_on(&RealFilesystem, system(files).path(), &Who::default())
    }

    #[test]
    fn a_stock_system_records_nothing() {
        let sudoers = (
            "etc/sudoers",
            "Defaults env_reset\n%sudo ALL=(ALL:ALL) ALL\n",
        );
        assert_eq!(on_system(&[]), None, "no sudo");
        assert_eq!(on_system(&[sudoers]), None);
        let fedora = "# Plugin python_io python_plugin.so\nPlugin sudoers_policy sudoers.so\n\
                      Plugin sudoers_io sudoers.so\nSet disable_coredump false\n";
        assert_eq!(on_system(&[sudoers, ("etc/sudo.conf", fedora)]), None);
        // Ubuntu's desktop names sssd with no configuration of it.
        let nss = (
            "etc/nsswitch.conf",
            "passwd: files sss\nsudoers: files sss\n",
        );
        assert_eq!(on_system(&[sudoers, nss]), None);
    }

    #[test]
    fn what_cannot_be_told_is_no_pass() {
        let untold = |files: &[(&str, &str)]| match on_system(files) {
            Some(SudoRecords::Untold(what)) => what.join(", "),
            other => panic!("{other:?}"),
        };
        let conf = |text| [("etc/sudo.conf", text)];
        assert!(untold(&conf("Plugin python_io python_plugin.so\n")).contains("a plugin in"));
        assert!(untold(&conf("Path plugin_dir /opt/x\n")).contains("plugin directory"));
        let nss = |text| ("etc/nsswitch.conf", text);
        assert!(untold(&[nss("sudoers: files ldap\n")]).contains("directory service"));
        let sssd = ("etc/sssd/sssd.conf", "[sssd]\n");
        assert!(untold(&[nss("sudoers : files sss # x\n"), sssd]).contains("directory service"));
        let cycle = ("etc/sudoers", "@include sudoers\n");
        assert_eq!(untold(&[cycle]), "includes too deep in /etc/sudoers");
        // A directory where a file is expected does not read.
        assert!(untold(&[("etc/sudoers/x", "")]).ends_with("etc/sudoers"));
        assert!(untold(&[("etc/sudo.conf/x", "")]).contains("/etc/sudo.conf"));
        assert!(untold(&[("etc/nsswitch.conf/x", "")]).contains("/etc/nsswitch.conf"));
    }

    #[test]
    fn a_sudoers_file_the_plugin_line_names_is_read() {
        let found = on_system(&[
            (
                "etc/sudo.conf",
                "Plugin sudoers_policy sudoers.so sudoers_file=/etc/mine\n",
            ),
            ("etc/mine", "Defaults log_ttyout\n"),
        ]);
        assert_eq!(found, Some(SudoRecords::On(vec!["log_ttyout".into()])));
    }

    #[test]
    fn an_include_by_host_name_is_followed() {
        let fs = crate::MockFilesystem::new();
        fs.mock_add_file("/etc/sudoers", "@include /etc/sudoers.%h # mine\n");
        fs.mock_add_file("/etc/sudoers.box", "Defaults log_input\n");
        let logging = scan_sudoers(&fs, Path::new("/etc/sudoers"));
        assert_eq!(logging.unread.len(), 1, "no host name: {logging:?}");
        fs.mock_add_file(HOSTNAME, "box.example\n");
        let logging = scan_sudoers(&fs, Path::new("/etc/sudoers"));
        assert_eq!(logging.io_logging, ["log_input"]);
        assert!(logging.unread.is_empty(), "{logging:?}");
    }

    #[test]
    fn follows_include_dirs_like_sudo() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("sudoers");
        let drop_in = dir.path().join("sudoers.d");
        std::fs::create_dir(&drop_in).unwrap();
        std::fs::write(&main, "Defaults env_reset\n#includedir sudoers.d\n").unwrap();
        std::fs::write(drop_in.join("10-io"), "Defaults log_output\n").unwrap();
        // sudo skips names with a dot or a trailing tilde.
        std::fs::write(drop_in.join("README.txt"), "Defaults logfile=/a\n").unwrap();
        std::fs::write(drop_in.join("20-old~"), "Defaults logfile=/b\n").unwrap();
        std::fs::write(drop_in.join("30-inc"), "@include ../extra\n").unwrap();
        std::fs::write(dir.path().join("extra"), "Defaults logfile=/var/log/sudo\n").unwrap();

        let logging = scan_sudoers(&RealFilesystem, &main);
        assert_eq!(logging.io_logging, vec!["log_output"]);
        assert_eq!(logging.logfile.as_deref(), Some("/var/log/sudo"));
    }

    #[test]
    fn an_include_cycle_terminates() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("sudoers");
        std::fs::write(&main, "@include sudoers\nDefaults log_input\n").unwrap();
        let logging = scan_sudoers(&RealFilesystem, &main);
        assert_eq!(logging.io_logging, vec!["log_input"]);
    }

    #[test]
    fn an_unreadable_sudoers_contributes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let logging = scan_sudoers(&RealFilesystem, &dir.path().join("missing"));
        assert_eq!(logging, SudoLogging::default());
    }

    /// A sudoers file that holds a byte that is no UTF-8, as a comment in
    /// Latin-1, is read as sudo reads it, where it counted as one NAILS
    /// cannot read and warned so.
    #[test]
    fn a_sudoers_with_bytes_that_are_no_text_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sudoers");
        std::fs::write(
            &path,
            b"# Ren\xe9's machine\nDefaults logfile=\"/var/log/sudo.log\"\n",
        )
        .unwrap();
        let logging = scan_sudoers(&RealFilesystem, &path);
        assert!(logging.unread.is_empty(), "{logging:?}");
        assert_eq!(logging.logfile.as_deref(), Some("/var/log/sudo.log"));
    }
}
