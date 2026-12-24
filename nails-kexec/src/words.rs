// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the entry does not carry over from the running system's start
//! settings, listed before the operator confirms: every word of its kernel
//! command line but those that only select output or are carried (a
//! storage driver's parameter or how the network cards are named,
//! `nails_fence::cmdline::CARRIED`), and every `options`
//! line of its modprobe settings for a module the RAM disk loads. The next
//! kernel boots with its own constant command line and the modules'
//! defaults, so a setting the disk or its drivers need there would be
//! missing.

use nails_sys::decoy;
use std::io;
use std::path::{Path, PathBuf};

/// Where modprobe reads its settings, and systemd and sysctl theirs.
pub const MODPROBE_DIRS: [&str; 4] =
    ["/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d"];
pub const SYSTEM_CONF_DIRS: [&str; 4] = [
    "/etc/systemd/system.conf.d",
    "/run/systemd/system.conf.d",
    "/usr/local/lib/systemd/system.conf.d",
    "/usr/lib/systemd/system.conf.d",
];
pub const SYSCTL_DIRS: [&str; 4] =
    ["/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d"];

/// What is said of a serial console, which the next kernel does not get.
pub const SERIAL: &str = "(a serial line, which another machine can record)";

/// The words of the command line `cmdline` the next kernel does not get.
pub fn dropped_words(cmdline: &str) -> Vec<String> {
    use nails_fence::cmdline::{is_carried, is_output};
    let dropped = cmdline.split_ascii_whitespace().filter(|word| !is_carried(word));
    // An output word is dropped only when it is a serial console's.
    let said = |word: &str| if is_output(word) { format!("{word} {SERIAL}") } else { word.into() };
    dropped.map(said).collect()
}

/// The `options` lines of the modprobe settings `text` for a module named
/// in `modules`, dashes and underscores alike.
pub fn module_options(text: &str, modules: &[String]) -> Vec<String> {
    let named = |name: &str| modules.iter().any(|m| m.replace('-', "_") == name.replace('-', "_"));
    let lines = text.lines().map(str::trim);
    let options = lines.filter(|line| {
        let mut words = line.split_ascii_whitespace();
        words.next() == Some("options") && words.next().is_some_and(named)
    });
    options.map(String::from).collect()
}

/// The files of `dirs` ending in `.conf`, with their text, by file name, read
/// without changing an access time ([`decoy`]). A directory that does not
/// exist has none, and a link that leads nowhere is no file, as its reader
/// takes it; any other error is returned.
pub fn conf_files(dirs: &[&str]) -> io::Result<Vec<(PathBuf, String)>> {
    let mut files = Vec::new();
    for dir in dirs {
        let names = match decoy::names(Path::new(dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            names => names?,
        };
        for path in names.iter().map(|name| Path::new(dir).join(name)) {
            if path.extension().is_none_or(|ext| ext != "conf") {
                continue;
            }
            match decoy::read_text(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                text => files.push((path, text?)),
            }
        }
    }
    files.sort_by(|a, b| a.0.file_name().cmp(&b.0.file_name()));
    Ok(files)
}

/// The `options` lines for `modules` in every settings file of `dirs`.
pub fn options_in(dirs: &[&str], modules: &[String]) -> io::Result<Vec<String>> {
    let files = conf_files(dirs)?;
    Ok(files.iter().flat_map(|(_, text)| module_options(text, modules)).collect())
}

/// The module names of the RAM disk's module paths.
pub fn module_names(paths: &[String]) -> Vec<String> {
    let name = |path: &String| {
        let file = Path::new(path).file_name()?.to_str()?;
        file.split_once(".ko").map(|(stem, _)| stem.to_string())
    };
    paths.iter().filter_map(name).collect()
}

/// The start settings of this system the next start does not carry: the
/// command line's words `decoy` drops and the modprobe options of
/// `modules` in `dirs` ([`MODPROBE_DIRS`]).
pub fn dropped(decoy: &str, modules: &[String], dirs: &[&str]) -> io::Result<Vec<String>> {
    let options = options_in(dirs, &module_names(modules))?;
    let mut dropped = dropped_words(decoy);
    dropped.extend(options);
    Ok(dropped)
}

#[cfg(test)]
#[path = "words_tests.rs"]
mod tests;
