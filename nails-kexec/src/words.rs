// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the entry does not carry over from the running system's start
//! settings, listed before the operator confirms: the words of its kernel
//! command line, and every `options` line of its modprobe settings for a
//! module the RAM disk loads. The next kernel boots with its own constant
//! command line and the modules' defaults, so a setting the disk, its
//! drivers, the graphics or sleep need there would be missing. A storage
//! driver's parameter that is carried reaches it from the modprobe settings
//! too ([`with_loaded`]).
//!
//! Not listed are the words that only select output or are carried (a
//! storage driver's parameter or how the network cards are named,
//! `nails_fence::cmdline::CARRIED`), those the constant holds itself, those
//! that only this system's own start has a use for ([`OWN`]), and the
//! security modules every NixOS kernel starts anyway ([`NIXOS_LSM`]).

use crate::Refusal;
use crate::activate::unreadable;
use nails_fence::cmdline::{CARRIED, is_carried};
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

/// The words that only the running system's own start has a use for, by name.
/// The next start finds its volume and its `init` by itself, and nobody can
/// act on a missing one. Listed at every start, they would hide a word that
/// matters. Any other word stays listed, a graphics or sleep setting for one.
pub const OWN: [&str; 21] = [
    // The boot loader's: the kernel and the RAM disk it loaded.
    "BOOT_IMAGE",
    "initrd",
    // This system's root file system, how it is mounted and what starts on it.
    "root",
    "rootflags",
    "rootfstype",
    "rootdelay",
    "rootwait",
    "ro",
    "rw",
    "init",
    "ostree",
    // The encrypted device it lies on, for the RAM disks of Arch and Debian.
    "cryptdevice",
    "cryptkey",
    "cryptopts",
    // Its hibernation image. The next start never hibernates.
    "resume",
    "resume_offset",
    "noresume",
    // Its splash screen.
    "rhgb",
    "splash",
    "vt.handoff",
    // Memory for its crash dumps. The next start makes none.
    "crashkernel",
];

/// The families of [`OWN`], a name alone or with a dot after it: the devices
/// that dracut and systemd open or assemble for this system's root, and
/// `zswap`. That is a compressed cache in memory in front of the swap.
/// Installers with a zram swap turn it off, since both compress. A session
/// with a zram swap may run both: that costs a little speed, and no page
/// leaves the memory for it.
pub const OWN_FAMILIES: [&str; 6] = ["rd.luks", "rd.lvm", "rd.md", "rd.dm", "luks", "zswap"];

/// The security modules NixOS names on every install. The next kernel gets no
/// `lsm=` and starts the ones of its own list (`CONFIG_LSM`). The kernel's
/// default for that list holds these three, and NixOS builds them and leaves
/// the list alone, in 26.05 and in the unstable branch. Which others a kernel
/// starts is not known here, so any other value is listed.
pub const NIXOS_LSM: &str = "lsm=landlock,yama,bpf";

/// Whether `word` is one of [`OWN`] or of [`OWN_FAMILIES`].
fn is_own(word: &str) -> bool {
    let name = word.split_once('=').map_or(word, |(name, _)| name);
    let of = |family: &&str| {
        name.strip_prefix(*family).is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    OWN.contains(&name) || OWN_FAMILIES.iter().any(of)
}

/// The words of the command line `cmdline` the next kernel does not get and
/// its session could miss.
pub fn dropped_words(cmdline: &str) -> Vec<String> {
    use nails_fence::cmdline::{HIDDEN, is_output};
    let set = |word: &str| word == NIXOS_LSM || HIDDEN.split(' ').any(|own| own == word);
    let dropped = cmdline
        .split_ascii_whitespace()
        .filter(|word| !is_carried(word) && !set(word) && !is_own(word));
    // An output word is dropped only when it is a serial console's.
    let said = |word: &str| if is_output(word) { format!("{word} {SERIAL}") } else { word.into() };
    dropped.map(said).collect()
}

/// The name of a command line's `word`, or of a module, as the kernel reads
/// it: a dash is an underscore.
fn plain_name(word: &str) -> String {
    word.split_once('=').map_or(word, |(name, _)| name).replace('-', "_")
}

/// The command line `decoy` with the carried storage driver parameters it
/// does not name, as the running kernel's modules have them below `modules`
/// (`/sys/module`): a setting of `/etc/modprobe.d` is only there. A parameter
/// no module shows is left out, and so is a value [`is_carried`] does not
/// take, as from the command line.
pub fn with_loaded(decoy: &str, modules: &Path) -> Result<String, Refusal> {
    let mut line = decoy.trim_end().to_string();
    for (name, ..) in CARRIED {
        let Some((module, parameter)) = name.split_once('.') else { continue };
        if decoy.split_ascii_whitespace().any(|word| plain_name(word) == name) {
            continue;
        }
        let value = match decoy::read_text(&modules.join(module).join("parameters").join(parameter))
        {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            value => value.map_err(unreadable(name))?,
        };
        let word = format!("{name}={}", value.trim());
        if is_carried(&word) {
            line = line + " " + &word;
        }
    }
    Ok(line)
}

/// Whether the next kernel gets every parameter of the `options` line
/// `options`, each with its value, by a carried word of `cmdline`.
fn arrives(options: &str, cmdline: &str) -> bool {
    let mut words = options.split_ascii_whitespace().skip(1);
    let module = words.next().map(plain_name).unwrap_or_default();
    let mut parameters = words.map(|word| format!("{module}.{word}")).peekable();
    let carried = |want: &String| {
        is_carried(want) && cmdline.split_ascii_whitespace().any(|word| word == want)
    };
    parameters.peek().is_some() && parameters.all(|want| carried(&want))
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

/// The start settings of this system the next start does not carry and its
/// session could miss: the words of the command line `decoy`, as
/// [`with_loaded`] gives it ([`dropped_words`]), and the modprobe options of
/// `modules` in `dirs` ([`MODPROBE_DIRS`]) but for those that arrive.
pub fn dropped(decoy: &str, modules: &[String], dirs: &[&str]) -> io::Result<Vec<String>> {
    let options = options_in(dirs, &module_names(modules))?;
    let mut dropped = dropped_words(decoy);
    dropped.extend(options.into_iter().filter(|line| !arrives(line, decoy)));
    Ok(dropped)
}

#[cfg(test)]
#[path = "words_tests.rs"]
mod tests;
