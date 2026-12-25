// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether a program may be run as root, or hold the root helper's pipe.
//!
//! The engine, the window's program and `nails-kexec` lie on the volume. If
//! the person's desktop session could write any of them, or any directory
//! above one, a program in that session could swap the file. The next
//! `sudo` or pkexec prompt would then run the swapped file as root. So each
//! of them runs only when root owns it and every directory above it, and
//! nobody else can write any of them ([`judge`]). Once that holds, only root
//! can swap the file. Each caller reads the facts itself, never following a
//! link and never firing an automount, and hands them here.
//!
//! A file that fails is fixed by a root-owned copy in its place
//! ([`fix_file`]), never by a `chown` of the file itself: a program that
//! opened the old file for writing before would keep that descriptor.

/// What is checked of one path: its type, owner and mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// A directory.
    pub dir: bool,
    /// A regular file (a link is never followed, so a link is neither).
    pub file: bool,
    /// Its owner's uid.
    pub owner: u32,
    /// Its mode bits.
    pub mode: u32,
}

impl Facts {
    /// The facts of a `stat` result: its `st_mode` and `st_uid`.
    #[must_use]
    pub fn of_stat(st_mode: u32, st_uid: u32) -> Self {
        const S_IFMT: u32 = 0o170_000;
        Self {
            dir: st_mode & S_IFMT == 0o040_000,
            file: st_mode & S_IFMT == 0o100_000,
            owner: st_uid,
            mode: st_mode,
        }
    }
}

/// `path` quoted for a shell.
fn quoted(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

/// The lines that make the directory `path` root's and writable by root
/// alone.
#[must_use]
pub fn fix(path: &str) -> String {
    let path = quoted(path);
    format!("sudo chown root:root {path} && sudo chmod go-w {path}")
}

/// The lines that put a copy of the file `path`, root's and writable by
/// root alone, in its place. A new file, not a `chown` of the old one: a
/// program that opened the old file for writing before would keep writing
/// to it. Not install(1): for a volume below `/run` it asks the SELinux
/// policy for the label by path, and Fedora names one that does not run.
#[must_use]
pub fn fix_file(path: &str) -> String {
    let new = quoted(&format!("{path}.new"));
    let path = quoted(path);
    format!(
        "sudo cp --remove-destination {path} {new} && sudo chown root:root {new} && \
         sudo chmod 0755 {new} && sudo mv -f {new} {path}"
    )
}

/// Group- and world-write.
const WRITABLE: u32 = 0o022;

/// Why the program `name` with `file`'s facts, in the directories `dirs`
/// (each path with its facts, from its own directory up to `/`), may not
/// run; `Ok` when `owner` (root, 0, outside tests) owns all of them, nobody
/// else can write any of them, and the program is an executable regular
/// file. A list of directories that does not reach `/` refuses.
///
/// # Errors
///
/// A sentence naming the file or the directory that fails, and how to fix
/// it.
pub fn judge(name: &str, file: Facts, dirs: &[(String, Facts)], owner: u32) -> Result<(), String> {
    if !file.file || file.mode & 0o111 == 0 {
        return Err(format!("{name} is not an executable regular file"));
    }
    if file.owner != owner || file.mode & WRITABLE != 0 {
        return Err(format!(
            "{name} must belong to root and be writable by root alone. Fix it with: {}",
            fix_file(name)
        ));
    }
    if dirs.last().is_none_or(|(path, _)| path != "/") {
        return Err(format!("the directories above {name} were not all read"));
    }
    for (path, facts) in dirs {
        if !facts.dir || facts.owner != owner || facts.mode & WRITABLE != 0 {
            return Err(format!(
                "{path} must be a directory of root's that root alone can write, since it \
                 holds {name}. Fix it with: {}",
                fix(path)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
