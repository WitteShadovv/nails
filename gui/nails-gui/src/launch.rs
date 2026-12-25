// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! How the window reaches the engine's helper, decided before the toolkit
//! starts.
//!
//! - **From the launcher.** `sudo <root>/nails gui` starts the helper as root
//!   and the window as the operator on the two ends of one socket pair; the
//!   window's end is its standard input (file descriptor 0). This works on
//!   the decoy, where the launcher has already checked that the window may
//!   open there, and in a hidden session.
//! - **In a hidden session, from its menu entry.** The entry of the hidden
//!   system starts the window as the operator with `--engine <path>`, and
//!   the window asks pkexec to start the helper, `pkexec <path> helper
//!   --stdio`, on a pair of its own. pkexec's lines land on the volume there,
//!   and only there: the window does this only when `/` is the root of a
//!   hidden session that `nails` entered ([`kexec_session`]). It starts pkexec by its set-user-ID path
//!   ([`find_pkexec`]), never through `PATH`, and before it sets
//!   `no_new_privs` ([`crate::process`]): a pkexec found through `PATH`, or
//!   started under `no_new_privs`, would not become root.
//! - **Anywhere else** (the window started by hand on the decoy, say) it
//!   opens nothing: no display, no session bus, no pkexec. It names the
//!   launcher's line on its standard error and exits.
//!
//! The launcher starts the window from `<root>/gui/bin/session`, beside the
//! engine at `<root>/nails`, so that is the engine a page names when the
//! window was not told one.

use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};

/// How the window reaches the helper.
#[derive(Debug)]
pub enum Start {
    /// On the end of the pair the launcher handed it.
    Launcher {
        /// The window's end of the pair.
        stream: UnixStream,
        /// The engine beside the window, when it lies in a NAILS tree.
        engine: Option<PathBuf>,
    },
    /// By starting `engine helper --stdio` through pkexec, in a hidden
    /// session.
    Pkexec {
        /// The engine the menu entry named.
        engine: PathBuf,
    },
    /// Not at all: the window opens nothing and prints this.
    Refuse(String),
}

/// The engine's file name, beside the window's `gui` directory.
const ENGINE: &str = "nails";

/// Where the window looks for pkexec, which starts the helper as root in a
/// hidden session: NixOS's set-user-ID wrapper first, then the program every
/// other distribution installs. Never a `PATH` lookup: on NixOS the window's
/// `PATH` finds pkexec in the store first, which is not set-user-ID.
pub const PKEXEC_PATHS: [&str; 2] = ["/run/wrappers/bin/pkexec", "/usr/bin/pkexec"];

/// What the window checks of a program before it starts it as pkexec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramFacts {
    /// A regular file (a link is followed, as `execve` follows it).
    pub is_file: bool,
    /// Its owner's uid.
    pub owner: u32,
    /// Its mode bits.
    pub mode: u32,
}

/// Whether a program with `facts` runs as root whoever starts it: a regular
/// file of root's, set-user-ID and executable.
#[must_use]
pub fn runs_as_root(facts: ProgramFacts) -> bool {
    facts.is_file && facts.owner == 0 && facts.mode & 0o4000 != 0 && facts.mode & 0o111 != 0
}

/// The pkexec the window starts: the first of [`PKEXEC_PATHS`] that
/// [`runs_as_root`].
///
/// # Errors
///
/// That none of them does, naming where the window looked.
pub fn find_pkexec() -> Result<PathBuf, String> {
    find_pkexec_in(&PKEXEC_PATHS.map(Path::new))
}

/// [`find_pkexec`] among `candidates`.
///
/// # Errors
///
/// As [`find_pkexec`].
pub fn find_pkexec_in(candidates: &[&Path]) -> Result<PathBuf, String> {
    let runs_as_root_at = |path: &Path| {
        std::fs::metadata(path).is_ok_and(|meta| {
            runs_as_root(ProgramFacts {
                is_file: meta.is_file(),
                owner: meta.uid(),
                mode: meta.mode(),
            })
        })
    };
    if let Some(found) = candidates.iter().find(|path| runs_as_root_at(path)) {
        return Ok(found.to_path_buf());
    }
    let looked: Vec<String> = candidates
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let looked = looked.join(", ");
    Err(format!("no set-user-ID pkexec was found ({looked})"))
}

/// Whether pkexec may be asked to run `engine` as root: root owns it and
/// every directory above it, and nobody else can write any of them
/// ([`nails_api::trust::judge`]). Read without following a link and without
/// firing an automount. pkexec matches its action by the program's path, so
/// the engine starts by its path; once this holds, only root can swap it.
///
/// # Errors
///
/// Why it may not, naming the file or directory and how to fix it.
pub fn engine_trusted(engine: &Path) -> Result<(), String> {
    engine_trusted_by(engine, 0)
}

/// [`engine_trusted`] with `owner` in root's place.
///
/// # Errors
///
/// As [`engine_trusted`].
pub fn engine_trusted_by(engine: &Path, owner: u32) -> Result<(), String> {
    use nails_api::trust::{Facts, judge};
    use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, open, statat};
    let shown = engine.display().to_string();
    let engine =
        std::fs::canonicalize(engine).map_err(|e| format!("{shown} cannot be read: {e}"))?;
    let shown = engine.display().to_string();
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = open(&engine, flags, Mode::empty())
        .map_err(|e| format!("{shown} cannot be opened: {e}"))?;
    let stat = fstat(&fd).map_err(|e| format!("{shown} cannot be read: {e}"))?;
    let file = Facts::of_stat(stat.st_mode, stat.st_uid);
    let mut dirs = Vec::new();
    for dir in engine.ancestors().skip(1) {
        let flags = AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT;
        let stat = statat(CWD, dir, flags)
            .map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
        dirs.push((
            dir.display().to_string(),
            Facts::of_stat(stat.st_mode, stat.st_uid),
        ));
    }
    judge(&shown, file, &dirs, owner)
}

/// The root the window was installed under, from its own program (or, when
/// it runs through a bundled loader, that loader): `<root>/gui/<dir>/<file>`
/// gives `<root>`. `None` for a program that does not lie in such a tree.
#[must_use]
pub fn install_root(program: &Path) -> Option<PathBuf> {
    let gui = program.parent()?.parent()?;
    if gui.file_name()? != "gui" {
        return None;
    }
    gui.parent().map(Path::to_path_buf)
}

/// The engine of the window installed under `root`.
#[must_use]
pub fn engine_of(root: &Path) -> PathBuf {
    root.join(ENGINE)
}

/// The line that opens the window from a terminal with `engine` (or a
/// placeholder when the engine is not known).
#[must_use]
pub fn gui_line(engine: Option<&Path>) -> String {
    sudo_line(engine, "gui")
}

/// The line that runs `command` of `engine` from a terminal (a placeholder
/// for the engine when it is not known).
#[must_use]
pub fn sudo_line(engine: Option<&Path>, command: &str) -> String {
    match engine {
        Some(engine) => format!("sudo {} {command}", shell_word(&engine.to_string_lossy())),
        None => format!("sudo <hidden volume>/{ENGINE} {command}"),
    }
}

/// `word` as one word of a shell line: as it is when it holds nothing a
/// shell reads specially, else in single quotes.
pub(crate) fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+:@%=,".contains(&b));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// Decide how the window reaches the helper on the decoy: `engine` is the
/// engine a menu entry named with `--engine`, if any, `launcher` the socket
/// the launcher handed the window, if any, and `program` the window's own
/// program. A named engine is the menu entry's way in, which only a hidden
/// session has: on the decoy it is refused, and the window opens only on the
/// launcher's socket.
#[must_use]
pub fn decide(engine: Option<PathBuf>, launcher: Option<UnixStream>, program: &Path) -> Start {
    if let Some(engine) = engine {
        return refuse(Some(&engine));
    }
    let beside = install_root(program).map(|root| engine_of(&root));
    match launcher {
        Some(stream) => Start::Launcher {
            stream,
            engine: beside,
        },
        None => refuse(beside.as_deref()),
    }
}

/// Whether the window keeps a clipboard: only in a hidden session, by its own
/// reading at the start (`kexec_session`, as [`in_kexec_session`] reads it).
/// Beside the decoy's desktop, and wherever it cannot tell, it has none: a
/// copied or selected value would reach the desktop's clipboard manager,
/// which may keep it on the decoy's disk.
#[must_use]
pub const fn keeps_clipboard(kexec_session: bool) -> bool {
    kexec_session
}

/// Whether `/` is the root of a hidden session that `nails` entered,
/// by the window's own reading of `mountinfo` and of sysfs
/// ([`nails_api::kexec_session`]). Anything unreadable reads as no.
#[must_use]
pub fn kexec_session(mountinfo: Result<&[u8], &str>) -> bool {
    mountinfo.is_ok_and(|mountinfo| {
        nails_api::kexec_session::is_session(mountinfo, &|major, minor| {
            std::fs::read_to_string(nails_api::kexec_session::dm_name_path(major, minor)).ok()
        })
    })
}

/// How the window reaches the helper in a hidden session that
/// `nails` entered, whose root is the volume itself: from the menu
/// entry, through pkexec, for an absolute engine (pkexec's lines land on the
/// volume, as everything there does), or on the launcher's socket.
#[must_use]
pub fn decide_in_kexec_session(
    engine: Option<PathBuf>,
    launcher: Option<UnixStream>,
    program: &Path,
) -> Start {
    match engine {
        Some(engine) if engine.is_absolute() => Start::Pkexec { engine },
        Some(engine) => refuse(Some(&engine)),
        None => {
            let beside = install_root(program).map(|root| engine_of(&root));
            match launcher {
                Some(stream) => Start::Launcher {
                    stream,
                    engine: beside,
                },
                None => refuse(beside.as_deref()),
            }
        }
    }
}

fn refuse(engine: Option<&Path>) -> Start {
    Start::Refuse(format!(
        "The window opens from a terminal: {}",
        gui_line(engine)
    ))
}

/// Take standard input when it is a socket, which is how the launcher hands
/// the window its end of the pair, and put `/dev/null` in its place, so that
/// dropping the returned stream closes the window's every copy of its end.
/// `None`, and standard input untouched, when it is anything else.
#[must_use]
pub fn take_launcher_socket() -> Option<UnixStream> {
    let stdin = std::io::stdin();
    let owned = stdin.as_fd().try_clone_to_owned().ok()?;
    let file = File::from(owned);
    if !file.metadata().ok()?.file_type().is_socket() {
        return None;
    }
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .ok()?;
    rustix::stdio::dup2_stdin(&null).ok()?;
    Some(UnixStream::from(std::os::fd::OwnedFd::from(file)))
}

/// Start `engine helper --stdio` through `pkexec` (the one [`find_pkexec`]
/// found, or a stand-in of a test) on one end of a new pair, and return the
/// child and the window's end. The child runs pkexec when this returns.
///
/// # Errors
///
/// The error of making the pair or of starting pkexec (not found, say).
pub fn start_helper(pkexec: &Path, engine: &Path) -> std::io::Result<(Child, UnixStream)> {
    let (window, helper) = UnixStream::pair()?;
    let mut command = Command::new(pkexec);
    command
        .arg(engine)
        .args(["helper", "--stdio"])
        .stdin(Stdio::from(std::os::fd::OwnedFd::from(helper.try_clone()?)))
        .stdout(Stdio::from(std::os::fd::OwnedFd::from(helper)))
        .stderr(Stdio::null());
    let child = command.spawn();
    // The window keeps no copy of the helper's end, so it reads the end of
    // the pipe as soon as the helper (or pkexec) is gone.
    drop(command);
    Ok((child?, window))
}

/// How pkexec ended before the helper spoke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkexecEnd {
    /// The person closed the password dialog: a cancel.
    Dismissed,
    /// No password could be asked for (no authentication agent), or it was
    /// refused.
    NotAuthorized,
    /// pkexec or the helper ended in another way.
    Other(Option<i32>),
}

/// What pkexec's exit `status` means, when the pipe closed before the
/// helper's hello: 126 when the dialog was dismissed, 127 when no agent could
/// ask or the authorization failed (pkexec's own codes).
#[must_use]
pub fn pkexec_end(status: ExitStatus) -> PkexecEnd {
    match status.code() {
        Some(126) => PkexecEnd::Dismissed,
        Some(127) => PkexecEnd::NotAuthorized,
        code => PkexecEnd::Other(code),
    }
}

#[cfg(test)]
#[path = "launch_tests.rs"]
mod tests;
