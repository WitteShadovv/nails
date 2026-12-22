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
//! - **In a hidden session, from its menu entry.** The entry that activation
//!   writes into the hidden root starts the window as the operator with
//!   `--engine <root>/nails`, and the window asks pkexec to start the helper,
//!   `pkexec <root>/nails helper --stdio`, on a pair of its own. pkexec's
//!   lines land on the hidden volume there, and only there: the window does
//!   this only when `/` is the overlay of a hidden session whose upper lies
//!   on the volume of that engine. It starts pkexec by its set-user-ID path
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

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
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
fn shell_word(word: &str) -> String {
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

/// Decide how the window reaches the helper: `engine` is the engine a menu
/// entry named with `--engine`, if any, `launcher` the socket the launcher
/// handed the window, if any, `program` the window's own program and
/// `mountinfo` this process's mount table, byte for byte, or why it could not
/// be read.
///
/// A named engine is the menu entry's way in, which never reads its standard
/// input as the launcher's socket; the launcher names none. Without the mount
/// table a named engine is refused, and the refusal says that the table could
/// not be read.
#[must_use]
pub fn decide(
    engine: Option<PathBuf>,
    launcher: Option<UnixStream>,
    program: &Path,
    mountinfo: Result<&[u8], String>,
) -> Start {
    if let Some(engine) = engine {
        let mountinfo = match mountinfo {
            Ok(mountinfo) => mountinfo,
            Err(why) => {
                return Start::Refuse(format!(
                    "The window could not read the mount table ({why}), so it cannot tell that \
                     it runs in a hidden session. It opens from a terminal: {}",
                    gui_line(Some(&engine))
                ));
            }
        };
        let hidden = engine.is_absolute()
            && engine
                .parent()
                .is_some_and(|root| root_is_hidden_overlay(mountinfo, root));
        if hidden {
            return Start::Pkexec { engine };
        }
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

/// Whether the window takes itself for a hidden session from the start, by
/// its own reading of `mountinfo` for the hidden volume of `engine`: where `/`
/// is the overlay of a hidden session, and where the mount table could not be
/// read, which leaves that untold. There it shows its Emergency control, and
/// of its tools it offers at most a hidden session's (Verify, Rehearsal and
/// Settings), never Discard Hidden Changes, Set Up Hidden Volume or
/// Activation Options: the stricter end, as in a hidden session the control
/// is the way out, and on the decoy it ends nothing that the person does not
/// ask it to.
#[must_use]
pub fn emergency_from_start(engine: Option<&Path>, mountinfo: Result<&[u8], &str>) -> bool {
    match (engine, mountinfo) {
        (Some(engine), Ok(mountinfo)) => engine
            .parent()
            .is_some_and(|root| root_is_hidden_overlay(mountinfo, root)),
        (_, Err(_)) => true,
        (None, Ok(_)) => false,
    }
}

/// Whether `/` is the root of a hidden session that `nails-kexec` entered,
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
/// `nails-kexec` entered, whose root is the volume itself: from the menu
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

/// Whether `/` is the overlay of a hidden session whose upper lies under
/// `root`, read from `mountinfo` (`/proc/self/mountinfo`, byte for byte: a
/// path in it may hold any byte, valid UTF-8 or not). The last mount on `/`
/// is the one in view. Anything unexpected reads as no. The upper's path
/// carries two escapes, as the engine reads it: the kernel's octal ones,
/// and below them the backslashes the overlay's option syntax puts before a
/// `,`, `:` or `\` of a layer's path.
#[must_use]
pub fn root_is_hidden_overlay(mountinfo: &(impl AsRef<[u8]> + ?Sized), root: &Path) -> bool {
    let Some(entry) = mountinfo
        .as_ref()
        .split(|&b| b == b'\n')
        .filter_map(MountLine::parse)
        .rfind(|entry| entry.mount_point == b"/")
    else {
        return false;
    };
    if entry.fstype != b"overlay" {
        return false;
    }
    entry
        .super_options
        .split(|&b| b == b',')
        .filter_map(|option| option.strip_prefix(b"upperdir="))
        .map(|upper| unescape_overlay(&unescape_octal(upper)))
        .any(|upper| {
            upper.starts_with(b"/") && Path::new(OsStr::from_bytes(&upper)).starts_with(root)
        })
}

/// The fields of one mountinfo line the window reads.
struct MountLine<'a> {
    mount_point: Vec<u8>,
    fstype: &'a [u8],
    super_options: &'a [u8],
}

impl<'a> MountLine<'a> {
    /// `id parent dev root mount-point options [optional...] - fstype source
    /// super-options`, or `None` for a line of another shape.
    fn parse(line: &'a [u8]) -> Option<Self> {
        let fields: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        let separator = fields.iter().position(|&field| field == b"-")?;
        if separator < 6 || fields.len() < separator + 4 {
            return None;
        }
        Some(Self {
            mount_point: unescape_octal(fields[4]),
            fstype: fields[separator + 1],
            super_options: fields[separator + 3],
        })
    }
}

/// Undo the kernel's `\ooo` octal escapes of a mountinfo field, giving the
/// bytes they stand for.
fn unescape_octal(field: &[u8]) -> Vec<u8> {
    let bytes = field;
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|digits| bytes[i] == b'\\' && digits.iter().all(|d| (b'0'..=b'7').contains(d)))
            .map(|d| {
                u32::from(d[0] - b'0') * 64 + u32::from(d[1] - b'0') * 8 + u32::from(d[2] - b'0')
            })
            .and_then(|value| u8::try_from(value).ok());
        match octal {
            Some(byte) => {
                out.push(byte);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    out
}

/// Undo the overlay option syntax's escapes: a backslash takes the next byte
/// as it is.
fn unescape_overlay(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.iter();
    while let Some(&byte) = bytes.next() {
        if byte == b'\\' {
            out.push(bytes.next().copied().unwrap_or(b'\\'));
        } else {
            out.push(byte);
        }
    }
    out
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
