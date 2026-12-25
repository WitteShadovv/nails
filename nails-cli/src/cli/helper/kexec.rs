// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kexec entry for the window: `nails activate`, run by the helper from
//! its own file.
//!
//! The window gets no new way to root. The helper starts the program as a
//! child, as the operator would type it under `sudo`. It does that only when
//! the program and every directory above it belong to root and nobody else
//! can write them ([`judge`]). It opens the file without following a link and
//! executes that open file, so the file it judged is the file that runs. The
//! window names no program, and an entry starts only from the decoy: a helper
//! that pkexec started (a hidden session) refuses.
//!
//! The entry is one child process behind the plan's single-use token. The
//! plan streams every line the program prints ([`Event::KexecLine`]) until it
//! asks its question ([`QUESTION`]) and then keeps it waiting. Only the apply
//! answers `yes`. Anything else ends the plan: the next request, a hang-up,
//! or a token that names no plan. The program then reads the end of its
//! input as no answer and refuses with the volume still open
//! (`not-confirmed`), as it does on the terminal. Each refusal comes before
//! the question, since the program asks it only once every check before it
//! has passed. Whether the run passed is read from its exit code alone: no
//! text it prints can turn a failure into a pass.
//!
//! A hang-up of the window during the plan stops the program and everything
//! it started, as the operator's Ctrl+C would: its input closes, and its
//! process group gets SIGINT, then SIGTERM and SIGKILL if it has not ended.
//! It stops at its next step, or at the read it waits on, with the volume
//! open.
//!
//! The same runner serves the verbs that ask nothing (`activate --cancel`,
//! `status`, a hidden session's), with their input closed from the start, and
//! `init --clone`, with the password on its input. `init <source>` asks for
//! passwords the window cannot give, so the helper does not run it.
//! The apply gives no such stop: from the final load on, a cancel is a
//! power-off.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use nails_api::events::Event;
use nails_api::protocol::{KexecArgs, KexecPlanData, KexecRunData};
use nails_core::cancel::CancelToken;
use nails_core::reporter::EventSink;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::cli::trust::{Launch, Trusted};

/// The program's name, in messages.
pub(crate) const PROGRAM: &str = "nails";

/// The question `nails activate` asks before the close, exactly as it
/// prints it (`nails-kexec/src/activate.rs`; a test holds the two equal).
pub(crate) const QUESTION: &str = nails_kexec::activate::QUESTION;

/// How often the plan looks whether the window hung up.
const LOOK: Duration = Duration::from_millis(100);

/// Where the helper's own file lay when it was first asked for. `init` moves
/// a program that lies at the volume's `nails` into its place and leaves a
/// link there, so the first path still leads to the program afterwards, when
/// `/proc/self/exe` names a removed file.
static FIRST_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// The helper's own file, every link resolved.
fn own_file() -> Result<PathBuf, String> {
    let unread = |e: std::io::Error| format!("the engine's own file cannot be read: {e}");
    let first = match FIRST_PATH.get() {
        Some(first) => first,
        None => {
            let now = std::fs::canonicalize(nails_core::own_program::link()).map_err(unread)?;
            FIRST_PATH.get_or_init(|| now)
        }
    };
    std::fs::canonicalize(first).map_err(unread)
}

/// The helper's own program, opened and judged ([`crate::cli::trust`]): root
/// owns it and every directory above it.
pub(crate) fn own_program() -> Result<Trusted, String> {
    Trusted::open(&own_file()?, 0)
}

/// What `<root>/nails` is, read without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NailsEntry {
    /// Nothing is there.
    Absent,
    /// A link (as an earlier init left it).
    Link,
    /// Anything else: a file (the engine, say) or a folder.
    Other,
}

/// Why `init` may not run on the volume mounted at `root` while the window's
/// engine is `engine`: init makes `<root>/nails` a link to the program it
/// installs. It takes the engine's own file there for it (that is where the
/// programs are copied to), and refuses anything else, which is said here
/// before the whole build.
pub(crate) fn init_refusal(engine: &Path, root: &Path, nails: NailsEntry) -> Option<String> {
    let at = root.join("nails");
    if engine != at && nails == NailsEntry::Other {
        return Some(format!(
            "init makes {} a link to the program it installs, and something else is there: move \
             it aside first",
            at.display()
        ));
    }
    None
}

/// The mount that holds `path`: its highest directory on the same device,
/// as `device` reads each.
pub(crate) fn mount_root_with(
    path: &Path,
    device: &dyn Fn(&Path) -> Result<u64, String>,
) -> Result<PathBuf, String> {
    let dev = device(path)?;
    let mut root = path.to_path_buf();
    while let Some(parent) = root.parent() {
        if device(parent)? != dev {
            break;
        }
        root = parent.to_path_buf();
    }
    Ok(root)
}

/// The device of `path`, read without following a link or firing an
/// automount.
fn device_of(path: &Path) -> Result<u64, String> {
    use nix::fcntl::AT_FDCWD;
    use nix::sys::stat::fstatat;
    fstatat(AT_FDCWD, path, crate::cli::trust::LOOK)
        .map(|stat| stat.st_dev)
        .map_err(|e| format!("{} cannot be read: {e}", path.display()))
}

/// What is at `path`, read without following a link.
fn entry_of(path: &Path) -> Result<NailsEntry, String> {
    use nix::fcntl::AT_FDCWD;
    use nix::sys::stat::fstatat;
    match fstatat(AT_FDCWD, path, crate::cli::trust::LOOK) {
        Err(nix::errno::Errno::ENOENT) => Ok(NailsEntry::Absent),
        Err(e) => Err(format!("{} cannot be read: {e}", path.display())),
        Ok(stat) if stat.st_mode & libc_mode::S_IFMT == libc_mode::S_IFLNK => Ok(NailsEntry::Link),
        Ok(_) => Ok(NailsEntry::Other),
    }
}

/// The file-type bits of a mode.
mod libc_mode {
    pub(super) const S_IFMT: u32 = 0o170_000;
    pub(super) const S_IFLNK: u32 = 0o120_000;
}

/// Refuse an init that would meet something else at its link's name, as [`init_refusal`] says,
/// for the engine at `engine` and the readers given.
pub(crate) fn link_name_free_at(
    engine: &Path,
    device: &dyn Fn(&Path) -> Result<u64, String>,
    entry: &dyn Fn(&Path) -> Result<NailsEntry, String>,
) -> Result<(), String> {
    let root = mount_root_with(engine, device)?;
    let nails = entry(&root.join("nails"))?;
    init_refusal(engine, &root, nails).map_or(Ok(()), Err)
}

/// [`link_name_free_at`] for the running engine.
pub(crate) fn link_name_free() -> Result<(), String> {
    link_name_free_at(&own_file()?, &device_of, &entry_of)
}

/// The arguments of `status`.
pub(crate) fn status_args() -> Vec<String> {
    vec!["status".to_string()]
}

/// The arguments of `activate --cancel`.
pub(crate) fn cancel_args() -> Vec<String> {
    vec!["activate".to_string(), "--cancel".to_string()]
}

/// The arguments of `init --clone` for the folders `with`.
pub(crate) fn clone_args(with: &[String]) -> Vec<String> {
    let mut line = vec!["init".to_string(), "--clone".to_string()];
    for dir in with {
        line.extend(["--with".to_string(), dir.clone()]);
    }
    line
}

/// What the clone reads on its input when it asks for the password: the
/// password, then the same again, each on a line of its own.
pub(crate) fn clone_input(password: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(2 * (password.len() + 1));
    for _ in 0..2 {
        input.extend_from_slice(password);
        input.push(b'\n');
    }
    input
}

/// Bytes wiped when they go: a password, or the input that carries it.
pub(crate) struct Wiped(pub(crate) Vec<u8>);

impl Wiped {
    /// Overwrite the bytes with zeros.
    pub(crate) fn wipe(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&self.0);
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Run `launch` to its end with `input` written to its input first, which
/// then closes: a verb that asks nothing but reads `input`, so a question
/// is not its own. The copy of `input` is wiped once written.
pub(crate) fn run_with_input(
    launch: impl Into<Launch>,
    input: Wiped,
    events: &mut impl EventSink,
    cancel: Option<&CancelToken>,
) -> Result<Planned, String> {
    let mut run = Run::start(launch.into())?;
    if let Some(stdin) = run.stdin.as_mut() {
        drop(stdin.write_all(&input.0).and_then(|()| stdin.flush()));
    }
    drop(input);
    drop(run.stdin.take());
    let mut seen = Kept::default();
    if run.until_question(events, &mut seen, cancel) {
        return Ok(Planned::Asked(Box::new(Asked {
            run,
            lines: seen.into_lines(),
        })));
    }
    Ok(Planned::Ended(run.finish(events, seen)))
}

/// Run `launch` to its end with its input closed from the start: a verb that
/// asks nothing. One that asks all the same reads the end of its input and
/// refuses, instead of waiting for an answer nobody can give.
pub(crate) fn run_unasked(
    launch: impl Into<Launch>,
    events: &mut impl EventSink,
) -> Result<Planned, String> {
    run_with_input(launch, Wiped(Vec::new()), events, None)
}

/// The command that runs `program` with `args`, from `/`; it holds the
/// program's descriptor until it has started.
pub(crate) fn command(program: Trusted, args: &[String]) -> Launch {
    let mut launch = program.into_command();
    launch.command.args(args).current_dir("/");
    launch
}

/// The arguments of `activate` for `args`.
pub(crate) fn activate_args(args: &KexecArgs) -> Vec<String> {
    let mut line = vec!["activate".to_string()];
    if let Some(kernel) = &args.kernel {
        line.extend(["--kernel".to_string(), kernel.clone()]);
    }
    line
}

/// A started run: its process, its input, and its lines as they come.
pub(crate) struct Run {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
}

impl Run {
    /// Start `command` with its input a pipe of its own and both its outputs
    /// one pipe, read line by line on a thread.
    ///
    /// The file it runs from is closed again as soon as it runs: `activate`
    /// refuses while any program has a file of the volume open.
    pub(crate) fn start(mut launch: Launch) -> Result<Self, String> {
        let (reader, writer) =
            std::io::pipe().map_err(|e| format!("no pipe for {PROGRAM}: {e}"))?;
        let second = writer
            .try_clone()
            .map_err(|e| format!("no pipe for {PROGRAM}: {e}"))?;
        // A group of its own: a stop reaches the program and every child it
        // started (Nix's builds), as a terminal's Ctrl+C reaches its whole
        // foreground group.
        launch
            .command
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(writer))
            .stderr(Stdio::from(second));
        let mut child = launch
            .command
            .spawn()
            .map_err(|e| format!("{PROGRAM} could not be started: {e}"))?;
        // The command still holds the pipe's write ends: dropped here, so the
        // reader sees the end once the program's own ends close. `spawn`
        // returned after the exec, so the program needs its file no more.
        drop(launch);
        let stdin = child.stdin.take();
        let (send, lines) = channel();
        std::thread::Builder::new()
            .name("kexec-lines".to_string())
            .spawn(move || {
                for line in BufReader::new(reader).split(b'\n') {
                    let Ok(mut line) = line else { break };
                    line.truncate(MAX_LINE);
                    if send
                        .send(String::from_utf8_lossy(&line).into_owned())
                        .is_err()
                    {
                        break;
                    }
                }
            })
            .map_err(|e| format!("no thread to read {PROGRAM}: {e}"))?;
        Ok(Self {
            child,
            stdin,
            lines,
        })
    }

    /// Send `signal` to the program's whole group. A group already gone
    /// needs nothing.
    fn signal_group(&self, signal: Signal) {
        if let Ok(pid) = i32::try_from(self.child.id()) {
            match kill(Pid::from_raw(-pid), signal) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    /// Stop the program and everything it started, as Ctrl+C would: close
    /// its input (a read it waits on ends), SIGINT to its group, then, when
    /// the output has not ended after [`GRACE`], SIGTERM, and after another
    /// [`GRACE`] SIGKILL. Every line until the end goes to `events` and
    /// `seen`. The output ends only once every process of the group that
    /// held it is gone, so this returns with nothing of the run left.
    fn stop(&mut self, events: &mut impl EventSink, seen: &mut Kept) {
        drop(self.stdin.take());
        for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGKILL] {
            self.signal_group(signal);
            let deadline = std::time::Instant::now() + GRACE;
            while std::time::Instant::now() < deadline {
                match self.lines.recv_timeout(LOOK) {
                    Ok(line) => keep(events, seen, line),
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => {
                        tracing::info!(?signal, "{PROGRAM} stopped");
                        return;
                    }
                }
            }
        }
        tracing::warn!("{PROGRAM}'s output did not end after SIGKILL to its group");
    }

    /// Stream lines into `events` and `seen` until the question (`true`) or
    /// the end of the output (`false`). `cancel` tripped sends SIGINT once.
    fn until_question(
        &mut self,
        events: &mut impl EventSink,
        seen: &mut Kept,
        cancel: Option<&CancelToken>,
    ) -> bool {
        loop {
            if cancel.is_some_and(CancelToken::is_cancelled) {
                self.stop(events, seen);
                return false;
            }
            match self.lines.recv_timeout(LOOK) {
                Ok(line) => {
                    if line == QUESTION {
                        return true;
                    }
                    keep(events, seen, line);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    /// Close the input, stream what is left, and wait for the end.
    fn finish(&mut self, events: &mut impl EventSink, mut seen: Kept) -> KexecRunData {
        drop(self.stdin.take());
        while let Ok(line) = self.lines.recv() {
            keep(events, &mut seen, line);
        }
        // A wait that fails reads as no exit code: never as a pass.
        let code = self.child.wait().ok().and_then(|status| status.code());
        KexecRunData {
            lines: seen.into_lines(),
            code,
        }
    }

    /// Answer `yes`, then stream until the end. A write that fails leaves the
    /// program without an answer: it refuses, and its code says so.
    pub(crate) fn answer_yes(&mut self, events: &mut impl EventSink) -> KexecRunData {
        if let Some(stdin) = self.stdin.as_mut() {
            drop(stdin.write_all(b"yes\n").and_then(|()| stdin.flush()));
        }
        self.finish(events, Kept::default())
    }
}

/// The longest line kept, in bytes; the rest of a longer one is dropped.
const MAX_LINE: usize = 4096;

/// The first and the last lines a run keeps for its answer, each; every
/// line still streams.
const HEAD_LINES: usize = 5_000;
const TAIL_LINES: usize = 5_000;

/// The most lines from between the head and the tail that are kept because
/// they carry a refusal identifier.
const MIDDLE_REFUSALS: usize = 1_000;

/// The most bytes the head, the tail and the refusals between them may take
/// in the answer, 6 MiB together: the window ends its session at a frame
/// longer than 8 MiB.
const HEAD_BYTES: usize = 2 << 20;
const TAIL_BYTES: usize = 3 << 20;
const MIDDLE_BYTES: usize = 1 << 20;

/// The bytes `line` takes in the answer: as JSON, whose escapes make a
/// control character six bytes long, and the comma after it.
fn sent_bytes(line: &str) -> usize {
    serde_json::to_string(line).map_or(6 * line.len() + 3, |json| json.len() + 1)
}

/// Whether `line` ends like a refusal of `nails-kexec`, `<text> (<id>)`.
pub(crate) fn has_refusal_id(line: &str) -> bool {
    line.strip_suffix(')')
        .and_then(|rest| rest.rfind(" (").map(|open| &rest[open + 2..]))
        .is_some_and(|id| {
            !id.is_empty()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The lines a run keeps for its answer: the first [`HEAD_LINES`], the last
/// [`TAIL_LINES`], and from between them every line that carries a refusal
/// identifier, up to [`MIDDLE_REFUSALS`], each part no longer than its share
/// of bytes ([`HEAD_BYTES`]); a marker says how many were left
/// out. However much a build prints, the answer stays below the
/// window's frame limit, and its end, where a refusal stands, is kept.
#[derive(Debug, Default)]
pub(crate) struct Kept {
    head: Vec<String>,
    head_bytes: usize,
    /// A line did not fit the head any more: every later one goes to the tail.
    head_full: bool,
    tail: std::collections::VecDeque<String>,
    tail_bytes: usize,
    middle: Vec<String>,
    middle_bytes: usize,
    left_out: usize,
}

impl Kept {
    /// Keep `line`.
    pub(crate) fn push(&mut self, line: String) {
        let bytes = sent_bytes(&line);
        self.head_full |= self.head.len() >= HEAD_LINES || self.head_bytes + bytes > HEAD_BYTES;
        if !self.head_full {
            self.head_bytes += bytes;
            self.head.push(line);
            return;
        }
        self.tail_bytes += bytes;
        self.tail.push_back(line);
        while (self.tail.len() > TAIL_LINES || self.tail_bytes > TAIL_BYTES)
            && let Some(out) = self.tail.pop_front()
        {
            let bytes = sent_bytes(&out);
            self.tail_bytes -= bytes;
            if has_refusal_id(&out)
                && self.middle.len() < MIDDLE_REFUSALS
                && self.middle_bytes + bytes <= MIDDLE_BYTES
            {
                self.middle_bytes += bytes;
                self.middle.push(out);
            } else {
                self.left_out += 1;
            }
        }
    }

    /// The lines kept so far, the head first.
    pub(crate) fn lines(&self) -> Vec<String> {
        let mut lines = self.head.clone();
        if self.left_out > 0 {
            lines.push(format!("\u{2026} {} lines left out", self.left_out));
        }
        lines.extend(self.middle.iter().cloned());
        lines.extend(self.tail.iter().cloned());
        lines
    }

    /// [`Kept::lines`], taken.
    pub(crate) fn into_lines(self) -> Vec<String> {
        self.lines()
    }
}

/// Stream `line` and keep it ([`Kept`]).
fn keep(events: &mut impl EventSink, seen: &mut Kept, line: String) {
    events.emit(Event::KexecLine { text: line.clone() });
    seen.push(line);
}

/// A plan's end: the program waits on its question, or it ended before it.
pub(crate) enum Planned {
    /// At the question, with the lines before it.
    Asked(Box<Asked>),
    /// Ended (refused) before any question.
    Ended(KexecRunData),
}

/// A program waiting on its question.
pub(crate) struct Asked {
    run: Run,
    /// Its lines before the question.
    pub lines: Vec<String>,
}

impl Asked {
    /// The plan's data under `token`.
    pub(crate) fn data(&self, token: String) -> KexecPlanData {
        KexecPlanData {
            lines: self.lines.clone(),
            question: QUESTION.to_string(),
            token,
        }
    }

    /// The apply: answer `yes`.
    pub(crate) fn apply(mut self, events: &mut impl EventSink) -> KexecRunData {
        self.run.answer_yes(events)
    }
}

/// The plan: start `launch` and run it to its question.
pub(crate) fn plan(
    launch: impl Into<Launch>,
    events: &mut impl EventSink,
    cancel: Option<&CancelToken>,
) -> Result<Planned, String> {
    let mut run = Run::start(launch.into())?;
    let mut seen = Kept::default();
    if run.until_question(events, &mut seen, cancel) {
        return Ok(Planned::Asked(Box::new(Asked {
            run,
            lines: seen.into_lines(),
        })));
    }
    Ok(Planned::Ended(run.finish(events, seen)))
}

/// A plan withdrawn: the program reads the end of its input as no answer and
/// refuses with the volume still open; the helper waits for that.
impl Drop for Run {
    fn drop(&mut self) {
        drop(self.stdin.take());
        // Bounded: a program that reads its end and still runs past this
        // (it never does) is ended, still before any close.
        let deadline = std::time::Instant::now() + WITHDRAW_WAIT;
        loop {
            // The deadline holds however much the program still prints.
            if std::time::Instant::now() >= deadline {
                self.signal_group(Signal::SIGKILL);
                break;
            }
            match self.lines.recv_timeout(LOOK) {
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        drop(self.child.wait());
    }
}

/// How long a stopped program's group has after each signal.
#[cfg(not(test))]
const GRACE: Duration = Duration::from_secs(5);
/// The same, short in tests.
#[cfg(test)]
const GRACE: Duration = Duration::from_millis(500);

/// How long a withdrawn plan's program has to end after its input closed.
#[cfg(not(test))]
const WITHDRAW_WAIT: Duration = Duration::from_secs(30);
/// The same, short in tests.
#[cfg(test)]
const WITHDRAW_WAIT: Duration = Duration::from_secs(2);

#[cfg(test)]
#[path = "kexec_tests.rs"]
pub(crate) mod tests;
