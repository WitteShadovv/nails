// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kexec entry for the window: `nails-kexec activate`, run by the helper
//! from the file `nails-kexec` beside the engine.
//!
//! The window gets no new way to root. The helper starts the program as a
//! child, as the operator would type it under `sudo`. It does that only when
//! the program and every directory above it belong to root and nobody else
//! can write them ([`judge`]). It opens the file without following a link and
//! executes that open file, so the file it judged is the file that runs. The
//! window names no path, and an entry starts only from the decoy: a helper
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
//! A hang-up of the window during the plan sends the program SIGINT, as the
//! operator's Ctrl+C would, and closes its input; it stops at its next step,
//! or at the read it waits on, with the volume open.
//! The apply gives no such stop: from the final load on, a cancel is a
//! power-off.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use nails_api::events::Event;
use nails_api::protocol::{KexecArgs, KexecPlanData, KexecRunData};
use nails_core::cancel::CancelToken;
use nails_core::reporter::EventSink;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

use crate::cli::trust::{Launch, Trusted};

/// The program's file name, beside the engine.
pub(crate) const PROGRAM: &str = "nails-kexec";

/// The question `nails-kexec activate` asks before the close, exactly as it
/// prints it (`nails-kexec/src/activate.rs`; a test holds the two equal).
pub(crate) const QUESTION: &str =
    "This system shuts down now and the volume closes. Type yes to go on:";

/// How often the plan looks whether the window hung up.
const LOOK: Duration = Duration::from_millis(100);

/// The program beside the running engine, opened and judged
/// ([`crate::cli::trust`]): root owns it and every directory above it.
pub(crate) fn beside_engine() -> Result<Trusted, String> {
    let engine = std::fs::canonicalize("/proc/self/exe")
        .map_err(|e| format!("the engine's own file cannot be read: {e}"))?;
    let dir = engine
        .parent()
        .ok_or_else(|| "the engine lies in no directory".to_string())?;
    Trusted::open(&dir.join(PROGRAM), 0)
}

/// Whether `nails-kexec init` would replace the engine at `engine` on the
/// volume mounted at `root`: init makes `<root>/nails` a link to
/// `nails-kexec`.
pub(crate) fn init_replaces(engine: &Path, root: &Path) -> bool {
    engine == root.join("nails")
}

/// The mount that holds `path`: its highest directory on the same device.
fn mount_root(path: &Path) -> Result<PathBuf, String> {
    use nix::fcntl::AT_FDCWD;
    use nix::sys::stat::fstatat;
    let device = |p: &Path| {
        fstatat(AT_FDCWD, p, crate::cli::trust::LOOK)
            .map(|stat| stat.st_dev)
            .map_err(|e| format!("{} cannot be read: {e}", p.display()))
    };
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

/// Refuse an init that would replace the running engine, the window's own
/// helper, with a link to `nails-kexec`.
pub(crate) fn engine_survives_init() -> Result<(), String> {
    let engine = std::fs::canonicalize("/proc/self/exe")
        .map_err(|e| format!("the engine's own file cannot be read: {e}"))?;
    let root = mount_root(&engine)?;
    if init_replaces(&engine, &root) {
        return Err(format!(
            "init would replace {} with a link to {PROGRAM}: keep the window's engine in a \
             folder of its own on the volume, or run {PROGRAM} init from a terminal",
            engine.display()
        ));
    }
    Ok(())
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
    pub(crate) fn start(mut command: Command) -> Result<Self, String> {
        let (reader, writer) =
            std::io::pipe().map_err(|e| format!("no pipe for {PROGRAM}: {e}"))?;
        let second = writer
            .try_clone()
            .map_err(|e| format!("no pipe for {PROGRAM}: {e}"))?;
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::from(writer))
            .stderr(Stdio::from(second));
        let mut child = command
            .spawn()
            .map_err(|e| format!("{PROGRAM} could not be started: {e}"))?;
        // The command still holds the pipe's write ends: dropped here, so the
        // reader sees the end once the program's own ends close.
        drop(command);
        let stdin = child.stdin.take();
        let (send, lines) = channel();
        std::thread::Builder::new()
            .name("kexec-lines".to_string())
            .spawn(move || {
                for line in BufReader::new(reader).split(b'\n') {
                    let Ok(line) = line else { break };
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

    /// Ask the program to stop at its next step, as Ctrl+C would, and close
    /// its input: a program that waits on a read (a question it asked in
    /// other words than [`QUESTION`]) then reads its end, takes it as no
    /// answer, and refuses. A signal alone does not end that read.
    fn interrupt(&mut self) {
        drop(self.stdin.take());
        let pid = i32::try_from(self.child.id()).map(Pid::from_raw);
        if let Ok(pid) = pid {
            // A program already gone needs no stop.
            match kill(pid, Signal::SIGINT) {
                Ok(()) | Err(_) => {}
            }
        }
    }

    /// Stream lines into `events` and `seen` until the question (`true`) or
    /// the end of the output (`false`). `cancel` tripped sends SIGINT once.
    fn until_question(
        &mut self,
        events: &mut impl EventSink,
        seen: &mut Vec<String>,
        cancel: Option<&CancelToken>,
    ) -> bool {
        let mut interrupted = false;
        loop {
            if !interrupted && cancel.is_some_and(CancelToken::is_cancelled) {
                interrupted = true;
                self.interrupt();
            }
            match self.lines.recv_timeout(LOOK) {
                Ok(line) => {
                    if line == QUESTION {
                        return true;
                    }
                    events.emit(Event::KexecLine { text: line.clone() });
                    seen.push(line);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    /// Close the input, stream what is left, and wait for the end.
    fn finish(&mut self, events: &mut impl EventSink, mut seen: Vec<String>) -> KexecRunData {
        drop(self.stdin.take());
        while let Ok(line) = self.lines.recv() {
            events.emit(Event::KexecLine { text: line.clone() });
            seen.push(line);
        }
        // A wait that fails reads as no exit code: never as a pass.
        let code = self.child.wait().ok().and_then(|status| status.code());
        KexecRunData { lines: seen, code }
    }

    /// Answer `yes`, then stream until the end. A write that fails leaves the
    /// program without an answer: it refuses, and its code says so.
    pub(crate) fn answer_yes(&mut self, events: &mut impl EventSink) -> KexecRunData {
        if let Some(stdin) = self.stdin.as_mut() {
            drop(stdin.write_all(b"yes\n").and_then(|()| stdin.flush()));
        }
        self.finish(events, Vec::new())
    }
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

/// The plan: start `command` and run it to its question.
pub(crate) fn plan(
    command: Command,
    events: &mut impl EventSink,
    cancel: Option<&CancelToken>,
) -> Result<Planned, String> {
    let mut run = Run::start(command)?;
    let mut seen = Vec::new();
    if run.until_question(events, &mut seen, cancel) {
        return Ok(Planned::Asked(Box::new(Asked { run, lines: seen })));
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
                drop(self.child.kill());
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

/// How long a withdrawn plan's program has to end after its input closed.
#[cfg(not(test))]
const WITHDRAW_WAIT: Duration = Duration::from_secs(30);
/// The same, short in tests.
#[cfg(test)]
const WITHDRAW_WAIT: Duration = Duration::from_secs(2);

#[cfg(test)]
#[path = "kexec_tests.rs"]
pub(crate) mod tests;
