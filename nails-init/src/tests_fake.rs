// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tests' side of the seam: a kernel that records each act in a log and
//! makes none, over a temporary directory that stands for the RAM disk.

use crate::exit::Kernel;
use rustix::mount::MountFlags;
use std::io;
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::Mutex;

/// What a fake halt unwinds with: it never returns.
pub(crate) struct Halted;

/// A kernel that records.
pub(crate) struct Fake {
    /// The RAM disk.
    pub(crate) dir: tempfile::TempDir,
    log: Mutex<Vec<String>>,
    /// The acts that fail with EIO: those whose log line starts with one of
    /// these.
    failing: Mutex<Vec<String>>,
    /// Whether a halt prints the log and ends the process (in a panic hook,
    /// where nothing can unwind) instead of unwinding.
    exit_on_halt: bool,
}

impl Fake {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (log, failing) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        Self { dir, log, failing, exit_on_halt: false }
    }

    /// A fake whose halt prints the log to stdout and exits with status 0.
    pub(crate) fn exiting() -> Self {
        Self { exit_on_halt: true, ..Self::new() }
    }

    /// Every act so far.
    pub(crate) fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub(crate) fn act(&self, line: String) {
        self.log.lock().unwrap().push(line);
    }

    /// Make every act whose log line starts with `prefix` fail.
    pub(crate) fn fail(&self, prefix: &str) {
        self.failing.lock().unwrap().push(prefix.to_string());
    }

    /// Record `line`; fail as [`Fake::fail`] asked.
    pub(crate) fn try_act(&self, line: String) -> io::Result<()> {
        let fails = self.failing.lock().unwrap().iter().any(|prefix| line.starts_with(prefix));
        self.act(line);
        if fails { Err(io::Error::from_raw_os_error(libc::EIO)) } else { Ok(()) }
    }

    /// `path` from the RAM disk's root, as the log shows it.
    pub(crate) fn rel(&self, path: &Path) -> String {
        path.strip_prefix(self.root()).unwrap_or(path).display().to_string()
    }
}

impl Kernel for Fake {
    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn say(&self, line: &str) {
        self.act(format!("say {line}"));
    }

    fn halt(&self) -> ! {
        self.act("halt".to_string());
        if self.exit_on_halt {
            for line in self.log() {
                println!("{line}");
            }
            // The exit runs no destructor: remove the directory first.
            std::fs::remove_dir_all(self.dir.path()).unwrap();
            std::process::exit(0);
        }
        std::panic::resume_unwind(Box::new(Halted))
    }

    fn mount(
        &self,
        source: &str,
        target: &Path,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> io::Result<()> {
        let flags = flags.bits();
        self.try_act(format!("mount {fstype} {source} {} {flags:#x} {data}", self.rel(target)))
    }

    fn move_mount(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.try_act(format!("move {} {}", self.rel(from), self.rel(to)))
    }
}

/// Run `body`, which must halt: the log it left.
pub(crate) fn halts(fake: &Fake, body: impl FnOnce()) -> Vec<String> {
    let caught = std::panic::catch_unwind(AssertUnwindSafe(body));
    assert!(caught.is_err_and(|payload| payload.is::<Halted>()), "it did not halt");
    fake.log()
}
