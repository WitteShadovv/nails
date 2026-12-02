// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tests' side of the seam: a kernel that records each act in a log and
//! makes none, over a temporary directory that stands for the RAM disk.

use crate::exit::Kernel;
use nails_fence::conf::{Conf, Crypt, Disk, MATCH};
use nails_fence::dm::Secret;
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
    /// The acts that fail: those whose log line starts with one of these,
    /// each with its errno.
    failing: Mutex<Vec<(String, i32)>>,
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

    /// Make every act whose log line starts with `prefix` fail with EIO.
    pub(crate) fn fail(&self, prefix: &str) {
        self.fail_with(prefix, libc::EIO);
    }

    /// Make every act whose log line starts with `prefix` fail with `errno`.
    pub(crate) fn fail_with(&self, prefix: &str, errno: i32) {
        self.failing.lock().unwrap().push((prefix.to_string(), errno));
    }

    /// Record `line`; fail as [`Fake::fail`] asked.
    pub(crate) fn try_act(&self, line: String) -> io::Result<()> {
        let failing = self.failing.lock().unwrap();
        let errno = failing.iter().find(|(prefix, _)| line.starts_with(prefix)).map(|f| f.1);
        drop(failing);
        self.act(line);
        errno.map_or(Ok(()), |errno| Err(io::Error::from_raw_os_error(errno)))
    }

    /// Write `text` at `path` of the RAM disk, making its directories.
    pub(crate) fn put(&self, path: &str, text: impl AsRef<[u8]>) {
        let path = crate::at(self, path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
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

    fn load_module(&self, path: &Path) -> io::Result<()> {
        self.try_act(format!("module {}", self.rel(path)))
    }
}

/// Run `body`, which must halt: the log it left.
pub(crate) fn halts(fake: &Fake, body: impl FnOnce()) -> Vec<String> {
    let caught = std::panic::catch_unwind(AssertUnwindSafe(body));
    assert!(caught.is_err_and(|payload| payload.is::<Halted>()), "it did not halt");
    fake.log()
}

/// A capture of nails-fence's fixtures, such as
/// `nixos-6.12/proc-devices-providers`.
pub(crate) fn capture(name: &str) -> String {
    let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../nails-fence/tests/fixtures/");
    std::fs::read_to_string(format!("{fixtures}{name}")).unwrap()
}

/// The test key: the bytes 00 to 3f, in hex.
pub(crate) fn key() -> String {
    (0u8..64).map(|b| format!("{b:02x}")).collect()
}

/// The configuration the tests boot with: the hidden range is partition 2
/// of a 2 GiB disk, under one LUKS2 layer.
pub(crate) fn conf() -> Conf {
    let params = format!("aes-xts-plain64 {} 0 32768 1 sector_size:4096", key());
    let strings = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
    Conf {
        session: [0x5a; 16],
        disk: Disk { capacity: 4194304, partition: 2, start: 1050624, len: 2097152 },
        first: first(),
        crypt: vec![Crypt { start: 0, len: 2064384, params: Secret::new(params.into_bytes()) }],
        init: "/nix/var/nix/profiles/system/init".to_string(),
        modules: strings(&["/lib/modules/virtio_blk.ko", "/lib/modules/dm-mod.ko"]),
        providers: strings(&["/lib/modules/nvme-core.ko"]),
        noproviders: Vec::new(),
    }
}

/// The hidden range's first 4 KiB.
pub(crate) fn first() -> Vec<u8> {
    (0..MATCH).map(|i| (i % 251) as u8).collect()
}
