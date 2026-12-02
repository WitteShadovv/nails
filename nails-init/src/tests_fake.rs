// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tests' side of the seam: a kernel that records each act in a log and
//! makes none, over a temporary directory that stands for the RAM disk.

use crate::exit::Kernel;
use nails_fence::conf::{Conf, Crypt, Disk, MATCH};
use nails_fence::dm::Secret;
use nails_fence::sysfs::DevNum;
use rustix::mount::MountFlags;
use std::collections::BTreeMap;
use std::io;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// What happens after a wait, given its number from 1.
type Then = fn(&Fake, usize);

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
    /// The nodes made: block or not, and the number.
    nodes: Mutex<BTreeMap<PathBuf, (bool, DevNum)>>,
    /// What the disks hold, by number and byte offset; zeros elsewhere.
    content: Mutex<BTreeMap<(DevNum, u64), Vec<u8>>>,
    /// The waits so far, and what happens after each.
    sleeps: Mutex<(usize, Option<Then>)>,
    /// Whether a halt prints the log and ends the process (in a panic hook,
    /// where nothing can unwind) instead of unwinding.
    exit_on_halt: bool,
}

impl Fake {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (log, failing) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        let (nodes, content) = (Mutex::default(), Mutex::default());
        let sleeps = Mutex::new((0, None));
        Self { dir, log, failing, nodes, content, sleeps, exit_on_halt: false }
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

    /// Let `bytes` stand at byte `offset` of the disk `dev`.
    pub(crate) fn hold(&self, dev: DevNum, offset: u64, bytes: Vec<u8>) {
        self.content.lock().unwrap().insert((dev, offset), bytes);
    }

    /// Run `then` with the number of each wait, from 1, after it.
    pub(crate) fn on_sleep(&self, then: Then) {
        self.sleeps.lock().unwrap().1 = Some(then);
    }

    /// The device a node made through the fake stands for.
    pub(crate) fn device(&self, node: &Path) -> (bool, DevNum) {
        self.nodes.lock().unwrap()[node]
    }

    /// Add a block device at `path` below `/sys/devices`: hardware when
    /// it has a `device` link, a partition when it has a number and start.
    pub(crate) fn block(
        &self,
        path: &str,
        dev: DevNum,
        size: u64,
        hardware: bool,
        part: Option<(u64, u64)>,
    ) {
        let sys = crate::at(self, "/sys");
        let dir = sys.join("devices").join(path);
        std::fs::create_dir_all(dir.join("queue")).unwrap();
        let attrs = [("dev", dev.to_string()), ("size", size.to_string()), ("ro", "0".into())];
        let stat = ("stat", "       1        0        8        0        0        0        0        0        0        0        0".to_string());
        for (name, value) in attrs.into_iter().chain([stat, ("queue/iostats", "0".into())]) {
            std::fs::write(dir.join(name), format!("{value}\n")).unwrap();
        }
        if hardware {
            std::fs::create_dir_all(dir.join("device")).unwrap();
        }
        if let Some((number, start)) = part {
            std::fs::write(dir.join("partition"), format!("{number}\n")).unwrap();
            std::fs::write(dir.join("start"), format!("{start}\n")).unwrap();
        }
        let name = Path::new(path).file_name().unwrap();
        for (links, link) in
            [("class/block", Path::new(name).to_path_buf()), ("dev/block", dev.to_string().into())]
        {
            std::fs::create_dir_all(sys.join(links)).unwrap();
            std::os::unix::fs::symlink(&dir, sys.join(links).join(link)).unwrap();
        }
    }

    /// The tests' disks: `vda` (253:0) with two partitions, the second
    /// holding the hidden range; `vdb` (253:16), a disk with none; an empty
    /// `sr0` (11:0); and `loop0` (7:0).
    pub(crate) fn disks(&self) {
        self.block("pci0/virtio1/block/vda", dev(253, 0), 4194304, true, None);
        self.block("pci0/virtio1/block/vda/vda1", dev(253, 1), 1048576, false, Some((1, 2048)));
        self.block("pci0/virtio1/block/vda/vda2", dev(253, 2), 3143680, false, Some((2, 1050624)));
        self.block("pci0/virtio2/block/vdb", dev(253, 16), 2097152, true, None);
        self.block("pci0/ata1/block/sr0", dev(11, 0), 0, true, None);
        self.block("virtual/block/loop0", dev(7, 0), 0, false, None);
        self.hold(dev(253, 0), 1050624 * 512, first());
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

    fn node(&self, dir: &Path, name: &str, block: bool, dev: DevNum) -> io::Result<PathBuf> {
        let kind = if block { 'b' } else { 'c' };
        self.try_act(format!("mknod {kind}{dev} {}", self.rel(&dir.join(name))))?;
        let path = dir.join(name);
        std::fs::File::create_new(&path)?;
        self.nodes.lock().unwrap().insert(path.clone(), (block, dev));
        Ok(path)
    }

    fn read_at(&self, node: &Path, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let (_, dev) = self.device(node);
        self.try_act(format!("read {dev} {offset}"))?;
        buf.fill(0);
        if let Some(bytes) = self.content.lock().unwrap().get(&(dev, offset)) {
            let len = bytes.len().min(buf.len());
            buf[..len].copy_from_slice(&bytes[..len]);
        }
        Ok(())
    }

    fn rescan(&self, node: &Path) -> io::Result<()> {
        let (_, dev) = self.device(node);
        self.try_act(format!("rescan {dev}"))
    }

    fn sleep(&self, time: Duration) {
        self.act(format!("sleep {}ms", time.as_millis()));
        let (count, then) = {
            let mut sleeps = self.sleeps.lock().unwrap();
            sleeps.0 += 1;
            *sleeps
        };
        if let Some(then) = then {
            then(self, count);
        }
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

pub(crate) fn dev(major: u32, minor: u32) -> DevNum {
    DevNum { major, minor }
}
