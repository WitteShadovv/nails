// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The tests' side of the seam: a kernel that records each act in a log and
//! makes none, over a temporary directory that stands for the RAM disk.

use crate::exit::{Kernel, SYNC_WAIT};
use nails_fence::conf::{Conf, Crypt, Disk, MATCH};
use nails_fence::dm::{self, Secret};
use nails_fence::limit::{self, Job, LIMIT, Limited};
use nails_fence::program::{DEV_BLOCK, DEV_CHAR, Policy, Verdict};
use nails_fence::rtc::RtcTime;
use nails_fence::sys::{DM_HEADER, DmBuf};
use nails_fence::sysfs::DevNum;
use rustix::mount::MountFlags;
use std::collections::BTreeMap;
use std::io;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, mpsc};
use std::time::Duration;

/// What happens after a wait, given its number from 1.
type Then = fn(&Fake, usize);

/// What a fake halt unwinds with: it never returns.
pub(crate) struct Halted;

/// One act that fails, by its place among those that can.
#[derive(Default)]
struct Fault {
    /// Its place, from 0, and its errno.
    at: Option<(usize, i32)>,
    /// How many acts that can fail were tried.
    tried: usize,
    /// The act it struck.
    struck: Option<String>,
}

/// A file by its path from the RAM disk's root, and the text that takes the
/// place of its own, or none for a file that goes.
type Spoiled = (PathBuf, Option<&'static str>);

/// A kernel that records.
pub(crate) struct Fake {
    /// The RAM disk.
    pub(crate) dir: tempfile::TempDir,
    log: Mutex<Vec<String>>,
    /// The acts that fail: those whose log line starts with one of these,
    /// each with its errno.
    failing: Mutex<Vec<(String, i32)>>,
    /// The one fault by its place.
    fault: Mutex<Fault>,
    /// A file that is spoiled as soon as it is there.
    spoiled: Mutex<Option<Spoiled>>,
    /// The nodes made: block or not, and the number.
    nodes: Mutex<BTreeMap<PathBuf, (bool, DevNum)>>,
    /// What the disks hold, by number and byte offset; zeros elsewhere.
    content: Mutex<BTreeMap<(DevNum, u64), Vec<u8>>>,
    /// The waits so far, and what happens after each.
    sleeps: Mutex<(usize, Option<Then>)>,
    /// The device-mapper devices made, by name, in order.
    mapped: Mutex<Vec<(String, DevNum)>>,
    /// The policy of the program attached, and the devices the fake's
    /// program lets through all the same: a broken fence.
    policy: Mutex<(Option<Policy>, Vec<DevNum>)>,
    /// What a kexec probe fails with.
    pub(crate) kexec: Mutex<i32>,
    /// The devices the process holds open.
    pub(crate) fds: Mutex<Vec<(bool, DevNum)>>,
    /// What the hardware clock reads, or the errno its read fails with.
    pub(crate) clock: Mutex<Result<RtcTime, i32>>,
    /// Whether a halt prints the log and ends the process (in a panic hook,
    /// where nothing can unwind) instead of unwinding.
    exit_on_halt: bool,
    /// Whether a sync never returns, as on a dead mount.
    stuck_sync: bool,
    /// Whether a power-off never returns, as with a hung driver.
    hung: bool,
    /// What the restart of the last resort sends.
    restarted: (mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>),
}

impl Fake {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        // A kernel's PCI functions, none to begin with.
        std::fs::create_dir_all(dir.path().join("sys/bus/pci/devices")).unwrap();
        let (log, failing) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        let (nodes, content) = (Mutex::default(), Mutex::default());
        let sleeps = Mutex::new((0, None));
        let (mapped, policy, kexec) = (Mutex::default(), Mutex::default(), Mutex::new(libc::EPERM));
        let fds = Mutex::new(vec![(false, dev(5, 1)); 3]);
        let clock = Mutex::new(Ok(reading(2026, 1, 1, 0, 0, 30)));
        let (restarted, restarts) = mpsc::channel();
        Self {
            dir,
            log,
            failing,
            fault: Mutex::default(),
            spoiled: Mutex::default(),
            nodes,
            content,
            sleeps,
            mapped,
            policy,
            kexec,
            fds,
            clock,
            exit_on_halt: false,
            stuck_sync: false,
            hung: false,
            restarted: (restarted, Mutex::new(restarts)),
        }
    }

    /// A fake whose sync never returns.
    pub(crate) fn stuck() -> Self {
        Self { stuck_sync: true, ..Self::new() }
    }

    /// A fake whose power-off hangs.
    pub(crate) fn hung() -> Self {
        Self { hung: true, ..Self::new() }
    }

    /// A fake whose halt prints the log to stdout and exits with status 0,
    /// and whose sync never returns when `stuck`.
    pub(crate) fn exiting(stuck: bool) -> Self {
        Self { exit_on_halt: true, stuck_sync: stuck, ..Self::new() }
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

    /// Make the act at place `nth` of those that can fail, from 0, fail
    /// with `errno`, and no other.
    pub(crate) fn fail_nth(&self, nth: usize, errno: i32) {
        self.fault.lock().unwrap().at = Some((nth, errno));
    }

    /// Let the file `name` hold `text`, or be missing, from now on or as soon
    /// as the kernel makes it.
    pub(crate) fn spoil(&self, name: &Path, text: Option<&'static str>) {
        *self.spoiled.lock().unwrap() = Some((name.to_path_buf(), text));
        self.spoil_what_is_there();
    }

    fn spoil_what_is_there(&self) {
        let mut spoiled = self.spoiled.lock().unwrap();
        let Some((name, text)) = spoiled.as_ref() else { return };
        let path = self.dir.path().join(name);
        if path.exists() {
            match text {
                None => std::fs::remove_file(path).unwrap(),
                Some(text) => std::fs::write(path, text).unwrap(),
            }
            *spoiled = None;
        }
    }

    /// The policy of the attached program.
    pub(crate) fn policy(&self) -> Option<Policy> {
        self.policy.lock().unwrap().0.clone()
    }

    /// The act [`Fake::fail_nth`] made fail.
    pub(crate) fn failed(&self) -> Option<String> {
        self.fault.lock().unwrap().struck.clone()
    }

    /// How many acts that can fail were tried so far.
    pub(crate) fn tried(&self) -> usize {
        self.fault.lock().unwrap().tried
    }

    /// Record `line`; fail as [`Fake::fail`] or [`Fake::fail_nth`] asked.
    pub(crate) fn try_act(&self, line: String) -> io::Result<()> {
        let failing = self.failing.lock().unwrap();
        let errno = failing.iter().find(|(prefix, _)| line.starts_with(prefix)).map(|f| f.1);
        drop(failing);
        let mut fault = self.fault.lock().unwrap();
        let here = fault.at.filter(|(place, _)| *place == fault.tried).map(|(_, errno)| errno);
        fault.tried += 1;
        if here.is_some() {
            fault.struck = Some(line.clone());
        }
        drop(fault);
        let errno = here.or(errno);
        self.act(line);
        // Errno 0 stands for an error with no OS code: a file that does not
        // open, as the kernel's side reports it.
        errno.map_or(Ok(()), |errno| match errno {
            0 => Err(io::Error::from(io::ErrorKind::NotFound)),
            errno => Err(io::Error::from_raw_os_error(errno)),
        })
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

    /// A RAM disk as the kernel starts nails-init in it, with what its
    /// specials will show: the tests' configuration, the hidden command
    /// line, the tests' disks, `/proc/devices` with every provider, kexec
    /// disabled, no EFI variable store, no pstore and one PCI function,
    /// which the IOMMU translates.
    pub(crate) fn booted() -> Self {
        let fake = Self::new();
        fake.put("/nails.conf", nails_fence::conf::write(&conf()).unwrap().expose());
        let line = format!("{},nvme,vmd console=ttyS0\n", nails_fence::cmdline::HIDDEN);
        fake.put("/proc/cmdline", line);
        fake.disks();
        fake.put("/proc/devices", registered());
        fake.put("/proc/sys/kernel/kexec_load_disabled", "1\n");
        fake.put("/proc/sys/kernel/osrelease", "6.12.41\n");
        fake.function("0000:00:02.0", "0x030000", Some("DMA"));
        fake.fail_with("mount efivarfs", libc::ENODEV);
        fake
    }

    /// Add the PCI function `address` of class `class`, in an IOMMU group
    /// of type `kind` or in none.
    pub(crate) fn function(&self, address: &str, class: &str, kind: Option<&str>) {
        let dir = format!("/sys/bus/pci/devices/{address}");
        self.put(&format!("{dir}/class"), format!("{class}\n"));
        self.put(&format!("{dir}/vendor"), "0x8086\n");
        if let Some(kind) = kind {
            self.put(&format!("{dir}/iommu_group/type"), format!("{kind}\n"));
        }
    }

    /// Stage a hidden root whose nails-init, and the hook linked to it, are
    /// the RAM disk's `/init`: an ext4 mount shows it.
    pub(crate) fn hidden_root(&self) {
        let binary = b"\x7fELF nails-init";
        self.put("/init", binary);
        self.put(&format!("/.hidden{}", crate::hook::NAILS_INIT), binary);
        let hook = crate::at(self, "/.hidden/etc/systemd/system-shutdown/nails-poweroff");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(crate::hook::NAILS_INIT, hook).unwrap();
        std::fs::create_dir_all(crate::at(self, "/.hidden/usr/lib/udev/rules.d")).unwrap();
    }

    /// The RAM disk once the specials are mounted.
    pub(crate) fn world() -> Self {
        let fake = Self::booted();
        std::fs::create_dir_all(crate::at(&fake, crate::mounts::NAILS)).unwrap();
        fake
    }

    /// Let the fake's program pass `dev` whatever its policy says.
    pub(crate) fn leak(&self, dev: DevNum) {
        self.policy.lock().unwrap().1.push(dev);
    }

    /// Whether the attached program, if any, denies `dev`.
    pub(crate) fn denies(&self, block: bool, dev: DevNum) -> bool {
        let policy = self.policy.lock().unwrap();
        let kind = if block { DEV_BLOCK } else { DEV_CHAR };
        let deny = |p: &Policy| p.verdict(kind, dev.major, dev.minor) == Verdict::Deny;
        policy.0.as_ref().is_some_and(deny) && !policy.1.contains(&dev)
    }

    /// The targets of a table load: start, length, type and parameters.
    fn targets(buf: &DmBuf) -> Vec<String> {
        let mut targets = Vec::new();
        let mut at = buf.header.data_start as usize - DM_HEADER;
        for _ in 0..buf.header.target_count {
            let word = |from: usize| {
                u64::from_ne_bytes(buf.data[at + from..at + from + 8].try_into().unwrap())
            };
            let next = u32::from_ne_bytes(buf.data[at + 20..at + 24].try_into().unwrap()) as usize;
            let text = |from: usize| {
                let rest = &buf.data[at + from..];
                String::from_utf8(rest[..rest.iter().position(|b| *b == 0).unwrap()].to_vec())
                    .unwrap()
            };
            targets.push(format!("{} {} {} {}", word(0), word(8), text(24), text(40)));
            at += next;
        }
        targets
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

    fn sync(&self) -> Job {
        self.act("sync".to_string());
        if self.stuck_sync {
            Box::new(|| {
                loop {
                    std::thread::park();
                }
            })
        } else {
            Box::new(|| {})
        }
    }

    fn limit(&self) -> Limited {
        let limit = if self.hung { SYNC_WAIT } else { LIMIT };
        let restarted = self.restarted.0.clone();
        limit::after(limit, Box::new(move || restarted.send(()).unwrap()))
    }

    fn halt(&self) -> ! {
        self.act("halt".to_string());
        if self.hung {
            // Only the restart ends a power-off that hangs.
            let restarts = self.restarted.1.lock().unwrap();
            restarts.recv_timeout(Duration::from_secs(20)).expect("no restart");
            self.act("restart".to_string());
        }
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
        let (flags, source) = (flags.bits(), self.rel(Path::new(source)));
        self.try_act(format!("mount {fstype} {source} {} {flags:#x} {data}", self.rel(target)))?;
        // A filesystem on a disk shows the hidden root staged for it.
        let staged = crate::at(self, "/.hidden");
        if fstype == "ext4" && staged.exists() {
            std::fs::rename(staged, target)?;
        }
        Ok(())
    }

    fn move_mount(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.try_act(format!("move {} {}", self.rel(from), self.rel(to)))
    }

    fn load_module(&self, path: &Path, params: &str) -> io::Result<()> {
        let params = if params.is_empty() { String::new() } else { format!(" {params}") };
        self.try_act(format!("module {}{params}", self.rel(path)))
    }

    fn node(&self, dir: &Path, name: &str, block: bool, dev: DevNum) -> io::Result<PathBuf> {
        let kind = if block { 'b' } else { 'c' };
        self.try_act(format!("mknod {kind}{dev} {}", self.rel(&dir.join(name))))?;
        if self.denies(block, dev) {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }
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

    fn dm(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        let name = &buf.header.name;
        let name =
            String::from_utf8(name[..name.iter().position(|b| *b == 0).unwrap()].to_vec()).unwrap();
        let secure = if buf.header.flags & dm::SECURE_DATA_FLAG != 0 { " secure" } else { "" };
        match nr {
            dm::DEV_CREATE => {
                self.try_act(format!("dm create {name}"))?;
                let mut mapped = self.mapped.lock().unwrap();
                let dev = dev(254, mapped.len() as u32);
                mapped.push((name, dev));
                let path = format!("virtual/block/dm-{}", dev.minor);
                self.block(&path, dev, 0, false, None);
                self.spoil_what_is_there();
                buf.header.dev = dev.encode()?;
                Ok(())
            }
            dm::TABLE_LOAD => {
                let targets = Self::targets(buf).join(", ");
                self.try_act(format!("dm load {name}{secure} {targets}"))
            }
            dm::DEV_SUSPEND => self.try_act(format!("dm resume {name}")),
            other => self.try_act(format!("dm {other} {name}")),
        }
    }

    fn set_ro(&self, node: &Path) -> io::Result<()> {
        let (_, dev) = self.device(node);
        self.try_act(format!("ro {dev}"))?;
        let ro = crate::at(self, "/sys/dev/block").join(dev.to_string()).join("ro");
        std::fs::write(ro, "1\n")
    }

    fn open(&self, node: &Path) -> io::Result<()> {
        let (block, dev) = self.device(node);
        self.try_act(format!("open {}{dev}", if block { 'b' } else { 'c' }))?;
        if self.denies(block, dev) {
            Err(io::Error::from_raw_os_error(libc::EPERM))
        } else {
            Ok(())
        }
    }

    fn attach(&self, policy: &Policy, cgroup: &Path) -> io::Result<()> {
        self.try_act(format!("attach {}", self.rel(cgroup)))?;
        self.policy.lock().unwrap().0 = Some(policy.clone());
        Ok(())
    }

    fn kexec(&self) -> io::Result<()> {
        self.try_act("kexec".to_string())?;
        Err(io::Error::from_raw_os_error(*self.kexec.lock().unwrap()))
    }

    fn rtc(&self) -> io::Result<RtcTime> {
        self.try_act("rtc".to_string())?;
        (*self.clock.lock().unwrap()).map_err(io::Error::from_raw_os_error)
    }

    fn device_fds(&self) -> io::Result<Vec<(bool, DevNum)>> {
        self.try_act("fds".to_string())?;
        Ok(self.fds.lock().unwrap().clone())
    }

    fn switch_root(&self, new_root: &Path, init: &str) {
        self.act(format!("switch_root {} {init}", self.rel(new_root)));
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

/// A kernel's `/proc/devices` once every provider of a denied name loaded:
/// the capture was made without FireWire's, whose line this adds.
pub(crate) fn registered() -> String {
    let devices = capture("nixos-6.12/proc-devices-providers");
    devices.replacen("Character devices:\n", "Character devices:\n230 firewire\n", 1)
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

/// The hardware clock's reading the tests' configuration was formed at:
/// 2026-01-01 00:00:00. The fake's clock reads 30 seconds later.
pub(crate) const FORMED: u64 = 1_767_225_600;

/// The clock's broken-down time of `year-month-day hour:minute:second`.
pub(crate) fn reading(year: i32, month: i32, day: i32, hour: i32, min: i32, sec: i32) -> RtcTime {
    [sec, min, hour, day, month - 1, year - 1900, 0, 0, 0]
}

/// The configuration the tests boot with: the hidden range is partition 2
/// of a 2 GiB disk, under one LUKS2 layer, its image formed at [`FORMED`].
pub(crate) fn conf() -> Conf {
    let params = format!("aes-xts-plain64 {} 0 32768 1 sector_size:4096", key());
    let strings = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
    Conf {
        session: [0x5a; 16],
        rtc: FORMED,
        disk: Disk { capacity: 4194304, partition: 2, start: 1050624, len: 2097152 },
        first: first(),
        crypt: vec![Crypt { start: 0, len: 2064384, params: Secret::new(params.into_bytes()) }],
        init: "/nix/var/nix/profiles/system/init".to_string(),
        hook: "/etc/systemd/system-shutdown/nails-poweroff".to_string(),
        rtc_modules: strings(&["/lib/modules/rtc-cmos.ko"]),
        modules: strings(&["/lib/modules/virtio_blk.ko", "/lib/modules/dm-mod.ko"]),
        providers: strings(&["/lib/modules/nvme-core.ko"]),
        noproviders: Vec::new(),
        nobind: Vec::new(),
    }
}

/// The hidden range's first 4 KiB.
pub(crate) fn first() -> Vec<u8> {
    (0..MATCH).map(|i| (i % 251) as u8).collect()
}

pub(crate) fn dev(major: u32, minor: u32) -> DevNum {
    DevNum { major, minor }
}
