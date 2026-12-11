// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel facts the kexec preview's fence rests on, as tests on the
//! running kernel. Each states a fact beside a control: a run in which the
//! same act succeeds where it can, or a check of the state before the act
//! where the fact is that an act gets through, so that a kernel that changes
//! cannot turn a fact into a test that passes for nothing. They go through
//! nails-fence's own device-mapper, block, bpf and kexec calls.
//!
//! The facts need root and change the machine: loop, device-mapper,
//! scsi_debug and zram devices, a child cgroup with a device program, a
//! swap area that is switched off again, pstore's crash-log size, which is
//! set back, and `kexec_load_disabled`, which stays set until the next boot. They are therefore `#[ignore]`d, and each
//! refuses to run unless `NAILS_ROOT_KERNEL_TESTS=1` and the user is root.
//! Run them only on a machine that is thrown away afterwards, as CI's
//! `fence-kernel` job does on its runner:
//!
//! ```sh
//! cargo test -p nails-fence --test kernel_facts --no-run
//! sudo env NAILS_ROOT_KERNEL_TESTS=1 unshare --mount --propagation private \
//!     <test-bin> --ignored --test-threads=1
//! ```
//!
//! A fact moves the test process into a child cgroup with a device program
//! attached, acts, and moves it back; one test at a time, therefore. Two
//! facts stay cited, since no runner can test them: a kexec clears Bus
//! Master on every PCI function (`drivers/pci/pci-driver.c`), and
//! `nohibernate` implies `noresume` (`kernel/power/hibernate.c`).

use nails_fence::dm::{self, DmTarget, Secret};
use nails_fence::program::{self, Policy, Rule, Verdict};
use nails_fence::sys;
use nails_fence::sysfs::DevNum;
use rustix::fs::{Mode, OFlags};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The device-mapper control node.
const CONTROL: DevNum = DevNum { major: 10, minor: 236 };

/// Refuse to run but as root, asked to by `NAILS_ROOT_KERNEL_TESTS=1`.
fn root() {
    let asked = std::env::var("NAILS_ROOT_KERNEL_TESTS");
    assert_eq!(
        asked.as_deref(),
        Ok("1"),
        "set NAILS_ROOT_KERNEL_TESTS=1 on a machine to throw away"
    );
    assert!(rustix::process::geteuid().is_root(), "the kernel facts need root");
}

/// Run `program` with `args`: whether it succeeded, and its output.
fn run(program: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(program).args(args).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success(), text + &String::from_utf8_lossy(&out.stderr))
}

/// Run `program`, which must succeed: its standard output.
fn ok(program: &str, args: &[&str]) -> String {
    let out = Command::new(program).args(args).output().unwrap();
    assert!(out.status.success(), "{program} {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn errno<T>(result: io::Result<T>) -> Option<i32> {
    result.err().and_then(|error| error.raw_os_error())
}

fn open(path: &Path, flags: OFlags) -> io::Result<OwnedFd> {
    Ok(rustix::fs::open(path, flags | OFlags::CLOEXEC, Mode::empty())?)
}

fn dev_of(node: &Path) -> DevNum {
    DevNum::from_raw(rustix::fs::stat(node).unwrap().st_rdev)
}

/// Wait up to 10 s for `path`.
fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(Instant::now() < deadline, "{} never came", path.display());
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A loop device over a file of 16 MiB in a temporary directory, with an
/// MBR of one 8 MiB partition when `partitioned`.
struct Loop {
    node: PathBuf,
    dev: DevNum,
    file: PathBuf,
    _dir: TempDir,
}

impl Loop {
    fn new(partitioned: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("disk");
        File::create(&file).unwrap().set_len(16 << 20).unwrap();
        if partitioned {
            partition(&file, "label: dos\nstart=2048, size=16384\n");
        }
        let mut args = vec!["--find", "--show"];
        args.extend(partitioned.then_some("--partscan"));
        args.push(file.to_str().unwrap());
        let node = PathBuf::from(ok("losetup", &args));
        let dev = dev_of(&node);
        Self { node, dev, file, _dir: dir }
    }

    fn path(&self) -> &str {
        self.node.to_str().unwrap()
    }
}

impl Drop for Loop {
    fn drop(&mut self) {
        let (detached, out) = run("losetup", &["--detach", self.path()]);
        assert!(detached || std::thread::panicking(), "{out}");
    }
}

/// udev's event queue, stopped until dropped: no new rule runs or probes.
struct UdevHeld;

impl UdevHeld {
    fn new() -> Self {
        ok("udevadm", &["control", "--stop-exec-queue"]);
        Self
    }
}

impl Drop for UdevHeld {
    fn drop(&mut self) {
        let (started, out) = run("udevadm", &["control", "--start-exec-queue"]);
        assert!(started || std::thread::panicking(), "{out}");
    }
}

/// Write the partition table `script` into the file `disk` with sfdisk.
fn partition(disk: &Path, script: &str) {
    let mut child = Command::new("sfdisk")
        .args(["--quiet", disk.to_str().unwrap()])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    io::Write::write_all(child.stdin.as_mut().unwrap(), script.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success());
}

/// A device-mapper device, removed when dropped, and a node of it.
struct Mapped {
    name: String,
    dev: DevNum,
    node: PathBuf,
    _dir: TempDir,
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            // udev may still probe a device that was just written.
            run("udevadm", &["settle"]);
            let removed = dm::open().and_then(|ctl| dm::remove(&ctl, &self.name));
            if removed.is_ok() || std::thread::panicking() || Instant::now() > deadline {
                assert!(removed.is_ok() || std::thread::panicking(), "{}: {removed:?}", self.name);
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The device-mapper device `name` with one target of `kind` and `params`
/// over `len` sectors, live. A table that does not load leaves no device.
fn map(name: &str, kind: &str, params: String, len: u64) -> io::Result<Mapped> {
    let ctl = dm::open()?;
    let dev = dm::create(&ctl, name)?;
    let target = DmTarget { start: 0, len, kind: kind.into(), params: Secret::new(params.into()) };
    let live = dm::load(&ctl, name, &[target], false).and_then(|()| dm::resume(&ctl, name));
    if let Err(error) = live {
        dm::remove(&ctl, name)?;
        return Err(error);
    }
    let dir = tempfile::tempdir()?;
    let node = nails_fence::probe::node(dir.path(), "node", true, dev)?;
    Ok(Mapped { name: name.into(), dev, node, _dir: dir })
}

/// A dm-linear over `len` sectors of `below` from `start`.
fn linear(name: &str, below: DevNum, start: u64, len: u64) -> io::Result<Mapped> {
    map(name, "linear", format!("{below} {start}"), len)
}

/// A program that denies the block devices `block` and the character
/// devices `char`, and allows the rest.
fn deny(block: &[DevNum], char: &[DevNum]) -> Policy {
    let rules = |devs: &[DevNum]| -> Vec<Rule> {
        devs.iter().map(|d| Rule(d.major, Some(d.minor), Verdict::Deny)).collect()
    };
    let allow = Verdict::Allow;
    Policy { block: rules(block), block_default: allow, char: rules(char), char_default: allow }
}

/// The process back in its own cgroup, and the fenced one gone.
struct Leave {
    home: PathBuf,
    fenced: PathBuf,
}

impl Drop for Leave {
    fn drop(&mut self) {
        std::fs::write(self.home.join("cgroup.procs"), "0").unwrap();
        std::fs::remove_dir(&self.fenced).unwrap();
    }
}

/// Run `body` in a new child cgroup with the program of `policy` attached,
/// the whole process moved into it and back: every child it starts runs
/// under the program too.
fn fenced<T>(policy: &Policy, body: impl FnOnce() -> T) -> T {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let own = own.trim().strip_prefix("0::").unwrap().to_string();
    let home = Path::new("/sys/fs/cgroup").join(own.trim_start_matches('/'));
    let fenced = PathBuf::from(format!("/sys/fs/cgroup/nails-kernel-facts-{}", std::process::id()));
    std::fs::create_dir(&fenced).unwrap();
    let leave = Leave { home, fenced };
    let prog = program::load(&program::program(policy).unwrap()).unwrap();
    program::attach(&prog, &leave.fenced).unwrap();
    std::fs::write(leave.fenced.join("cgroup.procs"), "0").unwrap();
    let out = body();
    drop(leave);
    out
}

/// A scsi_debug disk of 16 MiB: its number, and nodes of it and of its SCSI
/// generic device. The module goes when dropped.
struct ScsiDebug {
    disk: DevNum,
    block: PathBuf,
    sg: PathBuf,
    _dir: TempDir,
}

impl ScsiDebug {
    fn new() -> Self {
        // sg first, so the disk gets its SCSI generic node as it comes.
        ok("modprobe", &["sg"]);
        ok("modprobe", &["scsi_debug", "dev_size_mb=16"]);
        let deadline = Instant::now() + Duration::from_secs(10);
        let device = loop {
            let found = std::fs::read_dir("/sys/bus/scsi/devices").unwrap().find_map(|entry| {
                let path = entry.unwrap().path();
                let model = std::fs::read_to_string(path.join("model")).unwrap_or_default();
                let ready = path.join("block").is_dir() && path.join("scsi_generic").is_dir();
                (model.trim() == "scsi_debug" && ready).then_some(path)
            });
            if let Some(found) = found {
                break found;
            }
            assert!(Instant::now() < deadline, "no scsi_debug disk");
            std::thread::sleep(Duration::from_millis(50));
        };
        let number = |class: &str| {
            let entry = std::fs::read_dir(device.join(class)).unwrap().next().unwrap().unwrap();
            DevNum::parse(&std::fs::read_to_string(entry.path().join("dev")).unwrap()).unwrap()
        };
        let (disk, generic) = (number("block"), number("scsi_generic"));
        let dir = tempfile::tempdir().unwrap();
        let block = nails_fence::probe::node(dir.path(), "disk", true, disk).unwrap();
        let sg = nails_fence::probe::node(dir.path(), "sg", false, generic).unwrap();
        Self { disk, block, sg, _dir: dir }
    }
}

impl Drop for ScsiDebug {
    fn drop(&mut self) {
        // A prober that udev or the runner's own services started can still
        // hold the disk for a moment after udev settles: the module goes
        // once it lets go.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            run("udevadm", &["settle"]);
            let (removed, out) = run("modprobe", &["-r", "scsi_debug"]);
            if removed || std::thread::panicking() {
                break;
            }
            assert!(Instant::now() < deadline, "{out}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// An SG_IO request through ctypes: the node, `r` or `w` for how to open
/// it, the CDB and the data to write, both in hex. It prints `ok` and the
/// SCSI status, or the name of the errno the ioctl failed with.
const SG_IO: &str = r#"
import ctypes, errno, fcntl, os, sys
class Hdr(ctypes.Structure):
    _fields_ = [("interface_id", ctypes.c_int), ("dxfer_direction", ctypes.c_int),
                ("cmd_len", ctypes.c_ubyte), ("mx_sb_len", ctypes.c_ubyte),
                ("iovec_count", ctypes.c_ushort), ("dxfer_len", ctypes.c_uint),
                ("dxferp", ctypes.c_void_p), ("cmdp", ctypes.c_void_p), ("sbp", ctypes.c_void_p),
                ("timeout", ctypes.c_uint), ("flags", ctypes.c_uint), ("pack_id", ctypes.c_int),
                ("usr_ptr", ctypes.c_void_p), ("status", ctypes.c_ubyte),
                ("masked_status", ctypes.c_ubyte), ("msg_status", ctypes.c_ubyte),
                ("sb_len_wr", ctypes.c_ubyte), ("host_status", ctypes.c_ushort),
                ("driver_status", ctypes.c_ushort), ("resid", ctypes.c_int),
                ("duration", ctypes.c_uint), ("info", ctypes.c_uint)]
node, how, cdb, data = sys.argv[1], sys.argv[2], bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])
try:
    fd = os.open(node, os.O_RDONLY if how == "r" else os.O_RDWR)
except OSError as e:
    print(errno.errorcode[e.errno]); sys.exit(0)
cmd = ctypes.create_string_buffer(cdb, len(cdb))
buf = ctypes.create_string_buffer(data, len(data)) if data else ctypes.create_string_buffer(96)
sense = ctypes.create_string_buffer(32)
hdr = Hdr(interface_id=ord("S"), dxfer_direction=-2 if data else -3, cmd_len=len(cdb),
          mx_sb_len=32, dxfer_len=len(buf), dxferp=ctypes.addressof(buf),
          cmdp=ctypes.addressof(cmd), sbp=ctypes.addressof(sense), timeout=10000)
try:
    fcntl.ioctl(fd, 0x2285, hdr)
except OSError as e:
    print(errno.errorcode[e.errno]); sys.exit(0)
print("ok", hdr.status, hdr.host_status, hdr.driver_status)
"#;

/// Send the CDB `cdb` with `data` through `node`, opened read-only.
fn sg_io(node: &Path, cdb: &str, data: &[u8]) -> String {
    let data: String = data.iter().map(|b| format!("{b:02x}")).collect();
    ok("python3", &["-I", "-c", SG_IO, node.to_str().unwrap(), "r", cdb, &data])
}

/// WRITE(10) of one 512-byte block at `lba`.
fn write10(lba: u32) -> String {
    format!("2a00{lba:08x}00000100")
}

/// INQUIRY of 96 bytes.
const INQUIRY: &str = "120000006000";

/// One 512-byte block that names `fact`.
fn block(fact: &str) -> Vec<u8> {
    let mut block = format!("nails kernel fact {fact}").into_bytes();
    block.resize(512, b'.');
    block
}

/// The 512-byte block at `lba` of the block device `node`, read past every
/// buffer the kernel kept of it.
fn read_block(node: &Path, lba: u64) -> Vec<u8> {
    ok("blockdev", &["--flushbufs", node.to_str().unwrap()]);
    let mut buf = vec![0; 512];
    File::open(node).unwrap().read_exact_at(&mut buf, lba * 512).unwrap();
    buf
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_partition_cannot_be_claimed_while_device_mapper_holds_its_disk() {
    root();
    let disk = Loop::new(true);
    let part = PathBuf::from(format!("{}p1", disk.path()));
    wait_for(&part);
    // The positive control: with no holder the partition opens exclusively.
    drop(open(&part, OFlags::RDONLY | OFlags::EXCL).unwrap());
    let _d0 = linear("nails-facts-claim", disk.dev, 0, 32768).unwrap();
    assert_eq!(errno(open(&part, OFlags::RDONLY | OFlags::EXCL)), Some(libc::EBUSY));
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_rescan_shows_a_partition_written_after_the_first_scan() {
    root();
    let disk = Loop::new(true);
    let second = PathBuf::from(format!(
        "/sys/class/block/{}p2",
        disk.node.file_name().unwrap().to_str().unwrap()
    ));
    wait_for(&PathBuf::from(format!("{}p1", disk.path())));
    // udev's probes of the new disk open it, and an open may read the table
    // again; let them finish and hold new ones off, so that nothing but the
    // test can make the kernel read the table written below.
    ok("udevadm", &["settle"]);
    let held = UdevHeld::new();
    partition(&disk.file, "label: dos\nstart=2048, size=16384\nstart=18432, size=8192\n");
    assert!(!second.exists(), "the control: the kernel has not read the new table");
    std::thread::sleep(Duration::from_millis(500));
    assert!(!second.exists(), "the control: nothing read the new table later on");
    drop(held);
    // A rescan fails while any partition is open, as udev's probe of the
    // first one may still hold it.
    ok("udevadm", &["settle"]);
    sys::blk_rescan(open(&disk.node, OFlags::RDONLY).unwrap().as_fd()).unwrap();
    assert!(second.exists());
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_read_only_node_refuses_writes_discards_zero_outs_and_shared_writable_maps() {
    root();
    let disk = Loop::new(false);
    let file = File::from(open(&disk.node, OFlags::RDWR).unwrap());
    let range = ["--force", "--offset", "0", "--length", "1048576", disk.path()];
    let zero = ["--force", "--zeroout", "--offset", "0", "--length", "1048576", disk.path()];
    let map = "import mmap, os, sys\nf = os.open(sys.argv[1], os.O_RDWR)\n\
               mmap.mmap(f, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)";
    // The positive controls, while the node is writable.
    file.write_all_at(&block("read-only"), 0).unwrap();
    ok("blkdiscard", &range);
    ok("blkdiscard", &zero);
    ok("python3", &["-I", "-c", map, disk.path()]);
    sys::blk_set_ro(file.as_fd(), true).unwrap();
    assert!(sys::blk_ro(file.as_fd()).unwrap());
    assert_eq!(errno(file.write_all_at(&block("read-only"), 0)), Some(libc::EPERM));
    assert!(!run("blkdiscard", &range).0);
    assert!(!run("blkdiscard", &zero).0);
    assert!(!run("python3", &["-I", "-c", map, disk.path()]).0);
    // A read-only node still opens for writing: passthrough needs no more.
    drop(open(&disk.node, OFlags::RDWR).unwrap());
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_write_through_device_mapper_reaches_a_read_only_disk() {
    root();
    let disk = Loop::new(false);
    let fd = open(&disk.node, OFlags::RDWR).unwrap();
    sys::blk_set_ro(fd.as_fd(), true).unwrap();
    // The control: a write through the disk's own node is refused.
    assert_eq!(errno(File::from(fd).write_all_at(&block("belt"), 2048 * 512)), Some(libc::EPERM));
    let mapped = linear("nails-facts-belt", disk.dev, 2048, 2048).unwrap();
    let through = File::from(open(&mapped.node, OFlags::RDWR).unwrap());
    through.write_all_at(&block("belt"), 0).unwrap();
    through.sync_all().unwrap();
    assert_eq!(read_block(&disk.node, 2048), block("belt"));
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_table_over_a_held_read_only_disk_loads_unless_the_program_denies_the_disk() {
    root();
    let disk = Loop::new(false);
    let _d0 = linear("nails-facts-held", disk.dev, 0, 16384).unwrap();
    sys::blk_set_ro(open(&disk.node, OFlags::RDONLY).unwrap().as_fd(), true).unwrap();
    // The control: with no program a second, writable table loads.
    drop(linear("nails-facts-held-a", disk.dev, 16384, 8192).unwrap());
    let denied = fenced(&deny(&[disk.dev], &[]), || {
        errno(linear("nails-facts-held-b", disk.dev, 16384, 8192))
    });
    assert_eq!(denied, Some(libc::EPERM));
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_reload_of_d0_reuses_its_open_unless_the_control_node_is_denied() {
    root();
    let disk = Loop::new(false);
    let d0 = linear("nails-facts-d0", disk.dev, 16384, 8192).unwrap();
    let to_decoy = || {
        let ctl = dm::open()?;
        let params = Secret::new(format!("{} 0", disk.dev).into_bytes());
        let target = DmTarget { start: 0, len: 8192, kind: "linear".into(), params };
        dm::load(&ctl, &d0.name, &[target], false)?;
        dm::resume(&ctl, &d0.name)?;
        dm::table(&ctl, d0.dev)
    };
    // The disk is denied, the control node allowed: the reload reuses d0's
    // open of the disk, which the program never sees.
    let table = fenced(&deny(&[disk.dev], &[]), to_decoy).unwrap();
    assert_eq!(table[0].params.expose(), format!("{} 0", disk.dev).as_bytes());
    let denied = fenced(&deny(&[disk.dev], &[CONTROL]), to_decoy);
    assert_eq!(errno(denied), Some(libc::EPERM));
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn the_denied_control_node_cannot_be_opened_to_ask_anything() {
    root();
    // The control: the node opens and answers.
    dm::list(&dm::open().unwrap()).unwrap();
    let denied = fenced(&deny(&[], &[CONTROL]), dm::open);
    assert_eq!(errno(denied), Some(libc::EPERM));
}

#[test]
#[ignore = "needs root and turns kexec off until the next boot"]
fn kexec_load_disabled_is_one_way() {
    root();
    let path = "/proc/sys/kernel/kexec_load_disabled";
    let read = || std::fs::read_to_string(path).unwrap().trim().to_string();
    let probe = || errno(sys::kexec_file_load(None, None, c"", 0));
    assert_eq!(read(), "0", "this fact needs a machine that has not run it since its boot");
    // The control: while kexec may load, the probe gets past the permission
    // check to the descriptors.
    assert_eq!(probe(), Some(libc::EBADF));
    std::fs::write(path, "1").unwrap();
    assert_eq!((read(), probe()), ("1".to_string(), Some(libc::EPERM)));
    assert!(std::fs::write(path, "0").is_err());
    assert_eq!(read(), "1");
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn sg_io_writes_through_a_read_only_descriptor_unless_the_program_denies_sg() {
    root();
    let scsi = ScsiDebug::new();
    let sg = dev_of(&scsi.sg);
    assert_eq!(sg_io(&scsi.sg, &write10(64), &block("sg")), "ok 0 0 0");
    assert_eq!(read_block(&scsi.block, 64), block("sg"));
    let denied = fenced(&deny(&[], &[sg]), || sg_io(&scsi.sg, &write10(65), &block("sg")));
    assert_eq!(denied, "EPERM");
    assert_ne!(read_block(&scsi.block, 65), block("sg"));
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_mount_a_swapon_and_a_loop_of_a_denied_disk_fail() {
    root();
    let (fs, swap) = (Loop::new(false), Loop::new(false));
    ok("mkfs.ext4", &["-q", fs.path()]);
    ok("mkswap", &[swap.path()]);
    let dir = tempfile::tempdir().unwrap();
    let ro = rustix::mount::MountFlags::RDONLY;
    let mount = || rustix::mount::mount(&fs.node, dir.path(), "ext4", ro, None::<&std::ffi::CStr>);
    // The controls, with no program.
    mount().unwrap();
    rustix::mount::unmount(dir.path(), rustix::mount::UnmountFlags::empty()).unwrap();
    ok("swapon", &[swap.path()]);
    ok("swapoff", &[swap.path()]);
    ok("losetup", &["--detach", &ok("losetup", &["--find", "--show", fs.path()])]);
    let (mounted, swapped, looped) = fenced(&deny(&[fs.dev, swap.dev], &[]), || {
        let mounted = errno(mount().map_err(io::Error::from));
        (mounted, run("swapon", &[swap.path()]), run("losetup", &["--find", "--show", fs.path()]))
    });
    assert_eq!(mounted, Some(libc::EPERM));
    assert!(!swapped.0 && !looped.0, "{swapped:?} {looped:?}");
    let swaps = std::fs::read_to_string("/proc/swaps").unwrap();
    assert!(!swaps.contains(swap.path()), "{swaps}");
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn zram_cannot_take_a_denied_disk_as_its_backing_device() {
    root();
    ok("modprobe", &["zram"]);
    let id = std::fs::read_to_string("/sys/class/zram-control/hot_add").unwrap().trim().to_string();
    let zram = PathBuf::from(format!("/sys/block/zram{id}"));
    let disk = Loop::new(false);
    // The control: with no program zram takes the disk by its path.
    std::fs::write(zram.join("backing_dev"), disk.path()).unwrap();
    settled_write(&zram.join("reset"), "1");
    let denied =
        fenced(&deny(&[disk.dev], &[]), || std::fs::write(zram.join("backing_dev"), disk.path()));
    settled_write(Path::new("/sys/class/zram-control/hot_remove"), &id);
    assert_eq!(errno(denied), Some(libc::EPERM));
}

/// Write `value` to the sysfs attribute `path` of a device that udev may
/// still be probing, which holds it open: zram refuses a reset or a removal
/// with EBUSY while it is open.
fn settled_write(path: &Path, value: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        ok("udevadm", &["settle"]);
        match std::fs::write(path, value) {
            Err(error)
                if error.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            written => return written.unwrap(),
        }
    }
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_linear_table_forwards_sg_io_to_the_whole_disk_and_a_crypt_one_does_not() {
    root();
    ok("modprobe", &["dm_crypt"]);
    let scsi = ScsiDebug::new();
    let part = linear("nails-facts-forward", scsi.disk, 2048, 2048).unwrap();
    // A write to block 64, outside the linear's range, sent to the linear
    // device, reaches the disk.
    assert_eq!(sg_io(&part.node, &write10(64), &block("forward")), "ok 0 0 0");
    assert_eq!(read_block(&scsi.block, 64), block("forward"));
    let key: String = (0..64).map(|b| format!("{b:02x}")).collect();
    let params = format!("aes-xts-plain64 {key} 0 {} 4096", scsi.disk);
    let crypt = map("nails-facts-crypt", "crypt", params, 2048).unwrap();
    assert_eq!(sg_io(&part.node, INQUIRY, &[]), "ok 0 0 0", "the control");
    assert_eq!(sg_io(&crypt.node, INQUIRY, &[]), "ENOTTY");
}

/// `BLKDISCARD` of the first MiB of a block device, opened for writing. It
/// prints `ok`, or the number of the errno the ioctl failed with (Python
/// names EOPNOTSUPP by its alias ENOTSUP).
const DISCARD: &str = r#"
import fcntl, os, struct, sys
fd = os.open(sys.argv[1], os.O_RDWR)
try:
    fcntl.ioctl(fd, 0x1277, struct.pack("QQ", 0, 1 << 20))
except OSError as e:
    print(e.errno); sys.exit(0)
print("ok")
"#;

/// The largest discard the block device `dev` takes, from sysfs.
fn discard_max_bytes(dev: DevNum) -> u64 {
    let path = format!("/sys/dev/block/{dev}/queue/discard_max_bytes");
    std::fs::read_to_string(path).unwrap().trim().parse().unwrap()
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn a_crypt_table_passes_a_discard_down_only_with_allow_discards() {
    root();
    ok("modprobe", &["dm_crypt"]);
    let disk = Loop::new(false);
    let key: String = (0..64).map(|b| format!("{b:02x}")).collect();
    let crypt = |name: &str, words: &str| {
        let params = format!("aes-xts-plain64 {key} 0 {} 0{words}", disk.dev);
        map(name, "crypt", params, 8192).unwrap()
    };
    let below = File::from(open(&disk.node, OFlags::RDWR).unwrap());
    let mark = || {
        below.write_all_at(&block("discard"), 0).unwrap();
        below.sync_all().unwrap();
    };
    let discard = |node: &Path| ok("python3", &["-I", "-c", DISCARD, node.to_str().unwrap()]);
    // The control: with allow_discards the table takes a discard and passes
    // it to the loop device, which punches a hole in its file, so the block
    // below reads back as zeros.
    mark();
    let allowed = crypt("nails-facts-discards", " 1 allow_discards");
    assert_ne!(discard_max_bytes(allowed.dev), 0);
    assert_eq!(discard(&allowed.node), "ok");
    assert_eq!(read_block(&disk.node, 0), vec![0; 512]);
    drop(allowed);
    // Without the word the table takes no discard, and the block stays.
    mark();
    let plain = crypt("nails-facts-no-discards", "");
    assert_eq!(discard_max_bytes(plain.dev), 0);
    assert_eq!(discard(&plain.node), libc::EOPNOTSUPP.to_string());
    assert_eq!(read_block(&disk.node, 0), block("discard"));
}

/// pstore's crash-log size, as its module parameter reads it.
const KMSG_BYTES: &str = "/sys/module/pstore/parameters/kmsg_bytes";

/// Set pstore's `kmsg_bytes` on its one superblock, mounted at
/// `/sys/fs/pstore` (mounted there first, in the test's own mount
/// namespace, when it is not), as the entry mutes it.
fn pstore_kmsg_bytes(value: &str) {
    let mount = Path::new("/sys/fs/pstore");
    let mounted = rustix::fs::statfs(mount).unwrap().f_type == 0x6165_676c;
    if !mounted {
        ok("mount", &["-t", "pstore", "pstore", "/sys/fs/pstore"]);
    }
    let flags = rustix::mount::FsPickFlags::FSPICK_CLOEXEC;
    let fs = rustix::mount::fspick(rustix::fs::CWD, mount, flags).unwrap();
    rustix::mount::fsconfig_set_string(&fs, "kmsg_bytes", value).unwrap();
    rustix::mount::fsconfig_reconfigure(&fs).unwrap();
}

#[test]
#[ignore = "needs root and changes the machine; see the module docs"]
fn pstore_takes_a_crash_log_size_of_zero_from_a_reconfigure() {
    root();
    let read = || std::fs::read_to_string(KMSG_BYTES).unwrap().trim().to_string();
    let before = read();
    // The control: the kernel keeps crash logs of this size until told
    // otherwise.
    assert_ne!(before, "0");
    pstore_kmsg_bytes("0");
    assert_eq!(read(), "0");
    pstore_kmsg_bytes(&before);
    assert_eq!(read(), before);
}
