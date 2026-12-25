// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Removable media in a session: `media` lists the disks, `unfence` opens
//! one removable disk that came during the session to the session's
//! programs, and `refence`, which systemd runs when a block device changes
//! or goes away, takes away what no longer holds.
//!
//! The fence is the device program nails-init attached to the root of the
//! cgroup2 hierarchy before the switch. These verbs are its only writer
//! after the switch: they load a new program for the session's policy plus
//! the opened disks and put it in the old one's place with `BPF_F_REPLACE`,
//! in one step, so the old program stays on any failure. A root cgroup that
//! holds any other number of device programs than one is refused.
//!
//! A disk is named by its identity `<major>:<minor>:<diskseq>`. The kernel
//! gives every disk it adds the next disk sequence number, never the same
//! twice in one boot, and a new one when its medium changes, so a number
//! that a different disk or card took later shows a different identity.
//!
//! Two tests decide what can be opened, and a disk must pass both:
//!
//! - It came after the session's start: its sequence number is not below
//!   that of the session's root, the device-mapper device `nails-root`,
//!   which nails-init made before it fenced. No record is written for the
//!   disks before it, and nothing in the session can make a device-mapper
//!   device, so the root's number stays the mark. This test alone is not
//!   enough: the kernel finds a disk whose driver the RAM disk does not
//!   carry (a SATA disk beside a volume on NVMe or USB) only once the
//!   session's udev loads that driver, after the root was made.
//! - It is positively a removable medium (`removable.rs`): a SCSI disk whose
//!   host hangs off a USB interface, or a memory card of type `SD` on the
//!   MMC bus, read from the devices above it in sysfs and never from its
//!   name. Every other disk is never opened, whenever it came: SATA and
//!   AHCI, NVMe, virtio, a SCSI host on PCI, an eMMC, FireWire, and a disk
//!   whose place cannot be read.
//!
//! A disk that fails either test stays denied by the device program from
//! the moment the kernel adds it, as every block device but the session's
//! own is: the program allows by number and denies the rest, so the denial
//! rests on no verb here. Such a disk does not get the read-only flag
//! nails-init gave the disks present at the claim: setting it takes an open
//! of the disk, which the program denies to every process of the session.
//!
//! The opened disks are kept in one file in `/run` (RAM), under a lock, each
//! with its size at the open. The kernel looks at a reader for a changed
//! medium, and reads a removable disk's size, at an open, which the fence
//! denies a closed disk: so `unfence` opens the disk once itself, right
//! after the fence changed, and reads the disks again. A medium the kernel
//! finds changed by that open is closed again and refused; the size it
//! reads then is the one recorded.
//!
//! The kernel also reads the partition table when it adds a disk, and the
//! fence denies that read too. An open reads it again on a disk with
//! exchangeable media only, so a USB hard disk would never show its
//! partitions. `unfence` asks the kernel to read the table again
//! (`BLKRRPART`) when the disk named shows no partition after the open. It
//! asks through a read-only descriptor, once that descriptor is known to be
//! the disk named, by its number and its sequence number. The kernel reads
//! the table and writes nothing.
//!
//! `refence` keeps of the opened disks only
//! those still present with the same sequence number and the same size
//! that still pass both tests, and opens each one's partitions present
//! then. A `refence` that cannot replace the program powers off
//! (`entry.rs`): a removed disk's number could otherwise stay open for the
//! next disk.

use crate::Refusal;
use crate::power::Power;
use crate::removable::{removable, serial};
use nails_fence::devices::{self, Majors};
use nails_fence::program::{self, Policy};
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

/// The device-mapper name of the session's root, as nails-init makes it.
pub const ROOT_NAME: &str = "nails-root";

/// The file of the opened disks, one per line: `<identity> <bytes>`.
pub const LIST: &str = "/run/fence-open";

/// A disk's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Identity {
    /// The disk's number.
    pub dev: DevNum,
    /// Its disk sequence number.
    pub seq: u64,
}

impl Identity {
    /// Parse `<major>:<minor>:<diskseq>`.
    pub fn parse(text: &str) -> Option<Self> {
        let (dev, seq) = text.rsplit_once(':')?;
        let seq = seq.parse().ok().filter(|_| !seq.starts_with('+'))?;
        let dev = DevNum::parse(dev).ok().filter(|_| !dev.contains(char::is_whitespace))?;
        Some(Self { dev, seq })
    }
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.dev, self.seq)
    }
}

/// An opened disk: its identity, and its size in bytes at the open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Held {
    /// Its identity.
    pub id: Identity,
    /// Its size in bytes when it was opened.
    pub bytes: u64,
}

impl Held {
    /// Parse `<identity> <bytes>`, a line of the opened disks' file.
    pub fn parse(line: &str) -> Option<Self> {
        let (id, bytes) = line.split_once(' ')?;
        let digits = !bytes.is_empty() && bytes.bytes().all(|byte| byte.is_ascii_digit());
        let bytes = bytes.parse().ok().filter(|_| digits)?;
        Some(Self { id: Identity::parse(id)?, bytes })
    }

    /// Whether `disk` is the disk that was opened: the same identity and
    /// the same size.
    pub fn is(&self, disk: &Disk) -> bool {
        self.id == disk.id && self.bytes == disk.bytes
    }
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.id, self.bytes)
    }
}

/// What a disk is to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Present at the session's start: never opened.
    Entry,
    /// Came later and is no removable medium: never opened.
    Fixed,
    /// Came later, a removable medium, closed.
    Fenced,
    /// Came later, a removable medium, opened.
    Unfenced,
}

impl State {
    /// The word `media` prints.
    pub fn word(self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Fixed => "fixed",
            Self::Fenced => "fenced",
            Self::Unfenced => "unfenced",
        }
    }
}

/// The places these verbs read, a seam for the tests.
#[derive(Debug, Clone)]
pub struct Places {
    /// sysfs, `/sys`.
    pub sys: PathBuf,
    /// `/proc/devices`.
    pub devices: PathBuf,
    /// The opened disks' file ([`LIST`]).
    pub list: PathBuf,
    /// The number of the device `/` is mounted from.
    pub root: DevNum,
    /// `/run`, where nails-init's posture writes the revocation's rule and
    /// unit ([`REVOCATION`]).
    pub run: PathBuf,
    /// `/dev`, where `unfence` makes the opened disk's nodes.
    pub dev: PathBuf,
}

impl Places {
    /// The running session's.
    pub fn running() -> Result<Self, Refusal> {
        let stat = rustix::fs::stat("/")
            .map_err(|e| Refusal::new("media-unreadable", format!("cannot read /: {e}")))?;
        Ok(Self {
            sys: PathBuf::from("/sys"),
            devices: PathBuf::from("/proc/devices"),
            list: PathBuf::from(LIST),
            root: DevNum::from_raw(stat.st_dev),
            run: PathBuf::from("/run"),
            dev: PathBuf::from("/dev"),
        })
    }

    fn sysfs(&self) -> Sysfs {
        Sysfs { root: self.sys.clone() }
    }
}

/// The fence's one change, a seam for the tests: they never load a program.
pub trait Fence {
    /// Put the program of `policy` in the place of the one device program
    /// attached to the cgroup2 root.
    fn replace(&self, policy: &Policy) -> io::Result<()>;
    /// Make the block node `path` of `dev`, root's only, unless it is there
    /// already: whether it made it. Anything else there is an error, since a
    /// backup written to it would never reach the disk. The kernel's devtmpfs
    /// makes no node of a disk plugged in while the fence denied it (its
    /// `mknod` passes the device program too), so `unfence` makes it.
    fn node(&self, path: &Path, dev: DevNum) -> io::Result<bool>;
    /// Open the node `path` for reading and close it, so that the kernel
    /// looks at a reader for a changed medium and reads the disk's size
    /// again. An open that fails changes nothing: the next reading of the
    /// disks decides.
    fn look(&self, path: &Path);
    /// Have the kernel read the partition table of the disk `id` again,
    /// through its node `path` opened for reading. A node of any other disk
    /// is an error, and nothing is asked of it.
    fn rescan(&self, path: &Path, id: Identity) -> io::Result<()>;
}

/// Open the node `path` of a disk for reading, without waiting for a medium.
fn open_read(path: &Path) -> io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(rustix::fs::open(path, flags, Mode::empty())?)
}

/// The running kernel's fence.
#[derive(Debug, Clone, Copy)]
pub struct Real;

impl Fence for Real {
    fn replace(&self, policy: &Policy) -> io::Result<()> {
        let cgroup = Path::new("/sys/fs/cgroup");
        let ids = program::attached(cgroup)?;
        let [id] = ids.as_slice() else {
            return Err(io::Error::other(format!(
                "{} device programs on the cgroup root, not one",
                ids.len()
            )));
        };
        let old = program::by_id(*id)?;
        let new = program::load(&program::program(policy)?)?;
        program::replace(&new, &old, cgroup)
    }

    fn node(&self, path: &Path, dev: DevNum) -> io::Result<bool> {
        use rustix::fs::{CWD, FileType, Mode, makedev, mknodat};
        let made = mknodat(
            CWD,
            path,
            FileType::BlockDevice,
            Mode::from_raw_mode(0o600),
            makedev(dev.major, dev.minor),
        );
        match made {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::EXIST) => {
                let there = nails_sys::nomount::look(path, false)?;
                let kind = FileType::from_raw_mode(u32::from(there.stx_mode));
                let number = DevNum { major: there.stx_rdev_major, minor: there.stx_rdev_minor };
                if kind == FileType::BlockDevice && number == dev {
                    return Ok(false);
                }
                let text = format!("{} is not its node: delete it, then try again", path.display());
                Err(io::Error::other(text))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn look(&self, path: &Path) {
        match open_read(path) {
            Ok(_) | Err(_) => {}
        }
    }

    fn rescan(&self, path: &Path, id: Identity) -> io::Result<()> {
        let disk = open_read(path)?;
        is_disk(&disk, &Sysfs { root: "/sys".into() }, id)?;
        nails_fence::sys::blk_rescan(disk.as_fd())
    }
}

/// An error unless `file` is open on the disk `id`. While it is open the
/// kernel gives the disk's number to no other disk, so what sysfs says of
/// the number is said of this one.
fn is_disk(file: &OwnedFd, sys: &Sysfs, id: Identity) -> io::Result<()> {
    let there = rustix::fs::fstat(file)?;
    let kind = rustix::fs::FileType::from_raw_mode(there.st_mode);
    let block = kind == rustix::fs::FileType::BlockDevice;
    if block
        && DevNum::from_raw(there.st_rdev) == id.dev
        && sys.number(id.dev, "diskseq")? == id.seq
    {
        return Ok(());
    }
    Err(io::Error::other(format!("the node is not {id}")))
}

/// The node in `/dev` of the device `dev`, named as the kernel names it.
fn node_of(places: &Places, dev: DevNum) -> io::Result<PathBuf> {
    let target = std::fs::read_link(places.sys.join("dev/block").join(dev.to_string()))?;
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other(format!("{dev} has no name")))?
        .replace('!', "/");
    Ok(places.dev.join(name))
}

/// Make the node in `/dev` of each of `numbers` (an opened disk and its
/// partitions), named as the kernel names it, and ask udev to take in again
/// (`change`) each one whose node was made now, or every one with `again`,
/// so its rules give the node its owner and links and a desktop's disk
/// service sees the disk. `refence` asks only for the nodes it made: a
/// device's `change` starts a `refence`, which must not start the next.
fn nodes(places: &Places, fence: &impl Fence, numbers: &[DevNum], again: bool) -> io::Result<()> {
    for dev in numbers {
        if fence.node(&node_of(places, *dev)?, *dev)? || again {
            let sys = places.sys.join("dev/block").join(dev.to_string());
            std::fs::write(sys.join("uevent"), "change")?;
        }
    }
    Ok(())
}

/// An unreadable fact, as a refusal.
fn unreadable(what: &str, error: impl std::fmt::Display) -> Refusal {
    Refusal::new("media-unreadable", format!("cannot read {what}: {error}"))
}

/// The session's root's disk sequence number, refused outside a session:
/// `/` must be mounted from the device-mapper device [`ROOT_NAME`].
pub fn session(places: &Places) -> Result<u64, Refusal> {
    let sys = places.sysfs();
    let name = sys.attr(places.root, "dm/name");
    if !matches!(name.as_deref(), Ok(ROOT_NAME)) {
        return Err(Refusal::new(
            "not-session",
            "this works only in the session the entry started, whose root is the volume",
        ));
    }
    seq(&sys, places.root)
}

/// A device's disk sequence number; a kernel without one refuses.
fn seq(sys: &Sysfs, dev: DevNum) -> Result<u64, Refusal> {
    match sys.number(dev, "diskseq") {
        Ok(seq) => Ok(seq),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Err(Refusal::new(
            "no-diskseq",
            "this kernel gives disks no sequence number (diskseq, Linux 5.15 and later)",
        )),
        Err(e) => Err(unreadable(&format!("the sequence number of {dev}"), e)),
    }
}

/// A disk: its identity, size in bytes and name (with the mark of its
/// serial number, for a removable one that has one), and whether it is a
/// removable medium.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Its identity.
    pub id: Identity,
    /// Its size in bytes.
    pub bytes: u64,
    /// Vendor and model, or a card's name, then the serial number's mark:
    /// printable ASCII, `-` for none.
    pub name: String,
    /// Whether it is positively a removable medium (`removable.rs`).
    pub removable: bool,
}

/// The mark of a serial number: `#` and eight hexadecimal digits, its
/// 32-bit FNV-1a hash. It tells one disk from another of the same model and
/// shows the same disk again; it is no secret and no proof of the serial.
pub fn mark(serial: &str) -> String {
    let hash = serial
        .bytes()
        .fold(0x811c_9dc5_u32, |hash, byte| (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193));
    format!("#{hash:08x}")
}

/// `text` as printable ASCII on one line: each run of blanks one space,
/// any other byte `?`; `-` when nothing is left.
pub fn printable(text: &str) -> String {
    let mapped: String = text
        .chars()
        .map(|c| if c.is_ascii_graphic() || c.is_whitespace() { c } else { '?' })
        .collect();
    let words: Vec<&str> = mapped.split_whitespace().collect();
    if words.is_empty() { "-".to_string() } else { words.join(" ") }
}

/// Every whole disk with hardware below it (no loop, device-mapper, md,
/// zram or ram disk), by number. A disk that goes while it is read is left
/// out, as if it had gone before.
pub fn disks(places: &Places) -> Result<Vec<Disk>, Refusal> {
    let entries =
        std::fs::read_dir(places.sys.join("block")).map_err(|e| unreadable("disks", e))?;
    let mut found = Vec::new();
    for entry in entries {
        let dir = entry.map_err(|e| unreadable("disks", e))?.path();
        match disk(places, &dir) {
            Ok(Some(disk)) => found.push(disk),
            Ok(None) => {}
            Err(_)
                if !nails_sys::nomount::try_exists(&dir.join("dev"))
                    .map_err(|e| unreadable("disks", e))? => {}
            Err(refusal) => return Err(refusal),
        }
    }
    found.sort_by_key(|disk| disk.id);
    Ok(found)
}

/// The disk whose sysfs directory is `dir`, `None` for one with no
/// hardware below it.
fn disk(places: &Places, dir: &Path) -> Result<Option<Disk>, Refusal> {
    let sys = places.sysfs();
    let dev = Sysfs::dev_in(dir).map_err(|e| unreadable(&dir.display().to_string(), e))?;
    if !nails_sys::nomount::try_exists(&dir.join("device")).map_err(|e| unreadable("disks", e))? {
        return Ok(None);
    }
    let sectors = sys.number(dev, "size").map_err(|e| unreadable(&format!("{dev}"), e))?;
    let model = |name: &str| match std::fs::read_to_string(dir.join("device").join(name)) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(unreadable(&format!("{dev}'s {name}"), e)),
    };
    // A SCSI disk has a vendor and a model, a memory card a name.
    let name = format!("{} {} {}", model("vendor")?, model("model")?, model("name")?);
    let removable = removable(dir);
    // A removable disk also shows a mark of its serial number, so that two
    // of one model and size can be told apart.
    let mark = serial(dir).filter(|_| removable).map(|serial| mark(&serial));
    let name = printable(&format!("{name} {}", mark.unwrap_or_default()));
    let id = Identity { dev, seq: seq(&sys, dev)? };
    Ok(Some(Disk { id, bytes: sectors.saturating_mul(512), name, removable }))
}

/// The partitions of the disk `id` present now; none when it has gone.
fn partitions(places: &Places, id: Identity) -> Result<Vec<DevNum>, Refusal> {
    let fail = |e: io::Error| unreadable(&id.to_string(), e);
    let dir = match places.sysfs().dir(id.dev) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        dir => dir.map_err(fail)?,
    };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let path = entry.path();
        // A partition is a directory of its disk's, with a `partition` file.
        if nails_sys::nomount::file_type(&path, false).map_err(fail)?
            == Some(rustix::fs::FileType::Directory)
            && nails_sys::nomount::try_exists(&path.join("partition")).map_err(fail)?
        {
            match Sysfs::dev_in(&path) {
                Ok(dev) => found.push(dev),
                Err(_) if !nails_sys::nomount::try_exists(&path.join("dev")).map_err(fail)? => {}
                Err(e) => return Err(fail(e)),
            }
        }
    }
    Ok(found)
}

/// The opened disks' file, opened and locked for the whole verb.
pub struct Opened {
    file: std::fs::File,
    /// The opened disks it holds.
    pub held: Vec<Held>,
}

impl Opened {
    /// Open and lock the file at `path`, made root's only (0600) when
    /// missing, and read it. A line that is no opened disk's is an error.
    pub fn lock(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let held = text
            .lines()
            .map(|line| Held::parse(line).ok_or_else(|| io::Error::other(line.to_string())))
            .collect::<io::Result<_>>()?;
        Ok(Self { file, held })
    }

    /// Write `held` in the place of the file's lines.
    pub fn store(&mut self, held: &[Held]) -> io::Result<()> {
        let text: String = held.iter().map(|held| format!("{held}\n")).collect();
        self.file.set_len(0)?;
        self.file.rewind()?;
        self.file.write_all(text.as_bytes())?;
        self.file.sync_data()?;
        self.held = held.to_vec();
        Ok(())
    }
}

/// The state of `disk` in a session whose root has the sequence number
/// `entry`, with `opened` the opened disks. A disk whose size is no longer
/// the one it was opened with counts as closed: its medium changed.
pub fn state(disk: &Disk, entry: u64, opened: &[Held]) -> State {
    if disk.id.seq < entry {
        State::Entry
    } else if !disk.removable {
        State::Fixed
    } else if opened.iter().any(|held| held.is(disk)) {
        State::Unfenced
    } else {
        State::Fenced
    }
}

/// What `media` says after its list when a disk there can be opened: the
/// two tests cannot tell a disk plugged in during the session from a USB
/// disk or a card that was in the machine before and that the system before
/// the session did not show as a disk with a medium.
pub const ADVICE: &str = "open only a disk you plugged in during this session: a USB disk or a card that was in this computer before it started can be listed as fenced too";

/// [`ADVICE`] in the words of [`for_a_person`].
pub const ADVICE_SAID: &str = "Open only a disk you plugged in during this session: a USB disk or a card that was in this computer before it started can look the same.";

/// The disks and what each is to the session.
pub fn listed(places: &Places) -> Result<Vec<(Disk, State)>, Refusal> {
    let entry = session(places)?;
    let opened = match nails_sys::nomount::runtime_file_type(&places.list) {
        Ok(None) => Vec::new(),
        Err(e) => return Err(unreadable(LIST, e)),
        Ok(Some(_)) => Opened::lock(&places.list).map_err(|e| unreadable(LIST, e))?.held,
    };
    let with_state = |disk: Disk| {
        let state = state(&disk, entry, &opened);
        (disk, state)
    };
    Ok(disks(places)?.into_iter().map(with_state).collect())
}

/// `media` as a program reads it, the window's too: one line per disk, `media
/// <identity> <state> <bytes> <name>`, then [`ADVICE`] when a disk of them
/// can be opened.
pub fn media(places: &Places) -> Result<Vec<String>, Refusal> {
    let disks = listed(places)?;
    let line = |(disk, state): &(Disk, State)| {
        format!("media {} {} {} {}", disk.id, state.word(), disk.bytes, disk.name)
    };
    let mut lines: Vec<String> = disks.iter().map(line).collect();
    if disks.iter().any(|(_, state)| *state == State::Fenced) {
        lines.push(ADVICE.to_string());
    }
    Ok(lines)
}

/// `media` for a person at a terminal: each disk's name and size, whether it
/// is open, and the line that opens one that can be.
pub fn for_a_person(disks: &[(Disk, State)]) -> Vec<String> {
    let line = |(disk, state): &(Disk, State)| {
        let what = match state {
            State::Entry => "closed: it was here when the session started".to_string(),
            State::Fixed => "closed: it is no removable disk".to_string(),
            State::Fenced => format!("closed: `unfence {}` opens it", disk.id),
            State::Unfenced => "open to this session".to_string(),
        };
        format!("{}, {}: {what}", disk.name, crate::init_nixos::size(disk.bytes))
    };
    let mut lines: Vec<String> = disks.iter().map(line).collect();
    if disks.iter().any(|(_, state)| *state == State::Fenced) {
        lines.push(ADVICE_SAID.to_string());
    }
    if lines.is_empty() {
        lines.push("No disk is here.".to_string());
    }
    lines
}

/// The disks of `opened` still among `present` with the same sequence
/// number and the same size, come after the session's start (`entry`) and
/// still a removable medium, and their numbers with every partition present
/// now. A changed medium (another sequence number, or another size where
/// the reader reports no change) is dropped as an unplugged disk is.
fn still_open(
    places: &Places,
    entry: u64,
    opened: &[Held],
    present: &[Disk],
) -> Result<(Vec<Held>, Vec<DevNum>), Refusal> {
    let open = |disk: &Disk| state(disk, entry, &[]) == State::Fenced;
    let kept: Vec<Held> = opened
        .iter()
        .copied()
        .filter(|held| present.iter().any(|disk| held.is(disk) && open(disk)))
        .collect();
    let mut numbers = Vec::new();
    for held in &kept {
        numbers.push(held.id.dev);
        numbers.extend(partitions(places, held.id)?);
    }
    numbers.sort();
    Ok((kept, numbers))
}

/// The session's policy, as nails-init made it (for the majors and TPM
/// devices present now), with `open` allowed too.
pub fn policy(places: &Places, open: &[DevNum]) -> Result<Policy, Refusal> {
    let text = std::fs::read_to_string(&places.devices).map_err(|e| unreadable("majors", e))?;
    let majors: Majors = devices::parse(&text).map_err(|e| unreadable("majors", e))?;
    let tpm = places.sysfs().tpm_devices().map_err(|e| unreadable("TPM devices", e))?;
    let own: Vec<DevNum> = std::iter::once(places.root).chain(open.iter().copied()).collect();
    Ok(program::hidden_session(&majors, &own, &tpm))
}

/// The revocation's rule and unit below `/run`, which nails-init's posture
/// writes (`nails-init/src/posture.rs`, `REFENCE_RULE` and `REFENCE_UNIT`; a
/// test holds the two equal): udev asks systemd for an instance of the unit
/// per block device, bound to the device, which runs a `refence` at the
/// device's every `change` and at its removal, outside udevd's seccomp
/// filter, and a failure powers off.
pub const REVOCATION: [&str; 2] =
    ["udev/rules.d/90-nails-refence.rules", "systemd/system.control/nails-refence@.service"];

/// What `unfence` relies on in the unit, each a line by its start and its
/// end: its stop and its reload come from the device's, a failure powers
/// off, and a `refence` runs at a reload (the device's `change`: a changed
/// medium), at the stop and after any stop. The reload's command carries
/// `-`: a stop that comes while it runs ends it by a signal, which would
/// otherwise count as the unit's failure and power off at an unplug.
pub const RELIED_ON: [(&str, &str); 6] = [
    ("StopPropagatedFrom=dev-%i.device", ""),
    ("ReloadPropagatedFrom=dev-%i.device", ""),
    ("FailureAction=poweroff-force", ""),
    ("ExecReload=-/", " refence"),
    ("ExecStop=/", " refence"),
    ("ExecStopPost=/", " refence"),
];

/// Refuse unless the revocation is in place: without it a removed disk's
/// number would stay open for the next disk there. A unit without a line of
/// [`RELIED_ON`], as an older nails-init wrote it, refuses too: with it a
/// changed medium would stay open.
fn revocation(places: &Places) -> Result<(), Refusal> {
    let missing = |path: &str, what: &str| {
        Refusal::new("media-revoke", format!("the revocation is not in place: /run/{path} {what}"))
    };
    for path in REVOCATION {
        let file = nails_sys::nomount::runtime_file_type(&places.run.join(path));
        if !matches!(file, Ok(Some(rustix::fs::FileType::RegularFile))) {
            return Err(missing(path, "is missing"));
        }
    }
    let [_, unit] = REVOCATION;
    let text = std::fs::read_to_string(places.run.join(unit))
        .map_err(|e| missing(unit, &format!("cannot be read: {e}")))?;
    let held = |(start, end): &(&str, &str)| {
        text.lines().any(|line| line.starts_with(start) && line.ends_with(end))
    };
    if !RELIED_ON.iter().all(held) {
        return Err(missing(unit, "is not this version's"));
    }
    Ok(())
}

/// The warning `unfence` prints once the disk is open.
pub const WARNING: &str = "warning: files saved on this disk leave this session: anyone who reads the disk later reads them";

/// The disk `id` names among `present`, refused unless it holds that
/// identity, came after the session's start (`entry`) and is a removable
/// medium.
fn named(present: &[Disk], id: Identity, entry: u64) -> Result<&Disk, Refusal> {
    let disk = present.iter().find(|disk| disk.id.dev == id.dev);
    let Some(disk) = disk.filter(|disk| disk.id == id) else {
        return Err(Refusal::new(
            "media-changed",
            format!("no disk {id} is here now: list the disks again"),
        ));
    };
    match state(disk, entry, &[]) {
        State::Entry => Err(Refusal::new(
            "media-entry",
            format!("{id} was here when the session started, and stays closed"),
        )),
        State::Fixed => Err(Refusal::new(
            "media-fixed",
            format!("{id} is no USB disk and no SD card, and stays closed"),
        )),
        State::Fenced | State::Unfenced => Ok(disk),
    }
}

/// `unfence <identity>`: open the disk named, which must have come during
/// the session, be a removable medium, hold one, and still hold that
/// identity once the kernel has looked at it; the words to print.
pub fn unfence(places: &Places, fence: &impl Fence, text: &str) -> Result<Vec<String>, Refusal> {
    let entry = session(places)?;
    revocation(places)?;
    let Some(id) = Identity::parse(text) else {
        return Err(Refusal::new(
            "media-identity",
            format!("{text} is no <major>:<minor>:<diskseq>"),
        ));
    };
    let sys = places.sysfs();
    if matches!(sys.parent(id.dev), Ok(Some(_))) {
        return Err(Refusal::new(
            "media-partition",
            format!("{} is a partition: name its disk", id.dev),
        ));
    }
    // What is refused whatever the list holds needs no list, and makes none.
    named(&disks(places)?, id, entry)?;
    let mut opened = Opened::lock(&places.list).map_err(|e| unreadable(LIST, e))?;
    // Read again under the lock, which every refence takes too: this one
    // reading decides both whether the disk named may open and which of the
    // others stay open, and no refence runs between it and the fence's
    // change.
    let present = disks(places)?;
    let disk = named(&present, id, entry)?;
    // An open again records the size now.
    let mut held: Vec<Held> = opened.held.iter().copied().filter(|held| held.id != id).collect();
    held.push(Held { id, bytes: disk.bytes });
    let (kept, numbers) = still_open(places, entry, &held, &present)?;
    let wider = policy(places, &numbers)?;
    // The list first: a list that names a disk the program does not open
    // shows it open until the next refence, never the other way round.
    let before = opened.held.clone();
    opened.store(&kept).map_err(|e| unreadable(LIST, e))?;
    if let Err(e) = fence.replace(&wider) {
        let restored = opened.store(&before);
        return Err(Refusal::new(
            "media-fence",
            format!(
                "the fence did not change, {id} stays closed: {e}{}",
                match restored {
                    Ok(()) => String::new(),
                    Err(e) => format!(" (and {LIST} was not restored: {e})"),
                }
            ),
        ));
    }
    let node = nodes(places, fence, &numbers, true).and_then(|()| node_of(places, id.dev));
    // The first open of the disk since the kernel last looked at it: a
    // medium changed in the meantime gets its new sequence number now, and
    // the size is read again. What is there after it is what stays open. A
    // node that was not made is told below, once the disks are read again.
    let mut words = Vec::new();
    if let Ok(node) = &node {
        fence.look(node);
        // The fence denied the kernel's own look at the partition table when
        // the disk came, and the open repeats it for exchangeable media only.
        if matches!(partitions(places, id), Ok(shown) if shown.is_empty())
            && let Err(e) = fence.rescan(node, id)
        {
            words.push(match e.kind() {
                io::ErrorKind::ResourceBusy => {
                    format!("{id} is in use as a whole disk, so no partition was looked for")
                }
                _ => format!("the partitions of {id} were not looked for: {e}"),
            });
        }
    }
    let present = disks(places)?;
    // The size the disk named has now: none when another medium took its
    // place, 0 when it holds none.
    let now = present.iter().find(|disk| disk.id == id).map(|disk| disk.bytes);
    let held: Vec<Held> = kept
        .iter()
        .filter_map(|held| match now {
            _ if held.id != id => Some(*held),
            Some(bytes) if bytes > 0 => Some(Held { id, bytes }),
            _ => None,
        })
        .collect();
    let (kept, settled) = still_open(places, entry, &held, &present)?;
    if settled != numbers {
        // What the open showed: the disk named is closed again (an empty
        // reader would take the next medium with no question), a partition
        // of it came, or another opened disk went. Should the fence not
        // change here, the kernel's event of a changed medium starts a
        // refence, which powers off when it cannot close the disk either.
        let follows = policy(places, &settled)?;
        fence.replace(&follows).map_err(|e| {
            Refusal::new("media-fence", format!("the fence did not follow the open of {id}: {e}"))
        })?;
    }
    opened.store(&kept).map_err(|e| unreadable(LIST, e))?;
    let Some(open) = kept.iter().find(|held| held.id == id) else {
        return Err(match now {
            Some(0) => Refusal::new(
                "media-empty",
                format!(
                    "{id} holds no medium, and is closed again: put one in, then list the disks again"
                ),
            ),
            _ => Refusal::new(
                "media-changed",
                format!("{id} changed as it was opened, and is closed again: list the disks again"),
            ),
        });
    };
    // A partition the open showed has no node yet.
    node.and_then(|_| nodes(places, fence, &settled, false)).map_err(|e| {
        Refusal::new("media-node", format!("{id} is open, but a node in /dev was not made: {e}"))
    })?;
    // The same reminder `media` and the window's question show: the choice
    // is made, but a disk that was there before can pass both tests.
    let disk = format!("{id} {} {}", open.bytes, disk.name);
    Ok([vec![disk], words, vec![WARNING.to_string(), ADVICE.to_string()]].concat())
}

/// `refence`: keep open only the opened disks still present with their
/// identity and size, with their partitions present now. Nothing ever
/// opened needs nothing. An error here must power off (`entry.rs`).
pub fn refence(places: &Places, fence: &impl Fence) -> Result<(), Refusal> {
    let entry = session(places)?;
    match nails_sys::nomount::runtime_file_type(&places.list) {
        Ok(None) => return Ok(()),
        Err(e) => return Err(unreadable(LIST, e)),
        Ok(Some(_)) => {}
    }
    let mut opened = Opened::lock(&places.list).map_err(|e| unreadable(LIST, e))?;
    let held = opened.held.clone();
    let (kept, numbers) = still_open(places, entry, &held, &disks(places)?)?;
    let policy = policy(places, &numbers)?;
    fence
        .replace(&policy)
        .map_err(|e| Refusal::new("media-fence", format!("the fence did not change: {e}")))?;
    // A partition that came after the unfence has no node either. A node
    // that cannot be made leaves the fence as it is: no power-off.
    match nodes(places, fence, &numbers, false) {
        Ok(()) | Err(_) => {}
    }
    opened.store(&kept).map_err(|e| unreadable(LIST, e))
}

/// The unit's `refence`, in a session only: any error after the session is
/// known powers off, since a fence that cannot shrink to what still holds
/// keeps a gone disk's number open for the next disk there. The words come
/// only when the power-off returned.
pub fn refence_or_off<P: Power + Clone + Send + 'static>(
    places: &Places,
    fence: &impl Fence,
    power: &P,
) -> Result<(), Refusal> {
    session(places)?;
    refence(places, fence).map_err(|refusal| {
        let error = crate::power::panic_off(power);
        Refusal::new("media-fence", format!("{refusal}; the power-off returned: {error}"))
    })
}

#[cfg(test)]
#[path = "media_tests.rs"]
mod tests;
