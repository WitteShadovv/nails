// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Removable media in a session: `media` lists the disks, `unfence` opens
//! one disk that came during the session to the session's programs, and
//! `refence`, which the session's udev runs at every block device's `add`
//! and `remove`, takes away what no longer holds.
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
//! twice in one boot, so a number that a different disk took later shows a
//! different identity. A disk is present at the session's start when its
//! sequence number is below that of the session's root, the device-mapper
//! device `nails-root`, which nails-init made before it fenced: such a disk,
//! the volume's own disk among them, is never opened. No record is written
//! for it, and nothing in the session can make a device-mapper device, so
//! the root's number stays the mark.
//!
//! The opened identities are kept in one file in `/run` (RAM), under a lock.
//! `refence` keeps of them only the disks still present with the same
//! sequence number, and opens each one's partitions present then. A
//! `refence` that cannot replace the program powers off (`main.rs`): a
//! removed disk's number could otherwise stay open for the next disk.

use crate::Refusal;
use crate::power::Power;
use nails_fence::devices::{self, Majors};
use nails_fence::program::{self, Policy, Rule, Verdict};
use nails_fence::sysfs::{DevNum, Sysfs};
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};

/// The device-mapper name of the session's root, as nails-init makes it.
pub const ROOT_NAME: &str = "nails-root";

/// The file of the opened identities, one per line.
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

/// What a disk is to the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Present at the session's start: never opened.
    Entry,
    /// Came later, closed.
    Fenced,
    /// Came later, opened.
    Unfenced,
}

impl State {
    /// The word `media` prints.
    pub fn word(self) -> &'static str {
        match self {
            Self::Entry => "entry",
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
    /// The opened identities' file ([`LIST`]).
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
    /// Make the block node `path` of `dev`, root's only, unless one is
    /// there. The kernel's devtmpfs makes no node of a disk plugged in
    /// while the fence denied it (its `mknod` passes the device program
    /// too), so `unfence` makes it.
    fn node(&self, path: &Path, dev: DevNum) -> io::Result<()>;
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

    fn node(&self, path: &Path, dev: DevNum) -> io::Result<()> {
        use rustix::fs::{CWD, FileType, Mode, makedev, mknodat};
        let made = mknodat(
            CWD,
            path,
            FileType::BlockDevice,
            Mode::from_raw_mode(0o600),
            makedev(dev.major, dev.minor),
        );
        match made {
            Ok(()) | Err(rustix::io::Errno::EXIST) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Make the node in `/dev` of each of `numbers` (an opened disk and its
/// partitions), named as the kernel names it, and ask udev to take each in
/// again (`change`), so its rules give the node its owner and links and a
/// desktop's disk service sees the disk.
fn nodes(places: &Places, fence: &impl Fence, numbers: &[DevNum]) -> io::Result<()> {
    for dev in numbers {
        let sys = places.sys.join("dev/block").join(dev.to_string());
        let target = std::fs::read_link(&sys)?;
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| io::Error::other(format!("{dev} has no name")))?
            .replace('!', "/");
        fence.node(&places.dev.join(name), *dev)?;
        std::fs::write(sys.join("uevent"), "change")?;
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

/// A disk: its identity, size in bytes and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Its identity.
    pub id: Identity,
    /// Its size in bytes.
    pub bytes: u64,
    /// Vendor and model, printable ASCII, `-` for none.
    pub name: String,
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
                if !nails_teardown::nomount::try_exists(&dir.join("dev"))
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
    if !nails_teardown::nomount::try_exists(&dir.join("device"))
        .map_err(|e| unreadable("disks", e))?
    {
        return Ok(None);
    }
    let sectors = sys.number(dev, "size").map_err(|e| unreadable(&format!("{dev}"), e))?;
    let model = |name: &str| match std::fs::read_to_string(dir.join("device").join(name)) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(unreadable(&format!("{dev}'s {name}"), e)),
    };
    let name = printable(&format!("{} {}", model("vendor")?, model("model")?));
    let id = Identity { dev, seq: seq(&sys, dev)? };
    Ok(Some(Disk { id, bytes: sectors.saturating_mul(512), name }))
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
        if nails_teardown::nomount::file_type(&path, false).map_err(fail)?
            == Some(rustix::fs::FileType::Directory)
            && nails_teardown::nomount::try_exists(&path.join("partition")).map_err(fail)?
        {
            match Sysfs::dev_in(&path) {
                Ok(dev) => found.push(dev),
                Err(_)
                    if !nails_teardown::nomount::try_exists(&path.join("dev")).map_err(fail)? => {}
                Err(e) => return Err(fail(e)),
            }
        }
    }
    Ok(found)
}

/// The opened identities' file, opened and locked for the whole verb.
pub struct Opened {
    file: std::fs::File,
    /// The identities it holds.
    pub ids: Vec<Identity>,
}

impl Opened {
    /// Open and lock the file at `path`, made root's only (0600) when
    /// missing, and read it. A line that is no identity is an error.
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
        let ids = text
            .lines()
            .map(|line| Identity::parse(line).ok_or_else(|| io::Error::other(line.to_string())))
            .collect::<io::Result<_>>()?;
        Ok(Self { file, ids })
    }

    /// Write `ids` in the place of the file's lines.
    pub fn store(&mut self, ids: &[Identity]) -> io::Result<()> {
        let text: String = ids.iter().map(|id| format!("{id}\n")).collect();
        self.file.set_len(0)?;
        self.file.rewind()?;
        self.file.write_all(text.as_bytes())?;
        self.file.sync_data()?;
        self.ids = ids.to_vec();
        Ok(())
    }
}

/// The state of `disk` in a session whose root has the sequence number
/// `entry`, with `opened` the opened identities.
pub fn state(disk: &Disk, entry: u64, opened: &[Identity]) -> State {
    if disk.id.seq < entry {
        State::Entry
    } else if opened.contains(&disk.id) {
        State::Unfenced
    } else {
        State::Fenced
    }
}

/// `media`: one line per disk, `media <identity> <state> <bytes> <name>`.
pub fn media(places: &Places) -> Result<Vec<String>, Refusal> {
    let entry = session(places)?;
    let opened = match nails_teardown::nomount::file_type(&places.list, false) {
        Ok(None) => Vec::new(),
        Err(e) => return Err(unreadable(LIST, e)),
        Ok(Some(_)) => Opened::lock(&places.list).map_err(|e| unreadable(LIST, e))?.ids,
    };
    let lines = disks(places)?
        .iter()
        .map(|disk| {
            let state = state(disk, entry, &opened).word();
            format!("media {} {state} {} {}", disk.id, disk.bytes, disk.name)
        })
        .collect();
    Ok(lines)
}

/// The identities of `opened` still present with the same sequence number
/// and come after the session's start (`entry`), and their numbers with
/// every partition present now.
fn still_open(
    places: &Places,
    entry: u64,
    opened: &[Identity],
) -> Result<(Vec<Identity>, Vec<DevNum>), Refusal> {
    let present = disks(places)?;
    let kept: Vec<Identity> = opened
        .iter()
        .copied()
        .filter(|id| id.seq >= entry && present.iter().any(|disk| disk.id == *id))
        .collect();
    let mut numbers = Vec::new();
    for id in &kept {
        numbers.push(id.dev);
        numbers.extend(partitions(places, *id)?);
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
    let mut policy = program::hidden_session(&majors, &[places.root], &tpm);
    policy.block.extend(open.iter().map(|dev| Rule(dev.major, Some(dev.minor), Verdict::Allow)));
    Ok(policy)
}

/// The revocation's rule and unit below `/run`, which nails-init's posture
/// writes (`nails-init/src/posture.rs`, `REFENCE_RULE` and `REFENCE_UNIT`; a
/// test holds the two equal): udev asks systemd for a `refence` per block
/// device, bound to the device, so it runs again at the removal, outside
/// udevd's seccomp filter, and a failure powers off.
pub const REVOCATION: [&str; 2] =
    ["udev/rules.d/90-nails-refence.rules", "systemd/system.control/nails-refence@.service"];

/// Refuse unless the revocation is in place: without it a removed disk's
/// number would stay open for the next disk there.
fn revocation(places: &Places) -> Result<(), Refusal> {
    for path in REVOCATION {
        let file = nails_teardown::nomount::file_type(&places.run.join(path), false);
        if !matches!(file, Ok(Some(rustix::fs::FileType::RegularFile))) {
            return Err(Refusal::new(
                "media-revoke",
                format!("the revocation is not in place: /run/{path} is missing"),
            ));
        }
    }
    Ok(())
}

/// The warning `unfence` prints once the disk is open.
pub const WARNING: &str = "warning: files saved on this disk leave this session: anyone who reads the disk later reads them";

/// `unfence <identity>`: open the disk named, which must have come during
/// the session and still hold that identity; the words to print.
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
    let disk = disks(places)?.into_iter().find(|disk| disk.id.dev == id.dev);
    let Some(disk) = disk.filter(|disk| disk.id == id) else {
        return Err(Refusal::new(
            "media-changed",
            format!("no disk {id} is here now: list the disks again"),
        ));
    };
    if state(&disk, entry, &[]) == State::Entry {
        return Err(Refusal::new(
            "media-entry",
            format!("{id} was here when the session started, and stays closed"),
        ));
    }
    let mut opened = Opened::lock(&places.list).map_err(|e| unreadable(LIST, e))?;
    let mut ids = opened.ids.clone();
    if !ids.contains(&id) {
        ids.push(id);
    }
    let (kept, numbers) = still_open(places, entry, &ids)?;
    let policy = policy(places, &numbers)?;
    // The list first: a list that names a disk the program does not open
    // shows it open until the next refence, never the other way round.
    let before = opened.ids.clone();
    opened.store(&kept).map_err(|e| unreadable(LIST, e))?;
    if let Err(e) = fence.replace(&policy) {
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
    nodes(places, fence, &numbers).map_err(|e| {
        Refusal::new("media-node", format!("{id} is open, but its node in /dev was not made: {e}"))
    })?;
    Ok(vec![format!("{id} {}", disk.name), WARNING.to_string()])
}

/// `refence`: keep open only the opened disks still present with their
/// identity, with their partitions present now. Nothing ever opened needs
/// nothing. An error here must power off (`main.rs`).
pub fn refence(places: &Places, fence: &impl Fence) -> Result<(), Refusal> {
    let entry = session(places)?;
    match nails_teardown::nomount::file_type(&places.list, false) {
        Ok(None) => return Ok(()),
        Err(e) => return Err(unreadable(LIST, e)),
        Ok(Some(_)) => {}
    }
    let mut opened = Opened::lock(&places.list).map_err(|e| unreadable(LIST, e))?;
    let ids = opened.ids.clone();
    let (kept, numbers) = still_open(places, entry, &ids)?;
    let policy = policy(places, &numbers)?;
    fence
        .replace(&policy)
        .map_err(|e| Refusal::new("media-fence", format!("the fence did not change: {e}")))?;
    // A partition that came after the unfence has no node either. A node
    // that cannot be made leaves the fence as it is: no power-off.
    match nodes(places, fence, &numbers) {
        Ok(()) | Err(_) => {}
    }
    opened.store(&kept).map_err(|e| unreadable(LIST, e))
}

/// udev's `refence`, in a session only: any error after the session is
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
