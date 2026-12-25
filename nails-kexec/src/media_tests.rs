// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_fence::limit::Limited;
use nails_fence::program::Verdict;
use std::cell::RefCell;
use std::os::unix::fs::{FileTypeExt, MetadataExt, symlink};
use std::sync::{Arc, Mutex};

const DEVICES: &str =
    "Character devices:\n  1 mem\n 21 sg\n\nBlock devices:\n  7 loop\n  8 sd\n252 device-mapper\n";

/// What sits above a fake disk in sysfs: the devices from its own up, each
/// a directory with the `subsystem` link the kernel gives it.
#[derive(Debug, Clone, Copy)]
enum Below {
    /// Nothing: a device-mapper device.
    Nothing,
    /// A USB interface, as usb-storage and UAS make it.
    Usb,
    /// A SATA port, which has no bus of its own.
    Sata,
    /// A SCSI host on a PCI function (a SAS or RAID controller).
    ScsiOnPci,
    /// A SCSI host on a virtio device.
    VirtioScsi,
    /// An NVMe controller.
    Nvme,
    /// A virtio disk.
    Virtio,
    /// A memory card of this type.
    Card(&'static str),
    /// Hardware with no `subsystem` link at all, in a directory named as a
    /// USB port's.
    Unread,
}

impl Below {
    /// The directories from the top down to the disk's device, each with
    /// its bus ("" for none), and the card's type.
    fn chain(self) -> (Vec<(&'static str, &'static str)>, Option<&'static str>) {
        let scsi = [("host6", "scsi"), ("target6:0:0", "scsi"), ("6:0:0:0", "scsi")];
        let on = |above: &[(&'static str, &'static str)]| {
            (above.iter().copied().chain(scsi).collect(), None)
        };
        match self {
            Self::Nothing => (Vec::new(), None),
            Self::Usb => {
                on(&[("pci0", "pci"), ("usb1", "usb"), ("1-1", "usb"), ("1-1:1.0", "usb")])
            }
            Self::Sata => on(&[("pci0", "pci"), ("ata1", "")]),
            Self::ScsiOnPci => on(&[("pci0", "pci")]),
            Self::VirtioScsi => on(&[("pci0", "pci"), ("virtio1", "virtio")]),
            Self::Nvme => (vec![("pci0", "pci"), ("nvme", ""), ("nvme0", "nvme")], None),
            Self::Virtio => (vec![("pci0", "pci"), ("virtio1", "virtio")], None),
            Self::Card(kind) => (
                vec![("pci0", "pci"), ("mmc_host", ""), ("mmc0", ""), ("mmc0:aaaa", "mmc")],
                Some(kind),
            ),
            Self::Unread => (vec![("usb1", ""), ("1-1:1.0", ""), ("6:0:0:0", "")], None),
        }
    }
}

/// The revocation as nails-init's posture writes it: each file's path below
/// `/run` and its text.
const POSTURE: [(&str, &str); 2] =
    [nails_init::posture::REFENCE_RULE, nails_init::posture::REFENCE_UNIT];

/// A partition `name` of the fake disk at `disk`, linked from `dev/block`
/// of the fake sysfs `sys`.
fn partition(sys: &Path, disk: &Path, name: &str, dev: &str) {
    let dir = disk.join(name);
    std::fs::create_dir(&dir).expect("partition dir");
    std::fs::write(dir.join("dev"), format!("{dev}\n")).expect("dev");
    std::fs::write(dir.join("partition"), "1\n").expect("partition");
    symlink(&dir, sys.join("dev/block").join(dev)).expect("dev link");
}

/// A fake sysfs and `/proc/devices` in a temporary directory.
struct Fake {
    dir: tempfile::TempDir,
}

impl Fake {
    /// A session whose root is 252:1 with disk sequence number 10, an entry
    /// disk 8:0 on SATA (sequence 3) and a USB stick 8:16 (sequence 12) with
    /// one partition.
    fn session() -> Self {
        let fake = Self { dir: tempfile::tempdir().expect("a temporary directory") };
        std::fs::create_dir_all(fake.sys().join("dev/block")).expect("dev/block");
        std::fs::create_dir_all(fake.sys().join("block")).expect("block");
        std::fs::write(fake.dir.path().join("devices"), DEVICES).expect("devices");
        let root = fake.device("dm-1", "252:1", 10, Below::Nothing);
        std::fs::create_dir(root.join("dm")).expect("dm");
        std::fs::write(root.join("dm/name"), "nails-root\n").expect("dm name");
        for (path, text) in POSTURE {
            let path = fake.dir.path().join("run").join(path);
            std::fs::create_dir_all(path.parent().expect("a folder")).expect("run");
            std::fs::write(path, text).expect("the revocation");
        }
        fake.device("sda", "8:0", 3, Below::Sata);
        let stick = fake.device("sdb", "8:16", 12, Below::Usb);
        std::fs::write(stick.join("device/vendor"), "ACME    \n").expect("vendor");
        std::fs::write(stick.join("device/model"), "Stick\u{7}  2\n").expect("model");
        fake.partition(&stick, "sdb1", "8:17");
        fake
    }

    fn sys(&self) -> PathBuf {
        self.dir.path().join("sys")
    }

    /// A whole disk's directory, linked from `block` and `dev/block`, with
    /// its `device` link to the last of the devices `below` names, which
    /// are made in a directory of the disk's own.
    fn device(&self, name: &str, dev: &str, seq: u64, below: Below) -> PathBuf {
        let dir = self.sys().join("devices").join(name);
        std::fs::create_dir_all(&dir).expect("device dir");
        std::fs::write(dir.join("dev"), format!("{dev}\n")).expect("dev");
        std::fs::write(dir.join("size"), "2048\n").expect("size");
        std::fs::write(dir.join("diskseq"), format!("{seq}\n")).expect("diskseq");
        let (chain, card) = below.chain();
        let mut at = self.sys().join("hardware").join(name);
        for (part, bus) in &chain {
            at = at.join(part);
            std::fs::create_dir_all(&at).expect("a device above");
            if !bus.is_empty() {
                symlink(self.sys().join("bus").join(bus), at.join("subsystem")).expect("bus");
            }
        }
        if !chain.is_empty() {
            if let Some(kind) = card {
                std::fs::write(at.join("type"), format!("{kind}\n")).expect("type");
            }
            symlink(&at, dir.join("device")).expect("device");
        }
        symlink(&dir, self.sys().join("block").join(name)).expect("block link");
        symlink(&dir, self.sys().join("dev/block").join(dev)).expect("dev link");
        dir
    }

    fn partition(&self, disk: &Path, name: &str, dev: &str) {
        partition(&self.sys(), disk, name, dev);
    }

    /// Take the disk `name` away, as an unplug does.
    fn unplug(&self, name: &str, dev: &str) {
        std::fs::remove_file(self.sys().join("block").join(name)).expect("block link");
        std::fs::remove_file(self.sys().join("dev/block").join(dev)).expect("dev link");
        std::fs::remove_dir_all(self.sys().join("devices").join(name)).expect("device dir");
        std::fs::remove_dir_all(self.sys().join("hardware").join(name)).expect("hardware");
    }

    /// A late disk 8:32 (sequence 14) with `below` above it.
    fn late(&self, below: Below) -> PathBuf {
        self.device("sdc", "8:32", 14, below)
    }

    fn places(&self) -> Places {
        Places {
            sys: self.sys(),
            devices: self.dir.path().join("devices"),
            list: self.dir.path().join("fence-open"),
            root: DevNum { major: 252, minor: 1 },
            run: self.dir.path().join("run"),
            dev: self.dir.path().join("dev"),
        }
    }

    fn list(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("fence-open")).expect("the list")
    }
}

/// A fence that records each policy, or fails, and each node it made: a
/// node asked for again is there already. At its look at a node it runs
/// `at_look`, which changes the fake sysfs as a kernel does that finds
/// another medium, another size or a partition at the open.
#[derive(Default)]
struct Recorder {
    fail: bool,
    policies: RefCell<Vec<Policy>>,
    nodes: RefCell<Vec<(PathBuf, DevNum)>>,
    looks: RefCell<Vec<PathBuf>>,
    at_look: Option<Box<dyn Fn()>>,
    /// The disks whose partition table was asked for, and what it shows.
    rescans: RefCell<Vec<(PathBuf, Identity)>>,
    at_rescan: Option<Box<dyn Fn() -> io::Result<()>>>,
    /// Whether no node can be made, and what the fake sysfs turns into
    /// while the nodes are asked for.
    fail_node: bool,
    at_node: Option<Box<dyn Fn()>>,
}

/// A fence whose look writes `text` to `file`, an attribute of a fake disk.
fn finds(file: PathBuf, text: &'static str) -> Recorder {
    let at_look: Box<dyn Fn()> =
        Box::new(move || std::fs::write(&file, text).expect("the kernel's new reading"));
    Recorder { at_look: Some(at_look), ..Recorder::default() }
}

impl Fence for Recorder {
    fn replace(&self, policy: &Policy) -> io::Result<()> {
        if self.fail {
            return Err(io::Error::other("refused"));
        }
        self.policies.borrow_mut().push(policy.clone());
        Ok(())
    }

    fn node(&self, path: &Path, dev: DevNum) -> io::Result<bool> {
        if let Some(found) = &self.at_node {
            found();
        }
        if self.fail_node {
            return Err(io::Error::other("no node"));
        }
        let node = (path.to_path_buf(), dev);
        if self.nodes.borrow().contains(&node) {
            return Ok(false);
        }
        self.nodes.borrow_mut().push(node);
        Ok(true)
    }

    fn look(&self, path: &Path) {
        self.looks.borrow_mut().push(path.to_path_buf());
        if let Some(found) = &self.at_look {
            found();
        }
    }

    fn rescan(&self, path: &Path, id: Identity) -> io::Result<()> {
        self.rescans.borrow_mut().push((path.to_path_buf(), id));
        self.at_rescan.as_ref().map_or(Ok(()), |found| found())
    }
}

impl Recorder {
    fn last(&self) -> Policy {
        self.policies.borrow().last().cloned().expect("a replaced program")
    }
}

/// The disks' lines of `media`, without the advice after them.
fn listed(fake: &Fake) -> Vec<String> {
    let lines = media(&fake.places()).expect("the list");
    lines.into_iter().filter(|line| line.starts_with("media ")).collect()
}

fn open(policy: &Policy, major: u32, minor: u32) -> bool {
    policy.verdict(program::DEV_BLOCK, major, minor) == Verdict::Allow
}

#[test]
fn identities_parse_strictly() {
    let id = Identity::parse("8:16:12").expect("an identity");
    assert_eq!(id, Identity { dev: DevNum { major: 8, minor: 16 }, seq: 12 });
    assert_eq!(id.to_string(), "8:16:12");
    for wrong in
        ["", "8:16", "8:16:", "8:16:x", "8:16:+1", "8:16:-1", "a:16:1", " 8:16:1", "8:16:1:2"]
    {
        assert_eq!(Identity::parse(wrong), None, "{wrong:?}");
    }
}

#[test]
fn names_are_printable_ascii_on_one_line() {
    assert_eq!(printable("ACME    \n Stick\u{7}  2\n"), "ACME Stick? 2");
    assert_eq!(printable(" \n"), "-");
    assert_eq!(printable("caf\u{e9}"), "caf?");
}

#[test]
fn a_person_reads_names_sizes_and_the_line_that_opens_a_disk() {
    let disk = |minor, name: &str| Disk {
        id: Identity { dev: DevNum { major: 8, minor }, seq: 9 },
        bytes: 32_010_928_128,
        name: name.to_string(),
        removable: true,
    };
    let fixed = [(disk(0, "Samsung"), State::Entry), (disk(16, "WD"), State::Fixed)];
    assert_eq!(
        for_a_person(&fixed),
        [
            "Samsung, 32.0 GB: closed: it was here when the session started",
            "WD, 32.0 GB: closed: it is no removable disk",
        ]
    );
    let sticks = [(disk(32, "SanDisk"), State::Fenced), (disk(48, "Kingston"), State::Unfenced)];
    assert_eq!(
        for_a_person(&sticks),
        [
            "SanDisk, 32.0 GB: closed: `unfence 8:32:9` opens it",
            "Kingston, 32.0 GB: open to this session",
            ADVICE_SAID,
        ]
    );
    assert_eq!(for_a_person(&[]), ["No disk is here."]);
}

#[test]
fn media_lists_the_disks_with_their_state() {
    let fake = Fake::session();
    let lines = listed(&fake);
    assert_eq!(
        lines,
        ["media 8:0:3 entry 1048576 -", "media 8:16:12 fenced 1048576 ACME Stick? 2"]
    );
    assert!(!fake.places().list.exists(), "media writes no list");
}

#[test]
fn media_says_to_open_only_a_disk_plugged_in_while_one_can_be_opened() {
    let fake = Fake::session();
    let lines = media(&fake.places()).expect("the list");
    assert_eq!(lines.len(), 3);
    assert_eq!(lines.last().map(String::as_str), Some(ADVICE));
    // With the stick open and with no stick, nothing is left to open.
    unfence(&fake.places(), &Recorder::default(), "8:16:12").expect("opened");
    assert!(!media(&fake.places()).expect("the list").contains(&ADVICE.to_string()));
    let fake = Fake::session();
    fake.unplug("sdb", "8:16");
    assert_eq!(media(&fake.places()).expect("the list"), ["media 8:0:3 entry 1048576 -"]);
}

#[test]
fn a_removable_disk_shows_the_mark_of_its_serial_number() {
    // The standard vectors of the 32-bit FNV-1a hash.
    assert_eq!(mark(""), "#811c9dc5");
    assert_eq!(mark("a"), "#e40c292c");
    assert_eq!(mark("foobar"), "#bf9cf968");
    let fake = Fake::session();
    let usb = fake.sys().join("hardware/sdb/pci0/usb1/1-1/serial");
    std::fs::write(usb, "foobar\n").expect("serial");
    // A serial number above a disk that is no removable medium is not shown.
    std::fs::write(fake.sys().join("hardware/sda/pci0/serial"), "foobar\n").expect("serial");
    assert_eq!(
        listed(&fake),
        ["media 8:0:3 entry 1048576 -", "media 8:16:12 fenced 1048576 ACME Stick? 2 #bf9cf968"]
    );
    let words = unfence(&fake.places(), &Recorder::default(), "8:16:12").expect("opened");
    assert_eq!(words, ["8:16:12 1048576 ACME Stick? 2 #bf9cf968", WARNING, ADVICE]);
    // A memory card has a name and a serial number of its own.
    let card = fake.late(Below::Card("SD"));
    std::fs::write(card.join("device/name"), "SD32G\n").expect("name");
    std::fs::write(card.join("device/serial"), "a\n").expect("serial");
    assert_eq!(
        listed(&fake).last().map(String::as_str),
        Some("media 8:32:14 fenced 1048576 SD32G #e40c292c")
    );
}

#[test]
fn outside_a_session_every_verb_refuses() {
    let fake = Fake::session();
    let mut places = fake.places();
    places.root = DevNum { major: 8, minor: 0 };
    let recorder = Recorder::default();
    assert_eq!(media(&places).expect_err("refused").id, "not-session");
    assert_eq!(unfence(&places, &recorder, "8:16:12").expect_err("refused").id, "not-session");
    let power = Off::default();
    assert_eq!(refence_or_off(&places, &recorder, &power).expect_err("refused").id, "not-session");
    assert!(recorder.policies.borrow().is_empty());
    assert!(power.acts.lock().expect("acts").is_empty(), "no power-off outside a session");
}

#[test]
fn a_kernel_without_disk_sequence_numbers_refuses() {
    let fake = Fake::session();
    std::fs::remove_file(fake.sys().join("devices/dm-1/diskseq")).expect("diskseq");
    assert_eq!(media(&fake.places()).expect_err("refused").id, "no-diskseq");
}

#[test]
fn unfence_opens_the_stick_and_its_partitions_and_warns() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    let words = unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    assert_eq!(words, ["8:16:12 1048576 ACME Stick? 2", WARNING, ADVICE]);
    let policy = recorder.last();
    assert!(open(&policy, 8, 16) && open(&policy, 8, 17));
    // The device mapper stays denied: no encrypted disk is unlocked there.
    assert_eq!(policy.verdict(program::DEV_CHAR, 10, 236), Verdict::Deny);
    assert!(!open(&policy, 8, 0), "the entry disk stays closed");
    assert!(!open(&policy, 8, 32));
    assert!(open(&policy, 252, 1), "the root stays open");
    assert_eq!(policy.verdict(program::DEV_CHAR, 21, 0), Verdict::Deny, "sg stays closed");
    assert_eq!(fake.list(), "8:16:12 1048576\n");
    let lines = listed(&fake);
    assert_eq!(
        lines.last().map(String::as_str),
        Some("media 8:16:12 unfenced 1048576 ACME Stick? 2")
    );
}

/// Every place a disk can sit at that is no removable medium.
const FIXED: [Below; 9] = [
    Below::Sata,
    Below::ScsiOnPci,
    Below::VirtioScsi,
    Below::Nvme,
    Below::Virtio,
    Below::Card("MMC"),
    Below::Card("SDIO"),
    Below::Card("SDcombo"),
    Below::Unread,
];

#[test]
fn a_disk_found_late_that_is_no_removable_medium_is_listed_fixed_and_never_opened() {
    for below in FIXED {
        let fake = Fake::session();
        fake.late(below);
        let lines = listed(&fake);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("media 8:32:14 fixed 1048576 -"),
            "{below:?}"
        );
        let recorder = Recorder::default();
        let refusal = unfence(&fake.places(), &recorder, "8:32:14").expect_err("refused");
        assert_eq!(refusal.id, "media-fixed", "{below:?}");
        assert!(recorder.policies.borrow().is_empty(), "{below:?}: the fence changed");
        assert!(recorder.nodes.borrow().is_empty(), "{below:?}: a node was made");
        assert!(!fake.places().list.exists(), "{below:?}: a list was written");
    }
}

#[test]
fn a_usb_disk_and_an_sd_card_found_late_can_be_opened() {
    for below in [Below::Usb, Below::Card("SD")] {
        let fake = Fake::session();
        fake.late(below);
        let lines = listed(&fake);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("media 8:32:14 fenced 1048576 -"),
            "{below:?}"
        );
        let recorder = Recorder::default();
        unfence(&fake.places(), &recorder, "8:32:14").expect("opened");
        assert!(open(&recorder.last(), 8, 32), "{below:?}");
    }
}

#[test]
fn a_removable_disk_from_before_the_start_stays_an_entry_disk() {
    for below in [Below::Usb, Below::Card("SD")] {
        let fake = Fake::session();
        fake.device("sdc", "8:32", 4, below);
        let recorder = Recorder::default();
        let refusal = unfence(&fake.places(), &recorder, "8:32:4").expect_err("refused");
        assert_eq!(refusal.id, "media-entry", "{below:?}");
        assert!(recorder.policies.borrow().is_empty());
    }
}

#[test]
fn a_reader_that_holds_no_medium_at_the_open_is_closed_again_and_refused() {
    let fake = Fake::session();
    std::fs::write(fake.sys().join("devices/sdb/size"), "0\n").expect("size");
    let recorder = Recorder::default();
    let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-empty");
    assert_eq!(recorder.policies.borrow().len(), 2, "opened, then closed again");
    assert!(!open(&recorder.last(), 8, 16), "an empty reader is open");
    assert_eq!(fake.list(), "");
}

#[test]
fn a_closed_reader_whose_size_is_stale_opens_once_the_kernel_reads_it() {
    // A card put into a closed reader: sysfs still shows no medium, since
    // the kernel reads the size at an open.
    let fake = Fake::session();
    let size = fake.sys().join("devices/sdb/size");
    std::fs::write(&size, "0\n").expect("size");
    let recorder = finds(size, "2048\n");
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    assert!(open(&recorder.last(), 8, 16));
    assert_eq!(fake.list(), "8:16:12 1048576\n");
    assert_eq!(recorder.policies.borrow().len(), 1, "nothing to follow: one change");
}

#[test]
fn a_partition_the_kernel_finds_at_the_open_is_opened_with_its_node() {
    // The kernel reads a new card's partition table at its first open.
    let fake = Fake::session();
    let (sys, disk) = (fake.sys(), fake.sys().join("devices/sdb"));
    let at_look: Box<dyn Fn()> = Box::new(move || partition(&sys, &disk, "sdb2", "8:18"));
    let recorder = Recorder { at_look: Some(at_look), ..Recorder::default() };
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    let policy = recorder.last();
    assert!(open(&policy, 8, 16) && open(&policy, 8, 17) && open(&policy, 8, 18));
    let dev = fake.places().dev;
    assert!(recorder.nodes.borrow().contains(&(dev.join("sdb2"), DevNum { major: 8, minor: 18 })));
    let uevent = fake.sys().join("dev/block/8:18/uevent");
    assert_eq!(std::fs::read_to_string(uevent).expect("uevent"), "change");
    assert_eq!(fake.list(), "8:16:12 1048576\n");
}

#[test]
fn a_disk_that_shows_no_partition_has_its_table_read_again() {
    // A USB hard disk: the fence denied the kernel's look at its table.
    let fake = Fake::session();
    let disk = fake.late(Below::Usb);
    let sys = fake.sys();
    let at_rescan: Box<dyn Fn() -> io::Result<()>> = Box::new(move || {
        partition(&sys, &disk, "sdc1", "8:33");
        Ok(())
    });
    let recorder = Recorder { at_rescan: Some(at_rescan), ..Recorder::default() };
    let words = unfence(&fake.places(), &recorder, "8:32:14").expect("opened");
    assert_eq!(words.len(), 3, "{words:?}");
    let dev = fake.places().dev;
    let named = (dev.join("sdc"), Identity::parse("8:32:14").expect("an identity"));
    assert_eq!(*recorder.rescans.borrow(), [named], "the disk named, once");
    let policy = recorder.last();
    assert!(open(&policy, 8, 32) && open(&policy, 8, 33) && !open(&policy, 8, 16));
    assert!(recorder.nodes.borrow().contains(&(dev.join("sdc1"), DevNum { major: 8, minor: 33 })));
}

#[test]
fn a_disk_whose_partitions_show_or_that_stays_closed_is_not_read_again() {
    let fake = Fake::session();
    fake.late(Below::Usb);
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    for refused in ["8:0:1", "8:32:13", "8:17:12"] {
        unfence(&fake.places(), &recorder, refused).expect_err("refused");
    }
    let fails = Recorder { fail: true, ..Recorder::default() };
    unfence(&fake.places(), &fails, "8:32:14").expect_err("the fence did not change");
    assert!(recorder.rescans.borrow().is_empty() && fails.rescans.borrow().is_empty());
}

#[test]
fn a_table_that_cannot_be_read_again_is_told_and_leaves_the_disk_open() {
    let fake = Fake::session();
    fake.late(Below::Usb);
    let other = "the partitions of 8:32:14 were not looked for: no answer";
    // What the kernel says of a disk that is mounted whole.
    let mounted = "8:32:14 is in use as a whole disk, so no partition was looked for";
    for (busy, told) in [(false, other), (true, mounted)] {
        let at_rescan: Box<dyn Fn() -> io::Result<()>> = Box::new(move || {
            Err(if busy { rustix::io::Errno::BUSY.into() } else { io::Error::other("no answer") })
        });
        let recorder = Recorder { at_rescan: Some(at_rescan), ..Recorder::default() };
        let words = unfence(&fake.places(), &recorder, "8:32:14").expect("opened");
        assert_eq!(words[1], told);
        assert_eq!(words.len(), 4);
        assert!(open(&recorder.last(), 8, 32));
    }
}

#[test]
fn a_medium_changed_at_the_rescan_is_closed_again() {
    let fake = Fake::session();
    let seq = fake.late(Below::Usb).join("diskseq");
    let at_rescan: Box<dyn Fn() -> io::Result<()>> = Box::new(move || std::fs::write(&seq, "15\n"));
    let recorder = Recorder { at_rescan: Some(at_rescan), ..Recorder::default() };
    let refusal = unfence(&fake.places(), &recorder, "8:32:14").expect_err("refused");
    assert_eq!(refusal.id, "media-changed");
    assert!(!open(&recorder.last(), 8, 32));
}

#[test]
fn the_kernel_is_asked_nothing_of_a_node_that_is_not_the_disk_named() {
    let fake = Fake::session();
    let id = Identity::parse("8:16:12").expect("an identity");
    for other in [fake.places().sys.join("devices/sdb/dev"), PathBuf::from("/dev/null")] {
        let error = Real.rescan(&other, id).expect_err("no disk");
        assert_eq!(error.to_string(), "the node is not 8:16:12", "{}", other.display());
    }
    assert!(Real.rescan(&fake.dir.path().join("missing"), id).is_err());
}

#[test]
fn another_opened_disk_stays_open_when_the_one_named_is_closed_again() {
    let fake = Fake::session();
    fake.late(Below::Usb);
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:32:14").expect("opened");
    let seq = fake.sys().join("devices/sdb/diskseq");
    let changing = finds(seq, "13\n");
    let refusal = unfence(&fake.places(), &changing, "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-changed");
    let policy = changing.last();
    assert!(open(&policy, 8, 32) && !open(&policy, 8, 16));
    assert_eq!(fake.list(), "8:32:14 1048576\n");
}

#[test]
fn opened_disks_parse_strictly() {
    let held = Held::parse("8:16:12 1048576").expect("an opened disk");
    assert_eq!(held.id.to_string(), "8:16:12");
    assert_eq!(held.bytes, 1_048_576);
    assert_eq!(held.to_string(), "8:16:12 1048576");
    for wrong in ["", "8:16:12", "8:16:12 ", "8:16:12 +1", "8:16:12 1 2", "8:16:12  1", "8:16 1"] {
        assert_eq!(Held::parse(wrong), None, "{wrong:?}");
    }
}

#[test]
fn unfence_refuses_entry_disks_partitions_and_changed_identities() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    let places = fake.places();
    let id = |text| unfence(&places, &recorder, text).expect_err("refused").id;
    assert_eq!(id("8:0:3"), "media-entry");
    assert_eq!(id("8:17:12"), "media-partition");
    assert_eq!(id("8:16:13"), "media-changed");
    assert_eq!(id("8:32:20"), "media-changed");
    assert_eq!(id("8:16"), "media-identity");
    // The root itself has no hardware below it and is no disk to open.
    assert_eq!(id("252:1:10"), "media-changed");
    assert!(recorder.policies.borrow().is_empty());
}

#[test]
fn unfence_looks_at_the_disk_once_and_records_the_size_the_kernel_reads_then() {
    // A card put into a closed reader: the size in sysfs is the last
    // card's until an open.
    let fake = Fake::session();
    let size = fake.sys().join("devices/sdb/size");
    let recorder = finds(size, "4096\n");
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    assert_eq!(*recorder.looks.borrow(), [fake.places().dev.join("sdb")]);
    assert_eq!(fake.list(), "8:16:12 2097152\n");
    assert!(open(&recorder.last(), 8, 16));
    // The next refence finds the size that was recorded, and keeps it open.
    refence(&fake.places(), &recorder).expect("refenced");
    assert!(open(&recorder.last(), 8, 16));
    assert_eq!(fake.list(), "8:16:12 2097152\n");
}

#[test]
fn a_medium_found_changed_at_the_open_is_closed_again_and_refused() {
    // The kernel had not looked since the card was changed: its open gives
    // the reader the next sequence number.
    let fake = Fake::session();
    let seq = fake.sys().join("devices/sdb/diskseq");
    let recorder = finds(seq, "13\n");
    let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-changed");
    assert_eq!(recorder.policies.borrow().len(), 2, "opened, then closed again");
    let policy = recorder.last();
    assert!(!open(&policy, 8, 16) && !open(&policy, 8, 17), "the other card is open");
    assert_eq!(fake.list(), "");
}

#[test]
fn an_unfence_again_records_the_size_now() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    std::fs::write(fake.sys().join("devices/sdb/size"), "4096\n").expect("size");
    // Opened again at its new size: the old record does not keep it open.
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened again");
    assert_eq!(fake.list(), "8:16:12 2097152\n");
}

#[test]
fn a_fence_that_does_not_change_leaves_the_list_as_it_was() {
    let fake = Fake::session();
    let recorder = Recorder { fail: true, ..Recorder::default() };
    let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-fence");
    assert_eq!(fake.list(), "");
}

#[test]
fn refence_drops_a_gone_disk_and_a_new_disk_on_its_number() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    fake.unplug("sdb", "8:16");
    std::fs::remove_file(fake.sys().join("dev/block/8:17")).expect("partition link");
    // A different disk on the freed number.
    fake.device("sdb", "8:16", 14, Below::Usb);
    let power = Off::default();
    refence_or_off(&fake.places(), &recorder, &power).expect("refenced");
    let policy = recorder.last();
    assert!(!open(&policy, 8, 16) && !open(&policy, 8, 17));
    assert_eq!(fake.list(), "");
    assert!(power.acts.lock().expect("acts").is_empty());
}

#[test]
fn refence_drops_a_reader_whose_medium_changed() {
    // Another card: the kernel gave the disk the next sequence number.
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    std::fs::write(fake.sys().join("devices/sdb/diskseq"), "13\n").expect("diskseq");
    refence(&fake.places(), &recorder).expect("refenced");
    let policy = recorder.last();
    assert!(!open(&policy, 8, 16) && !open(&policy, 8, 17), "the new card is open");
    assert_eq!(fake.list(), "");
    let lines = listed(&fake);
    assert_eq!(
        lines.last().map(String::as_str),
        Some("media 8:16:13 fenced 1048576 ACME Stick? 2")
    );
}

#[test]
fn refence_drops_a_reader_whose_size_changed_under_the_same_number() {
    // A reader that reports no change of its medium: only the size tells.
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    std::fs::write(fake.sys().join("devices/sdb/size"), "4096\n").expect("size");
    let lines = listed(&fake);
    assert!(lines.last().expect("a line").contains(" fenced "), "{lines:?}");
    refence(&fake.places(), &recorder).expect("refenced");
    assert!(!open(&recorder.last(), 8, 16), "the other medium is open");
    assert_eq!(fake.list(), "");
}

#[test]
fn refence_drops_an_opened_disk_that_is_no_removable_medium() {
    // A list that names a disk `unfence` would never open: an entry disk,
    // and a disk on SATA found late.
    let fake = Fake::session();
    fake.late(Below::Sata);
    std::fs::write(fake.places().list, "8:0:3 1048576\n8:32:14 1048576\n").expect("list");
    let recorder = Recorder::default();
    refence(&fake.places(), &recorder).expect("refenced");
    let policy = recorder.last();
    assert!(!open(&policy, 8, 0) && !open(&policy, 8, 32));
    assert_eq!(fake.list(), "");
}

#[test]
fn refence_asks_udev_only_for_the_nodes_it_made() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    let uevent = |dev: &str| fake.sys().join("dev/block").join(dev).join("uevent");
    for dev in ["8:16", "8:17"] {
        assert_eq!(std::fs::read_to_string(uevent(dev)).expect("uevent"), "change");
        std::fs::write(uevent(dev), "").expect("clear");
    }
    // Nothing new: no event, so a refence that a change started starts none.
    refence(&fake.places(), &recorder).expect("refenced");
    for dev in ["8:16", "8:17"] {
        assert_eq!(std::fs::read_to_string(uevent(dev)).expect("uevent"), "", "{dev}");
    }
    // A partition that came since: its node is made and udev is asked once.
    fake.partition(&fake.sys().join("devices/sdb"), "sdb2", "8:18");
    refence(&fake.places(), &recorder).expect("refenced");
    assert_eq!(std::fs::read_to_string(uevent("8:18")).expect("uevent"), "change");
    assert_eq!(std::fs::read_to_string(uevent("8:16")).expect("uevent"), "");
}

#[test]
fn refence_opens_a_partition_that_came_later() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    fake.partition(&fake.sys().join("devices/sdb"), "sdb2", "8:18");
    refence(&fake.places(), &recorder).expect("refenced");
    assert!(open(&recorder.last(), 8, 18));
    assert_eq!(fake.list(), "8:16:12 1048576\n");
}

#[test]
fn refence_with_nothing_ever_opened_changes_nothing() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    refence(&fake.places(), &recorder).expect("nothing to do");
    assert!(recorder.policies.borrow().is_empty());
}

/// A machine that records its acts and never powers off.
#[derive(Clone, Default)]
struct Off {
    acts: Arc<Mutex<Vec<&'static str>>>,
}

impl Power for Off {
    fn sync(&self) {
        self.acts.lock().expect("acts").push("sync");
    }

    fn power_off(&self) -> io::Error {
        self.acts.lock().expect("acts").push("power-off");
        io::Error::other("fake")
    }
    fn clear_alarm(&self) {}
    fn limit(&self) -> Limited {
        std::sync::mpsc::channel().0
    }
}

#[test]
fn a_refence_that_fails_in_a_session_powers_off() {
    let fake = Fake::session();
    unfence(&fake.places(), &Recorder::default(), "8:16:12").expect("opened");
    let power = Off::default();
    let failing = Recorder { fail: true, ..Recorder::default() };
    let refusal = refence_or_off(&fake.places(), &failing, &power).expect_err("refused");
    assert_eq!(refusal.id, "media-fence");
    assert_eq!(*power.acts.lock().expect("acts"), ["sync", "power-off"]);
    // An unreadable list powers off too.
    std::fs::write(fake.dir.path().join("fence-open"), "not an identity\n").expect("list");
    let power = Off::default();
    refence_or_off(&fake.places(), &Recorder::default(), &power).expect_err("refused");
    assert_eq!(*power.acts.lock().expect("acts"), ["sync", "power-off"]);
    // So does an identity with no size, as an older version wrote it.
    std::fs::write(fake.dir.path().join("fence-open"), "8:16:12\n").expect("list");
    let power = Off::default();
    refence_or_off(&fake.places(), &Recorder::default(), &power).expect_err("refused");
    assert_eq!(*power.acts.lock().expect("acts"), ["sync", "power-off"]);
}

#[test]
fn unfence_refuses_without_the_revocation_in_place() {
    for gone in REVOCATION {
        let fake = Fake::session();
        std::fs::remove_file(fake.places().run.join(gone)).expect("remove");
        let recorder = Recorder::default();
        let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
        assert_eq!(refusal.id, "media-revoke", "{gone}");
        assert!(recorder.policies.borrow().is_empty());
    }
}

#[test]
fn unfence_refuses_a_revocation_that_is_not_this_versions() {
    let [_, unit] = REVOCATION;
    let text = POSTURE[1].1;
    // Without any one line unfence relies on, as an older posture wrote it
    // (no refence at a change of medium, or none after a stop that cut a
    // reload short).
    for (start, end) in RELIED_ON {
        let fake = Fake::session();
        let relied = |line: &&str| line.starts_with(start) && line.ends_with(end);
        assert_eq!(text.lines().filter(relied).count(), 1, "{start}");
        let older: Vec<&str> = text.lines().filter(|line| !relied(line)).collect();
        std::fs::write(fake.places().run.join(unit), older.join("\n")).expect("write");
        let recorder = Recorder::default();
        let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
        assert_eq!(refusal.id, "media-revoke", "{start}");
        assert!(recorder.policies.borrow().is_empty());
    }
    // A line that starts as one relied on and runs something else.
    let fake = Fake::session();
    let other = text.replace(" refence\nExecStop=", " status\nExecStop=");
    assert_ne!(other, text);
    std::fs::write(fake.places().run.join(unit), other).expect("write");
    let refusal = unfence(&fake.places(), &Recorder::default(), "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-revoke");
}

#[test]
fn the_revocation_is_the_one_nails_init_writes() {
    assert_eq!(REVOCATION, [POSTURE[0].0, POSTURE[1].0]);
    let rule = POSTURE[0].1;
    assert!(rule.contains("ENV{SYSTEMD_WANTS}+=\"nails-refence@%k.service\""), "{rule}");
    // What unfence relies on is what the posture's unit holds.
    let unit = POSTURE[1].1;
    for line in [
        "StopPropagatedFrom=dev-%i.device",
        "ReloadPropagatedFrom=dev-%i.device",
        "FailureAction=poweroff-force",
        "ExecReload=-/usr/local/sbin/nails refence",
        "ExecStop=/usr/local/sbin/nails refence",
        "ExecStopPost=/usr/local/sbin/nails refence",
    ] {
        assert!(unit.lines().any(|found| found == line), "{line}");
    }
}

#[test]
fn the_running_kernels_fence_says_whether_it_made_the_node() {
    // No node is made here: names that are taken, and a folder that is not
    // there. Making one takes the kernel's leave, which only a session's
    // root has.
    let dir = tempfile::tempdir().expect("a temporary directory");
    let taken = dir.path().join("sdb");
    std::fs::write(&taken, "").expect("a file");
    let dev = DevNum { major: 8, minor: 16 };
    let refused = Real.node(&taken, dev).expect_err("a plain file at the node's name");
    assert!(refused.to_string().contains("sdb is not its node: delete it"), "{refused}");
    let null = DevNum { major: 1, minor: 3 };
    Real.node(Path::new("/dev/null"), null).expect_err("a character device of that number");
    let link = dir.path().join("sdc");
    symlink("/dev/null", &link).expect("a link");
    Real.node(&link, null).expect_err("a link");
    // A disk of this computer, where it shows one: its node is the one to
    // have, and no other number's.
    let disk = std::fs::read_dir("/dev").expect("/dev").find_map(|entry| {
        let at = entry.expect("an entry").path();
        let meta = std::fs::symlink_metadata(&at).ok()?;
        meta.file_type().is_block_device().then(|| (at, DevNum::from_raw(meta.rdev())))
    });
    if let Some((at, dev)) = disk {
        assert!(!Real.node(&at, dev).expect("its own node is no error"));
        let other = DevNum { major: dev.major, minor: dev.minor + 1 };
        Real.node(&at, other).expect_err("another device's node");
    }
    Real.node(&dir.path().join("none/sdb"), dev).expect_err("no folder to make it in");
    assert_eq!(std::fs::read_to_string(&taken).expect("the file"), "");
}

#[test]
fn a_node_that_cannot_be_made_is_told_once_the_disk_was_read_again() {
    // The disk is open and stays so: the list and the fence agree.
    let fake = Fake::session();
    let recorder = Recorder { fail_node: true, ..Recorder::default() };
    let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-node");
    assert!(open(&recorder.last(), 8, 16));
    assert_eq!(fake.list(), "8:16:12 1048576\n");
    assert!(recorder.looks.borrow().is_empty(), "no node to look at");
    // A medium that changed meanwhile is closed again all the same.
    let fake = Fake::session();
    let seq = fake.sys().join("devices/sdb/diskseq");
    let at_node: Box<dyn Fn()> =
        Box::new(move || std::fs::write(&seq, "13\n").expect("the kernel's new reading"));
    let recorder = Recorder { fail_node: true, at_node: Some(at_node), ..Recorder::default() };
    let refusal = unfence(&fake.places(), &recorder, "8:16:12").expect_err("refused");
    assert_eq!(refusal.id, "media-changed");
    assert_eq!(recorder.policies.borrow().len(), 2, "opened, then closed again");
    assert!(!open(&recorder.last(), 8, 16), "the other medium is open");
    assert_eq!(fake.list(), "");
}

#[test]
fn unfence_reads_the_disks_under_the_lists_lock() {
    // The lock is held as a refence holds it. unfence comes to wait for it,
    // and the disk changes meanwhile: what unfence read before the lock
    // must decide nothing.
    let fake = Fake::session();
    let places = fake.places();
    let holder = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&places.list)
        .expect("the list");
    rustix::fs::flock(&holder, rustix::fs::FlockOperation::LockExclusive).expect("lock");
    let seq = fake.sys().join("devices/sdb/diskseq");
    let (id, changes) = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let recorder = Recorder::default();
            let refusal = unfence(&places, &recorder, "8:16:12").expect_err("refused");
            (refusal.id, recorder.policies.borrow().len())
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        std::fs::write(&seq, "13\n").expect("diskseq");
        rustix::fs::flock(&holder, rustix::fs::FlockOperation::Unlock).expect("unlock");
        waiting.join().expect("the waiting unfence")
    });
    assert_eq!(id, "media-changed");
    assert_eq!(changes, 0, "the fence changed by a reading from before the lock");
}

#[test]
fn a_refused_unfence_makes_no_node() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    let _ = unfence(&fake.places(), &recorder, "8:0:3").expect_err("an entry disk");
    let failing = Recorder { fail: true, ..Recorder::default() };
    let _ = unfence(&fake.places(), &failing, "8:16:12").expect_err("no fence change");
    assert!(recorder.nodes.borrow().is_empty() && failing.nodes.borrow().is_empty());
}
