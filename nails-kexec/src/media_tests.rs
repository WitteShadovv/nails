// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::cell::RefCell;
use std::os::unix::fs::symlink;
use std::sync::{Arc, Mutex};

const DEVICES: &str =
    "Character devices:\n  1 mem\n 21 sg\n\nBlock devices:\n  7 loop\n  8 sd\n252 device-mapper\n";

/// A fake sysfs and `/proc/devices` in a temporary directory.
struct Fake {
    dir: tempfile::TempDir,
}

impl Fake {
    /// A session whose root is 252:1 with disk sequence number 10, an entry
    /// disk 8:0 (sequence 3) and a stick 8:16 (sequence 12) with one
    /// partition.
    fn session() -> Self {
        let fake = Self { dir: tempfile::tempdir().expect("a temporary directory") };
        std::fs::create_dir_all(fake.sys().join("dev/block")).expect("dev/block");
        std::fs::create_dir_all(fake.sys().join("block")).expect("block");
        std::fs::write(fake.dir.path().join("devices"), DEVICES).expect("devices");
        let root = fake.device("dm-1", "252:1", 10, false);
        std::fs::create_dir(root.join("dm")).expect("dm");
        std::fs::write(root.join("dm/name"), "nails-root\n").expect("dm name");
        for path in REVOCATION {
            let path = fake.dir.path().join("run").join(path);
            std::fs::create_dir_all(path.parent().expect("a folder")).expect("run");
            std::fs::write(path, "").expect("the revocation");
        }
        fake.device("sda", "8:0", 3, true);
        let stick = fake.device("sdb", "8:16", 12, true);
        std::fs::write(stick.join("device/vendor"), "ACME    \n").expect("vendor");
        std::fs::write(stick.join("device/model"), "Stick\u{7}  2\n").expect("model");
        fake.partition(&stick, "sdb1", "8:17");
        fake
    }

    fn sys(&self) -> PathBuf {
        self.dir.path().join("sys")
    }

    /// A whole disk's directory, linked from `block` and `dev/block`.
    fn device(&self, name: &str, dev: &str, seq: u64, hardware: bool) -> PathBuf {
        let dir = self.sys().join("devices").join(name);
        std::fs::create_dir_all(&dir).expect("device dir");
        std::fs::write(dir.join("dev"), format!("{dev}\n")).expect("dev");
        std::fs::write(dir.join("size"), "2048\n").expect("size");
        std::fs::write(dir.join("diskseq"), format!("{seq}\n")).expect("diskseq");
        if hardware {
            std::fs::create_dir(dir.join("device")).expect("device");
        }
        symlink(&dir, self.sys().join("block").join(name)).expect("block link");
        symlink(&dir, self.sys().join("dev/block").join(dev)).expect("dev link");
        dir
    }

    fn partition(&self, disk: &Path, name: &str, dev: &str) {
        let dir = disk.join(name);
        std::fs::create_dir(&dir).expect("partition dir");
        std::fs::write(dir.join("dev"), format!("{dev}\n")).expect("dev");
        std::fs::write(dir.join("partition"), "1\n").expect("partition");
        symlink(&dir, self.sys().join("dev/block").join(dev)).expect("dev link");
    }

    /// Take the disk `name` away, as an unplug does.
    fn unplug(&self, name: &str, dev: &str) {
        std::fs::remove_file(self.sys().join("block").join(name)).expect("block link");
        std::fs::remove_file(self.sys().join("dev/block").join(dev)).expect("dev link");
        std::fs::remove_dir_all(self.sys().join("devices").join(name)).expect("device dir");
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

/// A fence that records each policy, or fails.
#[derive(Default)]
struct Recorder {
    fail: bool,
    policies: RefCell<Vec<Policy>>,
    nodes: RefCell<Vec<(PathBuf, DevNum)>>,
}

impl Fence for Recorder {
    fn replace(&self, policy: &Policy) -> io::Result<()> {
        if self.fail {
            return Err(io::Error::other("refused"));
        }
        self.policies.borrow_mut().push(policy.clone());
        Ok(())
    }

    fn node(&self, path: &Path, dev: DevNum) -> io::Result<()> {
        self.nodes.borrow_mut().push((path.to_path_buf(), dev));
        Ok(())
    }
}

impl Recorder {
    fn last(&self) -> Policy {
        self.policies.borrow().last().cloned().expect("a replaced program")
    }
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
fn media_lists_the_disks_with_their_state() {
    let fake = Fake::session();
    let lines = media(&fake.places()).expect("the list");
    assert_eq!(
        lines,
        ["media 8:0:3 entry 1048576 -", "media 8:16:12 fenced 1048576 ACME Stick? 2"]
    );
    assert!(!fake.places().list.exists(), "media writes no list");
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
    assert_eq!(words, ["8:16:12 ACME Stick? 2", WARNING]);
    let policy = recorder.last();
    assert!(open(&policy, 8, 16) && open(&policy, 8, 17));
    assert!(!open(&policy, 8, 0), "the entry disk stays closed");
    assert!(!open(&policy, 8, 32));
    assert!(open(&policy, 252, 1), "the root stays open");
    assert_eq!(policy.verdict(program::DEV_CHAR, 21, 0), Verdict::Deny, "sg stays closed");
    assert_eq!(fake.list(), "8:16:12\n");
    let lines = media(&fake.places()).expect("the list");
    assert_eq!(
        lines.last().map(String::as_str),
        Some("media 8:16:12 unfenced 1048576 ACME Stick? 2")
    );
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
    fake.device("sdb", "8:16", 14, true);
    let power = Off::default();
    refence_or_off(&fake.places(), &recorder, &power).expect("refenced");
    let policy = recorder.last();
    assert!(!open(&policy, 8, 16) && !open(&policy, 8, 17));
    assert_eq!(fake.list(), "");
    assert!(power.acts.lock().expect("acts").is_empty());
}

#[test]
fn refence_opens_a_partition_that_came_later() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    fake.partition(&fake.sys().join("devices/sdb"), "sdb2", "8:18");
    refence(&fake.places(), &recorder).expect("refenced");
    assert!(open(&recorder.last(), 8, 18));
    assert_eq!(fake.list(), "8:16:12\n");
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
fn the_revocation_is_the_one_nails_init_writes() {
    let posture = include_str!("../../nails-init/src/posture.rs");
    for path in REVOCATION {
        assert!(posture.contains(&format!("\"{path}\"")), "{path}");
    }
    assert!(posture.contains("ExecStop=/usr/local/sbin/nails-kexec refence"));
    assert!(posture.contains("FailureAction=poweroff-force"));
}

#[test]
fn unfence_makes_the_nodes_devtmpfs_could_not_and_asks_udev_again() {
    let fake = Fake::session();
    let recorder = Recorder::default();
    unfence(&fake.places(), &recorder, "8:16:12").expect("opened");
    let dev = fake.places().dev;
    assert_eq!(
        *recorder.nodes.borrow(),
        [
            (dev.join("sdb"), DevNum { major: 8, minor: 16 }),
            (dev.join("sdb1"), DevNum { major: 8, minor: 17 }),
        ]
    );
    let uevent = fake.sys().join("dev/block/8:16/uevent");
    assert_eq!(std::fs::read_to_string(uevent).expect("uevent"), "change");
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
