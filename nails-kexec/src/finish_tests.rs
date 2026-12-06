// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs::File;
use std::io::Write;

/// A machine that records every act, cancels once it has done `cancel_after`
/// acts, fails the acts named in `fail`, and answers that the guard is gone
/// from its look `gone_from` on (counted from 0). With `ram_disk`, its zeroing
/// is the real one on that memory file.
#[derive(Default)]
struct Fake {
    acts: Vec<&'static str>,
    cancel_after: Option<usize>,
    fail: Vec<&'static str>,
    reboot: Option<Outcome>,
    loaded: bool,
    gone_from: Option<usize>,
    looks: usize,
    ram_disk: Option<File>,
}

impl Fake {
    fn act(&mut self, act: &'static str) -> io::Result<()> {
        self.acts.push(act);
        if self.fail.contains(&act) {
            return Err(io::Error::other(act));
        }
        Ok(())
    }
}

impl Machine for Fake {
    fn cancelled(&self) -> bool {
        self.cancel_after.is_some_and(|after| self.acts.len() >= after)
    }
    fn kill_shells(&mut self) {
        self.acts.push("kill");
    }
    fn start_guard(&mut self) -> io::Result<()> {
        self.act("guard")
    }
    fn guard_alive(&mut self) -> bool {
        self.acts.push("alive");
        let look = self.looks;
        self.looks += 1;
        self.gone_from.is_none_or(|from| look < from)
    }
    fn load(&mut self) -> io::Result<()> {
        self.act("load")?;
        self.loaded = true;
        Ok(())
    }
    fn zero_ram_disk(&mut self) {
        self.acts.push("zero");
        if let Some(file) = &self.ram_disk {
            nails_enter::initrd::zero(file).expect("zeroed");
        }
    }
    fn unbind_network(&mut self) -> io::Result<()> {
        self.act("unbind")
    }
    fn reboot(&mut self) -> Outcome {
        self.acts.push("reboot");
        self.reboot.unwrap_or(Outcome::Done)
    }
    fn unload(&mut self) -> io::Result<bool> {
        self.act("unload")?;
        // `stays`: the kernel reads loaded after the unload.
        self.loaded = self.fail.contains(&"stays");
        Ok(self.loaded)
    }
}

const ORDER: [&str; 9] =
    ["guard", "kill", "alive", "load", "zero", "unbind", "kill", "alive", "reboot"];

#[test]
fn the_guard_reports_in_first_and_the_shells_die_before_the_load_and_the_reboot() {
    let mut fake = Fake::default();
    assert_eq!(finish(&mut fake), Ended::Handed);
    assert_eq!(fake.acts, ORDER);
    let last_kill = fake.acts.iter().rposition(|act| *act == "kill");
    let last = fake.acts.len() - 3;
    assert_eq!(
        last_kill,
        Some(last),
        "the last kill comes right before the last look and the reboot"
    );
    assert_eq!(fake.acts.first(), Some(&"guard"), "nothing happens before the guard reported in");
    let first_kill = fake.acts.iter().position(|act| *act == "kill");
    let load = fake.acts.iter().position(|act| *act == "load");
    assert!(first_kill < load, "no shell outlives the load");
}

/// A live guard, looked at right before the load and right before the
/// reboot call, lets the end go on to the reboot.
#[test]
fn a_live_guard_goes_on() {
    let mut fake = Fake::default();
    assert_eq!(finish(&mut fake), Ended::Handed);
    let next = |act: &str| {
        let at = fake.acts.iter().position(|done| *done == act).expect(act);
        fake.acts.get(at + 1).copied()
    };
    assert_eq!(next("alive"), Some("load"), "the first look comes right before the load");
    assert_eq!(
        fake.acts.get(fake.acts.len() - 2),
        Some(&"alive"),
        "the last right before the reboot"
    );
    assert_eq!(fake.looks, 2);
}

/// A guard that ended or was stopped after it reported in, seen at the look
/// before the load: the end stops with nothing loaded.
#[test]
fn a_guard_gone_before_the_load_refuses_with_nothing_loaded() {
    let mut fake = Fake { gone_from: Some(0), ..Fake::default() };
    let ended = finish(&mut fake);
    let Ended::Refused(why) = ended else { panic!("refused: {ended:?}") };
    assert_eq!(why.id, "end");
    assert!(
        why.text.contains("the unload guard ended or was stopped before the load"),
        "{}",
        why.text
    );
    assert_eq!(fake.acts, ["guard", "kill", "alive", "zero", "unload"]);
    assert!(!fake.loaded);
}

/// Seen at the look before the reboot call, after the load: the end stops
/// and unloads, and asks for no reboot.
#[test]
fn a_guard_gone_after_the_load_refuses_and_unloads() {
    let mut fake = Fake { gone_from: Some(1), ..Fake::default() };
    let ended = finish(&mut fake);
    let Ended::Refused(why) = ended else { panic!("refused: {ended:?}") };
    assert_eq!(why.id, "end");
    assert!(
        why.text.contains("the unload guard ended or was stopped before the restart"),
        "{}",
        why.text
    );
    let mut acts = ORDER[..ORDER.len() - 1].to_vec();
    acts.extend(["zero", "unload"]);
    assert_eq!(fake.acts, acts);
    assert!(!fake.loaded);
}

/// A guard gone at either look and an unload that fails, or leaves an
/// image loaded: power off.
#[test]
fn a_guard_gone_and_a_failed_unload_power_off() {
    for gone_from in [0, 1] {
        for unload in ["unload", "stays"] {
            let mut fake =
                Fake { gone_from: Some(gone_from), fail: vec![unload], ..Fake::default() };
            let ended = finish(&mut fake);
            let Ended::PowerOff(why) = ended else { panic!("{gone_from} {unload}: {ended:?}") };
            assert!(
                why.text.contains("the unload guard ended"),
                "{gone_from} {unload}: {}",
                why.text
            );
            assert!(fake.acts.ends_with(&["zero", "unload"]), "{gone_from} {unload}");
            assert!(!fake.acts.contains(&"reboot"), "{gone_from} {unload}");
        }
    }
}

/// A guard that did not report in (it died first, or ran out of time, or
/// did not start: the Machine's start reports each as an error) stops the
/// end before anything is loaded or killed.
#[test]
fn a_guard_that_did_not_report_in_refuses_with_nothing_loaded() {
    let mut fake = Fake { fail: vec!["guard"], ..Fake::default() };
    let ended = finish(&mut fake);
    let Ended::Refused(why) = ended else { panic!("refused: {ended:?}") };
    assert!(why.text.contains("the unload guard did not report in: guard"), "{}", why.text);
    assert_eq!(fake.acts, ["guard", "zero", "unload"]);
    assert!(!fake.loaded);
}

#[test]
fn a_reboot_logind_may_have_taken_is_left_to_the_guard() {
    let mut fake = Fake { reboot: Some(Outcome::Unknown), ..Fake::default() };
    assert_eq!(finish(&mut fake), Ended::Handed);
    assert!(!fake.acts.contains(&"unload"));
}

/// Each of the three cancel checks, pinned by the whole list of acts: a
/// cancel set right before a check is read there, and the end zeroes the RAM
/// disk and unloads at once. A check taken out would read the cancel only at
/// the next one, after more acts.
#[test]
fn a_cancel_at_each_step_unloads_and_leaves_nothing_loaded() {
    let cases: [(usize, &[&str]); 3] = [
        (2, &["guard", "kill", "zero", "unload"]),
        (5, &["guard", "kill", "alive", "load", "zero", "zero", "unload"]),
        (6, &["guard", "kill", "alive", "load", "zero", "unbind", "zero", "unload"]),
    ];
    for (after, acts) in cases {
        let mut fake = Fake { cancel_after: Some(after), ..Fake::default() };
        let ended = finish(&mut fake);
        assert!(matches!(ended, Ended::Refused(ref why) if why.id == "end"), "{after}: {ended:?}");
        assert_eq!(fake.acts, acts, "{after}");
        assert!(!fake.loaded, "{after}");
    }
}

#[test]
fn every_failed_step_unloads_and_a_failed_unload_powers_off() {
    for failed in ["guard", "load", "unbind"] {
        let mut fake = Fake { fail: vec![failed], ..Fake::default() };
        let ended = finish(&mut fake);
        assert!(matches!(ended, Ended::Refused(_)), "{failed}: {ended:?}");
        assert!(fake.acts.ends_with(&["zero", "unload"]), "{failed}: {:?}", fake.acts);
        assert!(!fake.acts.contains(&"reboot"), "{failed}");
        for unload in ["unload", "stays"] {
            let mut fake = Fake { fail: vec![failed, unload], ..Fake::default() };
            assert!(matches!(finish(&mut fake), Ended::PowerOff(_)), "{failed} {unload}");
        }
    }
    let mut fake = Fake { reboot: Some(Outcome::Refused), ..Fake::default() };
    assert!(matches!(finish(&mut fake), Ended::Refused(_)));
    assert!(fake.acts.ends_with(&["zero", "unload"]), "{:?}", fake.acts);
}

/// Every way out of the end, with the real zeroing on a memory file that
/// holds a configuration: the file is empty afterwards, before the load as
/// after it, refused, powered off or handed.
#[test]
fn every_way_out_leaves_the_real_ram_disk_empty() {
    let cases: Vec<(&str, Fake)> = vec![
        ("no report", Fake { fail: vec!["guard"], ..Fake::default() }),
        ("a cancel after the kill", Fake { cancel_after: Some(2), ..Fake::default() }),
        ("gone before the load", Fake { gone_from: Some(0), ..Fake::default() }),
        ("a failed load", Fake { fail: vec!["load"], ..Fake::default() }),
        ("a cancel after the load", Fake { cancel_after: Some(5), ..Fake::default() }),
        ("a failed unbind", Fake { fail: vec!["unbind"], ..Fake::default() }),
        ("gone before the reboot", Fake { gone_from: Some(1), ..Fake::default() }),
        ("refused", Fake { reboot: Some(Outcome::Refused), ..Fake::default() }),
        ("handed", Fake::default()),
        ("a failed unload", Fake { fail: vec!["guard", "unload"], ..Fake::default() }),
    ];
    for (case, mut fake) in cases {
        let file = nails_enter::memfd::create().expect("a memory file");
        (&file).write_all(b"nails.conf: crypt THE-VOLUME-KEY").expect("write");
        let seen = file.try_clone().expect("a second descriptor");
        fake.ram_disk = Some(file);
        let ended = finish(&mut fake);
        assert_eq!(seen.metadata().expect("its size").len(), 0, "{case}: {ended:?}");
    }
}
