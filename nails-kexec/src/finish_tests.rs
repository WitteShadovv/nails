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
/// before the load: the end stops with nothing loaded, and the decoy keeps
/// running.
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
    assert!(why.text.ends_with("the volume is closed, so mount it again to try again"));
    assert_eq!(fake.acts, ["guard", "kill", "alive", "zero", "unload"]);
    assert!(!fake.loaded);
}

/// Seen at the look before the reboot call, after the load: the end powers
/// off, asks for no reboot, and unloads first, since no guard is left to
/// power off for the image if this process dies before the power is cut.
#[test]
fn a_guard_gone_after_the_load_powers_off_and_unloads_first() {
    let mut fake = Fake { gone_from: Some(1), ..Fake::default() };
    let ended = finish(&mut fake);
    let Ended::PowerOff(why) = ended else { panic!("a power-off: {ended:?}") };
    assert_eq!(why.id, "end");
    assert!(
        why.text.contains("the unload guard ended or was stopped before the restart"),
        "{}",
        why.text
    );
    assert!(!why.text.contains("mount it again"), "{}", why.text);
    let mut acts = ORDER[..ORDER.len() - 1].to_vec();
    acts.extend(["alive", "unload"]);
    assert_eq!(fake.acts, acts);
    assert!(!fake.loaded);
}

/// A guard gone at the look before the load and an unload that fails, or
/// leaves a kernel loaded: power off, with words that do not tell the
/// operator to mount again.
#[test]
fn a_guard_gone_before_the_load_and_a_failed_unload_power_off() {
    for unload in ["unload", "stays"] {
        let mut fake = Fake { gone_from: Some(0), fail: vec![unload], ..Fake::default() };
        let ended = finish(&mut fake);
        let Ended::PowerOff(why) = ended else { panic!("{unload}: {ended:?}") };
        assert!(why.text.contains("the unload guard ended"), "{unload}: {}", why.text);
        assert!(why.text.ends_with("a kernel is loaded that did not unload"), "{}", why.text);
        assert_eq!(fake.acts, ["guard", "kill", "alive", "zero", "unload"], "{unload}");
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
/// cancel set right before a check is read there. Before the load the end
/// zeroes the RAM disk, unloads and refuses; from the load on it powers
/// off, and leaves the image to the live guard. A check taken out would
/// read the cancel only at the next one, after more acts.
#[test]
fn a_cancel_before_the_load_refuses_and_one_after_it_powers_off() {
    let mut fake = Fake { cancel_after: Some(2), ..Fake::default() };
    let ended = finish(&mut fake);
    assert!(matches!(ended, Ended::Refused(ref why) if why.id == "end"), "{ended:?}");
    assert_eq!(fake.acts, ["guard", "kill", "zero", "unload"]);
    assert!(!fake.loaded);
    let cases: [(usize, &[&str]); 2] = [
        (5, &["guard", "kill", "alive", "load", "zero", "alive"]),
        (6, &["guard", "kill", "alive", "load", "zero", "unbind", "alive"]),
    ];
    for (after, acts) in cases {
        let mut fake = Fake { cancel_after: Some(after), ..Fake::default() };
        let ended = finish(&mut fake);
        assert!(matches!(ended, Ended::PowerOff(ref why) if why.id == "end"), "{after}: {ended:?}");
        assert_eq!(fake.acts, acts, "{after}");
        assert!(fake.loaded, "{after}: the image is the live guard's sign of the keys");
    }
}

/// The ways out from the call of the final load on, each as a machine that
/// takes it, with what the end's last acts are while the guard lives.
fn ways_out_after_the_load() -> Vec<(&'static str, Fake, &'static [&'static str])> {
    vec![
        (
            "a failed load",
            Fake { fail: vec!["load"], ..Fake::default() },
            &["load", "zero", "alive"],
        ),
        (
            "a cancel after the load",
            Fake { cancel_after: Some(5), ..Fake::default() },
            &["load", "zero", "alive"],
        ),
        ("a failed unbind", Fake { fail: vec!["unbind"], ..Fake::default() }, &["unbind", "alive"]),
        (
            "a cancel after the unbind",
            Fake { cancel_after: Some(6), ..Fake::default() },
            &["unbind", "alive"],
        ),
        (
            "logind refused",
            Fake { reboot: Some(Outcome::Refused), ..Fake::default() },
            &["alive", "reboot", "alive"],
        ),
    ]
}

/// The contract of the end: from the call of the final load on, no way out
/// goes back to a running decoy. Each is a power-off, the failed load among
/// them, whose words do not tell the operator to mount again; none asks for
/// a reboot it did not already ask for; and none unloads while the guard
/// lives, since the image is what the guard powers off for.
#[test]
fn every_way_out_from_the_load_on_powers_off_and_leaves_the_image_to_a_live_guard() {
    for (case, mut fake, last) in ways_out_after_the_load() {
        let ended = finish(&mut fake);
        let Ended::PowerOff(why) = ended else { panic!("{case}: {ended:?}") };
        assert_eq!(why.id, "end", "{case}");
        assert!(
            why.text.ends_with("the running kernel may hold the volume's keys by now"),
            "{case}: {}",
            why.text
        );
        assert!(!why.text.contains("mount it again"), "{case}: {}", why.text);
        assert!(fake.acts.ends_with(last), "{case}: {:?}", fake.acts);
        assert!(!fake.acts.contains(&"unload"), "{case}: {:?}", fake.acts);
        assert_eq!(fake.acts.iter().filter(|act| **act == "zero").count(), 1, "{case}");
        let reboots = usize::from(case == "logind refused");
        assert_eq!(fake.acts.iter().filter(|act| **act == "reboot").count(), reboots, "{case}");
    }
}

/// The same ways out with no guard left at the end's look (it ended or was
/// stopped after the look before the load): a power-off all the same, and
/// the image unloaded first, since nobody is left to power off for it.
#[test]
fn every_way_out_from_the_load_on_unloads_first_when_no_guard_is_left() {
    for (case, fake, _) in ways_out_after_the_load() {
        for unload in [None, Some("unload"), Some("stays")] {
            let mut fake = Fake {
                gone_from: Some(1),
                cancel_after: fake.cancel_after,
                fail: fake.fail.iter().copied().chain(unload).collect(),
                reboot: fake.reboot,
                ..Fake::default()
            };
            let ended = finish(&mut fake);
            // With the guard gone at its second look, the end never reaches
            // the reboot call: the look before it powers off.
            assert!(matches!(ended, Ended::PowerOff(_)), "{case} {unload:?}: {ended:?}");
            assert!(
                fake.acts.ends_with(&["alive", "unload"]),
                "{case} {unload:?}: {:?}",
                fake.acts
            );
            assert!(!fake.acts.contains(&"reboot"), "{case} {unload:?}");
        }
    }
}

/// A step that fails before the load refuses, and powers off only when the
/// unload fails or leaves a kernel loaded.
#[test]
fn a_failed_step_before_the_load_refuses_and_a_failed_unload_powers_off() {
    let mut fake = Fake { fail: vec!["guard"], ..Fake::default() };
    let ended = finish(&mut fake);
    assert!(matches!(ended, Ended::Refused(_)), "{ended:?}");
    assert!(fake.acts.ends_with(&["zero", "unload"]), "{:?}", fake.acts);
    for unload in ["unload", "stays"] {
        let mut fake = Fake { fail: vec!["guard", unload], ..Fake::default() };
        assert!(matches!(finish(&mut fake), Ended::PowerOff(_)), "{unload}");
    }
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
        ("a cancel after the unbind", Fake { cancel_after: Some(6), ..Fake::default() }),
        (
            "gone after a failed load",
            Fake { gone_from: Some(1), fail: vec!["load"], ..Fake::default() },
        ),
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
