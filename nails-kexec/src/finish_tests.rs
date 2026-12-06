// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// A machine that records every act, cancels once it has done `cancel_after`
/// acts, and fails the acts named in `fail`.
#[derive(Default)]
struct Fake {
    acts: Vec<&'static str>,
    cancel_after: Option<usize>,
    fail: Vec<&'static str>,
    reboot: Option<Outcome>,
    loaded: bool,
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
    fn load(&mut self) -> io::Result<()> {
        self.act("load")?;
        self.loaded = true;
        Ok(())
    }
    fn zero_ram_disk(&mut self) {
        self.acts.push("zero");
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

const ORDER: [&str; 7] = ["guard", "kill", "load", "zero", "unbind", "kill", "reboot"];

#[test]
fn the_guard_reports_in_first_and_the_shells_die_before_the_load_and_the_reboot() {
    let mut fake = Fake::default();
    assert_eq!(finish(&mut fake), Ended::Handed);
    assert_eq!(fake.acts, ORDER);
    let last_kill = fake.acts.iter().rposition(|act| *act == "kill");
    assert_eq!(last_kill, Some(fake.acts.len() - 2), "the last kill comes right before the reboot");
    assert_eq!(fake.acts.first(), Some(&"guard"), "nothing happens before the guard reported in");
    let first_kill = fake.acts.iter().position(|act| *act == "kill");
    let load = fake.acts.iter().position(|act| *act == "load");
    assert!(first_kill < load, "no shell outlives the load");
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
    assert_eq!(fake.acts, ["guard", "unload"]);
    assert!(!fake.loaded);
}

#[test]
fn a_reboot_logind_may_have_taken_is_left_to_the_guard() {
    let mut fake = Fake { reboot: Some(Outcome::Unknown), ..Fake::default() };
    assert_eq!(finish(&mut fake), Ended::Handed);
    assert!(!fake.acts.contains(&"unload"));
}

#[test]
fn a_cancel_at_each_step_unloads_and_leaves_nothing_loaded() {
    // A cancel seen after the guard, the load and the unbind.
    for (after, done) in [(2, 2), (4, 4), (5, 5)] {
        let mut fake = Fake { cancel_after: Some(after), ..Fake::default() };
        let ended = finish(&mut fake);
        assert!(matches!(ended, Ended::Refused(ref why) if why.id == "end"), "{after}: {ended:?}");
        assert_eq!(fake.acts.get(..done), ORDER.get(..done), "{after}");
        assert_eq!(fake.acts.last(), Some(&"unload"), "{after}");
        assert!(!fake.loaded, "{after}");
        assert!(!fake.acts.contains(&"reboot"), "{after}");
    }
}

#[test]
fn every_failed_step_unloads_and_a_failed_unload_powers_off() {
    for failed in ["guard", "load", "unbind"] {
        let mut fake = Fake { fail: vec![failed], ..Fake::default() };
        let ended = finish(&mut fake);
        assert!(matches!(ended, Ended::Refused(_)), "{failed}: {ended:?}");
        assert_eq!(fake.acts.last(), Some(&"unload"), "{failed}");
        assert!(!fake.acts.contains(&"reboot"), "{failed}");
        if failed != "guard" {
            assert!(fake.acts.contains(&"zero"), "the RAM disk is zeroed after any load");
        }
        for unload in ["unload", "stays"] {
            let mut fake = Fake { fail: vec![failed, unload], ..Fake::default() };
            assert!(matches!(finish(&mut fake), Ended::PowerOff(_)), "{failed} {unload}");
        }
    }
    let mut fake = Fake { reboot: Some(Outcome::Refused), ..Fake::default() };
    assert!(matches!(finish(&mut fake), Ended::Refused(_)));
    assert_eq!(fake.acts.last(), Some(&"unload"));
}
