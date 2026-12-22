// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The posture card: step 0, done by hand on the decoy before the volume
//! first meets it.
//!
//! `nails-setup card` prints it on another computer, so that nothing of
//! the setup runs on the decoy. Each line is a change the operator makes
//! on the decoy, then a restart, all before the first unlock. Each line
//! names the refusal of `activate` it keeps away, so the card and the
//! checks stay one list.

/// One line of the card: what to do, and the refusal it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// What to do on the decoy.
    pub what: &'static str,
    /// The refusal identifier of `activate` that this step keeps away.
    pub refusal: &'static str,
}

/// The steps, in the order to do them.
pub const STEPS: &[Step] = &[
    Step {
        what: "Make the journal volatile: Storage=volatile under [Journal] in \
               /etc/systemd/journald.conf.d/50-volatile.conf",
        refusal: "log-journal",
    },
    Step {
        what: "Turn off any syslog daemon and its socket (rsyslog, syslog-ng, syslog.socket)",
        refusal: "log-syslog",
    },
    Step {
        what: "Turn off the audit daemon: systemctl disable --now auditd",
        refusal: "log-audit",
    },
    Step {
        what: "Turn off fapolicyd for good: systemctl disable --now fapolicyd",
        refusal: "fapolicyd",
    },
    Step {
        what: "Turn off smartd's attribute log (-A - in its options) and remove \
               /var/lib/smartmontools/attrlog.*",
        refusal: "smartd-log",
    },
    Step {
        what: "Remove every saved disk passphrase from the keyrings (Passwords and Keys, \
               KWallet), and never tick \"remember\" when the desktop asks for one",
        refusal: "secret-store",
    },
    Step {
        what: "Keep file managers, indexers and on-access scanners off removable and \
               encrypted disks",
        refusal: "watch-mark",
    },
    Step {
        what: "Restart the computer. Only after that, unlock the volume for the first time, \
               with the daily line in a private mount namespace under /run",
        refusal: "kept-check",
    },
];

/// The card as text, one numbered step per line.
pub fn render() -> String {
    let mut text = String::from("Step 0, on the decoy, before the volume first meets it:\n\n");
    for (n, step) in STEPS.iter().enumerate() {
        text.push_str(&format!(
            "{:>2}. [ ] {} ({})\n",
            n + 1,
            step.what,
            step.refusal
        ));
    }
    text.push_str("\nPrint this on another computer. Do not run nails-setup on the decoy.\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_step_names_a_refusal_once_and_the_restart_comes_last() {
        let mut seen = std::collections::BTreeSet::new();
        for step in STEPS {
            assert!(seen.insert(step.refusal), "{} twice", step.refusal);
        }
        assert!(STEPS.last().is_some_and(|s| s.what.starts_with("Restart")));
        for id in [
            "log-journal",
            "log-syslog",
            "log-audit",
            "fapolicyd",
            "smartd-log",
            "secret-store",
            "watch-mark",
        ] {
            assert!(seen.contains(id), "{id}");
        }
    }

    #[test]
    fn the_card_numbers_each_step() {
        let text = render();
        assert!(text.contains(" 1. [ ] Make the journal volatile"));
        assert!(text.contains(&format!("{:>2}. [ ] Restart", STEPS.len())));
        assert!(text.contains("another computer"));
    }
}
