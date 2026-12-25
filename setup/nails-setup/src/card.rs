// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The posture card: step 0, done by hand on the decoy before the volume
//! first meets it.
//!
//! `nails-setup card` prints it on another computer, so that nothing of
//! the setup runs on the decoy. Each line is a change the operator makes
//! on the decoy, then a restart, all before the first unlock. Each line
//! names the refusal of `activate` it keeps away. The card holds only what
//! must be done before the first unlock: docs/kexec-install.md has the
//! whole list, and `check` finds the rest.

/// One line of the card: what to do, and the refusal it answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// What to do on the decoy.
    pub what: &'static str,
    /// The refusal identifier of `activate` that this step keeps away.
    pub refusal: &'static str,
}

/// The steps, in the order to do them, before the restart.
pub const STEPS: &[Step] = &[
    Step {
        what: "Make the journal volatile: Storage=volatile under [Journal] in \
               /etc/systemd/journald.conf.d/50-volatile.conf (on NixOS \
               services.journald.storage = \"volatile\";)",
        refusal: "log-journal",
    },
    Step {
        what: "Turn off any syslog daemon and its socket (rsyslog, syslog-ng, syslog.socket)",
        refusal: "log-syslog",
    },
    Step {
        what: "Turn off the audit daemon (auditd)",
        refusal: "log-audit",
    },
    Step {
        what: "Turn off process accounting and atop's daemon for good and remove sysstat, which a \
               default Ubuntu has. Delete what they kept (/var/log/account, /var/account, \
               /var/log/atop, /var/log/sysstat, /var/log/sa)",
        refusal: "log-accounting",
    },
    Step {
        what: "Take sudo's own log file and its I/O log (logfile=, log_input, log_output, \
               LOG_INPUT:, LOG_OUTPUT:) out of /etc/sudoers and /etc/sudoers.d, and delete \
               the files they kept",
        refusal: "terminal-recorded",
    },
    Step {
        what: "Take INC_APPEND_HISTORY and SHARE_HISTORY out of zsh's settings, and history -a \
               and history -w out of bash's PROMPT_COMMAND. Turn the history off in each \
               terminal before you type anything about the volume (bash: set +o history, zsh: \
               unset HISTFILE, fish: start fish --private)",
        refusal: "incremental-history-flush",
    },
    Step {
        what: "Turn off fapolicyd for good",
        refusal: "fapolicyd",
    },
    Step {
        what: "Turn off smartd, or its attribute log and saved state (-A - and -s - in its \
               options, and -j - if your smartd has it), and remove the attrlog, state and \
               json files in /var/lib/smartmontools",
        refusal: "smartd-log",
    },
    Step {
        what: "Remove every saved disk passphrase from the keyrings (Passwords and Keys, \
               KWallet), and never tick \"remember\" when the desktop asks for one",
        refusal: "secret-store",
    },
    Step {
        what: "Turn the desktop's automount of encrypted and removable disks off, and keep \
               file managers, indexers and on-access scanners off them",
        refusal: "watch-mark",
    },
];

/// The step after all of [`STEPS`].
const LAST: &str = "Restart the computer. Only after that, unlock the volume for the first time";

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
    text.push_str(&format!("{:>2}. [ ] {LAST}\n", STEPS.len() + 1));
    text.push_str(
        "\nPrint this on another computer. Do not run nails-setup on the decoy.\n\
         Use this sheet on paper while you do the steps: no file or photo of it on the\n\
         decoy. Do not store it with the computer, and destroy it when the steps are done.\n",
    );
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_step_names_a_refusal_the_docs_list_and_none_twice() {
        let docs =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/kexec-refusals.md");
        let docs = std::fs::read_to_string(docs).expect("the refusals' page");
        let mut seen = std::collections::BTreeSet::new();
        for step in STEPS {
            assert!(seen.insert(step.refusal), "{} twice", step.refusal);
            assert!(
                docs.contains(&format!("\n| `{}` |", step.refusal)),
                "{}",
                step.refusal
            );
        }
    }

    /// NixOS 26.05 has no `services.journald.settings`, and 26.11 removed
    /// `extraConfig`: `storage` is the one name both releases take.
    #[test]
    fn the_journal_step_names_an_option_every_supported_nixos_has() {
        let text = render();
        assert!(
            text.contains("services.journald.storage = \"volatile\";"),
            "{text}"
        );
        assert!(!text.contains("journald.extraConfig"), "{text}");
    }

    #[test]
    fn the_card_numbers_each_step_and_ends_with_the_restart() {
        let text = render();
        assert!(text.contains(" 1. [ ] Make the journal volatile"));
        assert!(text.contains(&format!("{:>2}. [ ] Restart", STEPS.len() + 1)));
        assert!(text.contains("another computer"));
        assert!(text.contains("destroy it"));
        // `activate` refuses each of smartd's three files.
        for option in ["-A -", "-s -", "-j -"] {
            assert!(text.contains(option), "{option}");
        }
    }
}
