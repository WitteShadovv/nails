// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The hidden session's own units: the session watcher (the backend, and the
//! disks mounted during the session) and the sleep guard.
//!
//! A transient unit started in the decoy would die with the soft-reboot, so
//! both are written to `/run/systemd/system` by the entry transition and start
//! with the hidden userspace. They run the RAM copy of the binary, so they keep
//! working when the hidden volume fails, and they carry neutral names. The
//! return scrub removes them; the decoy never loads them. Where SELinux runs
//! with a policy loaded, each checks the domain it runs in before it does
//! anything else
//! ([`nails_teardown::whole_root::program_label::enter_domain`]).

use crate::config::Config;
use nails_teardown::whole_root::plan::{BINARY_NAME, RUNTIME_DIR};
use nails_teardown::whole_root::runtime_units::RuntimeUnit;
use std::path::Path;

/// The watcher's unit name.
pub const WATCH_UNIT: &str = "overlay-runtime-monitor.service";

/// How systemd keeps a unit running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Supervised {
    /// Not restarted: the watcher, which ends only on purpose.
    No,
    /// The sleep guard: restarted whenever it ends, never given up by
    /// systemd (the guard gives itself up and powers off, see
    /// [`crate::sleep_guard::supervision`]), and killed and restarted by the
    /// watchdog where it stops pinging.
    Always,
}

/// The sleep guard's watchdog timeout.
pub const GUARD_WATCHDOG_SECS: u64 = 30;

fn unit(name: String, description: &str, argument: &str, supervised: Supervised) -> RuntimeUnit {
    let binary = Path::new(RUNTIME_DIR).join(BINARY_NAME);
    let (unit_extra, restart) = match supervised {
        Supervised::No => (String::new(), "Restart=no\n".to_string()),
        Supervised::Always => (
            "StartLimitIntervalSec=0\n".to_string(),
            format!(
                "Restart=always\nRestartSec=2\nWatchdogSec={GUARD_WATCHDOG_SECS}\n\
                 NotifyAccess=main\n"
            ),
        ),
    };
    RuntimeUnit {
        name,
        content: format!(
            "[Unit]\nDescription={description}\n{unit_extra}\n[Service]\nExecStart={} {argument}\n\
             {restart}StandardOutput=null\nStandardError=null\nLimitCORE=0\n",
            binary.display()
        ),
        wanted_by: vec!["multi-user.target".to_string()],
    }
}

/// The units the configuration asks for in the hidden session.
pub fn session_units(config: &Config) -> Vec<RuntimeUnit> {
    let mut units = Vec::new();
    // The watcher also alerts on, and guards, disks mounted during the session.
    if config.backend_watch.enabled || config.session_mounts.needs_watcher() {
        units.push(unit(
            WATCH_UNIT.to_string(),
            "Overlay runtime monitor",
            "watch",
            Supervised::No,
        ));
    }
    if config.sleep_policy.mode.runs_guard() {
        units.push(unit(
            format!("{}.service", crate::sleep_guard::SLEEP_GUARD_UNIT_NAME),
            "Overlay runtime power policy",
            "sleep-guard",
            Supervised::Always,
        ));
    }
    units
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SleepPolicyMode;

    #[test]
    fn the_units_follow_the_configuration_and_name_no_product() {
        let mut config = Config::test_default();
        config.backend_watch.enabled = true;
        config.sleep_policy.mode = SleepPolicyMode::Block;
        let units = session_units(&config);
        assert_eq!(units.len(), 2);
        for unit in &units {
            assert!(!unit.name.to_lowercase().contains("nails"), "{}", unit.name);
            assert!(
                !unit.content.to_lowercase().contains("nails"),
                "{}",
                unit.content
            );
            assert!(
                unit.content
                    .contains("ExecStart=/run/overlay-runtime/control ")
            );
            assert_eq!(unit.wanted_by, ["multi-user.target"]);
        }
        // The watcher is not restarted; the sleep guard always is, with a
        // watchdog, and systemd never gives it up.
        assert!(
            units[0].content.contains("Restart=no\n"),
            "{}",
            units[0].content
        );
        assert!(
            !units[0].content.contains("Watchdog"),
            "{}",
            units[0].content
        );
        for line in [
            "StartLimitIntervalSec=0\n",
            "Restart=always\n",
            "RestartSec=2\n",
            "WatchdogSec=30\n",
            "NotifyAccess=main\n",
        ] {
            assert!(
                units[1].content.contains(line),
                "{line}: {}",
                units[1].content
            );
        }
        let unit_section = units[1].content.split("[Service]").next().unwrap();
        assert!(unit_section.contains("StartLimitIntervalSec=0"));
        config.backend_watch.enabled = false;
        config.sleep_policy.mode = SleepPolicyMode::Warn;
        assert_eq!(
            session_units(&config).len(),
            1,
            "the mount alert keeps the watcher"
        );
        config.session_mounts.alert = false;
        assert!(session_units(&config).is_empty());
        config.session_mounts.read_only = true;
        assert_eq!(session_units(&config)[0].name, WATCH_UNIT);
    }
}
