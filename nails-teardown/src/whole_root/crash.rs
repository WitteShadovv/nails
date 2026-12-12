// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What ends a hidden session that crashes, as far as the kernel and the
//! service manager allow ([`install`]).
//!
//! Every hidden session ends in a power-off
//! ([`crate::whole_root::session_end`]), but a crash ends no session by
//! itself: by default a PID 1 that crashes freezes, and a kernel that panics
//! loops, both with the session's memory live until someone cuts the power.
//! The last step before the switch into the hidden session sets two things,
//! which hold from the switch on:
//!
//! - **PID 1's crash.** A runtime drop-in of the service manager's own
//!   configuration ([`CRASH_TEXT`] in [`CRASH_DIR`], below `/run`) has the
//!   hidden session's PID 1, which reads it as it starts in the hidden root,
//!   power off where it crashes (`CrashAction=poweroff`). A systemd that has
//!   no `CrashAction=` yet (255 among them) ignores it, and `CrashReboot=yes`
//!   makes it reboot instead.
//! - **The kernel's panic.** `kernel.panic` set to `-1` makes a kernel that
//!   panics reboot at once ([`PANIC_VALUE`]). The kernel has no power-off at
//!   a panic: this reboot goes through the firmware, the decoy boots afresh,
//!   and the session's memory stays in RAM until the firmware or the next
//!   boot overwrites it, which a power-off would end sooner. It is set in the
//!   running kernel only: a `systemd-sysctl` drop-in in `/run` would carry
//!   the label of the files there, which the targeted SELinux policy denies
//!   `systemd-sysctl` to read.
//!
//! Neither covers a hang that is no panic (a kernel that stops answering, or
//! a userspace that does), an oops the kernel goes on after (unless
//! `kernel.panic_on_oops` is set), a kernel or firmware that cannot reboot,
//! nor a setting the hidden system's own configuration makes later (a
//! drop-in that sorts after this one, a `kernel.panic` in its own sysctl
//! settings, which `systemd-sysctl` applies as the hidden root starts, or a
//! `sysctl` run by hand). Nor does the drop-in hold against a crash action
//! on the kernel command line (`systemd.crash_action=`,
//! `systemd.crash_reboot=`), which PID 1 reads after its configuration
//! files, or a drop-in of the same name in `/etc/systemd/system.conf.d`,
//! which takes the place of this one.

use crate::whole_root::plan;
use crate::whole_root::transition::STOP_GUARD_NAME;
use std::io;
use std::path::Path;

/// The directory, below `/run`, of the service manager's runtime
/// configuration drop-ins.
pub const CRASH_DIR: &str = "systemd/system.conf.d";

/// The drop-in that has PID 1 power off where it crashes. `CrashReboot=`
/// comes first, so that `CrashAction=` sets what a systemd that reads both
/// does.
pub const CRASH_TEXT: &str = "[Manager]\nCrashReboot=yes\nCrashAction=poweroff\n";

/// What `kernel.panic` is set to: a reboot at once.
pub const PANIC_VALUE: &str = "-1";

/// Where the running kernel reads `kernel.panic`.
pub const PANIC_PATH: &str = "/proc/sys/kernel/panic";

/// Write [`CRASH_TEXT`] below `run` as [`STOP_GUARD_NAME`] in [`CRASH_DIR`],
/// which sorts after the drop-ins of a decoy's own, readable by all
/// ([`plan::SERVICE_CONFIG_MODE`]), and [`PANIC_VALUE`] to `panic`
/// ([`PANIC_PATH`]).
pub fn install(run: &Path, panic: &Path) -> io::Result<()> {
    let dir = run.join(CRASH_DIR);
    std::fs::create_dir_all(&dir)?;
    plan::write_atomic_with_mode(
        &dir.join(STOP_GUARD_NAME),
        CRASH_TEXT.as_bytes(),
        plan::SERVICE_CONFIG_MODE,
    )?;
    std::fs::write(panic, format!("{PANIC_VALUE}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_crash_settings_power_off_and_reboot_at_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let panic = dir.path().join("panic");
        std::fs::write(&panic, "0\n").unwrap();
        install(dir.path(), &panic).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join(CRASH_DIR).join(STOP_GUARD_NAME)).unwrap(),
            "[Manager]\nCrashReboot=yes\nCrashAction=poweroff\n"
        );
        assert_eq!(std::fs::read_to_string(&panic).unwrap(), "-1\n");
        assert!(!dir.path().join("sysctl.d").exists(), "no sysctl drop-in");
        assert!(!CRASH_TEXT.to_lowercase().contains("nails"));
        assert_eq!(PANIC_PATH, "/proc/sys/kernel/panic");
    }

    #[test]
    fn a_setting_that_cannot_be_written_fails() {
        let dir = tempfile::tempdir().unwrap();
        assert!(install(dir.path(), &dir.path().join("no/such/panic")).is_err());
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("systemd"), "a file").unwrap();
        assert!(install(dir.path(), &dir.path().join("panic")).is_err());
        assert!(
            !dir.path().join("panic").exists(),
            "nothing set after a failure"
        );
    }
}
