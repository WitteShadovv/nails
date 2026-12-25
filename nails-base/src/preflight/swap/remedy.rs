// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the swap check tells a person to do.
//!
//! It names the devices to turn off and where this system sets its resume
//! device, since a fix for a file that is not there helps nobody.

use super::{PROC_CMDLINE, SwapPosture, sets_resume};
use crate::Filesystem;
use std::path::Path;

/// The configuration of initramfs-tools, which builds the initramfs of Debian
/// and of Ubuntu 24.04. Its `resume` hook takes the device from a file there,
/// or picks an active swap where none names one.
const INITRAMFS_TOOLS: &str = "/etc/initramfs-tools";

/// The fix for a failing swap posture. It names the exact devices to turn off
/// so nobody has to run a blanket `swapoff -a`, and the files NAILS could not
/// read. A device whose name is no UTF-8 cannot be named: then the blanket
/// form it is.
pub(super) fn of<F: Filesystem>(fs: &F, posture: &SwapPosture) -> String {
    let mut steps = Vec::new();
    if posture.unnamed_disk_swap || !posture.disk_swap_devices.is_empty() {
        let devices = if posture.unnamed_disk_swap {
            "-a".to_string()
        } else {
            posture.disk_swap_devices.join(" ")
        };
        // Without a swap line in fstab, systemd's GPT generator turns a swap
        // partition beside the root on by itself. Both hang on swap.target.
        steps.push(format!(
            "Turn the disk swap off with `sudo swapoff {devices}`. Keep it off after a restart \
             with `sudo systemctl mask swap.target`, or on NixOS with no `swapDevices`."
        ));
    }
    if posture.hibernation_active {
        steps.extend(resume_steps(fs));
        steps.push("Then restart.".to_string());
    }
    if !posture.unread.is_empty() {
        steps.push(format!(
            "Make {} readable to NAILS, then run the check again.",
            posture.unread.join(", ")
        ));
    }
    steps.join(" ")
}

/// How to take the resume device away, for each place that sets one here.
fn resume_steps<F: Filesystem>(fs: &F) -> Vec<String> {
    let mut steps = Vec::new();
    if fs
        .read_file_content(Path::new(PROC_CMDLINE))
        .is_ok_and(|cmdline| sets_resume(&cmdline))
    {
        steps.push("Take `resume=` out of the kernel command line.".to_string());
    }
    if fs
        .path_exists(Path::new(INITRAMFS_TOOLS))
        .unwrap_or_default()
    {
        steps.push(format!(
            "Take the resume device out of the initramfs with `echo RESUME=none | sudo tee \
             {INITRAMFS_TOOLS}/conf.d/resume` and `sudo update-initramfs -u -k all`."
        ));
    }
    if steps.is_empty() {
        steps.push(
            "Take the resume device for hibernation out of the boot's configuration, on NixOS \
             `boot.resumeDevice`."
                .to_string(),
        );
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::INITRAMFS_TOOLS;
    use crate::filesystem::{MockFilesystem, PathKind};
    use crate::preflight::{PreFlightCheck, SwapCheck};

    /// The fix `check` prints on a system with `files`, and with
    /// initramfs-tools where `initramfs_tools` says so.
    fn fix(files: &[(&str, &str)], initramfs_tools: bool) -> String {
        let fs = MockFilesystem::new();
        if initramfs_tools {
            fs.mock_set_path_type(INITRAMFS_TOOLS, PathKind::Dir);
        }
        for (path, text) in files {
            fs.mock_add_file(path, text);
        }
        let result = SwapCheck::new().run(&fs).unwrap();
        result.remediation().expect("it fails").to_string()
    }

    const SWAPS: (&str, &str) = (
        "/proc/swaps",
        "Filename\tType\tSize\tUsed\tPriority\n/dev/dm-2 partition 2097148 0 -2\n",
    );
    const RESUME: (&str, &str) = ("/sys/power/resume", "254:2\n");

    /// Debian's installer with its encrypted default: a swap volume, and the
    /// resume device in the initramfs with nothing on the command line.
    #[test]
    fn debians_default_install_is_told_of_the_file_it_has() {
        let cmdline = (
            "/proc/cmdline",
            "root=/dev/mapper/debian--vg-root ro quiet\n",
        );
        assert_eq!(
            fix(&[SWAPS, RESUME, cmdline], true),
            "Turn the disk swap off with `sudo swapoff /dev/dm-2`. Keep it off after a restart \
             with `sudo systemctl mask swap.target`, or on NixOS with no `swapDevices`. Take the \
             resume device out of the initramfs with `echo RESUME=none | sudo tee \
             /etc/initramfs-tools/conf.d/resume` and `sudo update-initramfs -u -k all`. Then \
             restart."
        );
    }

    #[test]
    fn each_place_that_sets_a_resume_device_is_named() {
        let cmdline = ("/proc/cmdline", "root=UUID=a resume=UUID=b\n");
        let line = "Take `resume=` out of the kernel command line.";
        let hook = "/etc/initramfs-tools/conf.d/resume";

        let both = fix(&[RESUME, cmdline], true);
        assert!(both.contains(line) && both.contains(hook), "{both}");
        let only_line = fix(&[RESUME, cmdline], false);
        assert_eq!(only_line, format!("{line} Then restart."));
        let neither = fix(&[RESUME], false);
        assert!(neither.contains("`boot.resumeDevice`"), "{neither}");
        assert!(!neither.contains("resume="), "{neither}");
    }
}
