// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use nails_core::next_step::{NextStep, sudo_line};
use nails_core::output::{Mark, Style};
use nails_core::preflight::InstallAtShutdown;
use nails_core::status::{Posture, RequiredUnitView, StatusReport};
use nails_core::time::Zone;

use super::{config_file_label, read_recent_logs};
use crate::cli::output::dto::system_state_label;

/// How and why the session keeps a unit a boot target requires from
/// starting, for the human report.
fn required_unit_line(unit: &RequiredUnitView) -> String {
    const UNREACHED: &str = "the boot target that requires it is not reached";
    match unit.reason {
        "required_at_boot" => "skipped, as a boot target requires it".to_string(),
        "device_absent" => match &unit.device {
            Some(device) => format!(
                "masked, as its device {} was not there; {UNREACHED}",
                device.display()
            ),
            None => format!("masked, as its device was not there; {UNREACHED}"),
        },
        "undetermined" => {
            format!("masked, as NAILS could not tell what it is or pulls in; {UNREACHED}")
        }
        "skip_undone" => {
            format!("masked, as a drop-in of the decoy's would undo its skip; {UNREACHED}")
        }
        "pulls_in_mount" => format!(
            "masked, as its skip would pull in a decoy mount the session does not keep off; \
             {UNREACHED}"
        ),
        _ => "masked, as the fstab lines or unit files for it disagree; where the one the hidden \
              systemd reads has a boot target require it, that target is not reached"
            .to_string(),
    }
}

/// What an activation would make the decoy's unattended-upgrades do, by the
/// cause for which activation refuses it, as the human report says it.
fn install_at_shutdown_line(install: InstallAtShutdown) -> String {
    match install {
        InstallAtShutdown::On => "unattended-upgrades installs at shutdown on the decoy: an \
                                  activation would run that install on the decoy disk, and \
                                  activation refuses it"
            .to_string(),
        InstallAtShutdown::RefusedFile => {
            "apt refuses a file of its configuration on the decoy: at an activation \
             unattended-upgrades' shutdown helper installs nothing but writes two ERROR lines, on \
             the decoy disk unless it started with the file already refused, and activation \
             refuses it"
                .to_string()
        }
        InstallAtShutdown::Unknown => "NAILS cannot tell whether unattended-upgrades installs at \
                                       shutdown on the decoy: an activation could run that \
                                       install on the decoy disk, and activation refuses it"
            .to_string(),
        InstallAtShutdown::UnknownWithoutRoot => format!(
            "NAILS cannot tell without root whether unattended-upgrades installs at shutdown on \
             the decoy, as only root can read its shutdown helper's environment: run `{}`",
            sudo_line(NextStep::Status)
        ),
    }
}

/// Print the status header box.
pub fn print_status_header(style: Style) {
    if style.ascii {
        println!("=======================================");
        println!("  NAILS Status Report");
        println!("=======================================");
    } else {
        println!("╭─────────────────────────────────────╮");
        println!("│  NAILS Status Report                │");
        println!("╰─────────────────────────────────────╯");
    }
    println!();
}

/// The lines of the human status report (without the header and logs), with
/// the times in `zone` with their offset from UTC: `2026-10-14 21:41:59
/// +02:00`. In the local zone that is the time the desktop clock shows; the
/// JSON output and the files on the volume keep UTC.
pub(super) fn status_lines(
    report: &StatusReport,
    details: bool,
    style: Style,
    zone: &Zone,
) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "Security Posture:   {}",
        report.posture.render(style)
    ));
    if let Some(reason) = &report.reason {
        out.push(format!("  {reason}"));
    }
    if let Some(remediation) = &report.remediation {
        out.push(format!("  {}", style.marked(Mark::Arrow, remediation)));
    }
    if let Some(refused) = &report.switch_refusal {
        out.push(format!(
            "Last switch:        refused at {}",
            zone.stamp(refused.at)
        ));
        out.push(format!("  {}", style.marked(Mark::Warn, &refused.reason)));
    }
    // A record that could not be read or trusted is shown as such, never as
    // the inactive default that stands in for it.
    out.push(if report.record_unreadable() {
        "State:              Unknown (the state file could not be read or trusted)".to_string()
    } else {
        format!(
            "State:              {} (recorded)",
            system_state_label(&report.state)
        )
    });
    if let Some(entered) = report.entered_at {
        out.push(format!("Entered:            {}", zone.stamp(entered)));
    }
    if let Some(uptime) = report.uptime {
        out.push(format!(
            "Uptime:             {}",
            nails_core::status::format_uptime(uptime)
        ));
    }
    if let Some(system) = &report.hidden_system {
        out.push(format!("Hidden system:      {system}"));
    }
    if report.posture == Posture::Active || details {
        for mount in &report.policy_mounts {
            out.push(format!(
                "  {} {} ({})",
                style.mark(Mark::Bullet),
                mount.target.display(),
                mount.kind
            ));
        }
        if !report.masked_units.is_empty() {
            out.push(format!(
                "Masked decoy units: {}",
                report.masked_units.join(", ")
            ));
        }
        if !report.required_units.is_empty() {
            out.push("Required at boot, kept off:".to_string());
            for unit in &report.required_units {
                out.push(format!(
                    "  {} {}: {}",
                    style.mark(Mark::Bullet),
                    unit.unit,
                    required_unit_line(unit)
                ));
            }
        }
    }
    out.push(format!(
        "Hidden volume:      {} ({})",
        report.hidden_root.display(),
        if report.hidden_root_mounted {
            "mounted"
        } else {
            "not mounted"
        }
    ));
    if let Some(reason) = &report.accepted_decoy_storage {
        out.push(format!(
            "  {} --allow-decoy-storage: {reason}; {}",
            style.mark(Mark::Warn),
            nails_core::hidden_root::refusal::OVERRIDE_CONSEQUENCE
        ));
    }
    if let Some(cover) = &report.hidden_root_covered_by {
        out.push(format!(
            "  {} {} is mounted over it: files saved there go to that disk \
             (`sudo umount {}` takes it off)",
            style.mark(Mark::Warn),
            cover.source,
            nails_core::next_step::shell_word(cover.mount_point.as_os_str())
        ));
    }
    if report.decoy_persistent && report.posture != Posture::Active {
        // A record NAILS found says more than one it cannot tell about.
        let line = if report.decoy_persistence_untold.is_empty() {
            "The decoy keeps a persistent journal or syslog: the soft-reboots are recorded on its disk".to_string()
        } else {
            format!(
                "NAILS cannot tell whether the decoy keeps a persistent journal or syslog ({}): the soft-reboots may be recorded on its disk",
                report.decoy_persistence_untold.join("; ")
            )
        };
        out.push(style.marked(Mark::Warn, line));
    }
    if report.decoy_kdump_armed && report.posture != Posture::Active {
        let line = match &report.decoy_kdump_untold {
            None => "kdump is armed on the decoy: a kernel crash in a hidden session writes its memory to the decoy disk, and activation refuses it".to_string(),
            Some(why) => format!(
                "kdump is armed on the decoy, or NAILS cannot tell ({why}): a kernel crash in a hidden session may write its memory to the decoy disk, and activation refuses it"
            ),
        };
        out.push(style.marked(Mark::Warn, line));
    }
    if let Some(install) = report.decoy_install_at_shutdown
        && report.posture != Posture::Active
    {
        out.push(style.marked(Mark::Warn, install_at_shutdown_line(install)));
    }
    if let Some(last) = &report.last_activation {
        out.push(format!(
            "Last activation:    took {} (finished {})",
            nails_core::timing::format_duration(std::time::Duration::from_millis(last.duration_ms)),
            zone.stamp(last.finished_at)
        ));
        if let Some(why) = &last.setup_failure {
            out.push(style.marked(
                Mark::Warn,
                format!(
                    "The hidden system's setup script (activate) failed at the last activation: \
                     {why}. Some of the hidden system may not be set up (users, /etc, services)."
                ),
            ));
        }
    }
    for reminder in &report.opsec_reminders {
        out.push(reminder.render(style));
    }
    out
}

/// Print the status report for people. `details` adds the resolved paths, the
/// policy mounts on every posture and the recent log lines.
pub fn print_status_human(
    report: &StatusReport,
    details: bool,
    config_path: &std::path::Path,
    state_path: &std::path::Path,
    hidden_volume_root: &std::path::Path,
    log_path: &std::path::Path,
    style: Style,
) {
    print_status_header(style);
    for line in status_lines(report, details, style, Zone::local()) {
        println!("{line}");
    }
    if details {
        println!();
        println!("Details:");
        println!("  Config file:        {}", config_file_label(config_path));
        println!("  Hidden volume root: {}", hidden_volume_root.display());
        println!("  State file:         {}", state_path.display());
        println!("  Log path:           {}", log_path.display());
        println!(
            "  State loaded:       {}",
            match report.state_source {
                "loaded" => "normal",
                "missing" => "fresh default (no file)",
                "unreadable" => "unreadable (state unknown, using defaults)",
                _ => "corrupt (state unknown, using defaults)",
            }
        );
        if let Some(logs) =
            read_recent_logs(log_path, report.entered_at, false, style, Zone::local())
        {
            println!();
            println!("Recent log lines:");
            for line in logs {
                println!("  {line}");
            }
        }
    }
}
