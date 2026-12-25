// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The decoy's half of the gate: whether the window may open on this decoy,
//! and the refusal that names every reason it may not.
//!
//! The window opens on the decoy only when all of these hold:
//!
//! - the decoy keeps no persistent record (a volatile journal, no syslog or
//!   audit daemon);
//! - no swap on a disk is active: the window is long-lived and its memory is
//!   not locked, so its pages could be written to the decoy disk. zram keeps
//!   them in RAM, unless it writes back to a backing device. Activation needs
//!   the swap off anyway;
//! - the operator's runtime directory holds a Wayland socket of the
//!   operator's: `XDG_SESSION_TYPE` may be left over from an earlier login
//!   (a tmux server's), and the window gets no `DISPLAY` to fall back to;
//! - the session at the seat is of the desktop the shell names, where logind
//!   knows its name;
//! - NAILS supports the system, which no image-based one is (ostree or
//!   composefs: Fedora's Silverblue, Kinoite and the like share the `ID`,
//!   `VERSION_ID` and desktop of the edition that was tested);
//! - the launcher can start the window with every mount `noatime` (root in
//!   the system's own user namespace), so its reads move no access time;
//! - the desktop is admitted exactly as it runs here: the whole
//!   `XDG_CURRENT_DESKTOP` value, a Wayland session, the os-release `ID` and
//!   the whole `VERSION_ID`, as one of [`Admitted`] names them.

use std::path::Path;

use nails_core::platform::HostProfile;

use super::Refusal;
use super::gate::{Admitted, DecoyFacts};
use crate::cli::output::ExitStatus;

/// The session type every trace test ran in.
const TESTED_SESSION: &str = "wayland";

/// The `VARIANT_ID`s of Fedora's image-based editions, whose names do not end
/// in `-atomic` (`sway-atomic`, `cosmic-atomic`).
const IMAGE_VARIANTS: &[&str] = &[
    "silverblue",
    "kinoite",
    "sericea",
    "onyx",
    "coreos",
    "iot",
    "bootc",
];

/// Why a system with `profile` is of a kind no trace test ran on: NAILS does
/// not support it, or its `VARIANT_ID` names an image-based edition. Fedora's
/// ordinary editions name one too (`kde`, `workstation`, `cloud`) and pass.
pub(super) fn unsupported(profile: &HostProfile) -> Option<String> {
    profile.unsupported_reason.clone().or_else(|| {
        profile
            .variant_id
            .as_deref()
            .filter(|variant| image_variant(variant))
            .map(|variant| format!("its VARIANT_ID, {variant}, is an image-based edition."))
    })
}

/// Whether an os-release `VARIANT_ID` names an image-based edition.
fn image_variant(variant_id: &str) -> bool {
    IMAGE_VARIANTS.contains(&variant_id) || variant_id.ends_with("atomic")
}

/// The active swaps of a `/proc/swaps` table whose pages may reach a disk, by
/// their file name as the table gives it: every one but a zram device that
/// `in_ram` says has no backing device. A line the table cannot be read from
/// counts as one, as it may name a swap on a disk.
pub(super) fn disk_swaps(table: &str, in_ram: &dyn Fn(&str) -> bool) -> Vec<String> {
    table
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let name = line.split_whitespace().next()?;
            let device = name.strip_prefix("/dev/").unwrap_or_default();
            let zram = device
                .strip_prefix("zram")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            (!(zram && in_ram(device))).then(|| printable(Some(name), "?"))
        })
        .collect()
}

/// Whether a zram device keeps its pages in RAM, by what reading its
/// `backing_dev` gave: `none`, or no such file where the kernel has no
/// writeback. One that cannot be read may name a disk.
pub(super) fn no_backing_device(read: &std::io::Result<String>) -> bool {
    match read {
        Ok(device) => device.trim() == "none",
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Whether the desktop as it runs here is one `admitted` names.
pub(super) fn is_admitted(facts: &DecoyFacts, admitted: &[Admitted]) -> bool {
    let (Some(desktop), Some(session), Some(distribution), Some(release)) = (
        facts.desktop.as_deref(),
        facts.session_type.as_deref(),
        facts.distribution.as_deref(),
        facts.release.as_deref(),
    ) else {
        return false;
    };
    session == TESTED_SESSION
        && admitted.iter().any(|ok| {
            ok.desktop == desktop && ok.distribution == distribution && ok.release == release
        })
}

/// The gate on a decoy with `facts`, where the `admitted` desktops passed
/// their trace test. `engine` names the command that works instead.
pub(super) fn decide(
    facts: &DecoyFacts,
    admitted: &[Admitted],
    engine: &Path,
) -> Result<(), Refusal> {
    let desktop_admitted = is_admitted(facts, admitted);
    if facts.persistence.is_empty()
        && facts.disk_swaps.is_empty()
        && facts.noatime
        && facts.wayland_socket
        && facts.unsupported.is_none()
        && facts.other_desktop.is_none()
        && desktop_admitted
    {
        return Ok(());
    }
    let binary = nails_core::next_step::shell_word(engine.as_os_str());
    let mut lines = Vec::new();
    if !facts.persistence.is_empty() {
        // A record NAILS cannot tell about counts, and the decoy may keep it.
        let keeps = if facts
            .persistence
            .iter()
            .any(|finding| finding.untold.is_some())
        {
            "keeps, or may keep,"
        } else {
            "keeps"
        };
        lines.push(format!(
            "This decoy {keeps} a record on its disk, so the window does not open here:"
        ));
        lines.extend(
            facts
                .persistence
                .iter()
                .map(|finding| format!("- {}", finding.sentence)),
        );
    }
    if !facts.disk_swaps.is_empty() {
        lines.push(format!(
            "A swap on a disk is on ({}), so the window's memory could be written to this \
             disk. Turn swap off (sudo swapoff -a) or use zram without a backing device.",
            facts.disk_swaps.join(", ")
        ));
    }
    if !facts.noatime {
        lines.push(
            "The window cannot start here with every mount noatime (the launcher does not run \
             as root of the system's own user namespace), so its reads would move access \
             times on this disk."
                .to_string(),
        );
    }
    if !facts.wayland_socket {
        lines.push(
            "Your runtime folder holds no Wayland socket of yours (wayland-0, say), so the \
             window has no Wayland desktop to open on."
                .to_string(),
        );
    }
    if let Some(why) = &facts.unsupported {
        lines.push(format!(
            "The window does not open on this kind of system: {why}"
        ));
    }
    if let Some(live) = &facts.other_desktop {
        lines.push(format!(
            "The desktop at the seat is another one ({}) than this shell names: it is older \
             than your login, as in tmux. Use a new terminal.",
            printable(Some(live), "?")
        ));
    }
    if !desktop_admitted {
        lines.push(not_this_desktop(facts, admitted));
    }
    let (status, code) = if !facts.persistence.is_empty() {
        lines.push(format!(
            "Fix this first: sudo {binary} check lists every finding."
        ));
        (ExitStatus::PreflightRefused, "decoy_persistent")
    } else if !facts.disk_swaps.is_empty() {
        (ExitStatus::PreflightRefused, "decoy_swap")
    } else if !facts.noatime {
        (ExitStatus::Unsupported, "no_noatime")
    } else if !facts.wayland_socket {
        (ExitStatus::Unsupported, "no_wayland")
    } else {
        (ExitStatus::Unsupported, "desktop_unsupported")
    };
    lines.push(format!("Use: sudo {binary} activate"));
    Err(Refusal::new(status, code, lines.join("\n")))
}

/// The line that says the window does not open on the desktop here, what that
/// is, where it opens and what works instead.
fn not_this_desktop(facts: &DecoyFacts, admitted: &[Admitted]) -> String {
    let here = format!(
        "{} in a {} session on {} {}",
        printable(facts.desktop.as_deref(), "XDG_CURRENT_DESKTOP is not set"),
        printable(facts.session_type.as_deref(), "XDG_SESSION_TYPE is not set"),
        printable(facts.distribution.as_deref(), "os-release names no ID"),
        printable(facts.release.as_deref(), "and no VERSION_ID"),
    );
    let opens = if admitted.is_empty() {
        String::new()
    } else {
        let desktops: Vec<String> = admitted
            .iter()
            .map(|ok| {
                format!(
                    "{} in a {TESTED_SESSION} session on {} {}",
                    ok.desktop, ok.distribution, ok.release
                )
            })
            .collect();
        format!(" On the decoy it opens on {}.", desktops.join(", "))
    };
    format!(
        "The window does not open on this desktop yet ({here}).{opens} You can do everything \
         in the terminal instead."
    )
}

/// A value as a refusal names it: its printable characters only, or
/// `missing` where it is not set.
fn printable(value: Option<&str>, missing: &str) -> String {
    match value {
        Some(value) if !value.trim().is_empty() => value
            .chars()
            .map(|c| if c.is_ascii_graphic() { c } else { '?' })
            .take(64)
            .collect(),
        _ => missing.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zram_is_no_disk_swap_and_everything_else_is() {
        let table = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
                     /dev/zram0                              partition\t4194300\t0\t100\n\
                     /dev/sda3                               partition\t8388604\t0\t-2\n\
                     /swapfile                               file\t\t2097148\t0\t-3\n\
                     /dev/zramx                              partition\t1\t0\t-4\n";
        let ram = |_: &str| true;
        assert_eq!(
            disk_swaps(table, &ram),
            ["/dev/sda3", "/swapfile", "/dev/zramx"]
        );
        assert!(disk_swaps("Filename Type Size Used Priority\n", &ram).is_empty());
        assert!(disk_swaps("", &ram).is_empty());
        // A zram that writes back to a disk is one, asked for by its name.
        let backed = |device: &str| {
            assert_eq!(device, "zram0");
            false
        };
        assert_eq!(disk_swaps(table, &backed)[0], "/dev/zram0");
    }

    #[test]
    fn a_zram_is_in_ram_only_where_it_names_no_backing_device() {
        use std::io::{Error, ErrorKind};
        assert!(no_backing_device(&Ok("none\n".to_string())));
        assert!(no_backing_device(&Err(Error::from(ErrorKind::NotFound))));
        assert!(!no_backing_device(&Ok("/dev/sda4\n".to_string())));
        assert!(!no_backing_device(&Ok(String::new())));
        assert!(!no_backing_device(&Err(Error::from(
            ErrorKind::PermissionDenied
        ))));
    }

    /// `/etc/os-release` of the Fedora 44 KDE desktop image the trace test
    /// boots, as that guest printed it: Fedora's cloud image with KDE
    /// installed, so its edition is Cloud.
    const FEDORA_44_KDE_IMAGE: &str = r#"NAME="Fedora Linux"
VERSION="44 (Cloud Edition)"
RELEASE_TYPE=stable
ID=fedora
VERSION_ID=44
VERSION_CODENAME=""
PRETTY_NAME="Fedora Linux 44 (Cloud Edition)"
ANSI_COLOR="0;38;2;60;110;180"
LOGO=fedora-logo-icon
CPE_NAME="cpe:/o:fedoraproject:fedora:44"
HOME_URL="https://fedoraproject.org/"
DOCUMENTATION_URL="https://docs.fedoraproject.org/en-US/fedora/f44/"
SUPPORT_URL="https://ask.fedoraproject.org/"
BUG_REPORT_URL="https://bugzilla.redhat.com/"
REDHAT_BUGZILLA_PRODUCT="Fedora"
REDHAT_BUGZILLA_PRODUCT_VERSION=44
REDHAT_SUPPORT_PRODUCT="Fedora"
REDHAT_SUPPORT_PRODUCT_VERSION=44
SUPPORT_END=2027-05-19
VARIANT="Cloud Edition"
VARIANT_ID=cloud
"#;

    fn fedora(variant: &str, ostree: bool) -> HostProfile {
        let fs = nails_core::MockFilesystem::new();
        let variant = format!("VARIANT_ID={variant}\n");
        let os_release = FEDORA_44_KDE_IMAGE.replace("VARIANT_ID=cloud\n", &variant);
        assert!(os_release.contains(&variant));
        fs.mock_add_file("/etc/os-release", &os_release);
        fs.mock_add_file("/proc/1/comm", "systemd");
        if ostree {
            fs.mock_add_file("/run/ostree-booted", "");
        }
        nails_core::platform::detect(&fs).unwrap()
    }

    #[test]
    fn an_ordinary_fedora_passes_and_only_an_image_based_one_is_refused() {
        for edition in ["cloud", "kde", "workstation"] {
            let profile = fedora(edition, false);
            assert_eq!(profile.id.as_deref(), Some("fedora"));
            assert_eq!(profile.version_id.as_deref(), Some("44"));
            assert_eq!(profile.variant_id.as_deref(), Some(edition));
            assert_eq!(unsupported(&profile), None, "{edition}");
        }
        for image in ["kinoite", "silverblue"] {
            let why = unsupported(&fedora(image, false)).expect("refused");
            assert!(why.contains(image), "{why}");
        }
        // The running system's own mark counts, whatever the edition says.
        let why = unsupported(&fedora("kde", true)).expect("refused");
        assert!(why.contains("ostree"), "{why}");
    }

    #[test]
    fn the_image_based_variants_are_told_from_the_editions() {
        for image in ["silverblue", "kinoite", "sway-atomic", "coreos"] {
            assert!(image_variant(image), "{image}");
        }
        for edition in ["kde", "workstation", "cloud", "server", ""] {
            assert!(!image_variant(edition), "{edition}");
        }
    }
}
