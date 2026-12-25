// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the window may open.
//!
//! In the hidden session everything the window writes lands on the hidden
//! volume, so it always opens there: a hidden session that `nails` entered,
//! whose root is the volume itself ([`nails_api::kexec_session`]). On the decoy it would run a toolkit
//! beside the decoy's own desktop, a larger trace surface than the CLI, so it
//! opens only where the decoy keeps no persistent record, no swap on a disk
//! is on, the window can start with every mount `noatime`, a Wayland socket of
//! the operator's is there, the system is no image-based one, and the desktop
//! runs exactly as its trace test saw it ([`ADMITTED_DESKTOPS`]): see
//! [`super::admission`]. The desktop and session type come from the
//! privilege tool's environment or the operator's own shell
//! ([`super::invoker`]).
//!
//! A refusal names every reason, the desktop included, and the command that
//! works instead. It comes before the window's program starts, so nothing
//! has connected to a session bus or the accessibility bus.

use std::path::Path;

use nails_core::preflight::{DecoyPersistenceCheck, PersistenceFinding};
use nails_core::{RealFilesystem, RuntimeEnv};

use super::Refusal;

/// A desktop whose trace test has passed, and exactly where: the whole
/// `XDG_CURRENT_DESKTOP` value the test saw, in a Wayland session, on one
/// release of one distribution. Nothing else counts as tested: a session of
/// another desktop that names this one too (`GNOME-Classic:GNOME`), an X11
/// session, another distribution or another release of it, whose libraries,
/// fonts and services around the same desktop differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Admitted {
    /// The whole `XDG_CURRENT_DESKTOP` value (`GNOME`, `KDE`, `ubuntu:GNOME`).
    pub(super) desktop: &'static str,
    /// The os-release `ID` (`nixos`, `debian`, `fedora`, `ubuntu`).
    pub(super) distribution: &'static str,
    /// The whole os-release `VERSION_ID` (`13`, `44`, `26.04`, `26.11`).
    pub(super) release: &'static str,
    /// The GitHub Actions runs in which all of its trace test's cells passed,
    /// all of one commit.
    pub(super) runs: &'static [&'static str],
}

/// The run that admitted the desktops that name it: every window test on one
/// commit.
const TESTED_IN: &[&str] = &["51762713717"];

/// The desktops whose trace test has passed on the decoy, each where it
/// passed.
///
/// That test has to clear what the window does at every start that its
/// environment cannot turn off, which is all on the session bus: its toolkit
/// starts no program (its winit backend builds winit without sctk-adwaita, so
/// winit's Wayland client-side frame is smithay's fallback frame, which starts
/// none, see `gui/Cargo.toml`), and its command line names no path.
///
/// - AccessKit, the screen reader's way in, asks the accessibility bus
///   whether a screen reader listens (`GetAll` of `org.a11y.Status` on
///   `org.a11y.Bus`, and a `PropertiesChanged` subscription). Where at-spi's
///   bus launcher does not run, that starts it through D-Bus activation, and
///   dbus-daemon logs a line that names the window's command line, `session`.
/// - Slint's winit backend reads the desktop's appearance from the settings
///   portal (`ReadOne`, or `Read` on an older portal, of
///   `org.freedesktop.portal.Settings` for the colour scheme, the accent
///   colour, the font and the cursor blink, and a `SettingChanged`
///   subscription). Its reads carry `NO_AUTO_START`: where
///   xdg-desktop-portal does not run they are refused, and nothing starts.
pub(super) const ADMITTED_DESKTOPS: &[Admitted] = &[
    Admitted {
        desktop: "GNOME",
        distribution: "debian",
        release: "13",
        runs: TESTED_IN,
    },
    Admitted {
        desktop: "GNOME",
        distribution: "fedora",
        release: "44",
        runs: &["51820799904", "51837880939"],
    },
    Admitted {
        desktop: "KDE",
        distribution: "fedora",
        release: "44",
        runs: TESTED_IN,
    },
    Admitted {
        desktop: "GNOME",
        distribution: "nixos",
        release: "26.11",
        runs: TESTED_IN,
    },
    Admitted {
        desktop: "KDE",
        distribution: "nixos",
        release: "26.11",
        runs: TESTED_IN,
    },
    Admitted {
        desktop: "ubuntu:GNOME",
        distribution: "ubuntu",
        release: "26.04",
        runs: &["51820799904", "51837880939"],
    },
];

/// What the gate knows about a decoy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DecoyFacts {
    /// Each persistent record the decoy keeps, or may keep where NAILS cannot
    /// tell, with its fix.
    pub(super) persistence: Vec<PersistenceFinding>,
    /// `XDG_CURRENT_DESKTOP`, when set.
    pub(super) desktop: Option<String>,
    /// The name logind has of the session at the seat, where it is another
    /// desktop's than `desktop`: the shell is older than the session.
    pub(super) other_desktop: Option<String>,
    /// `XDG_SESSION_TYPE`, when set.
    pub(super) session_type: Option<String>,
    /// The os-release `ID`, when the host names one.
    pub(super) distribution: Option<String>,
    /// The os-release `VERSION_ID`, when the host names one.
    pub(super) release: Option<String>,
    /// Why this system is of a kind no trace test ran on, whatever its
    /// release: NAILS does not support it, an image-based one above all.
    pub(super) unsupported: Option<String>,
    /// Whether the operator's runtime directory holds a Wayland socket of the
    /// operator's, the one the window would connect to.
    pub(super) wayland_socket: bool,
    /// Each active swap that is no zram in RAM alone: the window's memory could be
    /// written to a disk there.
    pub(super) disk_swaps: Vec<String>,
    /// Whether the launcher can start the window with every mount `noatime`
    /// ([`nails_sys::noatime::may_spawn_without_access_times`]).
    pub(super) noatime: bool,
}

/// Where the window opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// In a hidden session.
    HiddenSession,
    /// Beside the decoy's desktop.
    Decoy,
}

/// Let the window open and say where, with the desktop it judged on the
/// decoy, or refuse with every reason it does not: open in a hidden session, and on the decoy as [`decide_on_decoy`]
/// decides on the facts, which are read only there. `runtime` is the
/// operator's runtime directory, not judged yet.
pub(super) fn admit(
    env: &RuntimeEnv,
    engine: &Path,
    operator_uid: u32,
    runtime: &Path,
) -> Result<(Place, Option<String>), Refusal> {
    if in_kexec_session() {
        return Ok((Place::HiddenSession, None));
    }
    // A test's waiver skips the decision alone: the gate still reads what it
    // reads, so a trace test sees those reads too.
    let facts = decoy_facts(env, operator_uid, runtime);
    if !decoy_gate_waived(env) {
        decide_on_decoy(&facts, ADMITTED_DESKTOPS, engine)?;
    }
    Ok((Place::Decoy, facts.desktop))
}

/// Whether the window that opens in `place` gets the variable `name` of the
/// launcher's environment, of those its allowlist takes
/// ([`nails_api::window_env`]). On the decoy it gets no way to an X11 display:
/// the trace tests ran on Wayland.
pub(super) fn passes(place: Place, name: &std::ffi::OsStr) -> bool {
    place == Place::HiddenSession || !(name == "DISPLAY" || name == "XAUTHORITY")
}

/// Whether the Wayland socket the window would connect to is there and
/// `uid`'s.
fn wayland_socket(env: &RuntimeEnv, runtime: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let named = env
        .inherited
        .iter()
        .find(|(key, _)| *key == "WAYLAND_DISPLAY")
        .map(|(_, value)| value);
    nails_api::window_env::wayland_display(runtime, named).is_some_and(|name| {
        std::fs::symlink_metadata(runtime.join(name)).is_ok_and(|meta| meta.uid() == uid)
    })
}

/// Whether `/` is the root of a hidden session that `nails-kexec` entered,
/// read from the live mount table and sysfs. Anything unreadable reads as
/// no: the decoy's gate, the stricter one.
fn in_kexec_session() -> bool {
    std::fs::read("/proc/self/mountinfo").is_ok_and(|mountinfo| {
        nails_api::kexec_session::is_session(&mountinfo, &|major, minor| {
            std::fs::read_to_string(nails_api::kexec_session::dm_name_path(major, minor)).ok()
        })
    })
}

/// What the gate reads of the decoy, without writing anything: its
/// persistent records, its os-release and image marks, its active swaps, the
/// Wayland socket, and the desktop and
/// session type, from the launcher's own environment or, where the privilege
/// tool dropped either, from the environment of the operator's process that
/// started the tool ([`super::invoker`]).
fn decoy_facts(env: &RuntimeEnv, operator_uid: u32, runtime: &Path) -> DecoyFacts {
    let own = |name: &str| {
        env.inherited
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.to_string_lossy().into_owned())
    };
    let (mut desktop, mut session_type) = (own("XDG_CURRENT_DESKTOP"), own("XDG_SESSION_TYPE"));
    if desktop.is_none() || session_type.is_none() {
        let shell = super::invoker::session_vars(
            Path::new("/proc"),
            std::os::unix::process::parent_id(),
            operator_uid,
        );
        desktop = desktop.or(shell.desktop);
        session_type = session_type.or(shell.session_type);
    }
    let live = super::invoker::live(Path::new(super::invoker::SESSIONS), operator_uid);
    let session_type = live.session_type.or(session_type);
    let other_desktop = live.desktop.filter(|live| {
        desktop
            .as_deref()
            .is_some_and(|desktop| super::invoker::contradicts(desktop, live))
    });
    let profile = nails_core::platform::detect(&RealFilesystem).ok();
    DecoyFacts {
        persistence: DecoyPersistenceCheck::persistence(&RealFilesystem),
        desktop,
        other_desktop,
        session_type,
        distribution: profile.as_ref().and_then(|p| p.id.clone()),
        release: profile
            .as_ref()
            .and_then(|p| p.version_id.as_deref())
            .map(|version| version.trim().to_string()),
        unsupported: profile.as_ref().and_then(super::admission::unsupported),
        wayland_socket: wayland_socket(env, runtime, operator_uid),
        disk_swaps: std::fs::read_to_string("/proc/swaps")
            .map(|swaps| {
                super::admission::disk_swaps(&swaps, &|zram| {
                    super::admission::no_backing_device(&std::fs::read_to_string(format!(
                        "/sys/block/{zram}/backing_dev"
                    )))
                })
            })
            // A table that cannot be read may hide a swap on disk.
            .unwrap_or_else(|_| vec!["/proc/swaps cannot be read".to_string()]),
        noatime: nails_sys::noatime::may_spawn_without_access_times(),
    }
}

/// A test build may waive the decoy gate's decision, which no test host
/// passes.
#[cfg(feature = "test-hooks")]
fn decoy_gate_waived(env: &RuntimeEnv) -> bool {
    env.test_hooks.admit_window.is_some()
}

#[cfg(not(feature = "test-hooks"))]
#[inline]
fn decoy_gate_waived(_env: &RuntimeEnv) -> bool {
    false
}

/// The gate on a decoy with `facts`, where the `admitted` desktops passed
/// their trace test. `engine` names the command that works instead.
pub(super) fn decide_on_decoy(
    facts: &DecoyFacts,
    admitted: &[Admitted],
    engine: &Path,
) -> Result<(), Refusal> {
    super::admission::decide(facts, admitted, engine)
}
