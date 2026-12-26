// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the binary does before it may change anything: the refusals a run
//! without root meets, and the question whether a unit is active. The tests
//! that enter a verb return early as root, where the verb would go on.

use super::*;
use nails_sys::test_support::write_executable;

fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// `ExitCode` has no equality: its debug form tells the codes apart.
fn code(code: ExitCode) -> String {
    format!("{code:?}")
}

#[test]
fn only_root_passes_the_root_check() {
    assert_eq!(root().map_err(|r| r.id), if is_root() { Ok(()) } else { Err("root") });
}

#[test]
fn only_the_entrys_lines_are_its_own() {
    let line =
        |words: &[&str]| is_entry_line(&words.iter().map(OsString::from).collect::<Vec<_>>());
    assert!(line(&["activate"]) && line(&["emergency"]) && line(&["activate", "--cancel"]));
    assert!(!line(&[]) && !line(&["verify"]) && !line(&["emergency", "now"]));
}

#[test]
fn activate_and_check_fail_without_root() {
    if is_root() {
        return;
    }
    let arg0 = OsString::from("nails-kexec");
    let refused = before_copy(&[]);
    assert!(matches!(&refused, Ended::Refused(r) if r.id == "root"), "not refused for root");
    assert_eq!(code(activate(&arg0, &[], None)), code(ExitCode::FAILURE));
    assert_eq!(code(check(None)), code(ExitCode::FAILURE));
}

#[test]
fn status_outside_a_session_is_the_decoys() {
    let refused = || Err(Refusal::new("volume-mount", "looked for the decoy's volume"));
    assert_eq!(status(None, refused).expect_err("the decoy's lookup").id, "volume-mount");
    assert!(!in_session(), "the system the tests run on is no session");
}

#[test]
fn a_unit_is_active_only_where_systemctl_says_so() {
    let dir = tempfile::tempdir().expect("a directory");
    let systemctl = dir.path().join("systemctl");
    let script = "#!/bin/sh\n[ \"$*\" = \"is-active --quiet up.service\" ]\n";
    write_executable(&systemctl, script, 0o755);
    assert!(unit_active(Some(&systemctl), "up.service"));
    assert!(!unit_active(Some(&systemctl), "down.service"));
    assert!(!unit_active(None, "up.service"), "no systemctl");
}

#[test]
fn a_failed_core_dump_guard_refuses_all_but_the_verbs_that_end_or_guard_a_session() {
    let error = std::io::Error::from_raw_os_error(libc::EPERM);
    let refusal = |verb: Verb| dump_refusal(&verb, &error).map(|refusal| refusal.id);
    for verb in [
        Verb::Activate { kernel: None },
        Verb::Check { kernel: None },
        Verb::Status,
        Verb::Media,
        Verb::Unfence { identity: "8:0:1".into() },
        Verb::Init { source: "/x#y".into() },
        Verb::Clone { with: Vec::new() },
    ] {
        assert_eq!(refusal(verb), Some("core-dump"));
    }
    // Said to an operator who may not be root: no word the decoy may not hold.
    let text = dump_refusal(&Verb::Check { kernel: None }, &error)
        .expect("refused")
        .text
        .to_ascii_lowercase();
    assert_eq!(crate::checks::WITHHELD.iter().find(|word| text.contains(**word)), None);
    for verb in
        [Verb::Cancel, Verb::Deactivate, Verb::Emergency, Verb::Listen, Verb::Guard, Verb::Refence]
    {
        assert_eq!(refusal(verb), None);
    }
}

#[test]
fn a_recorded_terminal_is_refused_before_the_core_dumps() {
    let dumps = || Refusal::new("core-dump", "on");
    let recorded = || Err(Refusal::new("terminal-recorded", "by script"));
    for verb in [
        Verb::Activate { kernel: None },
        Verb::Check { kernel: None },
        Verb::Status,
        Verb::Media,
        Verb::Init { source: "/x#y".into() },
        Verb::Clone { with: Vec::new() },
    ] {
        assert_eq!(first_refusal(&verb, dumps(), recorded).id, "terminal-recorded");
        assert_eq!(first_refusal(&verb, dumps(), || Ok(())).id, "core-dump");
    }
    // The others never ask, so neither does this.
    let asked = || -> Result<(), Refusal> { panic!("asked") };
    let unfence = Verb::Unfence { identity: "8:0:1".into() };
    assert_eq!(first_refusal(&unfence, dumps(), asked).id, "core-dump");
}

/// `status` and `media` run in a session too, where a recorder writes to the
/// volume: there only root is asked for.
#[test]
fn a_recorded_terminal_is_asked_about_on_the_decoy_alone() {
    let recorded = || -> Result<(), Refusal> { Err(Refusal::new("terminal-recorded", "sudo")) };
    let refused = on_the_decoy(false, recorded).expect_err("the decoy");
    assert_eq!(refused.id, "terminal-recorded");
    assert_eq!(on_the_decoy(false, || Ok(7)), Ok(Some(7)), "what it gives is kept");
    let asked = || -> Result<(), Refusal> { panic!("asked in a session") };
    assert_eq!(on_the_decoy(true, asked), root().map(|()| None));
}

/// `deactivate` on the decoy would shut it down with the programs open there.
#[test]
fn deactivate_powers_off_in_a_session_alone() {
    let asked = std::cell::Cell::new(0);
    let end = || {
        asked.set(asked.get() + 1);
        Ok(())
    };
    let refused = end_session(Ok(false), end).expect_err("no session");
    assert_eq!((refused.id, asked.get()), ("not-session", 0));
    assert!(refused.text.contains("nothing changed"), "{}", refused.text);
    // Not told is not no: a session may run, and `emergency` still ends it.
    let untold = end_session(Err("cannot read x".into()), end).expect_err("not told");
    assert_eq!((untold.id, asked.get()), ("unreadable", 0));
    assert!(untold.text.contains("cannot tell") && untold.text.contains("cannot read x"));
    assert!(untold.text.contains("`emergency`") && !untold.text.contains("no session"));
    assert_eq!((end_session(Ok(true), end), asked.get()), (Ok(()), 1));
    let own = include_str!("entry.rs");
    assert_eq!(own.matches("power::deactivate").count(), 1);
    assert!(own.contains("end_session(session_here(), power::deactivate)"));
}

/// A reading that fails is told apart from a system that is no session.
#[test]
fn a_session_that_cannot_be_told_is_not_a_no() {
    let denied = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let table = |kind: &str| Ok(format!("1 0 253:0 / / rw - {kind} /dev/x rw\n").into_bytes());
    let named = |name: &str| {
        let name = name.to_string();
        move |_, _| Ok(Some(name))
    };
    assert_eq!(session_by(table("ext4"), named("nails-root\n")), Ok(true));
    assert_eq!(session_by(table("ext4"), named("luks-1\n")), Ok(false));
    assert_eq!(session_by(table("ext4"), |_, _| Ok(None)), Ok(false));
    assert_eq!(session_by(table("btrfs"), |_, _| panic!("asked")), Ok(false));
    let why = session_by(Err(denied()), named("nails-root")).expect_err("no mount table");
    assert!(why.contains("/proc/self/mountinfo"), "{why}");
    let why = session_by(table("ext4"), |_, _| Err(denied())).expect_err("no name");
    assert!(why.contains("/sys/dev/block/253:0/dm/name"), "{why}");
}

/// A device without a mapping's name has none. One that sysfs does not show at
/// all says nothing.
#[test]
fn a_mappings_name_is_missing_only_on_a_device_that_is_there() {
    let dir = tempfile::tempdir().expect("a directory");
    let name = dir.path().join("8:1/dm/name");
    assert!(dm_name(&name).is_err(), "no such device");
    std::fs::create_dir(dir.path().join("8:1")).expect("the device");
    assert_eq!(dm_name(&name).expect("the device is there"), None);
    std::fs::create_dir(dir.path().join("8:1/dm")).expect("its mapping");
    std::fs::write(&name, "nails-root\n").expect("its name");
    assert_eq!(dm_name(&name).expect("read").as_deref(), Some("nails-root\n"));
    std::fs::remove_file(&name).expect("removed");
    std::fs::create_dir(&name).expect("something that cannot be read");
    assert!(dm_name(&name).is_err(), "not read");
}

mod kernel_tests {
    use super::*;
    use nails_core::test_support::{Rerun, ScratchTmpfs};
    use nix::mount::{MsFlags, mount};
    use std::os::unix::fs::symlink;

    /// A running NixOS session: the program lies on `/`, which the lookup of
    /// the decoy's volume refuses, and /nix/store is a mount of its own, where
    /// the system profile leads.
    #[test]
    fn status_in_a_session_reads_past_the_stores_own_mount() {
        let _ =
            Rerun::new(nails_core::test_path!(status_in_a_session_reads_past_the_stores_own_mount))
                .in_user_mount_ns()
                .run(|| {
                    let dir = ScratchTmpfs::new("");
                    let top = dir.path();
                    let store = top.join("nix/store");
                    let units = store.join("system/etc/systemd/system/multi-user.target.wants");
                    std::fs::create_dir_all(&units).expect("the units");
                    symlink("/dev/null", units.join("syncthing.service")).expect("a unit");
                    let profiles = top.join("nix/var/nix/profiles");
                    std::fs::create_dir_all(&profiles).expect("the profiles");
                    symlink("/nix/store/system", profiles.join("system")).expect("the profile");
                    mount(Some(&store), &store, None::<&str>, MsFlags::MS_BIND, None::<&str>)
                        .expect("the store's own mount");
                    let plain = open_volume(top).expect("the root");
                    let refused = crate::report::session(rustix::fd::AsFd::as_fd(&plain));
                    assert_eq!(refused.expect_err("another mount").id, "unreadable");
                    let decoys =
                        || Err(Refusal::new("volume-mount", "looked for the decoy's volume"));
                    let lines = status(Some(top), decoys).expect("a session's status");
                    assert_eq!(lines[0], "This session's start is not recorded as finished yet.");
                    assert!(lines[1].ends_with("syncthing.service"), "{lines:?}");
                });
    }
}
