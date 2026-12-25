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
    assert_eq!(code(check(&[], None)), code(ExitCode::FAILURE));
}

/// A start puts a version that waits in place, unless another program than
/// the volume's own runs, and it stops when no person typed it.
#[test]
fn a_waiting_version_is_put_in_place_by_the_installed_program_only() {
    let dir = tempfile::tempdir().expect("a volume");
    let put = |name: &str, text: &str| {
        let file = dir.path().join(name);
        std::fs::create_dir_all(file.parent().expect("a folder")).expect("the folder");
        write_executable(&file, text, 0o755);
    };
    for name in ["usr/local/sbin/nails", "running"] {
        put(name, "this version");
    }
    put("usr/local/sbin/nails-init", "this start program");
    put("other", "another build");
    let place = |running: &str| place_waiting(dir.path(), &dir.path().join(running));
    assert_eq!(place("running").expect("nothing waits"), None);
    // Laid ready as `update` does it, the sums of `sha256sum` beside them.
    let next = "etc/nails/update/ready";
    put(&format!("{next}/nails"), "the next version");
    put(&format!("{next}/nails-init"), "the next start program");
    put(
        &format!("{next}/version"),
        "99.0.0\n\
         595f263851d654bc36b9b5c8c64a492e3c0f686af486f7c04d117bb71e9bb14e  nails\n\
         c17e0f323bf6cbddf9b5ef851ae02e5e2e7823224cd15792d96291d53ba52be9  nails-init\n",
    );
    let installed =
        || std::fs::read_to_string(dir.path().join("usr/local/sbin/nails")).expect("the program");
    assert_eq!(place("other").expect("left to the check of it"), None);
    assert_eq!(installed(), "this version");
    let new = place("running").expect("put in place").expect("a version");
    assert_eq!(new.to_string(), "99.0.0");
    assert_eq!(installed(), "the next version");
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
        Verb::Update(Update::Undo),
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
        Verb::Update(Update::Network),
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
                    assert!(lines[0].starts_with("This is version "));
                    assert_eq!(lines[1], "This session's start is not recorded as finished yet.");
                    assert!(lines[2].ends_with("syncthing.service"), "{lines:?}");
                });
    }
}
