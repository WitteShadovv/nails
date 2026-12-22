// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_api::events::Event;
use std::path::Path;

/// An event sink that keeps what it gets.
#[derive(Default)]
struct Kept(Vec<Event>);

impl EventSink for Kept {
    fn emit(&mut self, event: Event) {
        self.0.push(event);
    }
}

#[test]
fn activate_takes_the_kernel_release_as_its_own_argument() {
    assert_eq!(activate_args(&KexecArgs::default()), ["activate"]);
    let args = activate_args(&KexecArgs {
        kernel: Some("6.12.1".into()),
    });
    assert_eq!(args, ["activate", "--kernel", "6.12.1"]);
}

#[test]
fn nails_kexec_beside_a_test_binary_is_not_roots_and_refuses() {
    assert!(beside_engine().is_err());
}

#[test]
fn the_question_is_the_one_nails_kexec_asks() {
    let source = include_str!("../../../../nails-kexec/src/activate.rs");
    assert!(
        source.contains(&format!("say(\"{QUESTION}\")")),
        "the question drifted"
    );
}

/// How long a test that starts a process may take before it fails.
pub(crate) const DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

/// Run `test`, which starts a process, on a thread of its own, and fail
/// after [`DEADLINE`] instead of hanging: a stuck child never holds a build
/// server. Every test here that starts a process goes through this (a guard
/// test below checks it).
pub(crate) fn within<T: Send + 'static>(test: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(test());
    });
    match done.recv_timeout(DEADLINE) {
        Ok(out) => out,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            panic!("the test ran past its deadline of {DEADLINE:?}")
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            panic!("the test failed on its thread")
        }
    }
}

/// A token that trips after `delay`, from a thread of its own.
fn trips_after(delay: std::time::Duration) -> CancelToken {
    let token = CancelToken::new();
    let tripped = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        tripped.cancel();
    });
    token
}

/// A stand-in for `nails-kexec` that runs `script` in `sh`, with `$Q` the
/// question.
///
/// SIGINT is set back to its default first: a test run from a shell in the
/// background inherits it ignored, and a shell cannot trap a signal it was
/// started with ignored.
fn stand_in(script: &str) -> Command {
    let mut command = Command::new("env");
    command
        .args(["--default-signal=INT", "sh", "-c", script])
        .env("Q", QUESTION);
    command
}

/// A stand-in that asks, and writes the answer it read to `answered`.
fn asking(answered: &Path) -> Command {
    stand_in(&format!(
        "echo 'a note'; echo \"$Q\"; read a; printf '%s' \"$a\" > {}; echo after; [ \"$a\" = yes ]",
        answered.display()
    ))
}

#[test]
fn a_refusal_before_the_question_ends_the_plan_with_its_lines_and_code() {
    let (planned, kept) = within(|| {
        let mut kept = Kept::default();
        let command = stand_in("echo 'no IOMMU (iommu-off)' >&2; exit 1");
        (plan(command, &mut kept, None), kept)
    });
    let Ok(Planned::Ended(data)) = planned else {
        panic!("a refusal planned");
    };
    assert_eq!(data.code, Some(1));
    assert_eq!(data.lines, ["no IOMMU (iommu-off)"]);
    assert_eq!(
        kept.0,
        [Event::KexecLine {
            text: "no IOMMU (iommu-off)".into()
        }]
    );
}

#[test]
fn the_plan_holds_at_the_question_and_only_the_apply_answers_yes() {
    within(|| {
        let dir = tempfile::tempdir().unwrap();
        let answered = dir.path().join("answer");
        let mut kept = Kept::default();
        let Ok(Planned::Asked(asked)) = plan(asking(&answered), &mut kept, None) else {
            panic!("no question");
        };
        assert_eq!(asked.lines, ["a note"]);
        assert!(!answered.exists(), "answered before the apply");
        let data = asked.apply(&mut kept);
        assert_eq!(std::fs::read_to_string(&answered).unwrap(), "yes");
        assert_eq!(data.code, Some(0));
        assert_eq!(data.lines, ["after"]);
    });
}

#[test]
fn a_withdrawn_plan_answers_nothing_and_waits_for_the_refusal() {
    within(|| {
        let dir = tempfile::tempdir().unwrap();
        let answered = dir.path().join("answer");
        let Ok(Planned::Asked(asked)) = plan(asking(&answered), &mut Kept::default(), None) else {
            panic!("no question");
        };
        drop(asked);
        // The drop waited for the program: its answer is already written.
        assert_eq!(std::fs::read_to_string(&answered).unwrap(), "");
    });
}

#[test]
fn a_hang_up_during_the_plan_closes_the_programs_input() {
    // SIGINT ignored, so only the closed input can end its read.
    let data = within(|| {
        let token = trips_after(std::time::Duration::from_millis(500));
        let command = stand_in("trap '' INT; echo started; read a; echo eof; exit 3");
        match plan(command, &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("the interrupted program planned"),
        }
    });
    assert_eq!(data.code, Some(3));
    assert_eq!(data.lines, ["started", "eof"]);
}

#[test]
fn a_hang_up_during_the_plan_interrupts_the_program() {
    let data = within(|| {
        let token = trips_after(std::time::Duration::from_millis(500));
        let command =
            stand_in("trap 'echo stopped; exit 3' INT; echo started; while :; do sleep 0.1; done");
        match plan(command, &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("the interrupted program planned"),
        }
    });
    assert_eq!(data.code, Some(3));
    assert!(
        data.lines.contains(&"stopped".to_string()),
        "{:?}",
        data.lines
    );
}

#[test]
fn a_question_printed_with_anything_more_is_no_question() {
    // The program then waits on its read; the window's stop ends it.
    let data = within(|| {
        let token = trips_after(std::time::Duration::from_millis(500));
        let command = stand_in("echo \"$Q \"; read a; exit 1");
        match plan(command, &mut Kept::default(), Some(&token)) {
            Ok(Planned::Ended(data)) => data,
            _ => panic!("a different line asked"),
        }
    });
    // Ended by the SIGINT or by the closed input: never a pass.
    assert_ne!(data.code, Some(0));
}

/// A withdrawn plan whose program neither reads its end nor stops printing
/// is ended once the wait runs out.
#[test]
fn a_withdrawn_program_that_keeps_printing_is_ended() {
    let ended = within(|| {
        let command = stand_in(
            "echo \"$Q\"; trap '' INT; exec 0</dev/null; while :; do echo x; sleep 0.01; done",
        );
        let Ok(Planned::Asked(asked)) = plan(command, &mut Kept::default(), None) else {
            panic!("no question");
        };
        let begun = std::time::Instant::now();
        drop(asked);
        begun.elapsed()
    });
    assert!(ended < std::time::Duration::from_secs(10), "{ended:?}");
}

/// Init makes `<volume>/nails` a link to nails-kexec: an engine there would
/// be replaced, one in a folder of its own would not.
#[test]
fn init_is_refused_where_it_would_replace_the_engine() {
    let root = Path::new("/mnt/v");
    assert!(init_replaces(Path::new("/mnt/v/nails"), root));
    assert!(!init_replaces(Path::new("/mnt/v/window/nails"), root));
    assert!(!init_replaces(Path::new("/mnt/v/nails-kexec"), root));
}

/// The mount root of a test's own file is found by device, and is a
/// directory above it.
#[test]
fn the_mount_root_is_the_highest_directory_on_the_same_device() {
    let dir = tempfile::tempdir().unwrap();
    let root = mount_root(dir.path()).unwrap();
    assert!(dir.path().starts_with(&root), "{root:?}");
}

/// The guard: every test in these files that starts a process does it
/// inside [`within`], so none can hold a build server.
#[test]
fn every_test_that_starts_a_process_has_a_deadline() {
    let files: [(&str, &str, &[&str]); 2] = [
        (
            "kexec_tests.rs",
            include_str!("kexec_tests.rs"),
            &["plan(", "stand_in(", "asking(", "Command::new("],
        ),
        (
            "ops_tests.rs",
            include_str!("ops_tests.rs"),
            &["held(", "kexec::plan("],
        ),
    ];
    for (name, source, starts) in files {
        for test in source.split("#[test]").skip(1) {
            let body = test.split("\n}\n").next().unwrap_or(test);
            let starts_one = starts.iter().any(|start| body.contains(start));
            let guard = body.contains("fn every_test_that_starts_a_process_has_a_deadline");
            assert!(
                !starts_one || guard || body.contains("within("),
                "{name}: a test starts a process without a deadline: {}",
                body.lines().next().unwrap_or_default()
            );
        }
    }
}
