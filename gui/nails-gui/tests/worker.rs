// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The worker against a fake helper: what the window hears for each ask,
//! the plan that waits for its apply or is withdrawn, the session that ends,
//! and pkexec's own way of ending before the helper speaks.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use nails_api::protocol::{Frame, Hello, KexecArgs, Op, PROTOCOL_VERSION, Request, Token};
use nails_gui::client::{Plan, PlanData, ours};
use nails_gui::worker::{Ask, Connect, Failure, HangUp, Kind, Update, Worker, spawn};
use serde_json::json;
use support::{FakeHelper, hello_answer, result};

/// How long the window waits to hear from the worker before the test fails.
const PATIENCE: Duration = Duration::from_secs(10);

/// The window's side of a worker: its asks and what it hears.
struct Window {
    worker: Worker,
    heard: Receiver<Update>,
}

impl Window {
    fn on(connect: Connect) -> Self {
        let (tell, heard) = channel();
        let worker = spawn(connect, None, move |update| {
            let _ = tell.send(update);
        });
        Self { worker, heard }
    }

    fn next(&self) -> Update {
        self.heard
            .recv_timeout(PATIENCE)
            .expect("the worker reports")
    }

    fn ask(&self, ask: Ask) {
        assert!(self.worker.ask(ask), "the worker listens");
    }
}

fn helper<F>(mut respond: F) -> (Window, FakeHelper)
where
    F: FnMut(&Request) -> Option<Vec<Frame>> + Send + 'static,
{
    let (stream, helper) = FakeHelper::start(ours(), move |request| match &request.op {
        Op::Hello(hello) => Some(vec![hello_answer(request.id, hello)]),
        _ => respond(request),
    });
    let window = Window::on(Connect::Stream(stream));
    assert_eq!(window.next(), Update::Connected(ours()));
    (window, helper)
}

fn token() -> String {
    "fedcba9876543210".repeat(2) // pragma: allowlist secret
}

#[test]
fn a_kexec_status_is_running_and_then_answered() {
    let (window, helper) = helper(|request| {
        Some(vec![result(
            request.id,
            0,
            json!({"command": "kexec_status"}),
        )])
    });
    window.ask(Ask::KexecStatus);
    assert_eq!(window.next(), Update::Running(Kind::KexecStatus));
    match window.next() {
        Update::Answered(Kind::KexecStatus, answer) => {
            assert_eq!(answer.envelope["command"], "kexec_status")
        }
        other => panic!("{other:?}"),
    }
    drop(window);
    let ops: Vec<Op> = helper.requests().into_iter().map(|r| r.op).collect();
    assert_eq!(ops, vec![Op::Hello(ours()), Op::KexecStatus]);
}

#[test]
fn a_helper_of_another_release_ends_the_session_at_once() {
    let theirs = Hello {
        protocol: PROTOCOL_VERSION,
        engine: "0.0.1".to_string(),
    };
    let (stream, helper) = FakeHelper::start(theirs.clone(), |_| None);
    let window = Window::on(Connect::Stream(stream));
    assert_eq!(
        window.next(),
        Update::Ended(Failure::Mismatch {
            window: ours(),
            engine: theirs
        })
    );
    assert!(helper.requests().is_empty());
}

#[test]
fn a_helper_that_goes_away_while_a_request_waits_ends_the_session() {
    let (window, _helper) = helper(|_| None);
    window.ask(Ask::KexecStatus);
    assert_eq!(window.next(), Update::Running(Kind::KexecStatus));
    assert_eq!(
        window.next(),
        Update::Ended(Failure::Lost { in_flight: true })
    );
}

fn plan_helper() -> (Window, FakeHelper) {
    helper(|request| {
        let id = request.id;
        Some(match &request.op {
            Op::KexecPlan(_) => vec![result(
                id,
                0,
                json!({"schema_version": 2, "command": "kexec_plan", "ok": true, "data": {
                    "lines": ["check: passed"], "question": "Type yes to go on:",
                    "token": token(),
                }}),
            )],
            Op::KexecApply(_) => vec![result(id, 0, json!({"command": "kexec_apply", "ok": true}))],
            Op::KexecStatus => vec![result(id, 0, json!({"command": "kexec_status"}))],
            _ => return None,
        })
    })
}

fn entry() -> Ask {
    Ask::Plan(Plan::Kexec(KexecArgs::default()))
}

#[test]
fn a_plan_waits_for_its_apply_which_carries_its_token() {
    let (window, helper) = plan_helper();
    window.ask(entry());
    assert_eq!(window.next(), Update::Running(Kind::Plan));
    match window.next() {
        Update::Planned(PlanData::Kexec(data)) => assert_eq!(data.question, "Type yes to go on:"),
        other => panic!("{other:?}"),
    }
    window.ask(Ask::Apply(token()));
    assert_eq!(window.next(), Update::Running(Kind::Apply));
    assert!(matches!(window.next(), Update::Answered(Kind::Apply, _)));
    drop(window);
    let ops: Vec<Op> = helper.requests().into_iter().map(|r| r.op).collect();
    assert_eq!(ops[2], Op::KexecApply(Token { token: token() }));
}

#[test]
fn a_withdrawn_plan_is_dropped_with_a_status_request_and_never_applied() {
    let (window, helper) = plan_helper();
    window.ask(entry());
    assert_eq!(window.next(), Update::Running(Kind::Plan));
    assert!(matches!(window.next(), Update::Planned(_)));
    window.ask(Ask::Withdraw);
    assert_eq!(window.next(), Update::Withdrawn);
    assert_eq!(window.next(), Update::Running(Kind::KexecStatus));
    assert!(matches!(
        window.next(),
        Update::Answered(Kind::KexecStatus, _)
    ));
    // An apply after the withdrawal finds no plan.
    window.ask(Ask::Apply(token()));
    assert_eq!(window.next(), Update::Withdrawn);
    drop(window);
    let ops: Vec<Op> = helper.requests().into_iter().map(|r| r.op).collect();
    assert_eq!(ops.len(), 3, "hello, plan, status: {ops:?}");
    assert!(ops.iter().all(|op| op.apply_token().is_none()), "{ops:?}");
}

#[test]
fn another_request_after_a_plan_withdraws_it() {
    let (window, helper) = plan_helper();
    window.ask(entry());
    assert_eq!(window.next(), Update::Running(Kind::Plan));
    assert!(matches!(window.next(), Update::Planned(_)));
    window.ask(Ask::KexecStatus);
    assert_eq!(window.next(), Update::Running(Kind::KexecStatus));
    assert!(matches!(
        window.next(),
        Update::Answered(Kind::KexecStatus, _)
    ));
    window.ask(Ask::Apply(token()));
    assert_eq!(window.next(), Update::Withdrawn);
    drop(window);
    assert_eq!(helper.requests().len(), 3);
}

#[test]
fn a_plan_with_nothing_to_apply_is_answered_as_the_operation() {
    let (window, _helper) = helper(|request| {
        Some(vec![result(
            request.id,
            7,
            json!({"command": "kexec_plan", "ok": false}),
        )])
    });
    window.ask(entry());
    assert_eq!(window.next(), Update::Running(Kind::Plan));
    match window.next() {
        Update::Answered(Kind::Plan, answer) => assert_eq!(answer.exit, 7),
        other => panic!("{other:?}"),
    }
}

/// A stand-in for pkexec: a shell script with `body`, in a directory of its
/// own that goes with the returned guard.
struct FakePkexec {
    dir: PathBuf,
    program: PathBuf,
}

impl FakePkexec {
    fn new(name: &str, body: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("nails-gui-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("pkexec");
        std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir, program }
    }

    fn connect(&self) -> Connect {
        Connect::pkexec(Ok(self.program.clone()), Path::new("/mnt/data/nails"))
    }
}

impl Drop for FakePkexec {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn pkexec_ending_before_the_helper_speaks_says_why() {
    for (name, body, failure) in [
        ("dismissed", "exit 126", Failure::PasswordDismissed),
        ("unavailable", "exit 127", Failure::PasswordUnavailable),
        (
            "failed",
            "exit 3",
            Failure::NotStarted("the helper ended with exit code 3 before it spoke".to_string()),
        ),
        (
            "signalled",
            "kill -9 $$",
            Failure::NotStarted("the helper was ended by a signal before it spoke".to_string()),
        ),
    ] {
        let pkexec = FakePkexec::new(name, body);
        let window = Window::on(pkexec.connect());
        assert_eq!(window.next(), Update::Ended(failure), "{name}");
    }
}

#[test]
fn a_helper_started_through_pkexec_gets_the_same_handshake() {
    let pkexec = FakePkexec::new(
        "mismatch",
        r#"echo '{"hello":{"protocol":1,"engine":"0.0.1"}}'; read line"#,
    );
    let window = Window::on(pkexec.connect());
    match window.next() {
        Update::Ended(Failure::Mismatch { engine, .. }) => assert_eq!(engine.engine, "0.0.1"),
        other => panic!("{other:?}"),
    }
}

/// What the window connects with when pkexec is `/nonexistent/pkexec`.
fn missing_pkexec() -> Connect {
    Connect::pkexec(
        Ok(PathBuf::from("/nonexistent/pkexec")),
        Path::new("/mnt/data/nails"),
    )
}

#[test]
fn pkexec_that_cannot_be_started_is_said_so() {
    let window = Window::on(missing_pkexec());
    match window.next() {
        Update::Ended(Failure::NotStarted(why)) => {
            assert!(why.starts_with("pkexec could not be started"), "{why}")
        }
        other => panic!("{other:?}"),
    }
    // Without a set-user-ID pkexec nothing is started, and the page says why.
    let why = "no set-user-ID pkexec was found (/run/wrappers/bin/pkexec, /usr/bin/pkexec)";
    let window = Window::on(Connect::pkexec(
        Err(why.to_string()),
        Path::new("/mnt/data/nails"),
    ));
    assert_eq!(
        window.next(),
        Update::Ended(Failure::NotStarted(why.to_string()))
    );
}

#[test]
fn a_hang_up_does_nothing_without_a_session() {
    assert!(!HangUp::default().hang_up());
    let window = Window::on(missing_pkexec());
    assert!(matches!(
        window.next(),
        Update::Ended(Failure::NotStarted(_))
    ));
    assert!(!window.worker.hang_up().hang_up());
}

/// An apply with another token than the plan's applies nothing: the plan is
/// dropped and the helper's withdrawn by a request for the entry's status.
#[test]
fn an_apply_for_another_plan_applies_nothing() {
    let (window, helper) = plan_helper();
    window.ask(entry());
    assert_eq!(window.next(), Update::Running(Kind::Plan));
    assert!(matches!(window.next(), Update::Planned(_)));
    window.ask(Ask::Apply("f".repeat(32)));
    assert_eq!(window.next(), Update::Withdrawn);
    assert_eq!(window.next(), Update::Running(Kind::KexecStatus));
    assert!(matches!(
        window.next(),
        Update::Answered(Kind::KexecStatus, _)
    ));
    drop(window);
    let ops: Vec<Op> = helper.requests().into_iter().map(|r| r.op).collect();
    assert!(ops.iter().all(|op| op.apply_token().is_none()), "{ops:?}");
}

/// A withdrawal with no plan held still reports that it is done.
#[test]
fn a_withdrawal_with_no_plan_reports_it_is_done() {
    let (window, helper) = plan_helper();
    window.ask(Ask::Withdraw);
    assert_eq!(window.next(), Update::Withdrawn);
    drop(window);
    assert_eq!(helper.requests().len(), 1, "only the hello");
}
