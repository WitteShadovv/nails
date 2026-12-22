// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::cli::helper::kexec::tests::within;
use crate::cli::helper::session::FrameWriter;
use std::sync::Mutex;

/// A system that records what the session's operations ask of it.
struct Fake {
    session: bool,
    /// The code each verb ends with, by its first argument; a verb not
    /// named cannot be started.
    codes: Vec<(&'static str, Option<i32>)>,
    /// What ran and what powered off, in order.
    log: Mutex<Vec<String>>,
}

impl Fake {
    fn new(session: bool, codes: &[(&'static str, Option<i32>)]) -> Arc<Self> {
        Arc::new(Self {
            session,
            codes: codes.to_vec(),
            log: Mutex::new(Vec::new()),
        })
    }

    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Seam for Fake {
    fn in_session(&self) -> bool {
        self.session
    }

    fn run(&self, args: &[String], _: Option<&mut EventOut>) -> Result<KexecRunData, String> {
        self.log.lock().unwrap().push(args.join(" "));
        let verb = args.first().map(String::as_str).unwrap_or_default();
        self.codes
            .iter()
            .find(|(name, _)| *name == verb)
            .map(|(_, code)| KexecRunData {
                lines: vec![format!("{verb} ran")],
                code: *code,
            })
            .ok_or_else(|| "nails-kexec could not be started".to_string())
    }

    fn power_off(&self) {
        self.log.lock().unwrap().push("power-off".to_string());
    }
}

fn events() -> EventOut {
    EventOut::for_test(FrameWriter::new(Box::new(std::io::sink())))
}

fn result(answer: Answer) -> (ExitStatus, serde_json::Value) {
    match answer {
        Answer::Result { exit, envelope } => (exit, envelope),
        Answer::Refused(error) => panic!("refused: {error:?}"),
    }
}

#[test]
fn outside_a_session_every_page_is_refused_and_nothing_runs() {
    let fake = Fake::new(false, &[("status", Some(0)), ("deactivate", Some(0))]);
    let seam: Arc<dyn Seam> = fake.clone();
    let unfence = UnfenceArgs {
        identity: "8:16:3".to_string(),
    };
    for (answer, command) in [
        (status(seam.as_ref(), &mut events()), SESSION_STATUS),
        (media(seam.as_ref(), &mut events()), SESSION_MEDIA),
        (
            super::unfence(seam.as_ref(), &unfence, &mut events()),
            SESSION_UNFENCE,
        ),
        (end(&seam, &mut events()), SESSION_END),
    ] {
        let (exit, envelope) = result(answer);
        assert_eq!(exit, ExitStatus::Unsupported, "{envelope}");
        assert_eq!(envelope["command"], command);
        assert_eq!(envelope["ok"], false);
        assert_eq!(envelope["error"]["message"], NOT_A_SESSION);
    }
    assert!(emergency(seam.as_ref(), &mut events()).is_none());
    assert!(fake.log().is_empty(), "{:?}", fake.log());
}

#[test]
fn each_page_runs_its_verb_and_passes_on_exit_code_zero_alone() {
    let fake = Fake::new(
        true,
        &[("status", Some(0)), ("media", Some(1)), ("unfence", None)],
    );
    let seam: Arc<dyn Seam> = fake.clone();
    let (exit, envelope) = result(status(seam.as_ref(), &mut events()));
    assert_eq!((exit, &envelope["ok"]), (ExitStatus::Ok, &true.into()));
    assert_eq!(envelope["data"]["lines"][0], "status ran");
    let (exit, envelope) = result(media(seam.as_ref(), &mut events()));
    assert_eq!((exit, &envelope["ok"]), (ExitStatus::Failed, &false.into()));
    let args = UnfenceArgs {
        identity: "8:16:3".to_string(),
    };
    let (exit, envelope) = result(super::unfence(seam.as_ref(), &args, &mut events()));
    assert_eq!(exit, ExitStatus::Failed, "a signal is no pass: {envelope}");
    assert_eq!(fake.log(), ["status", "media", "unfence 8:16:3"]);
}

#[test]
fn a_page_whose_program_cannot_start_fails_and_says_why() {
    let fake = Fake::new(true, &[]);
    let (exit, envelope) = result(status(fake.as_ref(), &mut events()));
    assert_eq!(exit, ExitStatus::Failed);
    assert_eq!(
        envelope["error"]["message"],
        "nails-kexec could not be started"
    );
}

#[test]
fn an_end_that_fails_in_any_way_powers_off_at_once() {
    for code in [Some(1), None] {
        let fake = Fake::new(true, &[("deactivate", code), ("emergency", Some(1))]);
        let seam: Arc<dyn Seam> = fake.clone();
        let (exit, envelope) = result(end(&seam, &mut events()));
        assert_eq!(exit, ExitStatus::Failed);
        assert_eq!(envelope["error"]["message"], NOT_POWERED_OFF);
        assert_eq!(fake.log(), ["deactivate", "emergency", "power-off"]);
    }
    // A program that cannot even be started: the helper's own power-off.
    let fake = Fake::new(true, &[]);
    let seam: Arc<dyn Seam> = fake.clone();
    let (exit, _) = result(end(&seam, &mut events()));
    assert_eq!(exit, ExitStatus::Failed);
    assert_eq!(fake.log(), ["deactivate", "emergency", "power-off"]);
}

#[test]
fn an_end_that_began_but_never_ended_the_session_powers_off_after_the_watch() {
    let fake = Fake::new(true, &[("deactivate", Some(0)), ("emergency", Some(0))]);
    let seam: Arc<dyn Seam> = fake.clone();
    let (exit, envelope) = result(end(&seam, &mut events()));
    assert_eq!((exit, &envelope["ok"]), (ExitStatus::Ok, &true.into()));
    assert_eq!(fake.log(), ["deactivate"], "nothing more before the watch");
    let watched = fake.clone();
    within(move || {
        while watched.log().len() < 3 {
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    assert_eq!(fake.log(), ["deactivate", "emergency", "power-off"]);
}

#[test]
fn the_emergency_of_a_session_runs_its_program_then_powers_off() {
    let fake = Fake::new(true, &[("emergency", Some(0))]);
    let answer = emergency(fake.as_ref(), &mut events()).expect("a session's emergency");
    let (exit, envelope) = result(answer);
    assert_eq!(exit, ExitStatus::Failed, "still here: nothing powered off");
    assert_eq!(envelope["error"]["message"], NOT_POWERED_OFF);
    assert_eq!(fake.log(), ["emergency", "power-off"]);
}

#[test]
fn the_real_system_of_a_test_host_is_no_session() {
    // A build server's root is never the session's: the real seam never
    // reaches its power-off here.
    assert!(!Real.in_session());
}
