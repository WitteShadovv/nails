// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The window's tools end to end, without a display: the window on Slint's
//! headless platform and the real worker against a fake helper that answers
//! with envelopes recorded from the real CLI. Each flow shows the requests
//! the helper reads, in their order, and that an apply carries the token of
//! the plan the person answered, and nothing applies without that answer.

mod screen;
mod support;
mod wired;

use std::sync::mpsc::{Receiver, channel};

use i_slint_backend_testing::AccessibleRole;
use nails_api::protocol::{Op, Request, VerifyArgs};
use nails_gui::text;
use nails_gui::worker::{Connect, Kind, Update};
use serde_json::Value;
use support::{FakePowerOff, fixture, result};
use wired::{Wired, helper, next_request};

/// A decoy's window on a helper that answers each operation of the tools
/// as `respond` says, its main page shown.
fn window(
    mut respond: impl FnMut(&Op) -> Option<(u8, Value)> + Send + 'static,
) -> (Wired, Receiver<Request>, FakePowerOff) {
    let (seen, requests) = channel();
    let (stream, _helper) = helper(seen, move |request| {
        let (exit, envelope) =
            respond(&request.op).unwrap_or_else(|| panic!("no answer for {:?}", request.op));
        vec![result(request.id, exit, envelope)]
    });
    let power_off = FakePowerOff::new("exit 0");
    let wired = Wired::new(Connect::Stream(stream), &power_off, false);
    wired.pump_until(|update| matches!(update, Update::Connected(_)));
    wired.screen.tall();
    (wired, requests, power_off)
}

fn press(wired: &Wired, label: &str) {
    wired
        .screen
        .find_with(label, AccessibleRole::Button)
        .invoke_accessible_default_action();
}

/// Pump until the request of `kind` was answered.
fn until_answered(wired: &Wired, kind: Kind) {
    wired.pump_until(|update| matches!(update, Update::Answered(of, _) if *of == kind));
}

/// The requests the helper read after the hello, `n` of them.
fn ops(requests: &Receiver<Request>, n: usize) -> Vec<Op> {
    (0..n).map(|_| next_request(requests).op).collect()
}

#[test]
fn verify_goes_through_the_helper_and_shows_its_answer() {
    let (wired, requests, _power_off) = window(|op| match op {
        Op::Verify(_) => Some((11, fixture("verify-findings"))),
        _ => None,
    });
    press(&wired, text::VERIFY);
    press(&wired, text::DEEP_SCAN);
    until_answered(&wired, Kind::Verify);
    assert!(wired.screen.shows(text::TRACES_FOUND));
    assert_eq!(
        ops(&requests, 1),
        [Op::Verify(VerifyArgs {
            deep: true,
            ..VerifyArgs::default()
        })]
    );
}
