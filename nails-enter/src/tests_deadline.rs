// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A deadline for the tests of a step that must end: a loop that never
//! ends fails its test, rather than hang the run.

use std::time::Duration;

/// What `f` returns, unless it runs longer than ten seconds.
pub fn within<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(f()));
    result.recv_timeout(Duration::from_secs(10)).expect("it ended in time")
}
