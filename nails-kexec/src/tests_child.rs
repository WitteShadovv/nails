// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! A child of the test program, for a step that acts on its own process:
//! its signal handlers, its standard input and its standard error. The
//! child runs one ignored test, which does its part only in such a child.

use nails_teardown::test_support::write_executable;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// What makes an ignored test do its part.
const CHILD: &str = "NAILS_KEXEC_TEST_CHILD";

/// Whether this process is a child that runs one test.
pub fn is_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Run the ignored test `name` (its path in the crate) alone in a child of
/// this test program, with `input` on its standard input.
pub fn child(name: &str, input: &str) -> Output {
    let program = std::env::current_exe().expect("this program");
    let mut started = Command::new(program)
        .args(["--exact", name, "--ignored", "--test-threads=1", "--nocapture"])
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the child started");
    let mut stdin = started.stdin.take().expect("a pipe");
    stdin.write_all(input.as_bytes()).expect("the input");
    drop(stdin);
    let output = started.wait_with_output().expect("the child ended");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("running 1 test"), "the child ran no test: {output:?}");
    output
}

/// A fake tool in `dir` named `name`, a shell script with the body `body`.
pub fn tool(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    write_executable(&path, format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}
