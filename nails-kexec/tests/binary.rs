// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The built program itself: a line it does not know gets the usage and
//! exit status 2, before it looks at anything else.

use std::process::Command;

#[test]
fn an_unknown_line_gets_the_usage_and_status_2() {
    for args in [&[][..], &["no-such-verb"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_nails-kexec"))
            .args(args)
            .output()
            .expect("the program ran");
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(nails_kexec::cli::USAGE), "{args:?}: {output:?}");
    }
}
