// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `/nails.conf`, the configuration the kexec entry hands to the PID 1 of
//! its RAM disk, which powers off on anything it refuses.
//!
//! The input is the file. Reading it must never panic, and the format has
//! one spelling: a file that reads writes back as exactly the same bytes,
//! which read again as the same configuration. A crypt line that reads is
//! one the kernel reads as written: printable ASCII words split by single
//! spaces with no backslash (the kernel splits at any white space and reads
//! a backslash as an escape), and no word after the offset that asks for a
//! trim or an integrity layout, in any case (the kernel matches
//! `allow_discards` without case).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nails_fence::conf::{parse, write};

fuzz_target!(|data: &[u8]| {
    let Ok(conf) = parse(data) else {
        return;
    };
    let written = write(&conf).expect("a configuration that reads writes");
    assert_eq!(written.expose(), data, "one spelling");
    let again = parse(written.expose()).expect("what was written reads");
    let rewritten = write(&again).expect("and writes");
    assert_eq!(rewritten.expose(), data);
    for layer in &conf.crypt {
        let params = layer.params.expose();
        let plain = |b: &u8| *b == b' ' || (b.is_ascii_graphic() && *b != b'\\');
        assert!(
            params.iter().all(plain),
            "a crypt line the kernel reads otherwise"
        );
        for word in params.split(|b| *b == b' ').skip(4) {
            let word = word.to_ascii_lowercase();
            assert!(
                word != b"allow_discards" && !word.starts_with(b"integrity"),
                "a refused word"
            );
        }
    }
});
