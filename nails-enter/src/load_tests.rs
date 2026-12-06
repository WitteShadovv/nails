// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_loaded_flag_reads_one_or_zero_only() {
    assert!(is_loaded("1\n").expect("read"));
    assert!(!is_loaded("0\n").expect("read"));
    for text in ["", "2", "yes", "01"] {
        assert!(is_loaded(text).is_err(), "{text:?}");
    }
}

#[test]
fn the_flag_is_read_from_its_file() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("kexec_loaded");
    std::fs::write(&path, "0\n").expect("write");
    assert!(!loaded(&path).expect("read"));
    assert!(loaded(&dir.path().join("missing")).is_err());
}

#[test]
fn a_refused_load_says_why_in_the_operators_words() {
    for (errno, words) in [
        (libc::EPERM, "does not allow"),
        (libc::EKEYREJECTED, "signature"),
        (libc::EBADMSG, "signature"),
        (libc::ENOEXEC, "cannot boot"),
        (libc::EBUSY, "under way"),
        (libc::EINVAL, "refused"),
    ] {
        let refused = refusal(&io::Error::from_raw_os_error(errno));
        assert_eq!(refused.id, "kexec-load");
        assert!(refused.text.contains(words), "{}", refused.text);
        // The operator reads the sentence, then the identifier.
        assert_eq!(refused.to_string(), format!("{} (kexec-load)", refused.text));
    }
}

#[test]
fn a_command_line_with_a_nul_is_never_loaded() {
    let file = crate::memfd::create().expect("a memory file");
    let error = load(&file, &file, "quiet\0init=/bin/sh").expect_err("refused before the call");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}
