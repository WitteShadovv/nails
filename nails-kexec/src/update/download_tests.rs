// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::cell::RefCell;

const SIGNATURE: &str = include_str!("../../tests/fixtures/update/test.minisig");

fn own(text: &str) -> Version {
    Version::parse(text).expect("a version")
}

fn text(mut file: File) -> String {
    let mut text = String::new();
    file.read_to_string(&mut text).expect("text");
    text
}

#[test]
fn the_signature_comes_first_and_names_the_archive() {
    let asked = RefCell::new(Vec::new());
    let fetch = |url: &str, most: u64| {
        asked.borrow_mut().push(url.to_string());
        let answer = if url.ends_with("/update.minisig") { SIGNATURE } else { "archive" };
        held(answer.as_bytes(), most).map_err(failed)
    };
    let files = newest(own("0.5.0"), &fetch).expect("an answer").expect("a newer one");
    assert_eq!((text(files.archive).as_str(), files.signature.as_str()), ("archive", SIGNATURE));
    let page = "https://github.com/WitteShadovv/nails/releases";
    let archive = "download/v0.5.1/nails-0.5.1-x86_64-unknown-linux-musl.tar.gz";
    let want = [format!("{page}/latest/download/update.minisig"), format!("{page}/{archive}")];
    assert_eq!(asked.take(), want);

    // Nothing newer: no archive is fetched.
    for same in ["0.5.1", "0.6.0-rc.1"] {
        assert!(newest(own(same), &fetch).expect(same).is_none());
    }
    assert_eq!(asked.take().len(), 2);
}

#[test]
fn an_answer_that_is_no_signature_of_a_release_refuses() {
    let dated = SIGNATURE.replace("nails 0.5.1", "nails 0.5.1 2027-02-03");
    let other = SIGNATURE.replace("nails ", "x ");
    for answer in [&b"<html>"[..], b"", b"\xff", dated.as_bytes(), other.as_bytes()] {
        let refused = newest(own("0.5.0"), &|_, most| held(answer, most).map_err(failed));
        assert_eq!(refused.expect_err("no signature").id, "update-download");
    }
}

#[test]
fn curl_takes_https_only_and_has_its_limits() {
    let value = |option: &str| {
        let at = CURL.iter().position(|arg| *arg == option).expect(option);
        CURL[at + 1]
    };
    // Its first argument, or curl reads a settings file.
    assert_eq!(CURL[0], "-q");
    assert_eq!((value("--proto"), value("--proto-redir")), ("=https", "=https"));
    for limit in ["--connect-timeout", "--max-time", "--speed-limit", "--speed-time"] {
        assert!(value(limit).parse::<u32>().is_ok_and(|limit| limit > 0), "{limit}");
    }
    assert_eq!(CURL.last(), Some(&"--"));
}

#[test]
fn a_tool_that_fails_or_says_too_much_gives_nothing() {
    let run = |script: &str, most| output(Command::new("/bin/sh").args(["-c", script]), most);
    assert_eq!(text(run("printf abc", 3).expect("the answer")), "abc");
    assert!(run("printf abcd", 3).is_err());
    assert!(run("printf abc; exit 22", 3).is_err());
}
