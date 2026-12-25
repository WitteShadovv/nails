// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

/// The bytes every signature of the fixtures is over.
const ARCHIVE: &[u8] = b"archive";

/// [`super::signed`] of an archive with these bytes.
fn signed(archive: &[u8], text: &str, keys: &str) -> Result<Version, Refusal> {
    super::signed(&held(archive, ARCHIVE_MAX).expect("in memory"), text, keys)
}

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../tests/fixtures/update/", $name))
    };
}

const TEST: &str = fixture!("test.minisig");

/// The test key with its spare, as `release-keys.txt` holds the real ones.
fn keys() -> String {
    format!("# a comment\n\n{}{}", fixture!("test.pub"), fixture!("spare.pub"))
}

fn version(text: &str) -> Version {
    Version::parse(text).expect("a version")
}

#[test]
fn an_archive_counts_with_the_key_or_the_spare_and_with_no_other() {
    let want = version("0.5.1");
    assert_eq!(signed(ARCHIVE, TEST, &keys()).expect("the key"), want);
    assert_eq!(signed(ARCHIVE, fixture!("spare.minisig"), &keys()).expect("the spare"), want);
    // What `minisign -G` makes without `-E` is an SLH-DSA key.
    let slh = fixture!("slh.pub");
    assert_eq!(signed(ARCHIVE, fixture!("slh.minisig"), slh).expect("the other kind"), want);
    for (text, keys) in [
        (fixture!("other.minisig"), keys()),
        (TEST, slh.to_string()),
        // Signed without hashing the file first, as minisign no longer does.
        (fixture!("legacy.minisig"), keys()),
        // Signed, but the comment names no version.
        (fixture!("words.minisig"), keys()),
        ("", keys()),
        (TEST, String::new()),
        (TEST, "# only a comment\n".into()),
        (TEST, format!("{}nonsense\n", keys())),
    ] {
        assert_eq!(signed(ARCHIVE, text, &keys).expect_err(text).id, "update-signature");
    }
}

#[test]
fn a_changed_byte_or_comment_refuses() {
    assert_eq!(signed(b"archivf", TEST, &keys()).expect_err("a byte").id, "update-signature");
    let newer = TEST.replace("0.5.1", "0.5.2");
    assert_eq!(claimed(&newer), Some(version("0.5.2")));
    assert_eq!(signed(ARCHIVE, &newer, &keys()).expect_err("a comment").id, "update-signature");
}

#[test]
fn versions_come_in_their_order_and_have_one_spelling() {
    let order = [
        "0.4.0-dev",
        "0.4.0-rc.1",
        "0.4.0-rc.2",
        "0.4.0-rc.10",
        "0.4.0",
        "0.4.1",
        "0.10.0",
        "1.0.0",
    ];
    let versions: Vec<Version> =
        order.iter().map(|text| Version::parse(text).expect(text)).collect();
    assert!(versions.is_sorted_by(|a, b| a < b));
    for (version, text) in versions.iter().zip(order) {
        assert_eq!(version.to_string(), text);
    }
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "01.2.3",
        "+1.2.3",
        "1.2.3-",
        "1.2.3-rc",
        "1.2.3-rc.01",
        "1.2.3-beta.1",
        "v1.2.3",
        "1.2.3 ",
    ] {
        assert_eq!(Version::parse(bad), None, "{bad}");
    }
}

#[test]
fn only_a_newer_version_is_taken() {
    let own = version("0.5.0");
    assert!(newer(version("0.5.1-rc.1"), own).is_ok());
    for old in ["0.5.0", "0.5.0-rc.2", "0.4.9"] {
        assert_eq!(newer(version(old), own).expect_err(old).id, "update-older");
    }
}

#[test]
fn this_programs_own_version_reads() {
    let own = Version::own().expect("this program's own");
    assert_eq!(own.to_string(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn the_keys_of_this_program_read_and_hold_no_test_key() {
    for line in KEYS.lines().filter(|line| !line.starts_with('#')) {
        PublicKey::from_base64(line).expect("a key");
        for test in [fixture!("test.pub"), fixture!("spare.pub"), fixture!("slh.pub")] {
            assert_ne!(line, test.trim_end());
        }
    }
}

/// A volume, the lines `from_network_by` says there with the version `own`
/// in place, and how often something was fetched.
fn network(
    own: &str,
    mode: Option<&str>,
    keys: &str,
    yes: bool,
) -> (Result<Vec<String>, Refusal>, usize, bool) {
    let (dir, top) = place::tests::volume(true);
    let before = place::tests::listed(dir.path());
    let fetched = std::cell::Cell::new(0);
    let fetch = |url: &str, _: u64| {
        fetched.set(fetched.get() + 1);
        let signature = url.ends_with("/update.minisig");
        Ok(held(if signature { TEST.as_bytes() } else { ARCHIVE }, ARCHIVE_MAX).expect("held"))
    };
    let confirm = |lines: &[&str]| {
        assert!(lines.last().is_some_and(|line| line.starts_with("Type yes")));
        if yes { Ok(()) } else { Err(Refusal::new("not-confirmed", "no")) }
    };
    let done = from_network_by(&top, (version(own), keys), mode, confirm, &fetch);
    (done, fetched.get(), place::tests::listed(dir.path()) == before)
}

#[test]
fn nothing_is_fetched_without_a_key_a_yes_or_with_a_network_mode() {
    let own = "0.5.0";
    for (mode, keys, yes, id) in [
        (None, String::new(), true, "update-signature"),
        (Some("tor"), keys(), true, "update-download"),
        (None, keys(), false, "not-confirmed"),
    ] {
        let (done, fetched, same) = network(own, mode, &keys, yes);
        assert_eq!((done.expect_err(id).id, fetched, same), (id, 0, true));
    }
}

#[test]
fn a_fetched_archive_is_checked_and_one_that_is_not_newer_is_not_fetched() {
    let (done, fetched, same) = network("0.5.1", None, &keys(), true);
    let lines = done.expect("nothing newer");
    let said = "You have 0.5.1. This source shows nothing newer.";
    assert_eq!((lines, fetched, same), (vec![said.to_string()], 1, true));
    // Signed by another key: both files came, and neither counts.
    let other = fixture!("slh.pub");
    let (done, fetched, same) = network("0.5.0", None, other, true);
    assert_eq!((done.expect_err("another key").id, fetched, same), ("update-signature", 2, true));
    // The right key. The bytes of the fixture are no archive, which is seen
    // only after the signature passed.
    let (done, _, _) = network("0.5.0", None, &keys(), true);
    assert_eq!(done.expect_err("no archive").id, "update-write");
}

#[test]
fn a_file_needs_its_signature_beside_it() {
    let (dir, top) = place::tests::volume(true);
    let file = dir.path().join("archive");
    std::fs::write(&file, ARCHIVE).expect("the archive");
    assert_eq!(from_file(&top, &file).expect_err("alone").id, "unreadable");
    std::fs::write(dir.path().join("archive.minisig"), TEST).expect("the signature");
    // No test key is in the program.
    assert_eq!(from_file(&top, &file).expect_err("a test key").id, "update-signature");
}

#[test]
fn an_archive_over_the_limit_is_not_held() {
    assert_eq!(held(&b"abc"[..], 3).expect("at the limit").metadata().expect("its size").len(), 3);
    assert!(held(&b"abcd"[..], 3).is_err());
}

#[test]
fn status_names_this_version_and_the_one_that_waits() {
    let (dir, top) = place::tests::volume(true);
    let own = Version::own().expect("this program's own");
    let status = || status(top.fd()).expect("the lines");
    assert_eq!(status(), [format!("This is version {own}.")]);
    place::tests::ready(&top);
    let waits = format!(
        "0.5.1 is ready on the volume. The next `check` or `activate` puts it in place of {own}."
    );
    assert_eq!(status().get(1), Some(&waits));
    let folder = dir.path().join(DIR);
    std::fs::rename(folder.join(READY), folder.join(PLACING)).expect("begun");
    assert!(status()[1].starts_with("Version 0.5.1 is not all in place yet."));
    // One that does not read takes nothing else from the lines.
    std::fs::write(folder.join(PLACING).join(VERSION), "x").expect("damaged");
    assert!(status()[1].starts_with("An update on the volume does not read: "));
}

#[test]
fn a_second_undo_in_a_session_says_why_it_keeps_the_way_back() {
    let (_dir, top) = place::tests::volume(true);
    let own = Version::own().expect("this program's own");
    place::tests::ready(&top);
    assert_eq!(undo_in_session(&top).expect("dropped"), place::dropped(own));
    place::tests::ready(&top);
    place(&top, || true).expect("placed");
    assert!(undo_in_session(&top).expect("back").starts_with("0.5.0 is ready on the volume."));
    let refused = undo_in_session(&top).expect_err("the only way back");
    assert_eq!(refused.id, "update-nothing");
    assert!(refused.text.contains("already goes back to version 0.5.0"), "{}", refused.text);
}
