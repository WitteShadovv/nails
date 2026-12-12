// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

// mkpasswd (libxcrypt) of "decoy-pass".
const YESCRYPT: &str = "$y$j9T$RUKAk59GJzIqv3KCLQGQa/$NaaU0pT01waSJjxRwLsJ92UyR0G.fDFm/xTnOPMSNM1";
const SHA512: &str = "$6$tU7z6MvpP6FzrY4J$HCVUFdecmKYqoCMV2H6u7HwYsZy.bS9NfV3Bui2TJZiWC0ryuwzZwA0C90xwc6iHYmLRsDTRwIKTj2SnRr3bq0";

fn secret(text: &str) -> Secret {
    Secret::new(text.as_bytes().to_vec())
}

fn shadow(hash: &str) -> String {
    format!(
        "root:{hash}:20000::::::\nnobody:!:1::::::\nsshd:*:1::::::\nlocked:!!:1::::::\nempty::1::::::\n"
    )
}

#[test]
fn only_fields_with_a_hash_are_the_decoys_and_a_lock_is_taken_off() {
    let text =
        "root:$y$a$b$c:1::::::\nop:!$6$s$h:1::::::\nnobody:!:1::\nd:*:1::\ne::1::\nf:!!:1\nshort\n";
    assert_eq!(decoy_hashes(text), [("root", "$y$a$b$c"), ("op", "$6$s$h")]);
}

#[test]
fn libxcrypt_hashes_are_checked() {
    for hash in [YESCRYPT, SHA512] {
        assert_eq!(opens(b"decoy-pass", hash), Some(true), "{hash}");
        assert_eq!(opens(b"decoy-pas", hash), Some(false), "{hash}");
    }
    assert_eq!(opens(b"decoy-pass", "$1$abc$def"), None);
    assert_eq!(opens(b"decoy-pass", "abcdefghijklm"), None);
}

// libxcrypt's crypt(3) of "decoy-pass" with salts the Rust verifiers do not
// parse: an empty SHA-512 salt, a salt with `_`, an empty yescrypt salt.
const ODD: [&str; 3] = [
    "$6$$ZXiiLMKANnE3ynX6.bZ6QebLPZwUF7XoKLSKgH2bzVAqf8p8np1oUdfnqMCyCaRlruw/RXQ0ba0ispUAW21Zs/",
    "$6$my_salt$FkLmmk6fudWrbxsTjWrta8cd7SAh0K92i6iruF5LaXH1d7Q.1jDXNreYf8VE/jd5dFuP5hsy7L1IjyYLEGCYK.",
    "$y$j9T$$q26ONBHWGo263jXpD29Bjd7BJzRvJ7otTRwvN3QbG53",
];

#[test]
fn a_hash_the_verifier_cannot_read_is_not_taken_as_one_that_does_not_open() {
    for hash in ODD {
        assert_eq!(opens(b"decoy-pass", hash), None, "{hash}");
        assert_eq!(opens(b"other", hash), None, "{hash}");
        let refusal = accept("root", &secret("decoy-pass"), &secret("decoy-pass"), &shadow(hash));
        assert_eq!(refusal.unwrap_err().id, "init-password", "{hash}");
    }
}

#[test]
fn a_password_is_taken_only_twice_the_same_not_empty_and_not_the_decoys() {
    for hash in [YESCRYPT, SHA512] {
        let decoy = shadow(hash);
        assert_eq!(accept("root", &secret("hidden"), &secret("hidden"), &decoy), Ok(()));
        let refusal = accept("root", &secret("decoy-pass"), &secret("decoy-pass"), &decoy);
        let refusal = refusal.unwrap_err();
        assert_eq!(refusal.id, "init-password");
        assert!(refusal.text.contains("decoy's account root"), "{}", refusal.text);
        assert!(!refusal.text.contains("decoy-pass"), "the clear text is never said");
    }
    let decoy = shadow(YESCRYPT);
    let differ = accept("op", &secret("a"), &secret("b"), &decoy).unwrap_err();
    assert!(differ.text.contains("differ"), "{}", differ.text);
    let empty = accept("op", &secret(""), &secret(""), &decoy).unwrap_err();
    assert!(empty.text.contains("empty"), "{}", empty.text);
    let unknown = accept("op", &secret("x"), &secret("x"), &shadow("$1$abc$def")).unwrap_err();
    assert!(unknown.text.contains("cannot"), "{}", unknown.text);
}

#[test]
fn the_written_hash_is_yescrypt_and_opens_with_the_password_only() {
    let made = hash(&secret("hidden")).unwrap();
    assert!(made.starts_with("$y$"), "{made}");
    assert_eq!(opens(b"hidden", &made), Some(true));
    assert_eq!(opens(b"decoy-pass", &made), Some(false));
    assert_ne!(made, hash(&secret("hidden")).unwrap(), "a salt of its own each time");
}

#[test]
fn a_line_is_read_to_its_end_and_refused_past_the_limit() {
    let feed = |text: &'static [u8]| {
        let mut at = 0;
        move |byte: &mut [u8]| {
            if at == text.len() {
                return Ok(0);
            }
            byte[0] = text[at];
            at += 1;
            Ok(1)
        }
    };
    assert_eq!(read_line(feed(b"pass word\nrest")).unwrap().bytes(), b"pass word");
    assert_eq!(read_line(feed(b"last")).unwrap().bytes(), b"last");
    assert_eq!(read_line(feed(b"\n")).unwrap().bytes(), b"");
    assert_eq!(read_line(feed(b"")).err().unwrap().kind(), io::ErrorKind::UnexpectedEof);
    let long: &'static [u8] = Box::leak(vec![b'a'; MAX + 1].into_boxed_slice());
    assert_eq!(read_line(feed(long)).err().unwrap().kind(), io::ErrorKind::InvalidInput);
    let max: &'static [u8] = Box::leak(vec![b'a'; MAX].into_boxed_slice());
    assert_eq!(read_line(feed(max)).unwrap().bytes().len(), MAX);
}

#[test]
fn accounts_are_plain_user_names() {
    assert_eq!(accounts("root\nop_1\nx-y\n").unwrap(), ["root", "op_1", "x-y"]);
    for bad in ["", "Root\n", "1op\n", "a b\n", "a\"b\n", "-x\n", &"a".repeat(33)] {
        assert_eq!(accounts(bad).unwrap_err().id, "init-password", "{bad:?}");
    }
    assert_eq!(nix_list(&["root".into(), "op".into()]), "[ \"root\" \"op\" ]\n");
}

#[test]
fn the_hash_file_is_root_s_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    write_hash(dir.path(), "root", "$y$x").unwrap();
    write_hash(dir.path(), "root", "$y$y").unwrap();
    let file = dir.path().join(DIR).join("root");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "$y$y\n");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(&dir.path().join(DIR)), 0o700);
    assert_eq!(std::fs::read_dir(dir.path().join(DIR)).unwrap().count(), 1);
}

#[test]
fn the_shadow_is_read_and_a_missing_one_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shadow");
    std::fs::write(&path, "root:x:1::\n").unwrap();
    assert_eq!(read_shadow(&path).unwrap(), "root:x:1::\n");
    assert_eq!(read_shadow(&dir.path().join("none")).unwrap_err().id, "init-password");
}
