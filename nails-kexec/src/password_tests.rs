// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::volume_files::Top;

// mkpasswd (libxcrypt) of "decoy-pass".
pub(crate) const YESCRYPT: &str =
    "$y$j9T$RUKAk59GJzIqv3KCLQGQa/$NaaU0pT01waSJjxRwLsJ92UyR0G.fDFm/xTnOPMSNM1";
const SHA512: &str = "$6$tU7z6MvpP6FzrY4J$HCVUFdecmKYqoCMV2H6u7HwYsZy.bS9NfV3Bui2TJZiWC0ryuwzZwA0C90xwc6iHYmLRsDTRwIKTj2SnRr3bq0";

/// The test password named `name` in `tests/fixtures/passwords.txt`. Read at
/// run time, so no password is a literal in the code.
pub(crate) fn typed(name: &str) -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/passwords.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let line = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
    line.unwrap_or_else(|| panic!("no password {name} in {path}")).as_bytes().to_vec()
}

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
        assert_eq!(opens(&typed("decoy"), hash), Some(true), "{hash}");
        assert_eq!(opens(&typed("near"), hash), Some(false), "{hash}");
    }
    assert_eq!(opens(&typed("decoy"), "$1$abc$def"), None);
    assert_eq!(opens(&typed("decoy"), "abcdefghijklm"), None);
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
        assert_eq!(opens(&typed("decoy"), hash), None, "{hash}");
        assert_eq!(opens(&typed("other"), hash), None, "{hash}");
        let refusal = accept("root", &secret("decoy-pass"), &secret("decoy-pass"), &shadow(hash));
        assert_eq!(refusal.unwrap_err().id, "init-password", "{hash}");
        assert_eq!(comparable(&shadow(hash)).unwrap_err().id, "init-password", "{hash}");
    }
}

#[test]
fn a_readable_shadow_is_comparable() {
    for hash in [YESCRYPT, SHA512] {
        assert_eq!(comparable(&shadow(hash)), Ok(()));
    }
    assert!(comparable(&shadow("$1$abc$def")).unwrap_err().text.contains("account root"));
}

#[test]
fn a_password_is_taken_only_twice_the_same_not_empty_and_not_the_decoys() {
    for hash in [YESCRYPT, SHA512] {
        let decoy = shadow(hash);
        assert_eq!(accept("root", &secret("hidden"), &secret("hidden"), &decoy), Ok(()));
        let refusal = accept("root", &secret("decoy-pass"), &secret("decoy-pass"), &decoy);
        let refusal = refusal.unwrap_err();
        assert_eq!(refusal.id, "init-password");
        assert!(refusal.text.contains("this computer's account root"));
        assert!(!refusal.text.contains("decoy-pass"), "the clear text is never said");
    }
    let decoy = shadow(YESCRYPT);
    let differ = accept("op", &secret("a"), &secret("b"), &decoy).unwrap_err();
    assert!(differ.text.contains("differ"));
    let empty = accept("op", &secret(""), &secret(""), &decoy).unwrap_err();
    assert!(empty.text.contains("empty"));
    let unknown = accept("op", &secret("x"), &secret("x"), &shadow("$1$abc$def")).unwrap_err();
    assert!(unknown.text.contains("cannot"));
}

#[test]
fn the_written_hash_is_yescrypt_and_opens_with_the_password_only() {
    let made = hash(&secret("hidden")).unwrap();
    assert!(made.starts_with("$y$"), "{made}");
    assert_eq!(opens(&typed("hidden"), &made), Some(true));
    assert_eq!(opens(&typed("decoy"), &made), Some(false));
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
    assert_eq!(read_line(feed(b"x\x03")).err().unwrap().kind(), io::ErrorKind::Interrupted);
    assert_eq!(read_line(feed(b"")).err().unwrap().kind(), io::ErrorKind::UnexpectedEof);
    let long: &'static [u8] = Box::leak(vec![b'a'; MAX + 1].into_boxed_slice());
    assert_eq!(read_line(feed(long)).err().unwrap().kind(), io::ErrorKind::InvalidInput);
    let max: &'static [u8] = Box::leak(vec![b'a'; MAX].into_boxed_slice());
    assert_eq!(read_line(feed(max)).unwrap().bytes().len(), MAX);
    // No login could take this one.
    let nul = read_line(feed(b"a\0b\n")).err().unwrap();
    assert_eq!((nul.kind(), nul.to_string()), (io::ErrorKind::InvalidInput, NUL_BYTE.into()));
}

#[test]
fn accounts_are_plain_user_names() {
    assert_eq!(accounts("root\nop_1\nx-y\n").unwrap(), ["root", "op_1", "x-y"]);
    for bad in ["", "Root\n", "1op\n", "a b\n", "a\"b\n", "-x\n", &"a".repeat(33)] {
        assert_eq!(accounts(bad).unwrap_err().id, "init-password", "{bad:?}");
    }
    for (bad, named) in [("root\nJohn.Doe\n", "\"John.Doe\""), ("Alice\n", "\"Alice\"")] {
        assert!(accounts(bad).unwrap_err().text.contains(named), "{bad:?}");
    }
    assert_eq!(nix_list(&["root".into(), "op".into()]), "[ \"root\" \"op\" ]\n");
}

#[test]
fn the_hash_file_is_root_s_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    write_hash(&Top::open(dir.path()).unwrap(), "root", "$y$x").unwrap();
    write_hash(&Top::open(dir.path()).unwrap(), "root", "$y$y").unwrap();
    let file = dir.path().join(DIR).join("root");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "$y$y\n");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(&dir.path().join(DIR)), 0o700);
    assert_eq!(std::fs::read_dir(dir.path().join(DIR)).unwrap().count(), 1);
}

#[test]
fn the_hash_is_never_written_through_a_link_of_the_volume() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("v");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(root.join("etc")).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("etc/nails")).unwrap();
    assert!(write_hash(&Top::open(&root).unwrap(), "root", "$y$x").is_err());
    assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    // Only the passwords' own directory is root's alone.
    let fresh = tempfile::tempdir().unwrap();
    write_hash(&Top::open(fresh.path()).unwrap(), "root", "$y$x").unwrap();
    let mode = |p: &Path| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    };
    assert_eq!(mode(&fresh.path().join("etc")), 0o755);
}

#[test]
fn the_shadow_is_read_and_a_missing_one_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shadow");
    std::fs::write(&path, "root:x:1::\n").unwrap();
    assert_eq!(read_shadow(&path).unwrap(), "root:x:1::\n");
    assert_eq!(read_shadow(&dir.path().join("none")).unwrap_err().id, "init-password");
}

/// A terminal pair: the side a user types into, and the side read.
fn terminal() -> (std::fs::File, std::fs::File) {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
    use std::os::unix::ffi::OsStrExt;
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let path = Path::new(std::ffi::OsStr::from_bytes(name.to_bytes()));
    use std::os::unix::fs::OpenOptionsExt;
    // Never this process's controlling terminal.
    let slave = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(path)
        .unwrap();
    (std::fs::File::from(master), slave)
}

/// Type `keys` once the terminal `slave` stops echoing, and return what the
/// terminal showed the user until then and a moment after, with that side.
fn type_when_quiet(
    mut master: std::fs::File,
    slave: rustix::fd::OwnedFd,
    keys: &'static [u8],
) -> std::thread::JoinHandle<(Vec<u8>, std::fs::File, rustix::termios::Termios)> {
    use rustix::termios::{LocalModes, tcgetattr};
    use std::io::{Read, Write};
    std::thread::spawn(move || {
        let mut seen = tcgetattr(&slave).unwrap();
        for _ in 0..500 {
            seen = tcgetattr(&slave).unwrap();
            let modes = seen.local_modes;
            if !modes.contains(LocalModes::ECHO) && !modes.contains(LocalModes::ISIG) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        master.write_all(keys).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        rustix::fs::fcntl_setfl(&master, rustix::fs::OFlags::NONBLOCK).unwrap();
        let mut shown = Vec::new();
        let mut chunk = [0u8; 256];
        while let Ok(n @ 1..) = master.read(&mut chunk) {
            shown.extend_from_slice(&chunk[..n]);
        }
        // The user's side stays open: a terminal whose other side closed
        // refuses to be set back.
        (shown, master, seen)
    })
}

#[test]
fn at_a_terminal_the_answer_is_not_shown_and_the_terminal_is_set_back() {
    use rustix::termios::tcgetattr;
    let (master, slave) = terminal();
    let before = tcgetattr(&slave).unwrap().local_modes;
    let watch = rustix::fd::OwnedFd::from(slave.try_clone().unwrap());
    let typing = type_when_quiet(master, watch, b"s3cret\n");
    let read = ask_on(rustix::fd::AsFd::as_fd(&slave), "", &Stop::default()).unwrap();
    assert_eq!(read.bytes(), b"s3cret");
    let (shown, _user, seen) = typing.join().unwrap();
    // While it read: exactly the modes of password entry.
    let mut expected = tcgetattr(&slave).unwrap();
    quiet_modes(&mut expected);
    assert_eq!(seen.local_modes, expected.local_modes);
    assert!(seen.local_modes.contains(rustix::termios::LocalModes::ICANON));
    assert!(!seen.local_modes.contains(rustix::termios::LocalModes::ECHO));
    assert!(!seen.local_modes.contains(rustix::termios::LocalModes::ISIG));
    let veol = rustix::termios::SpecialCodeIndex::VEOL;
    assert_eq!(seen.special_codes[veol], INTERRUPT);
    assert_eq!(seen.input_modes, expected.input_modes);
    assert!(!shown.windows(6).any(|w| w == b"s3cret"), "{shown:?}");
    assert_eq!(tcgetattr(&slave).unwrap().local_modes, before);
}

#[test]
fn ctrl_c_at_a_terminal_cancels_and_sets_the_terminal_back() {
    use rustix::termios::tcgetattr;
    let (master, slave) = terminal();
    let before = tcgetattr(&slave).unwrap().local_modes;
    let watch = rustix::fd::OwnedFd::from(slave.try_clone().unwrap());
    let typing = type_when_quiet(master, watch, b"half\x03typed after\n");
    let read = ask_on(rustix::fd::AsFd::as_fd(&slave), "", &Stop::default());
    assert_eq!(read.err().unwrap().kind(), io::ErrorKind::Interrupted);
    let (_, _user, _) = typing.join().unwrap();
    assert_eq!(tcgetattr(&slave).unwrap().local_modes, before);
    // What was typed after Ctrl+C is gone, not left for the shell.
    rustix::fs::fcntl_setfl(&slave, rustix::fs::OFlags::NONBLOCK).unwrap();
    let mut rest = [0u8; 64];
    let left = rustix::io::read(&slave, &mut rest);
    assert!(matches!(left, Err(rustix::io::Errno::AGAIN)), "{left:?}");
}

/// SIGTERM while a password is typed: the program goes on until the terminal
/// echoes again. A signal outside the prompt ends it at once, as before.
#[test]
fn a_sigterm_at_the_prompt_sets_the_terminal_back() {
    let output = crate::tests_child::child("password::tests::child_gets_a_sigterm", "");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("test result: ok. 1 passed"), "{output:?}");
}

#[test]
#[ignore = "a_sigterm_at_the_prompt_sets_the_terminal_back runs it in a child"]
fn child_gets_a_sigterm() {
    use rustix::termios::{LocalModes, tcgetattr};
    if !crate::tests_child::is_child() {
        return;
    }
    let (_user, slave) = terminal();
    let before = tcgetattr(&slave).unwrap().local_modes;
    let stop = Stop::install().unwrap();
    let watch = slave.try_clone().unwrap();
    let killer = std::thread::spawn(move || {
        while tcgetattr(&watch).unwrap().local_modes.contains(LocalModes::ECHO) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let pid = rustix::process::getpid();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();
    });
    let read = stop.noted(|| ask_on(rustix::fd::AsFd::as_fd(&slave), "", &stop));
    assert_eq!(read.err().unwrap().to_string(), "stopped by a signal");
    killer.join().unwrap();
    assert_eq!(tcgetattr(&slave).unwrap().local_modes, before);
}

#[test]
fn the_shadow_is_opened_without_dating_its_access() {
    // O_NOATIME is refused on a file of another user unless the caller may
    // override that: a read of root's file as another user shows the flag.
    let euid = rustix::process::geteuid();
    let passwd = Path::new("/etc/passwd");
    let Ok(meta) = std::fs::metadata(passwd) else { return };
    use std::os::unix::fs::MetadataExt;
    if euid.is_root() || meta.uid() == euid.as_raw() {
        return;
    }
    assert!(std::fs::read_to_string(passwd).is_ok());
    let refusal = read_shadow(passwd).unwrap_err();
    assert!(refusal.text.contains("ermission") || refusal.text.contains("not permitted"));
}
