// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::net::UnixListener;

/// The bytes a second encoder makes, whose call a systemd 262 answered over
/// this socket ("Unit ... not loaded" for a unit that is not there).
#[test]
fn the_call_is_the_one_systemd_reads() {
    let expected = [
        &b"l\x01\x01\x01(\x00\x00\x00\x07\x00\x00\x00\xa0\x00\x00\x00\x01\x01o\x00\x19\x00\x00\x00/org/freedesktop/systemd"[..],
        &b"1\x00\x00\x00\x00\x00\x00\x00\x02\x01s\x00 \x00\x00\x00org.freedesktop.systemd1.Manager"[..],
        &b"\x00\x00\x00\x00\x00\x00\x00\x00\x03\x01s\x00\x08\x00\x00\x00StopUnit\x00\x00\x00\x00\x00\x00\x00\x00\x06\x01s\x00\x18\x00\x00\x00org.free"[..],
        &b"desktop.systemd1\x00\x00\x00\x00\x00\x00\x00\x00\x08\x01g\x00\x02ss\x00\x15\x00\x00\x00systemd-udev"[..],
        &b"d.service\x00\x00\x00\x07\x00\x00\x00replace\x00"[..],
    ];
    assert_eq!(stop_call(7, "systemd-udevd.service").expect("a call"), expected.concat());
}

/// A systemd that answers the greeting with `answer` and keeps what follows.
fn greets(dir: &Path, answer: &'static [u8]) -> (std::path::PathBuf, impl FnOnce() -> Vec<u8>) {
    let path = dir.join("private");
    drop(std::fs::remove_file(&path));
    let listener = UnixListener::bind(&path).expect("a socket");
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a caller");
        let mut said = Vec::new();
        while !said.ends_with(b"\r\n") {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).expect("the greeting");
            said.extend(byte);
        }
        stream.write_all(answer).expect("answered");
        let _ = stream.read_to_end(&mut said);
        said
    });
    (path, move || server.join().expect("the server"))
}

#[test]
fn a_stop_is_asked_for_after_the_greeting() {
    let dir = tempfile::tempdir().expect("a directory");
    let (path, said) = greets(dir.path(), b"OK 0123456789abcdef0123456789abcdef\r\n");
    let mut manager = Manager::connect(&path).expect("greeted");
    manager.stop("a.socket").expect("asked");
    manager.stop("a.socket").expect("asked again");
    drop(manager);
    let user = rustix::process::geteuid().as_raw().to_string();
    let user: String = user.bytes().map(|digit| format!("{digit:02x}")).collect();
    let mut expected = format!("\0AUTH EXTERNAL {user}\r\nBEGIN\r\n").into_bytes();
    expected.extend(stop_call(1, "a.socket").expect("a call"));
    expected.extend(stop_call(2, "a.socket").expect("a call"));
    assert_eq!(said(), expected);
}

/// The longest greeting is taken, one byte more is not waited out.
#[test]
fn a_greeting_ends_within_its_limit() {
    let dir = tempfile::tempdir().expect("a directory");
    let answer =
        |id: usize| -> &'static [u8] { format!("OK {}\r\n", "0".repeat(id)).leak().as_bytes() };
    let (path, said) = greets(dir.path(), answer(GREETING - 5));
    drop(Manager::connect(&path).expect("greeted"));
    said();
    let (path, said) = greets(dir.path(), answer(GREETING - 4));
    assert!(Manager::connect(&path).is_err());
    said();
}

#[test]
fn a_greeting_that_is_not_taken_is_an_error() {
    let dir = tempfile::tempdir().expect("a directory");
    for answer in [&b"REJECTED EXTERNAL\r\n"[..], b"OK", &[b'x'; 100]] {
        let (path, said) = greets(dir.path(), answer);
        assert!(Manager::connect(&path).is_err());
        said();
    }
    assert!(Manager::connect(&dir.path().join("none")).is_err());
}
