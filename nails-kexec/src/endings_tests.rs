// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// A machine that records whether it powered off, and never does.
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Vec<&'static str>>>);

impl Power for Fake {
    fn sync(&self) {
        self.0.lock().expect("the acts").push("sync");
    }
    fn power_off(&self) -> io::Error {
        self.0.lock().expect("the acts").push("power-off");
        io::Error::other("fake")
    }
}

/// Batches of what the devices show, then an error once they run out.
struct Script {
    batches: VecDeque<io::Result<Vec<Seen>>>,
    calls: usize,
}

impl Inputs for Script {
    fn next(&mut self) -> io::Result<Vec<Seen>> {
        self.calls += 1;
        self.batches.pop_front().unwrap_or_else(|| Err(io::Error::other("ran out")))
    }
}

fn key(dev: u64, code: u16, value: i32, at: Instant) -> Seen {
    Seen::Event { dev, kind: EV_KEY, code, value, at }
}

fn lid(dev: u64, value: i32) -> Seen {
    Seen::Event { dev, kind: EV_SW, code: SW_LID, value, at: Instant::now() }
}

/// Ctrl and Alt down, Backspace pressed and let go, at `at`, on `dev`.
fn chord(dev: u64, at: Instant) -> Vec<Seen> {
    vec![
        key(dev, CTRL[0], 1, at),
        key(dev, ALT[1], 1, at),
        key(dev, KEY_BACKSPACE, 1, at),
        key(dev, KEY_BACKSPACE, 0, at),
        key(dev, ALT[1], 0, at),
        key(dev, CTRL[0], 0, at),
    ]
}

fn ends(seen: impl IntoIterator<Item = Seen>) -> bool {
    let mut endings = Endings::default();
    seen.into_iter().any(|s| endings.see(s))
}

#[test]
fn the_chord_twice_within_two_seconds_ends_the_session() {
    let t = Instant::now();
    let mut seen = vec![Seen::State { dev: 1, lid: None }];
    seen.extend(chord(1, t));
    seen.extend(chord(1, t + Duration::from_millis(1900)));
    assert!(ends(seen));
}

#[test]
fn the_chord_once_or_too_slowly_ends_nothing() {
    let t = Instant::now();
    assert!(!ends(chord(1, t)));
    let mut slow = chord(1, t);
    slow.extend(chord(1, t + Duration::from_millis(2100)));
    assert!(!ends(slow));
    // The slow second press starts a new window, which a third closes.
    let mut third = chord(1, t);
    third.extend(chord(1, t + Duration::from_millis(2100)));
    third.extend(chord(1, t + Duration::from_millis(3000)));
    assert!(ends(third));
}

#[test]
fn backspace_without_both_modifiers_or_repeated_is_no_chord() {
    let t = Instant::now();
    let only_ctrl =
        |at| vec![key(1, CTRL[1], 1, at), key(1, KEY_BACKSPACE, 1, at), key(1, CTRL[1], 0, at)];
    let mut seen = only_ctrl(t);
    seen.extend(only_ctrl(t));
    assert!(!ends(seen));
    let only_alt =
        |at| vec![key(1, ALT[0], 1, at), key(1, KEY_BACKSPACE, 1, at), key(1, ALT[0], 0, at)];
    let mut seen = only_alt(t);
    seen.extend(only_alt(t));
    assert!(!ends(seen));
    // Held down: one press and its repeats.
    let held = vec![
        key(1, CTRL[0], 1, t),
        key(1, ALT[0], 1, t),
        key(1, KEY_BACKSPACE, 1, t),
        key(1, KEY_BACKSPACE, 2, t),
        key(1, KEY_BACKSPACE, 2, t),
    ];
    assert!(!ends(held));
}

#[test]
fn the_modifiers_count_on_the_keyboard_that_holds_them() {
    let t = Instant::now();
    let split =
        |at| vec![key(1, CTRL[0], 1, at), key(2, ALT[0], 1, at), key(2, KEY_BACKSPACE, 1, at)];
    let mut seen = split(t);
    seen.extend(split(t));
    assert!(!ends(seen));
    // Either Ctrl and either Alt, on a second keyboard.
    let mut seen = chord(2, t);
    seen.push(key(2, CTRL[1], 1, t));
    seen.push(key(2, ALT[0], 1, t));
    seen.push(key(2, KEY_BACKSPACE, 1, t));
    assert!(ends(seen));
}

#[test]
fn a_device_that_goes_or_is_read_again_lets_its_keys_go() {
    let t = Instant::now();
    for reset in [Seen::Gone { dev: 1 }, Seen::State { dev: 1, lid: None }] {
        let mut seen = chord(1, t);
        seen.extend([
            key(1, CTRL[0], 1, t),
            key(1, ALT[0], 1, t),
            reset,
            key(1, KEY_BACKSPACE, 1, t),
        ]);
        assert!(!ends(seen), "{reset:?}");
    }
}

#[test]
fn a_lid_that_closes_ends_the_session() {
    assert!(ends([Seen::State { dev: 3, lid: Some(false) }, lid(3, 1)]));
    // A close no state came before counts as well.
    assert!(ends([lid(3, 1)]));
    assert!(ends([Seen::State { dev: 3, lid: Some(true) }, lid(3, 0), lid(3, 1)]));
}

#[test]
fn a_lid_closed_at_the_start_ends_nothing_until_it_opens() {
    assert!(!ends([Seen::State { dev: 3, lid: Some(true) }, lid(3, 1)]));
    assert!(!ends([Seen::State { dev: 3, lid: Some(true) }, lid(3, 0)]));
    assert!(!ends([Seen::State { dev: 3, lid: Some(false) }, lid(3, 0)]));
}

#[test]
fn a_lid_found_closed_after_lost_events_closed() {
    let open = Seen::State { dev: 3, lid: Some(false) };
    assert!(ends([open, Seen::State { dev: 3, lid: Some(true) }]));
    assert!(!ends([open, Seen::State { dev: 3, lid: Some(false) }]));
    // A device that went and came back closed is a dock's start again.
    assert!(!ends([open, Seen::Gone { dev: 3 }, Seen::State { dev: 3, lid: Some(true) }]));
}

#[test]
fn other_events_end_nothing() {
    let t = Instant::now();
    let seen = [
        Seen::Event { dev: 1, kind: EV_SW, code: 1, value: 1, at: t },
        Seen::Event { dev: 1, kind: EV_SYN, code: 0, value: 0, at: t },
        key(1, 30, 1, t),
    ];
    assert!(!ends(seen));
}

#[test]
fn listen_powers_off_at_the_chord_and_not_before() {
    let fake = Fake::default();
    let t = Instant::now();
    let mut script = Script {
        batches: VecDeque::from([
            Ok(chord(1, t)),
            Ok(vec![]),
            Ok(chord(1, t + Duration::from_secs(1))),
        ]),
        calls: 0,
    };
    listen(&mut script, &fake);
    assert_eq!(script.calls, 3);
    assert_eq!(*fake.0.lock().expect("the acts"), ["sync", "power-off"]);
}

#[test]
fn listen_powers_off_on_an_error() {
    let fake = Fake::default();
    let mut script =
        Script { batches: VecDeque::from([Ok(vec![]), Err(io::Error::other("x"))]), calls: 0 };
    listen(&mut script, &fake);
    assert_eq!(script.calls, 2);
    assert_eq!(*fake.0.lock().expect("the acts"), ["sync", "power-off"]);
}

#[test]
fn only_a_device_that_went_away_is_no_error() {
    for errno in [libc::ENODEV, libc::ENOENT, libc::ENXIO] {
        assert!(gone(&io::Error::from_raw_os_error(errno)), "{errno}");
    }
    for errno in [libc::EACCES, libc::EIO, libc::EINVAL, libc::EAGAIN] {
        assert!(!gone(&io::Error::from_raw_os_error(errno)), "{errno}");
    }
    assert!(!gone(&io::Error::other("x")));
}

#[test]
fn records_decode_from_their_last_eight_bytes() {
    let size = std::mem::size_of::<libc::input_event>();
    let mut bytes = Vec::new();
    for (kind, code, value) in
        [(EV_KEY, KEY_BACKSPACE, 1i32), (EV_SW, SW_LID, 0), (EV_SYN, SYN_DROPPED, -7)]
    {
        bytes.extend(vec![0xaa; size - 8]);
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(code.to_ne_bytes());
        bytes.extend(value.to_ne_bytes());
    }
    // A torn record at the end is left out.
    bytes.extend([1, 2, 3]);
    assert_eq!(
        decode(&bytes, size),
        [(EV_KEY, KEY_BACKSPACE, 1), (EV_SW, SW_LID, 0), (EV_SYN, SYN_DROPPED, -7)]
    );
    assert!(decode(&bytes, 4).is_empty());
}

#[test]
fn bitmaps_set_and_read_the_kernels_bits() {
    let map = bitmap(3, &[0, 9, 16, 40]);
    assert_eq!(map, [0b1, 0b10, 0b1]);
    assert!(bit(&map, 0) && bit(&map, 9) && bit(&map, 16));
    assert!(!bit(&map, 1) && !bit(&map, 8) && !bit(&map, 40));
}

#[test]
fn the_mask_struct_is_the_kernels() {
    assert_eq!(std::mem::size_of::<InputMask>(), 16);
    assert_eq!(rustix::ioctl::opcode::write::<InputMask>(b'E', 0x93) & 0xffff, 0x4593);
}

/// A directory that holds no event device: nothing is opened, and a later
/// device that cannot be read (a file named like one) is left out.
#[test]
fn devices_read_the_directory_and_leave_out_what_is_no_device() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("mice"), b"").expect("write");
    let mut devices = Devices::new(dir.path());
    assert_eq!(devices.next().expect("an empty read"), []);
    std::fs::write(dir.path().join("event0"), b"").expect("write");
    devices.scanned = None;
    assert_eq!(devices.next().expect("left out"), [], "a regular file named event0 is left out");
    let mut file = Devices::new(&dir.path().join("mice"));
    assert!(file.next().is_err(), "a file in the directory's place is refused");
}

/// No input directory yet (the unit starts before udev and the first input
/// driver) is no device yet: the listener waits, and finds the devices once
/// the directory appears.
#[test]
fn devices_wait_for_a_directory_that_is_not_there_yet() {
    let dir = tempfile::tempdir().expect("a directory");
    let input = dir.path().join("input");
    let mut devices = Devices::new(&input);
    for _ in 0..2 {
        devices.scanned = None;
        assert_eq!(devices.next().expect("no directory is no device"), []);
    }
    std::fs::create_dir(&input).expect("mkdir");
    std::fs::write(input.join("event0"), b"").expect("write");
    devices.scanned = None;
    assert_eq!(devices.next().expect("read"), []);
    assert!(devices.passed.contains(std::ffi::OsStr::new("event0")), "read once it appears");
}

#[test]
fn every_mask_is_whole_longs_as_the_kernel_takes_it() {
    let word = std::mem::size_of::<libc::c_long>();
    for (codes, len) in [(EV_BYTES, 8), (SW_BYTES, 8), (KEY_BYTES, 96)] {
        let bytes = bitmap(codes, &[0]);
        let padded = mask_bytes(&bytes);
        assert_eq!(padded.len(), len, "{codes} bytes");
        assert_eq!(padded.len() % word, 0);
        assert_eq!(padded.get(..codes), Some(&bytes[..]), "the codes kept");
        assert!(padded.iter().skip(codes).all(|b| *b == 0), "zeros after them");
    }
}

/// A mask the kernel refuses reaches the caller: `/dev/null` takes no
/// evdev ioctl.
#[test]
fn a_mask_the_kernel_refuses_is_an_error() {
    let null = File::open("/dev/null").expect("/dev/null");
    let error = mask(&null, EV_KEY, &[0]).expect_err("no event device");
    assert_eq!(error.raw_os_error(), Some(libc::ENOTTY));
}

/// A power button present from the start (an EV_KEY device without the
/// chord's keys or a lid, as ACPI's LNXPWRBN is) and its key end nothing.
#[test]
fn a_power_button_at_the_start_ends_nothing() {
    let at = Instant::now();
    let power = Seen::State { dev: 1, lid: None };
    let press = key(1, 116, 1, at);
    let release = key(1, 116, 0, at);
    assert!(!ends([power, press, release]));
    let fake = Fake::default();
    let mut script = Script {
        batches: VecDeque::from([
            Ok(vec![power]),
            Ok(vec![press, release]),
            Ok(chord(2, at)),
            Ok(chord(2, at)),
        ]),
        calls: 0,
    };
    listen(&mut script, &fake);
    assert_eq!(script.calls, 4, "the power-off comes at the second chord");
}

/// A device that cannot be readied (here a file, whose ioctl fails) is left
/// out and not fatal; the listener goes on.
#[test]
fn a_device_that_cannot_be_read_is_left_out() {
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("event0"), b"").expect("write");
    let mut devices = Devices::new(dir.path());
    assert_eq!(devices.next().expect("left out, not fatal"), []);
    assert!(devices.passed.contains(std::ffi::OsStr::new("event0")));
    devices.scanned = None;
    assert_eq!(devices.next().expect("not tried again"), []);
}

#[test]
fn only_the_modifiers_are_kept_of_what_is_typed() {
    let t = Instant::now();
    let mut endings = Endings::default();
    for code in [30, 31, KEY_BACKSPACE] {
        for value in [1, 2, 0] {
            assert!(!endings.see(key(1, code, value, t)));
        }
    }
    assert!(endings.held.is_empty(), "typed keys were kept: {:?}", endings.held);
    assert!(!endings.see(key(1, CTRL[0], 1, t)));
    let kept: Vec<u16> = endings.held.values().flatten().copied().collect();
    assert_eq!(kept, [CTRL[0]]);
}

/// A device left out is named on standard error with the reason, its name
/// escaped. `child` runs it with its standard error read.
#[test]
fn a_device_left_out_is_named_with_the_reason() {
    let output = crate::tests_child::child("endings::tests::child_leaves_out_a_device", "");
    assert!(output.status.success(), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("input device event\\n7 left out: no such thing"), "{said}");
}

#[test]
#[ignore = "a_device_left_out_is_named_with_the_reason runs it in a child"]
fn child_leaves_out_a_device() {
    if crate::tests_child::is_child() {
        skipped(std::ffi::OsStr::new("event\n7"), &io::Error::other("no such thing"));
    }
}
