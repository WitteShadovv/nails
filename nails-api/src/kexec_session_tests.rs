// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

const SESSION: &[u8] = b"22 1 254:1 / / rw,relatime shared:1 - ext4 /nails/b254:1 rw,nodiscard\n\
23 22 0:5 / /dev rw,nosuid shared:2 - devtmpfs devtmpfs rw\n";

fn named(name: &'static str) -> impl Fn(u32, u32) -> Option<String> {
    move |major, minor| ((major, minor) == (254, 1)).then(|| format!("{name}\n"))
}

#[test]
fn an_ext4_root_on_nails_root_is_a_session() {
    assert_eq!(ext4_root_device(SESSION), Some((254, 1)));
    assert!(is_session(SESSION, &named("nails-root")));
}

#[test]
fn any_other_root_is_no_session() {
    assert!(!is_session(SESSION, &named("nails-root2")));
    assert!(!is_session(SESSION, &named("luks-1234")));
    assert!(!is_session(SESSION, &|_, _| None));
    let overlay = b"22 1 0:40 / / rw - overlay overlay rw,upperdir=/mnt/data/upper\n";
    assert!(!is_session(overlay, &named("nails-root")));
    let btrfs = b"22 1 254:1 / / rw - btrfs /dev/mapper/nails-root rw\n";
    assert!(!is_session(btrfs, &named("nails-root")));
    assert!(!is_session(b"", &named("nails-root")));
    assert!(!is_session(b"garbage\n", &named("nails-root")));
}

#[test]
fn the_last_mount_on_root_is_the_one_in_view() {
    let covered = [
        SESSION,
        b"40 22 0:41 / / rw - overlay overlay rw,upperdir=/x\n",
    ]
    .concat();
    assert!(!is_session(&covered, &named("nails-root")));
    let uncovered = [
        b"21 1 0:40 / / rw - overlay overlay rw,upperdir=/x\n".as_slice(),
        SESSION,
    ]
    .concat();
    assert!(is_session(&uncovered, &named("nails-root")));
}

#[test]
fn a_bad_device_number_is_no_session() {
    for line in [
        b"22 1 254 / / rw - ext4 /dev/x rw\n".as_slice(),
        b"22 1 a:1 / / rw - ext4 /dev/x rw\n",
        b"22 1 254:1 / / rw ext4 /dev/x rw\n",
    ] {
        assert!(
            !is_session(line, &|_, _| Some(ROOT_NAME.to_string())),
            "{line:?}"
        );
    }
}

#[test]
fn the_name_is_read_from_the_devices_dm_folder() {
    assert_eq!(dm_name_path(254, 1), "/sys/dev/block/254:1/dm/name");
}
