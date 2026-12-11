// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::fs;

/// A fake `/sys/class/net` tree. A link with a `device` entry reads as a
/// hardware device; one without reads as virtual.
fn sys_with(links: &[(&str, u32, &str, bool)]) -> tempfile::TempDir {
    let sys = tempfile::tempdir().unwrap();
    for (name, index, mac, is_hardware) in links {
        add_link(sys.path(), name, *index, mac, *is_hardware);
    }
    sys
}

fn add_link(sys: &Path, name: &str, index: u32, mac: &str, is_hardware: bool) {
    let dir = sys.join(name);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ifindex"), format!("{index}\n")).unwrap();
    fs::write(dir.join("address"), format!("{mac}\n")).unwrap();
    if is_hardware {
        fs::create_dir(dir.join("device")).unwrap();
    }
}

/// Make link `name` of the fake tree a Wi-Fi interface of radio `phy`.
fn on_radio(sys: &Path, name: &str, phy: &str) {
    std::os::unix::fs::symlink(
        format!("../../ieee80211/{phy}"),
        sys.join(name).join("phy80211"),
    )
    .unwrap();
}

fn link(name: &str, index: u32, virtual_link: bool, mac: Option<&str>) -> Link {
    Link {
        index,
        name: name.to_string(),
        virtual_link,
        mac: mac.map(str::to_string),
        phy: None,
    }
}

/// A Wi-Fi interface of radio `phy`.
fn wifi(name: &str, index: u32, phy: &str) -> Link {
    Link {
        phy: Some(phy.to_string()),
        ..link(name, index, false, Some("02:00:00:00:00:aa"))
    }
}

#[test]
fn the_links_are_read_with_their_index_address_radio_and_whether_the_kernel_made_them() {
    let sys = sys_with(&[
        ("lo", 1, "00:00:00:00:00:00", false),
        ("eth0", 2, "aa:bb:cc:dd:ee:ff", true),
        ("wlan0", 3, "02:00:00:00:00:aa", true),
        ("wg0", 7, "", false),
    ]);
    on_radio(sys.path(), "wlan0", "phy0");
    let links = observe_links(sys.path()).unwrap();
    assert_eq!(
        links,
        vec![
            link("eth0", 2, false, Some("aa:bb:cc:dd:ee:ff")),
            link("lo", 1, true, Some("00:00:00:00:00:00")),
            // An empty address file is no address.
            link("wg0", 7, true, None),
            wifi("wlan0", 3, "phy0"),
        ]
    );
    // Neither a directory without an interface index nor a file is a link.
    fs::create_dir(sys.path().join("bonding_masters")).unwrap();
    fs::write(sys.path().join("bonding_opts"), "").unwrap();
    assert_eq!(observe_links(sys.path()).unwrap().len(), 4);
    // A list that cannot be read is unknown, not empty.
    assert_eq!(observe_links(&sys.path().join("gone")), None);
    // So is a link whose index is not a number.
    fs::write(sys.path().join("wg0/ifindex"), "seven\n").unwrap();
    assert_eq!(observe_links(sys.path()), None);
}

#[test]
fn the_record_name_carries_no_product_name() {
    assert!(!RECORD_NAME.to_lowercase().contains("nails"));
}

#[test]
fn the_hostname_file_is_read_trimmed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hostname");
    fs::write(&path, "decoy-host\n").unwrap();
    assert_eq!(read_hostname(&path), b"decoy-host");
    // An absent file reads as empty.
    assert!(read_hostname(Path::new("/no/such/hostname")).is_empty());
}

#[test]
fn the_record_encodes_as_json_that_reads_back_as_itself() {
    let sys = sys_with(&[("eth0", 2, "52:54:00:12:34:56", true)]);
    let dir = tempfile::tempdir().unwrap();
    let places = Places {
        run: dir.path().join("run"),
        sys_class_net: sys.path().to_path_buf(),
        proc_hostname: dir.path().join("hostname"),
        proc_sys: dir.path().join("proc-sys"),
    };
    fs::write(&places.proc_hostname, "decoy-host\n").unwrap();
    let record = NetworkRecord::capture(&places, &crate::test_support::FakeNetKernel::offline());
    let bytes = record.encode();
    assert!(
        bytes.starts_with(b"{\"links\":["),
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    let back: NetworkRecord = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(back, record);
}
