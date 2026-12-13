// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

#[test]
fn only_the_network_class_counts() {
    for class in ["0x020000", "0x028000", "0x020000\n", "0x02aBcD"] {
        assert!(is_network(class), "{class}");
    }
    for class in
        ["0x010802", "0x030000", "0x0c0330", "0x02000", "0x0200000", "0x02zz00", "020000", ""]
    {
        assert!(!is_network(class), "{class}");
    }
}

/// PCI functions: a wired card and a Wi-Fi card bound, an unbound wired
/// card, and a bound NVMe controller. A driver's `unbind` takes the link
/// away, as the kernel does.
fn tree() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    for (address, class, driver) in [
        ("0000:00:03.0", "0x020000", Some("e1000e")),
        ("0000:00:14.3", "0x028000", Some("iwlwifi")),
        ("0000:00:08.0", "0x020000", None),
        ("0000:00:05.0", "0x010802", Some("nvme")),
    ] {
        let function = root.join("devices").join(address);
        std::fs::create_dir_all(&function).expect("mkdir");
        std::fs::write(function.join("class"), format!("{class}\n")).expect("write");
        if let Some(driver) = driver {
            std::fs::create_dir_all(root.join("drivers").join(driver)).expect("mkdir");
            symlink(root.join("drivers").join(driver), function.join("driver")).expect("symlink");
        }
    }
    dir
}

#[test]
fn every_bound_network_function_is_found() {
    let dir = tree();
    let found = bound(&dir.path().join("devices")).expect("read");
    let addresses: Vec<&str> = found.iter().map(|(address, _)| address.as_str()).collect();
    assert_eq!(addresses, ["0000:00:03.0", "0000:00:14.3"]);
    assert!(found[0].1.ends_with("drivers/e1000e"));
}

#[test]
#[allow(clippy::disallowed_methods)] // a temporary directory, not the decoy
fn an_unbind_the_kernel_did_not_carry_out_is_an_error() {
    let dir = tree();
    let devices = dir.path().join("devices");
    let error = unbind_all(&devices).expect_err("the links stay in a plain directory");
    assert!(error.to_string().contains("0000:00:03.0"), "{error}");
    let written =
        std::fs::read_to_string(dir.path().join("drivers/e1000e/unbind")).expect("written");
    assert_eq!(written, "0000:00:03.0");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("drivers/iwlwifi/unbind")).expect("written"),
        "0000:00:14.3"
    );
    assert!(!dir.path().join("drivers/nvme/unbind").exists(), "storage is left alone");
}

#[test]
fn with_every_network_function_let_go_the_list_is_returned() {
    let dir = tree();
    let devices = dir.path().join("devices");
    for address in ["0000:00:03.0", "0000:00:14.3"] {
        std::fs::remove_file(devices.join(address).join("driver")).expect("unlink");
    }
    assert_eq!(unbind_all(&devices).expect("nothing bound"), Vec::<String>::new());
}

#[test]
fn a_driver_link_that_does_not_resolve_is_an_error_not_an_unbound_card() {
    let dir = tree();
    let function = dir.path().join("devices/0000:00:09.0");
    std::fs::create_dir_all(&function).expect("mkdir");
    std::fs::write(function.join("class"), "0x020000\n").expect("write");
    symlink("driver", function.join("driver")).expect("a link to itself");
    assert!(bound(&dir.path().join("devices")).is_err());
}
