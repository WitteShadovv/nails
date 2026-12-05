// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry boots a nails-init only when its file holds the version marker
//! of nails-fence's configuration format, so the built binary must keep it.

use nails_fence::conf::INIT_MARKER;

#[test]
fn the_binary_holds_the_version_marker() {
    let binary = std::fs::read(env!("CARGO_BIN_EXE_nails-init")).expect("the built binary");
    let marker = INIT_MARKER.as_bytes();
    assert!(binary.windows(marker.len()).any(|window| window == marker));
    assert!(INIT_MARKER.starts_with('\0') && INIT_MARKER.ends_with('\0'));
    assert!(INIT_MARKER.contains(env!("CARGO_PKG_VERSION")));
}
