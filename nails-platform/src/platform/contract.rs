// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! One contract every [`Platform`] backend must satisfy.
//!
//! Each backend runs the same assertions so a new backend cannot quietly skip an
//! invariant: only a refused host has no host-command directories, and only
//! NixOS has a declarative configuration.

use super::{
    FakePlatform, FhsPlatform, NixOsPlatform, Platform, PlatformKind, UnsupportedPlatform,
};
use crate::filesystem::MockFilesystem;

/// Assert the invariants that hold for every backend.
fn assert_contract<P: Platform<MockFilesystem>>(platform: &P) {
    let kind = platform.kind();
    assert_eq!(
        platform.host_command_dirs().is_empty(),
        kind == PlatformKind::Unsupported,
    );
    assert_eq!(platform.has_config_layer(), kind == PlatformKind::NixOs);
}

#[test]
fn every_backend_honours_the_contract() {
    assert_contract(&NixOsPlatform);
    assert_contract(&FhsPlatform);
    assert_contract(&FakePlatform::nixos());
    assert_contract(&FakePlatform::fhs());
    assert_contract(&UnsupportedPlatform::new("this host is not supported"));
}
