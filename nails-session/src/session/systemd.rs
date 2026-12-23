// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the session mode needs from systemd: `systemctl soft-reboot` (systemd
//! 254) and the two units that implement it.
//!
//! | Release | systemd | |
//! | --- | --- | --- |
//! | Debian 12 bookworm | 252 | refused |
//! | Debian 13 trixie | 257 | supported |
//! | Ubuntu 22.04 jammy | 249 | refused |
//! | Ubuntu 24.04 noble | 255 | supported |
//! | Ubuntu 26.04 resolute | 259 | supported |
//! | NixOS 25.11 | 258 | supported; its nixpkgs lacks the two units, see [`NIXOS_UNITS_SNIPPET`] |
//! | NixOS 26.05 and later | 260+ | supported |

use std::path::Path;

pub use nails_base::process::systemd_version::{parse_version, running_version};

/// The first systemd release with `systemctl soft-reboot`.
pub const MIN_SYSTEMD: u32 = 254;

/// The units a soft-reboot needs.
pub const SOFT_REBOOT_UNITS: &[&str] = &["soft-reboot.target", "systemd-soft-reboot.service"];

/// Where unit files live, relative to a root (NixOS links its units into
/// `/etc/systemd/system`).
const UNIT_DIRS: &[&str] = &[
    "etc/systemd/system",
    "run/systemd/system",
    "usr/lib/systemd/system",
    "lib/systemd/system",
];

/// The NixOS module text that installs the two units on a nixpkgs that does
/// not ship them yet (nixpkgs PR #514100). Both the decoy and a hidden NixOS
/// configuration need it.
pub const NIXOS_UNITS_SNIPPET: &str = r#"systemd.units."soft-reboot.target".text = ''
  [Unit]
  Description=Reboot System Userspace
  DefaultDependencies=no
  Requires=systemd-soft-reboot.service
  After=systemd-soft-reboot.service
  AllowIsolate=yes
  JobTimeoutSec=30min
  JobTimeoutAction=soft-reboot-force
'';
systemd.units."systemd-soft-reboot.service".text = ''
  [Unit]
  Description=Reboot System Userspace
  DefaultDependencies=no
  Requires=shutdown.target umount.target final.target
  After=shutdown.target umount.target final.target
  SuccessAction=soft-reboot-force
'';"#;

/// Whether `unit` is installed in `root`, resolved as if `root` were `/`: on
/// NixOS the unit directory is a link into `/etc/static` and the store, so
/// following it on the running system would look at the wrong root's units.
fn unit_in_root(root: &Path, unit: &str) -> bool {
    UNIT_DIRS.iter().any(|dir| {
        nails_teardown::whole_root::nextroot::exists_in_root(
            root,
            &Path::new("/").join(dir).join(unit),
        )
    })
}

/// The soft-reboot units missing in `root`.
pub fn missing_soft_reboot_units(root: &Path) -> Vec<&'static str> {
    SOFT_REBOOT_UNITS
        .iter()
        .copied()
        .filter(|unit| !unit_in_root(root, unit))
        .collect()
}

/// The `units` installed in `root`.
pub fn units_in_root(root: &Path, units: &[&str]) -> Vec<String> {
    units
        .iter()
        .filter(|unit| unit_in_root(root, unit))
        .map(|unit| (*unit).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The version as the two probes print it in a NixOS VM (fixture README):
    /// the first line of `systemctl --version`, and `systemctl show -p Version
    /// --value` when that capture exists.
    #[test]
    fn the_captured_systemd_versions_parse() {
        let Some(line) = crate::kernel_fixtures::vm("systemd-version.txt") else {
            return;
        };
        let version = parse_version(&line).expect("the captured --version line parses");
        assert!(version >= MIN_SYSTEMD, "{line}");
        if let Some(show) = crate::kernel_fixtures::vm("systemd-show-version.txt") {
            assert_eq!(parse_version(&show), Some(version), "{show}");
        }
    }

    #[test]
    fn units_are_found_in_any_unit_directory_of_the_root() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(missing_soft_reboot_units(root.path()), SOFT_REBOOT_UNITS);
        std::fs::create_dir_all(root.path().join("usr/lib/systemd/system")).unwrap();
        std::fs::write(
            root.path()
                .join("usr/lib/systemd/system/soft-reboot.target"),
            "",
        )
        .unwrap();
        std::fs::create_dir_all(root.path().join("etc/systemd/system")).unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/x-unit/systemd-soft-reboot.service",
            root.path()
                .join("etc/systemd/system/systemd-soft-reboot.service"),
        )
        .unwrap();
        // A dangling link (a store path on another root) is not a unit here.
        assert_eq!(
            missing_soft_reboot_units(root.path()),
            ["systemd-soft-reboot.service"]
        );
    }

    #[test]
    fn only_the_units_the_root_has_are_named() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("lib/systemd/system")).unwrap();
        std::fs::write(
            root.path().join("lib/systemd/system/grub-common.service"),
            "",
        )
        .unwrap();
        assert_eq!(
            units_in_root(
                root.path(),
                &["systemd-boot-random-seed.service", "grub-common.service"]
            ),
            ["grub-common.service"]
        );
        assert!(units_in_root(root.path(), &[]).is_empty());
    }

    #[test]
    fn an_absolute_link_resolves_inside_the_root() {
        // NixOS: /etc/systemd/system -> /etc/static/systemd/system, an absolute
        // link that must resolve in this root, not on the running system.
        let root = tempfile::tempdir().unwrap();
        let units = root.path().join("etc/static/systemd/system");
        std::fs::create_dir_all(&units).unwrap();
        for unit in SOFT_REBOOT_UNITS {
            std::fs::write(units.join(unit), "").unwrap();
        }
        std::fs::create_dir_all(root.path().join("etc/systemd")).unwrap();
        std::os::unix::fs::symlink(
            "/etc/static/systemd/system",
            root.path().join("etc/systemd/system"),
        )
        .unwrap();
        assert!(missing_soft_reboot_units(root.path()).is_empty());
        std::fs::remove_dir_all(&units).unwrap();
        assert_eq!(missing_soft_reboot_units(root.path()), SOFT_REBOOT_UNITS);
    }
}
