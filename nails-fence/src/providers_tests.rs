// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::devices::tests::{FAMILIES, fixture};
use crate::program::DENIED_NAMES;

fn resolved(family: &str) -> Vec<Provider> {
    resolve(
        &fixture(family, "modules.builtin"),
        &fixture(family, "modules.dep"),
    )
    .unwrap_or_else(|e| panic!("{family}: {e}"))
}

fn module(name: &'static str, paths: &[&str], suffix: &str) -> Provider {
    let paths = paths
        .iter()
        .map(|p| format!("kernel/drivers/{p}.ko{suffix}"));
    Provider::Module(name, paths.collect())
}

#[test]
fn every_provider_is_a_denied_name() {
    let denied: Vec<&str> = DENIED_NAMES.split(' ').collect();
    for (name, _) in PROVIDERS {
        assert!(denied.contains(&name), "{name}");
    }
    let left_out: Vec<&str> = denied
        .iter()
        .filter(|name| !PROVIDERS.iter().any(|(n, _)| n == *name))
        .copied()
        .collect();
    assert_eq!(left_out, vec!["vfio-dev"]);
}

#[test]
fn debian_13_loads_its_providers_after_their_dependencies() {
    assert_eq!(
        resolved("debian-13"),
        vec![
            module(
                "sg",
                &["scsi/scsi_common", "scsi/scsi_mod", "scsi/sg"],
                ".xz"
            ),
            Provider::Builtin("bsg"),
            module(
                "nvme",
                &["nvme/common/nvme-auth", "nvme/host/nvme-core"],
                ".xz"
            ),
            module(
                "nvme-generic",
                &["nvme/common/nvme-auth", "nvme/host/nvme-core"],
                ".xz"
            ),
            Provider::Builtin("tpm"),
            module("mtd", &["mtd/mtd"], ".xz"),
            module("vfio", &["vfio/vfio"], ".xz"),
            module("uio", &["uio/uio"], ".xz"),
            module("rpmb", &["mmc/core/mmc_core", "mmc/core/mmc_block"], ".xz"),
        ]
    );
}

#[test]
fn fedora_45_cloud_has_no_provider_of_three_names() {
    let fedora = resolved("fedora-45");
    for name in ["mtd", "uio", "rpmb"] {
        assert!(fedora.contains(&Provider::None(name)), "{name}");
    }
    assert!(fedora.contains(&Provider::Builtin("sg")));
    assert!(fedora.contains(&Provider::Module(
        "vfio",
        vec![
            "kernel/drivers/iommu/iommufd/iommufd.ko.xz".to_string(),
            "kernel/drivers/vfio/vfio.ko.xz".to_string(),
        ]
    )));
}

#[test]
fn every_family_resolves_every_name_once_and_loads_providers_last() {
    for family in FAMILIES {
        let providers = resolved(family);
        assert_eq!(providers.len(), PROVIDERS.len(), "{family}");
        for (provider, (name, module)) in providers.iter().zip(PROVIDERS) {
            match provider {
                Provider::Builtin(n) | Provider::None(n) => assert_eq!(*n, name, "{family}"),
                Provider::Module(n, load) => {
                    assert_eq!(*n, name, "{family}");
                    let last = module_name(load.last().unwrap()).unwrap();
                    assert_eq!(last, module, "{family}: {load:?}");
                }
            }
        }
        // A provider that loaded in the capture registered its name.
        let majors = crate::devices::parse(&fixture(family, "proc-devices-providers")).unwrap();
        for provider in &providers {
            if let Provider::Builtin(name) | Provider::Module(name, _) = provider {
                assert!(!majors.char_named(name).is_empty(), "{family}: {name}");
            }
        }
    }
}

#[test]
fn module_names_read_dashes_as_underscores_and_any_compression() {
    for (path, name) in [
        ("kernel/drivers/nvme/host/nvme-core.ko.zst", "nvme_core"),
        ("kernel/drivers/scsi/sg.ko", "sg"),
        ("kernel/block/bsg.ko.gz", "bsg"),
        ("mmc_block.ko.xz", "mmc_block"),
    ] {
        assert_eq!(module_name(path).unwrap(), name);
    }
    for bad in [
        "",
        "kernel/sg",
        "kernel/sg.ko.bz2",
        "kernel/.ko",
        "kernel/sg.kox",
    ] {
        assert!(module_name(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_list_that_is_not_one_of_modules_is_refused() {
    let dep = fixture("arch", "modules.dep");
    assert!(resolve("", &format!("{dep}kernel/drivers/scsi/sg.ko.zst\n")).is_err());
    assert!(resolve("", &format!("{dep}kernel/drivers/scsi/sg.ko.zst:\n")).is_err());
    assert!(resolve("", &format!("{dep}not a module:\n")).is_err());
    assert!(resolve("kernel/block/bsg\n", &dep).is_err());
    assert!(
        resolve("", "")
            .unwrap()
            .iter()
            .all(|p| matches!(p, Provider::None(_)))
    );
}
