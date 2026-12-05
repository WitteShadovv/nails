// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn the_storage_form_is_the_one_nails_init_reads() {
    for names in [&[][..], &["nvme_core"], &["nvme-core", "nvme"], &["nvme", "vmd"], &["vmd"]] {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let conf = Conf {
            session: [0; 16],
            disk: nails_fence::conf::Disk { capacity: 8, partition: 1, start: 0, len: 8 },
            first: Vec::new(),
            crypt: Vec::new(),
            init: INIT.into(),
            hook: HOOK.into(),
            modules: names.iter().map(|name| format!("/lib/modules/{name}.ko.xz")).collect(),
            providers: Vec::new(),
            noproviders: Vec::new(),
        };
        assert_eq!(storage(&names), nails_init::modules::storage(&conf), "{names:?}");
    }
}

#[test]
fn a_provider_module_two_names_share_is_listed_once_in_its_first_place() {
    let core = |name| {
        let load = ["kernel/nvme-auth.ko.xz", "kernel/nvme-core.ko.xz"].map(String::from).to_vec();
        Provider::Module(name, load)
    };
    let resolved = vec![
        Provider::Builtin("sg"),
        core("nvme"),
        core("nvme-generic"),
        Provider::None("rpmb"),
        Provider::Module("tpm", vec!["kernel/tpm.ko.xz".into()]),
    ];
    let (paths, none) = provider_lines(resolved);
    assert_eq!(paths, ["kernel/nvme-auth.ko.xz", "kernel/nvme-core.ko.xz", "kernel/tpm.ko.xz"]);
    assert_eq!(none, ["rpmb"]);
}
