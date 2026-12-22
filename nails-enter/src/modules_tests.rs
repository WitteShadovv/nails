// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::tests_deadline::within;
use std::os::unix::fs::symlink;

const DEP: &str = "\
kernel/fs/ext4/ext4.ko.xz: kernel/fs/jbd2/jbd2.ko.xz kernel/fs/mbcache.ko.xz kernel/lib/crc16.ko.xz
kernel/fs/jbd2/jbd2.ko.xz:
kernel/fs/mbcache.ko.xz:
kernel/lib/crc16.ko.xz:
kernel/crypto/crc32c_generic.ko.xz:
kernel/arch/x86/crypto/crc32c-intel.ko.xz:
kernel/crypto/aes_generic.ko.xz:
kernel/arch/x86/crypto/aesni-intel.ko.xz: kernel/crypto/crypto_simd.ko.xz kernel/crypto/cryptd.ko.xz
kernel/crypto/crypto_simd.ko.xz: kernel/crypto/cryptd.ko.xz
kernel/crypto/cryptd.ko.xz:
kernel/crypto/xts.ko.xz:
kernel/crypto/cbc.ko.xz:
kernel/drivers/md/dm-mod.ko.xz:
kernel/drivers/md/dm-crypt.ko.xz: kernel/security/keys/encrypted-keys/encrypted-keys.ko.xz kernel/drivers/md/dm-mod.ko.xz
kernel/security/keys/encrypted-keys/encrypted-keys.ko.xz:
kernel/drivers/block/virtio_blk.ko.xz:
";

const ALIAS: &str = "\
# Aliases extracted from modules themselves.
alias crypto-crc32c crc32c_generic
alias crc32c crc32c_generic
alias crypto-crc32c crc32c_intel
alias crypto-aes aes_generic
alias crypto-aes aesni_intel
alias crypto-xts xts
alias crypto-cbc cbc
alias virtio:d00000002v* virtio_blk
alias devname:mapper/control dm_mod
";

const SOFTDEP: &str = "\
# Soft dependencies extracted from modules themselves.
softdep ext4 pre: crc32c
softdep jbd2 pre: crc32c
softdep jbd2 crc16
softdep jbd2 post: mbcache
";

const BUILTIN: &str = "kernel/crypto/sha256_generic.ko\nkernel/lib/zstd.ko\n";

const MODINFO: &[u8] = b"sha256_generic.alias=crypto-sha256\0sha256_generic.license=GPL\0";

fn index() -> Index {
    Index::parse(DEP, ALIAS, SOFTDEP, BUILTIN, MODINFO).expect("an index")
}

fn needs(names: &[&str]) -> Vec<(String, bool)> {
    names.iter().map(|name| (name.to_string(), true)).collect()
}

#[test]
fn dashes_are_underscores_outside_brackets() {
    assert_eq!(normalize("crypto-xts(aes)"), "crypto_xts(aes)");
    assert_eq!(normalize("dm-crypt"), "dm_crypt");
    assert_eq!(normalize("pci:v[0-9-]*-x"), "pci:v[0-9-]*_x");
    assert_eq!(
        module_name("kernel/arch/x86/crypto/aesni-intel.ko.xz").expect("a name"),
        "aesni_intel"
    );
    assert!(module_name("kernel/fs/ext4/ext4.o").is_err());
    assert!(module_name("kernel/fs/ext4/.ko").is_err());
    assert!(module_name("kernel/fs/ext4/ext4.ko.bz2").is_err());
}

#[test]
fn patterns_match_as_fnmatch_does() {
    within(patterns_match);
}

fn patterns_match() {
    for (pattern, text, matches) in [
        ("crypto_aes", "crypto_aes", true),
        ("crypto_aes", "crypto_aes_all", false),
        ("crypto_aes*", "crypto_aes", true),
        ("virtio:d00000002v*", "virtio:d00000002v00001af4", true),
        ("virtio:d00000002v*", "virtio:d00000001v00001af4", false),
        ("a*b*c", "axxbyyc", true),
        ("a*b*c", "axxbyyd", false),
        ("ab*b", "abb", true),
        ("*_generic", "aes_generic", true),
        ("*_generic", "aes_generi", false),
        ("a?c", "abc", true),
        ("a?c", "ac", false),
        ("[a-c]x", "bx", true),
        ("[a-c]x", "dx", false),
        ("[!a]x", "bx", true),
        ("[!a]x", "ax", false),
        ("[!a]x", "!x", true),
        ("[!a-c]x", "dx", true),
        ("x[a-c]", "xb", true),
        ("[a-]", "a", true),
        ("[a-]", "-", true),
        ("[]]", "]", true),
        ("[a", "a", false),
        ("*", "", true),
        ("", "", true),
        ("", "a", false),
        ("pci:v*d*sv*sd*bc01sc08i02*", "pci:v00008086d0000A0A3sv0sd0bc01sc08i02", true),
        ("pci:v*d*sv*sd*bc01sc08i02*", "pci:v00008086d0000A0A3sv0bc01sc08i02", false),
    ] {
        assert_eq!(glob(pattern, text), matches, "{pattern} against {text}");
    }
}

#[test]
fn a_name_resolves_as_modprobe_resolves_it() {
    within(names_resolve);
}

fn names_resolve() {
    let index = index();
    assert_eq!(index.lookup("dm-crypt"), Some(Found::Modules(vec!["dm_crypt".into()])));
    let both = Found::Modules(vec!["aes_generic".into(), "aesni_intel".into()]);
    assert_eq!(index.lookup("crypto-aes"), Some(both));
    assert_eq!(index.lookup("crypto-sha256"), Some(Found::Builtin));
    assert_eq!(index.lookup("zstd"), Some(Found::Builtin));
    assert_eq!(
        index.lookup("virtio:d00000002v00001AF4"),
        Some(Found::Modules(vec!["virtio_blk".into()]))
    );
    assert_eq!(index.lookup("crypto-serpent"), None);
}

#[test]
fn a_closure_loads_soft_dependencies_and_dependencies_first() {
    let paths = index().closure(&needs(&["ext4"])).expect("a closure");
    assert_eq!(
        paths,
        [
            "kernel/crypto/crc32c_generic.ko.xz",
            "kernel/lib/crc16.ko.xz",
            "kernel/fs/mbcache.ko.xz",
            "kernel/fs/jbd2/jbd2.ko.xz",
            "kernel/fs/ext4/ext4.ko.xz",
        ]
    );
}

#[test]
fn every_module_an_alias_names_loads_with_its_dependencies() {
    let paths = index().closure(&needs(&["crypto-aes"])).expect("a closure");
    assert_eq!(
        paths,
        [
            "kernel/crypto/aes_generic.ko.xz",
            "kernel/crypto/cryptd.ko.xz",
            "kernel/crypto/crypto_simd.ko.xz",
            "kernel/arch/x86/crypto/aesni-intel.ko.xz",
        ]
    );
}

#[test]
fn a_module_that_asks_for_an_algorithm_at_its_start_loads_after_it() {
    let paths = index().closure(&needs(&["dm_mod", "dm_crypt"])).expect("a closure");
    let at = |path: &str| paths.iter().position(|p| p.ends_with(path)).expect(path);
    assert!(at("cbc.ko.xz") < at("encrypted-keys.ko.xz"));
    assert!(at("aes_generic.ko.xz") < at("encrypted-keys.ko.xz"));
    assert!(at("aesni-intel.ko.xz") < at("encrypted-keys.ko.xz"));
    assert!(at("encrypted-keys.ko.xz") < at("dm-crypt.ko.xz"));
    assert_eq!(paths.iter().filter(|p| p.ends_with("dm-mod.ko.xz")).count(), 1);
}

#[test]
fn a_required_name_the_kernel_lacks_refuses_and_an_optional_one_is_skipped() {
    let index = index();
    let refused = index.closure(&needs(&["crypto-serpent"])).expect_err("refused");
    assert_eq!(refused.id, "module-missing");
    assert!(refused.text.contains("crypto-serpent"), "{}", refused.text);
    assert!(refused.text.contains("extra kernel modules package"), "{}", refused.text);
    let optional = [("crypto-xts(aes)".to_string(), false), ("zram".to_string(), false)];
    assert_eq!(index.closure(&optional).expect("nothing needed"), Vec::<String>::new());
}

#[test]
fn a_dependency_without_its_own_line_refuses() {
    let dep = "kernel/a.ko: kernel/b.ko\n";
    let index = Index::parse(dep, "", "", "", b"").expect("an index");
    assert_eq!(index.closure(&needs(&["a"])).expect_err("refused").id, "module-missing");
}

#[test]
fn a_bad_index_line_is_an_error() {
    for (dep, alias, softdep, builtin, modinfo) in [
        ("kernel/a.ko kernel/b.ko\n", "", "", "", &b""[..]),
        ("kernel/a.ko:\nkernel/x/a.ko:\n", "", "", "", b""),
        ("", "alias crypto-aes\n", "", "", b""),
        ("", "options aes x=1\n", "", "", b""),
        ("", "", "soft ext4 pre: crc32c\n", "", b""),
        ("", "", "", "kernel/a.o\n", b""),
        ("", "", "", "", b"sha256_generic.alias\0"),
        ("", "", "", "", b"\xff=\0"),
    ] {
        assert!(
            Index::parse(dep, alias, softdep, builtin, modinfo).is_err(),
            "{dep}{alias}{softdep}{builtin}"
        );
    }
}

fn names(spec: &str) -> Vec<(String, bool)> {
    crypto_needs(spec).expect("a cipher this version reads")
}

fn want(list: &[(&str, bool)]) -> Vec<(String, bool)> {
    list.iter().map(|(name, required)| (name.to_string(), *required)).collect()
}

#[test]
fn a_cipher_names_its_algorithms() {
    let xts = want(&[("crypto-xts(aes)", false), ("crypto-xts", true), ("crypto-aes", true)]);
    assert_eq!(names("aes-xts-plain64"), xts);
    assert_eq!(names("capi:xts(aes)-plain64"), xts);
    assert_eq!(names("aes:2-xts-plain64"), xts);
    assert_eq!(
        names("serpent-xts-plain64"),
        want(&[("crypto-xts(serpent)", false), ("crypto-xts", true), ("crypto-serpent", true)])
    );
    assert_eq!(
        names("aes-cbc-essiv:sha256"),
        want(&[
            ("crypto-cbc(aes)", false),
            ("crypto-cbc", true),
            ("crypto-aes", true),
            ("crypto-essiv(cbc(aes),sha256)", false),
            ("crypto-essiv", true),
            ("crypto-sha256", true),
        ])
    );
    let cbc = want(&[("crypto-cbc(aes)", false), ("crypto-cbc", true), ("crypto-aes", true)]);
    assert_eq!(names("aes"), cbc);
    assert_eq!(names("aes-plain"), cbc);
    assert_eq!(
        names("capi:authenc(hmac(sha256),essiv(cbc(aes),sha256))-random"),
        want(&[
            ("crypto-authenc(hmac(sha256),essiv(cbc(aes),sha256))", false),
            ("crypto-authenc", true),
            ("crypto-hmac(sha256)", false),
            ("crypto-hmac", true),
            ("crypto-sha256", true),
            ("crypto-essiv(cbc(aes),sha256)", false),
            ("crypto-essiv", true),
            ("crypto-cbc(aes)", false),
            ("crypto-cbc", true),
            ("crypto-aes", true),
            ("crypto-sha256", true),
        ])
    );
    let dashed = names("aes-cbc-essiv:sha3-256");
    assert_eq!(dashed.last(), Some(&("crypto-sha3-256".to_string(), true)));
    assert_eq!(
        names("aes-ecb"),
        want(&[("crypto-ecb(aes)", false), ("crypto-ecb", true), ("crypto-aes", true)])
    );
}

#[test]
fn a_cipher_this_version_does_not_map_refuses() {
    for spec in ["aes:64-cbc-lmk", "aes-xts-tcw", "aes-xts-elephant:32", "aes-xts-plain64:x"] {
        assert_eq!(crypto_needs(spec).expect_err(spec).id, "crypt-iv", "{spec}");
    }
    for spec in [
        "capi:xts(aes",
        "capi:xts(aes))-plain64",
        "capi:x y(aes)-plain64",
        "capi:xts(aes)",
        "-xts-plain64",
    ] {
        assert!(crypto_needs(spec).is_err(), "{spec}");
    }
    assert_eq!(crypto_needs("aes-cbc-essiv:").expect_err("no hash").id, "crypt-iv");
}

/// A sysfs tree with a virtio disk on a PCI function behind a PCIe port,
/// in the shapes a 7.3.7 and a 6.12.121 kernel show: each loadable
/// module's `/sys/module/<name>` has `initstate` (and more), the built-in
/// port driver's has only `drivers` and `uevent` but is still linked from
/// `pcieport/module`, relatively as the kernel links it.
fn sysfs() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    let disk = root.join("devices/pci0000:00/0000:00:04.0/virtio1/block/vda");
    std::fs::create_dir_all(&disk).expect("mkdir");
    for (driver, module, loadable) in [
        ("virtio_blk", "virtio_blk", true),
        ("virtio-pci", "virtio_pci", true),
        ("pcieport", "pcieportdrv", false),
    ] {
        let at = root.join("bus/drivers").join(driver);
        std::fs::create_dir_all(&at).expect("mkdir");
        let entry = root.join("module").join(module);
        std::fs::create_dir_all(entry.join("drivers")).expect("mkdir");
        std::fs::write(entry.join("uevent"), "").expect("write");
        if loadable {
            std::fs::write(entry.join("initstate"), "live\n").expect("write");
            std::fs::write(entry.join("refcnt"), "0\n").expect("write");
        }
        symlink(Path::new("../../../module").join(module), at.join("module")).expect("symlink");
    }
    let link = |device: &str, driver: &str| {
        symlink(
            root.join("bus/drivers").join(driver),
            root.join("devices").join(device).join("driver"),
        )
        .expect("symlink");
    };
    link("pci0000:00/0000:00:04.0/virtio1", "virtio_blk");
    link("pci0000:00/0000:00:04.0", "virtio-pci");
    link("pci0000:00", "pcieport");
    dir
}

/// The fixture's chain: the built-in port driver not required, the
/// loadable ones required.
fn chain() -> Vec<(String, bool)> {
    [("pcieportdrv", false), ("virtio_pci", true), ("virtio_blk", true)]
        .map(|(name, required)| (name.to_string(), required))
        .to_vec()
}

#[test]
fn a_built_in_driver_with_a_module_link_is_not_required_and_resolves() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    let needs = disk_chain(&devices, &disk).expect("a chain");
    let index = Index::parse(
        "kernel/virtio_pci.ko:\nkernel/virtio_blk.ko: kernel/virtio_pci.ko\n",
        "",
        "",
        "",
        b"",
    )
    .expect("an index");
    let paths = index.closure(&needs).expect("no refusal for pcieportdrv");
    assert_eq!(paths, ["kernel/virtio_pci.ko", "kernel/virtio_blk.ko"]);
    let loadable = Index::parse("kernel/pcieportdrv.ko:\n", "", "", "", b"").expect("an index");
    let paths = loadable.closure(&needs[..1]).expect("loaded when it is a module");
    assert_eq!(paths, ["kernel/pcieportdrv.ko"]);
}

#[test]
fn a_loadable_driver_without_its_module_file_is_refused() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    let needs = disk_chain(&devices, &disk).expect("a chain");
    let index = Index::parse("kernel/virtio_pci.ko:\n", "", "", "", b"").expect("an index");
    assert_eq!(index.closure(&needs).expect_err("refused").id, "module-missing");
}

#[test]
fn an_unreadable_initstate_is_an_error() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    let entry = dir.path().join("module/pcieportdrv");
    symlink("initstate", entry.join("initstate")).expect("a symlink loop");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    assert!(disk_chain(&devices, &disk).is_err());
}

#[test]
fn the_disks_drivers_come_bus_first() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    assert_eq!(disk_chain(&devices, &disk).expect("a chain"), chain());
    assert_eq!(disk_chain(&devices, &devices).expect("nothing"), Vec::new());
}

#[test]
fn nothing_at_or_above_the_devices_directory_counts() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    let stray = dir.path().join("bus/drivers/stray");
    std::fs::create_dir_all(&stray).expect("mkdir");
    std::fs::create_dir_all(dir.path().join("module/stray")).expect("mkdir");
    symlink(dir.path().join("module/stray"), stray.join("module")).expect("symlink");
    for at in [&devices, &dir.path().to_path_buf()] {
        symlink(&stray, at.join("driver")).expect("symlink");
    }
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    assert_eq!(disk_chain(&devices, &disk).expect("a chain"), chain());
}

#[test]
fn a_module_entry_that_is_no_link_is_an_error() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    let odd = dir.path().join("bus/drivers/odd");
    std::fs::create_dir_all(&odd).expect("mkdir");
    std::fs::write(odd.join("module"), "").expect("write");
    std::fs::remove_file(devices.join("pci0000:00/driver")).expect("unlink");
    symlink(&odd, devices.join("pci0000:00/driver")).expect("symlink");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    assert!(disk_chain(&devices, &disk).is_err());
}

/// The index of a fixture kernel (`tests/fixtures/README.md`).
fn kernel(name: &str) -> Index {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    let read = |file: &str| std::fs::read(dir.join(file)).expect(file);
    let text = |file: &str| String::from_utf8(read(file)).expect(file);
    let (dep, alias, softdep) =
        (text("modules.dep"), text("modules.alias"), text("modules.softdep"));
    Index::parse(&dep, &alias, &softdep, &text("modules.builtin"), &read("modules.builtin.modinfo"))
        .expect("the fixture's index")
}

/// The module names of a closure, checking on the way that each module
/// comes after every dependency `modules.dep` names for it.
fn names_in_order(index: &Index, paths: &[String]) -> BTreeSet<String> {
    for (at, path) in paths.iter().enumerate() {
        let name = module_name(path).expect("a module path");
        let (_, deps) = &index.modules[&name];
        for dep in deps {
            assert!(paths[..at].contains(dep), "{dep} loads after {path}");
        }
    }
    paths.iter().map(|path| module_name(path).expect("a module path")).collect()
}

/// What `modprobe --show-depends` of kmod 31 loads for each name, on the
/// whole module trees, with dashes read as underscores (built-ins left out).
const MODPROBE: [(&str, &str, &str); 17] = [
    (
        "zram",
        "lz4_compress lz4hc_compress 842_compress 842_decompress zram",
        "lz4hc_compress 842_compress 842_decompress zram",
    ),
    (
        "virtio_pci",
        "virtio_ring virtio virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci",
        "virtio_ring virtio virtio_pci_modern_dev virtio_pci_legacy_dev virtio_pci",
    ),
    ("virtio_blk", "virtio_ring virtio virtio_blk", "virtio_ring virtio virtio_blk"),
    ("nvme", "nvme_auth nvme_core nvme", "nvme_auth nvme_keyring nvme_core nvme"),
    ("usb_storage", "scsi_common scsi_mod usb_storage", "scsi_common scsi_mod usb_storage"),
    ("sd_mod", "scsi_common scsi_mod sd_mod", "scsi_common scsi_mod sd_mod"),
    (
        "sdhci_pci",
        "led_class mmc_core sdhci cqhci sdhci_pci",
        "led_class mmc_core cqhci sdhci sdhci_uhs2 sdhci_pci",
    ),
    ("mmc_block", "mmc_core rpmb_core mmc_block", "mmc_core rpmb_core mmc_block"),
    ("dm_mod", "dm_mod", "dm_mod"),
    ("ext4", "jbd2 mbcache crc16 crc32c_intel crc32c_generic ext4", "jbd2 mbcache crc16 ext4"),
    (
        "crypto-aes",
        "cryptd crypto_simd gf128mul aesni_intel padlock_aes",
        "aead gf128mul aesni_intel aes padlock_aes",
    ),
    ("crypto-xts", "xts", "xts"),
    ("crypto-cbc", "cbc", "cbc"),
    (
        "crypto-serpent",
        "cryptd crypto_simd serpent_generic serpent_sse2_x86_64 serpent_avx_x86_64 serpent_avx2",
        "serpent_generic serpent_sse2_x86_64 serpent_avx_x86_64 serpent_avx2",
    ),
    ("crypto-essiv", "authenc essiv", "aead authenc essiv"),
    ("crypto-sha256", "sha256_ssse3", ""),
    ("nvme_core", "nvme_auth nvme_core", "nvme_auth nvme_keyring nvme_core"),
];

#[test]
fn the_resolver_loads_what_modprobe_loads_on_both_kernels() {
    for (column, fixture) in [(1, "nixos-6.12"), (2, "nixos-7.2")] {
        let index = kernel(fixture);
        for row in MODPROBE {
            let (need, expected) = (row.0, if column == 1 { row.1 } else { row.2 });
            let paths = index.closure(&needs(&[need])).expect(need);
            let want: BTreeSet<String> = expected.split_whitespace().map(String::from).collect();
            assert_eq!(names_in_order(&index, &paths), want, "{fixture}: {need}");
        }
    }
}

#[test]
fn dm_crypt_loads_after_the_algorithms_its_keys_module_asks_for_on_both_kernels() {
    for fixture in ["nixos-6.12", "nixos-7.2"] {
        let index = kernel(fixture);
        let paths = index.closure(&needs(&["dm_mod", "dm_crypt"])).expect("a closure");
        let names = names_in_order(&index, &paths);
        for module in [
            "tee",
            "asn1_encoder",
            "trusted",
            "encrypted_keys",
            "dm_mod",
            "dm_crypt",
            "cbc",
            "aesni_intel",
        ] {
            assert!(names.contains(module), "{fixture}: {module}");
        }
        let at = |name: &str| paths.iter().position(|p| module_name(p).expect("a path") == name);
        assert!(at("cbc") < at("encrypted_keys"), "{fixture}");
        assert!(at("aesni_intel") < at("encrypted_keys"), "{fixture}");
    }
}

#[test]
fn a_session_of_the_lanes_first_cell_resolves_on_both_kernels() {
    let mut list = vec![("zram".to_string(), false)];
    list.extend(needs(&["virtio_pci", "virtio_blk"]));
    list.extend(crypto_needs("aes-xts-plain64").expect("a cipher"));
    list.extend(needs(&["dm_mod", "dm_crypt", "ext4"]));
    for fixture in ["nixos-6.12", "nixos-7.2"] {
        let index = kernel(fixture);
        let paths = index.closure(&list).expect(fixture);
        let names = names_in_order(&index, &paths);
        for module in ["zram", "virtio_pci", "virtio_blk", "xts", "cbc", "dm_crypt", "ext4"] {
            assert!(names.contains(module), "{fixture}: {module}");
        }
        assert_eq!(paths.len(), names.len(), "each module once");
    }
}

/// The chain of a Debian disk: the port and `virtio_pci` built into the
/// running kernel, `virtio_scsi` and `sd_mod` loaded.
fn debian_chain() -> Vec<(String, bool)> {
    [("pcieportdrv", false), ("virtio_pci", false), ("virtio_scsi", true), ("sd_mod", true)]
        .map(|(name, required)| (name.to_string(), required))
        .to_vec()
}

#[test]
fn a_kernel_without_a_built_in_bus_driver_is_refused() {
    let dep = "kernel/virtio_scsi.ko:\nkernel/sd_mod.ko:\n";
    let index = Index::parse(dep, "", "", "", b"").expect("an index");
    let refused = index.disk_drivers(&debian_chain()).expect_err("refused");
    assert_eq!(refused.id, "disk-driver");
    assert!(refused.to_string().contains("no driver for virtio_pci"), "{refused}");
}

#[test]
fn a_kernel_with_the_bus_driver_built_in_or_as_a_module_passes() {
    let dep = "kernel/virtio_scsi.ko:\nkernel/sd_mod.ko:\n";
    let builtin = "kernel/drivers/virtio/virtio_pci.ko\n";
    let index = Index::parse(dep, "", "", builtin, b"").expect("an index");
    index.disk_drivers(&debian_chain()).expect("built in");
    assert_eq!(
        index.closure(&debian_chain()).expect("closed"),
        ["kernel/virtio_scsi.ko", "kernel/sd_mod.ko"]
    );
    let dep = "kernel/virtio_pci.ko:\nkernel/virtio_scsi.ko:\nkernel/sd_mod.ko:\n";
    let index = Index::parse(dep, "", "", "", b"").expect("an index");
    index.disk_drivers(&debian_chain()).expect("a module");
    let paths = index.closure(&debian_chain()).expect("closed");
    assert_eq!(paths[0], "kernel/virtio_pci.ko");
}

#[test]
fn a_real_index_resolves_the_port_driver_chain() {
    for name in ["nixos-6.12", "nixos-7.2"] {
        let index = kernel(name);
        let needs = chain();
        index.disk_drivers(&needs[..1]).expect("pcieportdrv is never a module");
        assert!(index.lookup("pcieportdrv").is_none(), "{name}");
    }
}

/// A name met twice is required when either entry is loadable. Both are
/// the same entry on a real sysfs (a disk behind a PCIe switch meets
/// `pcieportdrv` two or three times); a second, loadable entry of the same
/// name pins the merge.
#[test]
fn a_module_twice_on_the_chain_is_required_if_either_is_loadable() {
    let dir = sysfs();
    let root = dir.path();
    let devices = root.join("devices");
    let other = root.join("other/pcieportdrv");
    std::fs::create_dir_all(&other).expect("mkdir");
    std::fs::write(other.join("initstate"), "live\n").expect("write");
    let driver = root.join("bus/drivers/port2");
    std::fs::create_dir_all(&driver).expect("mkdir");
    symlink(&other, driver.join("module")).expect("symlink");
    let port = devices.join("pci0000:00/0000:00:04.0");
    std::fs::remove_file(port.join("driver")).expect("unlink");
    symlink(&driver, port.join("driver")).expect("symlink");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    let found = disk_chain(&devices, &disk).expect("a chain");
    assert_eq!(found, [("pcieportdrv".to_string(), true), ("virtio_blk".to_string(), true)]);
}

#[test]
fn a_dangling_module_link_is_an_error() {
    let dir = sysfs();
    let devices = dir.path().join("devices");
    std::fs::remove_dir_all(dir.path().join("module/pcieportdrv")).expect("rm");
    let disk = devices.join("pci0000:00/0000:00:04.0/virtio1/block/vda");
    assert!(disk_chain(&devices, &disk).is_err());
}
