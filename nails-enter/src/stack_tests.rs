// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::collections::BTreeMap;
use std::path::Path;

/// A test key, 64 hex digits.
const KEY: &str =
    concat!("0123456789abcdef", "0123456789abcdef", "0123456789abcdef", "0123456789abcdef");

/// One block device of a fake sysfs: its path below `devices`, number,
/// size, whether hardware sits below it, its partition number and start,
/// and its device-mapper name.
struct Node<'a> {
    path: &'a str,
    dev: &'a str,
    size: u64,
    hardware: bool,
    partition: Option<(u32, u64)>,
    dm: Option<&'a str>,
}

fn sysfs(nodes: &[Node<'_>]) -> (tempfile::TempDir, Sysfs) {
    let dir = tempfile::tempdir().expect("a directory");
    let root = dir.path();
    for dir in ["dev/block", "class/block"] {
        std::fs::create_dir_all(root.join(dir)).expect("mkdir");
    }
    for node in nodes {
        let at = root.join("devices").join(node.path);
        std::fs::create_dir_all(&at).expect("mkdir");
        std::fs::write(at.join("dev"), format!("{}\n", node.dev)).expect("write");
        std::fs::write(at.join("size"), format!("{}\n", node.size)).expect("write");
        if node.hardware {
            std::fs::create_dir_all(at.join("device")).expect("mkdir");
        }
        if let Some((number, start)) = node.partition {
            std::fs::write(at.join("partition"), format!("{number}\n")).expect("write");
            std::fs::write(at.join("start"), format!("{start}\n")).expect("write");
        }
        if let Some(name) = node.dm {
            std::fs::create_dir_all(at.join("dm")).expect("mkdir");
            std::fs::write(at.join("dm/name"), format!("{name}\n")).expect("write");
        }
        std::os::unix::fs::symlink(&at, root.join("dev/block").join(node.dev)).expect("symlink");
        let name = Path::new(node.path).file_name().expect("a name");
        std::os::unix::fs::symlink(&at, root.join("class/block").join(name)).expect("symlink");
    }
    let sys = Sysfs { root: root.to_path_buf() };
    (dir, sys)
}

fn dev(text: &str) -> DevNum {
    DevNum::parse(text).expect("a device number")
}

fn crypt(len: u64, params: &str) -> DmTarget {
    DmTarget {
        start: 0,
        len,
        kind: "crypt".into(),
        params: Secret::new(params.as_bytes().to_vec()),
    }
}

/// A disk `vda` (253:0) of 100,000 sectors with `vda1` (253:1, sectors
/// 2,048 to 22,047) and `vda2` (253:2, from 22,048 for 60,000 sectors),
/// and two device-mapper devices for the tables.
fn machine() -> (tempfile::TempDir, Sysfs) {
    let node = |path, dev, size, hardware, partition, dm| Node {
        path,
        dev,
        size,
        hardware,
        partition,
        dm,
    };
    sysfs(&[
        node("pci0/vda", "253:0", 100_000, true, None, None),
        node("pci0/vda/vda1", "253:1", 20_000, false, Some((1, 2_048)), None),
        node("pci0/vda/vda2", "253:2", 60_000, false, Some((2, 22_048)), None),
        node("virtual/dm-0", "254:0", 59_968, false, None, Some("hidden-outer")),
        node("virtual/dm-1", "254:1", 59_968, false, None, Some("hidden-inner")),
        node("virtual/loop0", "7:0", 59_968, false, None, None),
    ])
}

/// A table target's start, length, kind and parameters, kept to hand out
/// again.
type Kept = (u64, u64, String, Vec<u8>);

fn tables(
    map: BTreeMap<&'static str, Vec<DmTarget>>,
) -> impl Fn(DevNum) -> io::Result<Vec<DmTarget>> {
    let map: BTreeMap<String, Vec<Kept>> = map
        .into_iter()
        .map(|(dev, targets)| {
            let copies = targets
                .iter()
                .map(|t| (t.start, t.len, t.kind.clone(), t.params.expose().to_vec()))
                .collect();
            (dev.to_string(), copies)
        })
        .collect();
    move |dev: DevNum| {
        let targets = map.get(&dev.to_string()).ok_or_else(|| io::Error::other("no table"))?;
        Ok(targets
            .iter()
            .map(|(start, len, kind, params)| DmTarget {
                start: *start,
                len: *len,
                kind: kind.clone(),
                params: Secret::new(params.clone()),
            })
            .collect())
    }
}

fn params(layer: &Layer) -> String {
    String::from_utf8(layer.crypt.params.expose().to_vec()).expect("text")
}

#[test]
fn one_layer_on_a_partition_is_the_range_after_its_offset() {
    let (_dir, sys) = machine();
    let table = format!("aes-xts-plain64 {KEY} 0 253:2 32 1 allow_discards");
    let stack =
        read(&sys, tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])])), dev("254:0"))
            .expect("a stack");
    assert_eq!(stack.disk, dev("253:0"));
    assert_eq!(stack.range, Disk { capacity: 100_000, partition: 2, start: 22_080, len: 59_968 });
    assert_eq!(stack.layers.len(), 1);
    assert_eq!(stack.layers[0].name, "hidden-outer");
    assert_eq!(stack.layers[0].cipher, "aes-xts-plain64");
    assert_eq!(params(&stack.layers[0]), format!("aes-xts-plain64 {KEY} 0 0"));
    assert_eq!((stack.layers[0].crypt.start, stack.layers[0].crypt.len), (0, 59_968));
}

#[test]
fn layers_come_bottom_first_and_an_upper_one_keeps_its_offset() {
    let (_dir, sys) = machine();
    let outer =
        format!("serpent-xts-plain64 {KEY} 256 253:2 32 2 sector_size:4096 iv_large_sectors");
    let inner = format!(
        "aes-xts-plain64 {KEY} 256 254:0 0 3 same_cpu_crypt iv_large_sectors sector_size:4096"
    );
    let map = BTreeMap::from([
        ("254:0", vec![crypt(59_968, &outer)]),
        ("254:1", vec![crypt(59_968, &inner)]),
    ]);
    let stack = read(&sys, tables(map), dev("254:1")).expect("a stack");
    let names: Vec<&str> = stack.layers.iter().map(|layer| layer.name.as_str()).collect();
    assert_eq!(names, ["hidden-outer", "hidden-inner"]);
    assert_eq!(
        params(&stack.layers[0]),
        format!("serpent-xts-plain64 {KEY} 256 0 2 sector_size:4096 iv_large_sectors")
    );
    assert_eq!(
        params(&stack.layers[1]),
        format!("aes-xts-plain64 {KEY} 256 0 2 sector_size:4096 iv_large_sectors")
    );
    for layer in &stack.layers {
        assert!(nails_fence::conf::OPTIONS.contains("sector_size:4096"), "{}", layer.name);
    }
}

#[test]
fn a_whole_disk_without_partitions_is_its_own_range() {
    let node = |path, dev, size, hardware, partition, dm| Node {
        path,
        dev,
        size,
        hardware,
        partition,
        dm,
    };
    let (_dir, sys) = sysfs(&[
        node("pci1/nvme0n1", "259:0", 50_000, true, None, None),
        node("virtual/dm-0", "254:0", 49_968, false, None, Some("data")),
    ]);
    let table = format!("aes-xts-plain64 {KEY} 0 259:0 32");
    let stack =
        read(&sys, tables(BTreeMap::from([("254:0", vec![crypt(49_968, &table)])])), dev("254:0"))
            .expect("a stack");
    assert_eq!(stack.range, Disk { capacity: 50_000, partition: 0, start: 32, len: 49_968 });
}

#[test]
fn a_whole_disk_with_partitions_refuses() {
    let (_dir, sys) = machine();
    let table = format!("aes-xts-plain64 {KEY} 0 253:0 32");
    let refused =
        read(&sys, tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])])), dev("254:0"));
    assert_eq!(refused.err().map(|r| r.id), Some("stack-disk"));
}

#[test]
fn a_range_past_its_partition_refuses() {
    let (_dir, sys) = machine();
    let table = format!("aes-xts-plain64 {KEY} 0 253:2 64");
    let refused =
        read(&sys, tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])])), dev("254:0"));
    assert_eq!(refused.err().map(|r| r.id), Some("stack-disk"));
}

#[test]
fn anything_but_crypt_over_physical_storage_refuses() {
    let (_dir, sys) = machine();
    let on = |below: &str| format!("aes-xts-plain64 {KEY} 0 {below} 32");
    let linear = DmTarget {
        start: 0,
        len: 59_968,
        kind: "linear".into(),
        params: Secret::new(b"253:2 0".to_vec()),
    };
    let cases: Vec<(Vec<DmTarget>, &str)> = vec![
        (vec![linear], "stack-not-crypt"),
        (vec![crypt(59_968, &on("7:0"))], "stack-disk"),
        (vec![crypt(59_000, &on("253:2"))], "stack-not-crypt"),
        (vec![crypt(29_984, &on("253:2")), crypt(29_984, &on("253:2"))], "stack-not-crypt"),
        (vec![], "stack-not-crypt"),
    ];
    for (targets, id) in cases {
        let refused = read(&sys, tables(BTreeMap::from([("254:0", targets)])), dev("254:0"));
        assert_eq!(refused.err().map(|r| r.id), Some(id));
    }
    let refused = read(&sys, tables(BTreeMap::new()), dev("253:2"));
    assert_eq!(refused.err().map(|r| r.id), Some("stack-not-crypt"), "no crypt layer at all");
}

#[test]
fn a_volume_on_software_raid_refuses() {
    let node =
        |path, dev, size, partition, dm| Node { path, dev, size, hardware: false, partition, dm };
    let (_dir, sys) = sysfs(&[
        node("virtual/block/md0", "9:0", 100_000, None, None),
        node("virtual/block/md0/md0p1", "259:9", 60_000, Some((1, 2_048)), None),
        node("virtual/block/dm-0", "254:0", 59_968, None, Some("data")),
    ]);
    for below in ["9:0", "259:9"] {
        let map = || {
            let table = format!("aes-xts-plain64 {KEY} 0 {below} 32");
            tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])]))
        };
        let ahead = on_a_disk(&sys, map(), dev("254:0")).expect_err("refused ahead");
        assert_eq!(ahead.id, "stack-disk", "{below}");
        let refused = read(&sys, map(), dev("254:0")).err().expect("refused");
        assert_eq!(refused.id, "stack-disk", "{below}");
    }
    // An array over crypt layers, as the volume itself: no crypt layer on top.
    let refused = read(&sys, tables(BTreeMap::new()), dev("9:0")).err().expect("refused");
    assert_eq!(refused.id, "stack-not-crypt");
}

#[test]
fn another_device_mapper_target_above_or_below_the_crypt_layer_refuses() {
    let (_dir, sys) = machine();
    let integrity = "253:2 0 28 J 6 internal_hash:crc32c journal_sectors:512 \
                     interleave_sectors:32768 buffer_sectors:128 block_size:512";
    let cases = [
        ("multipath", "0 0 1 1 service-time 0 1 2 253:2 1 1"),
        ("integrity", integrity),
        ("linear", "253:2 0"),
    ];
    for (kind, params) in cases {
        let target = || DmTarget {
            start: 0,
            len: 59_968,
            kind: kind.into(),
            params: Secret::new(params.as_bytes().to_vec()),
        };
        // Below, as LUKS2 with its integrity option lies on dm-integrity.
        let upper = format!(
            "capi:authenc(hmac(sha256),xts(aes))-random {KEY} 0 254:0 0 1 integrity:48:aead"
        );
        let below =
            BTreeMap::from([("254:0", vec![target()]), ("254:1", vec![crypt(59_968, &upper)])]);
        let refused = read(&sys, tables(below), dev("254:1")).err().expect("refused");
        assert_eq!(refused.id, "stack-not-crypt", "{kind} below");
        let above = BTreeMap::from([("254:1", vec![target()])]);
        let refused = read(&sys, tables(above), dev("254:1")).err().expect("refused");
        assert_eq!(refused.id, "stack-not-crypt", "{kind} above");
    }
}

#[test]
fn a_keyring_key_refuses_with_the_command_that_fixes_it() {
    let (_dir, sys) = machine();
    let table =
        "aes-xts-plain64 :64:logon:cryptsetup:3f2504e0-4f89-11d3-9a0c-0305e82c3301-d0 0 253:2 32";
    let refused =
        read(&sys, tables(BTreeMap::from([("254:0", vec![crypt(59_968, table)])])), dev("254:0"))
            .err()
            .expect("refused");
    assert_eq!(refused.id, "crypt-keyring");
    assert!(refused.text.contains("cryptsetup refresh --disable-keyring"));
    assert!(!refused.text.contains("3f2504e0"), "no table text in a refusal");
}

#[test]
fn a_feature_this_version_does_not_map_refuses_without_naming_the_table() {
    let (_dir, sys) = machine();
    for table in [
        format!("aes-xts-plain64 {KEY} 0 253:2 32 1 integrity:28:aead"),
        format!("aes-xts-plain64 {KEY} 0 253:2 32 2 iv_large_sectors"),
        format!("aes-xts-plain64 {KEY} 0 253:2 32 1"),
        format!("aes-xts-plain64 {KEY} 0 253:2"),
        format!("aes-xts-plain64 {}X 0 253:2 32", &KEY[1..]),
        format!("aes-xts-plain64 {} 0 253:2 32", KEY.to_uppercase()),
        format!("aes-xts-plain64 {KEY} 01 253:2 32"),
        format!("aes-xts-plain64 {KEY} 0 253:2 32 1 sector_size:8192"),
    ] {
        let refused = read(
            &sys,
            tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])])),
            dev("254:0"),
        )
        .err()
        .expect("refused");
        assert_eq!(refused.id, "crypt-feature", "{table}");
        assert!(!refused.text.contains(&KEY[..8]), "{}", refused.text);
    }
}

#[test]
fn the_default_sector_size_and_the_performance_words_are_dropped() {
    let (_dir, sys) = machine();
    let table = format!(
        "aes-xts-plain64 {KEY} 0 253:2 32 6 allow_discards same_cpu_crypt high_priority \
         submit_from_crypt_cpus no_read_workqueue sector_size:512"
    );
    let stack =
        read(&sys, tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])])), dev("254:0"))
            .expect("a stack");
    assert_eq!(params(&stack.layers[0]), format!("aes-xts-plain64 {KEY} 0 0"));
}

#[test]
fn a_device_mapper_name_that_does_not_read_refuses() {
    let (dir, sys) = machine();
    // A directory where dm-0's name should be: there, but unreadable.
    let name = dir.path().join("devices/virtual/dm-0/dm/name");
    std::fs::remove_file(&name).expect("unlink");
    std::fs::create_dir(&name).expect("mkdir");
    let table = format!("aes-xts-plain64 {KEY} 0 253:2 32");
    let tables = tables(BTreeMap::from([("254:0", vec![crypt(59_968, &table)])]));
    let refused = read(&sys, tables, dev("254:0")).err().expect("refused");
    assert_eq!(refused.id, "stack-unreadable");
}

/// A keyring key, as a LUKS2 mapping's table names it.
const KEYRING: &str = ":64:logon:cryptsetup:3f2504e0-4f89-11d3-9a0c-0305e82c3301-d0";

#[test]
fn keyring_layers_names_only_the_layers_whose_key_is_in_the_keyring() {
    let (_dir, sys) = machine();
    let outer = format!("serpent-xts-plain64 {KEYRING} 0 253:2 32");
    let inner = format!("aes-xts-plain64 {KEY} 0 254:0 0");
    let map = BTreeMap::from([
        ("254:0", vec![crypt(59_968, &outer)]),
        ("254:1", vec![crypt(59_968, &inner)]),
    ]);
    let names = keyring_layers(&sys, tables(map), dev("254:1")).expect("read");
    assert_eq!(names, ["hidden-outer"]);
}

#[test]
fn keyring_layers_is_empty_when_every_key_is_in_its_table() {
    let (_dir, sys) = machine();
    let table = format!("aes-xts-plain64 {KEY} 0 253:2 32");
    let map = BTreeMap::from([("254:0", vec![crypt(59_968, &table)])]);
    assert!(keyring_layers(&sys, tables(map), dev("254:0")).expect("read").is_empty());
}

#[test]
fn keyring_layers_refuses_a_stack_that_is_not_crypt() {
    let (_dir, sys) = machine();
    let linear = DmTarget {
        start: 0,
        len: 59_968,
        kind: "linear".into(),
        params: Secret::new(b"253:2 32".to_vec()),
    };
    let map = BTreeMap::from([("254:0", vec![linear])]);
    let refused = keyring_layers(&sys, tables(map), dev("254:0")).expect_err("refused");
    assert_eq!(refused.id, "stack-not-crypt");
}

#[test]
fn keyring_layers_refuses_an_unreadable_table() {
    let (_dir, sys) = machine();
    let refused = keyring_layers(&sys, tables(BTreeMap::new()), dev("254:0")).expect_err("no");
    assert_eq!(refused.id, "stack-unreadable");
}

#[test]
fn refresh_runs_each_named_layer_in_order() {
    let mut ran = Vec::new();
    let names = ["a".to_string(), "b".to_string()];
    refresh(&names, |name| {
        ran.push(name.to_string());
        Ok(true)
    })
    .expect("refreshed");
    assert_eq!(ran, ["a", "b"]);
}

#[test]
fn refresh_refuses_at_the_first_failure_or_error_and_stops() {
    for answer in [Ok(false), Err(io::Error::other("no terminal"))] {
        let mut ran = 0;
        let names = ["a".to_string(), "b".to_string()];
        let mut answer = Some(answer);
        let refused = refresh(&names, |_| {
            ran += 1;
            answer.take().expect("asked once")
        })
        .expect_err("refused");
        assert_eq!(refused.id, "crypt-keyring");
        assert!(refused.text.contains("refresh --disable-keyring a`"), "{}", refused.text);
        assert!(refused.text.contains("crypt layer a is"), "{}", refused.text);
        assert!(refused.text.contains("on a terminal only"), "{}", refused.text);
        assert_eq!(ran, 1);
    }
}

#[test]
fn refresh_of_no_layer_runs_nothing() {
    refresh(&[], |_| panic!("ran")).expect("nothing to do");
}

#[test]
fn a_veracrypt_hidden_volume_cascade_maps_only_the_hidden_area() {
    // As `cryptsetup open --type tcrypt` maps a hidden volume with a
    // two-cipher cascade (Serpent below AES): the bottom layer starts past
    // the outer volume's data, and every layer keeps the IV offset of that
    // start.
    let (_dir, sys) = machine();
    resize(&sys, 19_968);
    let bottom = format!("serpent-xts-plain64 {KEY} 40000 253:2 40000");
    let top = format!("aes-xts-plain64 {KEY} 40000 254:0 0");
    let map = BTreeMap::from([
        ("254:0", vec![crypt(19_968, &bottom)]),
        ("254:1", vec![crypt(19_968, &top)]),
    ]);
    let stack = read(&sys, tables(map), dev("254:1")).expect("a stack");
    assert_eq!(stack.range, Disk { capacity: 100_000, partition: 2, start: 62_048, len: 19_968 });
    assert_eq!(params(&stack.layers[0]), format!("serpent-xts-plain64 {KEY} 40000 0"));
    assert_eq!(params(&stack.layers[1]), format!("aes-xts-plain64 {KEY} 40000 0"));
}

#[test]
fn a_hidden_volume_past_its_partition_refuses() {
    let (_dir, sys) = machine();
    resize(&sys, 19_968);
    let bottom = format!("aes-xts-plain64 {KEY} 0 253:2 40033");
    let map = BTreeMap::from([("254:0", vec![crypt(19_968, &bottom)])]);
    assert_eq!(read(&sys, tables(map), dev("254:0")).err().expect("refused").id, "stack-disk");
}

#[test]
fn only_crypt_layers_over_no_disk_are_refused_ahead() {
    let (_dir, sys) = machine();
    let on = |below: &str| vec![crypt(59_968, &format!("aes-xts-plain64 {KEY} 0 {below} 32"))];
    let ahead = |targets| {
        on_a_disk(&sys, tables(BTreeMap::from([("254:0", targets)])), dev("254:0"))
            .err()
            .map(|refusal| refusal.id)
    };
    assert_eq!(ahead(on("7:0")), Some("stack-disk"));
    // A key in the kernel's keyring hides nothing about the place.
    let held = "aes-xts-plain64 :64:logon:cryptsetup:x 0 7:0 32";
    assert_eq!(ahead(vec![crypt(59_968, held)]), Some("stack-disk"));
    assert_eq!(ahead(on("253:2")), None);
    // Left to the checks that say more.
    assert_eq!(ahead(vec![]), None);
    assert!(on_a_disk(&sys, tables(BTreeMap::new()), dev("7:0")).is_ok());
}

/// Give both device-mapper devices of [`machine`] `size` sectors.
fn resize(sys: &Sysfs, size: u64) {
    for dm in ["dm-0", "dm-1"] {
        let at = sys.root.join("devices/virtual").join(dm).join("size");
        std::fs::write(at, format!("{size}\n")).expect("write");
    }
}

#[test]
fn lrw_refuses_in_either_spelling_and_names_no_table() {
    for cipher in ["aes-lrw-benbi", "capi:lrw(aes)-benbi", "serpent-lrw-plain64"] {
        let (_dir, sys) = machine();
        let table = format!("{cipher} {KEY} 0 253:2 32");
        let map = BTreeMap::from([("254:0", vec![crypt(59_968, &table)])]);
        let refused = read(&sys, tables(map), dev("254:0")).err().expect("refused");
        assert_eq!(refused.id, "crypt-cipher", "{cipher}");
        assert!(!refused.text.contains(KEY));
    }
    // A name that only holds the letters is no LRW.
    let (_dir, sys) = machine();
    let table = format!("aes-xts-plain64 {KEY} 0 253:2 32");
    let map = BTreeMap::from([("254:0", vec![crypt(59_968, &table)])]);
    read(&sys, tables(map), dev("254:0")).expect("XTS maps");
}

#[test]
fn an_upper_layer_keeps_a_nonzero_offset() {
    // LUKS over LUKS: the upper layer's data starts 32,768 sectors into the
    // lower one.
    let (_dir, sys) = machine();
    let lower = format!("aes-xts-plain64 {KEY} 0 253:2 32");
    let upper = format!("aes-xts-plain64 {KEY} 0 254:0 32768");
    let map = BTreeMap::from([
        ("254:0", vec![crypt(59_968, &lower)]),
        ("254:1", vec![crypt(59_968, &upper)]),
    ]);
    let stack = read(&sys, tables(map), dev("254:1")).expect("a stack");
    assert_eq!(params(&stack.layers[0]), format!("aes-xts-plain64 {KEY} 0 0"));
    assert_eq!(params(&stack.layers[1]), format!("aes-xts-plain64 {KEY} 0 32768"));
}
