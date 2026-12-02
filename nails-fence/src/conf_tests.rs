// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use proptest::prelude::*;

/// The test key of the golden file: the bytes 00 to 3f.
fn key() -> String {
    (0u8..64).map(|b| format!("{b:02x}")).collect()
}

/// The configuration of `tests/fixtures/nails.conf`.
pub(crate) fn fixture() -> Conf {
    let params = format!("aes-xts-plain64 {} 0 32768 1 sector_size:4096", key());
    let strings = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
    Conf {
        session: [0x5a; 16],
        disk: Disk { capacity: 4194304, partition: 2, start: 1050624, len: 2097152 },
        first: (0..MATCH).map(|i| (i % 251) as u8).collect(),
        crypt: vec![Crypt { start: 0, len: 2064384, params: Secret::new(params.into_bytes()) }],
        init: "/nix/var/nix/profiles/system/init".to_string(),
        hook: "/etc/systemd/system-shutdown/nails-poweroff".to_string(),
        modules: strings(&[
            "/lib/modules/virtio_blk.ko",
            "/lib/modules/dm-mod.ko",
            "/lib/modules/dm-crypt.ko",
            "/lib/modules/ext4.ko",
        ]),
        providers: strings(&["/lib/modules/nvme-auth.ko", "/lib/modules/nvme-core.ko"]),
        noproviders: strings(&["mtd", "rpmb"]),
    }
}

fn golden() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/nails.conf");
    std::fs::read(path).unwrap()
}

/// Every field of a configuration, comparable.
type View = (
    [u8; 16],
    Disk,
    Vec<u8>,
    Vec<(u64, u64, Vec<u8>)>,
    (String, String),
    Vec<String>,
    Vec<String>,
    Vec<String>,
);

fn view(conf: &Conf) -> View {
    let crypt = conf.crypt.iter();
    (
        conf.session,
        conf.disk,
        conf.first.clone(),
        crypt.map(|c| (c.start, c.len, c.params.expose().to_vec())).collect(),
        (conf.init.clone(), conf.hook.clone()),
        conf.modules.clone(),
        conf.providers.clone(),
        conf.noproviders.clone(),
    )
}

fn with(edit: impl Fn(&str) -> String) -> Vec<u8> {
    let text = String::from_utf8(golden()).unwrap();
    edit(&text).into_bytes()
}

/// `text` with its end line set to the length of what precedes it.
fn ended(text: &str) -> String {
    let head = &text[..text.rfind("end ").unwrap()];
    format!("{head}end {}\n", head.len())
}

#[test]
fn the_fixture_writes_the_golden_file() {
    assert_eq!(write(&fixture()).unwrap().expose(), &golden()[..]);
}

#[test]
fn the_golden_file_reads_as_the_fixture_and_writes_back_the_same_bytes() {
    let conf = parse(&golden()).unwrap();
    assert_eq!(view(&conf), view(&fixture()));
    assert_eq!(write(&conf).unwrap().expose(), &golden()[..]);
}

#[test]
fn every_strict_prefix_is_refused() {
    let golden = golden();
    for len in 0..golden.len() {
        assert!(parse(&golden[..len]).is_err(), "{len}");
    }
}

#[test]
fn a_changed_version_end_or_length_is_refused() {
    for bad in [
        with(|t| t.replacen("nails.conf 1", "nails.conf 2", 1)),
        with(|t| ended(&t.replacen("nails.conf 1", "nails.conf 01", 1))),
        with(|t| t.replace("end 8793\n", "end 8792\n")),
        with(|t| t.replace("end 8793\n", "end 08793\n")),
        with(|t| t.replace("end 8793\n", "end 8793")),
        with(|t| t.replace("end 8793\n", "end 8793\n\n")),
        with(|t| t.replace("end 8793\n", "end 8793\r\n")),
        with(|t| format!("{t}module /x\n")),
        with(|t| t.replace("end 8793\n", "")),
        with(|t| ended(&t.replacen("fs ext4\n", "end 1\nfs ext4\n", 1))),
        with(|t| ended(&t.replacen("fs ext4\n", "", 1))),
        with(|t| ended(&t.replacen("fs ext4", "fs btrfs", 1))),
    ] {
        assert!(parse(&bad).is_err(), "{}", String::from_utf8_lossy(&bad));
    }
}

#[test]
fn an_unknown_repeated_or_misplaced_key_is_refused() {
    let session = format!("session {}\n", "5a".repeat(16));
    for bad in [
        with(|t| ended(&t.replacen("fs ext4\n", "fs ext4\ncolour red\n", 1))),
        with(|t| ended(&t.replacen(&session, &format!("{session}{session}"), 1))),
        with(|t| ended(&t.replacen("fs ext4\n", "fs ext4\nfs ext4\n", 1))),
        with(|t| ended(&t.replacen("noprovider mtd\n", "noprovider mtd\nmodule /a.ko\n", 1))),
        with(|t| {
            ended(&t.replacen("provider /lib/modules/nvme-auth.ko\n", "", 1).replace(
                "noprovider rpmb\n",
                "noprovider rpmb\nprovider /lib/modules/nvme-auth.ko\n",
            ))
        }),
        with(|t| ended(&t.replacen("init /nix", "init nix", 1))),
        with(|t| ended(&t.replacen("hook /etc", "hook etc", 1))),
        with(|t| ended(&t.replacen("hook /etc/systemd/system-shutdown/nails-poweroff\n", "", 1))),
        with(|t| {
            let hook = "hook /etc/systemd/system-shutdown/nails-poweroff\n";
            ended(&t.replacen(hook, "", 1).replacen("fs ext4\n", &format!("fs ext4\n{hook}"), 1))
        }),
        with(|t| ended(&t.replacen("module /lib/modules/ext4.ko", "module /lib/ext 4.ko", 1))),
        with(|t| ended(&t.replacen("noprovider mtd", "noprovider vfio-dev", 1))),
        with(|t| ended(&t.replacen("disk 4194304 2 ", "disk 4194304 02 ", 1))),
        with(|t| ended(&t.replacen("disk 4194304 2 ", "disk 4194304 +2 ", 1))),
        with(|t| ended(&t.replacen("disk 4194304 2 ", "disk 4194304 4294967296 ", 1))),
        with(|t| ended(&t.replacen("disk 4194304 2 1050624 2097152", "disk 1 2 3", 1))),
        with(|t| ended(&t.replacen("disk 4194304 2 ", "disk  4194304 2 ", 1))),
        with(|t| ended(&t.replacen("session 5a", "session 5A", 1))),
        with(|t| ended(&t.replacen("session 5a", "session 5", 1))),
        with(|t| ended(&t.replacen("match 00", "match 0g", 1))),
        with(|t| ended(&t.replacen("match 00", "match 0", 1))),
    ] {
        assert!(parse(&bad).is_err(), "{}", String::from_utf8_lossy(&bad));
    }
}

#[test]
fn a_crypt_list_that_is_empty_or_asks_for_a_refused_feature_is_refused() {
    let line = format!("crypt 0 2064384 aes-xts-plain64 {} 0 32768 1 sector_size:4096", key());
    for bad in [
        with(|t| ended(&t.replacen(&format!("{line}\n"), "", 1))),
        with(|t| ended(&t.replacen("1 sector_size:4096", "2 sector_size:4096 allow_discards", 1))),
        with(|t| ended(&t.replacen("1 sector_size:4096", "1 integrity:28:aead", 1))),
        with(|t| ended(&t.replacen("1 sector_size:4096", "1  sector_size:4096", 1))),
        with(|t| ended(&t.replacen("crypt 0 2064384 ", "crypt 0 ", 1))),
    ] {
        let err = parse(&bad).err().expect("refused").to_string();
        assert!(!err.contains(&key()[..16]), "the error names the key: {err}");
    }
    // Two layers, bottom first.
    let two = with(|t| ended(&t.replacen(&line, &format!("{line}\ncrypt 8 16 x"), 1)));
    let crypt = parse(&two).unwrap().crypt;
    assert_eq!((crypt[1].start, crypt[1].len, crypt[1].params.expose()), (8, 16, &b"x"[..]));
}

#[test]
fn a_line_that_ends_at_the_limit_is_written_and_one_byte_more_is_not() {
    // "key ab c\n" is nine bytes.
    let mut out = Vec::with_capacity(LIMIT);
    out.resize(LIMIT - 9, b'x');
    line(&mut out, "key", &[b"ab", b"c"]).unwrap();
    assert_eq!(out.len(), LIMIT);
    assert_eq!(&out[LIMIT - 9..], b"key ab c\n");
    let mut out = Vec::with_capacity(LIMIT);
    out.resize(LIMIT - 8, b'x');
    assert!(line(&mut out, "key", &[b"ab", b"c"]).is_err());
    assert_eq!(out.len(), LIMIT - 8, "nothing of a refused line is written");
}

#[test]
fn a_configuration_over_its_size_is_not_written() {
    let mut conf = fixture();
    conf.modules = vec![format!("/{}", "m".repeat(4096)); 300];
    assert!(write(&conf).is_err());
}

/// A configuration from its fields.
fn from_view(view: View) -> Conf {
    let (session, disk, first, crypt, (init, hook), modules, providers, noproviders) = view;
    let crypt = crypt.into_iter().map(|(start, len, params)| Crypt {
        start,
        len,
        params: Secret::new(params),
    });
    let crypt = crypt.collect();
    Conf { session, disk, first, crypt, init, hook, modules, providers, noproviders }
}

/// The fields of a configuration `write` writes and `parse` reads.
fn conf() -> impl Strategy<Value = View> {
    let path = "/[a-z0-9_./-]{0,20}";
    let paths = || proptest::collection::vec(path, 0..4);
    let names = proptest::sample::subsequence(PROVIDERS.map(|(name, _)| name).to_vec(), 0..4);
    let params = "[a-z0-9:_-]{1,8}( [a-z0-9:_-]{1,8}){0,4}".prop_map(String::into_bytes);
    let crypt = proptest::collection::vec((any::<u64>(), any::<u64>(), params), 1..4);
    let disk = any::<(u64, u32, u64, u64)>().prop_map(|(capacity, partition, start, len)| Disk {
        capacity,
        partition,
        start,
        len,
    });
    let first = proptest::collection::vec(any::<u8>(), MATCH);
    let head = (any::<[u8; 16]>(), disk, first, crypt);
    (head, (path, path), paths(), paths(), names).prop_map(
        |((session, disk, first, crypt), init, modules, providers, names)| {
            let noproviders = names.into_iter().map(str::to_string).collect();
            (session, disk, first, crypt, init, modules, providers, noproviders)
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// A written configuration reads back as itself, and writes back the
    /// same bytes.
    #[test]
    fn configurations_round_trip_both_ways(fields in conf()) {
        let conf = from_view(fields);
        let bytes = write(&conf).unwrap();
        let read = parse(bytes.expose()).unwrap();
        prop_assert_eq!(view(&read), view(&conf));
        let again = write(&read).unwrap();
        prop_assert_eq!(again.expose(), bytes.expose());
    }

    /// Reading never panics, and what it accepts writes back as it was.
    #[test]
    fn any_bytes_read_back_as_they_were_or_are_refused(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(conf) = parse(&bytes) {
            let again = write(&conf).unwrap();
            prop_assert_eq!(again.expose(), &bytes[..]);
        }
    }
}
