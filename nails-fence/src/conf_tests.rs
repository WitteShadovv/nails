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
        rtc: 1_767_225_600,
        disk: Disk { capacity: 4194304, partition: 2, start: 1050624, len: 2097152 },
        first: (0..MATCH).map(|i| (i % 251) as u8).collect(),
        crypt: vec![Crypt { start: 0, len: 2064384, params: Secret::new(params.into_bytes()) }],
        init: "/nix/var/nix/profiles/system/init".to_string(),
        hook: "/etc/systemd/system-shutdown/nails-poweroff".to_string(),
        rtc_modules: strings(&["/lib/modules/rtc-cmos.ko"]),
        modules: strings(&[
            "/lib/modules/virtio_blk.ko",
            "/lib/modules/dm-mod.ko",
            "/lib/modules/dm-crypt.ko",
            "/lib/modules/ext4.ko",
        ]),
        providers: strings(&["/lib/modules/nvme-auth.ko", "/lib/modules/nvme-core.ko"]),
        noproviders: strings(&["mtd", "rpmb"]),
        nobind: Vec::new(),
    }
}

fn golden() -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/nails.conf");
    std::fs::read(path).unwrap()
}

/// Every field of a configuration, comparable.
type View = (
    ([u8; 16], u64),
    Disk,
    Vec<u8>,
    Vec<(u64, u64, Vec<u8>)>,
    (String, String),
    (Vec<String>, Vec<String>),
    Vec<String>,
    Vec<String>,
);

fn view(conf: &Conf) -> View {
    let crypt = conf.crypt.iter();
    (
        (conf.session, conf.rtc),
        conf.disk,
        conf.first.clone(),
        crypt.map(|c| (c.start, c.len, c.params.expose().to_vec())).collect(),
        (conf.init.clone(), conf.hook.clone()),
        (conf.rtc_modules.clone(), conf.modules.clone()),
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
        with(|t| t.replacen("nails.conf 2", "nails.conf 3", 1)),
        with(|t| ended(&t.replacen("nails.conf 2", "nails.conf 1", 1))),
        with(|t| ended(&t.replacen("nails.conf 2", "nails.conf 02", 1))),
        with(|t| t.replace("end 8843\n", "end 8842\n")),
        with(|t| t.replace("end 8843\n", "end 08843\n")),
        with(|t| t.replace("end 8843\n", "end 8843")),
        with(|t| t.replace("end 8843\n", "end 8843\n\n")),
        with(|t| t.replace("end 8843\n", "end 8843\r\n")),
        with(|t| format!("{t}module /x\n")),
        with(|t| t.replace("end 8843\n", "")),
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
fn a_clock_line_out_of_place_or_spelled_otherwise_is_refused() {
    let rtc = "rtc 1767225600\n";
    let module = "rtcmodule /lib/modules/rtc-cmos.ko\n";
    for bad in [
        with(|t| ended(&t.replacen(rtc, "", 1))),
        with(|t| ended(&t.replacen(rtc, "rtc 01767225600\n", 1))),
        with(|t| ended(&t.replacen(rtc, "rtc -1\n", 1))),
        with(|t| ended(&t.replacen(rtc, "rtc 18446744073709551616\n", 1))),
        with(|t| ended(&t.replacen(rtc, "rtc 2026-01-01\n", 1))),
        with(|t| ended(&t.replacen(rtc, "rtc  1767225600\n", 1))),
        with(|t| ended(&t.replacen(rtc, &format!("{rtc}{rtc}"), 1))),
        with(|t| {
            ended(&t.replacen(rtc, "", 1).replacen("fs ext4\n", &format!("{rtc}fs ext4\n"), 1))
        }),
        with(|t| ended(&t.replacen(module, "rtcmodule lib/rtc-cmos.ko\n", 1))),
        with(|t| {
            let moved = t.replacen(module, "", 1);
            ended(&moved.replacen(
                "provider /lib/modules/nvme-auth.ko\n",
                &format!("{module}provider /lib/modules/nvme-auth.ko\n"),
                1,
            ))
        }),
        with(|t| {
            let moved = t.replacen(module, "", 1);
            ended(&moved.replacen("hook ", &format!("{module}hook "), 1))
        }),
    ] {
        assert!(parse(&bad).is_err(), "{}", String::from_utf8_lossy(&bad));
    }
    // No clock module: a kernel with the driver built in.
    let builtin = parse(&with(|t| ended(&t.replacen(module, "", 1)))).unwrap();
    assert!(builtin.rtc_modules.is_empty());
    assert_eq!(builtin.rtc, 1_767_225_600);
    // Two, in their order, and the largest reading.
    let two = with(|t| {
        let t = t.replacen(rtc, &format!("rtc {}\n", u64::MAX), 1);
        ended(&t.replacen(module, &format!("{module}rtcmodule /lib/modules/b.ko\n"), 1))
    });
    let two = parse(&two).unwrap();
    assert_eq!(two.rtc_modules, ["/lib/modules/rtc-cmos.ko", "/lib/modules/b.ko"]);
    assert_eq!(two.rtc, u64::MAX);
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
    let top = "serpent-xts-plain64 00 0 0";
    let two = with(|t| ended(&t.replacen(&line, &format!("{line}\ncrypt 8 16 {top}"), 1)));
    let crypt = parse(&two).unwrap().crypt;
    assert_eq!((crypt[1].start, crypt[1].len, crypt[1].params.expose()), (8, 16, top.as_bytes()));
}

/// The cases of `tests/fixtures/crypt-params.txt`, which the kexec
/// harness's writer reads too: whether each is taken, and its parameters.
fn shared_cases() -> Vec<(bool, Vec<u8>)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/crypt-params.txt");
    let text = std::fs::read_to_string(path).unwrap();
    let mut cases = Vec::new();
    for line in text.lines().filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let (verdict, spelled) = line.split_once(' ').unwrap();
        let mut params = Vec::new();
        let mut rest = spelled;
        while let Some(at) = rest.find('{') {
            params.extend_from_slice(&rest.as_bytes()[..at]);
            params.push(u8::from_str_radix(&rest[at + 1..at + 3], 16).unwrap());
            assert_eq!(&rest[at + 3..at + 4], "}", "{line}");
            rest = &rest[at + 4..];
        }
        params.extend_from_slice(rest.as_bytes());
        assert!(matches!(verdict, "take" | "refuse"), "{line}");
        cases.push((verdict == "take", params));
    }
    cases
}

/// The golden file with its crypt line's parameters replaced by `params`.
fn with_params(params: &[u8]) -> Vec<u8> {
    let golden = String::from_utf8(golden()).unwrap();
    let old = format!("aes-xts-plain64 {} 0 32768 1 sector_size:4096\n", key());
    let at = golden.find(&old).unwrap();
    let mut text = golden.as_bytes()[..at].to_vec();
    text.extend_from_slice(params);
    text.extend_from_slice(&golden.as_bytes()[at + old.len() - 1..]);
    let end = text.windows(4).rposition(|w| w == b"end ").unwrap();
    text.truncate(end);
    text.extend_from_slice(format!("end {end}\n").as_bytes());
    text
}

#[test]
fn every_shared_crypt_case_reads_as_the_table_says() {
    let cases = shared_cases();
    assert!(cases.iter().filter(|(take, _)| *take).count() >= 5);
    assert!(cases.iter().filter(|(take, _)| !*take).count() >= 30);
    for (take, params) in cases {
        let shown = String::from_utf8_lossy(&params).escape_debug().to_string();
        let conf = parse(&with_params(&params));
        assert_eq!(conf.is_ok(), take, "{shown}");
        if let Ok(conf) = conf {
            assert_eq!(conf.crypt[0].params.expose(), &params[..], "{shown}");
            assert_eq!(kernel_words(&params), our_words(&params), "{shown}");
        }
    }
}

#[test]
fn the_kernel_s_spellings_of_a_refused_word_are_refused() {
    // dm-crypt matches its optional words with strcasecmp, splits its
    // parameters at any white space and reads a backslash as an escape.
    let head = "aes-xts-plain64 00 0 32768";
    for rest in [
        "1 ALLOW_DISCARDS",
        "1 allow_Discards",
        "1\tallow_discards",
        "1\x0ballow_discards",
        "1\x0callow_discards",
        "1\rallow_discards",
        "1\nallow_discards",
        "1 allow\\_discards",
        "1 \\allow_discards",
        "1 integrity:28:aead",
        "1 integrity_key_size:32",
    ] {
        let value = format!("0 8 {head} {rest}");
        assert!(kernel_reads_a_refused_word(format!("{head} {rest}").as_bytes()), "{rest:?}");
        assert!(crypt(&value).is_err(), "{rest:?}");
    }
}

#[test]
fn every_optional_word_is_lower_case_and_none_is_refused() {
    let words: Vec<&str> = OPTIONS.split(' ').collect();
    assert_eq!(words.len(), 9);
    for word in words {
        assert_eq!(word, word.to_ascii_lowercase());
        assert!(!word.eq_ignore_ascii_case("allow_discards"));
        assert!(!word.to_ascii_lowercase().starts_with("integrity"));
        assert!(crypt(&format!("0 8 aes-xts-plain64 00 0 32768 1 {word}")).is_ok(), "{word}");
    }
}

/// The words of crypt parameters as the kernel reads them (`dm_split_args`
/// of `drivers/md/dm-table.c`): split at any white space by the kernel's
/// `isspace`, which counts 0xa0 too, a backslash taking the byte after it
/// whatever it is, the string ending at its first zero byte.
fn kernel_words(params: &[u8]) -> Vec<Vec<u8>> {
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0xa0);
    let (mut words, mut word) = (Vec::new(), None::<Vec<u8>>);
    let mut bytes = params.iter().copied().take_while(|b| *b != 0).peekable();
    while let Some(b) = bytes.next() {
        if b == b'\\' && bytes.peek().is_some() {
            word.get_or_insert_default().extend(bytes.next());
        } else if space(b) {
            words.extend(word.take());
        } else {
            word.get_or_insert_default().push(b);
        }
    }
    words.extend(word);
    words
}

/// The words of crypt parameters as the parser splits them.
fn our_words(params: &[u8]) -> Vec<Vec<u8>> {
    params.split(|b| *b == b' ').map(<[u8]>::to_vec).collect()
}

/// Whether the kernel, reading `params` as a crypt target's parameters with
/// the device put after the third word, would see an optional word that
/// asks for a trim (`allow_discards`, matched in any case) or an integrity
/// layout (`integrity:` and `integrity_key_size:`, read by `sscanf`).
fn kernel_reads_a_refused_word(params: &[u8]) -> bool {
    kernel_words(params)
        .iter()
        .skip(5)
        .any(|word| word.eq_ignore_ascii_case(b"allow_discards") || word.starts_with(b"integrity"))
}

/// Crypt parameters as the kernel writes them in a table: a cipher, a key,
/// the IV offset and the offset, then none or the count and the optional
/// words, in [`OPTIONS`]' order, with one sector size at most.
fn canonical() -> impl Strategy<Value = String> {
    let options = proptest::sample::subsequence(OPTIONS.split(' ').collect::<Vec<_>>(), 0..=9);
    ("[a-z0-9():-]{1,16}", "[0-9a-f]{2,16}", any::<u32>(), any::<u64>(), options).prop_map(
        |(cipher, key, iv, offset, mut options)| {
            let mut sized = false;
            options
                .retain(|o| !o.starts_with("sector_size:") || !std::mem::replace(&mut sized, true));
            let head = format!("{cipher} {key} {iv} {offset}");
            match options.len() {
                0 => head,
                n => format!("{head} {n} {}", options.join(" ")),
            }
        },
    )
}

/// One change to a line of [`canonical`] parameters that the kernel could
/// read differently, or that names a word not in [`OPTIONS`].
#[derive(Debug, Clone)]
enum Respelling {
    /// One letter of an optional word in upper case.
    Case(usize),
    /// One separator replaced by another white-space byte.
    Space(usize, char),
    /// A backslash put in at a byte.
    Backslash(usize),
    /// A byte that is not printable ASCII put in at a byte.
    Byte(usize, char),
    /// A refused word added to the optional words, in any case.
    Refused(&'static str, bool),
    /// The optional words in another order, or one twice.
    Order(bool),
}

fn respelling() -> impl Strategy<Value = Respelling> {
    let spaces = proptest::sample::select(vec!['\t', '\n', '\x0b', '\x0c', '\r', '\u{a0}']);
    let refused =
        ["allow_discards", "integrity:28:aead", "integrity:32:none", "integrity_key_size:32"];
    let refused = proptest::sample::select(refused.to_vec());
    let bytes = prop_oneof![
        (0u32..0x20).prop_map(|b| char::from_u32(b).unwrap()),
        Just('\x7f'),
        Just('\u{a0}'),
        Just('é')
    ];
    prop_oneof![
        any::<usize>().prop_map(Respelling::Case),
        (any::<usize>(), spaces).prop_map(|(at, c)| Respelling::Space(at, c)),
        any::<usize>().prop_map(Respelling::Backslash),
        (any::<usize>(), bytes).prop_map(|(at, c)| Respelling::Byte(at, c)),
        (refused, any::<bool>()).prop_map(|(word, upper)| Respelling::Refused(word, upper)),
        any::<bool>().prop_map(Respelling::Order),
    ]
}

/// `params` changed by `change`, or `None` when the change does not apply
/// to it (no optional word to change, or only one to reorder).
fn respell(params: &str, change: &Respelling) -> Option<String> {
    let words: Vec<&str> = params.split(' ').collect();
    let options = words.get(5..).unwrap_or_default().to_vec();
    let rebuilt = |options: Vec<String>| {
        let head = words[..4].join(" ");
        format!("{head} {} {}", options.len(), options.join(" "))
    };
    match change {
        Respelling::Case(at) => {
            let letters: Vec<usize> = (0..options.len())
                .flat_map(|w| (0..options[w].len()).map(move |c| (w, c)))
                .filter(|(w, c)| options[*w].as_bytes()[*c].is_ascii_lowercase())
                .map(|(w, c)| w * 64 + c)
                .collect();
            let pick = *letters.get(at % letters.len().max(1))?;
            let mut options: Vec<String> = options.iter().map(|o| o.to_string()).collect();
            options[pick / 64][pick % 64..=pick % 64].make_ascii_uppercase();
            Some(rebuilt(options))
        }
        Respelling::Space(at, c) => {
            let spaces: Vec<usize> = params.match_indices(' ').map(|(i, _)| i).collect();
            let i = spaces[at % spaces.len()];
            Some(format!("{}{c}{}", &params[..i], &params[i + 1..]))
        }
        Respelling::Backslash(at) => {
            let i = at % (params.len() + 1);
            Some(format!("{}\\{}", &params[..i], &params[i..]))
        }
        Respelling::Byte(at, c) => {
            let i = at % (params.len() + 1);
            Some(format!("{}{c}{}", &params[..i], &params[i..]))
        }
        Respelling::Refused(word, upper) => {
            let word = if *upper { word.to_ascii_uppercase() } else { word.to_string() };
            let mut options: Vec<String> = options.iter().map(|o| o.to_string()).collect();
            options.push(word);
            Some(rebuilt(options))
        }
        Respelling::Order(twice) => {
            let mut options: Vec<String> = options.iter().map(|o| o.to_string()).collect();
            match (twice, options.len()) {
                (true, 1..) => options.push(options[0].clone()),
                (false, 2..) => options.reverse(),
                _ => return None,
            }
            Some(rebuilt(options))
        }
    }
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
    let ((session, rtc), disk, first, crypt, (init, hook), lists, providers, noproviders) = view;
    let (rtc_modules, modules) = lists;
    let crypt = crypt.into_iter().map(|(start, len, params)| Crypt {
        start,
        len,
        params: Secret::new(params),
    });
    let crypt = crypt.collect();
    Conf {
        session,
        rtc,
        disk,
        first,
        crypt,
        init,
        hook,
        rtc_modules,
        modules,
        providers,
        noproviders,
        nobind: Vec::new(),
    }
}

/// The fields of a configuration `write` writes and `parse` reads.
fn conf() -> impl Strategy<Value = View> {
    let path = "/[a-z0-9_./-]{0,20}";
    let paths = || proptest::collection::vec(path, 0..4);
    let names = proptest::sample::subsequence(PROVIDERS.map(|(name, _)| name).to_vec(), 0..4);
    let params = canonical().prop_map(String::into_bytes);
    let crypt = proptest::collection::vec((any::<u64>(), any::<u64>(), params), 1..4);
    let disk = any::<(u64, u32, u64, u64)>().prop_map(|(capacity, partition, start, len)| Disk {
        capacity,
        partition,
        start,
        len,
    });
    let first = proptest::collection::vec(any::<u8>(), MATCH);
    let head = ((any::<[u8; 16]>(), any::<u64>()), disk, first, crypt);
    (head, (path, path), (paths(), paths()), paths(), names).prop_map(
        |((ids, disk, first, crypt), init, lists, providers, names)| {
            let noproviders = names.into_iter().map(str::to_string).collect();
            (ids, disk, first, crypt, init, lists, providers, noproviders)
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

    /// Crypt parameters as the kernel writes them are taken, and the kernel
    /// reads them as the words written.
    #[test]
    fn a_crypt_line_in_the_kernel_s_spelling_is_taken(params in canonical()) {
        prop_assert!(crypt(&format!("0 8 {params}")).is_ok(), "{params:?}");
        prop_assert_eq!(kernel_words(params.as_bytes()), our_words(params.as_bytes()));
    }

    /// Any one change of spelling the kernel could read differently, and
    /// any word outside the allowed ones, is refused.
    #[test]
    fn any_other_spelling_of_a_crypt_line_is_refused(params in canonical(), change in respelling()) {
        if let Some(changed) = respell(&params, &change) {
            prop_assert!(crypt(&format!("0 8 {changed}")).is_err(), "{changed:?} from {change:?}");
        }
    }

    /// Whatever the parser takes from words, separators and escapes in any
    /// mix, the kernel reads as the words written, and with no refused word.
    #[test]
    fn what_the_parser_takes_the_kernel_reads_as_written(
        parts in proptest::collection::vec((noisy_word(), separator()), 4..10)
    ) {
        let params: String = parts.iter().map(|(word, sep)| format!("{word}{sep}")).collect();
        let params = params.trim_end_matches(' ');
        if crypt(&format!("0 8 {params}")).is_ok() {
            prop_assert_eq!(kernel_words(params.as_bytes()), our_words(params.as_bytes()));
            prop_assert!(!kernel_reads_a_refused_word(params.as_bytes()), "{params:?}");
        }
    }
}

/// A word of crypt parameters, allowed or not, its case perhaps changed.
fn noisy_word() -> impl Strategy<Value = String> {
    let words = [
        "aes-xts-plain64",
        "00",
        "0",
        "1",
        "2",
        "32768",
        "allow_discards",
        "integrity:28:aead",
        "integrity_key_size:32",
    ];
    let options: Vec<&str> = OPTIONS.split(' ').chain(words).collect();
    (proptest::sample::select(options), any::<u16>()).prop_map(|(word, mask)| {
        // Most words keep their case; a few have one letter in upper case.
        let mut word = word.to_string();
        if mask % 4 == 0 && !word.is_empty() {
            let at = usize::from(mask / 4) % word.len();
            word[at..=at].make_ascii_uppercase();
        }
        word
    })
}

/// A separator: mostly one space, sometimes white space or an escape the
/// kernel reads otherwise.
fn separator() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        8 => Just(" "),
        1 => Just("\t"),
        1 => Just("\x0b"),
        1 => Just("\\ "),
        1 => Just("\\"),
        1 => Just("  "),
        1 => Just("\u{a0}"),
    ]
}

#[test]
fn nobind_lines_come_last_and_read_back() {
    let mut conf = fixture();
    conf.nobind = vec!["0000:00:05.0 1b36:0010".to_string(), "0000:00:06.0 1b36:0010".to_string()];
    let bytes = write(&conf).expect("written");
    let text = String::from_utf8(bytes.expose().to_vec()).expect("text");
    let tail: Vec<&str> = text.lines().rev().skip(1).take(3).collect();
    assert_eq!(
        tail,
        ["nobind 0000:00:06.0 1b36:0010", "nobind 0000:00:05.0 1b36:0010", "noprovider rpmb"]
    );
    assert_eq!(parse(bytes.expose()).expect("parsed").nobind, conf.nobind);
}

#[test]
fn a_nobind_line_out_of_place_is_refused() {
    let mut conf = fixture();
    conf.nobind = vec!["0000:00:05.0 1b36:0010".to_string()];
    let bytes = write(&conf).expect("written");
    let text = String::from_utf8(bytes.expose().to_vec()).expect("text");
    let moved = text.replacen("nobind 0000:00:05.0 1b36:0010\n", "", 1).replacen(
        "noprovider mtd\n",
        "nobind 0000:00:05.0 1b36:0010\nnoprovider mtd\n",
        1,
    );
    let body = moved.rsplit_once("end ").expect("an end line").0;
    let moved = format!("{body}end {}\n", body.len());
    assert!(parse(moved.as_bytes()).is_err());
}
