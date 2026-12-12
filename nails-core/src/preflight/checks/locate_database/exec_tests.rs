// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

fn command(program: &str, args: &[&str]) -> ExecCommand {
    ExecCommand {
        program: program.as_bytes().to_vec(),
        args: args.iter().map(|arg| arg.as_bytes().to_vec()).collect(),
    }
}

fn one(value: &str) -> ExecCommand {
    let mut commands = exec_commands(value).unwrap_or_else(|e| panic!("{value}: {e}"));
    assert_eq!(commands.len(), 1, "{value}: {commands:?}");
    commands.remove(0)
}

fn refused(value: &str) -> String {
    match exec_commands(value) {
        Err(ExecError::Refused(why)) => why,
        other => panic!("{value}: {other:?}"),
    }
}

fn unknown(value: &str) -> String {
    match exec_commands(value) {
        Err(ExecError::Unknown(why)) => why,
        other => panic!("{value}: {other:?}"),
    }
}

#[test]
fn a_plain_command_splits_at_blanks() {
    assert_eq!(
        one("/usr/sbin/updatedb.plocate"),
        command("/usr/sbin/updatedb.plocate", &[])
    );
    assert_eq!(
        one("/usr/bin/updatedb  -e\t/mnt   --prunefs=ext4"),
        command("/usr/bin/updatedb", &["-e", "/mnt", "--prunefs=ext4"])
    );
    assert_eq!(exec_commands("   ").unwrap(), []);
}

#[test]
fn nixos_quotes_every_argument_and_doubles_percent_and_dollar() {
    // escapeSystemdExecArgs: each argument JSON-quoted, % as %%, $ as $$.
    let value = "\"/nix/store/aaaa-plocate-1.1.25/bin/updatedb\" \"--output\" \
                 \"/var/cache/locatedb\" \"--prunepaths\" \"/tmp /mnt/100%% /a$$b\" \
                 \"--prunenames\" \"\\\"q\\\" \\\\b\"";
    assert_eq!(
        one(value),
        command(
            "/nix/store/aaaa-plocate-1.1.25/bin/updatedb",
            &[
                "--output",
                "/var/cache/locatedb",
                "--prunepaths",
                "/tmp /mnt/100% /a$b",
                "--prunenames",
                "\"q\" \\b",
            ]
        )
    );
}

#[test]
fn quotes_may_start_inside_a_word_and_both_kinds_unescape() {
    assert_eq!(
        one("/bin/updatedb -e'/a b'\"/c\" '\\x41\\n'"),
        command("/bin/updatedb", &["-e/a b/c", "A\n"])
    );
}

#[test]
fn escapes_read_as_systemd_reads_them() {
    let cmd = one(r"/u \a\b\f\n\r\t\v\\\'\s\x7e\101\u00e9\U0001F600");
    assert_eq!(cmd.args.len(), 1);
    assert_eq!(
        cmd.args[0],
        [
            &[
                0x07, 0x08, 0x0c, b'\n', b'\r', b'\t', 0x0b, b'\\', b'\'', b' ', b'~', b'A'
            ][..],
            "\u{e9}\u{1f600}".as_bytes()
        ]
        .concat()
    );
    // A byte escape is the byte, UTF-8 or not, and \u encodes a surrogate
    // as systemd's utf8_encode_unichar() does.
    assert_eq!(one(r"/u \xff").args[0], [0xff]);
    assert_eq!(one(r"/u \377").args[0], [0xff]);
    assert_eq!(one(r"/u \ud800").args[0], [0xed, 0xa0, 0x80]);
    assert_eq!(one(r"/u ߿").args[0], [0xdf, 0xbf]);
    // \u and \U below 0x80 are one byte, an even one included.
    assert_eq!(one(r"/u \u0041\U0000004a").args[0], b"AJ");
}

#[test]
fn an_escape_systemd_does_not_know_stays_as_it_is() {
    // systemd reads such a word again with EXTRACT_UNESCAPE_RELAX: the
    // backslash and the character after it stay, the rest reads as usual.
    for kept in [
        r"\q",
        r"\x0",
        r"\x00",
        r"\000",
        r"\400",
        r"\08",
        r"\u0000",
        r"\u12",
        r"\U0000d800",
        r"\U0000fffe",
        r"\U00110000",
    ] {
        assert_eq!(
            one(&format!("/u {kept}")).args[0],
            kept.as_bytes(),
            "{kept}"
        );
    }
    assert_eq!(one(r"/u \q\n").args[0], b"\\q\n");
    assert_eq!(one(r"/u 'a\qb'").args[0], b"a\\qb");
    // A backslash that ends the value outside quotes stays too.
    assert_eq!(one("/u a\\").args[0], b"a\\");
}

#[test]
fn what_systemd_refuses() {
    for value in [
        "/u 'open",
        "/u \"open",
        "/u 'a\\",
        "/u a\0b",
        "/u a\\\0b",
        "/u 'a\\\0b'",
        "@/u",
    ] {
        refused(value);
    }
}

#[test]
fn specifiers_and_variables_are_not_guessed() {
    assert_eq!(one("/u 100%%").args[0], b"100%");
    assert!(unknown("/u %n").contains("specifier"));
    assert!(unknown("/u 50%").contains("specifier"));
    assert!(unknown("/u%i").contains("specifier"));
    assert!(unknown("/u $PRUNE").contains("environment variable"));
    assert!(unknown("/u ${PRUNE}").contains("environment variable"));
    assert!(unknown("/u a$").contains("environment variable"));
    // `:` keeps every `$`.
    assert_eq!(
        one(":/u $PRUNE $$").args,
        [b"$PRUNE".to_vec(), b"$$".to_vec()]
    );
}

#[test]
fn the_prefixes_come_off_and_at_takes_argv0() {
    assert_eq!(one("-/u -e /mnt").program, b"/u");
    assert_eq!(one("+/u").program, b"/u");
    assert_eq!(one("!!/u").program, b"/u");
    assert_eq!(one("-!/u").program, b"/u");
    assert_eq!(
        one("@/usr/bin/updatedb updatedb -e /mnt"),
        command("/usr/bin/updatedb", &["-e", "/mnt"])
    );
    assert_eq!(one("-@:/u name $X").args, [b"$X".to_vec()]);
    // Each prefix counts once: a second one is part of the program.
    assert_eq!(one("--/u").program, b"-/u");
    assert_eq!(one("+!/u").program, b"!/u");
    assert_eq!(one("@@/u a b"), command("@/u", &["b"]));
    assert_eq!(one("::/u x").program, b":/u");
}

#[test]
fn a_lone_semicolon_separates_commands() {
    assert_eq!(
        exec_commands("/a -e /x ; /b ;").unwrap(),
        [command("/a", &["-e", "/x"]), command("/b", &[])]
    );
    // `\;` is a `;` word; a `;` inside a word is part of it.
    assert_eq!(
        exec_commands("; /a \\; x;y").unwrap(),
        [command("/a", &[";", "x;y"])]
    );
    // An escaped `;` inside a word is no escape systemd knows: it keeps its
    // backslash.
    assert_eq!(one("/a\\;"), command("/a\\;", &[]));
}

#[test]
fn errors_read_as_their_reason() {
    assert_eq!(ExecError::Refused("x".to_string()).to_string(), "x");
    assert_eq!(ExecError::Unknown("y".to_string()).to_string(), "y");
}

fn with(value: &str, variables: &[(&str, &str)]) -> Result<Vec<ExecCommand>, ExecError> {
    let variables: Variables = variables
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect();
    exec_commands_with(value, &variables)
}

#[test]
fn a_variable_alone_becomes_its_value_split_at_blanks() {
    // firewalld.service: ExecStart=/usr/bin/firewalld --nofork --nopid $FIREWALLD_ARGS.
    let value = "/usr/bin/firewalld --nofork --nopid $FIREWALLD_ARGS";
    for (args, expected) in [
        ("", vec!["--nofork", "--nopid"]),
        (
            "--log-target=syslog",
            vec!["--nofork", "--nopid", "--log-target=syslog"],
        ),
        (
            " --debug\t--log-target=file \n",
            vec!["--nofork", "--nopid", "--debug", "--log-target=file"],
        ),
    ] {
        assert_eq!(
            with(value, &[("FIREWALLD_ARGS", args)]).unwrap(),
            [command("/usr/bin/firewalld", &expected)],
            "{args:?}"
        );
    }
    // Quoted, the word is still the variable alone, as systemd unquotes it
    // before it expands it.
    assert_eq!(
        with("/bin/x \"$A\" b", &[("A", "1 2")]).unwrap(),
        [command("/bin/x", &["1", "2", "b"])]
    );
}

#[test]
fn a_braced_variable_becomes_its_value_within_its_word() {
    assert_eq!(
        with(
            "/bin/x --log=${DIR}/x.log ${A}",
            &[("DIR", "/var/log"), ("A", "1 2")]
        )
        .unwrap(),
        [command("/bin/x", &["--log=/var/log/x.log", "1 2"])]
    );
    assert_eq!(
        with("/bin/x a$$b $$A", &[]).unwrap(),
        [command("/bin/x", &["a$b", "$A"])]
    );
    // `:` keeps every `$`.
    assert_eq!(
        with(":/bin/x $A ${A}", &[("A", "1")]).unwrap(),
        [command("/bin/x", &["$A", "${A}"])]
    );
}

#[test]
fn what_nails_cannot_expand_is_unknown() {
    for (value, variables, why) in [
        (
            "/bin/x $B",
            &[("A", "1")][..],
            "it takes an argument from $B, which the unit itself does not set",
        ),
        (
            "/bin/x ${B}",
            &[][..],
            "it takes an argument from $B, which the unit itself does not set",
        ),
        (
            "/bin/x $A",
            &[("A", "'quoted' value")][..],
            "it takes arguments from the value of $A, which holds a quote or a backslash",
        ),
        (
            "/bin/x a$A",
            &[("A", "1")][..],
            "it names an environment variable in a way NAILS does not follow",
        ),
        (
            "/bin/x ${A:-1}",
            &[("A", "1")][..],
            "it names an environment variable in a way NAILS does not follow",
        ),
        (
            "/bin/x ${A",
            &[("A", "1")][..],
            "it names an environment variable in a way NAILS does not follow",
        ),
        (
            "/bin/x $1A",
            &[("1A", "1")][..],
            "it names an environment variable in a way NAILS does not follow",
        ),
        (
            "@/bin/x $A b",
            &[("A", "1")][..],
            "it takes argv[0] from an environment variable",
        ),
    ] {
        assert_eq!(
            with(value, variables),
            Err(ExecError::Unknown(why.to_string())),
            "{value}"
        );
    }
}

#[test]
fn environment_words_unquote_and_read_specifiers() {
    assert_eq!(
        environment_words("A=1 \"B=x y\" 'C=%%'").unwrap(),
        [b"A=1".to_vec(), b"B=x y".to_vec(), b"C=%".to_vec()]
    );
    assert!(matches!(
        environment_words("A=\\x41"),
        Err(ExecError::Unknown(_))
    ));
    assert!(matches!(
        environment_words("A=%n"),
        Err(ExecError::Unknown(_))
    ));
    assert!(matches!(
        environment_words("\"A=1"),
        Err(ExecError::Refused(_))
    ));
}

#[test]
fn variable_names_are_those_systemd_takes() {
    for name in ["A", "_", "FIREWALLD_ARGS", "a1_b"] {
        assert!(is_variable_name(name.as_bytes()), "{name}");
    }
    for name in ["", "1A", "A-B", "A B", "A=B", "Ä"] {
        assert!(!is_variable_name(name.as_bytes()), "{name}");
    }
}

/// What `unquoted` gives: the text as systemd reads the words in it, each
/// quote dropped and each escape it knows decoded, the rest kept.
#[test]
fn unquoted_reads_the_text_as_systemd_reads_its_words() {
    for (text, read) in [
        (
            r"ExecStart=/usr/sbin/up\x64atedb",
            "ExecStart=/usr/sbin/updatedb",
        ),
        (r"up\144atedb", "updatedb"),
        (r"updatedb", "updatedb"),
        (r"up\U00000064atedb", "updatedb"),
        (r#"up"date"db 'and' it"#, "updatedb and it"),
        (r"a\sb\tc", "a b\tc"),
        (r"\\x64", r"\x64"),
        (r"\'", "'"),
        // An escape systemd does not know keeps its backslash, and so does
        // one it refuses or one cut short.
        (r"up\date", r"up\date"),
        (r"\x00", r"\x00"),
        (r"\x6", r"\x6"),
        ("end\\", "end\\"),
        ("", ""),
    ] {
        assert_eq!(
            String::from_utf8_lossy(&unquoted(text.as_bytes())),
            read,
            "{text}"
        );
    }
}
