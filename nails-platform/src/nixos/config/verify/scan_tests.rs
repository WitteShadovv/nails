// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Unit tests for the attribute paths the reference check follows.

use super::*;

/// Every name `text` defines, as (line, text, what), the line counted from 1.
fn names(text: &str) -> Vec<(usize, String, Named)> {
    names_in(Reading::Nix, text)
}

/// [`names`], with comments and tokens read as `reading` says.
fn names_in(reading: Reading, text: &str) -> Vec<(usize, String, Named)> {
    let mut scanner = Scanner::reading(reading);
    let lower = text.to_ascii_lowercase();
    let mut found = Vec::new();
    for (index, line) in lower.split('\n').enumerate() {
        for (range, named) in scanner.line(line.as_bytes()) {
            found.push((index + 1, line[range].to_string(), named));
        }
    }
    found
}

fn mapping(line: usize, text: &str) -> (usize, String, Named) {
    (line, text.to_string(), Named::Mapping)
}

/// Brackets and `;` inside a string, a `with` clause or a `let` block in a
/// value, and a bracket in a comment above a commented-out block do not hide
/// the entry that follows.
#[test]
fn an_entry_counts_after_what_could_derail_the_brackets() {
    for (text, line) in [
        (
            "{\n  programs.bash.promptInit = ''PS1=\"\\[\\e[1;32m\\]\\u@\\h\\[\\e[0m\\] \"'';\n  \
             boot.initrd.luks = {\n    devices.data.device = \"/dev/disk/by-uuid/1\";\n  };\n}\n",
            4,
        ),
        (
            "{ lib, ... }: {\n  boot.initrd.luks.devices = with lib; mkForce {\n    \
             data.device = \"/dev/disk/by-uuid/1\";\n  };\n}\n",
            3,
        ),
        (
            "{ }\n# keep [ for later\n# boot.initrd.luks = {\n#   devices.data.device = \
             \"/dev/disk/by-uuid/1\";\n# };\n",
            4,
        ),
        (
            "{\n  boot.initrd.luks.devices = {\n    root = { device = \"/dev/sda2\"; \
             postOpenCommands = ''echo \"{\"''; };\n    data.device = \"/dev/disk/by-uuid/1\";\n  \
             };\n}\n",
            4,
        ),
        (
            "{\n  boot.initrd.luks.devices = let key = \"/k\"; in {\n    data.keyFile = key;\n  \
             };\n}\n",
            3,
        ),
        (
            "{\n  x = \"a ${toString [ 1 ]} b { c\";\n  boot.initrd.luks.devices = {\n    \
             data.device = \"/dev/sdb2\";\n  };\n}\n",
            4,
        ),
        (
            "{\n  # a 5\" disk, see [1\n  boot.initrd.luks.devices = {\n    data.device = \
             \"/dev/sdb2\";\n  };\n}\n",
            4,
        ),
        (
            "{\n  /* keep { for later */\n  boot.initrd.luks.devices.data.device = \"/dev/sdb2\";\n}\n",
            3,
        ),
    ] {
        let found = names(text);
        assert!(found.contains(&mapping(line, "data")), "{text}: {found:?}");
        assert!(
            found
                .iter()
                .all(|(_, name, _)| name == "data" || name == "root"),
            "{text}: {found:?}"
        );
    }
}

/// A block commented out line by line is followed, indented as nixfmt
/// writes it, and the code after it is read as before.
#[test]
fn a_commented_out_block_is_followed_and_leaves_the_code_alone() {
    let text = "{\n  # boot.initrd.luks.devices = {\n  #   data = {\n  #     device = \
                \"/dev/sdb2\";\n  #   };\n  # };\n  services.x = {\n    vault = 1;\n  };\n}\n";
    assert_eq!(names(text), [mapping(3, "data")]);

    // A blank line commented out as an editor's `gc` writes it (`#`) and as
    // `sed 's/^/# /'` does (`# `) closes nothing.
    let text = "{\n  # boot.initrd.luks.devices = {\n  #\n  #   data = {\n  #     device = \
                \"/dev/disk/by-uuid/1234\";\n  #   };\n  # };\n}\n";
    assert_eq!(names(text), [mapping(4, "data")]);
    let text = "{\n#   boot.initrd.luks.devices = {\n# \n#     data.device = \
                \"/dev/disk/by-uuid/1234\";\n#   };\n}\n";
    assert_eq!(names(text), [mapping(4, "data")]);
    let text = "{\r\n  # boot.initrd.luks.devices = {\r\n  #\r\n  #   data.device = \
                \"/dev/sdb2\";\r\n  # };\r\n}\r\n";
    assert_eq!(names(text), [mapping(4, "data")]);

    // A block whose lines keep no indentation of their own, as code that was
    // never formatted is commented out, in either form of `luks.devices`.
    let text = "{ }\n# boot.initrd.luks = {\n# devices.data.device = \"/dev/sdb2\";\n# };\n";
    assert_eq!(names(text), [mapping(3, "data")]);
    let text = "{ }\n# boot.initrd.luks = {\n# devices = {\n# data.device = \"/dev/sdb2\";\n# \
                };\n# };\n";
    assert_eq!(names(text), [mapping(4, "data")]);
    let text = "{ }\n# boot.initrd.luks.devices = [\n# { name = \"data\"; device = \
                \"/dev/sdb2\"; }\n# ];\n";
    assert_eq!(names(text), [mapping(3, "data")]);

    // A bracket in prose still closes at the next line as deep, a blank
    // comment line between them or not.
    let text = "{ }\n# keep [ for later\n#\n# boot.initrd.luks.devices.data.device = \
                \"/dev/sdb2\";\n";
    assert_eq!(names(text), [mapping(4, "data")]);

    // A comment after code on its line ends with the line, also where a
    // comment line follows it.
    let text = "{\n  x = 1; # luks.devices = [\n  boot.initrd.luks.devices.data.device = \
                \"/dev/sdb2\";\n}\n";
    assert_eq!(names(text), [mapping(3, "data")]);
    let text = "{\n  x = 1; # luks.devices = [\n  # boot.initrd.luks.devices.data.device = \
                \"/dev/sdb2\";\n}\n";
    assert_eq!(names(text), [mapping(3, "data")]);
}

/// The values that name a mapping or a filesystem label.
#[test]
fn values_that_name_a_mapping_or_a_label() {
    assert_eq!(
        names("{ boot.initrd.luks.devices = [ { name = \"data\"; device = \"/dev/sdb2\"; } ]; }"),
        [mapping(1, "data")]
    );
    assert_eq!(
        names("{ boot.initrd.luks.devices.vault.name = \"data\"; }"),
        [mapping(1, "vault"), mapping(1, "data")]
    );
    assert_eq!(
        names(
            "{ fileSystems.\"/srv\" = {\n  encrypted = { enable = true; label = \"data\"; };\n}; }"
        ),
        [mapping(2, "data")]
    );
    assert_eq!(
        names("{ boot.initrd.clevis.devices.data.secretFile = ./data.jwe; }"),
        [mapping(1, "data")]
    );
    assert_eq!(
        names(
            "{ swapDevices = [ { label = \"swap\"; } ];\n  fileSystems.\"/srv\".label = \"data\"; }"
        ),
        [
            (1, "swap".to_string(), Named::Label),
            (2, "data".to_string(), Named::Label)
        ]
    );
    // An indented string's text, past the spaces Nix strips in front of it.
    assert_eq!(
        names("{ fileSystems.\"/srv\" = { label = '' data''; encrypted.label = ''vault''; }; }"),
        [(1, "data".to_string(), Named::Label), mapping(1, "vault")]
    );
}

/// Names nothing: a `let` binding, an option that merely ends in `label` or
/// `name`, keywords inside a path, and attributes outside the entries.
#[test]
fn ordinary_definitions_name_nothing() {
    for text in [
        "let\n  data = 1;\nin\n{ x = data; }",
        "{ system.nixos.label = \"data\"; users.users.data.name = \"data\"; }",
        "{ imports = [ ./let/in.nix ./with/data.nix ]; }",
        "{ boot.initrd.luks.devices = { };\n  data = 1; }",
        "{ boot.initrd.luks.devices = { ${\"a\"} = { }; };\n  data = 1; }",
        "{ x = with lib; [ data ]; }",
    ] {
        assert_eq!(names(text), [], "{text}");
    }
}

/// Every attribute name each line of `text` defines, as (line, text).
fn defined(text: &str) -> Vec<(usize, String)> {
    let mut scanner = Scanner::default();
    let mut found = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        scanner.line(line.as_bytes());
        for range in scanner.defined() {
            found.push((index + 1, line[range].to_string()));
        }
    }
    found
}

/// Each attribute name a definition makes, without quotes, as the file
/// spells it: in nested sets, in a comment and in a `let` binding; a name
/// that is only referred to is none.
#[test]
fn the_attribute_names_a_line_defines_are_recorded() {
    let text = "{\n  fileSystems.\"/\" =\n    { device = \"/dev/vda2\"; };\n  # services.btrbk.Subvolume.\"@vault\" = { };\n  x = let vault = 1; in pkgs.vault;\n}";
    assert_eq!(
        defined(text),
        [
            (2, "fileSystems".to_string()),
            (2, "/".to_string()),
            (3, "device".to_string()),
            (4, "services".to_string()),
            (4, "btrbk".to_string()),
            (4, "Subvolume".to_string()),
            (4, "@vault".to_string()),
            (5, "x".to_string()),
            (5, "vault".to_string()),
        ]
    );
}

/// A comment ends where Nix's lexer ends it, and a token too, so the code
/// after it is read as code: a block comment at its first `*/` though it
/// holds an odd quote or `''`, also right after a word; a `#` comment at a
/// carriage return; a name or a URI that holds `''`. Each entry after such a
/// place counts.
#[test]
fn the_code_after_a_comment_or_a_token_nix_ends_is_read_as_code() {
    let entry = "boot.initrd.luks.devices = { data = { device = \"/dev/sdc1\"; }; };";
    for before in [
        "x = 1; /* a 5\" disk */",
        "x = 1; /* a 5'' disk */",
        "y = true/* a 5\" disk */;",
        "y = \"${/* a 5\" disk */ \"a\"}\";",
        "x = 1; # a note\r",
        "# a 5\" disk\r",
        "y = let a'' = 1; in a'';",
        "y = { a'' = 1; }.a'';",
        "y = http://example.org/a'';",
    ] {
        let text = format!("{{ {before} {entry} }}");
        assert_eq!(names(&text), [mapping(1, "data")], "{text:?}");
    }
    // A block comment's quote does not reach the next line either.
    let text = format!("{{\n  /* a 5\" disk */ {entry}\n  x = 1;\n}}");
    assert_eq!(names(&text), [mapping(2, "data")], "{text:?}");
}

/// Where Nix reads a string, so does the scanner: `''` after a path
/// (`./a`, `/a`) or a number opens one, as does `"` after a URI. An entry inside it names
/// nothing.
#[test]
fn a_string_or_a_comment_after_a_path_is_read_as_one() {
    for text in [
        "{ y = ./a''{ boot.initrd.luks.devices = { data = { }; }; }''; }",
        "{ y = 1''{ boot.initrd.luks.devices = { data = { }; }; }''; }",
        "{ y = /a''{ boot.initrd.luks.devices = { data = { }; }; }''; }",
        "{ y = 2 + /a''{ boot.initrd.luks.devices = { data = { }; }; }''; }",
        "{ y = http://example.org/a\"{ boot.initrd.luks.devices = { data = { }; }; }\"; }",
    ] {
        assert_eq!(names(text), [], "{text:?}");
    }
}

/// The scanner reads a file in time linear in its size however deeply its
/// sets and lists nest, in either reading, comments among them. Each frame
/// once kept the whole path of the sets around it, and each comment after
/// code a copy of every frame open around it, so a file of sets nested
/// thousands deep, with comment lines between the lines of code inside
/// them, took time that grew with the cube of its size and memory with its
/// square. Sizes four times as large take at most about eight times as long.
#[test]
fn the_scanner_reads_deep_nesting_in_linear_time() {
    use super::super::tests::assert_linear;
    let forms: &[(&str, &str, &[&str], &str)] = &[
        ("nested sets", "", &["a = {\n", "};\n"], ""),
        ("nested lists", "x = ", &["[\n", "]\n"], ";"),
        (
            "comments in nested sets",
            "",
            &["a = {\n", "# b = 1;\nc = 1;\n", "};\n"],
            "",
        ),
        ("trailing comments", "", &["a = { # b = {\n", "};\n"], ""),
        (
            "comment blocks",
            "",
            &["a.b.c = {\n", "# d = { e = \"${ [\n"],
            "",
        ),
        (
            "block comments",
            "",
            &["a = {\n", "/* b = 1; */ c = 1;\n"],
            "",
        ),
    ];
    for reading in [Reading::Nix, Reading::Quotes] {
        assert_linear(forms, 4000, |text| {
            let mut scanner = Scanner::reading(reading);
            for line in text.split('\n') {
                scanner.line(line.as_bytes());
            }
        });
    }
}

/// An `inherit` defines entries below `luks.devices` only, from the start
/// of its line too, and not the names it takes them from; a definition
/// reads on past its `=` even with no blank before it.
#[test]
fn an_inherit_names_entries_below_the_devices_only() {
    assert_eq!(names("{\n  inherit data;\n}"), []);
    assert_eq!(
        names("{ boot.initrd.luks.devices = {\ninherit data;\n}; }"),
        [mapping(2, "data")]
    );
    assert_eq!(
        names("{ boot.initrd.luks.devices = {\n  inherit (cfg) vault;\n}; }"),
        [mapping(2, "vault")]
    );
    // A quoted name and one right after it, at the end of the line (Nix
    // reads `inherit "x"data` as `inherit x data`).
    assert_eq!(
        names("{ boot.initrd.luks.devices = {\n  inherit \"x\"data\n  ;\n}; }"),
        [mapping(2, "x"), mapping(2, "data")]
    );
    assert_eq!(names("{ fileSystems.\"/x\".fsType = \"secrets\"; }"), []);
    assert_eq!(
        names(
            "{ boot.initrd.luks.devices.\"data\"= { device = \"/dev/sdb2\"; };\n  \
             fileSystems.\"/srv\".label = \"x\"; }"
        ),
        [mapping(1, "data"), (2, "x".to_string(), Named::Label)]
    );
}

/// Each reading ends a comment where it says: a `#` comment at the end of
/// its line, so a `*/` in it ends nothing, and a block comment at its first
/// `*/`, also one that starts a line. What follows is code: an entry, or a
/// string that holds the line after it.
#[test]
fn each_reading_ends_a_comment_where_it_says() {
    let entry = "boot.initrd.luks.devices.data.device = \"/dev/sdb2\";";
    for reading in [Reading::Nix, Reading::Quotes] {
        for text in [
            format!("{{\n  # see */ x = ''\n  {entry}\n}}"),
            format!("{{\n  /* a\n*/ {entry}\n}}"),
        ] {
            assert_eq!(
                names_in(reading, &text),
                [mapping(3, "data")],
                "{reading:?} {text:?}"
            );
        }
        let text = format!("{{\n  /* a */ x = ''\n  {entry}\n  '';\n}}");
        assert_eq!(names_in(reading, &text), [], "{reading:?} {text:?}");
    }
}

/// A line of a string that starts with `#`, as a script's comment does, is
/// the string's text, not a comment: a comment line after the string is
/// read on the brackets open around it, as any is.
#[test]
fn a_hash_line_in_a_string_is_no_comment() {
    let text = "{\n  boot.initrd.luks.devices = lib.mkMerge [\n    ''\n      # a note\n    \
                ''\n    # { data.device = \"/dev/sdb2\"; }\n  ];\n}";
    for reading in [Reading::Nix, Reading::Quotes] {
        assert_eq!(names_in(reading, text), [mapping(6, "data")], "{reading:?}");
    }
}

/// A comment defines nothing where code could not: a comment line inside
/// a definition's value, indented deeper than the definition, is part of
/// that value, and `==` compares where `=` would define.
#[test]
fn a_comment_defines_nothing_where_code_could_not() {
    let text = "{\n  boot.initrd.luks.devices = {\n    data.device =\n      # vault = \
                \"/dev/sdc1\";\n      \"/dev/sdb2\";\n  };\n}";
    assert_eq!(names(text), [mapping(3, "data")]);
    let text = "{\n  boot.initrd.luks.devices = {\n    # vault == \"old\"\n    data.device = \
                \"/dev/sdb2\";\n  };\n}";
    assert_eq!(names(text), [mapping(4, "data")]);
}
