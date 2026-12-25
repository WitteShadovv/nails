// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

const FILE: Facts = Facts {
    dir: false,
    file: true,
    owner: 0,
    mode: 0o100_755,
};
const DIR: Facts = Facts {
    dir: true,
    file: false,
    owner: 0,
    mode: 0o040_755,
};

fn dirs(middle: Facts) -> Vec<(String, Facts)> {
    vec![
        ("/mnt/v".to_string(), DIR),
        ("/mnt".to_string(), middle),
        ("/".to_string(), DIR),
    ]
}

#[test]
fn a_program_of_roots_in_directories_of_roots_runs() {
    assert_eq!(judge("p", FILE, &dirs(DIR), 0), Ok(()));
}

#[test]
fn the_facts_of_a_stat_tell_files_from_directories_and_links() {
    assert_eq!(Facts::of_stat(0o100_755, 0), FILE);
    assert_eq!(Facts::of_stat(0o040_755, 0), DIR);
    let link = Facts::of_stat(0o120_777, 0);
    assert!(!link.file && !link.dir);
}

#[test]
fn every_way_a_program_is_not_roots_alone_refuses() {
    let refused = [
        ("a link", Facts::of_stat(0o120_777, 0)),
        ("a directory", DIR),
        (
            "not executable",
            Facts {
                mode: 0o100_644,
                ..FILE
            },
        ),
        (
            "another owner",
            Facts {
                owner: 1000,
                ..FILE
            },
        ),
        (
            "group-writable",
            Facts {
                mode: 0o100_775,
                ..FILE
            },
        ),
        (
            "world-writable",
            Facts {
                mode: 0o100_757,
                ..FILE
            },
        ),
    ];
    for (case, file) in refused {
        assert!(judge("p", file, &dirs(DIR), 0).is_err(), "{case} ran");
    }
}

#[test]
fn every_way_a_directory_above_is_not_roots_alone_refuses() {
    let refused = [
        ("not a directory", Facts { dir: false, ..DIR }),
        ("another owner", Facts { owner: 1000, ..DIR }),
        (
            "group-writable",
            Facts {
                mode: 0o040_775,
                ..DIR
            },
        ),
        (
            "world-writable, sticky",
            Facts {
                mode: 0o041_777,
                ..DIR
            },
        ),
    ];
    for (case, dir) in refused {
        let error = judge("p", FILE, &dirs(dir), 0).unwrap_err();
        assert!(error.starts_with("/mnt "), "{case}: {error}");
    }
}

#[test]
fn directories_that_stop_short_of_the_root_refuse() {
    let short = vec![("/mnt/v".to_string(), DIR)];
    assert!(judge("p", FILE, &short, 0).is_err());
    assert!(judge("p", FILE, &[], 0).is_err());
}

#[test]
fn a_refusal_names_the_exact_lines_that_fix_it() {
    let error = judge(
        "/mnt/v/nails",
        Facts {
            owner: 1000,
            ..FILE
        },
        &dirs(DIR),
        0,
    )
    .unwrap_err();
    assert!(
        error.ends_with(
            "sudo cp --remove-destination '/mnt/v/nails' '/mnt/v/nails.new' && \
             sudo chown root:root '/mnt/v/nails.new' && sudo chmod 0755 '/mnt/v/nails.new' && \
             sudo mv -f '/mnt/v/nails.new' '/mnt/v/nails'"
        ),
        "{error}"
    );
    assert!(!error.contains("1000"), "it names a user: {error}");
    let error = judge(
        "p",
        FILE,
        &dirs(Facts {
            mode: 0o040_777,
            ..DIR
        }),
        0,
    )
    .unwrap_err();
    assert!(
        error.ends_with("sudo chown root:root '/mnt' && sudo chmod go-w '/mnt'"),
        "{error}"
    );
    assert_eq!(
        fix("/a'b"),
        "sudo chown root:root '/a'\\''b' && sudo chmod go-w '/a'\\''b'"
    );
}
