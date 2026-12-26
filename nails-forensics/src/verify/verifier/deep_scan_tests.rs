// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the deep scan of an image reads in the homes, and what it says of a
//! file it does not read to its end.

use super::{TEXT_LIMIT, Verifier};
use crate::verify::journal::FakeJournalReader;
use crate::verify::{ExaminerOptions, Finding, Severity, StateFileStatus, VerifyResult};
use crate::{MockFilesystem, RealFilesystem};
use rustix::fs::{CWD, FileType, Mode, mknodat};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const RECENT: &str = ".local/share/recently-used.xbel";

/// An image whose `/etc/passwd` names alice, with her home and the folder of
/// her recent-files list.
fn image() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("etc")).unwrap();
    std::fs::write(
        root.path().join("etc/passwd"),
        "alice:x:1000:100::/home/alice:/bin/bash\n",
    )
    .unwrap();
    std::fs::create_dir_all(alice(root.path()).join(".local/share")).unwrap();
    root
}

fn alice(root: &Path) -> PathBuf {
    root.join("home/alice")
}

/// A deep scan of the image at `root` that knows the volume was at
/// `/mnt/data`.
fn scan(root: &Path) -> VerifyResult {
    let config = crate::config::Config {
        hidden_volume_root: PathBuf::from("/mnt/data"),
        ..crate::config::Config::default()
    };
    Verifier::with_config(RealFilesystem, config, None, StateFileStatus::NotChecked)
        .offline_under(root.to_path_buf())
        .run(true)
        .unwrap()
}

/// The finding whose message starts with `message`.
fn finding<'a>(result: &'a VerifyResult, message: &str) -> &'a Finding {
    result
        .findings
        .iter()
        .find(|finding| finding.message.starts_with(message))
        .unwrap_or_else(|| panic!("{message}: {:#?}", result.findings))
}

/// The owner of a home decides what lies there. A FIFO in a history's place
/// would hold the scan for good, so it is not opened, and it is reported.
#[test]
fn a_fifo_in_a_home_does_not_hold_the_scan() {
    let root = image();
    for name in [".bash_history", RECENT] {
        let fifo = alice(root.path()).join(name);
        mknodat(CWD, &fifo, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
    }
    let result = scan(root.path());
    let history = finding(
        &result,
        "Could not tell whether the shell history /home/alice/.bash_history contains nails commands",
    );
    assert_eq!(history.severity, Severity::Warn);
    let recent = finding(
        &result,
        "Could not tell whether the desktop recency file \
         /home/alice/.local/share/recently-used.xbel references the hidden volume root",
    );
    assert_eq!(recent.severity, Severity::Warn);
}

/// A file longer than the scan reads warns when the part it read names
/// nothing, and is reported as any other when that part does.
#[test]
fn a_file_longer_than_the_scan_reads_is_said_so() {
    let root = image();
    let rest = [
        "Could not tell whether the rest of the shell history /home/alice/.bash_history contains \
         nails commands: verify reads the first 64 MiB of a file",
        "Could not tell whether the rest of the desktop recency file \
         /home/alice/.local/share/recently-used.xbel references the hidden volume root: verify \
         reads the first 64 MiB of a file",
    ];
    let write = |start: &str, len: u64| {
        for name in [".bash_history", RECENT] {
            let path = alice(root.path()).join(name);
            std::fs::write(&path, start).unwrap();
            let file = std::fs::File::options().write(true).open(&path).unwrap();
            file.set_len(len).unwrap();
        }
    };
    write("ls\n", TEXT_LIMIT + 1);
    let result = scan(root.path());
    for message in rest {
        assert_eq!(finding(&result, message).severity, Severity::Warn);
    }

    write("ls\n", TEXT_LIMIT);
    let result = scan(root.path());
    assert!(result.findings.is_empty(), "{:#?}", result.findings);

    write("nails verify file:///mnt/data/x\n", TEXT_LIMIT + 1);
    let result = scan(root.path());
    finding(&result, "Shell history contains nails commands");
    finding(&result, "Desktop recency file references the hidden volume");
    assert_eq!(result.findings.len(), 2, "{:#?}", result.findings);
}

/// Without the table of accounts the scan reads only root's home. It says so,
/// on an image and on the running system.
#[test]
fn a_table_of_accounts_that_was_not_read_is_said_so() {
    let line = |why: &str| {
        format!("/etc/passwd, the table of accounts ({why}: the homes it names are not known)")
    };
    let said = |result: &VerifyResult| -> Vec<String> {
        let passwd = |area: &&String| area.starts_with("/etc/passwd, ");
        result
            .areas_not_checked
            .iter()
            .filter(passwd)
            .cloned()
            .collect()
    };
    let root = image();
    assert_eq!(said(&scan(root.path())), [""; 0]);
    let passwd = root.path().join("etc/passwd");

    let file = std::fs::File::options().write(true).open(&passwd).unwrap();
    file.set_len(TEXT_LIMIT + 1).unwrap();
    assert_eq!(
        said(&scan(root.path())),
        [line("only its first 64 MiB were read")]
    );
    std::fs::write(&passwd, "\n").unwrap();
    assert_eq!(said(&scan(root.path())), [line("it names no account")]);
    std::fs::remove_file(&passwd).unwrap();
    assert_eq!(said(&scan(root.path())), [line("it is missing")]);
    std::fs::create_dir(&passwd).unwrap();
    assert_eq!(said(&scan(root.path())), [line("it could not be read")]);

    let live = |fs: &MockFilesystem, deep: bool| {
        let journal = FakeJournalReader::with_entries([""; 0]);
        let verifier = Verifier::new(fs.clone()).with_journal_reader(Box::new(journal));
        said(&verifier.run(deep).unwrap())
    };
    let fs = MockFilesystem::new();
    assert_eq!(live(&fs, true), [line("it is missing")]);
    // A scan that is not deep reads no home.
    assert_eq!(live(&fs, false), [""; 0]);
    fs.mock_add_file("/etc/passwd", "root:x:0:0::/root:/bin/sh\n");
    assert_eq!(live(&fs, true), [""; 0]);
}

/// Whoever names a file chooses what its name holds. A line break in it would
/// forge a line of the report, and a terminal sequence could hide one, so the
/// report writes both out, wherever it names the file.
#[test]
fn a_name_cannot_change_how_the_report_is_shown() {
    const NAME: &str = "nails\n\u{1b}[2J\u{202e}\u{fc}'x.hc";
    const SHOWN: &str = "nails\\n\\u{1b}[2J\\u{202e}\u{fc}'x.hc";
    let root = image();
    for dir in ["etc/lvm/backup", "home"] {
        std::fs::create_dir_all(root.path().join(dir).join(NAME)).unwrap();
    }
    std::fs::create_dir_all(root.path().join("var/tmp")).unwrap();
    std::fs::write(root.path().join("var/tmp").join(NAME), "").unwrap();
    let mut luks = b"LUKS\xba\xbe".to_vec();
    luks.resize(1 << 20, 0);
    std::fs::write(alice(root.path()).join(NAME), luks).unwrap();
    let command = format!("cryptsetup open {NAME} data");
    std::fs::write(
        alice(root.path()).join(".bash_history"),
        command.replace('\n', ""),
    )
    .unwrap();
    symlink(
        ".bash_history",
        root.path().join("home").join(NAME).join(".bash_history"),
    )
    .unwrap();

    let result = Verifier::new(RealFilesystem)
        .offline_under(root.path().to_path_buf())
        .with_examiner(ExaminerOptions::default())
        .run(true)
        .unwrap();
    let report = result.examiner.as_ref().unwrap();
    let mut texts: Vec<&str> = result
        .areas_not_checked
        .iter()
        .map(String::as_str)
        .collect();
    texts.extend(report.not_checked.iter().map(String::as_str));
    for finding in &result.findings {
        texts.push(&finding.message);
        texts.extend(finding.fix_guidance.as_deref());
    }
    for finding in report.findings() {
        texts.extend([finding.location.as_str(), finding.evidence.as_str()]);
    }
    for text in &texts {
        assert!(
            !text.contains(|c: char| c.is_control() || c == '\u{202e}'),
            "{text:?}"
        );
    }
    for shown in [
        format!(
            "NAILS-related file found: {}/var/tmp/{SHOWN}",
            root.path().display()
        ),
        format!(
            "rm '{}/var/tmp/{}'",
            root.path().display(),
            SHOWN.replace('\'', r"'\''")
        ),
        format!("/etc/lvm/backup/{SHOWN}, read for the LVM metadata"),
        format!("/home/alice/{SHOWN}"),
        "command: cryptsetup open nails\\u{1b}[2J".to_string(),
    ] {
        assert!(
            texts.iter().any(|text| text.contains(&shown)),
            "{shown}: {texts:#?}"
        );
    }
}

/// The messages and the advice of the name scan's findings in `result`.
fn named(result: &VerifyResult) -> Vec<(String, String)> {
    result
        .findings
        .iter()
        .filter(|finding| finding.message.starts_with("NAILS-related"))
        .map(|finding| {
            (
                finding.message.clone(),
                finding.fix_guidance.clone().unwrap(),
            )
        })
        .collect()
}

/// A program can leave a folder of its name with nothing in it. verify names it
/// with the command that deletes an empty folder and no other.
#[test]
fn an_empty_directory_named_after_the_program_is_found() {
    let root = image();
    std::fs::create_dir_all(root.path().join("var/tmp/nails-run")).unwrap();
    std::fs::create_dir_all(root.path().join("var/log/other")).unwrap();
    let shown = root.path().join("var/tmp/nails-run");
    let shown = shown.display();
    assert_eq!(
        named(&scan(root.path())),
        [(
            format!("NAILS-related directory found: {shown}"),
            format!("Delete the empty directory: rmdir {shown}")
        )]
    );
}

/// A folder of that name can hold somebody's own files, so the advice starts
/// with a look at them.
#[test]
fn a_directory_that_holds_something_is_looked_into_before_it_is_deleted() {
    let root = image();
    let folder = root.path().join("var/tmp/nails");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("photo.jpg"), "x").unwrap();
    let found = named(&scan(root.path()));
    let [(message, advice)] = &found[..] else {
        panic!("{found:?}");
    };
    let shown = folder.display();
    assert_eq!(message, &format!("NAILS-related directory found: {shown}"));
    assert!(
        advice.starts_with(&format!("Look inside first: ls -lA {shown}.")),
        "{advice}"
    );
}

/// Pasted without quotes, a path with a blank would name two other files.
#[test]
fn the_commands_that_delete_quote_a_path_with_a_blank() {
    let root = image();
    let at = root.path().join("var/tmp");
    std::fs::create_dir_all(at.join("nails empty")).unwrap();
    std::fs::create_dir_all(at.join("nails held")).unwrap();
    std::fs::write(at.join("nails held/photo.jpg"), "x").unwrap();
    std::fs::write(at.join("nails file"), "x").unwrap();
    let mut advice: Vec<_> = named(&scan(root.path()))
        .into_iter()
        .map(|found| found.1)
        .collect();
    advice.sort();
    let at = at.display();
    let want = [
        format!("Delete file: rm '{at}/nails file'"),
        format!("Delete the empty directory: rmdir '{at}/nails empty'"),
        format!(
            "Look inside first: ls -lA '{at}/nails held'. Delete it only if nothing in it is \
             yours: rm -r '{at}/nails held'"
        ),
    ];
    assert_eq!(advice, want);
}

/// Browsers and desktops keep folders called thumbnails.
#[test]
fn a_name_that_only_contains_the_letters_is_not_reported() {
    let root = image();
    std::fs::create_dir_all(root.path().join("var/tmp/Thumbnails/nails")).unwrap();
    std::fs::write(root.path().join("var/tmp/fingernails.txt"), "x").unwrap();
    let found = named(&scan(root.path()));
    // What lies below such a folder is still looked at.
    let inner = root.path().join("var/tmp/Thumbnails/nails");
    let messages: Vec<_> = found.iter().map(|(message, _)| message.clone()).collect();
    assert_eq!(
        messages,
        [format!(
            "NAILS-related directory found: {}",
            inner.display()
        )]
    );
}
