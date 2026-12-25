// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The journal search on the decoy: sudo's records of the operator's own
//! commands are reported as such, and what an entry means depends on whether
//! the journal keeps it in RAM or on disk.

use super::Verifier;
use crate::verify::journal::FakeJournalReader;
use crate::verify::{Finding, Severity, StateFileStatus, VerifyResult, VerifyStatus};
use crate::{MockFilesystem, RuntimeEnv};
use std::path::{Path, PathBuf};

/// sudo's record of the unlock the operator ran, with the padding sudo puts
/// before the user name.
const UNLOCK_RECORD: &str = "    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; \
                             COMMAND=/usr/bin/cryptsetup open /dev/sdb2 data";
/// sudo's record of a verify run, started without a terminal.
const VERIFY_RECORD: &str = "root : PWD=/ ; USER=root ; COMMAND=/mnt/hidden/nails verify --deep";

/// A deep scan of the decoy whose journal holds `entries`.
fn scan(fs: MockFilesystem, entries: &[&str], env: Option<RuntimeEnv>) -> VerifyResult {
    let config = crate::config::Config {
        hidden_volume_root: PathBuf::from("/mnt/hidden"),
        ..crate::config::Config::default()
    };
    let mut verifier = Verifier::with_config(fs, config, None, StateFileStatus::NotChecked)
        .with_journal_reader(Box::new(FakeJournalReader::with_entries(
            entries.iter().copied(),
        )));
    if let Some(env) = env {
        verifier = verifier.with_runtime_env(&env);
    }
    verifier.run(true).unwrap()
}

/// A decoy whose journald keeps its files on disk.
fn persistent_journal() -> MockFilesystem {
    let fs = MockFilesystem::new();
    let dir = Path::new("/var/log/journal");
    let machine = dir.join("0123456789abcdef0123456789abcdef");
    fs.mock_set_directory_contents(dir, vec![machine.clone()]);
    fs.mock_set_directory_contents(&machine, vec![machine.join("system.journal")]);
    fs
}

fn journal(result: &VerifyResult) -> Vec<&Finding> {
    result
        .findings
        .iter()
        .filter(|f| f.category == "journal")
        .collect()
}

fn guidance(finding: &Finding) -> &str {
    finding.fix_guidance.as_deref().unwrap_or_default()
}

#[test]
fn sudo_records_in_ram_are_notes_and_other_entries_warn() {
    let other = "systemd-cryptsetup[412]: Volume data unlocked";
    let result = scan(MockFilesystem::new(), &[UNLOCK_RECORD, other], None);

    let found = journal(&result);
    assert_eq!(found.len(), 2, "{found:#?}");
    let sudo = found
        .iter()
        .find(|f| f.message.contains("sudo record"))
        .expect("the unlock's sudo record");
    assert_eq!(sudo.severity, Severity::Info);
    assert_eq!(
        sudo.message,
        "Systemd journal has 1 sudo record referencing the backend unlock command \
         (\"cryptsetup\"): commands run with sudo"
    );
    assert!(guidance(sudo).starts_with("The journal is in RAM: a power-off removes"));
    // The sample drops sudo's padding.
    assert!(
        guidance(sudo).ends_with(&format!("Sample: {}", UNLOCK_RECORD.trim_start())),
        "{}",
        guidance(sudo)
    );

    let entry = found
        .iter()
        .find(|f| f.message.contains("1 entry"))
        .expect("the other entry");
    assert_eq!(entry.severity, Severity::Warn);
    assert!(
        entry
            .message
            .ends_with(": the decoy's own records or ones a hidden session left"),
        "{}",
        entry.message
    );
    assert!(
        found
            .iter()
            .all(|f| !f.message.contains("hidden-session trace"))
    );
    assert_eq!(result.status, VerifyStatus::Warning);
}

#[test]
fn a_run_started_with_sudo_can_be_clean_and_names_its_own_record() {
    let env = RuntimeEnv {
        sudo_user: Some("alice".to_string()),
        ..RuntimeEnv::default()
    };
    let fs = MockFilesystem::new();
    fs.mock_add_file(
        "/proc/self/mountinfo",
        "1 0 8:1 / / rw,relatime - ext4 /dev/vda1 rw\n",
    );
    let result = scan(fs, &[VERIFY_RECORD], Some(env));

    let found = journal(&result);
    assert!(!found.is_empty());
    for finding in &found {
        assert_eq!(finding.severity, Severity::Info, "{finding:?}");
        assert!(
            finding
                .message
                .ends_with(": commands run with sudo, this verify run included"),
            "{}",
            finding.message
        );
    }
    assert_eq!(
        result.status,
        VerifyStatus::Secure,
        "{:#?}",
        result.findings
    );
}

#[test]
fn entries_a_persistent_journal_keeps_on_disk_warn() {
    let result = scan(persistent_journal(), &[UNLOCK_RECORD], None);

    let found = journal(&result);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].severity, Severity::Warn);
    assert!(
        found[0].message.contains("1 sudo record"),
        "{}",
        found[0].message
    );
    let text = guidance(found[0]);
    assert!(text.contains("outlast a power-off"), "{text}");
    assert!(text.contains("Storage=volatile"), "{text}");
    assert_eq!(result.status, VerifyStatus::Warning);
}

#[test]
fn a_journal_directory_on_tmpfs_is_in_ram() {
    let fs = persistent_journal();
    fs.mock_set_filesystem_type(Path::new("/var/log/journal"), "tmpfs");
    let result = scan(fs, &[UNLOCK_RECORD], None);

    let found = journal(&result);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].severity, Severity::Info);
    assert!(guidance(found[0]).contains("in RAM"));
}

#[test]
fn a_journal_directory_without_journal_files_is_in_ram() {
    let fs = MockFilesystem::new();
    let dir = Path::new("/var/log/journal");
    fs.mock_set_directory_contents(dir, vec![dir.join("README")]);
    let result = scan(fs, &[UNLOCK_RECORD], None);

    assert_eq!(journal(&result)[0].severity, Severity::Info);
}

#[test]
fn a_record_without_sudos_fields_is_no_sudo_record() {
    // The command field alone, or sudo's session lines, do not make a record
    // of a command: only "USER=" and "COMMAND=" together do.
    let result = scan(
        MockFilesystem::new(),
        &["sudo[123]: root : COMMAND=/mnt/hidden/control nails activate"],
        None,
    );

    let found = journal(&result);
    assert!(!found.is_empty());
    assert!(
        found
            .iter()
            .all(|f| f.severity == Severity::Warn && !f.message.contains("sudo record")),
        "{found:#?}"
    );
}

/// Without a configured root the volume is where the program lies, as long
/// as that is a mount point: its path is looked for in the journal and in
/// recent-files lists. A program that lies on the decoy itself names no
/// volume, so its folder is not looked for, and the report says that the
/// volume's path was not.
#[test]
fn the_volumes_own_path_is_searched_or_listed_as_not_checked() {
    let root = crate::config::derive_hidden_volume_root();
    let unknown = |result: &VerifyResult| {
        let mut areas = result.areas_not_checked.iter();
        areas.any(|area| area.starts_with("traces that name the volume only by its mount point"))
    };
    // What is mounted there, and whether that can be an opened volume. A
    // tmpfs (/run) and a USB stick are mount points too.
    for (on, mounted) in [
        ("254:3 / ROOT rw - ext4 /dev/mapper/data rw", true),
        ("254:3 / ROOT rw - ext4 /dev/dm-3 rw", true),
        ("0:25 / ROOT rw - tmpfs tmpfs rw", false),
        ("8:17 / ROOT rw - vfat /dev/sdb1 rw", false),
        ("254:3 / /elsewhere rw - ext4 /dev/mapper/data rw", false),
    ] {
        let fs = MockFilesystem::new();
        let line = format!("20 1 8:2 / / rw - ext4 /dev/sda2 rw\n40 20 {on}\n")
            .replace("ROOT", &root.display().to_string());
        fs.mock_add_file("/proc/self/mountinfo", &line);
        let entry = format!("<bookmark href=\"file://{}/x.odt\"/>", root.display());
        fs.mock_add_file("/root/.local/share/recently-used.xbel", &entry);
        let record = format!("gvfsd: opened {}/x.odt", root.display());
        let result = Verifier::with_config(
            fs,
            crate::config::Config::default(),
            None,
            StateFileStatus::NotChecked,
        )
        .with_journal_reader(Box::new(FakeJournalReader::with_entries([record.as_str()])))
        .run(true)
        .unwrap();
        let recent = |f: &&Finding| f.message.starts_with("Desktop recency file references");
        assert_eq!(
            result.findings.iter().filter(recent).count(),
            usize::from(mounted)
        );
        let path = |f: &&Finding| f.message.contains("the hidden volume mount path");
        assert_eq!(
            result.findings.iter().filter(path).count(),
            usize::from(mounted)
        );
        assert_eq!(unknown(&result), !mounted);
    }
    assert!(
        !unknown(&scan(MockFilesystem::new(), &[], None)),
        "a configured root is searched"
    );
}

/// An account that may not read the system journal finds the entries of its
/// own. They are reported, and the rest of the journal stays unsearched.
#[test]
fn entries_of_the_own_journal_do_not_make_the_search_whole() {
    let hint = "Hint: You are currently not seeing messages from other users and the system.";
    let own =
        |entries: &[&str]| FakeJournalReader::with_entries(entries.iter().copied()).in_part(hint);
    let scan = |reader: FakeJournalReader| {
        Verifier::new(MockFilesystem::new())
            .with_journal_reader(Box::new(reader))
            .run(true)
            .unwrap()
    };
    let areas = |result: &VerifyResult| -> Vec<String> {
        let of_journal = |area: &&String| area.starts_with("the systemd journal");
        let areas = result.areas_not_checked.iter();
        areas.filter(of_journal).cloned().collect()
    };
    // The first token has no entry here, and the next ones are looked for.
    let result = scan(own(&["cryptsetup: opened data"]));
    assert_eq!(journal(&result).len(), 1, "{:#?}", result.findings);
    assert_eq!(
        areas(&result),
        [format!(
            "the systemd journal (searched only in part: {hint})"
        )]
    );
    let whole = scan(FakeJournalReader::default());
    assert_eq!(result.checks_run + 1, whole.checks_run);

    // Without an entry nothing was found and nothing is clean.
    let result = scan(own(&[]));
    assert!(journal(&result).is_empty());
    assert_eq!(
        areas(&result),
        ["the systemd journal (not searched by verify)"]
    );
    assert_eq!(result.checks_run + 1, whole.checks_run);
}
