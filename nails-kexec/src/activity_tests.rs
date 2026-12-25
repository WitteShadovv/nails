// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use nails_sys::mountinfo::parse_mountinfo;
use std::os::unix::fs::{MetadataExt, symlink};

/// A record of each collector as its package writes it, and the directory and
/// a command its refusal names.
const RECORDS: [(&str, &str, &str); 9] = [
    ("var/log/sysstat/sa25", "/var/log/sysstat", "sudo apt purge sysstat"),
    ("var/log/sysstat/sar24", "/var/log/sysstat", "sudo apt purge sysstat"),
    ("var/log/sa/sa25", "/var/log/sa", "sudo dnf remove sysstat"),
    ("var/log/sa/sa20261225", "/var/log/sa", "services.sysstat.enable = false"),
    ("var/log/pcp/pmlogger/box/20261225.10.00.index", "/var/log/pcp/pmlogger", "purge pcp"),
    ("var/lib/collectd/rrd/box/disk-dm-3/disk_ops.rrd", "/var/lib/collectd/rrd", "collectd-core"),
    ("var/lib/collectd/rrd/box/df-hidden/df_complex.rrd", "/var/lib/collectd/rrd", "collectd-core"),
    ("var/lib/munin/lan/box-diskstats_iops-dm_3-rdio-g.rrd", "/var/lib/munin", "munin-node"),
    ("var/lib/munin/lan/box-iostat-dm_3_read-c.rrd", "/var/lib/munin", "munin-node"),
];

/// What the same packages keep there that is no record.
const OTHERS: [&str; 8] = [
    "var/log/sysstat/notes",
    "var/log/sa/sample",
    "var/log/pcp/pmlogger/box/pmlogger.log",
    "var/log/pcp/pmlogger/.NeedRewrite",
    "var/lib/collectd/rrd/box/cpu-0/notes",
    "var/lib/munin/lan/state-lan-box.storable",
    "var/lib/munin/limits",
    "var/log/dpkg.log",
];

/// The root on a file system of the type `fstype`.
fn on(fstype: &str) -> Vec<MountEntry> {
    parse_mountinfo(format!("1 0 0:1 / / rw - {fstype} none rw\n").as_bytes())
}

fn write(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
    std::fs::write(&path, "x").expect("write");
    path
}

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

/// Date the file or directory `path`.
fn date(path: &Path, secs: u64) {
    let times = std::fs::FileTimes::new().set_accessed(at(secs)).set_modified(at(secs));
    std::fs::File::open(path).expect("open").set_times(times).expect("times");
}

/// Whoever starts the collector: only the file tells.
#[test]
fn a_record_written_since_the_start_refuses_and_says_how_to_be_rid_of_it() {
    for (record, dir, command) in RECORDS {
        let root = tempfile::tempdir().expect("a directory");
        let file = write(root.path(), record);
        date(&file, 2000);
        let refused = judge(&on("ext4"), root.path(), at(2000)).expect("read");
        assert_eq!(refused.len(), 1, "{record}");
        assert_eq!(refused[0].id, "log-accounting", "{record}");
        let (found, fix) = refused[0].text.split_once("; ").expect("a remedy after the finding");
        assert!(found.contains(&file.display().to_string()), "{found}");
        assert!(fix.contains(command), "{fix}");
        let delete = format!("delete the records it kept (sudo rm -rf {dir})");
        let order =
            [delete.as_str(), "every earlier opening", "restart", "unlock the volume only after"];
        let places: Vec<_> = order.iter().map(|part| fix.find(part)).collect();
        assert!(places.iter().all(Option::is_some) && places.is_sorted(), "{places:?}: {fix}");
    }
}

/// The package alone is no refusal, nor what it saved before this start.
#[test]
fn a_collector_that_saved_nothing_since_the_start_passes() {
    let root = tempfile::tempdir().expect("a directory");
    assert_eq!(judge(&on("ext4"), root.path(), at(0)).expect("none there"), []);
    for dir in COLLECTORS.map(|collector| collector.dir) {
        std::fs::create_dir_all(root.path().join(dir)).expect("mkdir");
    }
    OTHERS.iter().for_each(|name| drop(write(root.path(), name)));
    assert_eq!(judge(&on("ext4"), root.path(), at(0)).expect("no record"), []);
    assert_eq!(kept(&on("ext4"), root.path()).expect("no record"), Vec::<PathBuf>::new());
    for (record, ..) in RECORDS {
        date(&write(root.path(), record), 1999);
    }
    assert_eq!(judge(&on("ext4"), root.path(), at(2000)).expect("old ones"), []);
    let dirs = COLLECTORS.map(|collector| root.path().join(collector.dir));
    assert_eq!(kept(&on("ext4"), root.path()).expect("old ones"), dirs);
}

#[test]
fn records_in_ram_are_none() {
    let root = tempfile::tempdir().expect("a directory");
    write(root.path(), "var/log/sysstat/sa25");
    assert_eq!(judge(&on("tmpfs"), root.path(), at(0)).expect("read"), []);
    assert_eq!(judge(&on("ext4"), root.path(), at(0)).expect("read").len(), 1);
}

#[test]
fn a_place_that_does_not_read_refuses() {
    let root = tempfile::tempdir().expect("a directory");
    std::fs::create_dir_all(root.path().join("var/log")).expect("mkdir");
    symlink("sysstat", root.path().join("var/log/sysstat")).expect("a loop");
    let refused = judge(&on("ext4"), root.path(), at(0)).expect_err("a loop");
    assert_eq!(refused.id, "unreadable");
    assert!(refused.text.contains("var/log/sysstat"), "{}", refused.text);
}

/// A record that goes while it is looked at was not there.
#[test]
fn a_file_that_is_gone_did_not_change() {
    let root = tempfile::tempdir().expect("a directory");
    assert!(!changed(&root.path().join("sa25"), at(0)).expect("gone"));
}

/// The look leaves the access time of every directory and file it passes.
#[test]
fn the_look_dates_nothing() {
    let root = tempfile::tempdir().expect("a directory");
    let mut seen = Vec::new();
    for (record, ..) in RECORDS {
        let file = write(root.path(), record);
        seen.extend(file.ancestors().take_while(|at| *at != root.path()).map(Path::to_path_buf));
    }
    seen.iter().for_each(|path| date(path, 1000));
    assert_eq!(judge(&on("ext4"), root.path(), at(0)).expect("read").len(), COLLECTORS.len());
    assert_eq!(kept(&on("ext4"), root.path()).expect("read").len(), COLLECTORS.len());
    for path in seen {
        assert_eq!(std::fs::metadata(&path).expect("stat").atime(), 1000, "{}", path.display());
    }
}

/// A file written now is one since the start, and the start lies behind.
#[test]
fn the_start_is_before_now_and_after_the_past() {
    let root = tempfile::tempdir().expect("a directory");
    let file = write(root.path(), "sa25");
    assert!(changed(&file, started()).expect("read"));
    date(&file, 1000);
    assert!(!changed(&file, started()).expect("read"));
}

/// The name of a directory is another account's choice, a terminal's control
/// bytes with it.
#[test]
fn a_records_path_is_shown_escaped() {
    let root = tempfile::tempdir().expect("a directory");
    write(root.path(), "var/lib/munin/\x1b[2K/box-diskstats_iops.rrd");
    let refused = judge(&on("ext4"), root.path(), at(0)).expect("read");
    assert!(refused[0].text.contains("\\u{1b}[2K"), "{:?}", refused[0].text);
    assert!(!refused[0].text.contains('\x1b'), "{:?}", refused[0].text);
}

/// The guide's page names every place and the way to be rid of it.
#[test]
fn the_page_of_the_refusals_names_every_collector() {
    let page = include_str!("../../docs/kexec-refusals.md");
    for Collector { name, dir, remove, .. } in &COLLECTORS {
        assert!(page.contains(&format!("`/{dir}`")), "{name}: /{dir}");
        for command in remove.split(", ") {
            let command = command.split(" on ").next().expect("a command");
            assert!(page.contains(&format!("`{command}`")), "{name}: {command}");
        }
    }
}
