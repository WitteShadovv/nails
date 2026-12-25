// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::log_sockets::socket_inode;
use std::os::unix::fs::symlink;

const VOLUME: DevNum = DevNum { major: 253, minor: 3 };
const TARGET: Target = Target { dev: VOLUME, root_ino: 2 };

fn ids(refused: &[Refusal]) -> Vec<&'static str> {
    refused.iter().map(|r| r.id).collect()
}

fn fd(target: &str, flags: u32, mnt_id: Option<i32>) -> Fd {
    Fd { target: target.into(), flags, mnt_id, marks: Vec::new() }
}

fn proc_with(pid: u32, name: &str, fds: Vec<Fd>) -> Process {
    let mut mounts = BTreeMap::new();
    mounts.insert(20, ("ext4".to_owned(), DevNum { major: 8, minor: 2 }));
    mounts.insert(21, ("tmpfs".to_owned(), DevNum { major: 0, minor: 25 }));
    mounts.insert(22, ("ext4".to_owned(), VOLUME));
    Process {
        pid,
        name: name.into(),
        cmdline: vec![name.into()],
        fds,
        mounts,
        defaults: Vec::new(),
    }
}

const UNIX: &str = "\
Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 101 /run/systemd/journal/socket
0000000000000000: 00000002 00000000 00010000 0002 01 102 /run/systemd/journal/dev-log
0000000000000000: 00000002 00000000 00010000 0002 01 103 /run/systemd/journal/syslog
0000000000000000: 00000002 00000000 00010000 0001 01 104 /run/dbus/system_bus_socket
0000000000000000: 00000003 00000000 00000000 0001 03 105
";

/// A system whose files are all on a disk.
const ON_DISK: &str = "20 1 8:2 / / rw - ext4 /dev/sda2 rw\n";

const NETLINK: &str = "\
sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode
0000000000000000 0   1          00000000 0        0        0     2        0        201
0000000000000000 9   612        00000000 0        0        0     2        0        202
";

#[test]
fn the_log_sockets_are_read_by_path_and_the_audit_ones_by_protocol() {
    let found = inputs(UNIX, NETLINK, None);
    let unix: Vec<(u64, &str)> = found.unix.iter().map(|(i, p)| (*i, p.as_str())).collect();
    assert_eq!(
        unix,
        [(101, JOURNAL_SOCKET), (102, "/run/systemd/journal/dev-log"), (103, SYSLOG_SOCKET)]
    );
    assert_eq!(found.audit.into_iter().collect::<Vec<_>>(), [(202, false)]);
    assert_eq!(socket_inode("socket:[42]"), Some(42));
    assert_eq!(socket_inode("pipe:[42]"), None);
}

#[test]
fn fdinfo_gives_the_flags_the_mount_and_each_mark() {
    let text = "pos:\t0\nflags:\t02100002\nmnt_id:\t31\nino:\t12\n\
                inotify wd:1 ino:2 sdev:fd00003 mask:fce ignored_mask:0\n";
    let (flags, mnt_id, marks) = fdinfo(text);
    assert_eq!(flags, 0o2100002);
    assert_eq!(mnt_id, Some(31));
    assert_eq!(marks, [Mark { kind: "inotify", on: On::Device(VOLUME), ino: Some(2) }]);
    let text = "pos:\t0\nflags:\t02\nmnt_id:\t15\n\
                fanotify flags:10 event-flags:0\n\
                fanotify mnt_id:1f mflags:0 mask:1 ignored_mask:0\n\
                fanotify sdev:800002 mflags:0 mask:1 ignored_mask:0\n\
                fanotify ino:5 sdev:800002 mflags:0 mask:1 ignored_mask:0\n\
                fanotify mflags:0 mask:1\n";
    let (_, mnt_id, marks) = fdinfo(text);
    assert_eq!(mnt_id, Some(15));
    let disk = On::Device(DevNum { major: 8, minor: 2 });
    let ons: Vec<On> = marks.iter().map(|m| m.on).collect();
    assert_eq!(ons, [On::Mount(0x1f), disk, disk, On::Mount(-1)]);
    // No flags line: counted as open for writing.
    assert_eq!(fdinfo("pos:\t0\n").0 & 0o3, 0o2);
}

#[test]
fn a_persistent_journal_refuses_and_one_in_ram_does_not() {
    let inputs = inputs(UNIX, NETLINK, None);
    let on_disk = proc_with(
        300,
        "systemd-journald",
        vec![
            fd("socket:[101]", 0o2, None),
            fd("/var/log/journal/ab/system.journal", 0o100002, Some(20)),
        ],
    );
    let refused = judge_logs(&[on_disk], &inputs);
    assert_eq!(ids(&refused), ["log-journal"]);
    assert!(refused[0].text.contains("/var/log/journal/ab/system.journal"));
    assert!(refused[0].text.contains("Storage=volatile"));
    let in_ram = proc_with(
        300,
        "systemd-journald",
        vec![
            fd("socket:[101]", 0o2, None),
            fd("/run/log/journal/ab/system.journal", 0o100002, Some(21)),
            fd("/memfd:data (deleted)", 0o2, Some(99)),
            fd("/var/log/journal/ab/old.journal", 0o100000, Some(20)),
        ],
    );
    assert!(judge_logs(&[in_ram], &inputs).is_empty());
}

#[test]
fn a_file_on_a_mount_not_in_the_table_counts_as_on_a_disk() {
    let inputs = inputs(UNIX, NETLINK, None);
    let journald = proc_with(
        300,
        "systemd-journald",
        vec![fd("socket:[101]", 0o2, None), fd("/x/system.journal", 0o2, Some(77))],
    );
    assert_eq!(ids(&judge_logs(&[journald], &inputs)), ["log-journal"]);
}

#[test]
fn systemd_holding_the_journal_sockets_passes_and_the_syslog_listener_refuses() {
    let inputs = inputs(UNIX, NETLINK, None);
    let systemd = proc_with(
        1,
        "systemd",
        vec![
            fd("socket:[101]", 0o2, None),
            fd("socket:[102]", 0o2, None),
            fd("socket:[201]", 0, None),
        ],
    );
    assert!(judge_logs(std::slice::from_ref(&systemd), &inputs).is_empty());
    let mut listening = systemd;
    listening.fds.push(fd("socket:[103]", 0o2, None));
    assert_eq!(ids(&judge_logs(&[listening], &inputs)), ["log-syslog"]);
}

#[test]
fn a_syslog_daemon_is_told_by_dev_log_or_by_reading_the_journal() {
    let inputs = inputs(UNIX, NETLINK, None);
    let rsyslog = proc_with(400, "rsyslogd", vec![fd("socket:[102]", 0o2, None)]);
    assert_eq!(ids(&judge_logs(&[rsyslog], &inputs)), ["log-syslog"]);
    let imjournal = proc_with(
        401,
        "rsyslogd",
        vec![
            fd("/run/log/journal/ab/system.journal", 0o100000, Some(21)),
            fd("/var/log/messages", 0o102001, Some(20)),
        ],
    );
    assert_eq!(ids(&judge_logs(&[imjournal], &inputs)), ["log-syslog"]);
    let reader = proc_with(
        402,
        "journalctl",
        vec![
            fd("/run/log/journal/ab/system.journal", 0o100000, Some(21)),
            fd("/dev/pts/0", 0o2, Some(21)),
        ],
    );
    assert!(judge_logs(&[reader], &inputs).is_empty());
}

#[test]
fn an_audit_reader_that_writes_to_a_disk_refuses() {
    let inputs = inputs(UNIX, NETLINK, None);
    let auditd = proc_with(
        612,
        "auditd",
        vec![fd("socket:[202]", 0o2, None), fd("/var/log/audit/audit.log", 0o102001, Some(20))],
    );
    let refused = judge_logs(&[auditd], &inputs);
    assert_eq!(ids(&refused), ["log-audit"]);
    let sender =
        proc_with(700, "sshd", vec![fd("socket:[202]", 0o2, None), fd("/dev/null", 0o2, Some(21))]);
    assert!(judge_logs(&[sender], &inputs).is_empty());
}

/// snapd on Ubuntu 26.04 holds an audit socket to send messages of its own.
/// No record comes to it, and it runs on every start of a default desktop.
fn snapd() -> Process {
    proc_with(
        1622,
        "snapd",
        vec![fd("socket:[202]", 0o2, None), fd("/var/lib/snapd/state.lock", 0o102, Some(20))],
    )
}

#[test]
fn a_program_that_only_sends_audit_messages_is_no_reader() {
    let refused = |netlink: &str, daemon: Option<u32>| {
        ids(&judge_logs(&[snapd()], &inputs(UNIX, netlink, daemon)))
    };
    assert!(refused(NETLINK, Some(0)).is_empty());
    assert_eq!(refused(NETLINK, None), ["log-audit"], "the kernel did not say");
    for groups in ["00000001", "?"] {
        let joined = NETLINK.replace("612        00000000", &format!("612        {groups}"));
        assert_ne!(joined, NETLINK);
        assert_eq!(refused(&joined, Some(0)), ["log-audit"], "{groups}");
    }
}

#[test]
fn an_audit_daemon_the_kernel_names_refuses_with_no_socket_in_sight() {
    let inputs = inputs(UNIX, NETLINK, Some(612));
    let unseen = judge_logs(&[snapd()], &inputs);
    assert_eq!(ids(&unseen), ["log-audit"]);
    assert!(unseen[0].text.contains("process 612"), "{}", unseen[0].text);
    assert!(!unseen[0].text.contains("snapd"), "{}", unseen[0].text);
    let idle = proc_with(612, "auditd", Vec::new());
    let seen = judge_logs(&[idle], &inputs);
    assert_eq!(ids(&seen), ["log-audit"]);
    assert!(seen[0].text.contains("auditd (process 612)"), "{}", seen[0].text);
}

#[test]
fn a_kernel_that_does_not_name_its_audit_daemon_counts_every_holder() {
    let dir = tempfile::tempdir().unwrap();
    let mut places = tripping_system(dir.path());
    let audit = |places: &Places| {
        ids(&check_at(places, TARGET).unwrap()).iter().filter(|id| **id == "log-audit").count()
    };
    assert_eq!(audit(&places), 1, "the daemon is told once");
    places.audit_daemon = || Err(io::ErrorKind::TimedOut.into());
    assert_eq!(audit(&places), 1);
    places.audit_daemon = || Ok(0);
    assert_eq!(audit(&places), 0);
}

fn watcher(pid: u32, on: On) -> Process {
    let mut f = fd("anon_inode:inotify", 0, Some(1));
    f.marks.push(Mark { kind: "inotify", on, ino: Some(5) });
    proc_with(pid, "nautilus", vec![f])
}

#[test]
fn a_mark_on_the_volume_refuses_by_device_or_by_mount() {
    assert_eq!(ids(&judge_marks(&[watcher(5, On::Device(VOLUME))], TARGET)), ["watch-mark"]);
    assert_eq!(ids(&judge_marks(&[watcher(5, On::Mount(22))], TARGET)), ["watch-mark"]);
    let refused = judge_marks(&[watcher(5, On::Mount(-1))], TARGET);
    assert_eq!(ids(&refused), ["watch-mark"], "an unknown mount refuses");
    assert!(refused[0].text.contains("nautilus (process 5)"));
    let elsewhere =
        [watcher(5, On::Device(DevNum { major: 8, minor: 2 })), watcher(6, On::Mount(20))];
    assert!(judge_marks(&elsewhere, TARGET).is_empty());
}

#[test]
fn fapolicyd_refuses_when_it_runs_or_starts_at_boot() {
    let running = proc_with(9, "fapolicyd", Vec::new());
    assert_eq!(
        ids(&judge_fapolicyd(&[running], Some("disabled")).into_iter().collect::<Vec<_>>()),
        ["fapolicyd"]
    );
    assert!(judge_fapolicyd(&[], Some("enabled\n")).is_some());
    assert!(judge_fapolicyd(&[], Some("static")).is_some());
    assert!(judge_fapolicyd(&[], None).is_some(), "no answer refuses");
    for off in ["", "\n", "disabled", "masked"] {
        assert!(judge_fapolicyd(&[], Some(off)).is_none(), "{off:?}");
    }
}

fn smartd(args: &[&str]) -> Process {
    let mut p = proc_with(50, "smartd", Vec::new());
    p.cmdline = std::iter::once("smartd").chain(args.iter().copied()).map(String::from).collect();
    p
}

#[test]
fn smartd_s_attribute_log_option_is_read_in_each_form() {
    let log = |args: &[&str]| attribute_log(&smartd(args).cmdline).map(str::to_owned);
    assert_eq!(log(&["-n", "standby"]), None);
    assert_eq!(log(&["-A", "-"]).as_deref(), Some("-"));
    assert_eq!(log(&["-A/var/x."]).as_deref(), Some("/var/x."));
    assert_eq!(log(&["--attributelog=-"]).as_deref(), Some("-"));
    assert_eq!(log(&["--attributelog", "/a."]).as_deref(), Some("/a."));
}

#[test]
fn smartd_s_saved_state_option_is_read_in_each_form() {
    let state = |args: &[&str]| saved_state(&smartd(args).cmdline).map(str::to_owned);
    assert_eq!(state(&["-A", "-", "-n", "standby"]), None);
    assert_eq!(state(&["-s", "-"]).as_deref(), Some("-"));
    assert_eq!(state(&["-s/var/x."]).as_deref(), Some("/var/x."));
    assert_eq!(state(&["--savestates=-"]).as_deref(), Some("-"));
    assert_eq!(state(&["--savestates", "/a."]).as_deref(), Some("/a."));
    assert_eq!(attribute_log(&smartd(&["-s", "/a."]).cmdline), None);
}

#[test]
fn an_attribute_log_refuses_unless_smartd_turns_it_off() {
    let files = ["attrlog.X-123.ata.csv".to_owned()];
    assert!(judge_smartd(&[], &[], &[]).is_none());
    assert!(judge_smartd(&[smartd(&[])], &[], &[]).is_none());
    assert_eq!(judge_smartd(&[], &files, &[]).map(|r| r.id), Some("smartd-log"));
    assert!(judge_smartd(&[smartd(&[])], &files, &[]).is_some());
    assert!(judge_smartd(&[smartd(&["-A", "-"])], &files, &[]).is_none());
    assert!(judge_smartd(&[smartd(&["-A", "/srv/log."])], &[], &[]).is_some());
}

#[test]
fn a_saved_state_refuses_unless_smartd_turns_it_off() {
    let files = ["smartd.X-123.ata.state".to_owned()];
    let refusal = judge_smartd(&[], &[], &files).expect("a saved state refuses");
    assert_eq!(refusal.id, "smartd-log");
    assert!(
        refusal.text.contains("/var/lib/smartmontools/smartd.X-123.ata.state"),
        "{}",
        refusal.text
    );
    assert!(refusal.text.contains("-s -"), "{}", refusal.text);
    assert!(judge_smartd(&[smartd(&[])], &[], &files).is_some());
    assert!(judge_smartd(&[smartd(&["-A", "-"])], &[], &files).is_some(), "only the log is off");
    assert!(judge_smartd(&[smartd(&["-s", "-"])], &[], &files).is_none());
    assert!(judge_smartd(&[smartd(&["-s", "-"]), smartd(&[])], &[], &files).is_some());
    assert!(judge_smartd(&[smartd(&["-s", "/srv/state."])], &[], &[]).is_some());
    let both_off = smartd(&["-A", "-", "-s", "-"]);
    let logs = ["attrlog.X-123.ata.csv".to_owned()];
    assert!(judge_smartd(&[both_off], &logs, &files).is_none());
}

/// smartd's help lines for a build with a default place and one without, as
/// Debian's and Arch's 7.5 hold them.
const DEBIAN: &[u8] =
    b"\0        [default is /var/lib/smartmontools/attrlog.MODEL-SERIAL.TYPE.csv]\n\0\
    \0        [default is /var/lib/smartmontools/smartd.MODEL-SERIAL.TYPE.state]\n\0";
const ARCH: &[u8] = b"\0        Log attribute information to {PREFIX}MODEL-SERIAL.TYPE.csv\n\0\
    \0        Save disk states to {PREFIX}MODEL-SERIAL.TYPE.state\n\0";

#[test]
fn a_running_smartd_refuses_by_its_builds_defaults_unless_both_are_off() {
    assert_eq!(smartd_defaults(DEBIAN), ["csv", "state"]);
    assert!(smartd_defaults(ARCH).is_empty());
    let run = |args: &[&str], program: &[u8]| {
        judge_smartd(&[Process { defaults: smartd_defaults(program), ..smartd(args) }], &[], &[])
    };
    assert_eq!(run(&[], DEBIAN).map(|r| r.id), Some("smartd-log"));
    assert!(run(&["-A", "-"], DEBIAN).is_some(), "the state is still saved");
    assert!(run(&["-s", "-"], DEBIAN).is_some(), "the log is still kept");
    assert!(run(&["-A", "-", "-s", "-"], DEBIAN).is_none());
    assert!(run(&[], ARCH).is_none(), "no default place, nothing written");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("exe"), DEBIAN).unwrap();
    assert_eq!(defaults_of(&dir.path().join("exe")), ["csv", "state"]);
    assert_eq!(defaults_of(&dir.path().join("none")), SMARTD_UNREAD, "unread counts as both");
}

/// Any account can run a file of any size under smartd's name. One larger
/// than a smartd is not read to its end into this program's locked memory:
/// it counts as unread, whatever its start holds.
#[test]
fn a_program_larger_than_a_smartd_counts_as_unread() {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("exe");
    std::fs::write(&exe, ARCH).unwrap();
    let file = std::fs::OpenOptions::new().write(true).open(&exe).unwrap();
    file.set_len(SMARTD_MAX).unwrap();
    assert!(defaults_of(&exe).is_empty(), "the largest file still read");
    file.set_len(SMARTD_MAX + 1).unwrap();
    assert_eq!(defaults_of(&exe), SMARTD_UNREAD);
}

/// The help lines of a smartd after 7.5: built with a default place for its
/// JSON state, and without one.
const JSON_DEFAULT: &[u8] =
    b"\0        [default is /var/lib/smartmontools/smartd.MODEL-SERIAL.TYPE.json]\n\0";
const JSON_NO_DEFAULT: &[u8] = b"\0        Write JSON state to {PREFIX}MODEL-SERIAL.TYPE.json\n\0";

#[test]
fn a_json_state_refuses_and_its_option_is_named_only_to_a_smartd_that_has_it() {
    let run = |args: &[&str], program: &[u8], logs: &[String]| {
        let smartd = Process { defaults: smartd_defaults(program), ..smartd(args) };
        judge_smartd(&[smartd], logs, &[]).map(|refusal| refusal.text)
    };
    assert_eq!(smartd_defaults(JSON_DEFAULT), ["json"]);
    assert!(smartd_defaults(JSON_NO_DEFAULT).is_empty());
    let off = ["-A", "-", "-s", "-"];
    for text in [
        run(&off, JSON_DEFAULT, &[]).expect("its default place"),
        run(&["-j", "/srv/x."], JSON_NO_DEFAULT, &[]).expect("a place it names"),
        run(&["--jsonstate=/srv/x."], JSON_NO_DEFAULT, &[]).expect("a place it names"),
    ] {
        assert!(text.contains("-A -, -s - and -j -"), "{text}");
        assert!(text.contains("json files"), "{text}");
    }
    assert!(run(&["-A", "-", "-s", "-", "-j", "-"], JSON_DEFAULT, &[]).is_none());
    assert!(run(&[], JSON_NO_DEFAULT, &[]).is_none(), "nothing names a place");
    // A smartd that would stop at the option is never told to take it, and
    // neither is one that does not run.
    let logs = ["attrlog.X-1.ata.csv".to_owned()];
    let old = run(&[], ARCH, &logs).expect("a log");
    let debian = run(&[], DEBIAN, &[]).expect("its default places");
    let none = judge_smartd(&[], &logs, &[]).expect("a log").text;
    for text in [old, debian, none] {
        assert!(!text.contains("-j") && !text.contains("json"), "{text}");
    }
}

/// Only a smartd's program is read for the records it keeps with no option,
/// and the read leaves the program's access time.
#[test]
fn the_defaults_are_a_smartds_and_its_program_keeps_its_access_time() {
    use std::os::unix::fs::MetadataExt;
    let proc = tempfile::tempdir().unwrap();
    for (pid, name) in [(50, "smartd"), (51, "bash")] {
        fake_process(proc.path(), pid, name, &[], "");
        let found = process(proc.path(), pid, |_| false).unwrap().expect("a process");
        // No program to read: what one that does not read counts for.
        let want: &[&str] = if name == "smartd" { &SMARTD_UNREAD } else { &[] };
        assert_eq!(found.defaults, want, "{name}");
    }
    let exe = proc.path().join("exe");
    std::fs::write(&exe, DEBIAN).unwrap();
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
    let times = std::fs::FileTimes::new().set_accessed(old);
    std::fs::File::open(&exe).unwrap().set_times(times).unwrap();
    assert_eq!(defaults_of(&exe), ["csv", "state"]);
    assert_eq!(std::fs::metadata(&exe).unwrap().atime(), 1_000_000_000);
}

#[test]
fn accounting_refuses_by_its_unit_its_growing_file_or_atops_log_on_a_disk() {
    let judge = |processes: &[Process]| judge_accounting(processes, &[], &[]);
    assert!(judge(&[]).is_none());
    let unit = judge_accounting(&[], &["psacct.service"], &[]).expect("on");
    assert_eq!(unit.id, "log-accounting");
    assert!(unit.text.contains("(psacct.service)"), "{}", unit.text);
    assert!(unit.text.contains("then delete what it kept"), "{}", unit.text);
    let file = judge_accounting(&[], &[], &["/var/account/pacct".into()]).expect("on");
    assert!(file.text.contains("(/var/account/pacct)"), "{}", file.text);
    let raw = |mnt| vec![fd("/var/log/atop/atop_20261224", 2, Some(mnt))];
    for name in ["atop", ".atop-wrapped", "atopacctd"] {
        let found = judge(&[proc_with(7, name, raw(20))]).expect(name);
        assert!(found.text.contains("atop_20261224"), "{}", found.text);
    }
    assert!(judge(&[proc_with(7, "atop", raw(21))]).is_none(), "its log on a tmpfs");
    assert!(judge(&[proc_with(7, "atop", Vec::new())]).is_none(), "atop on a terminal");
    let source = fd("/run/pacct_source", 0, Some(21));
    assert!(judge(&[proc_with(7, "atopacctd", vec![source])]).is_none(), "its files in /run");
    assert!(judge(&[proc_with(7, "topgrade", raw(20))]).is_none());
}

#[test]
fn an_accounting_file_that_takes_a_record_as_a_program_ends_is_told() {
    let dir = tempfile::tempdir().unwrap();
    let (written, new) = (dir.path().join("pacct"), dir.path().join("new"));
    std::fs::write(&written, "old").unwrap();
    let files = [written.clone(), new.clone(), dir.path().join("none/pacct")];
    let tool = dir.path().join("systemctl");
    // Written once: a program written again could be busy as it starts.
    let act = dir.path().join("act");
    let text = format!("#!/bin/sh\necho a.mount loaded active x A\n. {}\n", act.display());
    nails_sys::test_support::write_executable(&tool, text, 0o755);
    let script = |text: &str| {
        std::fs::write(&act, text).unwrap();
        accounting(Some(&tool), &files).unwrap()
    };
    assert_eq!(script(":"), (Vec::new(), Vec::new()), "off");
    // The script stands for the kernel, which appends as the program ends.
    let append = format!("echo x >> {}", written.display());
    assert_eq!(script(&append), (Vec::new(), vec![written.clone()]));
    let create = format!("echo x > {}", new.display());
    assert_eq!(script(&create), (Vec::new(), vec![new.clone()]));
    let unit = "echo psacct.service loaded active exited P";
    assert_eq!(script(unit).0, ["psacct.service"]);
    assert_eq!(accounting(None, &files).unwrap(), (Vec::new(), Vec::new()));
}

#[test]
fn the_smartd_files_are_listed_and_a_missing_directory_has_none() {
    let dir = tempfile::tempdir().unwrap();
    assert!(attrlogs(&dir.path().join("none")).unwrap().is_empty());
    assert!(states(&dir.path().join("none")).unwrap().is_empty());
    for name in ["attrlog.A.ata.csv", "smartd.A.ata.state", "smartd.A.ata.state~", "drivedb.h"] {
        std::fs::write(dir.path().join(name), "x").unwrap();
    }
    assert_eq!(attrlogs(dir.path()).unwrap(), ["attrlog.A.ata.csv"]);
    let mut saved = states(dir.path()).unwrap();
    saved.sort_unstable();
    assert_eq!(saved, ["smartd.A.ata.state", "smartd.A.ata.state~"]);
}

/// Only a place that is not there holds nothing. One that cannot be looked
/// into refuses, whoever asks: links in a loop, and for smartd's also a file
/// on the way, which for an account is only that it has no home.
#[test]
fn a_place_that_cannot_be_looked_into_is_not_taken_for_empty() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "x").unwrap();
    assert!(attrlogs(&file.join("smartmontools")).is_err());
    assert!(states(&file.join("smartmontools")).is_err());
    let round = dir.path().join("round");
    symlink("round", &round).unwrap();
    let refused = saved_in(&round.join("op"), &[]).unwrap_err();
    assert_eq!(refused.id, "secret-store");
    assert!(saved_in(&file.join("op"), &[]).unwrap().is_empty(), "no home");
    // No systemctl to ask is no answer, not one that says no such unit.
    assert_eq!(fapolicyd_state(None), None);
}

/// Each kind of process that is judged by its files gets its mount table on
/// its own: without one, a log in memory would count as one on a disk.
#[test]
fn every_kind_of_logger_is_read_with_its_mounts() {
    let info = "pos:\t0\nflags:\t02\nmnt_id:\t21\n";
    let mountinfo = "21 1 0:25 / /run rw - tmpfs tmpfs rw\n";
    let known = inputs(UNIX, NETLINK, None);
    for (name, target) in [
        ("rsyslogd", "socket:[102]"),
        ("auditd", "socket:[202]"),
        ("journalctl", "/run/log/journal/a/system.journal"),
        ("atop", "/run/atop.log"),
    ] {
        let proc = tempfile::tempdir().unwrap();
        fake_process(proc.path(), 40, name, &[(3, target, info)], mountinfo);
        let found = processes(proc.path(), &known).unwrap();
        assert!(found[0].mounts.contains_key(&21), "{name}");
    }
}

#[test]
fn check_at_refuses_a_saved_state_alone() {
    let dir = tempfile::tempdir().unwrap();
    let proc = dir.path().join("proc");
    std::fs::create_dir_all(proc.join("self/net")).unwrap();
    std::fs::write(proc.join("self/net/unix"), UNIX).unwrap();
    std::fs::write(proc.join("self/net/netlink"), NETLINK).unwrap();
    std::fs::write(proc.join("self/mountinfo"), ON_DISK).unwrap();
    for pid in ["self", "1"] {
        std::fs::create_dir_all(proc.join(pid).join("ns")).unwrap();
        std::os::unix::fs::symlink("mnt:[4026531841]", proc.join(pid).join("ns/mnt")).unwrap();
    }
    let passwd = dir.path().join("passwd");
    std::fs::write(&passwd, "root:x:0:0::/nonexistent-root:/bin/sh\n").unwrap();
    let smartd = dir.path().join("smartmontools");
    std::fs::create_dir_all(&smartd).unwrap();
    std::fs::write(smartd.join("smartd.X-1.nvme.state"), "").unwrap();
    let places = Places {
        proc,
        passwd,
        smartd,
        accounting: Vec::new(),
        root: dir.path().into(),
        systemctl: None,
        audit_daemon: || Ok(0),
    };
    let found = check_at(&places, TARGET).unwrap();
    let smartd_log: Vec<&Refusal> = found.iter().filter(|r| r.id == "smartd-log").collect();
    assert_eq!(smartd_log.len(), 1, "{found:?}");
    assert!(smartd_log[0].text.contains("smartd.X-1.nvme.state"), "{}", smartd_log[0].text);
}

#[test]
fn the_kwallet_needle_is_the_md5_of_its_folder_name() {
    // md5("SolidLuks"), as `printf SolidLuks | md5sum` prints it.
    let hex: String = SOLID_LUKS_MD5.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "1c72087dc1216c1ac80a98a5b0762b58"); // pragma: allowlist secret
}

fn passwd(homes: &[&Path]) -> String {
    homes
        .iter()
        .enumerate()
        .map(|(i, home)| format!("u{i}:x:{}:{}::{}:/bin/sh\n", 1000 + i, 1000 + i, home.display()))
        .collect()
}

#[test]
fn a_saved_passphrase_in_a_gnome_or_kde_keyring_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let gnome = dir.path().join("gnome");
    let kde = dir.path().join("kde");
    let clean = dir.path().join("clean");
    std::fs::create_dir_all(gnome.join(".local/share/keyrings")).unwrap();
    std::fs::create_dir_all(kde.join(".local/share/kwalletd")).unwrap();
    std::fs::create_dir_all(clean.join(".local/share/keyrings")).unwrap();
    let mut keyring = b"GnomeKeyring\n\r\0\n....".to_vec();
    keyring.extend_from_slice(b"\0\0\0\x0egvfs-luks-uuid\0\0\0\0");
    std::fs::write(gnome.join(".local/share/keyrings/login.keyring"), &keyring).unwrap();
    let mut wallet = b"KWALLET\n\r\0\r\n".to_vec();
    wallet.extend_from_slice(&SOLID_LUKS_MD5);
    std::fs::write(kde.join(".local/share/kwalletd/kdewallet.kwl"), &wallet).unwrap();
    std::fs::write(
        clean.join(".local/share/keyrings/login.keyring"),
        b"GnomeKeyring\n\r\0\nxdg:schema",
    )
    .unwrap();
    let missing = dir.path().join("missing");
    let found = saved_passphrases(&passwd(&[&gnome, &kde, &clean, &missing])).unwrap();
    assert_eq!(
        found,
        [
            gnome.join(".local/share/keyrings/login.keyring"),
            kde.join(".local/share/kwalletd/kdewallet.kwl")
        ]
    );
    let refused = judge_secrets(&found).unwrap();
    assert_eq!(refused.id, "secret-store");
    assert!(judge_secrets(&[]).is_none());
}

#[test]
fn a_home_that_is_a_link_or_a_keyring_reached_through_one_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir_all(real.join(".local/share/keyrings")).unwrap();
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    let refused = saved_passphrases(&passwd(&[&link])).unwrap_err();
    assert_eq!(refused.id, "secret-store");
    let through = dir.path().join("through");
    std::fs::create_dir_all(through.join(".local")).unwrap();
    symlink(real.join(".local/share"), through.join(".local/share")).unwrap();
    assert_eq!(saved_passphrases(&passwd(&[&through])).unwrap_err().id, "secret-store");
}

/// A fake `/proc` entry for `pid`, with `fds` as (number, link, fdinfo).
fn fake_process(proc: &Path, pid: u32, comm: &str, fds: &[(u32, &str, &str)], mountinfo: &str) {
    let dir = proc.join(pid.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
    std::fs::write(dir.join("cmdline"), format!("{comm}\0-A\0-\0")).unwrap();
    std::fs::write(dir.join("mountinfo"), mountinfo).unwrap();
    fake_task_fds(&dir, &pid.to_string(), fds);
}

/// The fd table of task `tid` of the fake process in `dir`.
fn fake_task_fds(dir: &Path, tid: &str, fds: &[(u32, &str, &str)]) {
    let task = dir.join("task").join(tid);
    std::fs::create_dir_all(task.join("fd")).unwrap();
    std::fs::create_dir_all(task.join("fdinfo")).unwrap();
    for (n, link, info) in fds {
        symlink(link, task.join("fd").join(n.to_string())).unwrap();
        std::fs::write(task.join("fdinfo").join(n.to_string()), info).unwrap();
    }
}

#[test]
fn the_processes_are_read_from_proc_with_mounts_only_where_judged() {
    let proc = tempfile::tempdir().unwrap();
    let mountinfo = "22 1 253:3 / /mnt rw,relatime shared:1 - ext4 /dev/dm-3 rw\n";
    let mark = "pos:\t0\nflags:\t02000000\nmnt_id:\t15\ninotify wd:1 ino:7 sdev:fd00003 mask:1 ignored_mask:0\n";
    fake_process(proc.path(), 40, "tracker", &[(3, "anon_inode:inotify", mark)], mountinfo);
    fake_process(
        proc.path(),
        41,
        "bash",
        &[(0, "/dev/pts/0", "pos:\t0\nflags:\t02\nmnt_id:\t5\n")],
        mountinfo,
    );
    std::fs::create_dir_all(proc.path().join("self")).unwrap();
    let mut found = processes(proc.path(), &Inputs::default()).unwrap();
    found.sort_by_key(|p| p.pid);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].name, "tracker");
    assert_eq!(found[0].cmdline, ["tracker", "-A", "-"]);
    assert_eq!(found[0].mounts.get(&22), Some(&("ext4".to_owned(), VOLUME)));
    assert!(found[1].mounts.is_empty(), "a process not judged keeps no mount table");
    assert_eq!(found[1].fds[0].flags, 0o2);
    assert_eq!(ids(&judge_marks(&found, TARGET)), ["watch-mark"]);
}

/// Fedora's rsyslog has mounts of its own, and systemd opened its `/dev/null`
/// on a mount of the first namespace, which its own table lacks.
#[test]
fn a_file_on_a_mount_of_systemds_is_judged_by_systemds_table() {
    let null = "pos:\t0\nflags:\t0100002\nmnt_id:\t25\n";
    let journal = "pos:\t0\nflags:\t0100000\nmnt_id:\t91\n";
    let messages = "pos:\t0\nflags:\t0102001\nmnt_id:\t90\n";
    let own = "90 1 8:2 / / rw - ext4 /dev/sda2 rw\n91 90 0:24 / /run rw - tmpfs tmpfs rw\n";
    let first = "25 1 0:6 / /dev rw - devtmpfs devtmpfs rw\n";
    let held = [
        (1, "/dev/null", null),
        (3, "/run/log/journal/ab/system.journal", journal),
        (4, "/var/log/messages", messages),
    ];
    let judged = |fds: &[(u32, &str, &str)], first: &str| {
        let proc = tempfile::tempdir().unwrap();
        fake_process(proc.path(), 1, "systemd", &[], first);
        fake_process(proc.path(), 40, "rsyslogd", fds, own);
        judge_logs(&processes(proc.path(), &Inputs::default()).unwrap(), &Inputs::default())
    };
    assert!(judged(&held[..2], first).is_empty(), "/dev/null keeps nothing");
    let refused = judged(&held, first);
    assert_eq!(ids(&refused), ["log-syslog"]);
    assert!(refused[0].text.contains("(/var/log/messages)"), "{}", refused[0].text);
    assert_eq!(ids(&judged(&held[..2], "")), ["log-syslog"], "a mount in neither table counts");
}

#[test]
fn a_process_that_ended_while_read_is_left_out_and_an_unreadable_one_refuses() {
    let proc = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(proc.path().join("70")).unwrap();
    assert!(processes(proc.path(), &Inputs::default()).unwrap().is_empty());
    let dir = proc.path().join("71");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("comm"), "x\n").unwrap();
    std::fs::write(dir.join("cmdline"), "x\0").unwrap();
    std::fs::create_dir_all(dir.join("task/71")).unwrap();
    std::fs::write(dir.join("task/71/stat"), "71 (x) S 1 0").unwrap();
    std::fs::write(dir.join("task/71/fd"), "not a directory").unwrap();
    assert_eq!(processes(proc.path(), &Inputs::default()).unwrap_err().id, "unreadable");
}

/// Any account's process can stretch its command line over as much memory
/// as it maps. Only the start is read and kept.
#[test]
fn a_process_with_an_endless_command_line_is_read_to_the_limit() {
    let proc = tempfile::tempdir().unwrap();
    fake_process(proc.path(), 40, "smartd", &[], "");
    let cmdline = proc.path().join("40/cmdline");
    let file = std::fs::OpenOptions::new().append(true).open(&cmdline).unwrap();
    let longer = 4 * nails_sys::proc::CMDLINE_MAX;
    file.set_len(longer).unwrap();
    std::io::Write::write_all(&mut &file, b"x").unwrap();
    let found = processes(proc.path(), &Inputs::default()).unwrap();
    assert_eq!(found[0].cmdline, ["smartd", "-A", "-"], "the zeros and what follows are left");
}

/// Red team 12-23: fd tables are per task. A leader that ended lists no fd
/// while a thread of it still holds a watch inside the volume.
#[test]
fn every_tasks_files_are_read_each_once() {
    let proc = tempfile::tempdir().unwrap();
    let mountinfo = "22 1 253:3 / /mnt rw,relatime shared:1 - ext4 /dev/dm-3 rw\n";
    let mark = "pos:\t0\nflags:\t02000000\nmnt_id:\t22\ninotify wd:1 ino:7 sdev:fd00003 mask:1 ignored_mask:0\n";
    let held =
        [(3, "anon_inode:inotify", mark), (4, "/mnt/a", "pos:\t0\nflags:\t02\nmnt_id:\t22\n")];
    fake_process(proc.path(), 40, "indexer", &[], mountinfo);
    let dir = proc.path().join("40");
    fake_task_fds(&dir, "41", &held);
    fake_task_fds(&dir, "42", &held);
    let found = processes(proc.path(), &Inputs::default()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].fds.len(), 2, "a table two threads share counts once: {:?}", found[0].fds);
    assert_eq!(found[0].mounts.get(&22), Some(&("ext4".to_owned(), VOLUME)));
    assert_eq!(ids(&judge_marks(&found, TARGET)), ["watch-mark"]);
    // A zombie task whose list cannot be read holds nothing; a running one refuses.
    std::fs::create_dir_all(dir.join("task/43")).unwrap();
    std::fs::write(dir.join("task/43/stat"), "43 (indexer) Z 1 0").unwrap();
    std::fs::write(dir.join("task/43/fd"), "not a directory").unwrap();
    assert_eq!(processes(proc.path(), &Inputs::default()).unwrap()[0].fds.len(), 2);
    std::fs::write(dir.join("task/43/stat"), "43 (indexer) S 1 0").unwrap();
    let refused = processes(proc.path(), &Inputs::default()).unwrap_err();
    assert_eq!(refused.id, "unreadable");
    assert!(refused.text.contains("task/43/fd"), "{}", refused.text);
}

extern "C" fn hold_forever(_: *mut libc::c_void) -> *mut libc::c_void {
    loop {
        // SAFETY: pause only waits for a signal.
        unsafe { libc::pause() };
    }
}

/// The same through the real `/proc`: a child whose leader ended
/// (the `exit` system call of its own thread alone, as `pthread_exit` ends
/// it) while its thread holds an inotify watch.
#[test]
fn a_thread_of_an_ended_leader_is_judged_through_the_real_proc() {
    let watched = tempfile::tempdir().unwrap();
    let path = std::ffi::CString::new(watched.path().as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: the child makes only raw system calls and pthread calls, never
    // returns into the test harness, and ends by the exit of its thread or _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: as above; every failure ends the child at once.
        unsafe {
            let fd = libc::inotify_init1(libc::IN_CLOEXEC);
            if fd < 0 || libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_ACCESS) < 0 {
                libc::_exit(1);
            }
            let mut thread: libc::pthread_t = 0;
            let made = libc::pthread_create(
                &mut thread,
                std::ptr::null(),
                hold_forever,
                std::ptr::null_mut(),
            );
            if made != 0 {
                libc::_exit(1);
            }
            // The raw exit ends this thread only and runs no destructor of
            // the test harness copied into the child.
            libc::syscall(libc::SYS_exit, 0);
            libc::_exit(1);
        }
    }
    let pid = pid as u32;
    let stat = format!("/proc/{pid}/stat");
    let mut zombie = false;
    for _ in 0..500 {
        let state = std::fs::read_to_string(&stat).unwrap_or_default();
        zombie = state.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('Z'));
        if zombie {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let leader = std::fs::read_dir(format!("/proc/{pid}/fd")).map(Iterator::count);
    let found = process(Path::new("/proc"), pid, |_| false);
    let tasks: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|tasks| {
            let look = |task: std::fs::DirEntry| {
                let stat = std::fs::read_to_string(task.path().join("stat")).unwrap_or_default();
                let fds = std::fs::read_dir(task.path().join("fd")).map(Iterator::count);
                let state = stat.rsplit_once(')').map(|(_, rest)| rest.get(1..2).unwrap_or("?"));
                format!("{:?} {state:?} {fds:?}", task.file_name())
            };
            tasks.filter_map(Result::ok).map(look).collect()
        })
        .unwrap_or_default();
    // SAFETY: the child is ours; kill and reap it before any assertion.
    unsafe {
        libc::kill(pid as i32, libc::SIGKILL);
        libc::waitpid(pid as i32, std::ptr::null_mut(), 0);
    }
    assert!(zombie, "the child's leader never ended");
    // Root reads an empty list, anyone else none at all.
    let listed = leader.unwrap_or(0);
    assert_eq!(listed, 0, "the ended leader lists its own fds: the test proves nothing");
    let found = found.expect("readable").expect("the process runs on");
    let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(watched.path()).unwrap());
    let marked = found.fds.iter().flat_map(|fd| &fd.marks).any(|m| m.ino == Some(ino));
    assert!(marked, "the thread's watch was not read: {:?}, tasks {tasks:?}", found.fds);
}

#[test]
fn every_refusal_says_what_to_do() {
    let inputs = inputs(UNIX, NETLINK, None);
    let mut refused = judge_logs(
        &[
            proc_with(2, "j", vec![fd("socket:[101]", 0, None), fd("/var/j.journal", 2, Some(20))]),
            proc_with(3, "s", vec![fd("socket:[103]", 0, None)]),
            proc_with(4, "a", vec![fd("socket:[202]", 0, None), fd("/var/a", 2, Some(20))]),
        ],
        &inputs,
    );
    refused.extend(judge_marks(&[watcher(5, On::Device(VOLUME))], TARGET));
    refused.extend(judge_fapolicyd(&[], Some("enabled")));
    refused.extend(judge_accounting(&[], &["acct.service"], &[]));
    refused.extend(judge_smartd(&[], &["attrlog.x".into()], &[]));
    refused.extend(judge_secrets(&[PathBuf::from("/home/u/.local/share/keyrings/login.keyring")]));
    assert_eq!(
        ids(&refused),
        [
            "log-journal",
            "log-syslog",
            "log-audit",
            "watch-mark",
            "fapolicyd",
            "log-accounting",
            "smartd-log",
            "secret-store"
        ]
    );
    for refusal in &refused {
        let (_, fix) = refusal.text.split_once("; ").expect("a remedy after the finding");
        assert!(fix.contains("then"), "{}: {fix}", refusal.id);
    }
}

#[test]
fn a_watch_on_the_mount_point_alone_passes_and_one_inside_or_a_fanotify_one_refuses() {
    let root = |kind: &'static str, ino: u64| {
        let mut f = fd("anon_inode:x", 0, Some(1));
        f.marks.push(Mark { kind, on: On::Device(VOLUME), ino: Some(ino) });
        proc_with(8, "gvfsd-trash", vec![f])
    };
    assert!(judge_marks(&[root("inotify", 2)], TARGET).is_empty(), "the trash monitor's watch");
    assert_eq!(ids(&judge_marks(&[root("inotify", 12)], TARGET)), ["watch-mark"]);
    assert_eq!(ids(&judge_marks(&[root("fanotify", 2)], TARGET)), ["watch-mark"]);
}

/// A home below an automount nothing is mounted on: the refusal names the
/// automount and the way out. Once its file system is mounted, it is read.
#[test]
fn a_home_on_an_idle_automount_names_it_and_the_way_out() {
    let root = "1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n";
    let point = "30 1 0:50 / /home rw,relatime - autofs systemd-1 rw,direct\n";
    let disk = "31 30 8:2 / /home rw,relatime - ext4 /dev/sda2 rw\n";
    let idle = mountinfo::parse_mountinfo(&format!("{root}{point}"));
    let mounted = mountinfo::parse_mountinfo(&format!("{root}{point}{disk}"));
    let home = Path::new("/home/op");
    assert_eq!(idle_automount(&idle, home), Some(Path::new("/home")));
    assert_eq!(idle_automount(&idle, Path::new("/root")), None);
    assert_eq!(idle_automount(&mounted, home), None);
    let refused = saved_in(home, &idle).unwrap_err();
    assert_eq!(refused.id, "secret-store");
    for part in ["the automount /home,", "open the folder /home/op once"] {
        assert!(refused.text.contains(part), "{}", refused.text);
    }
}

#[test]
fn only_root_and_the_users_homes_are_looked_into() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.path().join("bin");
    symlink(&real, &link).unwrap();
    // A system account whose home is a link, as bin's /bin is on a merged /usr.
    let system = format!("bin:x:2:2:bin:{}:/usr/sbin/nologin\n", link.display());
    assert!(saved_passphrases(&system).unwrap().is_empty());
    let root = format!("root:x:0:0:root:{}:/bin/sh\n", link.display());
    assert_eq!(saved_passphrases(&root).unwrap_err().id, "secret-store");
    let user = format!("u:x:1000:1000::{}:/bin/sh\n", link.display());
    assert_eq!(saved_passphrases(&user).unwrap_err().id, "secret-store");
}

/// A fake system that trips every check of [`check_at`].
fn tripping_system(dir: &Path) -> Places {
    let proc = dir.join("proc");
    std::fs::create_dir_all(proc.join("self/net")).unwrap();
    std::fs::create_dir_all(proc.join("self/ns")).unwrap();
    std::os::unix::fs::symlink("mnt:[4026532001]", proc.join("self/ns/mnt")).unwrap();
    std::fs::write(proc.join("self/net/unix"), UNIX).unwrap();
    std::fs::write(proc.join("self/net/netlink"), NETLINK).unwrap();
    std::fs::write(proc.join("self/mountinfo"), ON_DISK).unwrap();
    let mountinfo = "20 1 8:2 / / rw - ext4 /dev/sda2 rw\n21 1 0:25 / /run rw - tmpfs tmpfs rw\n";
    let info = |flags: &str, mnt: u32| format!("pos:\t0\nflags:\t{flags}\nmnt_id:\t{mnt}\n");
    let journal = info("0100002", 20);
    fake_process(
        &proc,
        300,
        "systemd-journald",
        &[(3, "socket:[101]", &info("02", 9)), (4, "/var/log/journal/a/system.journal", &journal)],
        mountinfo,
    );
    fake_process(&proc, 400, "rsyslogd", &[(3, "socket:[102]", &info("02", 9))], mountinfo);
    let audit_log = info("0102001", 20);
    fake_process(
        &proc,
        612,
        "auditd",
        &[(3, "socket:[202]", &info("02", 9)), (4, "/var/log/audit/audit.log", &audit_log)],
        mountinfo,
    );
    let mark = "pos:\t0\nflags:\t02000000\nmnt_id:\t15\ninotify wd:1 ino:9 sdev:fd00003 mask:1 ignored_mask:0\n";
    fake_process(&proc, 40, "tracker", &[(3, "anon_inode:inotify", mark)], mountinfo);
    fake_process(&proc, 9, "fapolicyd", &[], mountinfo);
    let first = format!("{mountinfo}30 20 253:3 / /media/u/data rw - ext4 /dev/dm-3 rw\n");
    fake_process(&proc, 1, "systemd", &[], &first);
    std::fs::create_dir_all(proc.join("1/ns")).unwrap();
    std::os::unix::fs::symlink("mnt:[4026531841]", proc.join("1/ns/mnt")).unwrap();
    let raw_log = info("0100002", 20);
    fake_process(&proc, 700, "atop", &[(3, "/var/log/atop/atop_20261224", &raw_log)], mountinfo);
    let smartd = dir.join("smartmontools");
    std::fs::create_dir_all(&smartd).unwrap();
    std::fs::write(smartd.join("attrlog.X.ata.csv"), "").unwrap();
    let home = dir.join("home");
    std::fs::create_dir_all(home.join(".local/share/keyrings")).unwrap();
    std::fs::write(home.join(".local/share/keyrings/login.keyring"), GVFS_LUKS).unwrap();
    let passwd = dir.join("passwd");
    std::fs::write(&passwd, passwd_text(&home)).unwrap();
    Places {
        proc,
        passwd,
        smartd,
        accounting: Vec::new(),
        root: dir.into(),
        systemctl: None,
        audit_daemon: || Ok(612),
    }
}

fn passwd_text(home: &Path) -> String {
    format!("u:x:1000:1000::{}:/bin/sh\n", home.display())
}

#[test]
fn check_at_runs_every_check_over_the_system_it_reads() {
    let dir = tempfile::tempdir().unwrap();
    let places = tripping_system(dir.path());
    let mut found = ids(&check_at(&places, TARGET).unwrap());
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "fapolicyd",
            "log-accounting",
            "log-audit",
            "log-journal",
            "log-syslog",
            "mount-elsewhere",
            "secret-store",
            "smartd-log",
            "watch-mark"
        ]
    );
    assert_eq!(ids(&marks_at(&places, TARGET).unwrap()), ["watch-mark", "mount-elsewhere"]);
}

#[test]
fn a_clean_system_passes_check_at() {
    let dir = tempfile::tempdir().unwrap();
    let proc = dir.path().join("proc");
    std::fs::create_dir_all(proc.join("self/net")).unwrap();
    std::fs::write(proc.join("self/net/unix"), UNIX).unwrap();
    std::fs::write(proc.join("self/net/netlink"), NETLINK).unwrap();
    std::fs::write(proc.join("self/mountinfo"), ON_DISK).unwrap();
    for pid in ["self", "1"] {
        std::fs::create_dir_all(proc.join(pid).join("ns")).unwrap();
        std::os::unix::fs::symlink("mnt:[4026531841]", proc.join(pid).join("ns/mnt")).unwrap();
    }
    let passwd = dir.path().join("passwd");
    std::fs::write(&passwd, "root:x:0:0::/nonexistent-root:/bin/sh\n").unwrap();
    let systemctl = dir.path().join("systemctl");
    // No accounting unit is held, and fapolicyd's file is off.
    let script = "#!/bin/sh\ncase \"$1\" in\nlist-units) echo a.mount loaded active x A ;;\n\
                  *) echo poweroff.target static -; echo fapolicyd.service disabled - ;;\nesac\n";
    nails_sys::test_support::write_executable(&systemctl, script, 0o755);
    // An accounting file left from before, which nothing writes to now.
    let pacct = dir.path().join("pacct");
    std::fs::write(&pacct, "old").unwrap();
    let accounting = vec![pacct, dir.path().join("none/pacct")];
    let smartd = dir.path().join("none");
    let places = Places {
        proc,
        passwd,
        smartd,
        accounting,
        root: dir.path().into(),
        systemctl: Some(systemctl),
        audit_daemon: || Ok(0),
    };
    // sysstat's file from an earlier start, then the one of this start.
    let samples = dir.path().join("var/log/sysstat/sa25");
    std::fs::create_dir_all(samples.parent().unwrap()).unwrap();
    std::fs::write(&samples, "old").unwrap();
    let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000);
    let times = std::fs::FileTimes::new().set_modified(old);
    std::fs::File::options().append(true).open(&samples).unwrap().set_times(times).unwrap();
    assert!(check_at(&places, TARGET).unwrap().is_empty());
    assert!(marks_at(&places, TARGET).unwrap().is_empty());
    std::fs::write(&samples, "new").unwrap();
    let refused = check_at(&places, TARGET).unwrap();
    assert_eq!(ids(&refused), ["log-accounting"]);
    assert!(refused[0].text.contains("var/log/sysstat/sa25"), "{}", refused[0].text);
}

#[test]
fn a_mount_in_the_first_namespace_refuses_only_from_another_namespace() {
    let entries = nails_sys::mountinfo::parse_mountinfo(
        b"20 1 8:2 / / rw - ext4 /dev/sda2 rw\n30 20 253:3 / /media/u/data rw - ext4 /dev/dm-3 rw\n",
    );
    let refused = judge_elsewhere("mnt:[2]", "mnt:[1]", &entries, VOLUME).unwrap();
    assert_eq!(refused.id, "mount-elsewhere");
    assert!(refused.text.contains("/media/u/data"), "{}", refused.text);
    assert!(judge_elsewhere("mnt:[1]", "mnt:[1]", &entries, VOLUME).is_none());
    let other = DevNum { major: 253, minor: 9 };
    assert!(judge_elsewhere("mnt:[2]", "mnt:[1]", &entries, other).is_none());
}

/// Tasks of a fake process: the id and the state of each.
type Tasks<'a> = &'a [(&'a str, &'a str)];

/// A fake `/proc/<pid>` in `proc` whose leader and tasks have the states
/// given (`(tid, state)`, the leader's own tid first).
fn fake_tasks(proc: &Path, pid: &str, tasks: Tasks) -> PathBuf {
    let dir = proc.join(pid);
    std::fs::create_dir_all(dir.join("task")).expect("mkdir");
    for (n, (tid, state)) in tasks.iter().enumerate() {
        // `L` stands for a task the kernel is ending, whose state still says
        // that it runs.
        let (state, flags) = if *state == "L" { ("R", 0x40_8404) } else { (*state, 0x40_8400) };
        let stat = format!("{tid} (a) b) {state} 1 1 1 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 1234");
        if n == 0 {
            std::fs::write(dir.join("stat"), &stat).expect("write");
        }
        let task = dir.join("task").join(tid);
        std::fs::create_dir(&task).expect("mkdir");
        std::fs::write(task.join("stat"), stat).expect("write");
    }
    dir
}

#[test]
fn an_einval_mount_table_is_an_end_only_when_every_task_ended() {
    let proc = tempfile::tempdir().expect("a directory");
    let einval = |_: &Path| Err(io::Error::from_raw_os_error(libc::EINVAL));
    let ends: [(&str, Tasks); 5] = [
        ("1", &[("1", "Z")]),
        ("2", &[("2", "X"), ("20", "Z")]),
        ("3", &[("3", "L")]),
        ("4", &[("4", "Z"), ("40", "L")]),
        ("5", &[("5", "L"), ("50", "Z"), ("51", "L")]),
    ];
    for (pid, tasks) in ends {
        let dir = fake_tasks(proc.path(), pid, tasks);
        assert!(table(&dir, einval).expect("an end").is_none(), "{tasks:?}");
    }
    assert!(table(&proc.path().join("6"), einval).expect("no stat: gone").is_none());
    let runs: [(&str, Tasks, &str); 3] = [
        ("7", &[("7", "S")], "7/mountinfo"),
        ("8", &[("8", "Z"), ("80", "L"), ("81", "S")], "8/task/81/mountinfo"),
        ("9", &[("9", "L"), ("91", "D")], "9/task/91/mountinfo"),
    ];
    for (pid, tasks, at) in runs {
        let refused = table(&fake_tasks(proc.path(), pid, tasks), einval).expect_err("it runs");
        assert_eq!(refused.id, "unreadable");
        assert!(refused.text.contains(at), "{}", refused.text);
    }
}

#[test]
fn a_stat_says_how_far_its_task_has_ended() {
    let dir = tempfile::tempdir().expect("a directory");
    assert_eq!(life(dir.path()).expect("read"), None);
    for (stat, want) in [
        ("7 (true) S 1 7 7 0 -1 4194304 0 0", Life::Runs),
        ("7 (a) Z) R 1 7 7 0 -1 4194304 0 0", Life::Runs),
        ("7 (true) R 1 7 7 0 -1 4194308 0 0", Life::Leaves),
        ("7 (true) Z 1 7 7 0 -1 4227084 0 0", Life::Ended),
        // The group and the session of a task the kernel is taking away.
        ("7 (true) X 0 -1 -1 0 -1 4227084 0 0", Life::Ended),
        ("7 (true) R 0 -1 -1 0 -1 4194308 0 0", Life::Leaves),
        ("7 (true) Z 1 0", Life::Ended),
        ("7 (true) S 1 0", Life::Runs),
        ("", Life::Runs),
    ] {
        std::fs::write(dir.path().join("stat"), stat).expect("write");
        assert_eq!(life(dir.path()).expect("read"), Some(want), "{stat}");
    }
}

/// The kernel marks a task as ending before it takes the mounts away.
#[test]
fn an_ending_thread_that_still_has_its_mounts_shows_them() {
    let proc = tempfile::tempdir().expect("a directory");
    let line = "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let dir = fake_tasks(proc.path(), "4", &[("4", "Z"), ("41", "L")]);
    let read = |at: &Path| match at.parent().and_then(Path::file_name) {
        Some(task) if task == "41" => Ok(mountinfo::parse_mountinfo(line.as_bytes())),
        _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
    };
    assert_eq!(table(&dir, read).expect("read").expect("the thread's table").len(), 1);
}

/// Other errors than an end stay a refusal, also from a task that is ending.
#[test]
fn an_ending_task_whose_mounts_fail_otherwise_refuses() {
    let proc = tempfile::tempdir().expect("a directory");
    let dir = fake_tasks(proc.path(), "3", &[("3", "L")]);
    let denied = |_: &Path| Err(io::Error::from_raw_os_error(libc::EACCES));
    assert_eq!(table(&dir, denied).expect_err("not read").id, "unreadable");
}

/// The kernel's own end of a process: programs start and end beside the reads
/// of their mount tables, and none of the reads refuses.
#[test]
fn programs_that_end_during_the_read_never_refuse() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    let (pid, done) = (AtomicU32::new(0), AtomicBool::new(false));
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..400 {
                let mut child = std::process::Command::new("true").spawn().expect("true");
                pid.store(child.id(), Ordering::Relaxed);
                child.wait().expect("its end");
            }
            done.store(true, Ordering::Relaxed);
        });
        while !done.load(Ordering::Relaxed) {
            let at = Path::new("/proc").join(pid.load(Ordering::Relaxed).to_string());
            if let Err(refused) = table(&at, mountinfo::read_mountinfo_at) {
                done.store(true, Ordering::Relaxed);
                panic!("{}", refused.text);
            }
        }
    });
}

#[test]
fn a_zombie_leader_with_a_running_thread_has_that_threads_mounts() {
    let proc = tempfile::tempdir().expect("a directory");
    let einval = || Err(io::Error::from_raw_os_error(libc::EINVAL));
    let line = "36 1 8:1 / / rw - ext4 /dev/sda1 rw\n";
    let left = fake_tasks(proc.path(), "4", &[("4", "Z"), ("41", "S")]);
    let thread = left.join("task/41/mountinfo");
    let read = |at: &Path| {
        if at == thread { Ok(mountinfo::parse_mountinfo(line.as_bytes())) } else { einval() }
    };
    let entries = table(&left, read).expect("read").expect("the thread's table");
    assert_eq!(entries.len(), 1);
    let refused = table(&left, |_: &Path| einval()).expect_err("the thread's table fails too");
    assert_eq!(refused.id, "unreadable");
    assert!(refused.text.contains("task/41/mountinfo"), "{}", refused.text);
    let running = fake_tasks(proc.path(), "3", &[("3", "S")]);
    let refused = table(&running, |_: &Path| einval()).expect_err("a running leader");
    assert!(refused.text.contains("3/mountinfo"), "{}", refused.text);
    let ended = fake_tasks(proc.path(), "2", &[("2", "Z"), ("20", "X")]);
    assert!(table(&ended, |_: &Path| einval()).expect("read").is_none());
}

/// Any user can name a FIFO like a keyring: the look must neither wait for a
/// writer nor take it for one.
#[test]
fn a_fifo_named_like_a_keyring_does_not_hang_the_look() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".local/share/keyrings");
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("x.keyring");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    let passwd = format!("u:x:1000:1000::{}:/bin/sh\n", home.path().display());
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(saved_passphrases(&passwd)));
    let found = ended.recv_timeout(std::time::Duration::from_secs(20)).expect("no wait");
    assert_eq!(found, Ok(Vec::new()));
}

/// A name another user chose reaches root's terminal with no control byte.
#[test]
fn a_name_from_another_user_is_shown_escaped() {
    const ESCAPE: &str = "\x1b[2Kx";
    let mut process = watcher(5, On::Device(VOLUME));
    process.name = ESCAPE.into();
    let file = PathBuf::from(format!("/home/u/{ESCAPE}.keyring"));
    let mut smartd = watcher(6, On::Device(VOLUME));
    smartd.name = "smartd".into();
    smartd.cmdline = vec!["smartd".into(), format!("--attributelog={ESCAPE}")];
    let mut refused = judge_marks(&[process], TARGET);
    refused.extend(judge_secrets(&[file]));
    refused.extend(judge_smartd(&[smartd], &[], &[]));
    refused.extend(judge_smartd(&[], &[format!("attrlog.{ESCAPE}")], &[]));
    let log = format!("/var/log/{ESCAPE}.journal");
    let atop = proc_with(7, "atop", vec![fd(&log, 0o102001, Some(20))]);
    refused.extend(judge_accounting(&[atop], &[], &[]));
    let inputs = inputs(UNIX, NETLINK, None);
    let journal = fd("socket:[101]", 0o2, None);
    let reads = fd("/run/log/journal/ab/system.journal", 0o100000, Some(21));
    for (held, id) in [(journal, "log-journal"), (reads, "log-syslog")] {
        let logger = proc_with(8, "logger", vec![held, fd(&log, 0o102001, Some(20))]);
        let found = judge_logs(&[logger], &inputs);
        assert_eq!(ids(&found), [id]);
        refused.extend(found);
    }
    assert_eq!(refused.len(), 7);
    for refusal in refused {
        assert!(!refusal.text.contains('\x1b'), "{:?}", refusal.text);
        assert!(refusal.text.contains("\\u{1b}[2Kx"), "{:?}", refusal.text);
    }
}

/// Turned off, a logger leaves what it wrote: each fix says so, names it and
/// says that a deletion is not sure on an SSD.
#[test]
fn the_fix_of_each_logger_names_the_records_it_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let refused = check_at(&tripping_system(dir.path()), TARGET).unwrap();
    for (id, kept) in [
        ("log-journal", &["sudo rm -r /var/log/journal"][..]),
        ("log-syslog", &["auth.log", "kern.log", "the others that `check` names"]),
        ("log-audit", &["sudo rm -r /var/log/audit"]),
    ] {
        let text = &refused.iter().find(|refusal| refusal.id == id).expect(id).text;
        for piece in kept.iter().chain(&["delete what it kept so far", "on an SSD"]) {
            assert!(text.contains(piece), "{id}: {text}");
        }
    }
}

/// Both looks, before the question and right before the close, ask for the
/// programs that hold the volume.
#[test]
fn both_looks_ask_what_holds_the_volume() {
    let source = include_str!("pre_entry.rs");
    for look in ["pub fn marks_at(", "pub fn check_at("] {
        let body = source.split_once(look).expect(look).1;
        let body = body.split_once("\n}").expect("its end").0;
        assert!(body.contains("holders::check(&places.proc, &processes, target.dev)"), "{look}");
    }
}
