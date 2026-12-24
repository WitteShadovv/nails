// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The holders of the volume, over a made-up `/proc` whose links lead to a
//! real directory, and over this system's own with a real child.

use super::*;
use std::os::unix::fs::symlink;

const OTHER: DevNum = DevNum { major: 4095, minor: 77 };

fn dev_of(path: &Path) -> DevNum {
    let stat = rustix::fs::stat(path).unwrap();
    DevNum { major: rustix::fs::major(stat.st_dev), minor: rustix::fs::minor(stat.st_dev) }
}

/// A process `pid` in `proc` whose only link is `link` (below its task or,
/// for `exe`, itself), leading to `to`.
fn process(proc: &Path, pid: u32, name: &str, link: &str, to: &Path) {
    let dir = proc.join(pid.to_string());
    std::fs::create_dir_all(dir.join("task").join(pid.to_string()).join("fd")).unwrap();
    std::fs::write(dir.join("comm"), format!("{name}\n")).unwrap();
    let base = if link == "exe" { dir } else { dir.join("task").join(pid.to_string()) };
    symlink(to, base.join(link)).unwrap();
}

#[test]
fn each_way_to_hold_the_volume_is_named_with_its_program() {
    let dir = tempfile::tempdir().unwrap();
    let (proc, volume) = (dir.path().join("proc"), dir.path().join("volume"));
    std::fs::create_dir_all(&volume).unwrap();
    process(&proc, 30, "less", "fd/3", &volume);
    process(&proc, 10, "bash", "cwd", &volume);
    process(&proc, 20, "chrooted", "root", &volume);
    process(&proc, 25, "tool", "exe", &volume);
    process(&proc, 40, "gone", "cwd", &dir.path().join("nothing"));
    process(&proc, 50, "own", "cwd", &volume);
    let dev = dev_of(&volume);
    let found = holders(&proc, dev, 50);
    let expected = [(10, "bash", STANDS), (20, "chrooted", STANDS), (25, "tool", RUNS)];
    let expected = expected.into_iter().chain([(30, "less", OPEN)]);
    let expected: Vec<_> = expected.map(|(pid, n, what)| (pid, n.to_owned(), what)).collect();
    assert_eq!(found, expected);
    assert!(holders(&proc, OTHER, 50).is_empty(), "another disk's files hold nothing");
}

#[test]
fn a_mapped_library_of_the_volume_counts() {
    let text =
        "55d0-55d1 r--p 00000000 fd:03 42 /mnt/lib.so\n7ffc-7ffd rw-p 00000000 00:00 0 [stack]\n";
    assert!(maps(text, DevNum { major: 253, minor: 3 }));
    assert!(!maps(text, DevNum { major: 253, minor: 4 }));
    assert!(!maps("", DevNum { major: 0, minor: 0 }));
}

#[test]
fn a_real_child_that_stands_on_the_device_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let mut child =
        std::process::Command::new("sleep").arg("60").current_dir(dir.path()).spawn().unwrap();
    let found = holders(Path::new("/proc"), dev_of(dir.path()), std::process::id());
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(found.iter().any(|(pid, _, what)| *pid == child.id() && *what == STANDS), "{found:?}");
}

#[test]
fn the_refusal_names_the_programs_and_the_way_out() {
    assert!(judge(&[]).is_none());
    let one = judge(&[(10, "ba\u{1b}sh".to_owned(), STANDS)]).unwrap();
    assert_eq!(one.id, "volume-busy");
    assert!(one.text.contains("(process 10) stands in a folder of the volume"), "{one}");
    assert!(one.text.contains("`cd /`") && !one.text.contains('\u{1b}'), "{one}");
    let many: Vec<_> = (1..=7).map(|pid| (pid, "sh".to_owned(), OPEN)).collect();
    let many = judge(&many).unwrap();
    assert!(many.text.contains("(process 5)") && many.text.contains(", 2 more;"), "{many}");
    assert!(!many.text.contains("(process 6)"), "{many}");
}
