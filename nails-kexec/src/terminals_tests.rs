// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use std::os::unix::fs::symlink;

fn fake(procfs: &Path, pid: u32, fds: &[(u32, &str, &str)]) {
    let dir = procfs.join(pid.to_string());
    std::fs::create_dir_all(dir.join("fd")).unwrap();
    std::fs::create_dir_all(dir.join("fdinfo")).unwrap();
    for (n, link, info) in fds {
        symlink(link, dir.join("fd").join(n.to_string())).unwrap();
        std::fs::write(dir.join("fdinfo").join(n.to_string()), info).unwrap();
    }
}

#[test]
fn the_pieces_read_paths_and_fdinfo() {
    assert_eq!(pts_index("/dev/pts/7"), Some(7));
    assert_eq!(pts_index("/dev/tty1"), None);
    assert!(is_master("/dev/ptmx") && is_master("/dev/pts/ptmx"));
    assert!(!is_master("/dev/pts/7"));
    assert_eq!(master_index("pos:\t0\nflags:\t02\ntty-index:\t7\n"), Some(7));
    assert_eq!(master_index("pos:\t0\n"), None);
}

#[test]
fn a_master_of_a_shell_s_terminal_or_of_an_unnamed_one_counts() {
    let shells: BTreeSet<u32> = [3, 7].into();
    assert!(is_terminal_of(&[Some(7)], &shells));
    assert!(is_terminal_of(&[Some(1), None], &shells));
    assert!(!is_terminal_of(&[Some(1), Some(2)], &shells));
    assert!(!is_terminal_of(&[], &shells));
}

#[test]
fn the_emulator_of_a_shell_is_found_and_others_are_not() {
    let dir = tempfile::tempdir().unwrap();
    let procfs = dir.path();
    fake(procfs, 10, &[(0, "/dev/pts/3", ""), (1, "/dev/pts/3", ""), (2, "/dev/pts/3", "")]);
    fake(procfs, 11, &[(0, "/dev/tty1", "")]);
    fake(procfs, 20, &[(9, "/dev/ptmx", "pos:\t0\ntty-index:\t3\n")]);
    fake(procfs, 21, &[(9, "/dev/ptmx", "pos:\t0\ntty-index:\t4\n")]);
    fake(procfs, 22, &[(9, "/dev/null", "pos:\t0\n")]);
    fake(procfs, 1, &[(9, "/dev/ptmx", "pos:\t0\ntty-index:\t3\n")]);
    let ttys = shell_terminals(procfs, &[10, 11]);
    assert_eq!(ttys, [3].into());
    assert_eq!(terminals(procfs, &[1, 10, 20, 21, 22, 99], &ttys), [20]);
}
