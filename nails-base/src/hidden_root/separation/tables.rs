// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The other tables of device mappings the decoy's boot sets up: a generator
//! of systemd turns each line of `/etc/clonetab` (systemd 262),
//! `/etc/veritytab` and `/etc/integritytab` into a unit, as it does for the
//! crypttab.
//!
//! - `clonetab`: `name source destination metadata [options]`. dm-clone copies
//!   the source over the destination in the background from the boot on, and
//!   writes to the metadata device.
//! - `veritytab`: `name data hash roothash [options]`, opened read-only, and so
//!   is the device of `fec-device=`.
//! - `integritytab`: `name device [key file [options]]`. The boot opens the
//!   device by the superblock on it, and writes to the device of
//!   `data-device=`, on which it checks nothing.
//!
//! [`table_entries`] finds the lines that name the hidden volume, whatever
//! else they say: one that systemd ignores, a field short, say, is a record of
//! the volume all the same, and `noauto` lets none go. It judges every
//! absolute path and every tag in a line, whichever option gives it, and the
//! mapping the line's name makes, as the `reads` module judges what a
//! crypttab line reads: a device the volume is stored on fails the line, a
//! file in the volume too, and a device the boot writes to fails it on any
//! device of the volume's drive. A line with a quote, a backslash or a
//! character that systemd may split it at, or with a device that is neither a
//! path nor a tag, is not plain, and what it opens cannot be told.
//!
//! The lines claim nothing: the attach gate does not read these files, and
//! the check that calls this refuses the lines.

use super::collect::{read_optional, resolve_names};
use super::judge::{hidden_stack, not_plain_finding};
use super::loops::{btrfs_members, loop_files, with_loops_over_its_files, with_stacks_of};
use super::paths::{identify, is_file_path, names_dev_otherwise, read_all};
use super::placed::{Line, Named};
use super::plain::{is_read, is_unplain_character, shown};
use super::reads::{HiddenDrive, Reads, drive_disks, judge_reads};
use super::{Collected, EntryFinding, Scene, Unplain, UnplainLine, is_system_folder};
use crate::Filesystem;
use crate::crypttab::CrypttabEntry;
use crate::filesystem::mountinfo::MountEntry;
use std::path::{Path, PathBuf};

/// The tables of device mappings besides the crypttab.
pub const TABLES: [&str; 3] = ["/etc/clonetab", "/etc/veritytab", "/etc/integritytab"];

/// What the device fields after the name are, by the table: opened to read or
/// by a superblock, or written to.
fn device_fields(file: &str) -> &'static [Named] {
    match file {
        "/etc/clonetab" => &[Named::Opened, Named::Written, Named::Written],
        "/etc/veritytab" => &[Named::Opened, Named::Opened],
        _ => &[Named::Opened],
    }
}

/// One line of a table: what it names, or why it is not plain.
struct Row {
    file: &'static str,
    line: UnplainLine,
    names: Vec<(Named, String)>,
}

/// The lines of `text`, one of [`TABLES`], but blank ones and comments. systemd
/// ends a line at a carriage return or a NUL too.
pub fn table_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r', '\0'])
        .map(|line| line.trim_matches([' ', '\t']))
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// The lines of `text`, the table `file`, with what each names.
fn rows(file: &'static str, text: &str) -> Vec<Row> {
    table_lines(text).map(|line| row(file, line)).collect()
}

/// The line `line` of the table `file`.
fn row(file: &'static str, line: &str) -> Row {
    let devices = device_fields(file);
    let mut names = Vec::new();
    let mut why = Vec::new();
    why.extend(
        line.chars()
            .find(|c| is_unplain_character(*c))
            .map(Unplain::Character),
    );
    if line.contains(['\'', '"']) {
        why.push(Unplain::Quote);
    }
    if line.contains('\\') {
        why.push(Unplain::Backslash);
    }
    let mut device = |named: Named, spec: &str, why: &mut Vec<Unplain>| {
        if !is_read(spec) {
            why.push(Unplain::RelativeSource);
        }
        names.push((named, spec.to_string()));
    };
    for (index, field) in line.split_whitespace().enumerate() {
        if index == 0 {
            device(Named::Opened, &format!("/dev/mapper/{field}"), &mut why);
        } else if let Some(named) = devices.get(index - 1) {
            device(*named, field, &mut why);
        } else {
            for word in field.split(',') {
                match word.split_once('=') {
                    _ if is_read(word) => device(Named::Opened, word, &mut why),
                    Some(("data-device", spec)) => device(Named::Written, spec, &mut why),
                    Some(("fec-device", spec)) => device(Named::Opened, spec, &mut why),
                    Some((_, spec)) if is_read(spec) => device(Named::Opened, spec, &mut why),
                    _ => {}
                }
            }
        }
    }
    if names.iter().any(|(_, spec)| names_dev_otherwise(spec)) {
        why.push(Unplain::DevOtherwise);
    }
    why.dedup();
    let shown = shown(line, devices.len() + 1);
    Row {
        file,
        line: UnplainLine { shown, why },
        names,
    }
}

/// The findings of the lines of [`TABLES`] below `etc_root` for the volume of
/// `hidden`, the visible mount at the hidden root (see the module docs), and
/// the inputs that are there but could not be read. `collected` holds what
/// [`collect`](super::collect()) read for the same `mounts`.
pub fn table_entries<F: Filesystem>(
    fs: &F,
    mounts: &[MountEntry],
    etc_root: &Path,
    collected: &Collected,
    hidden: &MountEntry,
) -> (Vec<EntryFinding>, Vec<PathBuf>) {
    let mut unreadable = Vec::new();
    let mut rows_found = Vec::new();
    for file in TABLES {
        let path = etc_root.join(file.trim_start_matches('/'));
        if let Some(text) = read_optional(fs, &path, &mut unreadable) {
            rows_found.extend(rows(file, &text));
        }
    }
    if rows_found.is_empty() {
        return (Vec::new(), unreadable);
    }

    // Each name is looked up as a crypttab line's source is.
    let sources: Vec<CrypttabEntry> = rows_found
        .iter()
        .flat_map(|row| &row.names)
        .map(|(_, spec)| CrypttabEntry {
            name: String::new(),
            source: spec.clone(),
            key: None,
            options: Vec::new(),
        })
        .collect();
    let mut devices = collected.devices.clone();
    let specs = sources.iter().map(|entry| entry.source.clone());
    let specs = specs.filter(|spec| !is_file_path(spec)).collect();
    resolve_names(fs, specs, &mut devices, &mut unreadable);
    let mut paths = read_all(fs, mounts, etc_root, &collected.fstab, &sources, &devices);
    let files = identify(fs, etc_root, &mut paths);
    let scene = Scene {
        devices: &devices,
        paths: &paths,
        files: &files,
        ..collected.scene(mounts)
    };

    let (top, stack) = hidden_stack(&devices, hidden);
    let members = btrfs_members(&devices, top.as_deref());
    let stack = with_stacks_of(&devices, &stack, &members);
    let stack = with_loops_over_its_files(&devices, stack);
    let drive = HiddenDrive {
        devices: &stack,
        disks: &drive_disks(&scene, &stack),
        files: &loop_files(&devices, &stack),
    };
    // What the decoy's own system lies on: a line for one of these is not
    // one to remove.
    let system: Vec<String> = mounts
        .iter()
        .filter(|mount| is_system_folder(&mount.mount_point, &hidden.mount_point))
        .filter_map(|mount| devices.node_of_mount(mount))
        .flat_map(|node| devices.full_stack(node))
        .collect();

    let mut findings = Vec::new();
    for row in rows_found {
        if !row.line.why.is_empty() {
            findings.push(not_plain_finding(row.file, &row.line));
            continue;
        }
        let boot_needs = row
            .names
            .iter()
            .filter_map(|(_, spec)| devices.node_of_spec(spec))
            .any(|node| system.iter().any(|own| own == node));
        let reads = Reads {
            line: Line {
                file: row.file,
                shown: row.line.shown,
                named: Named::Opened,
                boot_needs,
            },
            specs: row
                .names
                .iter()
                .map(|(named, spec)| (*named, spec.as_str()))
                .collect(),
            numbers: Vec::new(),
            own: &|_| false,
        };
        let (mut found, _) = judge_reads(&scene, hidden, &reads, &drive);
        found.dedup();
        findings.append(&mut found);
    }
    (findings, unreadable)
}
