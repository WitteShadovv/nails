// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The computer's NVMe drives and their persistent event logs.
//!
//! An NVMe drive that keeps the persistent event log ([`Drive::event_log`])
//! records for its whole life its resets and power cycles, with the time it
//! ran. On the volume's drive that shows another kernel took the drive over
//! seconds after the decoy shut down, and for how long. A drive the session
//! never binds is powered all the same: its log counts the session's time
//! between two power cycles of the decoy's. So the entry judges every NVMe
//! drive of the computer ([`drives`]), wherever the volume lies, and goes on
//! only when the volume's settings accept that record for each drive that
//! keeps one, by its serial number: a line `accept-drive-log <serial>`
//! ([`crate::settings`]). A drive without the log, a drive reached over a
//! network, and a disk that is no NVMe drive, enter.

use crate::Refusal;
use nails_enter::drive::{Drive, parse_identify};
use std::io;
use std::path::Path;

/// Whether an Identify Controller page says the drive keeps the event log.
/// A page too short to say counts as one that does.
fn keeps_log(page: &[u8]) -> bool {
    page.get(261).is_none_or(|lpa| lpa & 0x10 != 0)
}

/// The transports of a controller on another machine, whose power this
/// computer's does not cycle, as sysfs names them.
const REMOTE: [&str; 4] = ["tcp", "rdma", "fc", "loop"];

/// The drives behind the NVMe controllers in `class` (`/sys/class/nvme`),
/// each asked by `identify`, given the controller's name, for its Identify
/// Controller page; none where the class does not exist. A controller that
/// does not answer is an error, and so is one that keeps the event log and
/// shows no serial number to accept it by; one that keeps no log needs none.
pub fn drives(
    class: &Path,
    identify: impl Fn(&str) -> io::Result<Vec<u8>>,
) -> io::Result<Vec<Drive>> {
    let entries = match std::fs::read_dir(class) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        entries => entries?,
    };
    let mut names = Vec::new();
    for entry in entries {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    let mut found = Vec::new();
    for name in names {
        let named = |e: io::Error| io::Error::new(e.kind(), format!("{name}: {e}"));
        let transport =
            std::fs::read_to_string(class.join(&name).join("transport")).map_err(named)?;
        if REMOTE.contains(&transport.trim()) {
            continue;
        }
        let page = identify(&name).map_err(named)?;
        match parse_identify(&page) {
            Some(drive) => found.push(drive),
            None if keeps_log(&page) => {
                return Err(named(io::Error::other("its answer does not read")));
            }
            None => {}
        }
    }
    Ok(found)
}

/// The drives that keep the event log and whose serial `accepted` lacks.
fn unaccepted<'a>(drives: &'a [Drive], accepted: &'a [String]) -> impl Iterator<Item = &'a Drive> {
    drives.iter().filter(|drive| drive.event_log && !accepted.contains(&drive.serial))
}

/// The settings lines that lift [`check`]'s refusal, one for each drive.
pub fn lines(drives: &[Drive], accepted: &[String]) -> Vec<String> {
    unaccepted(drives, accepted).map(|drive| format!("accept-drive-log {}", drive.serial)).collect()
}

/// Refuse the drives that keep the event log unless `accepted` names the
/// serial of each; the refusal names them all, with the lines that accept
/// them.
pub fn check(drives: &[Drive], accepted: &[String]) -> Result<(), Refusal> {
    let logging: Vec<&Drive> = unaccepted(drives, accepted).collect();
    if logging.is_empty() {
        return Ok(());
    }
    let join = |each: fn(&Drive) -> String| {
        logging.iter().map(|drive| each(drive)).collect::<Vec<_>>().join(" and ")
    };
    let keeps = if logging.len() == 1 { "keeps" } else { "each keep" };
    let text = format!(
        "{} {keeps} a persistent event log, which dates every entry, also on a drive the \
         volume does not lie on; accept that with {} in the volume's settings, one line for \
         each, or use a computer whose drives keep none",
        join(|drive| format!("the disk {} ({})", drive.model, drive.serial)),
        join(|drive| format!("`accept-drive-log {}`", drive.serial)),
    );
    Err(Refusal::new("drive-log", text))
}

#[cfg(test)]
#[path = "drives_tests.rs"]
mod tests;
