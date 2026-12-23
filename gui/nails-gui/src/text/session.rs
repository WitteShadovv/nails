// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The words of a hidden session that `nails-kexec` entered: its status,
//! End, Emergency and Removable Media.

/// The session page's title.
pub const SESSION_HEADING: &str = "Hidden Session";
/// What the session page says.
pub const SESSION_WHAT: &str = "This session started from the volume by restart. Every way it \
     ends powers this computer off.";
/// While its status is read.
pub const SESSION_READING: &str = "Reading the session's status";
/// The status could not be read.
pub const SESSION_STATUS_UNREAD: &str = "The session's status could not be read";

/// The row that opens End, and its page's title.
pub const SESSION_END: &str = "End Session";
/// Under its row.
pub const SESSION_END_ROW: &str = "Power this computer off through the system's own shutdown.";
/// What its page says.
pub const SESSION_END_WHAT: &str = "Runs nails-kexec deactivate: the system shuts down in order \
     and the computer powers off. Save your work on the volume first. If the shutdown cannot \
     start or does not end, the computer powers off at once.";
/// Its action.
pub const SESSION_POWER_OFF: &str = "Power Off\u{2026}";
/// Its question.
pub const SESSION_END_QUESTION: &str = "Power Off Now?";
/// What the question says.
pub const SESSION_END_QUESTION_WHAT: &str = "The session ends and this computer powers off. \
     Work not saved on the volume is lost.";
/// Its button.
pub const SESSION_END_CONFIRM: &str = "Power Off";
/// While it runs.
pub const SESSION_ENDING: &str = "Powering off";
/// The power-off began.
pub const SESSION_ENDED: &str = "Powering Off";
/// What that means.
pub const SESSION_ENDED_WHAT: &str = "The system is shutting down. If the screen is not dark \
     within a minute, the computer powers off at once; if it still is not, hold the power \
     button.";

/// The row that opens Emergency, and its page's title.
pub const SESSION_EMERGENCY: &str = "Emergency";
/// Under its row.
pub const SESSION_EMERGENCY_ROW: &str = "Power off at once, with no shutdown.";
/// What its page says.
pub const SESSION_EMERGENCY_WHAT: &str = "Runs nails-kexec emergency: the computer powers off \
     at once, with no orderly shutdown, and unsaved work is lost. The Emergency control at the \
     top does the same from every page. If the screen is not dark within 3 seconds, hold the \
     power button.";
/// Its action: no question, as the control asks none.
pub const SESSION_EMERGENCY_NOW: &str = "Power Off at Once";

/// The row that opens Removable Media, and its page's title.
pub const SESSION_MEDIA: &str = "Removable Media";
/// Under its row.
pub const SESSION_MEDIA_ROW: &str =
    "Open a USB disk or an SD card plugged in during this session to it.";
/// What its page says.
pub const SESSION_MEDIA_WHAT: &str = "The session reads and writes no disk but the volume. A \
     USB disk or an SD card that showed up after it started can be opened to it, one at a time. \
     No other disk ever can: not one that was present when it started, and not a disk inside \
     the computer that the system found later. Open only a disk you plugged in yourself during \
     this session: a USB disk or a card that was in this computer before can be listed here \
     too. Whatever you write to an opened disk leaves the session with it.";
/// While the disks are read.
pub const SESSION_MEDIA_READING: &str = "Reading the disks";
/// While a disk is opened.
pub const SESSION_UNFENCING: &str = "Opening the disk";
/// The action that reads the disks again.
pub const SESSION_MEDIA_AGAIN: &str = "Look Again";
/// No disk was plugged in after the start.
pub const SESSION_MEDIA_NONE: &str = "No USB disk or SD card showed up since the session started.";
/// The group of disks that can be opened.
pub const GROUP_MEDIA_FENCED: &str = "Closed to the session";
/// The group of disks opened.
pub const GROUP_MEDIA_OPEN: &str = "Open to the session";
/// The group of disks present at the start.
pub const GROUP_MEDIA_ENTRY: &str = "Present at the start, never opened";
/// The group of disks found since that are no USB disk and no SD card.
pub const GROUP_MEDIA_FIXED: &str = "Found later, no USB disk or SD card, never opened";
/// The word of an open disk.
pub const MEDIA_OPEN_WORD: &str = "Open";
/// The word of a disk that is never opened.
pub const MEDIA_ENTRY_WORD: &str = "Closed";
/// Its question.
pub const SESSION_UNFENCE_QUESTION: &str = "Open This Disk to the Session?";
/// Its button.
pub const SESSION_UNFENCE_CONFIRM: &str = "Open Disk";
/// A disk was opened.
pub const SESSION_UNFENCED: &str = "The disk is open to the session";
/// It was not.
pub const SESSION_NOT_UNFENCED: &str = "The disk was not opened";

/// A disk's row: its name and size.
#[must_use]
pub fn media_disk(name: &str, bytes: u64) -> String {
    format!("{name}, {}", super::size(bytes))
}

/// The choice that opens a disk.
#[must_use]
pub fn media_open(name: &str, bytes: u64) -> String {
    format!("Open {}\u{2026}", media_disk(name, bytes))
}

/// What the question to open a disk says.
#[must_use]
pub fn unfence_consequence(name: &str, bytes: u64) -> String {
    format!(
        "{} becomes readable and writable in this session until it is unplugged or its card is \
         changed. Open it only if you plugged it in during this session: check its name, its \
         size and the mark of its serial number after the #. Unmount it before you take a card \
         out: what is still mounted or open then \
         goes on to the next card. Whatever you write to it leaves the session: anyone who \
         reads this disk later can find it. Plug in only a disk you trust, and unplug it before \
         the session ends.",
        media_disk(name, bytes)
    )
}
