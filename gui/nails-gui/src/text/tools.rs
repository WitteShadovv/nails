// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! The words of the window's tools: Verify, Rehearsal, Discard Hidden
//! Changes and Set Up Hidden Volume.
//!
//! Each says what its operation does and found in the window's own words,
//! with the engine's sentences where the engine gives one (a finding, a
//! refusal, a reason a disk was not checked). None claims more than the
//! engine reports: a verify that found nothing is no proof, and a scan whose
//! disks can hide the test words is no clean result.

use std::path::Path;

use crate::launch;

/// Back to the main page, from a tool's.
pub const BACK: &str = "Back";

/// The row that opens Verify, its page's title and main action: the CLI's
/// verb.
pub const VERIFY: &str = "Verify";
/// What Verify does.
pub const VERIFY_WHAT: &str = "Look for known traces a hidden session can leave on this computer.";
/// The second action of Verify's page.
pub const DEEP_SCAN: &str = "Deep Scan";
/// What a deep scan adds.
pub const DEEP_SCAN_WHAT: &str = "Deep Scan also searches temporary and log folders, shell \
     histories, recent-file lists and the system log. It takes longer.";
/// While a verify runs.
pub const VERIFYING: &str = "Verifying";
/// What runs meanwhile.
pub const LOOKING_FOR_TRACES: &str = "Looking for traces";
/// The main action once a verify answered.
pub const VERIFY_AGAIN: &str = "Verify Again";
/// A verify that found no known trace.
pub const NO_KNOWN_TRACES: &str = "No Known Traces Found";
/// A verify that found possible traces.
pub const POSSIBLE_TRACES: &str = "Possible Traces Found";
/// A verify that found traces.
pub const TRACES_FOUND: &str = "Traces Found";
/// A verify that could not run.
pub const VERIFY_FAILED: &str = "Verify Could Not Run";
/// The group of what a verify found.
pub const GROUP_FOUND: &str = "Found";
/// The group of a verify's notes, when it found nothing else.
pub const GROUP_NOTED: &str = "Noted";
/// The group of what a verify did not look at.
pub const GROUP_NOT_CHECKED_RUN: &str = "Not checked by this run";

/// The row of Verify's page that opens the scan of an image (`verify
/// --offline`).
pub const SCAN_IMAGE_ROW: &str = "Scan an Image\u{2026}";
/// The line under it.
pub const SCAN_IMAGE_ROW_WHAT: &str = "A decoy's disk or image mounted read-only, instead of this \
     computer";
/// The page that scans an image.
pub const SCAN_IMAGE: &str = "Scan an Image";
/// What it does.
pub const SCAN_IMAGE_WHAT: &str = "Look for known traces in a decoy's disk or image mounted \
     read-only, instead of this computer. What only a running system shows is not checked.";
/// The field of the mounted image (`--root`).
pub const FIELD_IMAGE_ROOT: &str = "Mounted image";
/// The line under it.
pub const IMAGE_ROOT_HINT: &str = "Where it is mounted read-only, such as /mnt/decoy";
/// The line under it once what it holds is no full path.
pub const IMAGE_ROOT_NOT_ABSOLUTE: &str = "Give the full path, starting with /.";
/// The switch of the examiner's view (`--examiner`).
pub const SWITCH_EXAMINER: &str = "Examiner's view";
/// The line under it.
pub const EXAMINER_WHAT: &str = "Also report the setup traces an examiner looks for, grouped \
     by what they suggest";
/// The field of the disk behind the image (`--disk`).
pub const FIELD_DISK: &str = "Disk behind it";
/// The line under it.
pub const DISK_HINT: &str = "Optional: the raw disk or disk image behind it, read only, such \
     as /dev/sdb";
/// The line under it once what it holds is no full path.
pub const DISK_NOT_ABSOLUTE: &str = "Give the full path, starting with /, or leave it empty.";
/// The action that scans the image.
pub const SCAN_IMAGE_ACTION: &str = "Scan Image";
/// The fact that names the image a result is of.
pub const FACT_SCANNED_IMAGE: &str = "Scanned image";
/// The step after a folder refused as holding nothing to scan, in place of
/// the engine's line that runs the CLI's scan.
pub const MOUNT_THEN_SCAN_AGAIN: &str = "Mount the decoy's root filesystem on a folder so that \
     nothing can write to it, and what its /etc/fstab mounts on the folders below it, then give \
     that folder as the mounted image and press Scan Image again.";
/// While it runs.
pub const SCANNING_IMAGE: &str = "Scanning the Image";
/// The group of the traces that suggest one conclusion, in the examiner's
/// view.
#[must_use]
pub fn examiner_group(conclusion: &str) -> String {
    format!(
        "An examiner would conclude: {}",
        super::sentence(conclusion)
    )
}
/// The group of what the examiner's view did not look at.
pub const GROUP_EXAMINER_NOT_CHECKED: &str = "Not checked for the examiner's view";
/// A finding that is a trace.
pub const SEVERITY_CRITICAL: &str = "Critical";
/// A finding that may be one.
pub const SEVERITY_WARN: &str = "Warning";
/// A finding that is a note, not a trace.
pub const SEVERITY_NOTE: &str = "Note";
/// Something a run or a scan did not look at.
pub const NOT_CHECKED: &str = "Not checked";

/// What a verify of `checks` checks that found nothing says: no proof, as
/// the CLI says too.
#[must_use]
pub fn verify_secure(checks: usize, deep: bool) -> String {
    let scan = if deep { "deep" } else { "standard" };
    format!(
        "A {scan} scan of {} found no known trace. This is not proof that there is none.",
        count(checks, "check", "checks")
    )
}

/// What a verify that found `n` possible traces says.
#[must_use]
pub fn possible_traces(n: usize) -> String {
    format!(
        "Verify found {}. {} what it is and how to deal with it.",
        count(n, "possible trace", "possible traces"),
        each_says(n)
    )
}

/// What a verify that found `n` traces says.
#[must_use]
pub fn traces_found(n: usize) -> String {
    format!(
        "Verify found {} that a hidden session can leave. {} what it is and how to deal with \
         it.",
        count(n, "trace", "traces"),
        each_says(n)
    )
}

fn each_says(n: usize) -> &'static str {
    if n == 1 { "It says" } else { "Each one says" }
}

/// The row that opens Rehearsal, and its page's title.
pub const REHEARSAL: &str = "Rehearsal";

/// A scan that read `n` disks of `bytes` in full and found nothing.
#[must_use]
pub fn passed(n: usize, bytes: u64) -> String {
    format!(
        "The test words are not on the {} this scan read in full ({}).",
        count(n, "disk", "disks"),
        size(bytes)
    )
}

/// What a kind of place the test words go into is called.
#[must_use]
pub fn channel(kind: &str) -> &str {
    match kind {
        "overlay-file" => "File in a system folder",
        "home-file" => "File in your home",
        "recent-files" => "Recent files list",
        "system-log" => "System log",
        "process-cmdline" => "Command line of a program",
        "notification" => "Desktop notification",
        other => other,
    }
}

/// `n` of a thing, in the right number.
#[must_use]
pub fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// A size as the window writes one: decimal units with a space, a decimal
/// under 10.
#[must_use]
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["kB", "MB", "GB", "TB", "PB"];
    if bytes < 1000 {
        return format!("{bytes}\u{a0}B");
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64 / 1000.0;
    let mut unit = 0;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    // A space that keeps the number and its unit on one line.
    if value < 10.0 {
        format!("{value:.1}\u{a0}{}", UNITS[unit])
    } else {
        format!("{value:.0}\u{a0}{}", UNITS[unit])
    }
}

/// The row that opens the entry by kexec, and its page's title.
pub const KEXEC: &str = "Enter by Restart";
/// What it does, under its row.
pub const KEXEC_ROW: &str = "Check this computer, then shut it down and start the volume's \
     system (preview).";
/// What its page says.
pub const KEXEC_WHAT: &str = "Runs nails activate from the volume. Check runs every check \
     up to the question and stops there; like the command, it mutes this system's crash stores, \
     stops a crash reporter (abrt) where one runs, and refreshes crypt layers that open by \
     token. Enter asks the same question the command asks, then closes the volume and shuts \
     this system down.";
/// The action that runs the checks alone.
pub const KEXEC_CHECK: &str = "Check";
/// The action that runs the checks and asks.
pub const KEXEC_ENTER: &str = "Enter\u{2026}";
/// While the checks run.
pub const KEXEC_CHECKING: &str = "Checking this computer";
/// While the entry runs after the answer.
pub const KEXEC_ENTERING: &str = "Closing the volume and shutting down";
/// The question's title.
pub const KEXEC_QUESTION: &str = "Shut Down and Enter?";
/// Its button.
pub const KEXEC_CONFIRM: &str = "Shut Down and Enter";
/// Every check up to the question passed; nothing was closed.
pub const KEXEC_CHECKED: &str = "Every check passed";
/// What that means.
pub const KEXEC_CHECKED_WHAT: &str = "Nothing was closed and nothing shut down. The volume \
     is still open.";
/// The entry refused.
pub const KEXEC_REFUSED: &str = "Refused";
/// The answer was no, or the plan was withdrawn.
pub const KEXEC_NOT_CONFIRMED: &str = "Not confirmed. The volume is still open.";
/// The entry handed over.
pub const KEXEC_HANDED: &str = "Shutting down";
/// What that means.
pub const KEXEC_HANDED_WHAT: &str = "This system shuts down now and the volume's system starts.";
/// The group of refusals.
pub const GROUP_REFUSALS: &str = "Refusals";
/// The group of the program's other lines.
pub const GROUP_KEXEC_LINES: &str = "What it said";
/// The line in place of the `count` lines before the ones shown.
#[must_use]
pub fn earlier_lines(count: usize) -> String {
    if count == 1 {
        "1 earlier line is not shown.".to_string()
    } else {
        format!("{count} earlier lines are not shown.")
    }
}
/// The row in place of `count` rows a page has no room for.
#[must_use]
pub fn more_rows(count: usize) -> String {
    if count == 1 {
        "1 more is not shown.".to_string()
    } else {
        format!("{count} more are not shown.")
    }
}
/// How to see every row: with `command` of the engine.
#[must_use]
pub fn list_all(engine: Option<&Path>, command: &str) -> String {
    format!(
        "To list them all, open a terminal and run: {}",
        launch::sudo_line(engine, command)
    )
}
/// The helper went after a yes, and nobody can say how far that came.
pub const KEXEC_CUT_OFF: &str = "Wait a Moment";
/// The yes was to the entry.
pub const KEXEC_CUT_OFF_ENTERING: &str = "The window lost its connection to NAILS after your \
     yes, so this system is shutting down now or the entry stopped and it stays on.";
/// What to do about it, and when.
pub const KEXEC_CUT_OFF_STILL_HERE: &str = "If this page is still here after five minutes, \
     hold the power button until the computer is off.";
/// The yes was to the unload.
pub const KEXEC_CUT_OFF_CANCELLING: &str = "The window lost its connection to NAILS after your \
     yes, so this computer is powering off now or the unload stopped and it stays on.";
/// The word of a refusal the window does not know.
pub const UNKNOWN_REFUSAL: &str = "Unknown refusal";
/// The word of a refusal.
pub const REFUSED_WORD: &str = "Refused";

/// A refusal's message: its text and its identifier.
#[must_use]
pub fn kexec_refusal(id: &str, text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let first = chars
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_default();
    format!("{first}{} ({id})", chars.as_str())
}

/// A refusal with no line the window could read: its exit code.
#[must_use]
pub fn kexec_failed(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("nails ended with code {code}."),
        None => "nails was ended by a signal.".to_string(),
    }
}

/// The action that unloads a kernel an entry left loaded.
pub const KEXEC_CANCEL: &str = "Unload and Power Off\u{2026}";
/// Its question.
pub const KEXEC_CANCEL_QUESTION: &str = "Unload the Loaded Kernel and Power Off?";
/// What it says.
pub const KEXEC_CANCEL_WHAT: &str = "A kernel an earlier entry left loaded may hold the volume's \
     keys. This unloads it and powers this computer off at once, with no orderly shutdown: \
     unsaved work is lost.";
/// Its button.
pub const KEXEC_CANCEL_CONFIRM: &str = "Unload and Power Off";
/// While it runs.
pub const KEXEC_CANCELLING: &str = "Unloading and powering off";

/// An Unload found no kernel loaded.
pub const KEXEC_NOTHING_LOADED: &str = "No kernel was loaded";
/// What that means.
pub const KEXEC_NOTHING_LOADED_WHAT: &str = "Nothing was unloaded and this computer stays on. \
     The volume is still open.";
/// The keys may be in memory, or a power-off did not happen.
pub const KEXEC_SWITCH_OFF: &str = "Switch This Computer Off Now";
/// What to do.
pub const KEXEC_SWITCH_OFF_WHAT: &str = "Hold the power button until this computer is off. The \
     running kernel may hold the volume's keys, and its power-off did not happen.";
/// The word of a line that says to switch off by hand.
pub const SWITCH_OFF_WORD: &str = "Switch off";
/// An answer that carried neither a result nor a reason.
pub const NO_RESULT: &str = "The helper gave no result.";
/// The row that opens the page of the volume's setup, and that page's title.
pub const KEXEC_INIT: &str = "Install the Volume's System";
/// What it does, under its row.
pub const KEXEC_INIT_ROW: &str = "Install a NixOS configuration's system onto the volume, once, \
     before the first Enter by Restart (preview). This runs in a terminal.";
/// What its page says.
pub const KEXEC_INIT_WHAT: &str = "This step runs in a terminal because it asks for a password \
     for each account of the new system. It builds the configuration's system into the volume's \
     own Nix store, which can take a long while. The configuration is the flake's absolute folder \
     on the volume, #, and its name, such as /mnt/data/nixos#laptop.";

/// The line that installs a configuration from a terminal with `engine`.
#[must_use]
pub fn install_from_terminal(engine: Option<&Path>) -> String {
    format!(
        "Open a terminal and run: {}",
        launch::sudo_line(engine, "init <flake folder>#<configuration>")
    )
}

/// The group of what `status` said.
pub const GROUP_KEXEC_STATUS: &str = "Last Entry";
/// While `status` runs.
pub const KEXEC_READING_STATUS: &str = "Reading the entry journal";
/// What to do about a kernel left loaded.
pub const KEXEC_STATUS_LOADED_FIX: &str = "It may hold the volume's keys. Use Unload and Power \
     Off, which powers this computer off.";
/// What to do after an entry that did not arrive.
pub const KEXEC_STATUS_NO_ARRIVAL_FIX: &str = "If the sentence names a kernel release, enter \
     with it typed into the kernel field; if no earlier entry arrived, check the volume's system \
     first.";
/// What to do on a trial entry, as the program's own notes say it.
pub const KEXEC_TRIAL_FIX: &str = "If the screen stays dark after the restart, wait: the \
     computer turns off by itself within about ten minutes, or after two hours at the latest \
     when an update or an SELinux relabel is waiting. Do not hold the power button before that.";
/// The field of `--kernel`.
pub const FIELD_KEXEC_KERNEL: &str = "Kernel release (optional)";
/// The line under it.
pub const KEXEC_KERNEL_HINT: &str = "Empty for the volume's default kernel, or a release such \
     as 6.12.30";
/// The line under it when the window would not send it.
pub const KEXEC_KERNEL_NOT_TAKEN: &str = "Not a release nails takes: printable \
     characters, no '/', not starting with '-'";

/// The status could not be read: `why`.
#[must_use]
pub fn kexec_status_unread(why: &str) -> String {
    format!(
        "The entry journal could not be read: {}",
        crate::text::sentence(why)
    )
}

/// The row that copies the running system onto the volume, and its title.
pub const KEXEC_CLONE: &str = "Copy This System onto the Volume";
/// What it does, under its row.
pub const KEXEC_CLONE_ROW: &str = "Copy this Debian, Ubuntu, Fedora or Arch system onto the \
     volume, once, before the first Enter by Restart (preview).";
/// What its page says.
pub const KEXEC_CLONE_WHAT: &str = "Runs nails init --clone from the volume: it copies \
     this system onto the volume and gives the copy's accounts a new password. It can take a \
     long while.";
/// The action that asks first.
pub const KEXEC_CLONE_ACTION: &str = "Copy\u{2026}";
/// Its question.
pub const KEXEC_CLONE_QUESTION: &str = "Copy This System onto the Volume?";
/// Its button.
pub const KEXEC_CLONE_CONFIRM: &str = "Copy";
/// While it runs.
pub const KEXEC_COPYING: &str = "Copying this system onto the volume";
/// It ended with code 0.
pub const KEXEC_CLONE_DONE: &str = "The volume holds a copy of this system";
/// It did not.
pub const KEXEC_CLONE_FAILED: &str = "Not copied";
/// The field of `--with`.
pub const FIELD_KEXEC_WITH: &str = "Also copy (optional)";
/// The line under it.
pub const KEXEC_WITH_HINT: &str = "Any of /opt, /usr/local and /var/lib/sss, separated by spaces";
/// The password field.
pub const FIELD_KEXEC_PASSWORD: &str = "New password of the copy's accounts";
/// The line under it.
pub const KEXEC_PASSWORD_HINT: &str = "The copy keeps none of this system's passwords";
/// The second password field.
pub const FIELD_KEXEC_PASSWORD_AGAIN: &str = "The same again";
/// The line under it when the two differ.
pub const KEXEC_PASSWORDS_DIFFER: &str = "The two passwords differ";

/// What the copy with the folders `with` does.
#[must_use]
pub fn kexec_clone_consequence(with: &[String]) -> String {
    let added = if with.is_empty() {
        String::new()
    } else {
        format!(" It adds {}.", with.join(", "))
    };
    format!(
        "nails copies this system onto the volume and sets the new password for the \
         copy's accounts.{added} What it cannot keep off this computer is listed in the kexec \
         preview's guide: read it first."
    )
}

/// While the swap check runs, or before it answered.
pub const KEXEC_SWAP_CHECKING: &str = "Checking for swap on a disk before a password is taken";
/// The swap check refused.
pub const KEXEC_SWAP_REFUSED: &str = "Swap on a disk could keep the password on this computer's \
     disk, so the window takes none. Turn the swap off, then open this page again.";
/// The group of the swap check's refusal.
pub const GROUP_KEXEC_SWAP: &str = "Swap";
