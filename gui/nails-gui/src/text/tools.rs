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

/// Back to the main page, from a tool's.
pub const BACK: &str = "Back";
/// A step not reached yet.
pub const STEP_NEXT: &str = "Next";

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
/// What a rehearsal is for.
pub const REHEARSAL_WHAT: &str =
    "Test that a hidden session leaves nothing on this computer's disk.";
/// The first step of a rehearsal.
pub const STEP_PLANT: &str = "Plant test words in a hidden session";
/// The second.
pub const STEP_END: &str = "End that session as usual";
/// The third.
pub const STEP_SCAN: &str = "Scan this computer's disks for the test words";
/// While the rehearsal is read.
pub const READING_REHEARSAL: &str = "Reading the rehearsal";
/// The action that plants the test words.
pub const PLANT: &str = "Plant Test Words";
/// The field that names the account the test words are planted for
/// (`rehearse plant --user`).
pub const FIELD_ACCOUNT: &str = "For account";
/// The line under it.
pub const ACCOUNT_HINT: &str = "Leave it empty to plant for your own account";
/// The line under it when what it holds is no account's name, which the
/// engine would refuse unread.
pub const ACCOUNT_NOT_A_NAME: &str =
    "An account's name has no slash, colon or control character, and at most 256 bytes.";
/// While they are planted.
pub const PLANTING: &str = "Planting the test words";
/// The action that scans for them.
pub const SCAN: &str = "Scan for Test Words";
/// The same, once a scan ran.
pub const SCAN_AGAIN: &str = "Scan Again";
/// The row of the rehearsal's page that opens the scan of other disks or of
/// images (`rehearse scan --device`, `--offline --image`).
pub const SCAN_OTHER_ROW: &str = "Scan Other Disks\u{2026}";
/// The line under it.
pub const SCAN_OTHER_ROW_WHAT: &str = "Disks you name, or disk images, instead of this \
     computer's mounted disks";
/// The page that scans them.
pub const SCAN_OTHER: &str = "Scan Other Disks";
/// The action that scans in the session that planted the test words
/// (`rehearse scan --allow-same-boot`): it asks first.
pub const SCAN_SAME_BOOT: &str = "Scan in This Session\u{2026}";
/// The question before it.
pub const SAME_BOOT_QUESTION: &str = "Scan in This Session?";
/// What it says.
pub const SAME_BOOT_WHAT: &str = "A scan in the session that planted the test words proves \
     little: what the session wrote may not have reached the disk yet.";
/// That it holds once.
pub const SAME_BOOT_ONCE: &str = "This is allowed for this scan only.";
/// The button that scans.
pub const SAME_BOOT_CONFIRM: &str = "Scan";
/// What it does.
pub const SCAN_OTHER_WHAT: &str = "Scan the disks you name, or images of them, for the test \
     words, instead of this computer's mounted disks.";
/// The switch to images (`--offline`).
pub const SWITCH_IMAGES: &str = "Scan images";
/// The line under it.
pub const IMAGES_WHAT: &str = "Disk images or devices named below, instead of this computer's \
     mounts";
/// The field of the disk (`--device`).
pub const FIELD_DISK_SCAN: &str = "Disk";
/// The line under it.
pub const DISK_SCAN_HINT: &str = "A disk or partition by its full path, such as /dev/sdb";
/// The same, while it is empty: the scan needs one.
pub const DISK_SCAN_NEEDED: &str = "Name a disk or partition by its full path, such as /dev/sdb.";
/// The field of the image (`--image`).
pub const FIELD_IMAGE: &str = "Image";
/// The line under it.
pub const IMAGE_HINT: &str = "An image or device by its full path, such as /srv/decoy.raw";
/// The same, while it is empty: the switch needs one.
pub const IMAGE_NEEDED: &str = "Name an image by its full path, such as /srv/decoy.raw.";
/// The field of the file the test words' token is read from
/// (`--token-file`).
pub const FIELD_TOKEN_FILE: &str = "Token file";
/// The line under it.
pub const TOKEN_FILE_HINT: &str = "Optional: read the token from this file instead of the \
     hidden volume";
/// The field of where each disk's read stops (`--max-bytes`).
pub const FIELD_STOP_AFTER: &str = "Stop after (MB)";
/// The line under it.
pub const STOP_AFTER_HINT: &str = "Optional: stop reading each disk after this many megabytes";
/// The line under a field whose path is no full path.
pub const PATH_NOT_ABSOLUTE: &str = "Give the full path, starting with /.";
/// The same, for the megabytes.
pub const STOP_AFTER_NOT_A_NUMBER: &str = "Give a whole number of megabytes, or leave it empty.";
/// While a scan runs.
pub const SCANNING: &str = "Scanning";
/// What runs meanwhile.
pub const READING_DISKS: &str = "Reading this computer's disks";
/// How long a scan takes.
pub const SCAN_HOW_LONG: &str = "Each disk is read in full, which can take a long time.";
/// The action that removes the rehearsal.
pub const REMOVE_TEST_WORDS: &str = "Remove Test Words";
/// While it is removed.
pub const REMOVING: &str = "Removing the test words";
/// The test words were planted.
pub const PLANTED: &str = "Test Words Planted";
/// What comes after the plant.
pub const AFTER_PLANT: &str = "Next, end this session as usual with Deactivate\u{2026} on the main \
     page. In your next hidden session, open Rehearsal again and scan.";
/// A rehearsal opened on the decoy with nothing planted.
pub const REHEARSAL_STARTS_HIDDEN: &str =
    "Rehearsals start in a hidden session. Activate first, then open Rehearsal there.";
/// A rehearsal whose test words wait for their scan, in a hidden session.
pub const REHEARSAL_PLANTED: &str = "The test words are planted. Scan for them in a hidden \
     session after the one that planted them.";
/// The same, on the decoy.
pub const REHEARSAL_PLANTED_DECOY: &str = "The test words are planted. Scan for them now.";
/// A rehearsal that was scanned before.
pub const REHEARSAL_SCANNED: &str = "A scan has run. Scan again whenever you want.";
/// A plant that could not run.
pub const PLANT_FAILED: &str = "Test Words Not Planted";
/// A scan that could not run: never the verdict of the scan before it.
pub const SCAN_FAILED: &str = "Scan Could Not Run";
/// A reset that could not run.
pub const REMOVE_FAILED: &str = "Test Words Not Removed";
/// A scan refused in the session that planted the test words.
pub const REHEARSAL_SAME_SESSION: &str = "The test words were planted in this session, so a scan \
     here could miss what has not reached the disk yet. End this session first, then scan in \
     your next hidden session.";
/// The rehearsal was removed.
pub const TEST_WORDS_REMOVED: &str = "Test Words Removed";
/// What that means.
pub const REHEARSAL_GONE: &str = "The rehearsal is gone from the hidden volume.";
/// The group of the places the test words went.
pub const GROUP_PLANTED: &str = "Planted";
/// One of them.
pub const PLANTED_WORD: &str = "Planted";
/// A place they did not go.
pub const NOT_PLANTED: &str = "Not planted";
/// The group of what was removed.
pub const GROUP_REMOVED: &str = "Removed";
/// One of them.
pub const REMOVED_WORD: &str = "Removed";

/// The test words were found.
pub const TEST_WORDS_FOUND: &str = "Test Words Found";
/// A scan whose disks can hide the test words.
pub const NOT_A_CLEAN_RESULT: &str = "Not a Clean Result";
/// A scan that could not read every disk in full.
pub const SCAN_INCOMPLETE: &str = "Scan Incomplete";
/// A scan the engine did not call clean, for a reason the window does not
/// read.
pub const NOT_CLEAN_UNEXPLAINED: &str =
    "The test words were not found, but the scan did not end as a clean result.";
/// A scan in the session that planted the test words that found none: it
/// proves little, so it is no pass.
pub const NOT_CLEAN_SAME_SESSION: &str = "The test words were not found, but this scan ran in \
     the session that planted them, which may not have written them to the disk yet: end this \
     session and scan from a later one for a result.";
/// A scan that read every disk in full and found nothing.
pub const PASSED: &str = "Passed";
/// The group of what a scan did not check, first on every result but one
/// that found the test words.
pub const GROUP_NOT_CHECKED_SCAN: &str = "Not checked by this scan";
/// The group of the disks a scan read.
pub const GROUP_DISKS: &str = "Disks";
/// The group of the places the test words never went.
pub const GROUP_NOT_TESTED: &str = "Not tested, because the test words were never planted there";
/// A disk where the test words were found.
pub const FOUND_WORD: &str = "Found";
/// A disk read in full, with nothing found.
pub const READ_WORD: &str = "Read";
/// A disk not read in full.
pub const INCOMPLETE_WORD: &str = "Incomplete";
/// A place the test words never went.
pub const NOT_TESTED: &str = "Not tested";

/// Where the test words were found first.
#[must_use]
pub fn test_words_found(device: &str, offset: u64) -> String {
    format!(
        "The test words are on this computer's disk ({device}, byte {offset}). Do not rely on \
         hidden sessions on this computer until you know why."
    )
}

/// A scan of which `n` disks can hide the test words.
#[must_use]
pub fn blind_spots(n: usize) -> String {
    format!(
        "The test words were not found, but {} can hide them from this scan, so {} not checked.",
        count(n, "disk", "disks"),
        if n == 1 { "it was" } else { "they were" }
    )
}

/// A scan of which `n` disks could not be read in full.
#[must_use]
pub fn incomplete(n: usize) -> String {
    format!(
        "{} could not be read completely. The test words were not found on what was read.",
        sentence_start(&count(n, "disk", "disks"))
    )
}

/// A scan that read `n` disks of `bytes` in full and found nothing.
#[must_use]
pub fn passed(n: usize, bytes: u64) -> String {
    format!(
        "The test words are not on the {} this scan read in full ({}).",
        count(n, "disk", "disks"),
        size(bytes)
    )
}

/// The test words, planted in `n` places.
#[must_use]
pub fn planted_in(n: usize) -> String {
    format!(
        "The test words are planted in {} of this hidden session.",
        count(n, "place", "places")
    )
}

/// The line that removes the test words of `engine`'s rehearsal on the
/// decoy, where the engine removes them (no window opens there in this
/// release).
#[must_use]
pub fn remove_on_decoy(engine: Option<&std::path::Path>) -> String {
    format!(
        "Once you are done, remove the test words on the decoy, with the hidden volume mounted: \
         {}",
        crate::launch::sudo_line(engine, "rehearse reset")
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

/// A path or place as the engine names it, with the stand-in for the test
/// words in the window's words.
#[must_use]
pub fn without_canary(location: &str) -> String {
    location.replace("<canary>", "(test words)")
}

/// The row that opens Discard Hidden Changes, and its page's title.
pub const DISCARD: &str = "Discard Hidden Changes";
/// What a discard does.
pub const DISCARD_WHAT: &str = "Delete what hidden sessions changed in a folder, so the next \
     hidden session sees this computer's own copy of it.";
/// The field for the folder.
pub const FIELD_FOLDER: &str = "Folder";
/// What it takes.
pub const FOLDER_HINT: &str = "The folder's full path, such as /etc/apt";
/// A folder that is no full path.
pub const FOLDER_NOT_ABSOLUTE: &str = "Give the folder's full path, starting with /.";
/// The action that asks for the plan; the question follows.
pub const DISCARD_ACTION: &str = "Discard\u{2026}";
/// The question before a discard.
pub const DISCARD_QUESTION: &str = "Discard Hidden Changes?";
/// The heading of the list of what a discard deletes.
pub const DISCARD_LIST: &str = "Deleted from the hidden volume:";
/// What a discard of /nix does besides.
pub const DISCARD_NIX: &str = "Discarding /nix also drops the hidden Nix database and store paths.";
/// The button that deletes.
pub const DELETE: &str = "Delete";
/// While the plan is made.
pub const LOOKING_AT_CHANGES: &str = "Looking at the hidden changes";
/// While the apply deletes.
pub const DELETING: &str = "Deleting the hidden changes";
/// The hidden changes were deleted.
pub const DISCARDED: &str = "Hidden Changes Discarded";
/// A discard that failed.
pub const DISCARD_FAILED: &str = "Discard Failed";
/// A discard the engine refused before it changed anything.
pub const NOT_DISCARDED: &str = "Hidden Changes Not Discarded";
/// The group of what a discard deleted.
pub const GROUP_DELETED: &str = "Deleted";
/// One of them.
pub const DELETED_WORD: &str = "Deleted";

/// What a discard of `target` deletes, and what follows.
#[must_use]
pub fn discard_consequence(target: &str) -> String {
    format!(
        "Every hidden change in {target} is deleted for good. The next hidden session sees this \
         computer's own {target}."
    )
}

/// The prompt of the word a discard of `target` asks for: the folder
/// itself, and for a home what goes with it.
#[must_use]
pub fn discard_type(target: &str, holds_a_home: bool) -> String {
    if holds_a_home {
        format!("Type {target} to delete every hidden change in it, your files there included")
    } else {
        format!("Type {target} to delete every hidden change in it")
    }
}

/// What follows a discard of `target`.
#[must_use]
pub fn discarded(target: &str) -> String {
    format!("The next hidden session sees this computer's own {target}.")
}

/// A discard of `target` with nothing to delete.
#[must_use]
pub fn nothing_to_discard(target: &str) -> String {
    format!("Hidden sessions changed nothing in {target}, so nothing was deleted.")
}

/// The row that opens Set Up Hidden Volume, and its page's title.
pub const SET_UP: &str = "Set Up Hidden Volume";
/// What it does, under its row.
pub const SET_UP_ROW: &str = "Write the folders and the settings file NAILS needs.";
/// The action that asks for the plan; the question follows.
pub const SET_UP_ACTION: &str = "Set Up\u{2026}";
/// The second action of a set up the engine refused for a hidden volume on
/// this computer's storage (`init --allow-decoy-storage`): it asks first.
pub const ALLOW_FOR_SET_UP: &str = "Allow for This Set Up\u{2026}";
/// Its question.
pub const ALLOW_FOR_SET_UP_QUESTION: &str = "Allow for This Set Up?";
/// The same for a discard (`discard --allow-decoy-storage`).
pub const ALLOW_FOR_DISCARD: &str = "Allow for This Discard\u{2026}";
/// Its question.
pub const ALLOW_FOR_DISCARD_QUESTION: &str = "Allow for This Discard?";
/// What either says after the refusal: what is written there, wherever the
/// refusal says that is, and that it holds once.
pub const STORAGE_ONCE: &str = "Everything written there lands on that storage, where an \
     examination can find it. This is allowed for this one plan only.";

/// The tool of the options the checks and the activation take.
pub const ACTIVATION_OPTIONS: &str = "Activation Options";
/// The line under its row.
pub const ACTIVATION_OPTIONS_ROW: &str = "Which system the hidden session runs";
/// What its page says.
pub const ACTIVATION_OPTIONS_WHAT: &str = "These hold for the checks and the activation this \
     window runs, until it closes.";
/// The switch to this computer's system (`--overlay-only`).
pub const SWITCH_OVERLAY_ONLY: &str = "Use this computer's system";
/// The line under it.
pub const OVERLAY_ONLY_WHAT: &str = "Run the decoy's own system in the hidden session; no hidden \
     NixOS system is built";
/// The field of the flake (`--nixos-flake`).
pub const FIELD_FLAKE: &str = "NixOS flake";
/// The line under it.
pub const FLAKE_HINT: &str = "Optional: the flake to build the hidden NixOS system from, \
     instead of the one the settings name";
/// The line under it once it holds what is no flake reference.
pub const FLAKE_NOT_A_REFERENCE: &str = "A flake reference holds no control character.";
/// The fact that names the options while any is set.
pub const FACT_OPTIONS: &str = "Activation options";
/// The option of this computer's system, as the fact names it.
pub const OPTION_OVERLAY_ONLY: &str = "this computer's own system";
/// What the activation's question says of the options set.
#[must_use]
pub fn activation_options(options: &str) -> String {
    format!("{FACT_OPTIONS}: {options}.")
}
/// The option of a flake, as the fact names it.
#[must_use]
pub fn option_flake(flake: &str) -> String {
    format!("the NixOS flake {flake}")
}
/// The switch of the hidden NixOS layout (off: `--no-hardware-config`).
pub const SWITCH_LAYOUT: &str = "Lay out hidden NixOS";
/// The line under it.
pub const LAYOUT_WHAT: &str = "The hidden NixOS system's layout on the volume, seeded from a \
     hardware configuration";
/// The field of the file it is seeded from (`--hardware-config`).
pub const FIELD_HARDWARE_CONFIG: &str = "Hardware configuration";
/// The line under it.
pub const HARDWARE_CONFIG_HINT: &str = "The file to seed it from. Left empty, NixOS seeds it \
     from /etc/nixos/hardware-configuration.nix, and another system lays out none";
/// The line under it once what it holds is no full path.
pub const HARDWARE_CONFIG_NOT_ABSOLUTE: &str = "Give the file's full path, starting with /, or \
     leave it empty.";
/// The question before a set up.
pub const SET_UP_QUESTION: &str = "Set Up the Hidden Volume?";
/// The button that sets it up.
pub const SET_UP_CONFIRM: &str = "Set Up";
/// While the plan is made.
pub const CHECKING_VOLUME: &str = "Checking the hidden volume";
/// While the apply writes.
pub const SETTING_UP: &str = "Setting up the hidden volume";
/// The hidden volume was set up.
pub const SET_UP_DONE: &str = "Hidden Volume Set Up";
/// The step after it.
pub const SET_UP_NEXT: &str = "Go back to check this computer again before you activate.";
/// A set up that was refused or failed.
pub const SET_UP_FAILED: &str = "Hidden Volume Not Set Up";
/// The group of what a set up wrote.
pub const GROUP_LAYOUT: &str = "On the hidden volume";
/// A part it made.
pub const CREATED_WORD: &str = "Created";
/// A part that was there.
pub const ALREADY_THERE: &str = "Already there";
/// The group of what the person should know about it.
pub const GROUP_NOTES: &str = "Notes";

/// What a set up of the hidden volume at `root` does.
#[must_use]
pub fn set_up_what(root: &str) -> String {
    format!(
        "Write the folders, the settings file and the record NAILS needs on the hidden volume at \
         {root}, where they are missing."
    )
}

/// The question's consequence line for the hidden volume at `root`.
#[must_use]
pub fn set_up_consequence(root: &str) -> String {
    format!(
        "NAILS writes its folders, a settings file and a record on the hidden volume at {root}, \
         where they are missing. A settings file or record that is there already stays as it is."
    )
}

/// The line for a set up that also writes the hidden NixOS configuration from
/// `hardware`.
#[must_use]
pub fn set_up_nixos(hardware: &str) -> String {
    format!("It also writes the hidden NixOS configuration, based on {hardware}.")
}

/// What follows a set up of the hidden volume at `root`.
#[must_use]
pub fn set_up_done(root: &str) -> String {
    format!("The hidden volume at {root} has what NAILS needs.")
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

fn sentence_start(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// The row that opens the entry by kexec, and its page's title.
pub const KEXEC: &str = "Enter by Restart";
/// What it does, under its row.
pub const KEXEC_ROW: &str = "Check this computer, then shut it down and start the volume's \
     system (preview).";
/// What its page says.
pub const KEXEC_WHAT: &str = "Runs nails-kexec activate from the volume. Check runs every check \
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
        Some(code) => format!("nails-kexec ended with code {code}."),
        None => "nails-kexec was ended by a signal.".to_string(),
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
/// The row that opens the kexec preview's setup, and its page's title.
pub const KEXEC_INIT: &str = "Install the Volume's System";
/// What it does, under its row.
pub const KEXEC_INIT_ROW: &str = "Install a NixOS configuration's system onto the volume, once, \
     before the first Enter by Restart (preview).";
/// What its page says.
pub const KEXEC_INIT_WHAT: &str = "Runs nails-kexec init from the volume: it builds the \
     configuration's system into the volume's own Nix store. It can take a long while.";
/// The action that asks first.
pub const KEXEC_INIT_ACTION: &str = "Install\u{2026}";
/// Its question.
pub const KEXEC_INIT_QUESTION: &str = "Install This System onto the Volume?";
/// Its button.
pub const KEXEC_INIT_CONFIRM: &str = "Install";
/// While it runs.
pub const KEXEC_INSTALLING: &str = "Building and installing the system";
/// It ended with code 0.
pub const KEXEC_INIT_DONE: &str = "The system is installed";
/// It did not.
pub const KEXEC_INIT_FAILED: &str = "Not installed";
/// The field of the configuration.
pub const FIELD_KEXEC_CONFIGURATION: &str = "NixOS configuration";
/// The line under it.
pub const KEXEC_CONFIGURATION_HINT: &str = "The flake's absolute folder, #, and the \
     configuration's name, as /etc/nixos#hidden";
/// The line under it when the window would not send it.
pub const KEXEC_CONFIGURATION_NOT_TAKEN: &str = "Not one nails-kexec takes: an absolute folder of \
     letters, digits and / . _ + -, then #, then a name of letters, digits and . _ -";

/// What the install of `source` does.
#[must_use]
pub fn kexec_init_consequence(source: &str) -> String {
    format!(
        "nails-kexec builds the system of {source} into the volume and installs itself there. \
         Each run adds a generation. What it cannot keep off this computer is listed in the \
         kexec preview's guide: read it first."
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
/// What to do on a trial entry.
pub const KEXEC_TRIAL_FIX: &str = "If the screen stays dark after the restart, wait: the \
     volume's system powers off by itself within ten minutes. Never hold the power button.";
/// The field of `--kernel`.
pub const FIELD_KEXEC_KERNEL: &str = "Kernel release (optional)";
/// The line under it.
pub const KEXEC_KERNEL_HINT: &str = "Empty for the volume's default kernel, or a release such \
     as 6.12.30";
/// The line under it when the window would not send it.
pub const KEXEC_KERNEL_NOT_TAKEN: &str = "Not a release nails-kexec takes: printable \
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
pub const KEXEC_CLONE_WHAT: &str = "Runs nails-kexec init --clone from the volume: it copies \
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
        "nails-kexec copies this system onto the volume and sets the new password for the \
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
