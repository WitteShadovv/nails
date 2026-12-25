// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-only

//! What the lines of `nails activate` say, for the window's page.
//!
//! The program prints for a terminal. Three line shapes are its own:
//!
//! - a refusal, `<text> (<id>)`, with `<id>` one of the identifiers the rules
//!   test pins (`nails-core/tests/core_crate_rules.rs`, `REFUSAL_IDS`);
//! - a kept check, `<name>: refused: <message>` or `<name>: warning:
//!   <message>`, which the line after it may follow with the remedy;
//! - anything else is a note, shown as printed.
//!
//! The page shows each refusal with its identifier, its text and the remedy
//! from [`remedy`]. An identifier the window does not know is shown as the
//! raw line and marked unknown. None of this decides whether the entry
//! passed: only the program's exit code does ([`passed`]). So a line that
//! does not parse, or reads like success, can never turn a refusal into a
//! pass.

/// One line, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A refusal with an identifier the window knows.
    Refusal {
        /// Its identifier.
        id: String,
        /// Its text, as printed.
        text: String,
        /// What to do about it.
        remedy: &'static str,
    },
    /// A line shaped like a refusal whose identifier the window does not
    /// know: the line as printed.
    Unknown(String),
    /// A kept check that refused or warned.
    Check {
        /// The check's name.
        name: String,
        /// Whether it refused (else it warned).
        refused: bool,
        /// Its message.
        message: String,
        /// Its remedy, from the line after it.
        remedy: Option<String>,
    },
    /// A line that says this computer must be switched off by hand now: the
    /// program's power-off did not happen, or the running kernel may hold
    /// the volume's keys.
    SwitchOff(String),
    /// Any other line, as printed.
    Note(String),
}

/// Whether a run passed: its exit code is 0, and nothing else counts.
#[must_use]
pub fn passed(code: Option<i32>) -> bool {
    code == Some(0)
}

/// The refusal identifiers and their remedies. Every identifier the rules
/// test pins is here; a test fails when the two lists differ.
pub const REMEDIES: &[(&str, &str)] = &[
    (
        "cancel",
        "See the text. If it says the power-off did not happen, switch this computer off by hand now with its power button. If it cannot tell whether a kernel is loaded, power off with the power button or with sudo <volume>/nails emergency in a terminal.",
    ),
    (
        "cancelled",
        "The entry was stopped. The volume is still open. Start again when ready.",
    ),
    (
        "clock",
        "The hardware clock did not read or did not move as expected. Make sure nothing holds /dev/rtc0 and that no clock sync runs, then try again. If the clock setting changed between UTC and local time, restart the computer once first.",
    ),
    (
        "clone-busy",
        "The system is changing its own files, for example during an update. Let it finish, then install again. See the text.",
    ),
    (
        "clone-check",
        "The copy was made but could not be checked. See the text, then empty the volume and install again.",
    ),
    (
        "clone-copy",
        "Copying this system onto the volume failed. See the text, then empty the volume and install again.",
    ),
    (
        "clone-image-based",
        "This system is image-based (Silverblue, Kinoite, CoreOS or a bootc image), which the copy does not support. Use a system installed from packages.",
    ),
    (
        "clone-not-empty",
        "The volume already holds other files where the copy would go, and a copy needs an empty one. See the text. Emptying the volume erases its files.",
    ),
    (
        "clone-password",
        "The password for the copy's accounts was not set. Install again with a password that opens no account of this computer, typed twice the same.",
    ),
    (
        "clone-source",
        "This system cannot be copied as it is. See the text.",
    ),
    (
        "close",
        "The volume could not be closed. Close every program that uses it and try again. If it is not mounted any more, close it with cryptsetup close, then open and mount it first.",
    ),
    (
        "close-align",
        "The volume's range on the disk is not aligned as the entry needs. Recreate the volume with aligned offsets.",
    ),
    (
        "copy",
        "The program could not run from a copy in memory. Start it as root from the mounted volume, by its path.",
    ),
    (
        "core-dump",
        "The program could not turn its core dumps off, so a crash could leave its memory on a disk. See the text.",
    ),
    (
        "crash-collector",
        "A crash collector would keep a report on this system's disk. Turn it off and try again. For ACPI ERST, add erst_disable to the kernel command line and restart (see the install guide).",
    ),
    (
        "crash-kernel",
        "A crash kernel is loaded. Unload it and try again.",
    ),
    (
        "crash-reporter",
        "A crash reporter would keep a report on this system's disk. Turn it off and try again.",
    ),
    (
        "crypt-cipher",
        "The volume uses a cipher mode the entry refuses (LRW). Use a volume with another mode.",
    ),
    (
        "crypt-feature",
        "The volume uses a crypt feature the entry cannot carry. Open it without that feature.",
    ),
    (
        "crypt-iv",
        "The volume uses an IV mode the entry cannot carry. Use a volume with another mode.",
    ),
    (
        "crypt-keyring",
        "A crypt layer's key is in the kernel keyring. Open the volume with cryptsetup open --disable-keyring, or run the refresh named in the text in a terminal, then try again.",
    ),
    (
        "deactivate",
        "The power-off through systemd did not start. Switch this computer off by hand with its power button.",
    ),
    (
        "disk-driver",
        "The volume's disk needs a driver the entry cannot load. Use a disk on another controller.",
    ),
    (
        "disk-tunnel",
        "The volume's disk is reached through Thunderbolt or USB4. Plug it into a USB port on another controller.",
    ),
    (
        "display-no-reset",
        "This graphics chip cannot be brought back without a power cycle. The entry cannot run on this computer.",
    ),
    (
        "display-nvidia-only",
        "No connected display is on graphics other than NVIDIA. Set the firmware to hybrid or integrated graphics.",
    ),
    (
        "drive",
        "An NVMe drive could not be identified, could not be opened, or did not answer. See the text, then try again.",
    ),
    (
        "drive-log",
        "An NVMe drive of this computer keeps an event log the volume's settings do not accept. See the text.",
    ),
    (
        "emergency",
        "The immediate power-off did not happen. Switch the computer off by hand.",
    ),
    (
        "end",
        "See the text. If it says the running kernel may hold the volume's keys, or that the power-off did not happen, switch this computer off by hand now with its power button. Otherwise the volume is closed: open and mount it again to try again.",
    ),
    (
        "ending",
        "The session's quick power-off did not happen. Hold the power button until the computer is off.",
    ),
    (
        "firmware-log",
        "The firmware keeps an event log that dates every start. The entry cannot run on this computer.",
    ),
    (
        "guard",
        "The guard's power-off did not happen. Switch the computer off by hand.",
    ),
    (
        "hardware-watchdog",
        "A hardware watchdog is running or kept armed. Stop it and try again.",
    ),
    (
        "init-build",
        "The volume's system could not be built. See the text.",
    ),
    (
        "init-evaluate",
        "Nix did not start or could not evaluate the configuration. Correct the error in the text, in a session or on another computer and with no editor here. Then install again.",
    ),
    (
        "init-install",
        "The volume's system could not be installed. See the text.",
    ),
    (
        "init-jobs",
        "The configuration runs a job on its own that set up cannot name or turn off. See the text. Change the configuration in a session or on another computer, with no editor here.",
    ),
    (
        "init-link-taken",
        "Something is already at the volume's top under the name nails, which init makes its link. Move it aside, then install again.",
    ),
    (
        "init-missing",
        "nails-init is missing beside the program. Copy it onto the volume.",
    ),
    (
        "init-namespace",
        "Set up needs the computer's first namespace. Run it outside containers.",
    ),
    (
        "init-option",
        "The configuration turns on something the volume's system may not have, or a folder to copy too is a link or missing. See the text. Change a configuration in a session or on another computer, with no editor here.",
    ),
    (
        "init-password",
        "A password for the volume's system was not taken. Choose one that opens no account of this computer and type it twice the same.",
    ),
    (
        "init-source",
        "The configuration reference is not one set up takes. See the text.",
    ),
    (
        "init-space",
        "The volume has too little free space to install the system, or it could not be read. See the text.",
    ),
    (
        "init-unfinished",
        "The volume was not set up to the end, or its program at the top was replaced since. On NixOS install the system again. A copy that was stopped must be made again on a new file system. A copy you entered before is complete: put both programs there as docs/kexec-install.md says and do not empty the volume.",
    ),
    (
        "init-version",
        "nails-init on the volume is not the version this program boots. Copy both from one build.",
    ),
    (
        "init-write",
        "Set up could not write to the volume. See the text.",
    ),
    (
        "identity",
        "The network would see the volume's system as another computer, or this computer's network identity could not be read. Run init again, and see the text.",
    ),
    (
        "iommu-off",
        "This system runs without a working IOMMU. Add intel_iommu=on (on AMD amd_iommu=force_isolation) to its kernel command line and turn on VT-d or the IOMMU in the firmware. With AMD graphics on Linux 7.4 or newer, start an older kernel instead, as the text says.",
    ),
    (
        "journal-write",
        "The volume does not take the entry's own record. Mount it read-write, then try again. See the text.",
    ),
    (
        "kept-check",
        "One or more checks of this system refused. Fix each one listed above, then check again.",
    ),
    (
        "kernel-amd-graphics",
        "The volume's kernel would leave this computer's AMD graphics out of the IOMMU. If the volume's system holds another kernel, name its release above. Otherwise install a kernel older than Linux 7.4 there. See the text.",
    ),
    (
        "kernel-header",
        "The volume's kernel could not be read as a kernel. Reinstall it.",
    ),
    (
        "kernel-hook",
        "The volume's programs are not the ones this entry runs, or its power-off hook is not. On NixOS install the system again. In a copy, put both programs there as docs/kexec-install.md says. Do not empty the volume for this: that erases its files.",
    ),
    (
        "kernel-init",
        "The volume's system has no init the entry can start. If the volume holds no system yet, install one. Emptying a volume erases its files.",
    ),
    (
        "kernel-lockdown",
        "Kernel lockdown stands in the way. See the text.",
    ),
    (
        "kernel-lockdown-lsm",
        "The copy's kernel would not start the lockdown module. If the volume's system holds another kernel, name its release above. See the text.",
    ),
    (
        "kernel-modules",
        "The volume's kernel lacks modules the entry needs. See the text.",
    ),
    (
        "kernel-none",
        "No kernel was found on the volume. If it holds no system yet, install one. Otherwise install a kernel in its system. Emptying a volume erases its files.",
    ),
    (
        "kernel-pci-stub",
        "The volume's kernel would let a late NVIDIA device get a driver. Use a kernel that builds pci-stub in. See the text.",
    ),
    (
        "kernel-release",
        "The kernel release asked for is not on the volume, or there is more than one to choose from. Name one that is there.",
    ),
    (
        "kernel-storage",
        "The volume's kernel cannot drive the volume's disk. If the volume's system holds another kernel, name its release above. See the text.",
    ),
    (
        "kernel-unreadable",
        "The volume's kernel could not be read. See the text.",
    ),
    (
        "kexec-disabled",
        "Loading a kernel is turned off on this system. The text names where.",
    ),
    (
        "kexec-limit",
        "A kexec load limit is set on this system. Take kernel.kexec_load_limit_reboot out of its sysctl settings if it is there, then restart.",
    ),
    ("kexec-load", "The kernel did not load. See the text."),
    (
        "kexec-loaded",
        "A kernel an earlier entry left loaded may hold the volume's keys. Use Unload and Power Off, which powers this computer off.",
    ),
    (
        "kexec-target",
        "systemd's power-off units are masked or missing. Unmask poweroff.target and systemd-poweroff.service.",
    ),
    (
        "kexec-unload",
        "The loaded kernel did not unload. Switch the computer off by hand.",
    ),
    (
        "load-kexec",
        "Something on this system loads its own kernel at shutdown. Turn it off and try again.",
    ),
    (
        "memory",
        "The program could not lock its memory. See the text.",
    ),
    (
        "module-missing",
        "A module the entry needs is missing from the volume's kernel. Install the distribution's extra kernel modules for that kernel (on Ubuntu linux-modules-extra-<kernel version>), then try again.",
    ),
    (
        "module-name",
        "A module name could not be read. See the text.",
    ),
    (
        "module-unreadable",
        "A module could not be read. See the text.",
    ),
    (
        "mount-elsewhere",
        "The desktop mounted the volume a second time. Unmount it there, then try again. Turn the automount of encrypted and removable disks off long before the next entry, not now: the change leaves a date.",
    ),
    (
        "network-mode",
        "The volume's system was built without its network setting. Run init again.",
    ),
    (
        "not-confirmed",
        "The entry was not confirmed. The volume is still open.",
    ),
    (
        "nvme-other",
        "Another NVMe drive stands beside the volume's. See the text.",
    ),
    (
        "pid-namespace",
        "The program runs in a container or another process namespace. Run it from the computer itself.",
    ),
    (
        "platform",
        "This computer's system could not be told, or the volume's system holds something the session cannot stop. See the text for what to change on the volume.",
    ),
    (
        "root",
        "The program must run as root. Start the window with sudo.",
    ),
    (
        "selinux",
        "The SELinux setup stands in the way. See the text.",
    ),
    (
        "settings-line",
        "A settings file has a line the entry cannot read. See the text. If it is on the volume, correct it on another computer, with no editor here.",
    ),
    (
        "settings-unreadable",
        "A settings file could not be read. See the text.",
    ),
    (
        "shutdown-blockers",
        "A program blocks the shutdown. Close it and try again.",
    ),
    (
        "shutdown-under-way",
        "A shutdown or sleep is already under way. Wait for it, then try again.",
    ),
    (
        "signals",
        "The program could not set its signals. See the text.",
    ),
    (
        "stack-disk",
        "The volume's disk could not be told. See the text.",
    ),
    (
        "stack-not-crypt",
        "The volume is not dm-crypt over a partition or a whole disk. Use such a volume.",
    ),
    (
        "stack-unreadable",
        "The volume's crypt stack could not be read. See the text.",
    ),
    (
        "storage-attached",
        "A disk that can be unplugged holds media. Unplug it, or eject the disc or virtual CD, then try again.",
    ),
    (
        "storage-unreadable",
        "The attached disks could not be read. See the text.",
    ),
    (
        "tools",
        "busctl or systemctl was not found in the system's directories.",
    ),
    (
        "unit",
        "The window runs in a unit that stops when the terminal closes. Start it by its full path on the volume, as systemd-run --scope sudo <path>/nails gui, or from a console or ssh login.",
    ),
    (
        "unreadable",
        "Something the checks need could not be read. See the text: a check that cannot read refuses.",
    ),
    (
        "update-busy",
        "Something else is at work on the volume. Wait until it ends, then try again.",
    ),
    (
        "update-download",
        "The newest version could not be fetched. Bring the archive and its .minisig file another way and use update --from in a terminal of the session.",
    ),
    (
        "update-nothing",
        "There is nothing to undo, or the next start already goes back to the version before. See the text.",
    ),
    (
        "update-older",
        "Only a newer version is taken. To go back to the one before, use update --undo in a terminal.",
    ),
    (
        "update-placed",
        "The volume has a new version of the programs now. Close this window and open it again from the volume.",
    ),
    (
        "update-signature",
        "The archive is not signed by the project as it is, so it was not used. Fetch it and its .minisig file again.",
    ),
    (
        "update-undo",
        "The update could not be undone. Do what the text says, or mount the volume so that it can be changed and use update --undo again in a terminal.",
    ),
    (
        "update-unfinished",
        "A new version waits on the volume and could not be put in place. Mount the volume so that it can be changed and try again. If it stops here again, use update --undo in a terminal, which takes the update back.",
    ),
    (
        "update-write",
        "The new version could not be laid ready on the volume. Nothing in place has changed. See the text, and free some space there if it is full.",
    ),
    (
        "visible-header",
        "The volume has a header that shows it is encrypted. To accept this, add the line accept-visible-header to etc/nails/kexec.conf on the volume, after a system is copied onto it.",
    ),
    (
        "vmd",
        "Intel VMD drives other disks on this computer, and the volume's disk is not behind it. Turn VMD off in the firmware.",
    ),
    (
        "volume-full",
        "The volume is full. Delete files you no longer need on it, then try again.",
    ),
    (
        "volume-mount",
        "The program does not run from the mounted volume. Mount the volume and start the window from it.",
    ),
    ("watchdog", "A watchdog stands in the way. See the text."),
    (
        "fapolicyd",
        "fapolicyd runs or starts at boot. Turn it off for good, restart, and unlock the volume only after that.",
    ),
    (
        "systemd-version",
        "This system's systemd is too old or did not tell its version. Use a release with systemd 254 or newer.",
    ),
    (
        "terminal-recorded",
        "Something records what this terminal shows, by sudo's settings or a recording program. Turn it off, delete its records, and start again in a new terminal.",
    ),
    (
        "log-accounting",
        "This system keeps dated records of its programs or its disks. Turn what the text names off for good or remove it (process accounting, atop, sysstat). Delete the records it kept, restart, and unlock the volume only after that.",
    ),
    (
        "management-log",
        "This computer has a management controller, which logs every start, and the volume's settings do not accept that. See the text.",
    ),
    (
        "log-audit",
        "An audit daemon writes its records to a disk. Turn it off, restart, delete the records it kept in /var/log/audit, and unlock the volume only after that.",
    ),
    (
        "log-journal",
        "The journal is kept on a disk. Make it volatile, restart, delete the old journal in /var/log/journal, and unlock the volume only after that.",
    ),
    (
        "log-syslog",
        "A syslog daemon takes the system's messages. Turn it and its socket off, restart, delete the files it kept in /var/log, and unlock the volume only after that.",
    ),
    (
        "secret-store",
        "A keyring holds a saved disk passphrase. Remove it from the keyring and try again.",
    ),
    (
        "smartd-log",
        "smartd keeps a record of the drive's counters. Turn its log and saved state off, remove their files, restart, and try again.",
    ),
    (
        "volume-busy",
        "Programs named in the text use the volume, so it cannot be closed. Type cd / in a terminal that stands there and close the others. If the text names this window's own programs, close the window and start from a terminal: sudo <path>/nails activate.",
    ),
    (
        "watch-mark",
        "A program watches the volume's files. Close the window or end the program, then try again.",
    ),
    (
        "media-changed",
        "The disk on that number is not the one listed. Use Look Again, then open it from the new list.",
    ),
    (
        "media-entry",
        "This disk was present when the session started, so it never opens to the session. Use a USB disk or an SD card plugged in after the start.",
    ),
    (
        "media-fixed",
        "This disk is no USB disk and no SD card, so it never opens to the session, even though the system found it after the start. Use a USB disk or an SD card.",
    ),
    (
        "media-empty",
        "This reader holds no card. Put one in, use Look Again, then open it from the new list.",
    ),
    (
        "media-fence",
        "The session's fence did not change, so the disk stays closed. See the text. If it says the power-off returned, switch the computer off by hand now.",
    ),
    (
        "media-identity",
        "That is no disk identity. Use Look Again and open a disk from the list.",
    ),
    (
        "media-partition",
        "That is a partition. Open its whole disk instead.",
    ),
    (
        "media-unreadable",
        "The session's disks could not be read. See the text.",
    ),
    (
        "no-diskseq",
        "This kernel numbers no disk, so no disk can be told from another. Removable media need Linux 5.15 or later in the volume's system.",
    ),
    (
        "not-session",
        "This works only in the session that Enter by Restart started, whose root is the volume.",
    ),
    (
        "media-revoke",
        "The session cannot close a disk again once it is unplugged or its card is changed, so no disk opens. Restart into the volume's system with a nails-init of the same version as its nails, which writes the revocation.",
    ),
    (
        "media-node",
        "The disk is open to the session, but its device node was not made. See the text, then unplug it and plug it in again.",
    ),
];

/// The remedy of the refusal `id`, when the window knows it.
#[must_use]
pub fn remedy(id: &str) -> Option<&'static str> {
    REMEDIES
        .iter()
        .find(|(known, _)| *known == id)
        .map(|(_, remedy)| *remedy)
}

/// The identifier at the end of `line`, `<text> (<id>)`, with the text.
fn refusal_parts(line: &str) -> Option<(&str, &str)> {
    let rest = line.strip_suffix(')')?;
    let open = rest.rfind(" (")?;
    let id = rest.get(open + 2..)?;
    let shaped = !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    shaped.then(|| (rest.get(..open).unwrap_or_default(), id))
}

/// A kept check's line: its name, whether it refused, and its message.
fn check_parts(line: &str) -> Option<(&str, bool, &str)> {
    let (name, rest) = line.split_once(": ")?;
    let named = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !named {
        return None;
    }
    if let Some(message) = rest.strip_prefix("refused: ") {
        return Some((name, true, message));
    }
    rest.strip_prefix("warning: ")
        .map(|message| (name, false, message))
}

/// What `status` says when a kernel is loaded (`journal.rs`; a test reads
/// the source).
pub const STATUS_LOADED: &str = "A kernel is loaded";

/// What `status` says when none is.
pub const STATUS_NOT_LOADED: &str = "No kernel is loaded.";

/// How `status` and `activate` begin the sentence of a last start that did
/// not reach its session, or left no record of it.
pub const STATUS_NO_ARRIVAL: [&str; 1] = ["The last start did not finish"];

/// How `activate` begins the sentence of an entry on a kernel and firmware
/// no earlier entry arrived with.
pub const TRIAL: &str = "First start with this kernel and firmware";

/// What `nails` prints when its power-off returned (`power.rs`, and
/// the guard's verb); a test reads the program's source for it.
pub const POWER_OFF_FAILED: &str = "the power-off did not happen";

/// What `nails` prints from the final load on, when the running kernel
/// may hold the keys (`finish.rs`); a test reads the source for it.
pub const KEYS_IN_MEMORY: &str = "may hold the volume's keys";

/// The controls a remedy names, as "Use <Control>": each text after a
/// "Use " that starts with a capital letter ("Use a volume" names none).
#[must_use]
pub fn named_controls(remedy: &str) -> Vec<&str> {
    remedy
        .split("Use ")
        .skip(1)
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_uppercase()))
        .collect()
}

/// Read the lines of `nails init`, which carry Nix's and the
/// builders' own output: only a refusal with an identifier the window knows
/// is read as one; every other line, whatever it looks like, is a note.
#[must_use]
pub fn read_init(lines: &[String]) -> Vec<Line> {
    lines
        .iter()
        .map(|line| {
            let known = refusal_parts(line).and_then(|(text, id)| Some((text, id, remedy(id)?)));
            match known {
                Some((text, id, remedy)) => Line::Refusal {
                    id: id.to_string(),
                    text: text.to_string(),
                    remedy,
                },
                None => Line::Note(line.clone()),
            }
        })
        .collect()
}

/// Whether `line` says the keys may be in memory or the power-off did not
/// happen: then the only safe step is to switch the computer off by hand.
#[must_use]
pub fn says_switch_off(line: &str) -> bool {
    line.contains(POWER_OFF_FAILED) || line.contains(KEYS_IN_MEMORY)
}

/// Whether any of `lines` says so ([`says_switch_off`]).
#[must_use]
pub fn switch_off(lines: &[String]) -> bool {
    lines.iter().any(|line| says_switch_off(line))
}

/// The start of the line under a refusal or a check that says how to fix it.
pub const FIX: &str = "fix: ";

/// Read `lines`, in order. A kept check takes the [`FIX`] line under it as
/// its remedy. A refusal the window knows has the window's own remedy, which
/// names the window's controls, so its line is left out; one it does not know
/// keeps the line's words.
#[must_use]
pub fn read(lines: &[String]) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    for line in lines {
        if let Some(fix) = line.trim_start().strip_prefix(FIX) {
            match out.last_mut() {
                Some(Line::Check {
                    remedy: slot @ None,
                    ..
                }) => *slot = Some(fix.to_string()),
                Some(Line::Refusal { .. }) => {}
                Some(Line::Unknown(said)) => {
                    said.push_str(". Fix: ");
                    said.push_str(fix);
                }
                _ => out.push(Line::Note(line.clone())),
            }
            continue;
        }
        if let Some((name, refused, message)) = check_parts(line) {
            out.push(Line::Check {
                name: name.to_string(),
                refused,
                message: message.to_string(),
                remedy: None,
            });
            continue;
        }
        if let Some((text, id)) = refusal_parts(line) {
            out.push(match remedy(id) {
                Some(remedy) => Line::Refusal {
                    id: id.to_string(),
                    text: text.to_string(),
                    remedy,
                },
                None => Line::Unknown(line.clone()),
            });
            continue;
        }
        if says_switch_off(line) {
            out.push(Line::SwitchOff(line.clone()));
            continue;
        }
        out.push(Line::Note(line.clone()));
    }
    out
}

#[cfg(test)]
#[path = "kexec_lines_tests.rs"]
mod tests;
