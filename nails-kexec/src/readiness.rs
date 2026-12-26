// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `check`: the readiness report. It runs, as root and from the volume as
//! `activate` does, every check `activate` makes before the close, and
//! enters nothing: it closes nothing, asks nothing, mutes nothing and stops
//! nothing. Each result is a line with its identifier (the refusal's, as
//! `activate` would give it, or the kept check's name), its text and, for a
//! refusal, what to do about it ([`remedy`]).
//!
//! The checks are `activate`'s own functions, called in `activate`'s order
//! ([`run`]); the four acts among them are left out or read instead:
//!
//! - the crash stores are read, not muted: the report opens what the mute
//!   would set and lets go of it, and judges the stores as the mute would
//!   leave them ([`as_muted`]). Whether pstore takes the value shows only in
//!   `activate`, which reads it back before its question;
//! - a running abrt is named, not stopped;
//! - a crypt layer whose key is in the kernel keyring is named, not
//!   refreshed, and the checks that read the stack are then not made;
//! - the trial load is made, as `activate` makes it: a load of the kernel
//!   and the RAM disk without the configuration, which holds no key, and
//!   its unload; but only when no check before it refused, and with
//!   SIGINT and SIGTERM read as a cancel between the steps, as in
//!   `activate`, so the load never stays without its unload;
//! - the network settings `activate` puts on the volume are read and judged,
//!   not written;
//! - the entry journal is read, and the line `activate` appends is not
//!   written: a volume mounted read-only or full refuses instead.
//!
//! `init` and `init --clone` run the rows that need no system on the volume
//! first of all ([`before_init`]).
//!
//! The report fails closed: a check that refused, and one that was not
//! made because an earlier one refused, both mean "not ready".

use crate::accepts::Accepts;
use crate::activate::{self, read_opt, unreadable};
use crate::terminal::{Text, terminal};
use crate::words::MODPROBE_DIRS;
use crate::{
    Cancel, Refusal, checks, firmware, iommu, journal, network, platform, settings, volume,
};
use nails_core::preflight::CheckResult;
use nails_enter::{attached, clock, close, crashlog, gpu, initrd, kernel, load, stack};
use nails_fence::sys;
use nails_fence::sysfs::Sysfs;
use nails_sys::crash_store;
use nails_sys::tools;
use std::fs::File;
use std::path::{Path, PathBuf};

/// What a line of the report says of its check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// The check passed.
    Ready,
    /// The check passed with a note.
    Warning,
    /// The check refused: `activate` would stop here.
    Refused,
    /// The check was not made, since an earlier one refused.
    Skipped,
}

/// The words of a `fix:` line.
#[derive(Clone, PartialEq, Eq)]
pub enum Fix {
    /// This program's own, for the operator's terminal alone.
    Own(Text),
    /// A kept check's, from nails-core.
    Kept(String),
}

/// Not the words: a [`Text`] leaves only through a printer.
impl std::fmt::Debug for Fix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fix")
    }
}

/// A line of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub mark: Mark,
    pub id: String,
    pub text: String,
    /// What to do, for a refusal.
    pub remedy: Option<Fix>,
}

/// The report's lines, in the order the checks ran.
#[derive(Debug, Default)]
pub struct Report(pub Vec<Line>);

impl Report {
    fn push(&mut self, mark: Mark, id: &str, text: &str, remedy: Option<Fix>) {
        let (id, text) = (id.to_string(), text.to_string());
        self.0.push(Line { mark, id, text, remedy });
    }

    /// A check that passed.
    pub fn ready(&mut self, id: &str, text: &str) {
        self.push(Mark::Ready, id, text, None);
    }

    /// A check that passed with `note`.
    pub fn warn(&mut self, id: &str, note: &str) {
        self.push(Mark::Warning, id, note, None);
    }

    /// A refusal, with its remedy.
    pub fn refused(&mut self, refusal: &Refusal) {
        let fix = Fix::Own(remedy(refusal.id));
        self.push(Mark::Refused, refusal.id, &refusal.text, Some(fix));
    }

    /// What the settings of the volume at `root` do not accept, each a
    /// refusal, then the one block of lines that accepts it all. True when
    /// nothing is left to accept.
    pub fn accepts(&mut self, accepts: &Accepts, root: &Path) -> bool {
        accepts.refused.iter().for_each(|refusal| self.refused(refusal));
        match accepts.block(root) {
            Some(block) => self.warn("settings", &block),
            None => self.ready("drive", "the settings accept every record and header found here"),
        }
        accepts.refused.is_empty()
    }

    /// The checks `what` not made, since `after` refused.
    pub fn skipped(&mut self, what: &str, after: &str) {
        self.push(Mark::Skipped, what, &format!("not checked, since {after} refused"), None);
    }

    /// `result` of the check `id`: ready with `text`, or the refusal.
    pub fn step<T>(&mut self, id: &str, text: &str, result: Result<T, Refusal>) -> Option<T> {
        match result {
            Ok(value) => {
                self.ready(id, text);
                Some(value)
            }
            Err(refusal) => {
                self.refused(&refusal);
                None
            }
        }
    }

    /// A kept check's result under its `name`, with its own remediation.
    pub fn kept(&mut self, name: &str, result: &CheckResult) {
        let fix = result.remediation().map(|fix| Fix::Kept(fix.to_string()));
        if result.is_fail() {
            let fix = fix.unwrap_or_else(|| Fix::Own(remedy(name)));
            self.push(Mark::Refused, name, result.message(), Some(fix));
        } else if result.is_warn() || result.is_skipped() {
            // A skip never blocks `activate`; a failure it follows does.
            self.push(Mark::Warning, name, result.message(), fix);
        } else {
            self.push(Mark::Ready, name, result.message(), None);
        }
    }

    /// Whether `activate` may go on: no check refused, and none was left
    /// out.
    pub fn is_ready(&self) -> bool {
        self.0.iter().all(|line| matches!(line.mark, Mark::Ready | Mark::Warning))
    }

    /// The report as the operator reads it, with the kernel release `wanted`
    /// where `--kernel` names one: the ready line names the `activate` that
    /// takes the kernel checked.
    pub fn render(&self, wanted: Option<&str>) -> String {
        let mut out: String = self.0.iter().map(line_text).collect();
        let count = |mark| self.0.iter().filter(|line| line.mark == mark).count();
        if self.is_ready() {
            let option = wanted
                .map(|release| format!(" --kernel {}", release.escape_debug()))
                .unwrap_or_default();
            out.push_str(&format!(
                "Ready: every check passed; `activate{option}` may still refuse on what changes before it runs.\n"
            ));
        } else {
            let (refused, skipped) = (count(Mark::Refused), count(Mark::Skipped));
            out.push_str(&format!(
                "Not ready: {refused} refused, {skipped} not checked. Fix what is refused, then check again.\n"
            ));
        }
        out
    }
}

/// `line` as the operator reads it, and its fix on a line of its own.
fn line_text(line: &Line) -> String {
    let mark = match line.mark {
        Mark::Ready => "ready",
        Mark::Warning => "warning",
        Mark::Refused => "refused",
        Mark::Skipped => "skipped",
    };
    let mut out = format!("{mark:<8} {}: {}\n", line.id, line.text);
    if let Some(fix) = &line.remedy {
        let fix = match fix {
            Fix::Own(text) => text.shown(),
            Fix::Kept(text) => text,
        };
        out.push_str(&format!("{:<8} fix: {fix}\n", ""));
    }
    out
}

/// The fix under a refusal of `id` that `activate` and the other
/// verbs print, as the report has one: none where the refusal is the
/// operator's own answer or signal, says what to do itself, or was printed
/// with its fixes before.
fn fix_line(id: &str) -> Option<Text> {
    let own = matches!(
        id,
        "not-confirmed" | "cancelled" | "end" | "cancel" | "kept-check" | "init-not-ready"
    );
    let fix = remedy(id);
    (!own && fix != remedy("")).then_some(fix)
}

/// Print `refusal` and, under it, its [`fix_line`].
pub(crate) fn say_refused(refusal: &Refusal) {
    activate::say(&refusal.to_string());
    if let Some(fix) = fix_line(refusal.id) {
        crate::terminal::say_fix(fix);
    }
}

/// What to do about the refusal `id`. Many refusals say it in their text
/// already; this is the step to take.
pub fn remedy(id: &str) -> Text {
    match id {
        "root" => terminal!("run the check as root, from the volume, as `activate` runs"),
        "memory" => {
            terminal!(
                "this program needs to lock its memory: run it as root, with no memory lock limit below its size"
            )
        }
        "volume-mount" | "copy" | "binary-location" => {
            terminal!(
                "mount the volume read-write and run the program from it by its path below the mount point, not through a link outside the volume"
            )
        }
        "volume-filesystem" => terminal!(
            "mount the volume and run the program from it; a volume needs ext4 (ext2 and ext3 work too), and docs/kexec-install.md says how to make one"
        ),
        "journal-write" => terminal!(
            "mount the volume read-write, and see that var/lib/entry/journal on it is a file root can write"
        ),
        "volume-full" => terminal!(
            "free space on the volume: delete files you no longer need there, then check again"
        ),
        "init-missing" | "init-version" => {
            terminal!(
                "put the start program built with this version beside this program on the volume; a volume set up for the soft-reboot engine has none, docs/migration.md says how to set it up"
            )
        }
        "platform" => {
            terminal!(
                "if the text names a file to take off the volume, do what it says there: on NixOS change the volume's configuration on another computer, with no editor on this one, and run `init` again; otherwise make what it names readable as root; then check again"
            )
        }
        "unreadable"
        | "stack-unreadable"
        | "storage-unreadable"
        | "settings-unreadable"
        | "kernel-unreadable"
        | "module-unreadable" => {
            terminal!("the text names what did not read; make it readable as root and check again")
        }
        "kexec-disabled" => {
            terminal!(
                "remove what switches kexec off (the text names it) and restart this computer"
            )
        }
        "kexec-loaded" | "kexec-unload" => {
            terminal!(
                "save your work, then run `activate --cancel`: it unloads the kernel and powers this computer off at once; then start again"
            )
        }
        "crash-kernel" => {
            terminal!("turn kdump off (unload its kernel and disable its service), then restart")
        }
        "kexec-limit" => terminal!(
            "a kexec count limit is set: take `kernel.kexec_load_limit_reboot` out of /etc/sysctl.conf, /etc/sysctl.d and the kernel command line if it is set there, then restart this computer, which resets it"
        ),
        "load-kexec" => terminal!("set LOAD_KEXEC=false in /etc/default/kexec"),
        "kexec-target" => {
            terminal!(
                "unmask both units: systemctl unmask poweroff.target systemd-poweroff.service; if one is missing, install the systemd package that holds it"
            )
        }
        "systemd-version" => {
            terminal!("use a release of this system that comes with systemd 254 or newer")
        }
        "watchdog" => terminal!("remove the systemd watchdog setting the text names and restart"),
        "hardware-watchdog" => {
            terminal!(
                "stop the hardware watchdog's service, or disable the watchdog in the firmware"
            )
        }
        "pid-namespace" | "unit" => {
            terminal!(
                "run the program from a root shell of a local login (a terminal of the desktop or a text console), not a container or a service"
            )
        }
        "clock" => {
            terminal!(
                "close the program that holds the hardware clock (hwclock, chronyd's rtc sync), or fix the clock in the firmware"
            )
        }
        "firmware-log" => {
            terminal!("this firmware keeps an event log of every start: use another computer")
        }
        "crash-collector" => {
            terminal!(
                "restart this computer to clear the kernel's crash state, and turn off the crash store the text names"
            )
        }
        "crash-reporter" => terminal!("stop and disable the crash reporter the text names"),
        "crypt-keyring" => {
            terminal!(
                "run the `cryptsetup refresh --disable-keyring` command the text names in a terminal"
            )
        }
        "crypt-cipher" | "crypt-feature" | "crypt-iv" => {
            terminal!(
                "open the volume with a cipher and options this version maps (aes-xts-plain64, no integrity)"
            )
        }
        "stack-disk" | "stack-not-crypt" => {
            terminal!(
                "mount the volume from its crypt layer on a partition or a whole disk, with nothing else between"
            )
        }
        "drive" => {
            terminal!(
                "see why the NVMe drive the text names could not be identified or opened, or did not answer, and check again"
            )
        }
        "settings-line" => {
            terminal!(
                "correct the line the text names in etc/nails/kexec.conf on the volume, on another computer and with no editor on this one, which keeps the names of files; remove it only if you do not want that setting"
            )
        }
        "nvme-other" => terminal!("unplug the other NVMe drive, or put the volume on the only one"),
        "storage-attached" => {
            terminal!(
                "unplug every other USB disk, stick and memory card, and eject discs; the volume's own disk and the disks inside the computer stay"
            )
        }
        "disk-tunnel" => {
            terminal!(
                "plug the volume's disk into a USB port that is not on a Thunderbolt or USB4 controller"
            )
        }
        "iommu-off" => terminal!("do what the text above says about the IOMMU"),
        "display-no-reset" => {
            terminal!("this display hardware cannot start again warm: use another computer")
        }
        "kernel-amd-graphics" => {
            terminal!(
                "if the volume's system holds another kernel, name it: `check --kernel <release>`, then `activate --kernel <release>`; otherwise install a kernel older than Linux 7.4 in the volume's system"
            )
        }
        "display-nvidia-only" => {
            terminal!(
                "set the firmware to hybrid or integrated graphics, or connect the display to graphics other than the NVIDIA GPU"
            )
        }
        "kexec-load" => terminal!("use a kernel this computer's Secure Boot and lockdown accept"),
        "close-align" => terminal!("the disk's layout does not read: check the partition table"),
        "tools" => terminal!("install it (ip is in the package iproute2, on Fedora iproute)"),
        "fapolicyd" => {
            terminal!("turn fapolicyd off for good, restart, and unlock the volume only after that")
        }
        "visible-header" => {
            terminal!(
                "`init --clone` asks about this and adds the line itself. Otherwise add the line `accept-visible-header` to etc/nails/kexec.conf on the volume, or use a volume with no header on the disk"
            )
        }
        "kernel-lockdown-lsm" => {
            terminal!(
                "if the volume's system holds another kernel, name it: `check --kernel <release>`, then `activate --kernel <release>`; otherwise install one there that starts the lockdown module"
            )
        }
        "signals" => terminal!("run the check from a terminal where it may handle its signals"),
        "cancelled" => terminal!("the check was stopped by a signal: run it again"),
        "shutdown-blockers" | "shutdown-under-way" => {
            terminal!(
                "close the program that holds the shutdown back, or wait until the shutdown or sleep is over"
            )
        }
        "logind-silent" => terminal!(
            "wait a moment and try again: this computer may be busy. If logind stays silent, restart the computer"
        ),
        _ => record_remedy(id)
            .or_else(|| system_remedy(id))
            .unwrap_or(terminal!("read the text above: it says what stands in the way")),
    }
}

/// [`remedy`] for what keeps a record of the session, or watches the volume.
fn record_remedy(id: &str) -> Option<Text> {
    match id {
        "drive-log" => Some(terminal!(
            "accept each drive's event log: add the `accept-drive-log` line the text gives to etc/nails/kexec.conf on the volume (before `init` with a configuration, after `init --clone`), or use a computer whose drives keep none"
        )),
        "management-log" => Some(terminal!(
            "accept the controller's log: add the `accept-controller-log` line the text gives to etc/nails/kexec.conf on the volume (before `init` with a configuration, after `init --clone`), or use a computer without one"
        )),
        "log-audit" => Some(terminal!(
            "turn the audit daemon off, restart, delete the records it kept in /var/log/audit, and unlock the volume only after that"
        )),
        "core-dump" => Some(terminal!(
            "run it as root on the computer itself, outside a container or sandbox that forbids the setting"
        )),
        "log-accounting" => Some(terminal!(
            "turn what the text names off for good or remove it (process accounting, atop, sysstat), delete the records it kept, restart, and unlock the volume only after that"
        )),
        "terminal-recorded" => Some(terminal!(
            "take the setting the text names out of sudo's configuration, or end the recording program, then use a new terminal"
        )),
        "log-journal" => Some(terminal!(
            "make the journal volatile, restart, delete the old journal in /var/log/journal, and unlock the volume only after that"
        )),
        "log-syslog" => Some(terminal!(
            "turn the syslog daemon and its socket off, restart, delete the files it kept in /var/log, and unlock the volume only after that"
        )),
        "secret-store" => Some(terminal!("remove the saved disk passphrase from the keyring")),
        "smartd-log" => Some(terminal!(
            "turn smartd's attribute log and saved state off, remove their files and restart"
        )),
        "watch-mark" => {
            Some(terminal!("close the window or end the program that watches the volume's files"))
        }
        "mount-elsewhere" => Some(terminal!(
            "unmount the volume where the desktop mounted it; turn the desktop's automount of encrypted and removable disks off long before the next entry, not now, since the change leaves a date"
        )),
        "volume-busy" => Some(terminal!(
            "type `cd /` in the terminal that stands in the volume, close the other programs the text names, then check again"
        )),
        _ => None,
    }
}

/// [`remedy`] for what the volume's system, its kernel and its modules refuse.
fn system_remedy(id: &str) -> Option<Text> {
    match id {
        "identity" => Some(terminal!(
            "run `init` again, or accept a computer of its own on the network with the line `identity own` in etc/nails/kexec.conf on the volume"
        )),
        "kernel-none" => Some(terminal!(
            "if the volume holds no system yet, make one: `init --clone` copies this system, and on NixOS `init` with a configuration builds one; if the text says `the running kernel`, restart this system into its installed kernel; otherwise install a kernel with its modules in the volume's system"
        )),
        "kernel-init" => Some(terminal!(
            "if the volume holds no system yet, make one: `init --clone` copies this system, and on NixOS `init` with a configuration builds one; otherwise install a kernel with its modules in the volume's system"
        )),
        "kernel-lockdown" => Some(terminal!(
            "if the text names securityfs, mount it at /sys/kernel/security; otherwise run this as root outside a container, or start this computer on its distribution's own kernel; then check again"
        )),
        "kernel-release" | "kernel-header" | "kernel-modules" => Some(terminal!(
            "install the kernel and its modules the text names into the volume's system"
        )),
        "kernel-hook" => Some(terminal!(
            "on NixOS run `init` again; in a copy made with `init --clone`, put this program and the start program there as docs/kexec-install.md says, but only if you entered that copy before: one whose `init --clone` was stopped must be made again on a new file system. Do not empty the volume for this: that erases its files"
        )),
        "init-evaluate" => Some(terminal!(
            "correct the configuration where Nix's output above names the error (or, when Nix did not start, what the text gives as the reason), then run `init` again. Change it in a session or on another computer, with no editor on this one, which keeps the names of files"
        )),
        "init-jobs" | "init-option" => Some(terminal!(
            "if the text names something in the configuration, change it in a session or on another computer, with no editor on this one, which keeps the names of files. Then run `init` again"
        )),
        "init-unfinished" => Some(terminal!(
            "on NixOS run `init` again. A copy whose `init --clone` was stopped is not complete: make it again on a new file system. A copy that you entered before is complete: put the new program there as docs/kexec-install.md says, and do not empty the volume, which erases its files"
        )),
        "module-missing" => Some(terminal!(
            "install the distribution's extra kernel modules for that kernel (on Ubuntu \
             linux-modules-extra-<kernel version>), then check again"
        )),
        "vmd" => Some(terminal!("turn Intel VMD off in the firmware")),
        "kernel-storage" => Some(terminal!(
            "if the volume's system holds another kernel, name it: `check --kernel <release>`, then `activate --kernel <release>`; otherwise install your distribution's generic kernel there, which has the drivers the text names as modules"
        )),
        "kernel-too-old" => Some(terminal!(
            "if the volume's system holds another kernel, name it: `check --kernel <release>`, then `activate --kernel <release>`; otherwise install Linux 6.3 or newer there"
        )),
        "kernel-pci-stub" => Some(terminal!(
            "if the volume's system holds another kernel, name it: `check --kernel <release>`, then `activate --kernel <release>`; otherwise install one there that builds pci-stub in"
        )),
        "disk-driver" => {
            Some(terminal!("build the volume's kernel with the drivers the text names as modules"))
        }
        "module-name" => Some(terminal!(
            "if the volume's system holds another kernel, name it: `check --kernel <release>`, then `activate --kernel <release>`; otherwise install another one there"
        )),
        _ => None,
    }
}

/// The crash stores' facts `store` as `activate`'s mute leaves them, with the
/// kernel's taint flags `tainted`: pstore's dump size 0 and the firmware's
/// store off, where they exist and the kernel lets the store be switched off.
/// The rest is judged as read.
pub fn as_muted(store: crash_store::Facts, tainted: String) -> crashlog::Facts {
    let store = crash_store::Facts {
        kmsg_bytes: store.backend.as_ref().map(|_| "0".to_string()),
        efi_disable: store.efi_disable.map(|now| if store.efi_fixed { now } else { "Y".into() }),
        ..store
    };
    crashlog::Facts { store, tainted }
}

/// The crash stores below the sysfs and procfs `sys` and `proc`, judged as the
/// mute would leave them, with `activate`'s refusal where it could not begin.
pub(crate) fn judge_stores(sys: &Path, proc: &Path) -> Result<Option<&'static str>, Refusal> {
    let now = crashlog::trial(sys, proc).map_err(|e| crashlog::not_muted(&e))?;
    crashlog::judge(&as_muted(now.store, now.tainted))
}

/// The crash stores and reporters, read and not changed.
fn crashes(report: &mut Report) {
    match judge_stores(Path::new("/sys"), Path::new("/proc")) {
        Ok(Some(note)) => report.warn("crash-collector", note),
        Ok(None) => report.ready(
            "crash-collector",
            "the crash stores can be reached, and none keeps a record once muted",
        ),
        Err(refusal) => report.refused(&refusal),
    }
    let found = tools::find(None, "systemctl")
        .ok_or_else(|| Refusal::new("crash-reporter", "no systemctl"))
        .and_then(|tool| activate::reporters(&tool, "/proc/sys/kernel/dmesg_restrict", false));
    match found {
        Ok(Some(note)) => report.warn("crash-reporter", note),
        Ok(None) => report.ready("crash-reporter", "no crash reporter keeps a record"),
        Err(refusal) => report.refused(&refusal),
    }
}

/// The checks of this computer and of the settings for it that need no system
/// on the volume, in `activate`'s order.
fn computer_checks(
    report: &mut Report,
    sys: &Sysfs,
    (disk, partition): (nails_fence::sysfs::DevNum, u32),
    root: &File,
    root_dir: &Path,
) {
    hardware(report, sys, disk);
    // Last, so that the lines to add stand near the report's end.
    match activate::to_accept(sys, (disk, partition), root) {
        Ok((_, accepts)) => {
            report.accepts(&accepts, root_dir);
        }
        Err(refusal) => report.refused(&refusal),
    }
}

/// The checks of the hardware around the volume's `disk`. None needs another's
/// answer, so each is made and shown: one run, before the first `init` too,
/// tells everything the hardware refuses.
fn hardware(report: &mut Report, sys: &Sysfs, disk: nails_fence::sysfs::DevNum) {
    let attached = attached::check(sys, disk);
    report.step("storage-attached", "no other disk or stick is attached", attached);
    let guarded = nails_enter::drive::hardware_dir(sys, disk)
        .map_err(unreadable("the disk's devices"))
        .and_then(|dir| iommu::check(&sys.root, &dir));
    report.step("iommu-off", "the IOMMU guards the disk", guarded);
    let display = gpu::check(&sys.root).and_then(|()| activate::nvidia(&sys.root).map(drop));
    report.step("display", "the display can start again warm", display);
}

/// The crypt stack of the volume on `dev`.
fn stack_of(sys: &Sysfs, dev: nails_fence::sysfs::DevNum) -> Result<stack::Stack, Refusal> {
    let ctl = sys::open_control().map_err(unreadable("the device-mapper control"))?;
    let table = |dev| nails_fence::dm::table(&ctl, dev);
    // Named, not refreshed: the same refusal `activate` gives when the
    // refresh does not happen.
    stack::refresh(&stack::keyring_layers(sys, table, dev)?, |_| Ok(false))?;
    stack::read(sys, table, dev)
}

/// Whether the volume's range on the disk lies on whole blocks.
fn close_align(report: &mut Report, sys: &Sysfs, stack: &stack::Stack) -> Result<(), Refusal> {
    close::check_alignment(sys, stack.disk, stack.range.start)?;
    report.ready("close-align", "the volume's range lies on whole blocks");
    Ok(())
}

/// The checks of the volume's stack, its disk and its kernel, in
/// `activate`'s order. A refusal of [`computer_checks`] does not end them;
/// the first other one does, since the steps after it need its answer.
fn volume_checks(
    report: &mut Report,
    root_dir: &Path,
    dev: nails_fence::sysfs::DevNum,
    init: &[u8],
    wanted: Option<&str>,
    cancel: &Cancel,
) -> Result<(), Refusal> {
    let sys = Sysfs { root: PathBuf::from("/sys") };
    let stack = stack_of(&sys, dev)?;
    report.ready("stack", "the volume's crypt stack and its place on the disk read");
    // `check` changes nothing: no file it reads on the volume, and no link or
    // directory on the way, gets a new access time through this copy.
    let quiet = nails_sys::noatime::quiet_copy(root_dir)
        .ok_or_else(|| std::io::Error::other("no copy of its mounts without access times"));
    let root = File::from(quiet.map_err(unreadable("the volume"))?);
    computer_checks(report, &sys, (stack.disk, stack.range.partition), &root, root_dir);
    let settings = volume::settings(rustix::fd::AsFd::as_fd(&root))?;
    let shown = crate::settings::read(&settings)?.identity;
    let lockdown = read_opt("/sys/kernel/security/lockdown")?;
    let locked = kernel::lockdown_on(lockdown.as_deref(), activate::securityfs())?;
    let (k, start, view) = activate::pick(&root, locked, wanted, activate::running_kernel)?;
    activate::clone_lockdown(rustix::fd::AsFd::as_fd(&root), &k, &start, locked)?;
    crate::kernel_age::check(&k.release)?;
    report.ready("kernel", &format!("kernel {} with its init {start}", k.release.escape_debug()));
    iommu::check_volume(&sys.root, &k.release)?;
    report.ready("kernel-amd-graphics", "the volume's kernel leaves no graphics out of the IOMMU");
    let fits = volume::settings(rustix::fd::AsFd::as_fd(&root))
        .and_then(|text| settings::read(&text))
        .and_then(|set| network::check(rustix::fd::AsFd::as_fd(&root), set.network, &start));
    report.step("network-mode", "the volume's system was built with its network setting", fits);
    crate::installed::check_finished(rustix::fd::AsFd::as_fd(&root))?;
    activate::check_hook(rustix::fd::AsFd::as_fd(&root), init, kernel::hook_of(&start))?;
    let running = Path::new(nails_enter::memfd::SELF_EXE);
    crate::installed::check_program(rustix::fd::AsFd::as_fd(&root), running)?;
    report.ready("kernel-hook", "the volume's programs and power-off hook match");
    let clock = activate::clock_for(&start, activate::decoy_clock)?;
    let identity = crate::identity::decide(rustix::fd::AsFd::as_fd(&root), &start, shown)?;
    match (shown, identity.notes.as_slice()) {
        (crate::settings::Identity::Own, _) => report.warn("identity", crate::identity::OWN_NOTE),
        (_, []) => {
            report.ready("identity", "the network will see this computer's name and addresses")
        }
        (_, notes) => notes.iter().for_each(|note| report.warn("identity", note)),
    }
    let mut found = activate::resolve(
        view.as_ref().unwrap_or(&root),
        &sys,
        &k.modules,
        &stack.layers,
        stack.disk,
    )?;
    drop(view);
    report.ready("modules", &format!("{} modules found", found.files.len()));
    if let Some(line) = clock {
        found.files.push((activate::CLOCK_FILE.into(), line.into_bytes()));
    }
    let ram_disk = initrd::first(init, &found.files).map_err(unreadable("the RAM disk"))?;
    let decoy = activate::read("/proc/cmdline")?;
    let decoy = crate::words::with_loaded(&decoy, Path::new("/sys/module"))?;
    let modules = crate::words::module_names(&found.modules);
    let cmdline = nails_fence::cmdline::compose(&decoy, activate::storage(&modules), &start);
    // The trial load changes the kernel's state: only on a clean report so
    // far, as `activate` reaches it only past every check before it. A
    // refused `kexec-loaded` or `kexec-limit` would otherwise free an image
    // left loaded, or spend the decoy's load count.
    cancel.checkpoint()?;
    trial(report, || load::dry_run(&k.image, &ram_disk, &cmdline))?;
    cancel.checkpoint()?;
    close_align(report, &sys, &stack)?;
    journal_checks(report, &root, &k.release)?;
    platform::check_posture(
        rustix::fd::AsFd::as_fd(&root),
        Path::new("/sys/class/rtc/rtc0/wakealarm"),
    )?;
    report.ready("platform", "the volume's system holds nothing the session's posture cannot stop");
    if crate::waiting::update_waiting(rustix::fd::AsFd::as_fd(&root))? {
        report.warn("update", crate::waiting::UPDATE_NOTE);
    }
    let listed: Vec<String> = found.rtc.iter().chain(&found.modules).cloned().collect();
    let dropped = crate::words::dropped(&decoy, &listed, &MODPROBE_DIRS)
        .map_err(unreadable("the modprobe settings"))?;
    if dropped.is_empty() {
        report.ready("start-settings", "the session misses no start setting of this system");
    } else {
        let note = format!("the next start does not carry: {}", dropped.join(" "));
        report.warn("start-settings", &note);
    }
    Ok(())
}

/// The trial load `load`, made only when no line of `report` so far
/// refused or was left out; otherwise a skipped line.
pub fn trial(
    report: &mut Report,
    load: impl FnOnce() -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    if report.is_ready() {
        load()?;
        report.ready("kexec-load", "the running kernel took the trial load, and it was undone");
    } else {
        report.skipped("kexec-load", "an earlier check");
    }
    Ok(())
}

/// Whether the volume would take the attempt's line, which the report does
/// not write: a volume mounted read-only or full refuses.
fn journal_room(report: &mut Report, root: &Path) {
    let text = "the volume is mounted read-write and has room for the entry's journal line, which the check does not write";
    report.step("journal-write", text, journal::room(root));
}

/// The entry journal on the volume, as `activate` reads it before its
/// question.
fn journal_checks(report: &mut Report, root: &File, entered: &str) -> Result<(), Refusal> {
    let (past, skipped) =
        journal::read(rustix::fd::AsFd::as_fd(root)).map_err(unreadable("the entry journal"))?;
    let key = journal::Key {
        running: activate::read("/proc/sys/kernel/osrelease")?,
        entered: entered.to_string(),
        firmware: read_opt("/sys/class/dmi/id/bios_version")?.unwrap_or_default(),
    };
    // The lines `activate` says before its question, as notes.
    let notices =
        crate::report::notices(rustix::fd::AsFd::as_fd(root), &past, skipped, &key, false)?;
    if notices.is_empty() {
        report.ready("journal", "the entry journal reads");
    }
    notices.iter().for_each(|line| report.warn("journal", line));
    Ok(())
}

/// The report for the program whose file is `origin`, with the kernel
/// release `wanted` where `--kernel` names one.
pub fn run(origin: &Path, wanted: Option<&str>) -> Report {
    let mut report = Report::default();
    // SIGINT and SIGTERM become a flag read between the steps, as in
    // `activate`, so the trial load and its unload always come as a pair.
    let cancel = match Cancel::install() {
        Ok(cancel) => cancel,
        Err(refusal) => {
            report.refused(&refusal);
            report.skipped("every other check", refusal.id);
            return report;
        }
    };
    // The stack's tables hold the keys: kept in RAM and out of dumps, as in
    // `activate`.
    if let Err(e) = nails_enter::memfd::harden() {
        report.refused(&Refusal::new("memory", format!("cannot lock this program's memory: {e}")));
        report.skipped("every other check", "memory");
        return report;
    }
    let volume = volume::of_program(origin)
        .and_then(|volume| activate::on_a_disk(volume.dev).map(|()| volume));
    let volume = match volume {
        Ok(volume) => volume,
        Err(refusal) => {
            report.refused(&refusal);
            report.skipped("every other check", refusal.id);
            return report;
        }
    };
    let Some(init) = this_system(&mut report, origin, &volume) else {
        report.skipped("stack, disk and kernel", "init-missing");
        return report;
    };
    let checked = volume_checks(&mut report, &volume.root, volume.dev, &init, wanted, &cancel);
    if let Err(refusal) = checked {
        report.refused(&refusal);
        report.skipped("the checks after it", refusal.id);
        return report;
    }
    let ready = tools::find(None, "busctl")
        .ok_or_else(|| Refusal::new("tools", "no busctl"))
        .and_then(|busctl| activate::ready(&busctl, tools::find(None, "systemctl").as_deref()));
    report.step("shutdown-blockers", "logind would take the power-off", ready);
    report
}

/// The checks that need no system on `volume` and no look at its disk: where
/// the program at `origin` runs, this system, its firmware and its crash
/// stores. Answers the start program beside this one.
fn this_system(report: &mut Report, origin: &Path, volume: &volume::Volume) -> Option<Vec<u8>> {
    report.kept(checks::BEFORE_COPY, &checks::before_copy(&volume.root));
    let init =
        volume::init_beside(origin).and_then(|init| initrd::check_init(&init).map(|()| init));
    let init = report.step("init-missing", "the start program beside this one reads", init);
    match checks::kept(&volume.root) {
        Ok(results) => results.iter().for_each(|(name, result)| report.kept(name, result)),
        Err(refusal) => report.refused(&refusal),
    }
    match activate::judged() {
        Ok(refused) if refused.is_empty() => {
            report.ready("kexec", "kexec is allowed, and nothing else loads or watches it");
        }
        Ok(refused) => refused.iter().for_each(|refusal| report.refused(refusal)),
        Err(refusal) => report.refused(&refusal),
    }
    journal_room(report, &volume.root);
    // The window before the entry, judged as `activate` judges it with the
    // kexec facts.
    match crate::pre_entry::target(&volume.root, volume.dev).and_then(crate::pre_entry::check) {
        Ok(refused) if refused.is_empty() => {
            report.ready("pre-entry", "nothing that runs now would record the entry");
        }
        Ok(refused) => refused.iter().for_each(|refusal| report.refused(refusal)),
        Err(refusal) => report.refused(&refusal),
    }
    match crate::old_records::check() {
        Some(note) => report.warn("old-records", &note),
        None => report.ready("old-records", "no journal file, no audit log, no syslog file and no activity record of a name this check knows is on this system's disk"),
    }
    let read = clock::read(Path::new(clock::RTC)).map_err(|e| activate::clock_unread(&e));
    report.step("clock", "the hardware clock reads", read);
    match firmware::check(Path::new("/sys")) {
        Ok(Some(note)) => report.warn("firmware-log", &note),
        Ok(None) => report.ready("firmware-log", "the firmware keeps no event log"),
        Err(refusal) => report.refused(&refusal),
    }
    match crate::battery::note(Path::new("/sys")) {
        Some(note) => report.warn("battery", note),
        None => report.ready("battery", "the computer does not run on its battery"),
    }
    crashes(report);
    init
}

#[path = "readiness_ahead.rs"]
mod ahead;
pub(crate) use ahead::before_init;

#[cfg(test)]
#[path = "readiness_tests.rs"]
mod tests;
