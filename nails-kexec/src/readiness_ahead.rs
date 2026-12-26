// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What `init` and `init --clone` check before they ask for or copy anything:
//! the rows of `check` that need no system on the volume, by the same
//! functions. A row that judges only the moment of the entry
//! ([`ENTRY_ONLY`]) is a warning here, and what only a finished system can
//! tell is said and left to `check`.

use super::{Fix, Line, Mark, Report, close_align, hardware, line_text, remedy, this_system};
use crate::accepts::Accepts;
use crate::activate::{self, read_opt, say, unreadable};
use crate::terminal::{Text, terminal};
use crate::volume::Volume;
use crate::{Refusal, iommu, kconfig, kernel_age};
use nails_enter::kernel::{self, MODULE_TREES};
use nails_enter::stack;
use nails_fence::sysfs::Sysfs;
use rustix::fd::{AsFd, OwnedFd};
use rustix::fs::OFlags;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// The refusals of what is so now and may be over at the entry. Any other one
/// stops the set up too.
const ENTRY_ONLY: [&str; 7] = [
    "unattended-upgrade-run",
    "shutdown-blockers",
    "unit",
    "clock",
    "storage-attached",
    "watch-mark",
    "volume-busy",
];

/// Refuse to set `volume` up from the program at `origin` where `activate`
/// would refuse this system or this computer, with `check`'s lines. For a copy
/// of this system (`clone`) the kernel it would start is judged too. Says
/// what the volume's settings have to accept, but for the header of a copy,
/// which is asked about.
pub(crate) fn before_init(origin: &Path, volume: &Volume, clone: bool) -> Result<(), Refusal> {
    let mut report = Report::default();
    this_system(&mut report, origin, volume);
    let accepts = match computer(&mut report, volume, clone) {
        Ok(accepts) => Some(accepts),
        Err(refusal) => {
            report.refused(&refusal);
            None
        }
    };
    judge(report, say)?;
    if let Some(accepts) = accepts {
        accepts.warn(&volume.root, say);
    }
    Ok(())
}

/// The rows of the computer, the volume's disk and the kernel, and what the
/// settings do not accept yet.
fn computer(report: &mut Report, volume: &Volume, clone: bool) -> Result<Accepts, Refusal> {
    let sys = Sysfs { root: PathBuf::from("/sys") };
    let stack = super::stack_of(&sys, volume.dev)?;
    hardware(report, &sys, stack.disk);
    if let Err(refusal) = close_align(report, &sys, &stack) {
        report.refused(&refusal);
    }
    if let Err(refusal) = kernel_rows(report, &sys, &stack, clone) {
        let fix = Fix::Own(kernel_remedy(refusal.id));
        report.push(Mark::Refused, refusal.id, &refusal.text, Some(fix));
    }
    let root = File::from(kernel::open_root(&volume.root).map_err(unreadable("the volume"))?);
    let disk = (stack.disk, stack.range.partition);
    let (_, accepts) = activate::to_accept(&sys, disk, &root)?;
    Ok(if clone { accepts.without_header() } else { accepts })
}

/// Judge the kernel the entry would start, as far as this system holds it:
/// under lockdown the running one, else the newest installed one, which a copy
/// takes along. A configuration's kernel is not there yet.
fn kernel_rows(
    report: &mut Report,
    sys: &Sysfs,
    stack: &stack::Stack,
    clone: bool,
) -> Result<(), Refusal> {
    let lockdown = read_opt("/sys/kernel/security/lockdown")?;
    let locked = kernel::lockdown_on(lockdown.as_deref(), activate::securityfs())?;
    let copied = if clone { newest(nails_sys::noatime::quiet_copy(Path::new("/")))? } else { None };
    let picked = if locked {
        let (k, view) = activate::running_kernel(None)?;
        Some((k.release, view))
    } else {
        copied
    };
    let Some((release, view)) = picked else {
        let text = "`check` judges the volume's kernel and its modules once they are there";
        report.push(Mark::Skipped, "kernel", text, None);
        return Ok(());
    };
    let tree = format!("{MODULE_TREES}/{release}");
    kernel_age::check(&release)
        .and_then(|()| iommu::check_volume(&sys.root, &release))
        .and_then(|()| activate::resolve(&view, sys, &tree, &stack.layers, stack.disk))
        .map(drop)
        .map_err(|refusal| of_kernel(&release, refusal))
}

/// The release of the newest kernel of the system `view`, the one a copy of it
/// starts ([`kernel::volume_kernel`]). None where only the finished copy can
/// tell: `/usr` on a file system of its own, a `/boot` that does not read, or
/// nothing that reads this system without access times.
fn newest(view: Option<OwnedFd>) -> Result<Option<(String, File)>, Refusal> {
    let Some(view) = view else { return Ok(None) };
    let absent = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    if kernel::open_boot(view.as_fd(), ".", OFlags::PATH).is_err_and(|e| !absent(&e)) {
        return Ok(None);
    }
    let trees = match kernel::names_in(view.as_fd(), MODULE_TREES) {
        Err(e) if absent(&e) => Vec::new(),
        Err(_) => return Ok(None),
        Ok(trees) => trees,
    };
    let there = |path: String| {
        let file = kconfig::open_of_system(view.as_fd(), &path, OFlags::PATH);
        let kind = file.and_then(|file| Ok(rustix::fs::fstat(&file)?.st_mode & libc::S_IFMT));
        matches!(kind, Ok(libc::S_IFREG))
    };
    let complete = |release: &String| {
        there(format!("{MODULE_TREES}/{release}/modules.dep"))
            && (there(format!("{MODULE_TREES}/{release}/vmlinuz"))
                || there(format!("boot/vmlinuz-{release}")))
    };
    let found = trees.into_iter().filter(complete).max_by(|a, b| kernel::newer(a, b));
    let release = found.ok_or_else(|| {
        let text = "this system has no kernel with both a module index and an image";
        Refusal::new("kernel-none", text)
    })?;
    kconfig::before_copy(view.as_fd(), &release).map_err(|refusal| of_kernel(&release, refusal))?;
    Ok(Some((release, File::from(view))))
}

/// `refusal` with the release it is about, which may not be the running one.
fn of_kernel(release: &str, refusal: Refusal) -> Refusal {
    let release = release.escape_debug();
    let text = format!("this system's kernel {release}, which the volume would start: ");
    Refusal::new(refusal.id, text + &refusal.text)
}

/// [`remedy`], but for a kernel that is still this system's to change.
fn kernel_remedy(id: &str) -> Text {
    match id {
        "kernel-none"
        | "kernel-header"
        | "kernel-storage"
        | "kernel-pci-stub"
        | "kernel-amd-graphics"
        | "kernel-too-old"
        | "kernel-lockdown-lsm"
        | "disk-driver"
        | "module-name" => terminal!(
            "the volume would start this system's newest kernel, and under lockdown the running one: install one here that fits, or remove the newest if an older one fits, then restart"
        ),
        _ => remedy(id),
    }
}

/// Give `say` what `report` warned of, left to `check` or refused, and refuse
/// where a row refused that is not [`ENTRY_ONLY`].
fn judge(mut report: Report, say: impl Fn(&str)) -> Result<(), Refusal> {
    for line in &mut report.0 {
        if line.mark == Mark::Refused && ENTRY_ONLY.contains(&line.id.as_str()) {
            line.mark = Mark::Warning;
            line.text.push_str(" (this stops `activate`, not the set up)");
        }
    }
    report.0.iter().filter(|line| line.mark != Mark::Ready).for_each(|line| {
        say(line_text(line).trim_end());
    });
    let refused: Vec<&Line> = report.0.iter().filter(|l| l.mark == Mark::Refused).collect();
    if refused.is_empty() {
        return Ok(());
    }
    let mut text = String::from(
        "nothing was asked or copied, and the volume is as it was: do what each fix above says, \
         then run this again. Type `unset HISTFILE` in bash or zsh before you close this \
         terminal, so that its history file does not get these commands",
    );
    if refused.iter().any(|line| line.id.starts_with("log-")) {
        text.push_str(
            ". This system's logs hold the unlock, the mount and this command already: close the \
             volume, and after the restart delete the logs the lines above name before you open \
             it again. On an SSD deleted data can stay readable",
        );
    }
    Err(Refusal::new("init-not-ready", text))
}

#[cfg(test)]
#[path = "readiness_ahead_tests.rs"]
mod tests;
