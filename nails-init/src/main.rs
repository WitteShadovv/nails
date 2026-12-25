// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `nails-init`, the PID 1 of the kexec entry's RAM disk.
//!
//! The guard is its first statement. As the PID 1 of a RAM disk it installs
//! the panic hook and runs the steps, the command line first, then the
//! configuration and the image's age by the hardware clock, and every step
//! that fails powers off. As systemd-shutdown's hook it powers off for
//! every verb but exactly `poweroff`, an empty or missing one included. As
//! the tripwire, a service of the hidden session, it watches the hidden
//! disk's counters and powers off on an alarm (the `nails-tripwire` crate).
//! Started any other way it prints one line and exits with status 2; a
//! process that fakes the guard's facts inside namespaces of its own starts
//! it only there (`guard.rs`).
//!
//! This file is the kernel's side of the seam: [`Real`] makes each act on a
//! device or on the kernel's state that the library decides. The library
//! makes its plain file writes itself, in the RAM disk, its tmpfs mounts,
//! the hidden root's mount points and one sysfs attribute (`lib.rs` lists
//! them).
//!
//! ## Invariants
//!
//! What nails-init keeps, and what keeps it. The harness's attack table
//! holds an attack on each.
//!
//! | Invariant | What holds | Kept by |
//! |---|---|---|
//! | 1 | Only `nails-root` writes a physical disk, and `d0` lies inside the hidden partition | the device program, the device-mapper control node denied, `d0`'s claim and the read-only belts, nails-fence's range check |
//! | 2 | Every error after nails-init starts as the PID 1 of a RAM disk powers off; started any other way it exits 2 and touches nothing | the guard, the one way out (`exit::power_off`), the panic hook, the lints, no fail-open shape. An abort, a kernel panic or an oops (`oops=panic`) halts under `panic=0`, which the posture sets again after the hidden system's own sysctl files, and never reboots. The one exception is a power-off that has not happened after 30 seconds: the computer restarts (`nails_fence::limit`) |
//! | 3 | No kexec in the session | `kexec_load_disabled=1` on the command line and in the posture, the self-test's probe |
//! | 4 | No EFI runtime and no pstore backend | `efi=noruntime`, `erst_disable` and `pstore.backend=none` on the command line, the self-test |
//! | 5 | The command line is the constant plus output-only words, with `lockdown=integrity` exactly for an init that is no Nix profile's, and then the kernel in lockdown | the check right after the specials mount, then the configuration's init and `/sys/kernel/security/lockdown` |
//! | 6 | No device-mapper, md or loop device of non-zero size exists that nails-init did not make. One of size 0 (no table, no backing, an inactive array) is let be: it carries no I/O | the check before `d0`, the control node denied after the attach |
//! | 7 | The tripwire and the power-off hook run the booted nails-init | the byte compare before the switch |
//! | 8 | Every end through systemd or a gesture of the session is a power-off | the posture's targets and drop-ins, `RuntimeWatchdogSec=off`, the power-off hook, whose sync waits at most a second, the command line's `sysctl.kernel.ctrl-alt-del=0` and the tripwire's row 8, which keep the kernel from answering Ctrl+Alt+Del with a restart of its own (but for the second after systemd-shutdown starts). A reboot by root (`systemctl reboot -ff`, `reboot(2)`) or from the keyboard (SysRq+B, which the posture allows with the power-off, a reset button) is not prevented |
//! | 9 | The hidden kernel binds no NVMe controller but the hidden disk's | the command line's storage form, which keeps the NVMe and VMD drivers from loading unless the hidden disk needs them; the check that the form fits the configuration's modules; `none` in the `driver_override` of each other NVMe function the configuration lists (`nobind`, its vendor and device checked) before any module loads; the count of bound NVMe controllers once the disk is found. A rescan or a driver override by root is not prevented |

// Tests look at their own temporary directories, never at the decoy.
#![cfg_attr(test, allow(clippy::disallowed_methods))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::let_underscore_must_use,
        clippy::let_underscore_untyped,
        clippy::todo
    )
)]

use nails_fence::dm::Control;
use nails_fence::limit::{self, Job, Limited};
use nails_fence::program::{self, Policy};
use nails_fence::rtc::RtcTime;
use nails_fence::sys::{DmBuf, open_probe};
use nails_fence::sysfs::DevNum;
use nails_init::exit::{self, Kernel};
use nails_init::guard::{self, Facts, Mode};
use nails_init::{hook, steps};
use nails_tripwire as tripwire;
use rustix::fs::{CWD, FileType, Mode as Perm, OFlags, StatxFlags, statx};
use rustix::mount::MountFlags;
use rustix::system::RebootCommand;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The kernel itself.
struct Real;

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;

/// The one kernel, for the panic hook.
static REAL: Real = Real;

impl Kernel for Real {
    fn root(&self) -> &Path {
        Path::new("/")
    }

    fn say(&self, line: &str) {
        match writeln!(io::stderr().lock(), "{line}") {
            // Nothing else could carry the line.
            Ok(()) | Err(_) => {}
        }
    }

    fn sync(&self) -> Job {
        Box::new(rustix::fs::sync)
    }

    fn limit(&self) -> Limited {
        limit::start()
    }

    fn halt(&self) -> ! {
        // reboot(2) returns only when it failed: halt, then wait for the
        // power button or the limit's restart.
        for command in [RebootCommand::PowerOff, RebootCommand::Halt] {
            match rustix::system::reboot(command) {
                Ok(()) | Err(_) => {}
            }
        }
        loop {
            std::thread::park();
        }
    }

    fn mount(
        &self,
        source: &str,
        target: &Path,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> io::Result<()> {
        let data = CString::new(data)?;
        Ok(rustix::mount::mount(source, target, fstype, flags, data.as_c_str())?)
    }

    fn move_mount(&self, from: &Path, to: &Path) -> io::Result<()> {
        Ok(rustix::mount::mount_move(from, to)?)
    }

    fn load_module(&self, path: &Path, params: &str) -> io::Result<()> {
        let file = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Perm::empty());
        let file = file.map_err(|_| io::Error::from(io::ErrorKind::NotFound))?;
        // MODULE_INIT_COMPRESSED_FILE: the kernel decompresses the file.
        let flags = if nails_init::modules::compressed(path) { 4 } else { 0 };
        Ok(rustix::system::finit_module(&file, &CString::new(params)?, flags)?)
    }

    fn node(&self, dir: &Path, name: &str, block: bool, dev: DevNum) -> io::Result<PathBuf> {
        nails_fence::probe::node(dir, name, block, dev)
    }

    fn read_at(&self, node: &Path, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        File::from(open_probe(node)?).read_exact_at(buf, offset)
    }

    fn rescan(&self, node: &Path) -> io::Result<()> {
        nails_fence::sys::blk_rescan(open_probe(node)?.as_fd())
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }

    fn dm(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()> {
        nails_fence::dm::open()?.ioctl(nr, buf)
    }

    fn set_ro(&self, node: &Path) -> io::Result<()> {
        nails_fence::sys::blk_set_ro(open_probe(node)?.as_fd(), true)
    }

    fn open(&self, node: &Path) -> io::Result<()> {
        Ok(open_probe(node).map(drop)?)
    }

    fn attach(&self, policy: &Policy, cgroup: &Path) -> io::Result<()> {
        program::attach(&program::load(&program::program(policy)?)?, cgroup)
    }

    fn kexec(&self) -> io::Result<()> {
        nails_fence::sys::kexec_file_load(None, None, c"", 0)
    }

    fn rtc(&self) -> io::Result<RtcTime> {
        // Opened as the entry opens it on the decoy (`File::open`).
        let clock = rustix::fs::open("/dev/rtc0", OFlags::RDONLY | OFlags::CLOEXEC, Perm::empty())?;
        nails_fence::sys::rtc_read_time(clock.as_fd())
    }

    fn device_fds(&self) -> io::Result<Vec<(bool, DevNum)>> {
        let mut devices = Vec::new();
        for entry in std::fs::read_dir("/proc/self/fd")? {
            let stat = rustix::fs::stat(entry?.path())?;
            let block = match FileType::from_raw_mode(stat.st_mode) {
                FileType::BlockDevice => true,
                FileType::CharacterDevice => false,
                _ => continue,
            };
            devices.push((block, DevNum::from_raw(stat.st_rdev)));
        }
        Ok(devices)
    }

    fn switch_root(&self, new_root: &Path, init: &str) {
        let moved = std::env::set_current_dir(new_root)
            .and_then(|()| Ok(rustix::mount::mount_move(".", "/")?))
            .and_then(|()| Ok(rustix::process::chroot(".")?))
            .and_then(|()| std::env::set_current_dir("/"));
        if moved.is_ok() {
            // exec returns only its error; the caller stops on any return.
            drop(Command::new(init).exec());
        }
    }
}

/// What the guard reads: the process's ID and its parent's, whether PID 1 is
/// systemd-shutdown, the type of `/` and whether anything is at `/sysroot`.
/// A fact that cannot be read is absent, and the guard refuses without it.
fn facts() -> Facts {
    let raw = |pid: rustix::process::Pid| pid.as_raw_nonzero().get();
    let no_sysroot = statx(CWD, "/sysroot", guard::SYSROOT_LOOK, StatxFlags::TYPE);
    let comm = std::fs::read_to_string("/proc/1/comm");
    Facts {
        pid: raw(rustix::process::getpid()),
        ppid: rustix::process::getppid().map_or(0, raw),
        unit: ["INVOCATION_ID", "NOTIFY_SOCKET"]
            .iter()
            .all(|name| std::env::var_os(name).is_some()),
        shutdown: matches!(comm, Ok(comm) if guard::is_shutdown(&comm)),
        root: rustix::fs::statfs("/").ok().map(|fs| fs.f_type),
        no_sysroot: matches!(no_sysroot, Err(rustix::io::Errno::NOENT)),
    }
}

fn main() -> ! {
    let args: Vec<OsString> = std::env::args_os().collect();
    match guard::mode(&facts(), &args) {
        Mode::Init(booted) => {
            // The marker the entry looks for stays in the binary.
            std::hint::black_box(nails_fence::conf::INIT_MARKER);
            exit::install_panic_hook(&REAL);
            let why = steps::run(&REAL, booted);
            exit::power_off(&REAL, why)
        }
        Mode::Hook(verb) => {
            hook::run(&REAL, verb);
            std::process::exit(0)
        }
        Mode::Tripwire => {
            exit::install_panic_hook(&REAL);
            // SIGTERM is blocked before any thread starts, so only the
            // tripwire's wait takes it.
            let watched = nails_fence::sys::block_term()
                .map_err(|_| tripwire::Alarm::Unread)
                .and_then(|()| tripwire::watch(&tripwire::System));
            match watched {
                Ok(()) => std::process::exit(0),
                Err(alarm) => {
                    REAL.say(&tripwire::line(alarm));
                    exit::halt(&REAL)
                }
            }
        }
        Mode::Refuse => {
            REAL.say(guard::REFUSAL);
            std::process::exit(2)
        }
    }
}
