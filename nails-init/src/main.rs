// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! `nails-init`, the PID 1 of the kexec entry's RAM disk. The guard is its
//! first statement. In the power-off hook's mode it powers off for every
//! verb but `poweroff`. Until the steps land, the PID 1 mode refuses as an
//! ordinary start does: the binary prints one line and exits with status 2.
//!
//! This file is the kernel's side of the seam: [`Real`] makes each act the
//! library decides. Nothing else in the crate makes a system call that
//! changes anything.

#![forbid(unsafe_code)]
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
use nails_fence::program::{self, Policy};
use nails_fence::sys::{DmBuf, open_probe};
use nails_fence::sysfs::DevNum;
use nails_init::exit::Kernel;
use nails_init::guard::{self, Facts, Mode};
use nails_init::hook;
use rustix::fs::{FileType, Mode as Perm, OFlags};
use rustix::mount::MountFlags;
use rustix::system::RebootCommand;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The kernel itself.
struct Real;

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

    fn halt(&self) -> ! {
        rustix::fs::sync();
        match rustix::system::reboot(RebootCommand::PowerOff) {
            // reboot(2) returns only when it failed: wait for the power
            // button, never for the decoy.
            Ok(()) | Err(_) => {}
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

    fn load_module(&self, path: &Path) -> io::Result<()> {
        let file = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Perm::empty())?;
        Ok(rustix::system::finit_module(&file, c"", 0)?)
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
}

/// What the guard reads: the process's ID, whether PID 1 is
/// systemd-shutdown, the type of `/` and whether anything is at `/sysroot`.
/// A fact that cannot be read is absent, and the guard refuses without it.
fn facts() -> Facts {
    let raw = |pid: rustix::process::Pid| pid.as_raw_nonzero().get();
    let no_sysroot = std::fs::symlink_metadata("/sysroot");
    let comm = std::fs::read_to_string("/proc/1/comm");
    Facts {
        pid: raw(rustix::process::getpid()),
        shutdown: matches!(comm, Ok(comm) if guard::is_shutdown(&comm)),
        root: rustix::fs::statfs("/").ok().map(|fs| fs.f_type),
        no_sysroot: matches!(no_sysroot, Err(e) if e.kind() == io::ErrorKind::NotFound),
    }
}

fn main() -> ! {
    let args: Vec<OsString> = std::env::args_os().collect();
    match guard::mode(&facts(), &args) {
        Mode::Hook(verb) => {
            hook::run(&Real, verb);
            std::process::exit(0)
        }
        Mode::Init(_) | Mode::Refuse => {
            Real.say(guard::REFUSAL);
            std::process::exit(2)
        }
    }
}
