// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entry's copies in RAM. `activate` runs from the volume it unmounts
//! before the kexec, so it runs from a copy of itself in an anonymous memory
//! file (a memfd), whose mapping pins no filesystem, and it holds the kernel
//! and the RAM disk in such files for the same reason. A copy is sealed
//! against every change once written. The descriptor `memfd_create` returns
//! is writable but does not count as a writer of the file, so `execve` and
//! `kexec_file_load`, which refuse a file someone holds open for writing,
//! read it; no other descriptor of a copy is ever opened.
//!
//! The copy of the program learns where it came from by its name
//! (`argv[0]`), and believes it only when that file holds its own bytes.
//! Its memory is locked, and it neither dumps core nor lets another process
//! of the same user read its memory, since it holds keys.

use rustix::fs::{MemfdFlags, OFlags, SealFlags};
use rustix::mm::MlockAllFlags;
use rustix::process::{DumpableBehavior, Resource, Rlimit};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where the running program's own file shows.
pub const SELF_EXE: &str = "/proc/self/exe";

/// How `/proc/self/exe` names an anonymous memory file.
const MEMFD: &[u8] = b"/memfd:";

/// The name every copy carries: neutral, since `/proc` shows it.
const NAME: &str = "copy";

/// A new memory file, empty, that can be sealed.
pub fn create() -> io::Result<File> {
    let fd = rustix::fs::memfd_create(NAME, MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
    Ok(File::from(fd))
}

/// Seal `file` against every change: its size and its bytes stay as they
/// are, and no seal can be taken off.
pub fn seal(file: &File) -> io::Result<()> {
    let seals = SealFlags::SEAL | SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE;
    Ok(rustix::fs::fcntl_add_seals(file, seals)?)
}

/// A sealed memory file holding everything `from` reads, read from its
/// start.
pub fn copy(from: &mut impl Read) -> io::Result<File> {
    let mut file = create()?;
    io::copy(from, &mut file)?;
    seal(&file)?;
    file.rewind()?;
    Ok(file)
}

/// Whether the link `exe`, as `/proc/self/exe` reads, names a memory file.
pub fn is_memfd(exe: &Path) -> bool {
    exe.as_os_str().as_bytes().starts_with(MEMFD)
}

/// Whether this process runs from a memory file.
pub fn running_from_memfd() -> io::Result<bool> {
    Ok(is_memfd(&std::fs::read_link(SELF_EXE)?))
}

/// Run this program again from a sealed copy in a memory file, with `args`
/// after its name, and the path of the file it ran from as its name. It
/// returns only the error that kept the copy from running.
pub fn reexec(args: impl IntoIterator<Item = OsString>) -> io::Error {
    let run = || -> io::Result<io::Error> {
        let from = std::fs::canonicalize(SELF_EXE)?;
        let copy = copy(&mut File::open(SELF_EXE)?)?;
        let path = format!("/proc/self/fd/{}", copy.as_raw_fd());
        Ok(Command::new(path).arg0(&from).args(args).exec())
    };
    match run() {
        Ok(error) | Err(error) => error,
    }
}

/// Whether two readers give the same bytes to their ends.
pub fn same_bytes(a: &mut impl Read, b: &mut impl Read) -> io::Result<bool> {
    let (mut left, mut right) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    loop {
        let n = read_full(a, &mut left)?;
        if read_full(b, &mut right)? != n || left.get(..n) != right.get(..n) {
            return Ok(false);
        }
        if n == 0 {
            return Ok(true);
        }
    }
}

/// Read into `buf` until it is full or the reader ends: how much it read.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest)? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

/// The file this copy was made from, as [`reexec`] named it in `arg0`:
/// an absolute path whose file holds the bytes of `exe` (this program).
pub fn origin(arg0: &Path, exe: &Path) -> io::Result<PathBuf> {
    let refused = || io::Error::new(io::ErrorKind::InvalidInput, "not the program's own file");
    if !arg0.is_absolute()
        || !same_bytes(
            &mut File::from(nails_sys::decoy::open(arg0, OFlags::RDONLY)?),
            &mut File::open(exe)?,
        )?
    {
        return Err(refused());
    }
    Ok(arg0.to_path_buf())
}

/// Keep this process's memory in RAM and out of every dump: its pages
/// locked, now and later, no core file, and no reading of its memory by
/// another process of the same user.
pub fn harden() -> io::Result<()> {
    rustix::mm::mlockall(MlockAllFlags::CURRENT | MlockAllFlags::FUTURE)?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    let none = Rlimit { current: Some(0), maximum: Some(0) };
    Ok(rustix::process::setrlimit(Resource::Core, none)?)
}

#[cfg(test)]
#[path = "memfd_tests.rs"]
mod tests;
