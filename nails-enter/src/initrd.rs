// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The RAM disk `nails-init` boots from, held in a memory file: a first
//! archive with `/init` (nails-init) and the modules under `/lib/modules`,
//! and, once the volume is closed, a second archive with `/nails.conf`
//! appended. The file is not sealed: once the kernel holds its copy, or on
//! any way out, its bytes, keys included, are overwritten with zeros.
//!
//! The `nails-init` it carries must come from the same version as this
//! program, so that both read one configuration format: its file must hold
//! [`INIT_MARKER`].

use crate::cpio::{self, Entry};
use crate::kernel::open_in;
use crate::{Refusal, memfd};
use nails_fence::conf::INIT_MARKER;
use rustix::fd::BorrowedFd;
use rustix::fs::OFlags;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;

/// Where the RAM disk holds the modules.
pub const MODULES: &str = "lib/modules";

/// The configuration's name in the RAM disk.
pub const CONF: &str = "nails.conf";

/// Where the RAM disk holds the module at `path` of the module tree: its
/// file name under [`MODULES`], as nails-init's configuration names it.
pub fn ram_path(path: &str) -> io::Result<String> {
    let name = path.rsplit('/').next().filter(|name| !name.is_empty() && *name != "..");
    let name = name.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a module path"))?;
    Ok(format!("/{MODULES}/{name}"))
}

/// Refuse a `nails-init` that was not built with this program.
pub fn check_init(init: &[u8]) -> Result<(), Refusal> {
    let marker = INIT_MARKER.as_bytes();
    if !init.windows(marker.len()).any(|window| window == marker) {
        let text =
            "the init program beside this one is from another version; install both together";
        return Err(Refusal::new("init-version", text));
    }
    Ok(())
}

/// Read the files at `paths` below `tree` in the volume open as `root`:
/// each with its place in the RAM disk. Two files of one name refuse.
pub fn read_modules(
    root: BorrowedFd<'_>,
    tree: &str,
    paths: &[String],
) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for path in paths {
        let unreadable = |e: io::Error| {
            Refusal::new("module-unreadable", format!("cannot read {tree}/{path}: {e}"))
        };
        let at = ram_path(path).map_err(unreadable)?;
        if files.iter().any(|(known, _)| *known == at) {
            return Err(Refusal::new("module-name", format!("two modules would be {at}")));
        }
        let mut bytes = Vec::new();
        let file = open_in(root, &format!("{tree}/{path}"), OFlags::RDONLY).map_err(unreadable)?;
        File::from(file).read_to_end(&mut bytes).map_err(unreadable)?;
        files.push((at, bytes));
    }
    Ok(files)
}

/// The first archive in a new memory file: `init` as `/init`, and each
/// module at its place.
pub fn first(init: &[u8], modules: &[(String, Vec<u8>)]) -> io::Result<File> {
    let mut entries =
        vec![Entry::Dir("lib"), Entry::Dir(MODULES), Entry::File("init", 0o755, init)];
    for (at, bytes) in modules {
        entries.push(Entry::File(at.trim_start_matches('/'), 0o644, bytes));
    }
    let mut file = memfd::create()?;
    cpio::write(&mut file, &entries)?;
    Ok(file)
}

/// Append the configuration `conf` as the last archive.
pub fn append_conf(file: &mut File, conf: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::End(0))?;
    cpio::write(file, &[Entry::File(CONF, 0o600, conf)])
}

/// Overwrite every byte of `file` with zeros, then empty it.
pub fn zero(file: &File) -> io::Result<()> {
    let zeros = vec![0u8; 1 << 16];
    let len = file.metadata()?.len();
    let mut at = 0;
    while at < len {
        let n = usize::try_from((len - at).min(1 << 16)).map_err(io::Error::other)?;
        file.write_all_at(zeros.get(..n).ok_or_else(|| io::Error::other("a chunk"))?, at)?;
        at += n as u64;
    }
    file.set_len(0)
}

#[cfg(test)]
#[path = "initrd_tests.rs"]
mod tests;
