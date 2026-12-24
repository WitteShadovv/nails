// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Where this program's own file lies. The configuration, the hidden volume
//! and every command line NAILS prints are found from it.
//!
//! That is the running file, except in the window's helper on the decoy. The
//! helper runs from a copy in RAM, so that the volume can close while it
//! runs, and the kernel then names no file. It proves at its start which file
//! it is a copy of and says so here, once ([`set`]).

use std::path::PathBuf;
use std::sync::OnceLock;

static COPY_OF: OnceLock<PathBuf> = OnceLock::new();

/// Name `path` as the file this process is a copy of. The first call counts.
pub fn set(path: PathBuf) {
    let _ = COPY_OF.set(path);
}

/// The path of this program's own file.
///
/// # Errors
///
/// That the kernel does not name the running file.
pub fn path() -> std::io::Result<PathBuf> {
    match COPY_OF.get() {
        Some(path) => Ok(path.clone()),
        None => std::env::current_exe(),
    }
}

/// A path that leads to this program's own file even after the running file
/// was moved: the kernel's link to it, unless this process is a copy.
#[must_use]
pub fn link() -> PathBuf {
    COPY_OF
        .get()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("/proc/self/exe"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Without a copy the running file counts. The other half needs a process
    /// of its own: `nails-cli/tests/gui_launcher.rs` runs a helper from RAM.
    #[test]
    fn a_program_that_is_no_copy_is_the_running_file() {
        assert_eq!(path().unwrap(), std::env::current_exe().unwrap());
        assert_eq!(link(), PathBuf::from("/proc/self/exe"));
    }
}
