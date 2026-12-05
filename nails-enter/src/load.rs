// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kexec load, through nails-fence's `kexec_file_load`: the kernel and
//! the RAM disk from their memory files, and the command line.
//!
//! The dry run loads the real kernel with the first archive while the
//! volume is still open, then unloads it, so that every refusal the kernel
//! can give (kexec disabled, a signature or lockdown refusal, an image it
//! cannot boot) comes before the close and not after it. The final load
//! comes after the close, with the configuration appended. After any
//! unload the entry reads `/sys/kernel/kexec_loaded` again, since an image
//! left loaded would turn any later reboot into an entry.

use crate::Refusal;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::path::Path;

/// `KEXEC_FILE_UNLOAD`.
const UNLOAD: libc::c_ulong = 1;

/// Where the kernel says whether an image is loaded.
pub const KEXEC_LOADED: &str = "/sys/kernel/kexec_loaded";

/// Load `kernel` with the RAM disk `initrd` and the command line `cmdline`.
pub fn load(kernel: &File, initrd: &File, cmdline: &str) -> io::Result<()> {
    let cmdline = CString::new(cmdline)?;
    nails_fence::sys::kexec_file_load(Some(kernel.as_fd()), Some(initrd.as_fd()), &cmdline, 0)
}

/// Unload the loaded image, if any.
pub fn unload() -> io::Result<()> {
    nails_fence::sys::kexec_file_load(None, None, c"", UNLOAD)
}

/// Whether an image is loaded, as the text of `kexec_loaded` says: `1` or
/// `0`, anything else an error.
pub fn is_loaded(text: &str) -> io::Result<bool> {
    match text.trim() {
        "1" => Ok(true),
        "0" => Ok(false),
        other => Err(io::Error::other(format!("kexec_loaded reads {other:?}"))),
    }
}

/// Whether an image is loaded now.
pub fn loaded(path: &Path) -> io::Result<bool> {
    is_loaded(&std::fs::read_to_string(path)?)
}

/// What the operator reads when the kernel refuses a load with `error`.
pub fn refusal(error: &io::Error) -> Refusal {
    let why = match error.raw_os_error() {
        Some(libc::EPERM) => {
            "the running kernel does not allow loading a kernel (kexec_load_disabled, lockdown or a signature rule)"
        }
        Some(libc::EKEYREJECTED | libc::EBADMSG) => {
            "the running kernel rejects the kernel's signature"
        }
        Some(libc::ENOEXEC) => "the running kernel cannot boot this kernel image",
        Some(libc::EBUSY) => "another kernel load is under way",
        _ => "the running kernel refused to load the kernel",
    };
    Refusal::new("kexec-load", format!("{why}: {error}"))
}

/// The dry run: load, unload, and check that nothing stays loaded.
pub fn dry_run(kernel: &File, initrd: &File, cmdline: &str) -> Result<(), Refusal> {
    load(kernel, initrd, cmdline).map_err(|e| refusal(&e))?;
    let unloaded = unload().and_then(|()| loaded(Path::new(KEXEC_LOADED)));
    match unloaded {
        Ok(false) => Ok(()),
        Ok(true) => {
            Err(Refusal::new("kexec-unload", "a kernel stayed loaded after the trial load"))
        }
        Err(e) => {
            Err(Refusal::new("kexec-unload", format!("the trial load could not be undone: {e}")))
        }
    }
}

#[cfg(test)]
#[path = "load_tests.rs"]
mod tests;
