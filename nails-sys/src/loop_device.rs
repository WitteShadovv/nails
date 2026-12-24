// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The loop driver's record of what a loop device is bound to.
//!
//! The driver keeps the file a loop device is bound to, and
//! `LOOP_GET_STATUS64` reads back the device and inode that file shows. That
//! tells where the file's data lies by device number, not by the path the
//! driver shows, so a mount made over the file's folder later does not make it
//! look like a file of that mount. The base crate's filesystem seam reads its
//! loop records here.
//!
//! The recorded device is the one the file itself shows (its `st_dev`). For
//! most filesystems that is the number the mount table shows, but btrfs gives
//! each subvolume a number of its own, which no mount line shows.

use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// What the loop driver recorded of the file a loop device is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopRecord {
    /// The device the file is on (its `st_dev`, `lo_device`).
    pub device: u64,
    /// The file's inode number on that device (its `st_ino`, `lo_inode`).
    pub inode: u64,
    /// The device the file is, when it is a block device node (its
    /// `st_rdev`, `lo_rdevice`); 0 for a regular file.
    pub rdevice: u64,
}

/// `struct loop_info64` from `<linux/loop.h>`, which `LOOP_GET_STATUS64`
/// fills. Only the two devices and the inode are read; the rest mirrors the
/// kernel's layout.
#[repr(C)]
#[allow(dead_code)]
struct LoopInfo64 {
    lo_device: u64,
    lo_inode: u64,
    lo_rdevice: u64,
    lo_offset: u64,
    lo_sizelimit: u64,
    lo_number: u32,
    lo_encrypt_type: u32,
    lo_encrypt_key_size: u32,
    lo_flags: u32,
    lo_file_name: [u8; 64],
    lo_crypt_name: [u8; 64],
    lo_encrypt_key: [u8; 32],
    lo_init: [u64; 2],
}

/// `LOOP_GET_STATUS64`: a plain number, from before ioctls encoded their
/// argument's size.
const LOOP_GET_STATUS64: rustix::ioctl::Opcode = 0x4C05;

/// The loop driver's record of the backing file of the loop device at
/// `node`. The node is opened read-only and never written; a node that is
/// no loop device, or one bound to nothing, is an error. The driver reads the
/// file's device and inode from the file's filesystem, so this waits for that
/// filesystem to answer.
#[allow(unsafe_code)]
pub fn record(node: &Path) -> io::Result<LoopRecord> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(node)?;
    // SAFETY: LOOP_GET_STATUS64 writes one `struct loop_info64` through the
    // pointer the Getter passes, and LoopInfo64 has that layout.
    let info = unsafe {
        rustix::ioctl::ioctl(
            &file,
            rustix::ioctl::Getter::<LOOP_GET_STATUS64, LoopInfo64>::new(),
        )
    }?;
    Ok(LoopRecord {
        device: info.lo_device,
        inode: info.lo_inode,
        rdevice: info.lo_rdevice,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_that_is_no_loop_device_has_no_record() {
        // /dev/null opens, but the loop driver does not answer for it.
        assert!(record(Path::new("/dev/null")).is_err());
        assert!(record(Path::new("/dev/nails-no-such-loop")).is_err());
    }

    /// A pipe in the node's place is an error, and the open does not wait
    /// for a writer.
    #[test]
    fn a_pipe_has_no_record_and_does_not_block() {
        use rustix::fs::{CWD, FileType, Mode, mknodat};
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        mknodat(CWD, &pipe, FileType::Fifo, Mode::from_raw_mode(0o600), 0).unwrap();
        assert!(record(&pipe).is_err());
    }
}
