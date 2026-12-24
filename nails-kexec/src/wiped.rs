// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The RAM disk's memory file, which never outlives the entry with keys in it.

use nails_enter::initrd;
use std::fs::File;

/// The RAM disk's memory file, overwritten with zeros when it goes out of
/// scope, since the configuration appended to it holds the keys. The end
/// ([`crate::finish`]) and the steps between the close and the end zero it on
/// each of their ways out already; this covers any way out of `enter` they do not
/// reach, the unwinding of a panic among them (the binary unwinds). A second
/// overwrite of an emptied file writes nothing.
pub(crate) struct Wiped(pub(crate) File);

impl Drop for Wiped {
    fn drop(&mut self) {
        match initrd::zero(&self.0) {
            Ok(()) | Err(_) => {}
        }
    }
}

impl std::ops::Deref for Wiped {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl std::ops::DerefMut for Wiped {
    fn deref_mut(&mut self) -> &mut File {
        &mut self.0
    }
}
