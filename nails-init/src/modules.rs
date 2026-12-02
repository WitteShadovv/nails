// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The modules the configuration lists, loaded in its order: the hidden
//! disk's driver chain, dm-mod, dm-crypt, the ciphers and ext4, then the
//! providers of the character devices the program denies by name. A name
//! registers when its module initializes, so a provider loaded after the
//! program is built would bring a major the program does not deny. Every
//! provider therefore loads first, and nails-init stops unless each denied
//! name the kernel has a provider of is registered then.

use crate::exit::{Kernel, Why};
use crate::{at, majors};
use nails_fence::conf::Conf;
use nails_fence::providers::PROVIDERS;

/// Load each `module` line, then each `provider` line, in order. A module
/// already loaded is fine; any other error stops at its line. Then every
/// denied name but the configuration's `noprovider` ones must be in
/// `/proc/devices`.
pub fn load(k: &impl Kernel, conf: &Conf) -> Result<(), Why> {
    for (line, path) in conf.modules.iter().chain(&conf.providers).enumerate() {
        match k.load_module(&at(k, path)) {
            Err(e) if e.raw_os_error() != Some(libc::EEXIST) => return Err(Why::Module(line + 1)),
            Ok(()) | Err(_) => {}
        }
    }
    let majors = majors(k).map_err(|_| Why::Names)?;
    for (name, _) in PROVIDERS {
        let none = conf.noproviders.iter().any(|n| n == name);
        if !none && majors.char_named(name).is_empty() {
            return Err(Why::Names);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "modules_tests.rs"]
mod tests;
