// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The modules the configuration lists, loaded in its order: the hidden
//! disk's driver chain, dm-mod, dm-crypt, the ciphers and ext4, then the
//! providers of the character devices the program denies by name. A name
//! registers when its module initializes, so a provider loaded after the
//! program is built would bring a major the program does not deny. Every
//! provider therefore loads first, and nails-init stops unless each denied
//! name the kernel has a provider of is registered then.
//!
//! A compressed module file (`.ko.xz`, `.ko.zst`, `.ko.gz`) is loaded for
//! the kernel to decompress, which a kernel built without module
//! decompression refuses: that stops like any other refused load.
//!
//! A module already loaded (EEXIST) is fine, and so is one that finds no
//! device to drive (ENODEV): a cipher's x86 module answers ENODEV on a
//! processor without the instructions it needs, where the generic module
//! beside it does the work. A module that needs such a module's symbols
//! then cannot link, and the kernel answers ENOENT for it (serpent_avx2
//! after serpent_avx_x86_64 on a processor without AVX): that is fine too.
//! A module file that does not open stops. A load's answer proves nothing
//! either way; every need is proven by its effect: the denied names in
//! `/proc/devices` (stop 5), the hidden disk found (stop 6, or 21 for a disk whose range differs), the crypt
//! layers mapped (stop 11) and the hidden root mounted (stop 15).

use crate::exit::{Kernel, Why, stop_if};
use crate::guard::SYSROOT_LOOK;
use crate::{at, majors};
use nails_fence::conf::Conf;
use nails_fence::providers::PROVIDERS;
use rustix::fs::{CWD, StatxFlags, statx};
use std::path::{Path, PathBuf};

/// Whether the module file at `path` is compressed, which the kernel then
/// decompresses itself: a `.ko.xz`, `.ko.zst` or `.ko.gz` file.
pub fn compressed(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str());
    name.is_some_and(|name| [".ko.xz", ".ko.zst", ".ko.gz"].iter().any(|end| name.ends_with(end)))
}

/// Whether a `module` line of `conf` loads the module `name`: a file
/// `<name>.ko`, compressed or not (`nvme-core.ko` is not `nvme`).
pub fn loads(conf: &Conf, name: &str) -> bool {
    conf.modules.iter().any(|path| stem(path) == name)
}

/// The module name of the file at `path`, `<name>.ko` compressed or not.
fn stem(path: &str) -> &str {
    let file = Path::new(path).file_name().and_then(|file| file.to_str());
    file.and_then(|file| file.split_once(".ko")).map_or("", |(stem, _)| stem)
}

/// The storage form (`nails_fence::cmdline::STORAGE`) the configuration's
/// modules need: the NVMe driver kept from loading unless the configuration
/// loads it, and the VMD driver likewise (invariant 9).
pub fn storage(conf: &Conf) -> &'static str {
    match (loads(conf, "nvme"), loads(conf, "vmd")) {
        (true, true) => "",
        (true, false) => ",vmd",
        (false, _) => ",nvme,vmd",
    }
}

/// The sysfs directory of a `nobind` line's PCI function, whose vendor and
/// device must be the line's, and the line's `vendor:device`.
fn function<'a>(k: &impl Kernel, line: &'a str) -> Result<(PathBuf, &'a str), Why> {
    let (address, id) = line.split_once(' ').ok_or(Why::Storage)?;
    let pci = |b: u8| b.is_ascii_hexdigit() || b == b':' || b == b'.';
    let address = Some(address).filter(|a| a.bytes().all(pci)).ok_or(Why::Storage)?;
    let dir = at(k, &format!("/sys/bus/pci/devices/{address}"));
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).map_err(|_| Why::Storage);
    let found = format!("{}:{}", read("vendor")?.trim(), read("device")?.trim());
    (found.replace("0x", "") == id).then_some((dir, id)).ok_or(Why::Storage)
}

/// Whether the PCI function at `dir` has no driver, or one of `allowed`.
fn held(dir: &Path, allowed: &[&str]) -> bool {
    match std::fs::read_link(dir.join("driver")) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(driver) => driver.file_name().is_some_and(|name| allowed.iter().any(|a| name == *a)),
    }
}

/// Keep each `nobind` PCI function from every driver first: its vendor and
/// device must be the entry's, then its `driver_override` is `none`, before
/// any module can bind it (invariant 9; the bound controllers are counted
/// after the load). An NVIDIA function (`10de`) also gets `auto` in its
/// `power/control`, so the GPU may sleep, and leaves a built-in stub that
/// took it at the kernel's scan (`unbind`, which the override then keeps);
/// another NVMe drive's power is left as it was. Then load each `module` line, then each `provider`
/// line, in order, each with the parameters the command line carries for
/// it. A module
/// already loaded, with no device to drive, or missing a symbol of one with
/// none, is fine; any other error, and a file that does not open, stops at
/// its line (`pci-stub` first, which the entry lists so and which gets the
/// command line's claim of every NVIDIA function). Then every `nobind`
/// function must still have no driver, every other NVIDIA function
/// (`10de`) none, the stub or `xhci_hcd` (a USB-C controller, which a
/// built-in `xhci_pci` takes before the stub module), and every denied name but the
/// configuration's
/// `noprovider` ones must be in `/proc/devices`.
pub fn load(k: &impl Kernel, conf: &Conf) -> Result<(), Why> {
    for line in &conf.nobind {
        let (dir, id) = function(k, line)?;
        std::fs::write(dir.join("driver_override"), "none").map_err(|_| Why::Storage)?;
        if id.starts_with("10de:") {
            std::fs::write(dir.join("power/control"), "auto").map_err(|_| Why::Storage)?;
            if !held(&dir, &[]) && held(&dir, &["pci-stub"]) {
                let address = dir.file_name().ok_or(Why::Storage)?.as_encoded_bytes();
                std::fs::write(dir.join("driver/unbind"), address).map_err(|_| Why::Storage)?;
            }
        }
    }
    let fine = |e: &std::io::Error| {
        matches!(e.raw_os_error(), Some(libc::EEXIST | libc::ENODEV | libc::ENOENT))
    };
    let cmdline = std::fs::read_to_string(at(k, "/proc/cmdline")).map_err(|_| Why::Cmdline)?;
    for (line, path) in conf.modules.iter().chain(&conf.providers).enumerate() {
        let params = nails_fence::cmdline::params(&cmdline, stem(path));
        let loaded = k.load_module(&at(k, path), &params);
        stop_if(loaded.as_ref().is_err_and(|e| !fine(e)), Why::Module(line + 1))?;
    }
    for line in &conf.nobind {
        let look = statx(CWD, function(k, line)?.0.join("driver"), SYSROOT_LOOK, StatxFlags::TYPE);
        stop_if(!matches!(look, Err(rustix::io::Errno::NOENT)), Why::Storage)?;
    }
    let devices = std::fs::read_dir(at(k, "/sys/bus/pci/devices")).map_err(|_| Why::Storage)?;
    for entry in devices {
        let dir = entry.map_err(|_| Why::Storage)?.path();
        let vendor = std::fs::read_to_string(dir.join("vendor")).map_err(|_| Why::Storage)?;
        let held = held(&dir, &["pci-stub", "xhci_hcd"]);
        stop_if(vendor.trim() == "0x10de" && !held, Why::Storage)?;
    }
    let majors = majors(k).map_err(|_| Why::Names)?;
    let missing = PROVIDERS.iter().any(|(name, _)| {
        !conf.noproviders.iter().any(|n| n == name) && majors.char_named(name).is_empty()
    });
    (!missing).then_some(()).ok_or(Why::Names)
}

#[cfg(test)]
#[path = "modules_tests.rs"]
mod tests;
