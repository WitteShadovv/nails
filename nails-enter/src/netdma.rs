// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The network functions let go before the kexec. A network card can keep
//! receiving after the decoy's shutdown (e1000e leaves an 82574's receiver
//! on; iwlwifi has no shutdown step at all), and the next kernel's driver
//! turns bus mastering back on before it resets the card, which then writes
//! frames through the decoy's old receive ring into the session's memory.
//! Unbinding the driver stops the card the way its driver's remove step
//! does; taking the link down or resetting the function through sysfs does
//! not. So right before the kexec, after everything that still needs the
//! network, the entry unbinds the driver of every PCI function of the
//! network class (`0x02xxxx`: wired and wireless), and checks that none is
//! left bound. A failed unbind stops the entry.

use std::io;
use std::path::{Path, PathBuf};

/// Where sysfs lists the PCI functions.
pub const PCI_DEVICES: &str = "/sys/bus/pci/devices";

/// Whether a function's `class` attribute (`0x020000`) is the network
/// class.
pub fn is_network(class: &str) -> bool {
    let class = class.trim();
    class.len() == 8
        && class.starts_with("0x02")
        && class.bytes().skip(2).all(|b| b.is_ascii_hexdigit())
}

/// The network functions below `devices` that a driver holds: each
/// function's address and its driver's directory.
pub fn bound(devices: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(devices)? {
        let entry = entry?;
        let function = entry.path();
        if !is_network(&std::fs::read_to_string(function.join("class"))?) {
            continue;
        }
        match std::fs::canonicalize(function.join("driver")) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            driver => found.push((entry.file_name().to_string_lossy().into_owned(), driver?)),
        }
    }
    found.sort();
    Ok(found)
}

/// Unbind the driver of every network function below `devices`, then
/// check that none is bound: the functions it let go.
pub fn unbind_all(devices: &Path) -> io::Result<Vec<String>> {
    let functions = bound(devices)?;
    for (address, driver) in &functions {
        std::fs::write(driver.join("unbind"), address)?;
    }
    if let Some((address, _)) = bound(devices)?.first() {
        return Err(io::Error::other(format!("the network function {address} is still bound")));
    }
    Ok(functions.into_iter().map(|(address, _)| address).collect())
}

#[cfg(test)]
#[path = "netdma_tests.rs"]
mod tests;
