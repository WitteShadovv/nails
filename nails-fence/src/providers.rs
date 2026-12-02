// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The modules that register the character devices the device program
//! denies by name. A name registers when its module initializes, so a
//! module loaded after the program is built would bring a major the program
//! does not deny. The entry therefore resolves each name's provider in the
//! hidden kernel's `modules.builtin` and `modules.dep`, as modprobe does,
//! and `nails-init` loads every one before it builds the program.

use crate::invalid;
use std::io;

/// Each denied name with a provider, and the module that registers it at
/// its init. `vfio-dev` is left out: it registers in `vfio`'s init where
/// the kernel has it at all.
pub const PROVIDERS: [(&str, &str); 9] = [
    ("sg", "sg"),
    ("bsg", "bsg"),
    ("nvme", "nvme_core"),
    ("nvme-generic", "nvme_core"),
    ("tpm", "tpm"),
    ("mtd", "mtd"),
    ("vfio", "vfio"),
    ("uio", "uio"),
    ("rpmb", "mmc_block"),
];

/// Where a denied name comes from in one kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Provider {
    /// Built in: the name registered at boot.
    Builtin(&'static str),
    /// A module: the paths of `modules.dep` to load, in order, its own last.
    Module(&'static str, Vec<String>),
    /// No module of this kernel registers the name.
    None(&'static str),
}

/// The module name of a path of `modules.builtin` or `modules.dep`, with
/// dashes read as underscores, as modprobe reads them.
fn module_name(path: &str) -> io::Result<String> {
    let file = path.rsplit('/').next().ok_or_else(|| invalid(path))?;
    let (stem, rest) = file.split_once(".ko").ok_or_else(|| invalid(path))?;
    if stem.is_empty() || !["", ".xz", ".zst", ".gz"].contains(&rest) {
        return Err(invalid(path));
    }
    Ok(stem.replace('-', "_"))
}

/// Each name of [`PROVIDERS`], resolved in a kernel's `modules.builtin` and
/// `modules.dep`. A line that is not a module, or a module listed twice, is
/// an error.
pub fn resolve(builtin: &str, dep: &str) -> io::Result<Vec<Provider>> {
    let builtin: Vec<String> = builtin
        .lines()
        .map(module_name)
        .collect::<io::Result<_>>()?;
    let mut modules = Vec::new();
    for line in dep.lines() {
        let (path, deps) = line.split_once(':').ok_or_else(|| invalid(line))?;
        let deps: Vec<&str> = deps.split_whitespace().collect();
        modules.push((module_name(path)?, path, deps));
    }
    let resolve = |&(name, module): &(&'static str, &str)| {
        let mut found = modules.iter().filter(|(m, ..)| m == module);
        match (found.next(), found.next()) {
            _ if builtin.iter().any(|m| m == module) => Ok(Provider::Builtin(name)),
            (None, _) => Ok(Provider::None(name)),
            (Some((_, path, deps)), None) => {
                let load = deps.iter().rev().chain([path]);
                Ok(Provider::Module(
                    name,
                    load.map(|p| p.to_string()).collect(),
                ))
            }
            (Some(_), Some(_)) => Err(invalid(format!("{module} listed twice"))),
        }
    };
    PROVIDERS.iter().map(resolve).collect()
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod tests;
