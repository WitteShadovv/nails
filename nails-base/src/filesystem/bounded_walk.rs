// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a walk of a directory of the decoy's goes, and where it stops.
//!
//! A link may lead a walk anywhere: a `result` link that a NixOS build leaves
//! in `/etc/nixos` leads to a whole system closure, and two links that lead to
//! each other's directory never end. So a walk
//! ([`Filesystem::find_files_with_pattern`]) enters no directory of the Nix
//! store through a link, enters what a link leads to once, and goes no deeper
//! than [`MAX_DEPTH`] directories. A link in place of a file is read wherever
//! it leads.

use crate::{Filesystem, NailsError, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// The store no walk enters through a link.
const STORE: &str = "/nix/store";

/// How many directories below its top a walk goes.
pub const MAX_DEPTH: usize = 32;

/// A walk under way: what it entered through links and what it left.
#[derive(Debug, Default)]
pub struct BoundedWalk {
    entered: HashSet<PathBuf>,
    /// The links into the Nix store it did not follow.
    pub left: Vec<PathBuf>,
}

/// Whether the walk goes into a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// It does.
    Enter,
    /// It does not: a link into the store, or to a directory entered already.
    Leave,
    /// It lies deeper than [`MAX_DEPTH`]: the walk cannot tell what it holds.
    TooDeep,
}

impl BoundedWalk {
    /// Whether to go into `dir`, a directory or a link to one, `depth`
    /// directories below the top.
    pub fn step<F: Filesystem>(&mut self, fs: &F, dir: &Path, depth: usize) -> Result<Step> {
        if fs.is_symlink(dir)? {
            let real = fs.canonicalize(dir)?;
            if real.starts_with(STORE) {
                self.left.push(dir.to_path_buf());
                return Ok(Step::Leave);
            }
            if !self.entered.insert(real) {
                return Ok(Step::Leave);
            }
        }
        Ok(if depth > MAX_DEPTH {
            Step::TooDeep
        } else {
            Step::Enter
        })
    }
}

/// The error of a walk that stopped at `dir`, too deep to go on.
pub fn too_deep(dir: &Path) -> NailsError {
    let text = format!("lies more than {MAX_DEPTH} directories deep, and NAILS reads no deeper");
    NailsError::io(dir, std::io::Error::other(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MockFilesystem, RealFilesystem};
    use std::os::unix::fs::symlink;

    #[test]
    fn a_link_into_the_store_is_left_and_one_elsewhere_entered_once() {
        let fs = MockFilesystem::new();
        for (to, link) in [
            ("/nix/store/x-nixos-system", "/etc/nixos/result"),
            ("/home/a/nixos", "/etc/nixos/mine"),
            ("/home/a/nixos", "/etc/nixos/again"),
        ] {
            fs.create_symlink(Path::new(to), Path::new(link)).unwrap();
        }
        let mut walk = BoundedWalk::default();
        let mut step = |dir: &str, depth| walk.step(&fs, Path::new(dir), depth).unwrap();
        assert_eq!(step("/etc/nixos/result", 1), Step::Leave);
        assert_eq!(step("/etc/nixos/mine", 1), Step::Enter);
        assert_eq!(step("/etc/nixos/again", 1), Step::Leave);
        assert_eq!(step("/etc/nixos/hosts", MAX_DEPTH), Step::Enter);
        assert_eq!(step("/etc/nixos/hosts", MAX_DEPTH + 1), Step::TooDeep);
        assert_eq!(walk.left, [Path::new("/etc/nixos/result")]);
    }

    /// Links that lead round in a loop end the walk instead of multiplying
    /// it, and a tree too deep is an error that names the place.
    #[test]
    fn a_real_walk_ends_on_loops_and_names_a_tree_too_deep() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().canonicalize().unwrap();
        for name in ["a", "b"] {
            std::fs::create_dir(top.join(name)).unwrap();
            std::fs::write(top.join(name).join("x.nix"), "").unwrap();
            for (link, to) in [("up", ".."), ("a", "../a"), ("b", "../b")] {
                symlink(to, top.join(name).join(link)).unwrap();
            }
        }
        let found = RealFilesystem
            .find_files_with_pattern(&top, ".nix")
            .unwrap();
        assert!(found.contains(&top.join("a/x.nix")) && found.contains(&top.join("b/x.nix")));
        assert!(found.len() < 20, "{found:?}");

        // The deepest directory a walk enters, then one more, away from the
        // links, which lead to it by longer ways too.
        let dir = tempfile::tempdir().unwrap();
        let deepest = (0..MAX_DEPTH).fold(dir.path().to_path_buf(), |at, _| at.join("d"));
        std::fs::create_dir_all(&deepest).unwrap();
        std::fs::write(deepest.join("y.nix"), "").unwrap();
        let find = || RealFilesystem.find_files_with_pattern(dir.path(), ".nix");
        assert_eq!(find().unwrap(), [deepest.join("y.nix")]);
        std::fs::create_dir(deepest.join("d")).unwrap();
        let error = find().unwrap_err();
        assert!(error.to_string().contains("directories deep"), "{error}");
    }
}
