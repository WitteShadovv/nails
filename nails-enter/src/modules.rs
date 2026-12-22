// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The modules the RAM disk carries. `nails-init` has no modprobe, so the
//! entry resolves every module the session needs in the kernel's own module
//! tree, as modprobe would, and lists them in load order: the drivers
//! between the bus and the disk the volume lies on (the bus first), `zram`
//! where the kernel has it, the algorithms each crypt layer names, then
//! `dm_mod`, `dm_crypt` and `ext4`.
//!
//! A name resolves as modprobe resolves it: a module of that name; else
//! every module an alias pattern of `modules.alias` matches, all of them,
//! since an accelerated module answers ENODEV on a processor without its
//! instructions and the generic one beside it does the work; else a
//! built-in module or alias (`modules.builtin.modinfo`, `modules.builtin`),
//! which needs nothing. Dashes and underscores are the same outside a
//! bracket. A module loads after the names of its soft dependencies'
//! `pre:` list and after its dependencies, and the names of its `post:`
//! list load after it; a soft dependency the kernel lacks is skipped, as
//! modprobe skips it.
//!
//! A module that asks the kernel for an algorithm by name when it starts
//! needs that algorithm loaded first, which depmod's files do not show.
//! [`START_NEEDS`] lists those, each read as `pre:` names.

use crate::Refusal;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::Path;

/// Modules that allocate an algorithm by name in their init, and the names
/// they ask for. `encrypted_keys`, which `dm_crypt` links against, allocates
/// `cbc(aes)` and `sha256` (`security/keys/encrypted-keys/encrypted.c`,
/// `init_encrypted`), and fails to start without them.
pub const START_NEEDS: [(&str, &[&str]); 1] =
    [("encrypted_keys", &["crypto-cbc(aes)", "crypto-cbc", "crypto-aes", "crypto-sha256"])];

/// A module tree's index, read from its depmod files.
#[derive(Debug, Default)]
pub struct Index {
    /// Each loadable module by name: its path and its dependencies' paths.
    modules: BTreeMap<String, (String, Vec<String>)>,
    /// The alias patterns of loadable modules, in file order, and their
    /// modules.
    aliases: Vec<(String, String)>,
    /// The built-in modules' names and alias patterns.
    builtin: BTreeSet<String>,
    builtin_aliases: Vec<String>,
    /// Each module's soft dependencies: the names before it, and after it.
    softdeps: BTreeMap<String, (Vec<String>, Vec<String>)>,
}

/// What a name resolves to.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// Loadable modules, by name.
    Modules(Vec<String>),
    /// Built into the kernel.
    Builtin,
}

/// `name` with dashes read as underscores outside brackets, as modprobe
/// compares names and aliases.
pub fn normalize(name: &str) -> String {
    let mut depth = 0usize;
    let swap = |c: char, depth: &mut usize| match c {
        '[' => {
            *depth += 1;
            c
        }
        ']' => {
            *depth = depth.saturating_sub(1);
            c
        }
        '-' if *depth == 0 => '_',
        c => c,
    };
    name.chars().map(|c| swap(c, &mut depth)).collect()
}

/// The module name of a module path, its suffixes off and dashes read as
/// underscores.
pub fn module_name(path: &str) -> io::Result<String> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, format!("not a module: {path}"));
    let file = Path::new(path).file_name().and_then(|file| file.to_str()).ok_or_else(bad)?;
    let (stem, rest) = file.split_once(".ko").ok_or_else(bad)?;
    if stem.is_empty() || !["", ".xz", ".zst", ".gz"].contains(&rest) {
        return Err(bad());
    }
    Ok(normalize(stem))
}

/// Whether the shell pattern `pattern` (`*`, `?` and `[...]` classes, as
/// fnmatch reads aliases) matches all of `text`.
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star) = (0, 0, None);
    while ti < t.len() {
        let step = match p.get(pi) {
            Some('*') => {
                star = Some((pi, ti));
                pi += 1;
                continue;
            }
            Some('?') => Some(pi + 1),
            Some('[') => class(&p, pi, t.get(ti).copied()),
            Some(c) => (Some(c) == t.get(ti)).then_some(pi + 1),
            None => None,
        };
        match (step, star) {
            (Some(next), _) => (pi, ti) = (next, ti + 1),
            (None, Some((at, from))) => (pi, ti, star) = (at + 1, from + 1, Some((at, from + 1))),
            (None, None) => return false,
        }
    }
    p.get(pi..).is_some_and(|rest| rest.iter().all(|c| *c == '*'))
}

/// Whether the class starting at `p[at]` (`[`) holds `c`: where the pattern
/// goes on after it, or `None`.
fn class(p: &[char], at: usize, c: Option<char>) -> Option<usize> {
    let c = c?;
    let mut i = at + 1;
    let negated = matches!(p.get(i), Some('!' | '^'));
    i += usize::from(negated);
    let mut hit = false;
    let mut first = true;
    loop {
        let low = *p.get(i)?;
        if low == ']' && !first {
            return (hit != negated).then_some(i + 1);
        }
        first = false;
        if p.get(i + 1) == Some(&'-') && p.get(i + 2).is_some_and(|high| *high != ']') {
            hit |= (low..=*p.get(i + 2)?).contains(&c);
            i += 3;
        } else {
            hit |= low == c;
            i += 1;
        }
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("unexpected: {what}"))
}

/// The lines of an index file but blank and `#` lines.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#'))
}

impl Index {
    /// Read a tree's `modules.dep`, `modules.alias`, `modules.softdep`,
    /// `modules.builtin` and `modules.builtin.modinfo`.
    pub fn parse(
        dep: &str,
        alias: &str,
        softdep: &str,
        builtin: &str,
        modinfo: &[u8],
    ) -> io::Result<Self> {
        let mut index = Self::default();
        for line in lines(dep) {
            let (path, deps) = line.split_once(':').ok_or_else(|| invalid(line))?;
            let deps = deps.split_ascii_whitespace().map(String::from).collect();
            if index.modules.insert(module_name(path)?, (path.to_string(), deps)).is_some() {
                return Err(invalid(line));
            }
        }
        for line in lines(alias) {
            let words: Vec<&str> = line.split_ascii_whitespace().collect();
            let ["alias", pattern, module] = words.as_slice() else { return Err(invalid(line)) };
            index.aliases.push((normalize(pattern), normalize(module)));
        }
        for line in lines(softdep) {
            let mut words = line.split_ascii_whitespace();
            let (Some("softdep"), Some(module)) = (words.next(), words.next()) else {
                return Err(invalid(line));
            };
            // Words before `pre:` or `post:` belong to neither list, and
            // modprobe skips them, as it merges the lines of one module.
            let (pre, post) = index.softdeps.entry(normalize(module)).or_default();
            let mut list = None;
            for word in words {
                match (word, list) {
                    ("pre:", _) => list = Some(true),
                    ("post:", _) => list = Some(false),
                    (name, Some(true)) => pre.push(name.to_string()),
                    (name, Some(false)) => post.push(name.to_string()),
                    (_, None) => {}
                }
            }
        }
        for line in lines(builtin) {
            index.builtin.insert(module_name(line)?);
        }
        let modinfo =
            std::str::from_utf8(modinfo).map_err(|_| invalid("modules.builtin.modinfo"))?;
        for entry in modinfo.split('\0').filter(|entry| !entry.is_empty()) {
            let (key, value) = entry.split_once('=').ok_or_else(|| invalid(entry))?;
            if key.ends_with(".alias") {
                index.builtin_aliases.push(normalize(value));
            }
        }
        Ok(index)
    }

    /// What `name` resolves to, as modprobe looks it up, or `None`.
    pub fn lookup(&self, name: &str) -> Option<Found> {
        let name = normalize(name);
        if self.modules.contains_key(&name) {
            return Some(Found::Modules(vec![name]));
        }
        let mut matched: Vec<String> = Vec::new();
        for (pattern, module) in &self.aliases {
            if glob(pattern, &name) && !matched.contains(module) {
                matched.push(module.clone());
            }
        }
        if !matched.is_empty() {
            return Some(Found::Modules(matched));
        }
        let builtin = self.builtin_aliases.iter().any(|pattern| glob(pattern, &name));
        (builtin || self.builtin.contains(&name)).then_some(Found::Builtin)
    }

    /// The soft dependencies of `module`, [`START_NEEDS`] among its `pre:`
    /// names.
    fn soft(&self, module: &str) -> (Vec<String>, Vec<String>) {
        let (mut pre, post) = match self.softdeps.get(module) {
            Some((pre, post)) => (pre.clone(), post.clone()),
            None => (Vec::new(), Vec::new()),
        };
        for (name, needs) in START_NEEDS {
            if name == module {
                pre.extend(needs.iter().map(|need| need.to_string()));
            }
        }
        (pre, post)
    }

    /// Add the paths that load the module `module`, in load order, to
    /// `out`, unless `seen` holds it.
    fn add(
        &self,
        module: &str,
        seen: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) -> io::Result<()> {
        if !seen.insert(module.to_string()) {
            return Ok(());
        }
        let Some((path, deps)) = self.modules.get(module) else {
            if self.builtin.contains(module) {
                return Ok(());
            }
            return Err(io::Error::new(io::ErrorKind::NotFound, module.to_string()));
        };
        let (pre, post) = self.soft(module);
        for name in &pre {
            self.need(name, false, seen, out)?;
        }
        for dep in deps.iter().rev() {
            self.add(&module_name(dep)?, seen, out)?;
        }
        out.push(path.clone());
        for name in &post {
            self.need(name, false, seen, out)?;
        }
        Ok(())
    }

    /// Add what `name` resolves to; a name the kernel lacks is an error
    /// when it is `required`.
    fn need(
        &self,
        name: &str,
        required: bool,
        seen: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) -> io::Result<()> {
        match self.lookup(name) {
            Some(Found::Modules(modules)) => {
                modules.iter().try_for_each(|module| self.add(module, seen, out))
            }
            Some(Found::Builtin) => Ok(()),
            None if required => Err(io::Error::new(io::ErrorKind::NotFound, name.to_string())),
            None => Ok(()),
        }
    }

    /// The paths, relative to the tree, that load every name of `needs`
    /// (each with whether the kernel must have it) and what they need, in
    /// load order and each once.
    pub fn closure(&self, needs: &[(String, bool)]) -> Result<Vec<String>, Refusal> {
        let (mut seen, mut out) = (BTreeSet::new(), Vec::new());
        for (name, required) in needs {
            self.need(name, *required, &mut seen, &mut out).map_err(|e| {
                let text = format!("the kernel to boot has no module for {e}; {EXTRA_MODULES}");
                Refusal::new("module-missing", text)
            })?;
        }
        Ok(out)
    }
}

/// The remedy of a kernel without a module the entry needs: some
/// distributions ship the rarer modules in a package of their own.
const EXTRA_MODULES: &str =
    "install the distribution's extra kernel modules package for that kernel, then try again";

/// Drivers that are never modules. `modules.builtin` lists only the
/// built-in drivers of tristate options, so a driver whose option is a
/// bool is in no index of any kernel, and it needs this pinned list.
/// Each entry with its config symbol:
/// - `pcieportdrv`: `CONFIG_PCIEPORTBUS` (bool).
pub const NEVER_MODULES: [&str; 1] = ["pcieportdrv"];

impl Index {
    /// Refuse when a driver of the disk's chain that the running kernel
    /// has built in (not required in `chain`) is neither built into nor a
    /// module of this kernel, unless it is one of [`NEVER_MODULES`]: the
    /// kernel to boot could not reach the disk.
    pub fn disk_drivers(&self, chain: &[(String, bool)]) -> Result<(), Refusal> {
        for (name, _) in chain.iter().filter(|(_, required)| !required) {
            if !NEVER_MODULES.contains(&name.as_str()) && self.lookup(name).is_none() {
                let text = format!("the kernel to boot has no driver for {name}");
                return Err(Refusal::new("disk-driver", text));
            }
        }
        Ok(())
    }
}

/// The algorithm names a dm-crypt cipher specification makes the kernel
/// ask for, each as modprobe's `crypto-<name>` with whether a module or a
/// built-in must provide it: the cipher and every template the
/// specification names must, a composed name (`xts(aes)`) need not.
pub fn crypto_needs(spec: &str) -> Result<Vec<(String, bool)>, Refusal> {
    let refused =
        || Refusal::new("crypt-cipher", "a crypt layer's cipher is not one this version reads");
    let (api, iv) = match spec.strip_prefix("capi:") {
        Some(rest) => {
            let (api, iv) = rest.rsplit_once('-').ok_or_else(refused)?;
            (api.to_string(), iv)
        }
        None => {
            let mut parts = spec.splitn(3, '-');
            let cipher = parts.next().and_then(|part| part.split(':').next());
            let cipher = cipher.ok_or_else(refused)?;
            let (mode, iv) = match (parts.next(), parts.next()) {
                (Some(mode), Some(iv)) => (mode, iv),
                (Some(mode), None) if mode != "plain" => (mode, ""),
                _ => ("cbc", "plain"),
            };
            (format!("{mode}({cipher})"), iv)
        }
    };
    let mut names: Vec<(String, bool)> = Vec::new();
    parts_of(&api, &mut names).ok_or_else(refused)?;
    let (ivmode, ivopt) = iv.split_once(':').map_or((iv, None), |(mode, opt)| (mode, Some(opt)));
    match (ivmode, ivopt) {
        ("" | "plain" | "plain64" | "plain64be" | "benbi" | "null" | "eboiv" | "random", None) => {}
        ("essiv", Some(hash)) if is_name(hash) => {
            names.push((format!("essiv({api},{hash})"), false));
            names.extend([("essiv".to_string(), true), (hash.to_string(), true)]);
        }
        _ => {
            let text = "a crypt layer's IV mode is not one this version maps (tcw, lmk and elephant never are)";
            return Err(Refusal::new("crypt-iv", text));
        }
    }
    Ok(names.into_iter().map(|(name, required)| (format!("crypto-{name}"), required)).collect())
}

/// Whether `name` is a plain algorithm name.
fn is_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Add the names of the algorithm expression `api` (`xts(aes)`,
/// `essiv(cbc(aes),sha256)`) to `names`: itself, not required when it is
/// composed, then every template and every leaf, required. `None` for an
/// expression that does not parse.
fn parts_of(api: &str, names: &mut Vec<(String, bool)>) -> Option<()> {
    let Some((template, inner)) = api.split_once('(') else {
        if !is_name(api) {
            return None;
        }
        names.push((api.to_string(), true));
        return Some(());
    };
    let inner = inner.strip_suffix(')')?;
    if !is_name(template) {
        return None;
    }
    names.push((api.to_string(), false));
    names.push((template.to_string(), true));
    let mut depth = 0usize;
    let mut start = 0;
    for (at, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                parts_of(inner.get(start..at)?, names)?;
                start = at + 1;
            }
            _ => {}
        }
    }
    (depth == 0).then_some(())?;
    parts_of(inner.get(start..)?, names)
}

/// The modules of the drivers between the bus and the device whose sysfs
/// directory is `dev` (canonical, below `<sysfs>/devices`): each ancestor's
/// `driver/module` link, the bus first, with whether the running kernel has
/// it as a loadable module. A driver without the link needs nothing. The
/// kernel also makes a `/sys/module/<name>` entry and the link for a
/// built-in driver whose bus names its module, parameters or not
/// (`pcieportdrv` has only `drivers` and `uevent`), but only a loadable
/// module has `initstate`. So a driver without it is listed as not
/// required: every driver built into the running kernel, tristate ones
/// too. [`Index::disk_drivers`] then checks that the volume's kernel has
/// each of them, and [`Index::closure`] loads it when it is a module there.
/// A module link that does not resolve is an error.
pub fn disk_chain(devices: &Path, dev: &Path) -> io::Result<Vec<(String, bool)>> {
    let mut found: Vec<(String, bool)> = Vec::new();
    let mut dir = Some(dev);
    while let Some(at) = dir.filter(|at| at.starts_with(devices) && *at != devices) {
        let link = at.join("driver/module");
        let target = match std::fs::read_link(&link) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            read => Some(read?),
        };
        if let Some(target) = target {
            let name = target.file_name().and_then(|name| name.to_str());
            let name = name.ok_or_else(|| invalid("a module link"))?;
            rustix::fs::stat(&link)?;
            let loadable = match rustix::fs::stat(link.join("initstate")) {
                Err(rustix::io::Errno::NOENT) => false,
                read => read.map(|_| true)?,
            };
            match found.iter_mut().find(|(known, _)| known == name) {
                Some((_, required)) => *required |= loadable,
                None => found.push((name.to_string(), loadable)),
            }
        }
        dir = at.parent();
    }
    found.reverse();
    Ok(found)
}

#[cfg(test)]
#[path = "modules_tests.rs"]
mod tests;
