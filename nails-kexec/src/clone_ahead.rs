// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What `init --clone` asks and checks before it copies anything, and the
//! progress line of the copy: a copy takes many minutes, and one that fails
//! needs a new file system, so whatever can be known first is asked first.

use super::{InRoot, Plan, look, refused};
use crate::Refusal;
use crate::activate::say;
use crate::header::{self, ACCEPT};
use crate::init_nixos::{Space, progress, size, space};
use nails_enter::drive::SETTINGS;
use rustix::fd::AsFd;
use std::collections::{BTreeSet, HashSet};
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Free space a copy leaves beside what it needs, at the least.
pub const SPARE: u64 = 256 << 20;

/// Refuse a `--with` directory of `with` that is a link below `from`, or
/// nothing: the copy would lack it without a word, or hold what the link
/// leads to.
pub fn with_there(from: &Path, plan: &Plan, with: &[String]) -> Result<(), Refusal> {
    let copied = |dir: &str| {
        let rel = dir.trim_start_matches('/');
        let there = || look(&from.join(rel), false).is_ok_and(|at| at.dir);
        plan.trees.iter().any(|tree| tree == rel) && there()
    };
    let Some(dir) = with.iter().find(|dir| !copied(dir)) else { return Ok(()) };
    let text = format!(
        "{dir} is a link or not there, so --with {dir} would copy nothing: run this again \
         without it, or make {dir} a directory first"
    );
    Err(Refusal::new("init-option", text))
}

/// The text of the `passwd` file at `path`, refused where it is a link: the
/// copy would hold the link, and its accounts are read and given their
/// password without following one.
pub fn passwd(path: &Path) -> Result<String, Refusal> {
    if look(path, false).map_err(refused("clone-source"))?.link {
        let text = format!(
            "{} is a link, and the copy's accounts are read only from a regular file: put the \
             file itself there, then run this again; nothing was copied",
            path.display()
        );
        return Err(Refusal::new("clone-source", text));
    }
    nails_sys::decoy::read_text(path).map_err(refused("clone-source"))
}

/// Refuse a system whose `passwd` holds no normal account the copy gives a
/// password: a session where root alone logs in is powered off after ten
/// minutes (`nails-tripwire`'s arrival). With sssd's state copied (`with`) an
/// account of its domain may log in, which `passwd` does not hold.
pub fn someone(passwd: &str, with: &[String]) -> Result<(), Refusal> {
    let normal = super::accounts(passwd).iter().any(|(_, uid, ..)| *uid != 0);
    if normal || with.iter().any(|dir| dir == "/var/lib/sss") {
        return Ok(());
    }
    let text = "this system has no normal account, and a session where only root logs in is \
                powered off after ten minutes: make one first (sudo useradd -m <name>), then run \
                this again; nothing was copied";
    Err(Refusal::new("clone-source", text))
}

/// Whether the copy has a program at `path` as the copy will look it up. Each
/// name on the way, those a link leads through too, has to be an entry of the
/// walk below `from`, which are the `copied` ones: the target of a link that
/// leads out of them is here and not there.
fn in_copy(from: &Path, copied: &HashSet<&[u8]>, path: &Path) -> io::Result<bool> {
    let names = |path: &Path| -> Vec<OsString> {
        let kept = |part: &Component| matches!(part, Component::Normal(_) | Component::ParentDir);
        path.components().filter(kept).map(|part| part.as_os_str().into()).rev().collect()
    };
    let (mut at, mut left, mut links) = (PathBuf::new(), names(path), 0);
    while let Some(name) = left.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        at.push(name);
        if !copied.contains(at.as_os_str().as_bytes()) {
            return Ok(false);
        }
        if look(&from.join(&at), false)?.link {
            links += 1;
            // As many as the kernel follows.
            if links > 40 {
                return Ok(false);
            }
            let to = nails_sys::decoy::read_link(&from.join(&at))?;
            if to.is_absolute() {
                at.clear();
            } else {
                at.pop();
            }
            left.extend(names(&to));
        }
    }
    let end = look(&from.join(&at), false)?;
    Ok(end.file && end.mode & 0o111 != 0)
}

/// Refuse a system none of whose normal accounts has a login shell in the copy
/// of the walk's `list` below `from`: nobody but root could log in there, and
/// such a session is powered off ([`someone`]). A note where only some lack it.
pub fn shells(
    from: &Path,
    list: &[u8],
    passwd: &str,
    with: &[String],
) -> Result<Option<String>, Refusal> {
    let _quiet = nails_sys::decoy::quiet().map_err(refused("clone-source"))?;
    let copied: HashSet<&[u8]> = list.split(|b| *b == 0).collect();
    let mut usable = with.iter().any(|dir| dir == "/var/lib/sss");
    let mut lacking = Vec::new();
    for (name, ..) in super::accounts(passwd).iter().filter(|(_, uid, ..)| *uid != 0) {
        let mut lines = passwd.lines().filter(|line| line.split(':').next() == Some(name));
        let shell = lines.next().and_then(|line| line.rsplit(':').next());
        // login(1) takes an empty field for this one.
        let shell = shell.filter(|shell| !shell.is_empty()).unwrap_or("/bin/sh");
        if in_copy(from, &copied, Path::new(shell)).map_err(refused("clone-source"))? {
            usable = true;
        } else {
            lacking.push(format!("{} ({})", name.escape_debug(), shell.escape_debug()));
        }
    }
    if lacking.is_empty() {
        return Ok(None);
    }
    let lacking = lacking.join(", ");
    if usable {
        return Ok(Some(format!(
            "note: the copy will not hold the login shell of {lacking}, so nobody can log in to that \
             account there. {SHELLS}"
        )));
    }
    let text = format!(
        "no normal account of this system has a login shell that the copy will hold, so nobody \
         could log in there: {lacking}; nothing was copied. {SHELLS}"
    );
    Err(Refusal::new("clone-source", text))
}

/// The ways out of a login shell the copy lacks.
const SHELLS: &str = "Give the account a shell of the system first (sudo usermod -s /bin/bash \
                      <name>). For a shell in /usr/local or /opt you can run this with --with \
                      /usr/local or --with /opt instead";

/// The bytes the entries of `list` (paths below `from`, each ended by a NUL)
/// take on the disk and how many inodes, a file with several names counted
/// once. One that is gone since the walk counts nothing.
pub fn needed(from: &Path, list: &[u8]) -> io::Result<(u64, u64)> {
    use rustix::fs::{AtFlags, CWD, StatxFlags, statx};
    let flags = AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW;
    let want = StatxFlags::BLOCKS | StatxFlags::INO | StatxFlags::NLINK;
    let (mut bytes, mut inodes, mut linked) = (0_u64, 0, BTreeSet::new());
    for path in list.split(|b| *b == 0).filter(|path| !path.is_empty()) {
        let at = from.join(std::ffi::OsStr::from_bytes(path));
        let stat = match statx(CWD, &at, flags, want) {
            Err(rustix::io::Errno::NOENT) => continue,
            stat => stat?,
        };
        let id = (stat.stx_dev_major, stat.stx_dev_minor, stat.stx_ino);
        if stat.stx_nlink < 2 || linked.insert(id) {
            bytes = bytes.saturating_add(stat.stx_blocks.saturating_mul(512));
            inodes += 1;
        }
    }
    Ok((bytes, inodes))
}

/// Refuse a volume with too little room for a copy of `need` bytes: with a
/// twentieth more for the new file system's own blocks, and [`SPARE`].
pub fn enough(need: u64, space: Space) -> Result<(), Refusal> {
    let want = need.saturating_add(need / 20).saturating_add(SPARE);
    if space.free < want {
        let text = format!(
            "the copy needs about {}, and the volume has {} free; nothing was copied: use a \
             larger volume, or remove what this system does not need",
            size(want),
            size(space.free)
        );
        return Err(Refusal::new("init-space", text));
    }
    Ok(())
}

/// Inodes a copy leaves beside what it needs, at the least: for the homes, the
/// programs and the session's first files.
const SPARE_INODES: u64 = 10_000;

/// Refuse a volume with too few free inodes for a copy of `need` files and
/// directories, with a twentieth more and [`SPARE_INODES`]. ext4 sets their
/// number when it is made. A file system with a `total` of 0 has no such limit.
pub fn enough_inodes(need: u64, free: u64, total: u64) -> Result<(), Refusal> {
    let want = need.saturating_add(need / 20).saturating_add(SPARE_INODES);
    if total != 0 && free < want {
        let text = format!(
            "the copy needs about {want} inodes, one for each file and directory, and the volume \
             has {free} free; nothing was copied: use a larger volume, or make this one's file \
             system again with plain mkfs.ext4, without -T, -i or -N, which erases everything on it"
        );
        return Err(Refusal::new("init-space", text));
    }
    Ok(())
}

/// Tell a volume that starts with the header `kind` (`None` for none), and
/// ask where `terminal` says a person answers. Whether the settings are to
/// accept it: only `yes` says so. Any other answer refuses, since `activate`
/// would refuse the finished copy. With nobody to ask nothing is accepted.
pub fn header_question(
    kind: Option<&str>,
    terminal: bool,
    say: impl Fn(&str),
    answer: impl FnOnce() -> io::Result<String>,
) -> Result<bool, Refusal> {
    let Some(kind) = kind else { return Ok(false) };
    say(&format!(
        "The volume's partition starts with a {kind} header. Anyone who reads this disk later \
         sees that an encrypted volume is there, and can ask you for its passphrase. `activate` \
         refuses such a volume unless its settings accept that."
    ));
    if !terminal {
        return Ok(false);
    }
    say(&format!(
        "Accept the visible header? Type yes to put `{ACCEPT}` into the settings; any other answer stops here:"
    ));
    let refused = |text: String| Refusal::new("not-confirmed", text);
    let answer = answer().map_err(|e| refused(format!("no answer: {e}; nothing was copied")))?;
    if answer.trim() == "yes" {
        return Ok(true);
    }
    let text = "the visible header is not accepted, and nothing was copied: use a volume with no \
                header on the disk (VeraCrypt, plain dm-crypt, or LUKS with its header kept apart)";
    Err(refused(text.into()))
}

/// Add the line that accepts the header to the settings of the copy at
/// `root`, once.
pub fn accept_header(root: &Path) -> io::Result<()> {
    let copy = InRoot::open(root)?;
    let (dir, _) = SETTINGS.rsplit_once('/').ok_or_else(|| io::Error::other("no directory"))?;
    copy.dir(dir)?;
    let old = copy.read(SETTINGS)?.unwrap_or_default();
    let mut text = String::from_utf8(old).map_err(|_| io::Error::other("not text"))?;
    if header::accepted(&text) {
        return Ok(());
    }
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(ACCEPT);
    text.push('\n');
    copy.write(SETTINGS, text.as_bytes(), 0o644, false)
}

/// The kind of header the volume of device `dev` starts with.
pub fn header_of(dev: nails_fence::sysfs::DevNum) -> Result<Option<&'static str>, Refusal> {
    let sys = nails_fence::sysfs::Sysfs { root: "/sys".into() };
    let (disk, partition) = crate::init_nixos::crypt_only(dev)?;
    header::found(&sys, disk, partition, nails_enter::close::read_first)
}

/// Refuse a running system whose finished copy would be refused: no hash method
/// for the passwords, or no way to label it ([`crate::selinux::before_copy`]).
/// Without a quiet view of it the checks of the finished copy decide alone.
pub fn finishable() -> Result<(), Refusal> {
    let Some(view) = nails_sys::noatime::quiet_copy(Path::new("/")) else { return Ok(()) };
    hashable(Path::new("/etc/login.defs"))?;
    crate::selinux::before_copy(&view)
}

/// Refuse a `login.defs` at `path` that [`super::encrypt_method`] refuses in
/// the copy.
fn hashable(path: &Path) -> Result<(), Refusal> {
    let defs = nails_sys::decoy::read(path).map_err(|e| e.to_string());
    let method = defs.and_then(|defs| super::encrypt_method(&String::from_utf8_lossy(&defs)));
    method.map(drop).map_err(|why| {
        let text = format!("{}: {why}; nothing was copied", path.display());
        Refusal::new("clone-password", text)
    })
}

/// Run `work`, and every `every` say how much it filled the volume at
/// `root`.
pub fn with_progress<T>(root: &Path, every: Duration, work: impl FnOnce() -> T) -> T {
    let Ok(start) = space(root) else { return work() };
    std::thread::scope(|scope| {
        let (done, stopped) = std::sync::mpsc::channel::<()>();
        let read = || space(root).map(|now| now.free);
        scope.spawn(move || progress(&stopped, every, start.free, read, say));
        let out = work();
        drop(done);
        out
    })
}

/// The refusal for a copy of `list` from `/` onto the volume at `root` that
/// does not fit.
pub fn fits(root: &Path, list: &[u8]) -> Result<u64, Refusal> {
    let (need, inodes) = needed(Path::new("/"), list).map_err(refused("clone-source"))?;
    enough(need, space(root).map_err(refused("init-space"))?)?;
    let volume = rustix::fs::statvfs(root).map_err(|e| refused("init-space")(e.into()))?;
    enough_inodes(inodes, volume.f_ffree, volume.f_files)?;
    Ok(need)
}

/// A note when `check` will refuse the finished copy at `root` for a setting
/// of this system that was copied with the rest
/// ([`crate::platform::check_posture_at`]). It can be deleted there: that needs
/// no new copy. The note names it by its path below the mount, so that nobody
/// deletes the file of this system it was copied from.
pub fn refused_later(root: &Path) -> Option<String> {
    let alarm = Path::new("/").join(crate::power::WAKEALARM);
    let copy = nails_enter::kernel::open_root(root).map_err(refused("platform"));
    let check = crate::platform::check_posture_at;
    let posture = copy.and_then(|copy| check(copy.as_fd(), root, &alarm));
    let why = posture.err()?.text;
    Some(format!("note: `check` will refuse the copy at {} as it is: {why}", root.display()))
}

#[cfg(test)]
#[path = "clone_ahead_tests.rs"]
mod tests;
