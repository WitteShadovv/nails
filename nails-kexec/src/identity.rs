// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the local network recognises this computer by, handed to the
//! volume's system at every entry, so that a router's log shows one machine
//! and not two on one network card: the host name, the machine-id (from
//! which the DHCP client id, the DUID and the stable IPv6 addresses are
//! made), the MAC address and the network programs' own settings and state
//! (NetworkManager's `secret_key`, profiles and `cloned-mac-address`
//! defaults, networkd's files, dhcpcd's DUID and secret, iwd's networks).
//!
//! At every entry, not at `init`: a host name or an address the decoy
//! changes later would make a copy taken once name the session. A clone
//! gets the same, for the same reason.
//!
//! [`plan`] reads and decides, before the operator's question; [`Plan::write`]
//! writes, on the volume only, before the close. Everything is read through a
//! view of the decoy whose mounts keep no access times, and nothing is ever
//! written there.
//!
//! The policy is handed over, not its last result: a card NetworkManager
//! gives a random address gets a new random one in the session too, as at
//! the decoy's next start. Only an address something else set (`ip link`, a
//! `.link` file, macchanger) is carried as it is, by a udev rule
//! ([`RULE`]).
//!
//! A NixOS system that `init` builds has files its configuration makes,
//! which its start puts back: those are left, and named in a note where they
//! differ. A system that sets its own host name refuses, unless the volume's
//! settings hold `identity own` ([`crate::settings::Identity`]).
//! docs/kexec-preview.md says what cannot be made equal.

use crate::Refusal;
use crate::settings::Identity;
use crate::volume_files::{Attributes, Top};
use nails_enter::kernel::{self, PROFILE, PROFILE_INIT};
use nails_sys::tools;
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;

/// The directories handed to a copied system, whole but for links to
/// directories: the network programs' settings and state.
const DIRS: &[&str] = &[
    "etc/NetworkManager/conf.d",
    "etc/NetworkManager/system-connections",
    "etc/avahi",
    "etc/iwd",
    "etc/netplan",
    "etc/network/interfaces.d",
    "etc/systemd/network",
    "etc/systemd/networkd.conf.d",
    "etc/systemd/resolved.conf.d",
    "etc/wpa_supplicant",
    "var/lib/NetworkManager",
    "var/lib/dhcp",
    "var/lib/dhcpcd",
    "var/lib/iwd",
];

/// The files handed to a copied system.
const FILES: &[&str] = &[
    "etc/NetworkManager/NetworkManager.conf",
    "etc/dhcp/dhclient.conf",
    "etc/dhcpcd.conf",
    "etc/dhcpcd.duid",
    "etc/machine-info",
    "etc/network/interfaces",
    "etc/systemd/networkd.conf",
    "etc/systemd/resolved.conf",
];

/// [`DIRS`] and [`FILES`] for a NixOS system, whose own configuration makes
/// the programs' main settings: NetworkManager's come as [`DEFAULTS`].
const PROFILE_DIRS: &[&str] = &[
    "etc/NetworkManager/system-connections",
    "etc/iwd",
    "etc/systemd/network",
    "etc/systemd/networkd.conf.d",
    "etc/systemd/resolved.conf.d",
    "var/lib/NetworkManager",
    "var/lib/dhcpcd",
    "var/lib/iwd",
];
const PROFILE_FILES: &[&str] =
    &["etc/machine-info", "etc/systemd/networkd.conf", "etc/systemd/resolved.conf"];

/// The udev rule that gives a card the address it has now: its name, and
/// its directory in a copied and in a NixOS system, whose `/etc/udev/rules.d`
/// is a link into its store.
const RULE: &str = "99-zz-address.rules";
const RULE_DIR: &str = "etc/udev/rules.d";
const PROFILE_RULE_DIR: &str = "usr/local/lib/udev/rules.d";

/// NetworkManager's connection and device defaults for a NixOS system, read
/// after its own (a later file's sections come first).
const DEFAULTS: &str = "etc/NetworkManager/conf.d/zz-network.conf";

/// The kernel's IPv6 address settings, read after the system's own.
const SYSCTL: &str = "etc/sysctl.d/zz-network.conf";

/// The files the last entry handed over, each path ended by a NUL: one this
/// computer has no longer is removed.
const HANDED: &str = "etc/nails/identity";

/// Where NetworkManager reads its settings, the first the weakest.
const NM_DIRS: [&str; 2] = ["usr/lib/NetworkManager/conf.d", "run/NetworkManager/conf.d"];
const NM_CONF: &str = "etc/NetworkManager/NetworkManager.conf";
const NM_ETC: &str = "etc/NetworkManager/conf.d";
const NM_PROFILES: &str = "etc/NetworkManager/system-connections";

/// The programs whose presence the network can tell, by their unit.
const PROGRAMS: [&str; 6] =
    ["NetworkManager", "avahi-daemon", "dhcpcd", "iwd", "systemd-networkd", "systemd-resolved"];

/// The most a file handed over may hold.
const LIMIT: u64 = 4 << 20;

/// What the operator is told of `identity own`.
pub const OWN_NOTE: &str = "The volume's settings give its system a network identity of its own: a router's log shows another computer on this network card at every start of it.";

/// A file of the volume, as it will be.
#[derive(Debug, PartialEq, Eq)]
struct File {
    path: String,
    bytes: Vec<u8>,
    attributes: Attributes,
}

/// What [`plan`] decided: the files to write, those to remove, the paths to
/// remember, and what the operator is told.
#[derive(Debug, Default)]
pub struct Plan {
    dirs: Vec<(String, u32)>,
    files: Vec<File>,
    remove: Vec<String>,
    handed: Option<Vec<String>>,
    /// Where the network can still tell the two apart.
    pub notes: Vec<String>,
}

/// What this computer's running system says beside its files, which the
/// tests replace.
pub struct Now<'a> {
    /// The sysfs and procfs roots.
    pub sys: &'a Path,
    pub proc: &'a Path,
    /// NetworkManager's record of each device, by interface index.
    pub devices: &'a Path,
    /// The `ip` program's path, and its `link show` line of an interface.
    pub ip: &'a str,
    pub link: &'a dyn Fn(&str) -> Option<String>,
    /// Whether a unit runs.
    pub active: &'a dyn Fn(&str) -> bool,
}

fn unreadable(what: &str) -> impl Fn(io::Error) -> Refusal + '_ {
    move |e| Refusal::new("unreadable", format!("cannot read {what}: {e}"))
}

/// `result`, `None` where the file does not exist.
fn if_there<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Open `path` below `root` as if it were `/`, other mounts included (a
/// NixOS decoy's `/etc` leads into its store).
fn open(root: BorrowedFd<'_>, path: &str, flags: OFlags) -> io::Result<OwnedFd> {
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS;
    Ok(rustix::fs::openat2(root, path, flags | OFlags::CLOEXEC, Mode::empty(), resolve)?)
}

/// The regular file `path` below `root`, with its owner, mode and SELinux
/// label. A link to `/dev/null` (how systemd's settings are masked) reads as
/// an empty file; `None` for nothing and for anything else.
fn read(root: BorrowedFd<'_>, path: &str) -> io::Result<Option<File>> {
    let Some(at) = if_there(open(root, path, OFlags::PATH))? else { return Ok(None) };
    let stat = rustix::fs::fstat(&at)?;
    let kind = FileType::from_raw_mode(stat.st_mode);
    let null = kind == FileType::CharacterDevice && stat.st_rdev == rustix::fs::makedev(1, 3);
    if null {
        let attributes = Attributes { mode: 0o644, ..Attributes::default() };
        return Ok(Some(File { path: path.into(), bytes: Vec::new(), attributes }));
    }
    if kind != FileType::RegularFile {
        return Ok(None);
    }
    let file = open(root, path, OFlags::RDONLY | OFlags::NONBLOCK)?;
    let mut label = vec![0; 1024];
    let label = match rustix::fs::fgetxattr(&file, "security.selinux", label.as_mut_slice()) {
        Ok(n) => {
            label.truncate(n);
            Some(label)
        }
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::OPNOTSUPP) => None,
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::new();
    std::fs::File::from(file).take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::other(format!("{path} is too large")));
    }
    let owner = Some((stat.st_uid, stat.st_gid));
    let attributes = Attributes { mode: stat.st_mode & 0o7777, owner, label };
    Ok(Some(File { path: path.into(), bytes, attributes }))
}

/// The text of `path` below `root`, empty where there is none.
fn text(root: BorrowedFd<'_>, path: &str) -> io::Result<String> {
    let bytes = read(root, path)?.map(|file| file.bytes).unwrap_or_default();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The names in the directory `path` below `root`, none where it is missing.
fn names(root: BorrowedFd<'_>, path: &str) -> io::Result<Vec<String>> {
    let Some(dir) = if_there(open(root, path, OFlags::RDONLY | OFlags::DIRECTORY))? else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name != "." && name != ".." {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// The directories and files of the tree `path` below `root`, by [`read`]; a
/// link to a directory is left out.
fn tree(
    root: BorrowedFd<'_>,
    path: &str,
    dirs: &mut Vec<(String, u32)>,
    files: &mut Vec<File>,
) -> io::Result<()> {
    let Some(at) = if_there(open(root, path, OFlags::PATH))? else { return Ok(()) };
    let stat = rustix::fs::fstat(&at)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Ok(());
    }
    dirs.push((path.to_string(), stat.st_mode & 0o7777));
    for name in names(root, path)? {
        let below = format!("{path}/{name}");
        let own = open(root, &below, OFlags::PATH | OFlags::NOFOLLOW);
        let Some(own) = if_there(own)? else { continue };
        if FileType::from_raw_mode(rustix::fs::fstat(&own)?.st_mode) == FileType::Directory {
            tree(root, &below, dirs, files)?;
        } else {
            files.extend(read(root, &below)?);
        }
    }
    Ok(())
}

/// The host name the network hears: the static one of `/etc/hostname`
/// (`file`), which systemd sets at every start, else the kernel's.
fn host_name(file: &str, kernel: &str) -> Option<String> {
    let line = file.lines().map(str::trim).find(|line| !line.is_empty() && !line.starts_with('#'));
    let name = line.unwrap_or(kernel.trim());
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-._".contains(&b);
    let good = !name.is_empty() && name.len() <= 64 && name.bytes().all(plain);
    good.then(|| name.to_string())
}

/// The machine-id `text` holds.
fn machine_id(text: &str) -> Option<&str> {
    let id = text.trim();
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    (id.len() == 32 && id.bytes().all(hex)).then_some(id)
}

/// The lines of a keyfile that say something, trimmed.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with(['#', ';']))
}

/// A section of a settings file: its name, and its lines by key.
type Section = (String, Vec<(String, String)>);

/// The sections of NetworkManager's settings `confs`, the weakest file
/// first, in the order NetworkManager asks them: a later file's before an
/// earlier one's, within a file from the top, and a section two files hold
/// as one, the later file's keys over the earlier's.
fn sections(confs: &[String]) -> Vec<Section> {
    let mut all: Vec<Section> = Vec::new();
    for conf in confs {
        let mut fresh: Vec<Section> = Vec::new();
        for line in lines(conf) {
            if let Some(name) = line.strip_prefix('[').and_then(|line| line.strip_suffix(']')) {
                let from = [&mut fresh, &mut all].into_iter().find_map(|list| {
                    let at = list.iter().position(|(known, _)| known == name)?;
                    Some(list.remove(at))
                });
                fresh.push(from.unwrap_or_else(|| (name.to_string(), Vec::new())));
            } else if let (Some((key, value)), Some((_, keys))) =
                (line.split_once('='), fresh.last_mut())
            {
                let (key, value) = (key.trim().to_string(), value.trim().to_string());
                keys.retain(|(known, _)| *known != key);
                keys.push((key, value));
            }
        }
        fresh.append(&mut all);
        all = fresh;
    }
    all
}

/// [`DEFAULTS`] from this computer's NetworkManager settings `confs`, the
/// weakest first: every `[connection*]` section, and of the `[device*]`
/// sections what decides the scanning address. NetworkManager asks the plain
/// `[connection]` and `[device]` last of all, after the sections of the
/// volume's own configuration, so they get a name of their own here; and
/// after them come NetworkManager's own defaults, over that configuration's.
fn defaults(confs: &[String]) -> String {
    let scanning =
        |key: &str| matches!(key, "match-device" | "stop-match") || key.starts_with("wifi.scan-");
    let mut found = sections(confs);
    found.retain(|(name, _)| name.starts_with("connection") || name.starts_with("device"));
    found.sort_by_key(|(name, _)| name == "connection" || name == "device");
    let mut text = String::new();
    for (name, keys) in found {
        let device = name.starts_with("device");
        let plain = if name == "connection" || name == "device" { "-plain" } else { "" };
        text.push_str(&format!("[{name}{plain}]\n"));
        for (key, value) in keys.iter().filter(|(key, _)| !device || scanning(key)) {
            text.push_str(&format!("{key}={value}\n"));
        }
    }
    text + "[connection-network]\nethernet.cloned-mac-address=preserve\n\
            wifi.cloned-mac-address=preserve\n\
            [device-network]\nwifi.scan-rand-mac-address=yes\n"
}

/// Whether a NetworkManager setting in `text` (a settings file or a
/// profile) gives cards of `kind` (`wifi`, `ethernet`) an address of its own.
fn sets_address(text: &str, kind: &str) -> bool {
    lines(text).filter_map(|line| line.split_once('=')).any(|(key, value)| {
        let key = key.trim();
        let ours = key == "cloned-mac-address" || key == format!("{kind}.cloned-mac-address");
        ours && !matches!(value.trim(), "" | "preserve")
    })
}

/// The cards whose address is neither their own nor NetworkManager's choice
/// (by its settings and profiles `nm`): the permanent address and the one
/// now.
fn addresses(now: &Now<'_>, nm: &[String]) -> Result<Vec<(String, String)>, Refusal> {
    let class = now.sys.join("class/net");
    let what = unreadable("the network cards");
    let mac = |text: &str| {
        text.len() == 17
            && text.bytes().enumerate().all(|(i, b)| match i % 3 {
                2 => b == b':',
                _ => b.is_ascii_hexdigit(),
            })
    };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&class).map_err(&what)? {
        let dir = entry.map_err(&what)?.path();
        let there = |name: &str| nails_sys::nomount::file_type(&dir.join(name), true);
        if there("device").map_err(&what)?.is_none() {
            continue;
        }
        let name = dir.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let get = |file: &str| std::fs::read_to_string(dir.join(file)).map_err(&what);
        let current = get("address")?.trim().to_ascii_lowercase();
        let shown = (now.link)(&name).ok_or_else(|| {
            Refusal::new("identity", format!("ip does not tell the address of the card {name}"))
        })?;
        // ip shows the permanent address only where it is not the current one,
        // and `-o` ends each of its lines with a backslash.
        let mut words = shown.split(|c: char| c.is_whitespace() || c == '\\');
        let permanent = words.by_ref().find(|word| *word == "permaddr").and_then(|_| words.next());
        let Some(permanent) = permanent.map(str::to_ascii_lowercase) else { continue };
        // Another kind of card's address (InfiniBand's is longer) is not one
        // to set.
        if current.len() != 17 || permanent == current {
            continue;
        }
        if !mac(&permanent) || !mac(&current) {
            let why = format!("the permanent address of the card {name} does not read");
            return Err(Refusal::new("identity", why));
        }
        let device = now.devices.join(get("ifindex")?.trim());
        let device = if_there(std::fs::read_to_string(device)).map_err(&what)?.unwrap_or_default();
        if lines(&device).any(|line| line == "managed=true") {
            let wifi = there("phy80211").map_err(&what)?.is_some();
            let kind = if wifi { "wifi" } else { "ethernet" };
            // A card that is down may show the random address of a scan.
            let up = get("operstate")?.trim() == "up";
            if !up || nm.iter().any(|text| sets_address(text, kind)) {
                continue;
            }
        }
        found.push((permanent, current));
    }
    found.sort();
    Ok(found)
}

/// The kernel's IPv6 settings for new cards that decide its addresses, each
/// with its value; none without IPv6.
fn ipv6(proc: &Path) -> Result<Vec<(&'static str, String)>, Refusal> {
    let mut found = Vec::new();
    for key in ["disable_ipv6", "use_tempaddr"] {
        let path = proc.join("sys/net/ipv6/conf/default").join(key);
        let value = if_there(std::fs::read_to_string(path));
        if let Some(value) = value.map_err(unreadable("the IPv6 settings"))? {
            let value = value.trim();
            if value.parse::<i32>().is_ok() {
                found.push((key, value.to_string()));
            }
        }
    }
    Ok(found)
}

/// Which of [`PROGRAMS`] the NixOS system in the volume `root` starts.
fn started(root: BorrowedFd<'_>) -> io::Result<BTreeSet<&'static str>> {
    let units = format!("{PROFILE}/etc/systemd/system");
    let mut found = BTreeSet::new();
    for wants in names(root, &units)?.iter().filter(|name| name.ends_with(".wants")) {
        let wanted = names(root, &format!("{units}/{wants}"))?;
        let starts =
            |program: &str| wanted.iter().any(|unit| *unit == format!("{program}.service"));
        found.extend(PROGRAMS.into_iter().filter(|program| starts(program)));
    }
    Ok(found)
}

/// The note on the network programs, `ours` here and `theirs` in the
/// volume's system, where they differ.
fn programs_note(ours: &BTreeSet<&str>, theirs: &BTreeSet<&str>) -> Option<String> {
    let list = |set: &BTreeSet<&str>| match set.is_empty() {
        true => "none of the known ones".to_string(),
        false => set.iter().copied().collect::<Vec<_>>().join(", "),
    };
    (ours != theirs).then(|| {
        format!(
            "The network can tell a start of the volume's system by its network programs: here {}, there {}.",
            list(ours),
            list(theirs)
        )
    })
}

/// A file this module makes itself.
fn made(path: &str, text: String) -> File {
    let attributes = Attributes { mode: 0o644, ..Attributes::default() };
    File { path: path.into(), bytes: text.into_bytes(), attributes }
}

/// The files `init`-built and copied systems get alike: the host name and
/// the machine-id.
fn names_of(here: BorrowedFd<'_>, now: &Now<'_>) -> Result<Vec<File>, Refusal> {
    let what = "this computer's name and machine-id";
    let get = |path: &str| text(here, path).map_err(unreadable(what));
    let kernel = std::fs::read_to_string(now.proc.join("sys/kernel/hostname"));
    let name = host_name(&get("etc/hostname")?, &kernel.map_err(unreadable(what))?)
        .ok_or_else(|| Refusal::new("identity", "this computer's host name does not read"))?;
    let (own, run) = (get("etc/machine-id")?, get("run/machine-id")?);
    let id = machine_id(&own)
        .or_else(|| machine_id(&run))
        .ok_or_else(|| Refusal::new("identity", "this computer's machine-id does not read"))?;
    let mut files = vec![made("etc/hostname", format!("{name}\n"))];
    let mut machine = made("etc/machine-id", format!("{id}\n"));
    machine.attributes.mode = 0o444;
    files.push(machine);
    // Their labels, for a copied system with SELinux.
    for file in &mut files {
        let from = read(here, &file.path).map_err(unreadable(what))?;
        file.attributes.label = from.and_then(|from| from.attributes.label);
    }
    Ok(files)
}

/// Decide what the volume open as `root`, whose system starts with `start`,
/// gets of the computer whose files `here` shows and whose state is `now`.
pub fn plan(
    here: BorrowedFd<'_>,
    now: &Now<'_>,
    root: BorrowedFd<'_>,
    start: &str,
) -> Result<Plan, Refusal> {
    let profile = start == PROFILE_INIT;
    let unread = unreadable("this computer's network settings");
    let volume = unreadable("the volume's network settings");
    if profile {
        for name in ["etc/hostname", "etc/machine-id"] {
            let there = if_there(kernel::open_in(root, &format!("{PROFILE}/{name}"), OFlags::PATH));
            if there.map_err(&volume)?.is_some() {
                return Err(Refusal::new(
                    "identity",
                    "the volume's system was built with a name of its own, and the network would see another computer on this card: run init again, or accept that with the line `identity own` in the volume's settings",
                ));
            }
        }
    }
    let mut plan = Plan { files: names_of(here, now)?, ..Plan::default() };
    let (dirs, files) = if profile { (PROFILE_DIRS, PROFILE_FILES) } else { (DIRS, FILES) };
    for dir in dirs {
        tree(here, dir, &mut plan.dirs, &mut plan.files).map_err(&unread)?;
    }
    for file in files {
        plan.files.extend(read(here, file).map_err(&unread)?);
    }

    let mut confs = Vec::new();
    let own = names(here, NM_ETC).map_err(&unread)?;
    let conf = |name: &&String| name.ends_with(".conf");
    for dir in NM_DIRS {
        // A file in /etc takes the place of one of the same name.
        for name in names(here, dir).map_err(&unread)?.iter().filter(conf) {
            if !own.contains(name) {
                confs.push(text(here, &format!("{dir}/{name}")).map_err(&unread)?);
            }
        }
    }
    confs.push(text(here, NM_CONF).map_err(&unread)?);
    for name in own.iter().filter(conf) {
        confs.push(text(here, &format!("{NM_ETC}/{name}")).map_err(&unread)?);
    }
    let in_profiles = |file: &&File| file.path.starts_with(NM_PROFILES);
    let profiles = plan.files.iter().filter(in_profiles);
    let mut nm: Vec<String> =
        profiles.map(|file| String::from_utf8_lossy(&file.bytes).into_owned()).collect();
    nm.extend(confs.iter().cloned());

    let mut rule = String::new();
    for (permanent, current) in addresses(now, &nm)? {
        let ip = if profile { "/run/current-system/sw/bin/ip" } else { now.ip };
        rule.push_str(&format!(
            "ACTION==\"add\", SUBSYSTEM==\"net\", ATTR{{address}}==\"{permanent}\", \
             RUN+=\"{ip} link set dev $name address {current}\"\n"
        ));
    }
    if profile && confs.iter().any(|conf| !conf.is_empty()) {
        plan.files.push(made(DEFAULTS, defaults(&confs)));
    }
    let mut sysctl = String::new();
    for (key, value) in ipv6(now.proc)? {
        for scope in ["all", "default"] {
            sysctl.push_str(&format!("net.ipv6.conf.{scope}.{key} = {value}\n"));
        }
        // NixOS's own rule sets each new card's; this one runs later.
        if profile && key == "use_tempaddr" {
            rule.push_str(&format!(
                "ACTION==\"add\", SUBSYSTEM==\"net\", KERNEL!=\"lo\", \
                 RUN+=\"/run/current-system/sw/bin/sysctl -q net/ipv6/conf/$name/{key}={value}\"\n"
            ));
        }
    }
    if !sysctl.is_empty() {
        plan.files.push(made(SYSCTL, sysctl));
    }
    if !rule.is_empty() {
        let dir = if profile { PROFILE_RULE_DIR } else { RULE_DIR };
        plan.files.push(made(&format!("{dir}/{RULE}"), rule));
    }
    if profile {
        plan.leave_declared(root).map_err(&volume)?;
        let running = |program: &&str| (now.active)(&format!("{program}.service"));
        let ours = PROGRAMS.into_iter().filter(running).collect();
        plan.notes.extend(programs_note(&ours, &started(root).map_err(&volume)?));
        // Owners' numbers and labels are another distribution's.
        for file in &mut plan.files {
            (file.attributes.owner, file.attributes.label) = (None, None);
        }
    }
    plan.forget(root, profile).map_err(&volume)?;
    Ok(plan)
}

/// `identity own`: only the files this module made itself go, so that a
/// session with an identity of its own does not keep this computer's
/// address.
fn own(root: BorrowedFd<'_>) -> io::Result<Plan> {
    let mut plan = Plan { notes: vec![OWN_NOTE.to_string()], ..Plan::default() };
    let rules = [RULE_DIR, PROFILE_RULE_DIR].map(|dir| format!("{dir}/{RULE}"));
    for path in rules.into_iter().chain([DEFAULTS, SYSCTL].map(String::from)) {
        if read(root, &path)?.is_some() {
            plan.remove.push(path);
        }
    }
    Ok(plan)
}

impl Plan {
    /// Leave out what the volume's NixOS configuration makes itself, and
    /// note the settings of it that differ from this computer's.
    fn leave_declared(&mut self, root: BorrowedFd<'_>) -> io::Result<()> {
        let (mut dirs, mut declared) = (Vec::new(), Vec::new());
        for dir in PROFILE_DIRS.iter().filter(|dir| dir.starts_with("etc/")) {
            tree(root, &format!("{PROFILE}/{dir}"), &mut dirs, &mut declared)?;
        }
        for file in PROFILE_FILES {
            declared.extend(read(root, &format!("{PROFILE}/{file}"))?);
        }
        let mut differ = Vec::new();
        for file in declared {
            let path = file.path.trim_start_matches(PROFILE).trim_start_matches('/');
            let ours = self.files.iter().position(|ours| ours.path == path);
            let same = ours.map(|at| self.files.remove(at)).is_some_and(|f| f.bytes == file.bytes);
            // systemd's own file, which the others have elsewhere.
            if !same && !path.ends_with("/99-default.link") {
                differ.push(path.to_string());
            }
        }
        if !differ.is_empty() {
            self.notes.push(format!(
                "The volume's system keeps network settings of its own, which this computer does not have: {}.",
                differ.join(", ")
            ));
        }
        Ok(())
    }

    /// Mark for removal what an earlier entry handed over, or a copy took,
    /// and this computer has no longer.
    fn forget(&mut self, root: BorrowedFd<'_>, profile: bool) -> io::Result<()> {
        let handed: Vec<String> = self.files.iter().map(|file| file.path.clone()).collect();
        let before = match read(root, HANDED)? {
            Some(list) => {
                let list = String::from_utf8_lossy(&list.bytes).into_owned();
                list.split('\0').filter(|path| !path.is_empty()).map(String::from).collect()
            }
            None if profile => Vec::new(),
            // A copy never started since it was made: all of it is this
            // computer's.
            None => {
                let (mut dirs, mut files) = (Vec::new(), Vec::new());
                for dir in DIRS {
                    tree(root, dir, &mut dirs, &mut files)?;
                }
                files.into_iter().map(|file| file.path).collect::<Vec<_>>()
            }
        };
        self.remove = before.into_iter().filter(|path| !handed.contains(path)).collect();
        self.handed = Some(handed);
        Ok(())
    }

    /// Write the plan into the volume open as `root`, each file only
    /// where it differs. The list of what was handed over comes first, so an
    /// entry that stops halfway forgets nothing.
    pub fn write(&self, root: BorrowedFd<'_>) -> Result<(), Refusal> {
        self.put(root).map_err(|e| {
            Refusal::new("identity", format!("the volume did not take the network settings: {e}"))
        })
    }

    fn put(&self, root: BorrowedFd<'_>) -> io::Result<()> {
        let split = |path: &str| -> io::Result<(String, String)> {
            let (dir, name) = path.rsplit_once('/').ok_or_else(|| io::Error::other("a path"))?;
            Ok((dir.to_string(), name.to_string()))
        };
        let top = Top::of(root)?;
        if let Some(handed) = &self.handed {
            let all = handed.iter().chain(&self.remove);
            let list: String = all.map(|path| format!("{path}\0")).collect();
            let (dir, name) = split(HANDED)?;
            top.write(&dir, &name, list.as_bytes(), 0o600)?;
        }
        for (dir, mode) in &self.dirs {
            top.dir_with_mode(dir, *mode)?;
        }
        for file in &self.files {
            let (dir, name) = split(&file.path)?;
            let there = read(root, &file.path)?;
            if there.is_none_or(|there| there.bytes != file.bytes) {
                top.write_as(&dir, &name, &file.bytes, &file.attributes)?;
            }
        }
        for path in &self.remove {
            let (dir, name) = split(path)?;
            top.remove(&dir, &name)?;
        }
        Ok(())
    }
}

/// Whether the system unit `unit` runs, by its control group below `cgroup`.
/// systemctl is not asked: for a unit it has not loaded, PID 1 would read
/// the unit's files, which dates them.
fn runs(cgroup: &Path, unit: &str) -> bool {
    nails_sys::nomount::is_dir(&cgroup.join("system.slice").join(unit))
}

/// [`plan`] for the running system, or [`own`] where the settings ask for an
/// identity of the volume's own.
pub fn decide(root: BorrowedFd<'_>, start: &str, wanted: Identity) -> Result<Plan, Refusal> {
    if wanted == Identity::Own {
        return own(root).map_err(unreadable("the volume's network settings"));
    }
    let view = nails_sys::noatime::quiet_copy(Path::new("/")).ok_or_else(|| {
        Refusal::new(
            "unreadable",
            "cannot read this computer's network settings without changing access times",
        )
    })?;
    let ip = tools::find(None, "ip").ok_or_else(|| Refusal::new("tools", "no ip"))?;
    let link = |name: &str| {
        tools::run_output(&ip, &["-o", "link", "show", "dev", name], tools::TOOL_BUDGET)
    };
    let now = Now {
        sys: Path::new("/sys"),
        proc: Path::new("/proc"),
        devices: Path::new("/run/NetworkManager/devices"),
        ip: &ip.to_string_lossy(),
        link: &link,
        active: &|unit| runs(Path::new("/sys/fs/cgroup"), unit),
    };
    // The view holds every mount, the volume's too: it ends here, before
    // the close.
    plan(view.as_fd(), &now, root, start)
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
