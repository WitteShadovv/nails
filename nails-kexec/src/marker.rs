// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The session marker on a clone ([`crate::clone`]): the same mark the
//! NixOS volume system shows, a striped image in dark teal on the desktop and
//! the lock screen, a small tile as GDM's login logo and the accent colour,
//! all locked so the user cannot change them. GNOME gets a dconf system
//! database with locks (where the copy has `dconf`), KDE Plasma Kiosk `[$i]`
//! groups and a shell update script (where it has `plasmashell`). Every write
//! goes through [`InRoot`], inside the copy; nothing is written on the decoy.
//! The texts are the constants below and name nothing but a colour.

use crate::clone::InRoot;
use nails_sys::noatime::spawn_without_access_times;
use std::io;
use std::path::Path;
use std::process::Stdio;

/// The marker's colour, dark teal.
pub const TEAL: &str = "#0b4f4a";

/// What [`apply`] says of a copy it gives no marker.
pub const NONE: &str = "the copy gets no colour marker and looks like this system: \
                        only KDE Plasma and a GNOME with the dconf program get one";

/// The full-screen image, in the copy.
pub const WALLPAPER: &str = "usr/share/backgrounds/marker.svg";
/// The login logo tile, in the copy.
pub const LOGO: &str = "usr/share/backgrounds/marker-logo.svg";
/// The image sizes: the wallpaper's and the logo's.
pub const SIZES: [(u32, u32); 2] = [(1920, 1080), (128, 128)];

/// The decoy's dconf, which compiles the database into the copy.
pub const DCONF: &str = "/usr/bin/dconf";
/// The copy has GNOME's settings store where this is there.
pub const HAS_DCONF: &str = "usr/bin/dconf";
/// The copy has KDE Plasma where this is there.
pub const HAS_PLASMA: &str = "usr/bin/plasmashell";

/// The compiled system database, the keyfile directory, its keyfile and
/// its lock list.
pub const DCONF_DB: &str = "etc/dconf/db/marker";
/// See [`DCONF_DB`].
pub const DCONF_KEYS: &str = "etc/dconf/db/marker.d";
/// See [`DCONF_DB`].
pub const KEYFILE: &str = "etc/dconf/db/marker.d/00-marker";
/// See [`DCONF_DB`].
pub const LOCKFILE: &str = "etc/dconf/db/marker.d/locks/00-marker";
/// The profiles that get [`PROFILE_LINE`]: `user` is always written, `gdm`
/// only where the copy has one.
pub const PROFILES: [&str; 2] = ["user", "gdm"];
/// The profile line that adds the database.
pub const PROFILE_LINE: &str = "system-db:marker";
/// The user profile written where the copy has none.
pub const DEFAULT_USER_PROFILE: &str = "user-db:user\n";

/// The dconf keyfile; every key in it is locked ([`locks`]).
pub const KEYFILE_TEXT: &str = "\
[org/gnome/desktop/background]
picture-uri='file:///usr/share/backgrounds/marker.svg'
picture-uri-dark='file:///usr/share/backgrounds/marker.svg'
picture-options='zoom'
primary-color='#0b4f4a'

[org/gnome/desktop/screensaver]
picture-uri='file:///usr/share/backgrounds/marker.svg'
picture-options='zoom'
primary-color='#0b4f4a'

[org/gnome/desktop/interface]
accent-color='teal'

[org/gnome/login-screen]
logo='/usr/share/backgrounds/marker-logo.svg'
";

/// Plasma's files with the Kiosk groups appended to each.
pub const KDE_APPENDS: [(&str, &str); 2] = [
    (
        "etc/xdg/kdeglobals",
        "\
[General][$i]
AccentColor=11,79,74
accentColorFromWallpaper=false

[KDE Action Restrictions][$i]
plasma/plasmashell/unlockedDesktop=false
plasma/allow_configure_when_locked=false
",
    ),
    (
        "etc/xdg/kscreenlockerrc",
        "\
[Greeter][$i]
WallpaperPlugin=org.kde.image

[Greeter][Wallpaper][org.kde.image][General][$i]
Image=file:///usr/share/backgrounds/marker.svg
PreviewImage=file:///usr/share/backgrounds/marker.svg
",
    ),
];

/// Plasma's shell update script and its text, which sets the wallpaper of
/// every desktop once.
pub const PLASMA_UPDATE: &str =
    "usr/share/plasma/shells/org.kde.plasma.desktop/contents/updates/marker.js";
/// See [`PLASMA_UPDATE`].
pub const PLASMA_SCRIPT: &str = "\
desktops().forEach(function (d) {
  d.wallpaperPlugin = \"org.kde.image\";
  d.currentConfigGroup = [\"Wallpaper\", \"org.kde.image\", \"General\"];
  d.writeConfig(\"Image\", \"file:///usr/share/backgrounds/marker.svg\");
});
";

/// The striped image, `width` by `height`.
pub fn svg(width: u32, height: u32) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\">
  <defs>
    <pattern id=\"p\" width=\"96\" height=\"96\" patternUnits=\"userSpaceOnUse\" patternTransform=\"rotate(45)\">
      <rect width=\"96\" height=\"96\" fill=\"{TEAL}\"/>
      <rect width=\"48\" height=\"96\" fill=\"#000000\" fill-opacity=\"0.35\"/>
    </pattern>
  </defs>
  <rect width=\"{width}\" height=\"{height}\" fill=\"url(#p)\"/>
</svg>
"
    )
}

/// The lock list of `keyfile`: every key as `/<group>/<key>`.
pub fn locks(keyfile: &str) -> String {
    let mut out = String::new();
    let mut group = "";
    for line in keyfile.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            group = name;
        } else if let Some((key, _)) = line.split_once('=') {
            out.push_str(&format!("/{group}/{}\n", key.trim()));
        }
    }
    out
}

/// `profile` with [`PROFILE_LINE`] added at its end, its lines kept;
/// `None` where it holds the line already.
pub fn with_profile_line(profile: &str) -> Option<String> {
    if profile.lines().any(|line| line.trim() == PROFILE_LINE) {
        return None;
    }
    let mut out = profile.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(PROFILE_LINE);
    out.push('\n');
    Some(out)
}

/// `existing` with `block` appended after a blank line; `None` where it
/// holds the block already.
pub fn appended(existing: &str, block: &str) -> Option<String> {
    if existing.contains(block) {
        return None;
    }
    let mut out = existing.to_string();
    if !out.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(block);
    Some(out)
}

/// Mark the copy at `root` for the desktops it has, the dconf database
/// compiled with `dconf`. A copy with neither GNOME's dconf nor Plasma is
/// left as it is, and `say` is told so.
pub fn apply(root: &Path, dconf: &str, say: impl Fn(&str)) -> io::Result<()> {
    let copy = InRoot::open(root)?;
    let gnome = copy.exists(HAS_DCONF)?;
    let plasma = copy.exists(HAS_PLASMA)?;
    if !gnome && !plasma {
        say(NONE);
        return Ok(());
    }
    for (rel, (width, height)) in [WALLPAPER, LOGO].into_iter().zip(SIZES) {
        copy.write(rel, svg(width, height).as_bytes(), 0o644, false)?;
    }
    if gnome {
        apply_dconf(&copy, dconf)?;
    }
    if plasma {
        for (rel, block) in KDE_APPENDS {
            let old = text(&copy, rel)?.unwrap_or_default();
            if let Some(new) = appended(&old, block) {
                copy.write(rel, new.as_bytes(), 0o644, true)?;
            }
        }
        copy.write(PLASMA_UPDATE, PLASMA_SCRIPT.as_bytes(), 0o644, false)?;
    }
    Ok(())
}

fn text(copy: &InRoot, rel: &str) -> io::Result<Option<String>> {
    copy.read(rel)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|_| io::Error::other(format!("{rel}: not text")))
        })
        .transpose()
}

/// The keyfile, its locks, the compiled database and the profiles.
fn apply_dconf(copy: &InRoot, dconf: &str) -> io::Result<()> {
    copy.write(KEYFILE, KEYFILE_TEXT.as_bytes(), 0o644, false)?;
    copy.write(LOCKFILE, locks(KEYFILE_TEXT).as_bytes(), 0o644, false)?;
    let mode = rustix::fs::Mode::from_raw_mode(0o755);
    let keys = copy.dir(DCONF_KEYS)?;
    rustix::fs::fchmod(&keys, mode)?;
    rustix::fs::fchmod(copy.dir(&format!("{DCONF_KEYS}/locks"))?, mode)?;
    let (db_dir, db_name) = DCONF_DB.rsplit_once('/').unwrap_or(("", DCONF_DB));
    let out = copy.checked(db_dir, &copy.dir(db_dir)?)?.join(db_name);
    compile(dconf, &out, &copy.checked(DCONF_KEYS, &keys)?)?;
    // Readable by every session whatever the umask dconf ran under.
    let compiled = copy.read(DCONF_DB)?.ok_or_else(|| io::Error::other("no dconf database"))?;
    copy.write(DCONF_DB, &compiled, 0o644, false)?;
    for name in PROFILES {
        let etc = format!("etc/dconf/profile/{name}");
        let base = match text(copy, &etc)? {
            Some(text) => Some(text),
            None => text(copy, &format!("usr/share/dconf/profile/{name}"))?,
        };
        let base = match base {
            Some(text) => text,
            None if name == "user" => DEFAULT_USER_PROFILE.to_string(),
            None => continue,
        };
        if let Some(new) = with_profile_line(&base) {
            copy.write(&etc, new.as_bytes(), 0o644, true)?;
        }
    }
    Ok(())
}

/// `dconf compile <out> <keys>`, with a clean environment and without
/// access times, so it reads nothing on the decoy with an access time
/// update and writes only `out`.
fn compile(dconf: &str, out: &Path, keys: &Path) -> io::Result<()> {
    let mut command = crate::clone::clean(dconf);
    command.arg("compile").arg(out).arg(keys).stdin(Stdio::null()).stdout(Stdio::null());
    spawn_without_access_times(&mut command);
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("dconf compile ended with {status}")))
    }
}

#[cfg(test)]
#[path = "marker_tests.rs"]
mod tests;
