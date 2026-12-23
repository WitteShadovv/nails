// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's crash stores, muted so that a crash of the running kernel
//! leaves no report that outlives it ([`mute`], [`keeps`]).
//!
//! pstore keeps the kernel log of an oops or a panic (a dump) in the backend
//! that registered with it: an EFI variable (`efi_pstore`), ACPI ERST, a
//! block device or an MTD partition (`pstore_blk`, `mtdpstore`), or a RAM
//! region that a warm reboot keeps (`ramoops`). At the next boot
//! `systemd-pstore` copies every record it finds onto the disk.
//!
//! [`mute`] sets pstore's `kmsg_bytes` to 0 through its one superblock
//! (reconfigured where it is mounted at `/sys/fs/pstore`, made unmounted
//! otherwise), so a dump writes no byte to any backend. The value is
//! pstore's own and outlives every later mount of it, which takes the value
//! it finds unless it names another. Where `efi_pstore` has its
//! `pstore_disable` switch, [`mute`] sets it too (from Linux 6.12 on that
//! unregisters the backend). Each step reads its fact first and writes only
//! when the fact is not yet what the mute wants: a kernel built with
//! `CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE` shows the switch read-only and
//! already `Y`, and a write there fails although nothing is left to do.
//! Where the fact is not yet set, a write that fails is still an error. Then
//! it reads the facts back.
//!
//! [`keeps`] says what could still keep a report: a mute that did not read
//! back, and the backends the mute does not reach. `efi_pstore` keeps dumps
//! only, so the mute silences it on any kernel, built in or a module. A
//! `ramoops` console region records the kernel log as it is written, not at
//! a dump, and a warm reboot keeps it, so it refuses. ACPI ERST keeps dumps
//! only too, but the kernel also writes the record of a fatal machine check
//! into it itself, with the time, past pstore (`apei_write_mce`), so it
//! refuses; a kernel booted with `erst_disable` has none. That write does not
//! ask pstore which backend it has, so an ERST table without `erst_disable`
//! refuses whatever the backend parameter reads, and without pstore too.
//! Every other backend refuses: NAILS has not checked what they keep.
//!
//! nails-teardown's write fence (`whole_root::fence`) and the kexec entry's
//! decoy side read the stores through this module.

use rustix::mount::{FsOpenFlags, FsPickFlags};
use std::io;
use std::path::Path;

/// pstore's superblock magic (`PSTOREFS_MAGIC`).
const PSTOREFS_MAGIC: i64 = 0x6165_676c;

/// What pstore says of its crash stores.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// `pstore`'s `kmsg_bytes`, `None` without pstore.
    pub kmsg_bytes: Option<String>,
    /// `pstore`'s `backend`, `None` without pstore.
    pub backend: Option<String>,
    /// `ramoops`' `console_size`, `None` without ramoops.
    pub console_size: Option<String>,
    /// `efi_pstore`'s `pstore_disable`, `None` without the switch.
    pub efi_disable: Option<String>,
    /// The firmware has an ACPI ERST table and the running kernel was not
    /// booted with `erst_disable`.
    pub erst_open: bool,
}

/// What to do about an open ERST, for every way a supported system sets its
/// kernel command line.
pub const ERST_REMEDY: &str = "add erst_disable to the kernel command line, then restart: in a \
    Nix configuration, boot.kernelParams = [ \"erst_disable\" ]; and rebuild; with \
    /etc/default/grub, add it to GRUB_CMDLINE_LINUX there, then run update-grub or \
    grub-mkconfig -o /boot/grub/grub.cfg; with grubby, grubby --update-kernel=ALL \
    --args=erst_disable; with systemd-boot, add it to the options line of the boot entry";

/// What could keep a crash report ([`keeps`], [`backend_keeps`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keeps {
    /// pstore's `kmsg_bytes` does not read 0, so a dump would write.
    Unmuted,
    /// `efi_pstore`'s `pstore_disable` does not read `Y`.
    EfiOn,
    /// `ramoops` keeps a console region, which a warm reboot keeps.
    RamoopsConsole,
    /// Another backend, by the name it registered.
    Backend(String),
}

/// What could keep a crash report once the store is muted, by its backend
/// alone: none, `efi_pstore` and `ramoops` without a console region keep
/// nothing; any other backend may. `None` without pstore.
///
/// The parameter is a `charp` of mode 0444 (`fs/pstore/platform.c`), which
/// `param_get_charp` (`kernel/params.c`) prints as it is. It reads:
/// - `(null)`: no backend registered and none was asked for;
/// - `none` (`pstore.backend=none`) or empty (`pstore.backend=`):
///   `pstore_register` refuses every backend whose name differs from the
///   value, and none is called so;
/// - otherwise the name of the registered or asked-for backend.
pub fn backend_keeps(facts: &Facts) -> Option<Keeps> {
    if facts.erst_open {
        return Some(Keeps::Backend("erst".to_string()));
    }
    match facts.backend.as_deref().map(str::trim)? {
        "(null)" | "none" | "" | "efi_pstore" => None,
        "ramoops" if facts.console_size.as_deref().map(str::trim) == Some("0") => None,
        "ramoops" => Some(Keeps::RamoopsConsole),
        other => Some(Keeps::Backend(other.to_string())),
    }
}

/// What could keep a crash report, from the facts [`mute`] read back: ERST
/// where it is open; else nothing without pstore; otherwise `kmsg_bytes` must read 0 and
/// `pstore_disable`, where it exists, `Y`, and then the backend decides
/// ([`backend_keeps`]).
pub fn keeps(facts: &Facts) -> Option<Keeps> {
    // ERST is written past pstore: asked before anything of pstore's.
    if facts.erst_open {
        return backend_keeps(facts);
    }
    facts.backend.as_ref()?;
    if facts.kmsg_bytes.as_deref().map(str::trim) != Some("0") {
        return Some(Keeps::Unmuted);
    }
    if facts
        .efi_disable
        .as_deref()
        .is_some_and(|value| value.trim() != "Y")
    {
        return Some(Keeps::EfiOn);
    }
    backend_keeps(facts)
}

/// The most a fact may hold: sysfs shows a parameter in one page, and no
/// page is larger than this.
const FACT_MAX: u64 = 64 * 1024;

/// A file's text, `None` when it does not exist. A file that holds more
/// than [`FACT_MAX`] bytes (a device in a fact's place) is an error, not
/// read to its end.
fn read_text(path: &Path) -> io::Result<Option<String>> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        open => open?,
    };
    let mut text = String::new();
    file.take(FACT_MAX + 1).read_to_string(&mut text)?;
    if text.len() as u64 > FACT_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} holds more than a sysfs fact", path.display()),
        ));
    }
    Ok(Some(text))
}

/// Whether the command line `cmdline` gives the kernel `erst_disable`: a
/// word of its own, outside quotes and before `--`, after which the words
/// are init's.
fn erst_disabled(cmdline: &str) -> bool {
    let mut quoted = false;
    cmdline
        .split(|c: char| {
            quoted ^= c == '"';
            !quoted && c.is_ascii_whitespace()
        })
        .take_while(|word| *word != "--")
        .any(|word| word == "erst_disable")
}

/// [`Facts::erst_open`]. The command line is read only where there is a
/// table, and one that is missing then is an error.
// sysfs holds no automount points.
#[allow(clippy::disallowed_methods)]
fn erst_open(sys: &Path, proc: &Path) -> io::Result<bool> {
    if !sys.join("firmware/acpi/tables/ERST").try_exists()? {
        return Ok(false);
    }
    let cmdline = read_text(&proc.join("cmdline"))?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "the kernel command line is missing",
        )
    })?;
    Ok(!erst_disabled(&cmdline))
}

/// The facts as they are, below the sysfs at `sys` (`/sys`) and the procfs
/// at `proc` (`/proc`), muting nothing. A fact that is there but does not
/// read is an error.
pub fn read(sys: &Path, proc: &Path) -> io::Result<Facts> {
    let params = sys.join("module/pstore/parameters");
    Ok(Facts {
        kmsg_bytes: read_text(&params.join("kmsg_bytes"))?,
        backend: read_text(&params.join("backend"))?,
        console_size: read_text(&sys.join("module/ramoops/parameters/console_size"))?,
        efi_disable: read_text(&sys.join("module/efi_pstore/parameters/pstore_disable"))?,
        erst_open: erst_open(sys, proc)?,
    })
}

/// Mute pstore and `efi_pstore` below the sysfs at `sys` (`/sys`), then read
/// the facts back ([`read`]). A fact that already reads as muted is not
/// written; one that does not and takes no write is an error.
// sysfs and efivarfs hold no automount points.
#[allow(clippy::disallowed_methods)]
pub fn mute(sys: &Path, proc: &Path) -> io::Result<Facts> {
    let params = sys.join("module/pstore/parameters");
    let kmsg_muted =
        read_text(&params.join("kmsg_bytes"))?.is_some_and(|value| value.trim() == "0");
    if params.try_exists()? && !kmsg_muted {
        let mount = sys.join("fs/pstore");
        let mounted = match rustix::fs::statfs(&mount) {
            Ok(fs) => fs.f_type == PSTOREFS_MAGIC,
            Err(rustix::io::Errno::NOENT) => false,
            Err(e) => return Err(e.into()),
        };
        let fs = if mounted {
            rustix::mount::fspick(rustix::fs::CWD, &mount, FsPickFlags::FSPICK_CLOEXEC)?
        } else {
            rustix::mount::fsopen("pstore", FsOpenFlags::FSOPEN_CLOEXEC)?
        };
        rustix::mount::fsconfig_set_string(&fs, "kmsg_bytes", "0")?;
        if mounted {
            rustix::mount::fsconfig_reconfigure(&fs)?;
        } else {
            rustix::mount::fsconfig_create(&fs)?;
        }
    }
    let efi = sys.join("module/efi_pstore/parameters/pstore_disable");
    if read_text(&efi)?.is_some_and(|value| value.trim() != "Y") {
        std::fs::write(&efi, "Y")?;
    }
    read(sys, proc)
}

#[cfg(test)]
#[path = "crash_store_tests.rs"]
mod tests;
