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
//! `pstore_disable` switch and the kernel lets it be set, [`mute`] sets it
//! too (from Linux 6.12 on that unregisters the backend). Each step reads its
//! fact first and writes only when the fact is not yet what the mute wants.
//! Where the fact is not yet set, a write that fails is an error that names
//! the step. Then it reads the facts back. [`trial`] makes the same steps up
//! to the write and changes nothing.
//!
//! Linux 6.12.123, 6.18.69, 7.3.10 and 7.4 made the switch read-only (mode
//! 0444). Before that it was 0644 on every kernel, also on one built with
//! `CONFIG_EFI_VARS_PSTORE_DEFAULT_DISABLE`, which only starts it at `Y`. A
//! switch without a write bit ([`Facts::efi_fixed`]) is not
//! written, whatever it reads, and the mute then rests on `kmsg_bytes`:
//! `pstore_dump` (`fs/pstore/platform.c`) calls the backend's write only
//! inside `while (total < remaining)`, with `remaining` read from
//! `kmsg_bytes`, so at 0 it is never called. The switch speaks for
//! `efi_pstore` alone, which keeps dumps only (`PSTORE_FLAGS_DMESG`), and it
//! reads `N` as well where that backend never registered, so the backend's
//! name is judged and not the switch.
//!
//! `kmsg_bytes` can come back after the mute: a mount or remount of pstore
//! that names it sets it, a pstore module loaded anew starts at its default,
//! and from Linux 6.18 on every mount writes back the value it read when it
//! was begun (`fs/pstore/inode.c`). So the entry reads the facts again
//! ([`read`]) before it loads the next kernel.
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
//! Three more writers keep a panic past pstore ([`Keeps::Writer`]), each
//! read from the kernel as Linux 6.12 to 7.3 shows it:
//! - the IPMI message handler sends a panic event, and with `string` the
//!   panic text, into the event log of every BMC it knows
//!   (`drivers/char/ipmi/ipmi_msghandler.c`, `send_panic_events`, run from
//!   its panic notifier). Its `panic_op` parameter (mode 0600) says whether:
//!   `none` sends nothing (`if (ipmi_send_panic_event ==
//!   IPMI_SEND_PANIC_EVENT_NONE) return;`). The default is `none` unless
//!   the kernel was built with `CONFIG_IPMI_PANIC_EVENT`. So a handler
//!   whose `panic_op` does not read `none` refuses; the hidden command line
//!   holds `ipmi_msghandler.panic_op=none` (`nails_fence::cmdline::HIDDEN`);
//! - `mtdoops` writes the kernel log of a panic or an oops to the MTD
//!   device its `mtddev` names (`drivers/mtd/mtdoops.c`; mode 0400, set only
//!   at load). Without one, `mtdoops_init` fails (`if (strlen(mtddev) ==
//!   0) ... return -EINVAL;`) before it registers anything, and a built-in
//!   one then stays without a dumper. So an `mtddev` that does not read
//!   empty refuses. The hidden command line holds no `mtdoops.` word, and
//!   nails-init refuses one;
//! - on Hyper-V, a guest whose hypervisor offers the crash registers
//!   (`HV_FEATURE_GUEST_CRASH_MSR_AVAILABLE`) reports every panic to the
//!   host, which logs it (`drivers/hv/hv_common.c`, `hv_common_init`): the
//!   kernel log through the kmsg dumper (`hv_kmsg_dump`) where the
//!   `kernel.hyperv_record_panic_msg` sysctl reads 1, else the panic code,
//!   the guest ID and the registers `ip`, `ax` and `sp`
//!   (`hyperv_report_panic`, `arch/x86/hyperv/hv_init.c`). The sysctl only chooses between the two:
//!   no setting turns the report off. The sysctl is registered in that same
//!   branch, so it shows such a guest; `/sys/bus/vmbus`, which
//!   `hv_acpi_init` registers only on Hyper-V (`vmbus_drv.c`), shows one
//!   too, in case the sysctl could not be registered. Either refuses.
//!
//! The kexec entry's decoy side reads the stores through this module.

use rustix::mount::{FsOpenFlags, FsPickFlags};
use std::io;
use std::path::{Path, PathBuf};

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
    /// That switch has no write bit: the kernel lets nobody set it.
    pub efi_fixed: bool,
    /// The firmware has an ACPI ERST table and the running kernel was not
    /// booted with `erst_disable`.
    pub erst_open: bool,
    /// `ipmi_msghandler`'s `panic_op`, `None` without the IPMI handler.
    pub ipmi_panic_op: Option<String>,
    /// `mtdoops`' `mtddev`, `None` without mtdoops.
    pub mtdoops_dev: Option<String>,
    /// The kernel runs as a Hyper-V guest that reports its panics to the
    /// host.
    pub hyperv: bool,
}

/// What to do about an open ERST, for every way a supported system sets its
/// kernel command line.
pub const ERST_REMEDY: &str = "add erst_disable to the kernel command line, then restart: in a \
    Nix configuration, boot.kernelParams = [ \"erst_disable\" ]; and rebuild; with \
    /etc/default/grub, add it to GRUB_CMDLINE_LINUX there, then run update-grub or \
    grub-mkconfig -o /boot/grub/grub.cfg; with grubby, grubby --update-kernel=ALL \
    --args=erst_disable; with systemd-boot, add it to the options line of the boot entry";

/// The word that keeps the IPMI handler from writing a panic into a BMC's
/// event log.
pub const IPMI_WORD: &str = "ipmi_msghandler.panic_op=none";

/// What the IPMI handler's panic event keeps, and what to do.
pub fn ipmi_refusal() -> String {
    format!(
        "the IPMI driver would write a panic of the session into the event log of the \
         machine's BMC, which outlives it (ipmi_msghandler's panic_op does not read none); {}",
        ERST_REMEDY.replace("erst_disable", IPMI_WORD)
    )
}

/// What `mtdoops` keeps, and what to do.
pub const MTDOOPS_REFUSAL: &str = "mtdoops would write the kernel log of a panic or an oops \
    of the session into a flash partition (its mtddev is set); remove mtdoops.mtddev from the \
    kernel command line and from the modprobe configuration, then restart";

/// What Hyper-V's crash report keeps, and what to do.
pub const HYPERV_REFUSAL: &str = "this system runs under Hyper-V, which takes a report of every \
    panic of the session from the kernel and logs it on the host, and no kernel setting turns \
    that off; use NAILS on hardware or under another hypervisor";

/// What could keep a crash report ([`keeps`], [`backend_keeps`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keeps {
    /// pstore's `kmsg_bytes` does not read 0, so a dump would write.
    Unmuted,
    /// `efi_pstore`'s `pstore_disable` can be set and does not read `Y`.
    EfiOn,
    /// `ramoops` keeps a console region, which a warm reboot keeps.
    RamoopsConsole,
    /// Another backend, by the name it registered.
    Backend(String),
    /// A writer past pstore: the IPMI handler, `mtdoops` or Hyper-V, by
    /// what it keeps and what to do.
    Writer(String),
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
    if let Some(kept) = past_pstore(facts) {
        return Some(kept);
    }
    match facts.backend.as_deref().map(str::trim)? {
        "(null)" | "none" | "" | "efi_pstore" => None,
        "ramoops" if facts.console_size.as_deref().map(str::trim) == Some("0") => None,
        "ramoops" => Some(Keeps::RamoopsConsole),
        other => Some(Keeps::Backend(other.to_string())),
    }
}

/// What writes a crash past pstore, whatever pstore reads: ERST where it is
/// open, the IPMI handler unless its `panic_op` reads `none`, `mtdoops`
/// with an `mtddev`, a Hyper-V guest.
fn past_pstore(facts: &Facts) -> Option<Keeps> {
    let set = |fact: &Option<String>, off: &str| fact.as_deref().is_some_and(|v| v.trim() != off);
    if facts.erst_open {
        Some(Keeps::Backend("erst".to_string()))
    } else if set(&facts.ipmi_panic_op, "none") {
        Some(Keeps::Writer(ipmi_refusal()))
    } else if set(&facts.mtdoops_dev, "") {
        Some(Keeps::Writer(MTDOOPS_REFUSAL.to_string()))
    } else if facts.hyperv {
        Some(Keeps::Writer(HYPERV_REFUSAL.to_string()))
    } else {
        None
    }
}

/// What could keep a crash report, from the facts [`mute`] read back: what
/// writes past pstore ([`past_pstore`]); else nothing without pstore;
/// otherwise `kmsg_bytes` must read 0 and `pstore_disable`, where it can be
/// set, `Y`, and then the backend decides ([`backend_keeps`]).
pub fn keeps(facts: &Facts) -> Option<Keeps> {
    // These are written past pstore: asked before anything of pstore's.
    if let Some(kept) = past_pstore(facts) {
        return Some(kept);
    }
    facts.backend.as_ref()?;
    if facts.kmsg_bytes.as_deref().map(str::trim) != Some("0") {
        return Some(Keeps::Unmuted);
    }
    let on = facts
        .efi_disable
        .as_deref()
        .is_some_and(|v| v.trim() != "Y");
    if on && !facts.efi_fixed {
        return Some(Keeps::EfiOn);
    }
    backend_keeps(facts)
}

/// The most a fact may hold: sysfs shows a parameter in one page, and no
/// page is larger than this.
const FACT_MAX: u64 = 64 * 1024;

/// A file's bytes, `None` when it does not exist. A file that holds more
/// than [`FACT_MAX`] bytes (a device in a fact's place) is an error, not
/// read to its end.
fn read_bytes(path: &Path) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let name = format!("reading {}", path.display());
    let file = match std::fs::File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        open => step(&name, open)?,
    };
    let mut bytes = Vec::new();
    step(&name, file.take(FACT_MAX + 1).read_to_end(&mut bytes))?;
    if bytes.len() as u64 > FACT_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} holds more than a sysfs fact", path.display()),
        ));
    }
    Ok(Some(bytes))
}

/// A file's text ([`read_bytes`]); bytes that are not UTF-8 are an error.
fn read_text(path: &Path) -> io::Result<Option<String>> {
    read_bytes(path)?
        .map(|bytes| {
            String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })
        .transpose()
}

/// The kernel's `isspace` (`lib/ctype.c`'s `_ctype`, the bytes marked
/// `_S`): tab, line feed, vertical tab, form feed, carriage return, space,
/// and 0xA0, the Latin-1 no-break space. The kernel reads its command line
/// as bytes, not as UTF-8.
fn kernel_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' | 0xa0)
}

/// `skip_spaces` (`lib/string_helpers.c`).
fn skip_spaces(args: &[u8]) -> &[u8] {
    let start = args
        .iter()
        .position(|&b| !kernel_space(b))
        .unwrap_or(args.len());
    args.get(start..).unwrap_or_default()
}

/// `text` without its last byte, a quote, `when` so.
fn cut(text: &[u8], when: bool) -> &[u8] {
    match text.split_last() {
        Some((b'"', kept)) if when => kept,
        _ => text,
    }
}

/// One step of the kernel's `next_arg` (`lib/cmdline.c`, the same from
/// Linux 6.12 to 7.3): the parameter, its value where the word has an `=`,
/// and the rest of the line. A word ends at a space outside quotes; a
/// quote anywhere opens or closes them. A leading quote is dropped, and so
/// is the word's last byte when it is a quote; a value's leading quote is
/// dropped, and with it a quote at the word's end. The value starts after
/// the first `=` past the word's first byte (`equals` 0 means none found).
fn next_arg(args: &[u8]) -> (&[u8], Option<&[u8]>, &[u8]) {
    let (args, quoted) = match args.split_first() {
        Some((b'"', rest)) => (rest, true),
        _ => (args, false),
    };
    let (mut in_quote, mut equals, mut end) = (quoted, 0, 0);
    for (i, &byte) in args.iter().enumerate() {
        end = i + 1;
        if kernel_space(byte) && !in_quote {
            end = i;
            break;
        }
        if equals == 0 && byte == b'=' {
            equals = i;
        }
        in_quote ^= byte == b'"';
    }
    let word = args.get(..end).unwrap_or_default();
    let rest = args.get(end + 1..).unwrap_or_default();
    // `args[i-1] = '\0'` where the word's last byte is a quote.
    let last_quote = word.last() == Some(&b'"');
    let (param, val) = if equals == 0 {
        (cut(word, quoted && last_quote), None)
    } else {
        let param = word.get(..equals).unwrap_or_default();
        let val = word.get(equals + 1..).unwrap_or_default();
        let (val, opened) = match val.split_first() {
            Some((b'"', inner)) => (inner, true),
            _ => (val, false),
        };
        (param, Some(cut(val, (opened || quoted) && last_quote)))
    };
    (param, val, skip_spaces(rest))
}

/// The words the kernel takes from the command line `cmdline` as its own
/// options, as `parse_args` (`kernel/params.c`) splits them: by
/// [`next_arg`], up to a `--` without a value, after which the words are
/// init's; and up to the first NUL, where a C string ends.
fn kernel_words(cmdline: &[u8]) -> Vec<(&[u8], Option<&[u8]>)> {
    let cmdline = cmdline.split(|&b| b == 0).next().unwrap_or_default();
    let mut args = skip_spaces(cmdline);
    let mut words = Vec::new();
    while !args.is_empty() {
        let (param, val, rest) = next_arg(args);
        if val.is_none() && param == b"--" {
            break;
        }
        words.push((param, val));
        args = rest;
    }
    words
}

/// Whether the command line `cmdline` gives the kernel `erst_disable`: a
/// word the kernel parses as the parameter `erst_disable` with no value
/// ([`kernel_words`]). The kernel takes more (`__setup` matches by prefix,
/// with `-` for `_`); this reads less, so it refuses more, never less.
fn erst_disabled(cmdline: &[u8]) -> bool {
    kernel_words(cmdline)
        .iter()
        .any(|&(param, val)| param == b"erst_disable" && val.is_none())
}

/// [`Facts::erst_open`]. A table is any `ERST*` below
/// `/sys/firmware/acpi/tables`: the kernel names a second table of a
/// signature `ERST1`, `ERST2` and so on, with no plain `ERST`
/// (`drivers/acpi/sysfs.c`, `acpi_table_attr_init`). The command line is
/// read only where there is a table, and one that is missing then is an
/// error.
// sysfs holds no automount points.
#[allow(clippy::disallowed_methods)]
fn erst_open(sys: &Path, proc: &Path) -> io::Result<bool> {
    let tables = match std::fs::read_dir(sys.join("firmware/acpi/tables")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        tables => tables?,
    };
    let mut table = false;
    for entry in tables {
        table |= entry?.file_name().as_encoded_bytes().starts_with(b"ERST");
    }
    if !table {
        return Ok(false);
    }
    let cmdline = read_bytes(&proc.join("cmdline"))?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "the kernel command line is missing",
        )
    })?;
    Ok(!erst_disabled(&cmdline))
}

/// [`Facts::hyperv`]: the sysctl `kernel.hyperv_record_panic_msg` or the
/// VMBus.
// sysfs and procfs hold no automount points.
#[allow(clippy::disallowed_methods)]
fn hyperv(sys: &Path, proc: &Path) -> io::Result<bool> {
    Ok(proc
        .join("sys/kernel/hyperv_record_panic_msg")
        .try_exists()?
        || sys.join("bus/vmbus").try_exists()?)
}

/// `efi_pstore`'s `pstore_disable` below the sysfs at `sys`.
fn efi_switch(sys: &Path) -> PathBuf {
    sys.join("module/efi_pstore/parameters/pstore_disable")
}

/// Whether the file at `path` is there without any write bit. The mode says
/// it and no failed write does: root writes past the mode of an ordinary
/// file, and a write can fail for another reason.
// sysfs holds no automount points.
#[allow(clippy::disallowed_methods)]
fn fixed(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        meta => Ok(meta?.permissions().mode() & 0o222 == 0),
    }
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
        efi_disable: read_text(&efi_switch(sys))?,
        efi_fixed: fixed(&efi_switch(sys))?,
        erst_open: erst_open(sys, proc)?,
        ipmi_panic_op: read_text(&sys.join("module/ipmi_msghandler/parameters/panic_op"))?,
        mtdoops_dev: read_text(&sys.join("module/mtdoops/parameters/mtddev"))?,
        hyperv: hyperv(sys, proc)?,
    })
}

/// Mute pstore and `efi_pstore` below the sysfs at `sys` (`/sys`), then read
/// the facts back ([`read`]). A fact that already reads as muted is not
/// written, nor is a switch without a write bit. One that can be set and
/// takes no write is an error that names it.
pub fn mute(sys: &Path, proc: &Path) -> io::Result<Facts> {
    steps(sys, true)?;
    read(sys, proc)
}

/// The steps of [`mute`] without a write: each opens what it would set and
/// lets go of it, so a store that cannot be reached fails here as it would
/// there. That pstore then takes the value shows only once it is set. The
/// facts are those of the store as it is.
pub fn trial(sys: &Path, proc: &Path) -> io::Result<Facts> {
    steps(sys, false)?;
    read(sys, proc)
}

/// `result` with the step `what` in front of its error.
fn step<T>(what: &str, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|e| io::Error::new(e.kind(), format!("{what}: {e}")))
}

/// The steps of [`mute`], or with no `write` those of [`trial`].
// sysfs and efivarfs hold no automount points.
#[allow(clippy::disallowed_methods)]
fn steps(sys: &Path, write: bool) -> io::Result<()> {
    use std::io::Write;
    let params = sys.join("module/pstore/parameters");
    let kmsg_muted =
        read_text(&params.join("kmsg_bytes"))?.is_some_and(|value| value.trim() == "0");
    if params.try_exists()? && !kmsg_muted {
        step("setting pstore's kmsg_bytes to 0", dump_size(sys, write))?;
    }
    let efi = efi_switch(sys);
    if read_text(&efi)?.is_some_and(|value| value.trim() != "Y") && !fixed(&efi)? {
        let mut open = std::fs::OpenOptions::new();
        let opened = open.write(true).truncate(write).open(&efi);
        let set = opened.and_then(|mut file| if write { file.write_all(b"Y") } else { Ok(()) });
        step("setting efi_pstore's pstore_disable to Y", set)?;
    }
    Ok(())
}

/// Set pstore's `kmsg_bytes` to 0 through its superblock, or with no `write`
/// only open that.
fn dump_size(sys: &Path, write: bool) -> io::Result<()> {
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
    if !write {
        return Ok(());
    }
    rustix::mount::fsconfig_set_string(&fs, "kmsg_bytes", "0")?;
    if mounted {
        rustix::mount::fsconfig_reconfigure(&fs)?;
    } else {
        rustix::mount::fsconfig_create(&fs)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "crash_store_tests.rs"]
mod tests;
