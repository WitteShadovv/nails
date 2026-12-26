// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The steps of nails-init as PID 1, each a function that consumes the
//! token of the step before and gives its own. Only these functions make a
//! token (the guard makes [`Booted`]), so no step can be skipped, repeated
//! or reordered:
//!
//! `Booted` → `Checked` → `Configured` → `Fresh` → `Loaded` → `Found` →
//! `Claimed` → `Mapped` → `Fenced` → `Verified` → `Baselined` → `Rooted`,
//! and the switch takes only `Rooted`.
//!
//! The crypt keys live in [`Configured`], [`Fresh`], [`Loaded`], [`Found`]
//! and [`Claimed`] only: [`map`] drops them, and every token after it holds
//! no key. Until [`fresh`] has judged the image's age by the hardware clock,
//! nothing but the clock's own driver is loaded, no disk is opened and no
//! key is used: a stale image stops there.
//!
//! The entry judges the IOMMU by what the decoy's kernel did with each
//! device, and this kernel can be another one with rules of its own. So
//! nails-init judges the devices again, by the same rule and without a list:
//! every PCI function that can master the bus must be in a translated IOMMU
//! group ([`translated`]). It looks at the end of [`check`], before it loads
//! a module, and once more in [`find`], since the functions behind a VMD
//! controller, the hidden disk's among them, exist only after its driver
//! loaded. Before the first look the kernel's built-in drivers have run
//! already. A function that comes after the second look is not judged.
//!
//! A token cannot be made outside its step:
//!
//! ```compile_fail,E0603
//! let forged = nails_init::steps::Checked(());
//! ```
//!
//! and a step takes only the token of the step before it, so skipping the
//! claim does not compile:
//!
//! ```compile_fail,E0308
//! use nails_init::exit::{Kernel, Why};
//! use nails_init::steps::{self, Found, Mapped};
//!
//! fn skip(k: &impl Kernel, found: Found) -> Result<Mapped, Why> {
//!     steps::map(k, found)
//! }
//! ```
//!
//! where the steps in their order do:
//!
//! ```
//! use nails_init::exit::{Kernel, Why};
//! use nails_init::steps::{self, Found, Mapped};
//!
//! fn claim_then_map(k: &impl Kernel, found: Found) -> Result<Mapped, Why> {
//!     steps::map(k, steps::claim(k, found)?)
//! }
//! ```

use crate::disk::{self, Hidden};
use crate::exit::{Kernel, Why, stop_if};
use crate::tripwire::effects;
use crate::{at, clock, fence, hook, modules, mounts, posture, switch};
use nails_fence::cmdline;
use nails_fence::conf::{self, Conf};
use nails_fence::dm::Secret;
use nails_fence::sysfs::DevNum;
use rustix::mount::MountFlags;

/// nails-init is the PID 1 of a RAM disk with nothing at `/sysroot`.
#[derive(Debug, PartialEq, Eq)]
pub struct Booted(());

impl Booted {
    /// The guard's token, which only the guard makes.
    pub(crate) fn new() -> Self {
        Self(())
    }
}

/// The special filesystems are mounted and the command line is the
/// constant and output words (invariant 5), with its storage form and
/// whether it locks the kernel down. The kernel translates every function
/// there is.
pub struct Checked((&'static str, bool));

/// The configuration is read, and gone from the RAM disk, and the storage
/// form fits its modules (invariant 9).
pub struct Configured(Conf);

/// The image is fresh by the hardware clock, whose driver is loaded.
pub struct Fresh(Conf);

/// The modules and the providers are loaded, and every denied name with a
/// provider is registered.
pub struct Loaded(Conf);

/// The hidden disk is found, and the kernel translates every function
/// there is now.
pub struct Found(Conf, Hidden);

/// `d0` holds the hidden range and every whole disk then present is read-only.
pub struct Claimed(Conf, Hidden, fence::Claim);

/// What the steps after the map need: no key.
struct Session {
    hidden: Hidden,
    claim: fence::Claim,
    root: DevNum,
    init: String,
    hook: String,
}

/// The crypt layers are mapped, `nails-root` on top, and the keys dropped.
pub struct Mapped(Session);

/// The device program is attached.
pub struct Fenced(Session);

/// The self-test passed.
pub struct Verified(Session);

/// The counters are kept.
pub struct Baselined(Session);

/// The hidden root is mounted and checked, and the posture written.
pub struct Rooted(Session);

/// How often [`guarded`] looks: 100 ms apart, so for two seconds.
const LOOKS: u32 = 20;

/// Mount the special filesystems, then check the command line, before
/// anything else is read, that the kernel is 6.3 or later, and that it
/// guards every device.
pub fn check(k: &impl Kernel, _: Booted) -> Result<Checked, Why> {
    mounts::specials(k)?;
    let line = std::fs::read_to_string(at(k, "/proc/cmdline")).map_err(|_| Why::Cmdline)?;
    let storage = cmdline::check(&line).map_err(|_| Why::Cmdline)?;
    let release = std::fs::read_to_string(at(k, "/proc/sys/kernel/osrelease"));
    stop_if(!matches!(release.as_deref().map(at_least_6_3), Ok(true)), Why::Kernel)?;
    guarded(k)?;
    Ok(Checked(storage))
}

/// Whether the IOMMU translates every PCI function below `sys` that can
/// master the bus, as the entry asks of the decoy's kernel
/// (`nails_enter::iommu`, held together by a test there): every class but a
/// bridge (`0x06`) and an IOMMU (`0x0806`), in a group of type `DMA` or
/// `DMA-FQ`. What does not read is an error, the group of a function that
/// is in none included. Without an IOMMU no function has one.
pub fn translated(sys: &std::path::Path) -> std::io::Result<bool> {
    for entry in std::fs::read_dir(sys.join("bus/pci/devices"))? {
        let function = entry?.path();
        let read = |name: &str| std::fs::read_to_string(function.join(name));
        let class = read("class")?;
        let judged = !(class.starts_with("0x06") || class.starts_with("0x0806"));
        if judged && !matches!(read("iommu_group/type")?.trim(), "DMA" | "DMA-FQ") {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Stop unless a look finds every function translated. A function that is
/// just being added or removed (Thunderbolt, a hot-plug port, the VMD
/// driver's scan) can miss its group, its type or its class for a moment, so
/// one bad look decides nothing, and only [`LOOKS`] of them stop.
fn guarded(k: &impl Kernel) -> Result<(), Why> {
    for _ in 0..LOOKS {
        if matches!(translated(&at(k, "/sys")), Ok(true)) {
            return Ok(());
        }
        k.sleep(std::time::Duration::from_millis(100));
    }
    Err(Why::Iommu)
}

/// Whether the kernel release `release` (`6.12.3-arch1`) is 6.3 or later:
/// from 6.3 a device-mapper device counts a write when it completes, which
/// the tripwire's counter rule needs.
pub fn at_least_6_3(release: &str) -> bool {
    let mut parts = release.trim().split(['.', '-']);
    let mut number = || parts.next().and_then(|part| part.parse::<u32>().ok());
    match (number(), number()) {
        (Some(major), Some(minor)) => (major, minor) >= (6, 3),
        _ => false,
    }
}

/// Read the configuration and unlink it before it is parsed; its bytes are
/// zeroed when they are dropped. Then the command line's storage form must
/// be the one its modules need: the NVMe driver kept from loading exactly
/// when no module line loads it (invariant 9). And it must lock the kernel
/// down exactly when the init is not a Nix profile's
/// ([`cmdline::locks_down`]), and then the kernel must be in lockdown, or
/// a clone would run unlocked.
pub fn configure(k: &impl Kernel, Checked(line): Checked) -> Result<Configured, Why> {
    let path = at(k, "/nails.conf");
    let bytes = Secret::new(std::fs::read(&path).map_err(|_| Why::Conf)?);
    std::fs::remove_file(&path).map_err(|_| Why::Conf)?;
    let conf = conf::parse(bytes.expose()).map_err(|_| Why::Conf)?;
    stop_if(modules::storage(&conf) != line.0, Why::Storage)?;
    stop_if(cmdline::locks_down(&conf.init) != line.1 || line.1 && !locked(k), Why::Cmdline)?;
    Ok(Configured(conf))
}

/// Load the hardware clock's driver, read the clock and stop for a stale
/// image ([`clock::check`]): before any other module loads, a disk opens
/// or a key is used.
pub fn fresh(k: &impl Kernel, Configured(conf): Configured) -> Result<Fresh, Why> {
    clock::check(k, &conf).map(|()| Fresh(conf))
}

/// Whether the kernel runs in lockdown, by its own word: securityfs
/// mounted (for a clone only), `lockdown` among the started modules
/// (`lsm`), the lockdown file's active mode integrity or confidentiality.
/// A kernel without the module ignores the word.
fn locked(k: &impl Kernel) -> bool {
    let dir = at(k, "/sys/kernel/security");
    let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    if k.mount("securityfs", &dir, "securityfs", flags, "").is_err() {
        return false;
    }
    let read = |name: &str| std::fs::read_to_string(dir.join(name));
    // Up to 6.18 the lockdown file exists, and shows the mode, when the
    // module is built in but not started: the started list must name it.
    let started = read("lsm").map(|list| list.trim_end().split(',').any(|n| n == "lockdown"));
    let mode = read("lockdown");
    let on = matches!(mode, Ok(m) if m.contains("[integrity]") || m.contains("[confidentiality]"));
    matches!(started, Ok(true)) && on
}

/// Load the modules, then the providers.
pub fn load(k: &impl Kernel, Fresh(conf): Fresh) -> Result<Loaded, Why> {
    modules::load(k, &conf).map(|()| Loaded(conf))
}

/// Find the hidden disk, then look at the devices again: those the loaded
/// drivers brought, the disk's controller among them, are guarded too.
pub fn find(k: &impl Kernel, Loaded(conf): Loaded) -> Result<Found, Why> {
    let hidden = disk::find(k, &conf)?;
    guarded(k).map(|()| Found(conf, hidden))
}

/// Claim the hidden range.
pub fn claim(k: &impl Kernel, Found(conf, hidden): Found) -> Result<Claimed, Why> {
    fence::claim(k, &hidden).map(|claim| Claimed(conf, hidden, claim))
}

/// Map the crypt layers, then drop the configuration with its keys.
pub fn map(k: &impl Kernel, Claimed(conf, hidden, claim): Claimed) -> Result<Mapped, Why> {
    let root = fence::map(k, &conf.crypt, &hidden, claim.d0)?;
    let Conf { init, hook, .. } = conf;
    Ok(Mapped(Session { hidden, claim, root, init, hook }))
}

/// Attach the device program.
pub fn fence(k: &impl Kernel, Mapped(session): Mapped) -> Result<Fenced, Why> {
    fence::fence(k, session.root).map(|()| Fenced(session))
}

/// Test the fence by its effects.
pub fn verify(k: &impl Kernel, Fenced(session): Fenced) -> Result<Verified, Why> {
    fence::self_test(k, &session.hidden, &session.claim, session.root).map(|()| Verified(session))
}

/// Keep the counters of the hidden disk and of `d0`.
pub fn baseline(k: &impl Kernel, Verified(session): Verified) -> Result<Baselined, Why> {
    disk::baseline(k, session.hidden.disk, session.claim.d0).map(|()| Baselined(session))
}

/// Mount the hidden root, check its copies of nails-init (invariant 7) and that it
/// leaves the posture alone, turn every nvmem device read-only (`force_ro`
/// where the kernel has it, and the write bits of its sysfs files), then write
/// the posture and the decoy's clock convention.
pub fn root(k: &impl Kernel, Baselined(session): Baselined) -> Result<Rooted, Why> {
    switch::mount_root(k, session.root)?;
    let sysroot = at(k, switch::SYSROOT);
    hook::same_binary(k, &sysroot, &session.hook)?;
    posture::refuse_overrides(&sysroot)?;
    let nvmem = at(k, "/sys/bus/nvmem/devices");
    effects::force_nvmem_read_only(&nvmem).map_err(|_| Why::Posture)?;
    stop_if(!matches!(effects::nvmem_read_only(&nvmem), Ok(true)), Why::Posture)?;
    hook::keep_alarm(k)?;
    posture::mask_rules(&sysroot, &at(k, "/run"))?;
    posture::write(&at(k, "/run"))?;
    let clock = crate::zone::read(&at(k, "/"))?;
    crate::zone::apply(&sysroot, clock.as_ref()).map(|()| Rooted(session))
}

/// Switch into the hidden root: it returns only why it failed.
pub fn switch_root(k: &impl Kernel, Rooted(session): Rooted) -> Why {
    switch::switch(k, &session.init)
}

/// Every step from the guard's token, the command line first: it returns
/// only why it stopped.
pub fn run(k: &impl Kernel, booted: Booted) -> Why {
    let rooted = || {
        let configured = configure(k, check(k, booted)?)?;
        let found = find(k, load(k, fresh(k, configured)?)?)?;
        let fenced = fence(k, map(k, claim(k, found)?)?)?;
        root(k, baseline(k, verify(k, fenced)?)?)
    };
    rooted().map_or_else(|why| why, |rooted| switch_root(k, rooted))
}

#[cfg(test)]
#[path = "faults_tests.rs"]
mod faults;

#[cfg(test)]
#[path = "steps_tests.rs"]
mod tests;
