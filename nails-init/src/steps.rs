// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The steps of nails-init as PID 1, each a function that consumes the
//! token of the step before and gives its own. Only these functions make a
//! token (the guard makes [`Booted`]), so no step can be skipped, repeated
//! or reordered:
//!
//! `Booted` → `Checked` → `Configured` → `Loaded` → `Found` → `Claimed` →
//! `Mapped` → `Fenced` → `Verified` → `Baselined` → `Rooted`.
//!
//! The crypt keys live in [`Configured`], [`Loaded`], [`Found`] and
//! [`Claimed`] only: [`map`] drops them, and every token after it holds no
//! key.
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
use crate::exit::{Kernel, Why};
use crate::{at, fence, modules, mounts};
use nails_fence::cmdline;
use nails_fence::conf::{self, Conf};
use nails_fence::dm::Secret;
use nails_fence::sysfs::DevNum;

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
/// constant and output words (invariant 5).
pub struct Checked(());

/// The configuration is read, and gone from the RAM disk.
pub struct Configured(Conf);

/// The modules and the providers are loaded, and every denied name with a
/// provider is registered.
pub struct Loaded(Conf);

/// The hidden disk is found.
pub struct Found(Conf, Hidden);

/// `d0` holds the hidden range and every whole disk is read-only.
pub struct Claimed(Conf, Hidden, DevNum);

/// What the steps after the map need: no key.
struct Session {
    hidden: Hidden,
    d0: DevNum,
    root: DevNum,
}

/// The crypt layers are mapped, `nails-root` on top, and the keys dropped.
pub struct Mapped(Session);

/// The device program is attached.
pub struct Fenced(Session);

/// The self-test passed.
pub struct Verified(Session);

/// The counters are kept.
pub struct Baselined(
    #[cfg_attr(not(test), expect(dead_code, reason = "the step that mounts the root reads it"))]
    Session,
);

/// Mount the special filesystems, then check the command line, before
/// anything else is read.
pub fn check(k: &impl Kernel, _: Booted) -> Result<Checked, Why> {
    mounts::specials(k)?;
    let line = std::fs::read_to_string(at(k, "/proc/cmdline")).map_err(|_| Why::Cmdline)?;
    cmdline::check(&line).map_err(|_| Why::Cmdline)?;
    Ok(Checked(()))
}

/// Read the configuration and unlink it before it is parsed; its bytes are
/// zeroed when they are dropped.
pub fn configure(k: &impl Kernel, _: Checked) -> Result<Configured, Why> {
    let path = at(k, "/nails.conf");
    let bytes = Secret::new(std::fs::read(&path).map_err(|_| Why::Conf)?);
    std::fs::remove_file(&path).map_err(|_| Why::Conf)?;
    Ok(Configured(conf::parse(bytes.expose()).map_err(|_| Why::Conf)?))
}

/// Load the modules, then the providers.
pub fn load(k: &impl Kernel, Configured(conf): Configured) -> Result<Loaded, Why> {
    modules::load(k, &conf)?;
    Ok(Loaded(conf))
}

/// Find the hidden disk.
pub fn find(k: &impl Kernel, Loaded(conf): Loaded) -> Result<Found, Why> {
    let hidden = disk::find(k, &conf)?;
    Ok(Found(conf, hidden))
}

/// Claim the hidden range.
pub fn claim(k: &impl Kernel, Found(conf, hidden): Found) -> Result<Claimed, Why> {
    let d0 = fence::claim(k, &hidden)?;
    Ok(Claimed(conf, hidden, d0))
}

/// Map the crypt layers, then drop the configuration with its keys.
pub fn map(k: &impl Kernel, Claimed(conf, hidden, d0): Claimed) -> Result<Mapped, Why> {
    let root = fence::map(k, &conf.crypt, &hidden, d0)?;
    drop(conf);
    Ok(Mapped(Session { hidden, d0, root }))
}

/// Attach the device program.
pub fn fence(k: &impl Kernel, Mapped(session): Mapped) -> Result<Fenced, Why> {
    fence::fence(k, session.root)?;
    Ok(Fenced(session))
}

/// Test the fence by its effects.
pub fn verify(k: &impl Kernel, Fenced(session): Fenced) -> Result<Verified, Why> {
    fence::self_test(k, &session.hidden, session.d0, session.root)?;
    Ok(Verified(session))
}

/// Keep the counters of the hidden disk and of `d0`.
pub fn baseline(k: &impl Kernel, Verified(session): Verified) -> Result<Baselined, Why> {
    disk::baseline(k, session.hidden.disk, session.d0)?;
    Ok(Baselined(session))
}

#[cfg(test)]
#[path = "steps_tests.rs"]
mod tests;
