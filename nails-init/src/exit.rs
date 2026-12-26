// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one way out (invariant 2). Every error of nails-init as the PID 1 of the RAM
//! disk, and every panic, ends in [`power_off`]: one neutral console line,
//! which stands for [`HOLD`] at a few stops, then [`halt`]: `sync()` for at
//! most [`SYNC_WAIT`], `reboot(RB_POWER_OFF)`, and a halt if the power-off
//! failed. One that has not happened after [`limit::LIMIT`], because a driver
//! hangs for example, restarts the computer: that alone goes back to the
//! decoy without a power-off.
//!
//! The sync runs on a thread of its own that nobody joins. A sync stuck on a
//! dead mount would otherwise hold the power-off until that limit.
//!
//! [`Kernel`] is the seam through which nails-init acts on the kernel. The
//! binary implements it with the kernel itself; the tests implement it with
//! a fake that records each act, so a test sees every power action and every
//! block and device-mapper request instead of making it.

use nails_fence::limit::{self, Job, Limited};
use nails_fence::{program::Policy, rtc::RtcTime, sys::DmBuf, sysfs::DevNum};
use rustix::mount::MountFlags;
use std::path::{Path, PathBuf};
use std::{fmt, io, time::Duration};

/// How long a power-off waits for `sync()` before it powers off anyway.
pub const SYNC_WAIT: Duration = Duration::from_secs(1);

/// The same for the power-off hook. It is the ordinary end of a session, so
/// what is still unwritten counts more than nine seconds.
pub const HOOK_SYNC_WAIT: Duration = Duration::from_secs(10);

/// How long [`power_off`] leaves the line of a missing driver or disk on the
/// screen, so that its number can be read.
pub const HOLD: Duration = Duration::from_secs(10);

/// `Err(why)` when `bad`.
pub fn stop_if(bad: bool, why: Why) -> Result<(), Why> {
    if bad { Err(why) } else { Ok(()) }
}

/// Why nails-init stops. The console line names only its number, so it
/// tells an onlooker nothing about the hidden volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// A special filesystem did not mount.
    Mount,
    /// The command line is not the constant and output words, its lockdown
    /// word does not fit the init, or a clone's kernel is not in lockdown
    /// (invariant 5).
    Cmdline,
    /// `/nails.conf` is missing or malformed.
    Conf,
    /// This module or provider line, counted from 1, modules first, did not
    /// load.
    Module(usize),
    /// A denied name with a provider is not registered after the providers
    /// loaded.
    Names,
    /// No disk holds the hidden range within the wait, and none of its
    /// capacity differed.
    NoDisk,
    /// More than one disk holds it.
    TwoDisks,
    /// A device-mapper, md or loop device of non-zero size exists before
    /// `d0` (invariant 6).
    Stray,
    /// `d0` could not be made.
    Claim,
    /// A disk could not be made read-only.
    ReadOnly,
    /// A crypt layer could not be mapped.
    Map,
    /// The device program did not load or attach.
    Program,
    /// This row of the self-test failed.
    Probe(u8),
    /// The counters could not be recorded.
    Baseline,
    /// The hidden root did not mount.
    Root,
    /// The hidden root's `nails-init` or power-off hook differs from `/init`
    /// (invariant 7).
    Binary,
    /// The posture could not be written, or the hidden root overrides it.
    Posture,
    /// The switch into the hidden root failed.
    Switch,
    /// nails-init panicked.
    Panic,
    /// The command line's storage form does not fit the configuration's
    /// modules, or the NVMe driver, loaded, bound another controller than
    /// one (invariant 9), or a `nobind` function is not the entry's, did
    /// not take its writes, or has a driver after the load, or an NVIDIA
    /// function has a driver other than `pci-stub` after it.
    Storage,
    /// No disk holds the hidden range within the wait, and one of its
    /// capacity differed: another layout, or other first bytes.
    Mismatch,
    /// The hardware clock did not read: a module of its driver did not
    /// load, `/dev/rtc0` did not open or answer, or its time does not count.
    Clock,
    /// The image is stale by the hardware clock: older than
    /// [`crate::clock::BOUND`], or formed later than the clock reads now by
    /// more than [`crate::clock::SKEW`].
    Stale,
    /// The kernel is older than 6.3, where a device-mapper device counts a
    /// write at its submission and the tripwire's rule does not hold.
    Kernel,
    /// The decoy's clock convention and time zone could not be written into
    /// the hidden root.
    Zone,
    /// This kernel leaves a PCI function that can master the bus out of the
    /// IOMMU, or what tells it does not read.
    Iommu,
}

impl Why {
    /// The reason's number on the console.
    pub fn number(self) -> u8 {
        match self {
            Why::Mount => 1,
            Why::Cmdline => 2,
            Why::Conf => 3,
            Why::Module(_) => 4,
            Why::Names => 5,
            Why::NoDisk => 6,
            Why::TwoDisks => 7,
            Why::Stray => 8,
            Why::Claim => 9,
            Why::ReadOnly => 10,
            Why::Map => 11,
            Why::Program => 12,
            Why::Probe(_) => 13,
            Why::Baseline => 14,
            Why::Root => 15,
            Why::Binary => 16,
            Why::Posture => 17,
            Why::Switch => 18,
            Why::Panic => 19,
            Why::Storage => 20,
            Why::Mismatch => 21,
            Why::Clock => 22,
            Why::Stale => 23,
            Why::Kernel => 24,
            Why::Zone => 25,
            Why::Iommu => 26,
        }
    }
}

/// The number, and for a module line or a self-test row its own number
/// after a dot.
impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Why::Module(line) => write!(f, "{}.{line}", self.number()),
            Why::Probe(row) => write!(f, "{}.{row}", self.number()),
            _ => write!(f, "{}", self.number()),
        }
    }
}

/// Every act of nails-init on the kernel: the binary's implementation makes
/// it, a test's records it.
pub trait Kernel {
    /// Where the RAM disk's tree starts: `/`, or a test's directory.
    fn root(&self) -> &Path;
    /// Write `line` to the console. A console that fails takes the line
    /// with it: nothing else could carry it.
    fn say(&self, line: &str);
    /// The kernel's `sync()`, as a job [`halt`] runs on a thread of its own.
    fn sync(&self) -> Job;
    /// Start the limit of the power-off ([`limit::start`]), after which the
    /// computer restarts.
    fn limit(&self) -> Limited;
    /// `reboot(RB_POWER_OFF)`, then `reboot(RB_HALT_SYSTEM)` if that returned,
    /// with no sync, then wait for ever.
    fn halt(&self) -> !;
    /// `mount(2)` of `source`, a filesystem of type `fstype`, on `target`.
    fn mount(
        &self,
        source: &str,
        target: &Path,
        fstype: &str,
        flags: MountFlags,
        data: &str,
    ) -> io::Result<()>;
    /// Move the mount at `from`, with every mount below it, to `to`.
    fn move_mount(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// `finit_module(2)` of the module file at `path`, with the parameters
    /// `params` (`name=value` words).
    /// An error with an OS code is the kernel's answer; a file that does not
    /// open is an error of kind `NotFound` with none.
    fn load_module(&self, path: &Path, params: &str) -> io::Result<()>;
    /// Make the node `name` of the block (or character) device `dev` in
    /// `dir`: its path.
    fn node(&self, dir: &Path, name: &str, block: bool, dev: DevNum) -> io::Result<PathBuf>;
    /// Fill `buf` from the block device `node` at byte `offset`.
    fn read_at(&self, node: &Path, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    /// `BLKRRPART` on the whole disk `node`: sysfs then shows every
    /// partition its table holds.
    fn rescan(&self, node: &Path) -> io::Result<()>;
    /// Wait for `time`.
    fn sleep(&self, time: Duration);
    /// Send device-mapper command `nr` with the request in `buf`, which the
    /// reply replaces.
    fn dm(&self, nr: u8, buf: &mut DmBuf) -> io::Result<()>;
    /// `BLKROSET` 1 on the block device `node`.
    fn set_ro(&self, node: &Path) -> io::Result<()>;
    /// Open `node` read-only, without blocking, and close it again.
    fn open(&self, node: &Path) -> io::Result<()>;
    /// Load the device program of `policy` and attach it to the root of the
    /// cgroup2 hierarchy at `cgroup`.
    fn attach(&self, policy: &Policy, cgroup: &Path) -> io::Result<()>;
    /// `kexec_file_load(-1, -1, "", 0)`, a probe of whether a kexec may
    /// load.
    fn kexec(&self) -> io::Result<()>;
    /// `RTC_RD_TIME` on `/dev/rtc0`: the hardware clock's broken-down time.
    fn rtc(&self) -> io::Result<RtcTime>;
    /// The devices this process holds open: block or character, and number.
    fn device_fds(&self) -> io::Result<Vec<(bool, DevNum)>>;
    /// Make `new_root` the root and execute `init` there, in place of this
    /// process. It returns only when it failed.
    fn switch_root(&self, new_root: &Path, init: &str);
}

/// Clear a wake alarm the session set, sync for at most `sync_wait`, then
/// power off. When all of it takes longer than [`Kernel::limit`] gives, or
/// the power-off and the halt both failed, the computer restarts.
pub fn halt(k: &impl Kernel, sync_wait: Duration) -> ! {
    let _limited = k.limit();
    // An RTC wake alarm the session set would start the machine later.
    crate::hook::clear_alarm(k);
    limit::at_most(sync_wait, vec![k.sync()]);
    k.halt()
}

/// Stop for `why`: say its number, sync and power off.
///
/// The number of a stop that only the module load and the disk search give
/// stands for [`HOLD`] first. The image was fresh by the clock then, the step
/// that failed took the configuration with it, which wiped the keys, and
/// nothing is mapped or mounted. Every other stop powers off at once: before
/// those steps `/nails.conf` may still hold the keys or the image be stale,
/// after them the kernel holds the keys. The wait is the search's own bounded
/// sleep, and a panic in it powers off.
pub fn power_off(k: &impl Kernel, why: Why) -> ! {
    k.say(&format!("nails-init: stop {why}"));
    if matches!(why, Why::Module(_) | Why::Names | Why::NoDisk | Why::TwoDisks | Why::Mismatch) {
        k.sleep(HOLD);
    }
    halt(k, SYNC_WAIT)
}

/// Make a panic power off too, through `k`.
pub fn install_panic_hook<K: Kernel + Sync>(k: &'static K) {
    std::panic::set_hook(Box::new(move |_| power_off(k, Why::Panic)));
}

#[cfg(test)]
#[path = "exit_tests.rs"]
mod tests;
