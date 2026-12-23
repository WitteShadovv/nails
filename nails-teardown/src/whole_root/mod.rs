// SPDX-FileCopyrightText: 2025-2026 WitteShadovv
// SPDX-License-Identifier: GPL-3.0-or-later

//! The whole-root session: one overlay over the decoy root, entered with
//! `systemctl soft-reboot` through `/run/nextroot`. A session never goes back
//! to the decoy's kernel: it ends in a power-off ([`session_end`]).
//!
//! - [`plan`]: the session plan on the decoy's `/run`, carried across every
//!   soft-reboot;
//! - [`nextroot`]: the mount primitives and the pre-switch init check;
//! - [`transition`]: the last userspace step before the switch into the
//!   hidden root (the arm check, the `current-system` repoint, the masks), and
//!   the power-off where it cannot do its work;
//! - [`session_end`]: how every hidden session ends, in one place;
//! - [`run_scrub`]: the snapshot of the decoy's `/run`;
//! - [`network`]: the decoy's network state (links, addresses and hostname),
//!   recorded at entry, with
//!   [`network_policy`] (policy-routing rules, firewall tables and network
//!   settings) and [`network_run`] (the service manager's per-link runtime
//!   state), asked of the kernel through [`net_kernel`];
//! - [`fresh_pids`]: the decoy's process numbers, recorded at entry;
//! - [`utab`]: libmount's `utab` lines that still name a mount after a switch;
//! - [`ret`]: the hidden backend's close;
//! - [`carry`]: the decoy filesystems the hidden session holds;
//! - [`decoy_mounts`]: the decoy's mounts, recorded at entry;
//! - [`runtime_units`]: runtime units and masks in `/run`;
//! - [`skips`]: runtime drop-ins that make the hidden systemd skip a unit a
//!   boot target requires, where a mask would keep the target from being
//!   reached;
//! - [`switch_refusal`]: why the last switch was refused, kept on the hidden
//!   volume (a refused entry) or in the runtime directory (a refused way
//!   back) so `status` can say so;
//! - [`tail`]: the decoy's leftover processes, ended before the switch;
//! - [`unit_name`]: the names PID 1 gives units;
//! - [`fence`]: the decoy disk read-only in the kernel for the whole session,
//!   with [`fence_bpf`] (the device program), [`fence_kernel`] (the running
//!   kernel's side) and [`fence_stack`] (the stacked devices it refuses);
//! - [`disk_guard`]: unused disks read-only for the session (opt-in), with
//!   [`guard_policy`] (what the loaded SELinux policy lets the guard do);
//! - [`kill`]: killing all of userspace but PID 1 and the invocation;
//! - [`logind`]: the soft-reboot request of the entry and the way back, and
//!   what logind holds of it;
//! - [`emergency`]: the emergency hot path;
//! - [`program_label`]: the SELinux label of the RAM copies of the binary,
//!   which decides the domain PID 1 starts NAILS's own steps in, with
//!   [`selinux`] (what the running kernel's SELinux answers);
//! - [`tools`]: the bounded `systemctl` and `dmsetup` calls;
//! - [`unit_bus`]: a service's commands as PID 1 has them loaded, read over
//!   D-Bus.

pub mod carry;
pub mod crash;
pub mod decoy_mounts;
pub mod disk_guard;
pub mod emergency;
pub mod fence;
pub mod fence_bpf;
pub mod fence_kernel;
pub mod fence_stack;
pub mod fresh_pids;
pub mod guard_policy;
pub mod kernel_helpers;
pub mod kill;
pub mod logind;
pub mod net_kernel;
pub mod network;
pub mod network_policy;
pub mod network_run;
pub mod nextroot;
pub mod plan;
pub mod program_label;
pub mod ret;
pub mod run_scrub;
pub mod runtime_units;
pub mod selinux;
pub mod skips;
pub mod switch_refusal;
pub mod tail;
pub mod transition;
pub mod unit_bus;
pub mod utab;

// Moved to nails-sys with the other leaf modules; their old paths stay.
pub use nails_sys::{session_end, tools, unit_name};
