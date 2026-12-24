# Roadmap

NAILS is in **alpha**. This roadmap is a Now / Next / Later view of where the project is going. It
is about direction, not dates. If you are new to NAILS, start with the [README](README.md): it says
what NAILS is, and the [Quick start](docs/using-nails.md#quick-start) walks through a first session.

> [!NOTE]
> Roadmap items describe current priorities, not release commitments. Ordering may change as the
> project and its threat-model validation evolve. Issue links point at open discussions; open a new
> issue if the scenario you care about is not tracked.

Each item says where it stands on the `next` branch, which collects the work for the coming 0.4.0
release. "Preview" means it makes no safety claim and the release build leaves it out. The
[threat model](docs/threat-model.md) describes the soft-reboot session only. The supported versions
are listed in [SECURITY.md](SECURITY.md#supported-versions).

## Where things stand

### The soft-reboot session (coming in 0.4.0)

This is the tool the 0.4.0 release is built from: `nails activate` soft-reboots the decoy into one
overlay over its whole root. What the session writes through the decoy's mounted filesystems lands
on the hidden volume. The few writes that go around them are listed under
[residual channels](docs/threat-model.md#residual-channels). The session never goes back to the
decoy: it ends in a power-off, or a full reboot with `emergency --reboot`.

| Host | Status |
|---|---|
| NixOS | Supported. The hidden NixOS configuration is built and entered in the same step. |
| Debian 13, Ubuntu 24.04 and 26.04 | Supported. The same session, with the hidden configuration kept on the hidden volume. On Ubuntu 26.04, chrony and CUPS fail in the hidden session. |
| Fedora 44 and 45, Cloud edition | Provisional, with SELinux enforcing. The Workstation and KDE Plasma Desktop editions run with a warning that NAILS has not been tested on them. Other editions also warn, and a permissive SELinux warns. |
| Later releases and some derivatives | Run with a warning that NAILS has not tested them. See the platform matrix in [Using NAILS](docs/using-nails.md#platform-matrix-and-refused-setups). |
| Arch and its derivatives | Refused until Arch's test gate has passed. |
| ostree and image-based hosts, non-systemd hosts | Refused. |

[Using NAILS](docs/using-nails.md#platform-matrix-and-refused-setups) has the full platform matrix.
The support table is `nails-platform/src/platform/family.rs`. The VM tests that run on each host
are listed in [docs/ci.md](docs/ci.md).

### The kexec entry (preview)

`nails-kexec` is a second way into a hidden session. It starts the hidden system with kexec, a jump
straight into a new kernel, instead of a soft-reboot. It is in no release and makes no safety
claim. See [docs/kexec-preview.md](docs/kexec-preview.md) for how it works and what it does not
cover, [docs/kexec-install.md](docs/kexec-install.md) for the install steps on each distribution,
and [docs/kexec-refusals.md](docs/kexec-refusals.md) for what it refuses and what to do.

| Decoy | How the hidden system is made |
|---|---|
| NixOS | `nails-kexec init` builds a system from your flake configuration. |
| Debian 13, Ubuntu 24.04 and 26.04, Fedora 44 and 45, Arch | `nails-kexec init --clone` copies the running system onto the volume. |

Each row has cells in the [kexec harness](nix/kexec-tests/README.md), which runs in virtual
machines in CI. The harness's own README says it states no property of a release.

### The Tor mode (preview)

A network mode of the kexec entry, off unless you switch it on, for a NixOS system that
`nails-kexec init` builds. With a cloned system, `activate` refuses it. It puts the desktop user's
TCP traffic through a local tor, behind packet filter rules taken from Tails, and fails closed. It
hides where you connect, not that you use Tor: your provider and the local network see Tor use and
its times.
Ordinary name lookups do not work in it yet, and it has no bridges. The full list of limits is in
[The Tor mode](docs/kexec-preview.md#the-tor-mode).

### The window (not in a release)

A graphical window (`gui/nails-gui`) for check, activation, recovery, the end of a session,
verification and setup. It is not in the release download: the release build leaves it out, and a
check in CI runs the release binary to confirm that it refuses `nails gui`. On the normal (decoy)
system it will not open yet, because no desktop has passed the test that it leaves nothing on
disk, in the journal or on D-Bus. In a hidden session it opens. In a session the kexec entry
started it has four pages of its own (status, End Session, Emergency and Removable Media), and it
has no menu entry there yet. [docs/gui.md](docs/gui.md) describes its main page on the decoy and
its kexec pages.

## Now

Work in progress for the coming release.

- **Safer activation, deactivation and recovery.** Reduce partial-failure cases during activation
  and at the end of a session, tighten handling of a lost hidden volume, and improve recovery when
  an operation is interrupted or the operator falls back to `nails emergency` / `nails recover`.
- **Stronger post-deactivation verification.** Widen `nails verify` coverage for common host-side
  artifacts and keep its output explicit about what was and was not checked, without implying
  broader guarantees than the threat model supports.
- **The kexec entry.** Keep testing the preview on every distribution it clones, and on real
  hardware, before any release carries it. Its tests in this repository run in virtual machines;
  no result from real hardware is published here yet.
- **Tighter public documentation.** The [FAQ](docs/faq.md), the page on
  [trying NAILS in a virtual machine](docs/try-it.md) and the guides to the kexec entry and the
  window are on `next`. Keep them and the top-level docs aligned with the shipped surface and
  supported workflow, remove stale guidance, and make the limits of the tool clear to an external
  reader.

## Next

Planned once the current line is stable.

- **Fedora desktops and hardware.** The Workstation and KDE Plasma Desktop editions warn until a
  run of NAILS on each has passed. Fedora's support stays provisional until a run on
  real hardware has passed.
- **Arch for the soft-reboot session.** Arch's test gate (`nix/distro-tests/arch-gate.nix`)
  exists and runs in the staged suite of `distro-e2e.yml` when a maintainer starts it by hand. No
  nightly or pull request runs it yet. Arch is allowed once it has passed that gate. Allowing it is
  a change to its row in the support table plus its gate run. The backend is already generic
  (`nails-platform/src/platform/family.rs`).
- **The window on the decoy.** The window opens on a decoy desktop only once that desktop has
  passed the test that it leaves no trace.
- **Name lookups in the Tor mode.** Make lookups through the C library work. The mode's other
  limits are listed under [What it does not do](docs/kexec-preview.md#what-it-does-not-do), and
  this roadmap does not promise to lift them.
- **aarch64 support.** The flake builds for x86-64 Linux only today. The goal is to build, test and
  release the binary for 64-bit ARM too, and exercise it in the VM tests.

## Later / Research

Longer-horizon work and open questions, not yet scheduled.

- **Memory forensics.** Study and harden against RAM-resident traces of a hidden session. The
  open items (RAM after the power-off, crash-dump channels, swap enabled mid-session) are tracked
  in [#5](https://github.com/WitteShadovv/nails/issues/5).
- **Cross-backend evaluation.** Extend the disk-image leak checks and the VM smoke tests so every
  supported distribution is exercised end to end. The open disk-image work (the full checks on
  Debian and Ubuntu, a decoy imaged after a power cut mid-session) is tracked in
  [#6](https://github.com/WitteShadovv/nails/issues/6).
- **OpenRC / ostree support.** Explore whether non-systemd init systems and image-based
  (ostree/rpm-ostree) hosts can be supported safely rather than refused.
- **Usability study.** Evaluate the operator workflow with real users to find where setup, recovery
  and verification are error-prone.

## How to read this roadmap

In general, NAILS prioritizes, in order:

1. Safety, security and correctness
2. Reliability of core system workflows
3. Clear operator experience and recovery paths
4. Maintainability and testability
5. Documentation that matches shipped behavior

## Feedback

If there is a capability, hardening effort or workflow improvement you would like prioritized, open
an issue with the operating scenario and the risk you are trying to address. Issues are public, so
describe the scenario in general terms rather than your actual setup.
