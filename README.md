<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img src="docs/assets/banner-light.svg" alt="NAILS: a hidden session on a decoy Linux system, entered with a soft-reboot" width="720">
</picture>

[![CI](https://github.com/WitteShadovv/nails/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nails/actions/workflows/ci.yml)
[![NixOS VM tests](https://github.com/WitteShadovv/nails/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nails/actions/workflows/e2e.yml)
[![Distro VM tests](https://github.com/WitteShadovv/nails/actions/workflows/distro-e2e.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nails/actions/workflows/distro-e2e.yml)
[![Release](https://img.shields.io/github/v/release/WitteShadovv/nails?include_prereleases&display_name=tag)](https://github.com/WitteShadovv/nails/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/WitteShadovv/nails/badge)](https://scorecard.dev/viewer/?uri=github.com/WitteShadovv/nails)
<br>
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Status: alpha](https://img.shields.io/badge/status-alpha-yellow.svg)](#status)

</div>

**NAILS runs a hidden session on an ordinary Linux computer and keeps what
that session writes off the computer's own disk.**

You use your normal installed system (the *decoy*). For work that should
leave no trace on that disk, you unlock a separate encrypted volume and start NAILS. The computer restarts its
programs into a *hidden session* that writes only to that volume. When you are
done, the computer powers off, and the next power-on starts the plain decoy
again.

It is for technically experienced Linux users who worry about one thing: that
someone examines their computer's disk later, for example after taking the
laptop, and may make them unlock the decoy. Read [the limits](#what-it-does-not-protect-against)
before you rely on it.

Website: [nails.run](https://nails.run)

> [!WARNING]
> NAILS is **alpha** security software. Test your exact machine, storage and
> procedure before you rely on it. It narrows what an examination of the
> decoy's disk can find. It does not make you invisible.

**Contents:** [What it looks like](#what-it-looks-like) ·
[How it works](#how-it-works-in-60-seconds) · [Status](#status) ·
[Try it](#try-it) · [Threat model](#threat-model-in-short) ·
[Documentation](#documentation) · [Development](#development)

## What it looks like

<p align="center">
  <img src="docs/media/demo.gif" alt="Seven screenshots of one session in a test VM, three seconds each: the decoy's desktop with a terminal; nails check in that terminal, ending in Ready to activate; nails activate typed; the same desktop after the soft-reboot, where nails status reports the hidden session as active; the window of NAILS showing Hidden Session; nails deactivate typed; the decoy's desktop after the next power-on" width="800">
</p>

Recorded from the automated VM test `media-readme-demo`
([run 51411425942](https://github.com/WitteShadovv/nails/actions/runs/51411425942)):
QEMU's screenshots of a NixOS test VM as the test types the commands of
[Try it](#try-it) into its terminal, and asserts that each step happened. The
hidden session's desktop looks like the decoy's on purpose: it is the same
installed system, started again on top of the hidden volume. The entry runs
with `--overlay-only`, which leaves out the hidden NixOS build to keep the
test short. [docs/media/README.md](docs/media/README.md) says how it is made.

The window, `nails gui`, is in the tree but not in a release yet:

<p align="center">
  <img src="docs/media/window.png" alt="Three pages of the NAILS window: Ready to Activate, with the hidden volume, 19 checks passed and two warnings with their fixes; the question before activation, which names a package change to make in the session and says that every program closes; and the Hidden Session page with Verify, Rehearsal, Settings, an Emergency button and Deactivate" width="800">
</p>

These pages are drawn by the window's golden-image test
(`gui/nails-gui/tests/golden.rs`) from the real window code, fed with output
recorded from the real command line. They are not a live machine. The first
two are decoy pages: they are in the code, but today the window opens only in
a hidden session, because no desktop has passed the trace test the decoy
needs. See [docs/gui.md](docs/gui.md).

## How it works in 60 seconds

1. **You prepare a hidden volume** on storage of its own: a partition or a
   drive, behind LUKS or VeraCrypt where it shares a disk with the decoy.
   NAILS does not encrypt anything. The volume and its deniability come from
   the backend you choose ([backends](docs/backends.md)).
2. **You run `nails check`** on the decoy. It runs every pre-flight check and
   says what would stop the session or leave a trace, with a fix for each.
3. **You run `nails activate`.** NAILS builds one OverlayFS overlay over the
   whole decoy root, with its writable layer on the hidden volume, and enters
   it with `systemctl soft-reboot`. systemd stops every decoy program and
   starts a fresh userspace inside the overlay. You log in again.
4. **You work in the hidden session.** Files, logs, shell history and package
   builds land on the hidden volume. For the whole session the write fence
   keeps every disk the decoy had mounted read-only in the kernel
   ([the write fence](docs/threat-model.md#the-write-fence)).
5. **You run `nails deactivate`** (or `nails emergency`). The machine powers
   off. The kernel that ran the session ends with it. The next power-on boots
   the decoy afresh.

Nothing that starts the hidden session is installed on the decoy: no boot
entry, no initrd change, no unit. The binary lives on the hidden volume. You
can check your own setup with `nails verify` (known traces) and
`nails rehearse` (plant a canary in a session, then search the raw decoy disk
for it).

The [architecture overview](docs/architecture.md) explains the design and its
costs.

## Status

NAILS is alpha. The latest release is 0.2.0, an earlier design for NixOS that
these docs do not describe ([its docs](https://github.com/WitteShadovv/nails/tree/v0.2.0)).
The whole-root session above is the code on `next` that 0.4.0 is planned to
ship. Its newest pre-release, 0.3.0-rc.3, lacks much of what these docs
describe, such as the power-off at the end of every session. The window and the kexec entry
below are not in any release.

There are two ways into a hidden session:

- **The soft-reboot entry**, `nails activate`. This is the default, and the
  only entry the [threat model](docs/threat-model.md) covers.
- **The kexec entry**, `nails-kexec`, an unreleased **preview**. It boots a
  separate system from the hidden volume with kexec, instead of an overlay on
  the decoy. It makes no safety claim yet
  ([kexec preview](docs/kexec-preview.md)).

| Decoy | Soft-reboot entry (`nails`) | Kexec preview (`nails-kexec`) |
|---|---|---|
| NixOS | Supported. The NixOS VM test suite runs on pull requests and nightly; a nightly forensic check images the decoy disk before and after a session. | `init <flake>#<configuration>`, tested in the kexec VM cells. |
| Debian 13 | Supported. VM smoke and records tests on the stock cloud image. | `init --clone`, tested in a VM cell. |
| Ubuntu 24.04, 26.04 | Supported. VM smoke tests, and records tests on 24.04. On 26.04 chrony and CUPS fail in the hidden session. | `init --clone`, tested in VM cells, Secure Boot included. |
| Fedora 44, 45 (Cloud edition) | Provisional. VM smoke and records tests, SELinux enforcing. Other editions run with a warning. | `init --clone`, tested in VM cells. |
| Arch | Refused: no admitted backend yet. | `init --clone`, tested in VM cells. |
| Others | A later Debian, Ubuntu or Fedora release runs with a warning. ostree and image-based hosts, and hosts without systemd 254, are refused. | Image-based systems are refused. |

All of these tests run in virtual machines. Physical hardware is not part of
the evaluation yet: time to the login screen, graphics and Wi-Fi after the
switch, and TPM-sealed decoys are not covered
([evaluation scope](docs/threat-model.md#evaluation-scope)). The
[full requirements](docs/using-nails.md#requirements) list the kernel,
filesystems and tools each entry needs, and every setup that is refused.

## Try it

**Without risk, in a VM.** The VM tests run the real binary through a whole
session. With Nix and KVM:

```bash
git clone https://github.com/WitteShadovv/nails.git && cd nails
nix build -L .#e2e.session-lifecycle   # init, check, activate, deactivate, emergency
```

**On a real machine (the soft-reboot entry).** Follow
[docs/using-nails.md](docs/using-nails.md): download and verify a release
outside the decoy, put the binary on the mounted hidden volume, then:

```bash
sudo /mnt/data/nails init /mnt/data   # lay out the hidden volume once
sudo /mnt/data/nails check            # pre-flight checks, with a fix for each
sudo /mnt/data/nails activate         # soft-reboot into the hidden session
# ... in the hidden session:
sudo /mnt/data/nails verify --deep    # look for known traces
sudo /mnt/data/nails deactivate       # end the session: the machine powers off
```

Every key in `config/nails.toml` is optional. Change one inside a hidden
session, never on the decoy:

```toml
persona.mode = "fresh-home"   # an empty home in the hidden session
```

**The kexec preview.** [docs/kexec-install.md](docs/kexec-install.md) installs
it on each distribution, from an empty disk to the first session. It is a
preview: use a test machine.

**The window.** [docs/gui.md](docs/gui.md) describes each page and how to build
it.

## Threat model in short

The adversary NAILS is built for gets **offline access to the disks** after
the fact, typically by taking a powered-off computer, and may make you unlock
the **decoy** once. After a clean session on a correctly prepared decoy, the
decoy's disk holds nothing of the hidden session except a short list of
[residual channels](docs/threat-model.md#residual-channels), and no hook that
would start it.

The decoy must be *amnesic*: a journal in RAM, no syslog or audit daemon, no
disk swap. Activation refuses a decoy that keeps such records unless you
override it ([decoy requirements](docs/decoy-requirements.md)).

### What it does not protect against

- Anyone with access to the **running** machine, memory forensics, or
  cold-boot attacks. Every session ends in a power-off, but RAM keeps data for
  a while after it.
- **Network and remote records.** The hidden session shares the decoy's
  kernel, IP address, MAC addresses, hostname and, by default, its user
  account and home. Your ISP, a VPN and online services see what it does.
  NAILS provides no anonymity and no Tor.
- Compelled disclosure of the **hidden** volume, physical or repeated
  coercion, or an examiner who images the disk more than once and compares.
- Firmware or hardware compromise, keyloggers, side channels, or a
  compromised root on the decoy.
- Proof that the hidden volume does not exist. That depends on the backend:
  a LUKS volume is visibly encrypted, and VeraCrypt's hidden volumes have
  their own conditions.

The full adversary, assumptions, residual channels and evaluation scope are in
[docs/threat-model.md](docs/threat-model.md), the one place the threat model
is written down.

### Non-goals

NAILS keeps a small feature set. It does not provide, and will not:
autologin, a text-mode interface or remote control, more than one hidden
session, a duress password or wipe, phones or cloud servers, an in-app
updater, a settings editor, autostart or notifications on the decoy, a tray
icon, an inactivity trigger, configuration presets, or telemetry of any kind.
Several of these are safety choices: each would add a secret, or a way for a
session to end, that a person under stress could not reason about.

## Documentation

The full index is [docs/README.md](docs/README.md). Start with:

- [Using NAILS](docs/using-nails.md): requirements, installation, quick start,
  safety notes, commands
- [Operator guide](docs/operator-guide.md): the whole workflow by where each
  step runs, the recovery runbook and the honest limits
- [Threat model](docs/threat-model.md): adversary, assumptions, residual
  channels
- [Decoy requirements](docs/decoy-requirements.md) and
  [storage backends](docs/backends.md)
- [Configuration](docs/configuration.md) and [CLI](docs/cli.md) reference
- [Verify a release](docs/verify-release.md)
- Unreleased: [kexec install guide](docs/kexec-install.md),
  [kexec preview](docs/kexec-preview.md), [the window](docs/gui.md)
- [Changelog](CHANGELOG.md) and [roadmap](ROADMAP.md)

## Development

NAILS is a Cargo workspace of the `nails` binary and its library crates, with
the window in a workspace of its own under `gui/`.
[docs/architecture.md](docs/architecture.md) shows how they fit together.

```bash
nix develop      # the pinned toolchain and every tool the checks use
just check       # formatting, lints, file sizes and the tests
nix build .#e2e.session-lifecycle --no-link -L   # one NixOS VM test (needs KVM)
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, conventions and sign-off;
the [development guide](docs/development-guide.md),
[testing strategy](docs/testing-strategy.md), [CI](docs/ci.md) and
[releasing](RELEASING.md) have the rest.

Policies: [security](SECURITY.md) · [support](SUPPORT.md) ·
[code of conduct](CODE_OF_CONDUCT.md)

## Related projects

[NAILS OS](https://github.com/WitteShadovv/nails-os) is a separate installable
NixOS distribution with its own live ISO and security design. Its root is a
tmpfs, and NAILS needs a decoy root on a block device, so NAILS does not run
on NAILS OS.

## Acknowledgements

- [Tails](https://tails.net)
- [NixOS](https://nixos.org)
- [Tor Project](https://www.torproject.org)
- [nix-community/impermanence](https://github.com/nix-community/impermanence)

NAILS has been developed with AI-assisted tooling for drafting code, tests, and documentation. All security-relevant design decisions, code changes, and published documentation remain the responsibility of the maintainer and are intended to be reviewed and validated before release.

## License and disclaimer

Copyright (C) 2025-2026 WitteShadovv.

This project is licensed under the **GNU General Public License v3.0 or later**.
See [LICENSE](LICENSE).

The graphical interface in `gui/` is licensed under **GPL-3.0-only** instead: it
may use the GPL-3.0-or-later crates, but no crate outside `gui/` may depend on
it.

> [!CAUTION]
> This software is provided for educational and security research purposes. It
> comes with no warranty, and it should not be treated as a guarantee of
> deniability or forensic invisibility in any specific threat environment.

## Maintainer

Maintained by [WitteShadovv](https://witteshadovv.dev).
