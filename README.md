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

**NAILS runs a hidden session on an ordinary Linux computer and sends that
session's file writes to a separate volume instead of the computer's own
disk.**

You use your normal installed system (the *decoy*). For work you want to keep
off its disk, you unlock a separate encrypted volume and start NAILS. NAILS
restarts every program into a *hidden session* (a systemd *soft-reboot*: the
kernel keeps running), whose file writes land on that volume instead of the
decoy's disk. When you are done, the computer powers off, and the next
power-on starts the plain decoy again. Not every write is redirected: the
switch into the session leaves the decoy's own shutdown writes on its disk,
stamped with that time, and a documented list of
[residual channels](docs/threat-model.md#residual-channels) remains.

It is for experienced Linux users with one specific worry: someone takes the
computer, examines its disk later, and may force them to unlock the normal
system. It is not for anonymity: it hides nothing of what you do on the
network. Read [the limits](#what-it-does-not-protect-against) before you rely
on it.

Website: [nails.run](https://nails.run)

> [!WARNING]
> NAILS is **alpha** security software, and no release has the design this
> page describes yet (see [Status](#status)). Test your exact machine, storage
> and procedure before you rely on it. It narrows what an examination of the
> decoy's disk can find. It does not make you invisible.

**Contents:** [What it looks like](#what-it-looks-like) ·
[How it works](#how-it-works-in-60-seconds) ·
[Threat model](#threat-model-in-short) · [Status](#status) ·
[Try it](#try-it) · [Documentation](#documentation) ·
[Development](#development)

## What it looks like

<p align="center">
  <img src="docs/media/demo.gif" alt="Five screenshots of one session in a test VM, four seconds each, with a caption on each: 1/5, on the decoy, nails check says Ready to activate; 2/5, nails activate typed; 3/5, after the soft-reboot, nails status says the hidden session is active; 4/5, nails deactivate typed; 5/5, after the next power-on the terminal of the plain decoy, with a box saying it was powered off and started again" width="800">
</p>

Five screenshots from the automated NixOS VM test `media-readme-demo`
([run 51411425942](https://github.com/WitteShadovv/nails/actions/runs/51411425942)),
cropped to the terminal, with a caption added to each and a box added to the
last. The test asserts each step: the hidden root after `activate`, the
power-off after `deactivate` and the plain decoy root after the next boot. Off
screen: the hidden volume is set up and `nails init` runs before the first
frame, and the test VM logs in by itself. The test types
`check --overlay-only`, `activate -y --overlay-only`, `status` and
`deactivate -y`: `-y` skips the question before the step, and
`--overlay-only` leaves out the hidden NixOS build to keep the test short.
The hidden session's desktop looks like the decoy's on purpose: it is the same
installed system, started again on top of the hidden volume.
[docs/media/README.md](docs/media/README.md) says how the media are made.

The window, `nails gui`, is in the source code but in no release. Here it is
in the same run's hidden session, started by the test:

<p align="center">
  <img src="docs/media/window.png" alt="The NAILS window's Hidden Session page: hidden session active for less than 1 min, the hidden volume /mnt/data, Emergency set to power off, the Verify, Rehearsal and Settings pages, and a Deactivate button" width="400">
</p>

Today the window opens only in a hidden session: it has decoy pages in the
code, but no desktop has passed the test of what the window would leave on
the decoy. [docs/gui.md](docs/gui.md) describes how the window opens, its
main page on the decoy and its kexec pages.

## How it works in 60 seconds

1. **You prepare a hidden volume** on another computer or from a live medium,
   never on the decoy: a partition or a drive the decoy does not use, behind
   LUKS or VeraCrypt where it shares a disk with the decoy. NAILS does not
   encrypt anything. The volume and its deniability come from the encryption
   tool you choose ([backends](docs/backends.md)).
2. **You run `nails check`** on the decoy. It runs the pre-flight checks and
   says what it finds that would stop the session or leave a trace, with a
   fix for each. The write fence's checks come only at `activate`.
3. **You run `nails activate`.** NAILS builds one OverlayFS overlay over the
   whole decoy root (a copy-on-write layer over the installed system), with
   its writable layer on the hidden volume, and enters it with
   `systemctl soft-reboot`. systemd stops every decoy program and starts a
   fresh userspace inside the overlay. You log in again. By default the hidden
   session uses the decoy's accounts and home
   ([persona modes](docs/configuration.md#persona-modes)).
4. **You work in the hidden session.** Files, logs, shell history and package
   builds land on the hidden volume. For the whole session the write fence
   keeps every disk the decoy had mounted read-only in the kernel, all but
   the hidden volume's own device
   ([the write fence](docs/threat-model.md#the-write-fence)).
5. **You run `nails deactivate`** (or `nails emergency`). The machine powers
   off. The kernel that ran the session ends with it. The next power-on boots
   the decoy afresh. (`nails emergency --reboot` is a warm reboot instead, and
   clears nothing from memory.)

With the soft-reboot entry, nothing that starts the hidden session is
installed on the decoy: no boot entry, no initrd change, no unit. The binary
lives on the hidden volume. You can check your own setup with `nails verify`
(known traces) and `nails rehearse` (plant a canary in a session, then search
the raw decoy disk for it).

The [architecture overview](docs/architecture.md) explains the design and its
costs.

## Threat model in short

The adversary NAILS is built for gets **offline access to the disks** after
the fact, typically by taking a powered-off computer, and may make you unlock
the **decoy** once. NAILS assumes the decoy's disk has full-disk encryption
whose credentials open the decoy and nothing else. After a clean session on a
correctly prepared decoy, the decoy's disk holds nothing of the hidden session
except the [residual channels](docs/threat-model.md#residual-channels), and no
hook that would start it.

The decoy must be *amnesic*: a journal in RAM, no syslog or audit daemon, no
disk swap. Activation refuses a decoy that keeps such records unless you
override it, and disk swap even then
([decoy requirements](docs/decoy-requirements.md)).

### What it does not protect against

- Anyone with access to the **running** machine, memory forensics, or
  cold-boot attacks. Every session ends in a power-off, but RAM keeps data for
  a while after it.
- **Network and remote records.** The hidden session shares the decoy's
  kernel, machine-id, IP address, MAC addresses, hostname and, by default, its
  user account and home. The decoy's enabled services start again in the
  hidden session, and with the shared home so do the account's autostart
  programs, sync clients among them. Your ISP, a VPN and online services see
  what it does. NAILS provides no anonymity and no Tor.
- **Traces of the setup on the decoy.** The unlocked decoy still shows its
  encryption tools, the header of the encrypted volume and what its shell
  history kept of the commands typed there. NAILS does not hide these;
  `nails verify --offline --examiner` lists them on an image of the decoy.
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

## Status

NAILS is alpha. Interfaces and workflows can still change between releases,
and its security claims are bounded by the
[threat model](docs/threat-model.md) and by the checks you run on your own
setup.

- **Released:** 0.2.0, marked *Latest*, an earlier design for NixOS that
  these docs do not describe ([its docs](https://github.com/WitteShadovv/nails/tree/v0.2.0)).
- **Newest pre-release:** 0.3.0-rc.3. It lacks much of what these docs
  describe: at `nails deactivate` it soft-reboots back into the decoy instead
  of powering off, and it has no write fence.
- **Not released yet:** everything this page describes, the code on the
  development branch `next` that 0.4.0 is planned to ship. The window and the
  kexec entry are previews in no release.

There are two ways into a hidden session:

- **The soft-reboot entry**, `nails activate`. This is the default, and the
  only entry the [threat model](docs/threat-model.md) covers.
- **The kexec entry**, `nails-kexec`, an unreleased **preview**. It boots a
  second kernel and a separate system from the hidden volume directly from the
  running one (kexec), without going through the firmware, instead of an
  overlay on the decoy. It makes no safety claim yet
  ([kexec preview](docs/kexec-preview.md)).

The table describes the unreleased code on `next`:

| Decoy | Soft-reboot entry (`nails`) | Kexec preview (`nails-kexec`) |
|---|---|---|
| NixOS | Supported. A selection of the NixOS VM tests runs on every pull request, the whole suite on every push to `main` or `next` and nightly. A forensic check that images the decoy disk before and after a session passes when dispatched on a branch (runs [51372860524](https://github.com/WitteShadovv/nails/actions/runs/51372860524) and [51330796320](https://github.com/WitteShadovv/nails/actions/runs/51330796320)); its nightly run is red ([#129](https://github.com/WitteShadovv/nails/issues/129)). | `init <flake>#<configuration>`, tested in the kexec VM cells. |
| Debian 13 | Supported. VM smoke and records tests on the stock cloud image. | `init --clone`, tested in a VM cell. |
| Ubuntu 24.04, 26.04 | Supported. VM smoke tests on the stock cloud images, records tests on 24.04. On 26.04 chrony and CUPS fail in the hidden session. | `init --clone`, tested in VM cells, Secure Boot included. |
| Fedora 44, 45 (Cloud edition) | Provisional. VM smoke and records tests on the Cloud images, SELinux enforcing. Other editions run with a warning. | `init --clone`, tested in VM cells. |
| Arch | Refused: no admitted backend yet. | `init --clone`, tested in VM cells. |
| Others | A later Debian, Ubuntu or Fedora release runs with a warning. ostree and image-based hosts, and hosts without systemd 254, are refused. | Image-based systems are refused. |

All of these tests run in virtual machines. The distribution tests use cloud
images without a desktop, and no test runs a hidden session on GNOME or KDE:
the graphical session tests use a small window manager. The forensic claims
rest on one configuration, a NixOS decoy with an ext4 root and a VeraCrypt
hidden volume; other backends and filesystems are unverified. Physical
hardware is not part of the evaluation yet: time to the login screen, graphics
and Wi-Fi after the switch, and TPM-sealed decoys are not covered
([evaluation scope](docs/threat-model.md#evaluation-scope)). The
[full requirements](docs/using-nails.md#requirements) list the kernel,
filesystems and tools the soft-reboot entry needs, and the setups it refuses.

## Try it

### In a VM, without touching your system

There is no ready VM image to play with yet. What you can do is let the test
suite run a real session in a VM: the test runs the real binary through
`init`, `check`, `activate`, `deactivate` and `emergency`. You need an x86_64
Linux machine with KVM and Nix, with flakes enabled:

```bash
git clone https://github.com/WitteShadovv/nails.git && cd nails
nix build -L .#e2e.session-lifecycle
```

It builds the test VM, runs the session and prints its log. It ends without
an error if every step behaved as the test expects.

### On a real machine: not yet

No release does what this page describes. The newest pre-release,
0.3.0-rc.3, goes back to the decoy at `deactivate` instead of powering off and
has no write fence; 0.2.0 is the earlier design. Until 0.4.0 is released, use
the VM above. Once it is, a session will look like this, with the binary on
the hidden volume ([docs/using-nails.md](docs/using-nails.md) has the whole
procedure):

```bash
# first make and mount the hidden volume, see docs/backends.md
sudo /mnt/data/nails init /mnt/data   # lay out the hidden volume once
sudo /mnt/data/nails check            # pre-flight checks, with a fix for each
sudo /mnt/data/nails activate         # soft-reboot: you are logged out, log in again
# ... in the hidden session:
sudo /mnt/data/nails verify --deep    # look for known traces
sudo /mnt/data/nails deactivate       # end the session: the machine powers off
```

Every key of `/mnt/data/config/nails.toml` has a default. For an empty home in
the hidden session instead of the decoy's, set this in that file, inside a
hidden session and never on the decoy:

```toml
persona.mode = "fresh-home"   # an empty home in the hidden session
```

**The kexec preview.** [docs/kexec-install.md](docs/kexec-install.md) sets it
up on a supported distribution, and [docs/kexec-refusals.md](docs/kexec-refusals.md)
says what to do about each refusal. It is a preview with no safety claim: use a test
machine.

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
- Unreleased: [the window](docs/gui.md), [kexec install](docs/kexec-install.md),
  [its refusals](docs/kexec-refusals.md) and [kexec preview](docs/kexec-preview.md)
- [Changelog](CHANGELOG.md) and [roadmap](ROADMAP.md)

## Development

NAILS is a Cargo workspace of 14 crates: the `nails` binary, the kexec
preview's programs, the forensic oracle and their libraries. The window is in
a workspace of its own under `gui/`.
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

Despite the name, [NAILS OS](https://github.com/WitteShadovv/nails-os) is a
separate project: an installable NixOS distribution with its own live ISO and
security design. Its root is a tmpfs, and NAILS needs a decoy root on a block
device, so this tool does not run on it.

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
