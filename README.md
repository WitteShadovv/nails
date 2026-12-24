<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img src="docs/assets/banner-light.svg" alt="NAILS: a hidden system beside a decoy Linux system" width="720">
</picture>

[![CI](https://github.com/WitteShadovv/nails/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nails/actions/workflows/ci.yml)
[![NixOS entry tests](https://github.com/WitteShadovv/nails/actions/workflows/e2e.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nails/actions/workflows/e2e.yml)
[![Distribution entry tests](https://github.com/WitteShadovv/nails/actions/workflows/distro-e2e.yml/badge.svg?branch=main)](https://github.com/WitteShadovv/nails/actions/workflows/distro-e2e.yml)
[![Release](https://img.shields.io/github/v/release/WitteShadovv/nails?include_prereleases&display_name=tag)](https://github.com/WitteShadovv/nails/releases)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/WitteShadovv/nails/badge)](https://scorecard.dev/viewer/?uri=github.com/WitteShadovv/nails)
<br>
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)
[![Status: alpha](https://img.shields.io/badge/status-alpha-yellow.svg)](#status)

</div>

**NAILS starts a second, hidden Linux system from an encrypted volume, out of
the Linux system you normally use, and keeps the hidden system's writes off
the file systems of the normal one.**

You use your normal installed system (the *decoy*). For work you want to keep
off its disk, you unlock a separate encrypted volume and start NAILS. The decoy
shuts down and the computer restarts straight into the system on the volume
(by *kexec*: one Linux kernel starts the next, without the firmware). When you
are done, the computer powers off, and the next power-on starts the decoy
again. A documented list of [traces that remain](docs/residue-catalog.md) is
part of the design: the decoy's own shutdown, the drive's hour counter and the
network's records are among them.

It is for experienced Linux users with one specific worry: someone takes the
computer, examines its disk later, and may force them to unlock the normal
system. It is not for anonymity. Read
[the limits](#what-it-does-not-protect-against) before you rely on it.

Website: [nails.run](https://nails.run)

> [!WARNING]
> NAILS is **alpha** security software, and no release has the design this
> page describes yet (see [Status](#status)). It has known
> [open findings](docs/threat-model.md#open-findings), and its automated tests
> run in virtual machines. Do not rely on it.

**Contents:** [How it works](#how-it-works-in-60-seconds) ·
[Threat model](#threat-model-in-short) · [Status](#status) ·
[Try it](#try-it) · [Documentation](#documentation) ·
[Development](#development)

## How it works in 60 seconds

1. **You prepare a volume** on another computer: an encrypted partition or
   drive that the decoy does not use. NAILS encrypts nothing itself. The volume
   and its deniability come from LUKS or VeraCrypt
   ([backends](docs/backends.md)).
2. **You put a system on it**, once. On NixOS `nails init` builds a
   configuration of yours into the volume. On Debian, Ubuntu, Fedora and Arch
   `nails init --clone` copies the running system. The hidden system has its
   own accounts and passwords.
3. **You run `nails check`** on the decoy. It says what would leave a trace or
   stop the entry, with a fix for each.
4. **You run `nails activate`.** It checks again, asks once, closes the volume,
   and the decoy shuts down into the volume's kernel. The first program of that
   kernel puts up a [write fence](docs/threat-model.md#the-write-fence): only
   the volume and a removable disk you open can be written, and none of the decoy's
   disks is mounted.
5. **You work in the hidden session.** Files, logs and shell history land on
   the volume.
6. **You run `nails deactivate`**, or `nails emergency`. The computer powers
   off.

Nothing that starts the hidden system is installed on the decoy: no boot entry,
no initrd change, no unit. The program lives on the volume. The
[architecture overview](docs/architecture.md) explains the design.

There is no demo recording of this version yet.

## Threat model in short

The adversary NAILS is built for gets **offline access to the disks** after the
fact, typically by taking a powered-off computer, and may make you unlock the
**decoy** once. NAILS assumes that the decoy's disk is encrypted, that its
credentials open nothing else, and that the decoy is *amnesic*: a journal in
RAM, no syslog or audit daemon, no swap on a disk
([decoy requirements](docs/decoy-requirements.md)). Then the decoy's disk is
meant to hold nothing of the session but the
[residual channels](docs/threat-model.md#residual-channels).

`activate` refuses a decoy whose journal, syslog or audit log is on a disk, and
there is no option to override it.

### What it does not protect against

- Anyone with access to the **running** computer, memory forensics, or
  cold-boot attacks. RAM keeps data for a while after the power-off.
- **Network and remote records.** The session uses the same line and network
  hardware as the decoy. Your provider and online services see what it does. An
  optional Tor mode for NixOS hides where you connect, not that you use Tor.
- **Traces of the setup on the decoy**: encryption tools, a volume's header,
  shell history. `nails verify --offline --examiner` lists those it knows on an
  image of the decoy.
- **The drive's own counters.** They show that the computer ran at hours the
  decoy has no records for.
- Being forced to disclose the **hidden** volume, continued coercion, or an
  examiner who images the disk more than once and compares.
- Firmware or hardware compromise, keyloggers, side channels, or a compromised
  root on the decoy.
- Proof that the hidden volume does not exist. A LUKS volume is visibly
  encrypted, and VeraCrypt's hidden volumes have conditions of their own.

The full model, with what each claim rests on, is
[docs/threat-model.md](docs/threat-model.md).

### Non-goals

NAILS keeps a small feature set. It does not provide, and will not: autologin,
a text-mode interface or remote control, more than one hidden session, a duress
password or wipe, phones or cloud servers, an in-app updater, autostart or
notifications on the decoy, a tray icon, an inactivity trigger, configuration
presets, or telemetry of any kind. Several of these are safety choices: each
would add a secret, or a way for a session to end, that a person under stress
could not reason about.

## Status

NAILS is alpha. Commands and files can still change between releases.

- **Released:** 0.2.0, an earlier design for NixOS that these docs do not
  describe.
- **Newest pre-release:** 0.3.0-rc.3. It enters a session in another way (a
  soft-reboot onto an overlay) that has since been removed.
- **Not released yet:** everything this page describes, the code on the
  development branch `next` that 0.4.0 is planned to ship. The
  [migration guide](docs/migration.md) says what changes for volumes made for
  an earlier release.

| Decoy | How the hidden system is made | Tested in virtual machines |
|---|---|---|
| NixOS | `init <flake>#<configuration>` | entry, power-off and write fence, on several kinds of disk |
| Debian 13 | `init --clone` | copy, entry, power-off |
| Ubuntu 24.04, 26.04 | `init --clone` | the same; Secure Boot on 26.04 |
| Fedora 44, 45 | `init --clone` | the same, SELinux enforcing |
| Arch | `init --clone` | the same |
| Image-based systems, others | not supported | |

All distribution tests but one, on Fedora KDE Plasma, use cloud images without a
desktop. There is no published
record of runs on real computers. The nightly tests search a decoy's disk with
forensic tools after a session on Debian 13 and Fedora 44 only
([what has not been validated](docs/threat-model.md#what-has-not-been-validated)).
The computer needs an IOMMU, graphics that can restart without a power cycle,
and more: [requirements](docs/using-nails.md#requirements).

## Try it

**In a virtual machine.** There is no ready image to play with. You can let the
test suite run a real session in a VM. You need an x86_64 Linux machine with
KVM and Nix, with flakes enabled:

```bash
git clone https://github.com/WitteShadovv/nails.git && cd nails
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-flow-f1
```

It ends without an error if every step behaved as the test expects.
[docs/try-it.md](docs/try-it.md) says what you see.

**On a real computer: only on one you can lose.** Until 0.4.0 is released you
have to build it yourself. [docs/kexec-install.md](docs/kexec-install.md) has
every step for each distribution. In short:

```bash
# with the volume unlocked and mounted at /mnt/data
sudo /mnt/data/nails init --clone    # once; on NixOS: init /mnt/data/nixos#<name>
sudo /mnt/data/nails check           # what to fix, with a fix for each
sudo /mnt/data/nails activate        # the decoy shuts down; log in again
# ... in the hidden session:
sudo /nails deactivate               # the computer powers off
```

## Documentation

The full index is [docs/README.md](docs/README.md). Start with:

- [Using NAILS](docs/using-nails.md): requirements, commands and exit codes
- [Installing](docs/kexec-install.md) on each distribution, and
  [every refusal with its fix](docs/kexec-refusals.md)
- [Operator guide](docs/operator-guide.md): setup, sessions, when things go
  wrong, advice
- [Threat model](docs/threat-model.md) and
  [residue catalog](docs/residue-catalog.md)
- [Decoy requirements](docs/decoy-requirements.md) and
  [storage backends](docs/backends.md)
- [Migration guide](docs/migration.md) from a release before 0.4.0
- [Verify a release](docs/verify-release.md)
- [Changelog](CHANGELOG.md) and [roadmap](ROADMAP.md)

## Development

NAILS is a Cargo workspace: the `nails` and `nails-init` programs, the forensic
oracle and their libraries. The window is in a workspace of its own under
`gui/`. [docs/architecture.md](docs/architecture.md) shows how they fit
together.

```bash
nix develop      # the pinned toolchain and every tool the checks use
just check       # formatting, lints, file sizes and the tests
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
security design.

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
