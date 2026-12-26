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

</div>

NAILS starts a hidden Linux system from an encrypted volume on the computer you
already use.

You keep your normal Linux system, called the *decoy*. When you run
`nails activate`, the decoy shuts down and the computer restarts straight into
the system on the volume. Your files, logs and shell history stay on the volume.
When you are done the computer powers off, and the next start is the decoy again.

With the volume unlocked and mounted at `/run/data`:

```bash
sudo /run/data/nails check
sudo /run/data/nails init --clone
sudo /run/data/nails check
sudo /run/data/nails activate
```

`check` says what to fix first and how. `init --clone` copies your system onto the
volume. You do that once, and [NixOS](docs/kexec-install.md#nixos) does it
differently. The second `check` also looks at the copy. `activate` starts the hidden
system. To leave it, run `sudo /nails deactivate` and the computer powers off.

NAILS is for experienced Linux users who worry that someone takes their computer
and examines its disk later. That person may also force them to unlock the normal
system.

The website is [nails.run](https://nails.run).

## How it works

1. You make an encrypted volume on another computer, with LUKS or VeraCrypt.
   NAILS encrypts nothing itself. The release archive has a
   [script](docs/kexec-install.md#with-the-script) that makes a LUKS volume with `cryptsetup`.
2. You put NAILS on the volume and run `nails init` once. On NixOS it builds a
   configuration of yours into the volume. On the other distributions it copies
   the running system.
3. `nails activate` shuts the decoy down and starts the volume's kernel with kexec,
   without going through the firmware.
4. The new kernel first puts up a [write fence](docs/threat-model.md#the-write-fence).
   Programs in the hidden system can write only to the volume and to a USB disk or
   SD card you open yourself. None of the decoy's disks is mounted.

Nothing that starts the hidden system is installed on the decoy. There is no boot
entry and no service. The [architecture page](docs/architecture.md) explains the
design.

## Install

Make a backup of your computer first. Then follow the
[install guide](docs/kexec-install.md), which has every step for each
distribution. Read it on another device, because the decoy's browser remembers it.
Practise the whole routine before you need it.

To see a session without touching your own system, run one of the
[VM tests](docs/try-it.md). You need Linux with KVM and Nix:

```bash
git clone https://github.com/WitteShadovv/nails.git && cd nails
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-flow-f1
```

## Status

| Decoy | How the hidden system is made |
|---|---|
| NixOS | from your own configuration |
| Debian 13 | copy of the decoy |
| Ubuntu 24.04 and 26.04 | copy of the decoy |
| Fedora 44 and 45 | copy of the decoy |
| Arch | copy of the decoy |

Image-based systems such as Silverblue are not supported. The computer has to be
x86-64 with a working IOMMU, and there are a few more
[requirements](docs/using-nails.md#requirements).

Every distribution in the table is tested with real sessions in virtual machines.
Forensic tools also search the decoy's disk after a session every night, on
Debian 13 and Fedora 44. NAILS was also tested on real computers.
The threat model lists the [open findings](docs/threat-model.md#open-findings) and
[where the evidence ends](docs/threat-model.md#where-the-evidence-ends).

This page describes 0.4.0, which is not released yet. Its code is on the branch
`next`. Older releases work in a different way, and the
[migration guide](docs/migration.md) covers the move.

## What it does not protect against

NAILS protects against someone who examines the disks of a powered-off computer.
It can't help with:

- someone who has access to the running computer or reads its RAM. RAM keeps data
  for a while after the power goes off, so leave the computer off for a few minutes.
- your network. Your provider and the sites you visit see the session's traffic.
  An optional Tor mode for NixOS hides where you connect but not that you use Tor.
- being forced to give up the hidden volume's passphrase, or pressure that goes on
  after you unlocked the decoy
- an examiner who copies the disk more than once and compares the copies
- tampered firmware or hardware, keyloggers or a compromised root on the decoy

Some traces always remain. The drive counts its hours, the decoy's shutdown shows
and the setup leaves things like encryption tools behind. The
[residue catalog](docs/residue-catalog.md) lists the ones we know. A LUKS volume is also
visibly encrypted, and VeraCrypt's hidden volumes have
[conditions of their own](docs/backends.md).

The decoy's own disk should be encrypted, and its passwords must not open anything
on the volume. The decoy also has to be set up so that it keeps no logs on disk.
`activate` refuses a decoy whose journal, syslog or audit log is on a disk, and you
can't override that. See the [decoy requirements](docs/decoy-requirements.md) and
the full [threat model](docs/threat-model.md).

## Documentation

- [Using NAILS](docs/using-nails.md): commands and exit codes
- [The window](docs/gui.md): NAILS without typing every command, and where it opens
- [Operator guide](docs/operator-guide.md): the daily routine and what to do when
  something goes wrong
- [Every refusal](docs/kexec-refusals.md) and how to fix it
- [FAQ](docs/faq.md)
- [Verify a release](docs/verify-release.md)
- [All documents](docs/README.md)

## Non-goals

NAILS stays small. These will not be added:

- autologin, a duress password or a wipe
- more than one hidden system
- a text-mode interface or remote control
- phones and cloud servers
- an updater, autostart, notifications or a tray icon on the decoy
- an inactivity trigger or configuration presets
- telemetry of any kind

## Contributing

Run `nix develop` for the tools and `just check` for the tests.
[CONTRIBUTING.md](CONTRIBUTING.md) has the rest. Please report security problems
[privately](SECURITY.md), and see [SUPPORT.md](SUPPORT.md) for everything else.

[NAILS OS](https://github.com/WitteShadovv/nails-os) is a separate project. It is
an installable NixOS distribution with its own live ISO.

## Acknowledgements

- [Tails](https://tails.net)
- [NixOS](https://nixos.org)
- [Tor Project](https://www.torproject.org)
- [nix-community/impermanence](https://github.com/nix-community/impermanence)

NAILS has been developed with AI-assisted tooling for drafting code, tests, and documentation. All security-relevant design decisions, code changes, and published documentation remain the responsibility of the maintainer and are intended to be reviewed and validated before release.

## License

Copyright (C) 2025-2026 [WitteShadovv](https://witteshadovv.dev).

NAILS is licensed under the [GPL-3.0-or-later](LICENSE). The window in `gui/` is
GPL-3.0-only.

This software is provided for educational and security research purposes. It
comes with no warranty, and it should not be treated as a guarantee of
deniability or forensic invisibility in any specific threat environment.
