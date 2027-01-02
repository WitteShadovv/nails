# NAILS

Your own Linux, a second time, for one session. You type three public lines, click "Power off" and your laptop starts the same system again on top of memory. Your disks are closed by then. Five secret words bring your hidden files from an ordinary storage company, and at the end they go back there. No hidden file and no program of ours is written to the disks of the laptop.

It is for journalists, activists and everybody else whose home or laptop can be searched.

**[Read the guide](second-start/README.md)** and in it "What you lose" first. [LOSSES.md](second-start/LOSSES.md) names every loss that we know, first those for everybody.

## What it is not yet

- It is a test version. Its keys and its long name are thrown away later, so use made-up files only.
- It runs on NixOS, Arch Linux, Fedora 44 and 45, Debian 13 and sid, Ubuntu 26.04 and 27.04, and Linux Mint 27. On a real computer it ran only with NixOS so far, on the others in an emulator.
- Both link services, which know the way to your files, still run at one company.
- So far it ran only in tests, and a script typed. [maker/README.md](second-start/maker/README.md) says what ran on a real computer.
- One person maintains it.

It does not help when somebody has already changed your Linux, for example with a program that reads along. [Tails](https://tails.net) starts a Linux of its own from a stick and is better there.

## The NAILS before this one

It starts a hidden system from an encrypted volume. Its code, its guide and its tests are on the branches [`main`](https://github.com/WitteShadovv/nails/tree/main) and [`next`](https://github.com/WitteShadovv/nails/tree/next). The two have no code in common.

## Look at it yourself

The program has about 2,400 lines without comments. Every file says in its first lines what it does.

| Where | What |
|---|---|
| [`first.sh`](second-start/first.sh) | what the three lines start. It never changes and only checks signatures |
| [`start.sh`](second-start/start.sh), [`power-off.sh`](second-start/power-off.sh) | get everything ready, close the disks and start your Linux again |
| [`empty.sh`](second-start/empty.sh) | the last step before the laptop is off. It empties the memory |
| [`second/`](second-start/second), [`window/`](second-start/window) | what runs in the hidden session: words, Wi-Fi, saving, the page with the mouse |
| [`links/`](second-start/links) | the link service |
| [`maker/`](second-start/maker) | the tools of the people who sign a version |
| [`tests/`](second-start/tests) | all tests, with whole sessions in an emulator |

With [Nix](https://nixos.org/download/) on any Linux, `nix-build second-start` makes the same files that are on the net, bit for bit. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest. Please tell us about security problems [in private](SECURITY.md).

## License

Copyright (C) 2025-2026 [WitteShadovv](https://witteshadovv.dev). NAILS is free software under the [GPL-3.0-or-later](LICENSE) and comes with no warranty. [NOTICE](NOTICE) names the work of others in it.

NAILS has been developed with AI-assisted tooling for drafting code, tests, and documentation. All security-relevant design decisions, code changes, and published documentation remain the responsibility of the maintainer and are intended to be reviewed and validated before release.
