# Using NAILS

The reference for `nails` as it is on `next`: what it needs, its commands, its
exit codes and its output. 0.4.0, the release this describes, is not out yet.
The steps are in [kexec-install.md](kexec-install.md), the routine in the
[operator guide](operator-guide.md), and the limits in the
[threat model](threat-model.md).

**Contents:** [Requirements](#requirements) · [Installation](#installation) ·
[Quick start](#quick-start) · [What happens in a session](#the-session-lifecycle) ·
[Safety notes](#safety-notes) · [Commands](#commands) ·
[Exit codes and JSON](#exit-codes-and-json-output)

## Requirements

| Requirement | Notes |
|---|---|
| A supported decoy | NixOS, Debian 13, Ubuntu 24.04 or 26.04, Fedora 44 or 45, or Arch, on x86-64. |
| systemd 254 or newer | On the decoy. |
| An amnesic decoy | Journal in RAM, no syslog or audit daemon, no swap on a disk, no armed kdump, and more: [decoy-requirements.md](decoy-requirements.md). |
| Suitable hardware | An IOMMU that is on; graphics that start again without a power cycle; no running hardware watchdog; no firmware event log in flash. |
| A volume of its own | dm-crypt (LUKS, VeraCrypt or plain) over a partition or a whole disk, with ext4: [backends.md](backends.md). |
| Root | Every command of the entry runs with `sudo`. |

**Not supported:** image-based systems (Fedora Silverblue and Kinoite, CoreOS,
bootc images), systems without systemd, a volume in a container file, a disk
behind Thunderbolt or USB4, and computers whose only display hangs on an NVIDIA
GPU or on an AMD Raven, Raven2, Dali or Picasso APU. With AMD graphics the
decoy and the volume each need a kernel older than Linux 7.4
([why](kexec-preview.md#how-the-entry-ends)). NAILS has not been tested on other distributions or releases, and does not always say so.

`nails check` tells you what is missing on your computer.
[kexec-refusals.md](kexec-refusals.md) explains each answer.

## Installation

NAILS is two programs, `nails` and `nails-init`, which you copy onto the
mounted volume. There is no package and no installer, and nothing goes onto the
decoy ([why](distribution.md)). [kexec-install.md](kexec-install.md) has every
step.

Never download or build NAILS on the decoy. Use another computer, a live system
such as [Tails](install-from-tails.md), or a hidden session.

## Quick start

With the computer and the decoy prepared, and the volume unlocked and mounted
at `/mnt/data`. Type in a shell with history off (`set +o history` in bash).

```bash
# once, on another computer or a live system, with the volume mounted there:
release=nails-<version>-x86_64-unknown-linux-musl   # the verified archive
sudo tar -xzf $release.tar.gz -C /mnt/data --strip-components=1 $release/nails $release/nails-init

# the rest on the decoy

# once, to put a system on the volume:
sudo /mnt/data/nails init /mnt/data/nixos#laptop    # NixOS: a flake kept on the volume
sudo /mnt/data/nails init --clone                   # the others: copy this system

sudo /mnt/data/nails check                          # fix what it refuses, repeat
sudo /mnt/data/nails activate                       # the decoy shuts down

# in the hidden session:
sudo /nails deactivate                              # the computer powers off
```

A LUKS volume also needs one line in its
[settings file](configuration.md#the-volumes-settings-file).

## The session lifecycle

```mermaid
flowchart LR
    D["Decoy"]
    H["Hidden session<br/>the volume's own kernel and system"]
    O["Powered off"]
    D -->|"nails activate<br/>(shutdown and kexec)"| H
    H -->|"nails deactivate, emergency,<br/>or any other end"| O
    D -.->|"entry fails after<br/>the final kernel load"| O
    O -->|"power on"| D
```

| Step | What happens | What you see |
|---|---|---|
| `activate` | It checks the decoy and the volume, asks once, closes the volume, loads the kernel and shuts the decoy down. Ctrl+C stops it until the final load; after that every stop that NAILS sees is a power-off. A kernel that crashes or hangs leaves the computer on: hold the power button. | The decoy shuts down, the screen changes, and the hidden system's login appears. |
| `deactivate` | The session shuts down in order. | The computer turns off. |
| `emergency` | The computer powers off at once. Unsaved work is lost. | The computer turns off within seconds. |

There is no way back to the decoy without a power-off.

## Safety notes

- **NAILS does not make, unlock or hide the volume.** That is the encryption
  tool's part, and so is its deniability.
- **Run it by its full path on the volume.** Never put a copy, link or `PATH`
  entry on the decoy.
- **Every session ends in a power-off.** RAM keeps data for a while after it:
  leave the computer off for a few minutes. A restart does not clear RAM.
- **Do not suspend during a session.** The keys and your work stay in RAM.
- **A sync client or account used on both sides** can bring hidden files back
  to the decoy.
- **A clean `nails verify` is evidence, not proof.**

## Commands

| Command | Where | Purpose |
|---|---|---|
| `init <flake directory>#<configuration>` | decoy | Build a NixOS configuration's system into the volume |
| `init --clone [--with <directory>]...` | decoy | Copy this Debian, Ubuntu, Fedora or Arch system onto the volume. `--with` adds `/opt`, `/usr/local` or `/var/lib/sss` |
| `check` | decoy | Say whether `activate` would go on, entering nothing |
| `activate [--kernel <release>]` | decoy | Enter the hidden system |
| `activate --cancel` | decoy | Unload a kernel an earlier entry left loaded, and power off at once; asks for a `yes` on a terminal |
| `status` | either | The last entry, and whether a kernel is loaded |
| `deactivate` | session | End the session through an orderly power-off |
| `emergency` | either | Power off at once |
| `media` | session | List the disks and whether each is open to the session |
| `unfence <identity>` | session | Open a USB disk or SD card plugged in during the session ([how](operator-guide.md#removable-media)) |
| `verify` | anywhere | Look for known traces on the running system, or with `--offline` on a mounted image of the decoy |
| `config path\|show\|validate\|set\|unset` | either | Look at or change `nails.toml`, which only `verify` and `config` read ([configuration](configuration.md#nailstoml)) |
| `completions <SHELL>` | either | Print a shell completion script |
| `gui` | session | Open [the window](gui.md) |

In the session, `verify` without `--offline` looks at the volume's system, not
at the decoy: to check the decoy, scan its disk
[from another system](operator-guide.md#checking-the-decoy-for-traces).

**On the decoy, `emergency` powers the decoy off** at once, with no question.

[cli.md](cli.md) lists every option, generated from the program's help. It is also the
`nails.1` man page.

### `nails -h`

<img src="assets/screenshots/help.svg" alt="Terminal output of nails -h: the command list and the global options" width="820">

## Exit codes and JSON output

`activate`, `check`, `deactivate`, `emergency`, `status`, `init`, `media` and
`unfence` exit with 0 on success, 1 on any failure, and 2 for a line they do not
take. They print text for a terminal and have no `--json`. A
refusal ends with its identifier in parentheses.

The other commands use these codes, each only its own:

| Code | Meaning |
|---|---|
| `0` | Success; for `verify`, no known trace found |
| `1` | The operation failed |
| `2` | Usage error |
| `3` | The configuration file could not be used |
| `4` | Refused: `config set` and `config unset`, for where the file lies; `gui`, because this computer keeps records |
| `5` | `gui` was not started as root |
| `8` | `gui` was not tested on this desktop |
| `10` | `verify` found warnings; the setup traces of `--examiner` count |
| `11` | `verify` found critical traces |
| `130` | Stopped by Ctrl+C |

With `--json` they print one line on stdout: an envelope with `schema_version`,
the `command`, `ok`, and `data` or an `error` (or both). The schemas are in
[docs/schemas/](schemas/). An internal error exits 1 with the error
`internal_error`. When it comes after the command printed its result, that line
stays as it is, `ok` included, and the exit code is still 1.

## Upgrading from an earlier release

0.4.0 replaces the way a session is entered. A volume made for an earlier
release needs the [migration guide](migration.md).
