# Using NAILS

This page lists what `nails` 0.4.0 needs, its commands, its exit codes and its
output. The [install guide](kexec-install.md) has the setup steps and the
[operator guide](operator-guide.md) has the daily routine. The limits are in the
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
| A decoy that keeps no logs | The journal is in RAM. There is no syslog or audit daemon, no swap on a disk, no armed kdump and more: [decoy-requirements.md](decoy-requirements.md). |
| Suitable hardware | The IOMMU is on. The graphics start again without a power cycle. No hardware watchdog runs, and the firmware keeps no event log in flash. |
| A volume of its own | dm-crypt (LUKS, VeraCrypt or plain) over a partition or a whole disk, with ext4 in it: [backends.md](backends.md). |
| Root | You run every command of the entry with `sudo`. |

These are not supported:

- image-based systems (Fedora Silverblue and Kinoite, CoreOS, bootc images)
- systems without systemd
- a volume in a container file
- a disk behind Thunderbolt or USB4
- computers whose only display hangs on an NVIDIA GPU or on an AMD Raven, Raven2,
  Dali or Picasso APU

AMD graphics have not been tried on a real computer. With them the decoy and the volume each
need a kernel older than Linux 7.4 ([why](kexec-preview.md#how-the-entry-ends)).

Other distributions and releases are
not supported, and NAILS does not always say so.

`nails check` tells you what is missing on your computer, and
[kexec-refusals.md](kexec-refusals.md) explains each answer.

## Installation

NAILS is two programs, `nails` and `nails-init`. You copy them onto the mounted
volume, and nothing goes onto the decoy. There is no package and no installer
([why](distribution.md)). [kexec-install.md](kexec-install.md) has every step.

Never download or build NAILS on the decoy. Use another computer, a hidden session
or a live system such as [Tails](install-from-tails.md).

## Quick start

[Installing NAILS](kexec-install.md) has every step. This is the short form. Prepare the
computer and the decoy first.

1. On another computer or a live system, get the [verified](verify-release.md) archive. Its
   [script](kexec-install.md#with-the-script) can make a LUKS2 volume with both programs on
   it. For a volume you made yourself, mount it at `/run/data` and unpack the programs onto it:

   ```bash
   release=nails-<version>-x86_64-unknown-linux-musl
   sudo tar -xzf $release.tar.gz -C /run/data --strip-components=1 $release/nails $release/nails-init
   ```

2. On the decoy, turn the shell's history off (`set +o history` in bash).
   [Open the volume](kexec-install.md#opening-the-volume-on-the-decoy), which mounts it at
   `/run/data`. Run `check` and fix what it refuses
   ([what is left before `init`](kexec-install.md#check-before-you-install)):

   ```bash
   sudo /run/data/nails check
   ```

3. Copy your system onto the volume once:

   ```bash
   sudo /run/data/nails init --clone
   ```

   On NixOS give `init` a flake kept on the volume instead. Write it on the other computer
   too ([the volume's system](kexec-install.md#the-volumes-system)):

   ```bash
   sudo /run/data/nails init /run/data/nixos#laptop
   ```

4. Run `check` again and fix what it refuses until nothing is left:

   ```bash
   sudo /run/data/nails check
   ```

5. Start the hidden session. The decoy shuts down:

   ```bash
   sudo /run/data/nails activate
   ```

6. End the session. The computer powers off:

   ```bash
   sudo /nails deactivate
   ```

For a LUKS volume `init --clone` asks whether you accept the visible header. On NixOS add
the line that `init` prints to the volume's
[settings file](kexec-install.md#the-settings-file), without an editor on the decoy.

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
| `activate` | It checks the decoy and the volume and asks once. Then it closes the volume, loads the kernel and shuts the decoy down. Ctrl+C stops it until the final load. After that every stop that NAILS sees is a power-off. A kernel that crashes or hangs leaves the computer on, so hold the power button. | The decoy shuts down, the screen changes, and the hidden system's login appears. |
| `deactivate` | The session shuts down in order. | The computer turns off. |
| `emergency` | The computer powers off at once. Unsaved work is lost. | The computer turns off within seconds. |

There is no way back to the decoy without a power-off.

## Safety notes

- `nails` does not make, unlock or hide the volume. The encryption tool does that,
  and whether you can deny the volume depends on it. The script for a LUKS2 volume only
  runs that tool for you.
- Run `nails` by its full path on the volume. Never put a copy, a link or a `PATH`
  entry on the decoy.
- Every session ends in a power-off. RAM keeps data for a while after it, so leave
  the computer off for a few minutes. A restart does not clear RAM. When a driver holds up the
  power-off the computer restarts instead, so turn it off then
  ([after how long](operator-guide.md#ending-the-session)).
- Do not suspend during a session. The keys and your work stay in RAM.
- A sync client or an account you use on both sides can bring hidden files back to
  the decoy.
- `nails verify` knows only the traces it was written for. A clean result does not
  prove that there are none.

## Commands

| Command | Where | Purpose |
|---|---|---|
| `init <flake directory>#<configuration>` | decoy | Build a NixOS configuration's system into the volume |
| `init --clone [--with <directory>]...` | decoy | Copy this Debian, Ubuntu, Fedora or Arch system onto the volume. `--with` adds `/opt`, `/usr/local` or `/var/lib/sss` |
| `check` | decoy | Say whether `activate` would go on, entering nothing |
| `activate [--kernel <release>]` | decoy | Enter the hidden system |
| `activate --cancel` | decoy | Unload a kernel an earlier entry left loaded and power off at once. It asks for a `yes` on a terminal. |
| `status` | either | The last entry, and whether a kernel is loaded |
| `deactivate` | session | End the session through an orderly power-off |
| `emergency` | either | Power off at once |
| `media` | session | List the disks and whether each is open to the session |
| `unfence <identity>` | session | Open a USB disk or SD card plugged in during the session ([how](operator-guide.md#removable-media)) |
| `verify` | anywhere | Look for known traces on the running system, or with `--offline` on a mounted image of the decoy |
| `config path\|show\|validate\|set\|unset` | either | Look at or change `nails.toml`, which only `verify` and `config` read ([configuration](configuration.md#nailstoml)) |
| `completions <SHELL>` | either | Print a shell completion script |
| `gui` | session | Open [the window](gui.md) |

In the session, `verify` without `--offline` looks at the volume's system. To
check the decoy, scan its disk
[from another system](operator-guide.md#checking-the-decoy-for-traces).

**On the decoy, `emergency` powers the decoy off** at once, with no question. `deactivate`
does nothing there and says so (`not-session`).

[cli.md](cli.md) lists every option, generated from the program's help. It is also the
`nails.1` man page.

### `nails -h`

<img src="assets/screenshots/help.svg" alt="Terminal output of nails -h: the command list and the global options" width="820">

## Exit codes and JSON output

`activate`, `check`, `deactivate`, `emergency`, `status`, `init`, `media` and
`unfence` exit with 0 on success, with 1 on any failure and with 2 for a line they do
not take. They print text for a terminal and have no `--json`. A
refusal has an identifier ([how it reads](kexec-refusals.md#how-a-refusal-reads)).

The other commands use these codes, each only its own:

| Code | Meaning |
|---|---|
| `0` | Success. For `verify`, no known trace found |
| `1` | The operation failed |
| `2` | Usage error |
| `3` | The configuration file could not be used |
| `4` | Refused. For `config set` and `config unset`, because of where the file lies. For `gui`, because this computer keeps records |
| `5` | `gui` was not started as root |
| `8` | `gui` does not open on this desktop yet |
| `10` | `verify` found warnings. The setup traces of `--examiner` count |
| `11` | `verify` found critical traces |
| `130` | Stopped by Ctrl+C |

With `--json` they print one line on stdout. It holds `schema_version`, the
`command`, `ok` and `data` or an `error`, or both. The schemas are in
[docs/schemas/](schemas/). An internal error exits with 1 and the error
`internal_error`. If it comes after the command printed its result, that line stays
as it is with its `ok`, and the exit code is still 1.

## Upgrading from an earlier release

0.4.0 replaces the way a session is entered. A volume made for an earlier
release needs the [migration guide](migration.md).
