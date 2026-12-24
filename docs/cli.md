# Command-Line Help for `nails`

This document contains the help content for the `nails` command-line program.

**Command Overview:**

* [`nails`↴](#nails)
* [`nails activate`↴](#nails-activate)
* [`nails check`↴](#nails-check)
* [`nails deactivate`↴](#nails-deactivate)
* [`nails emergency`↴](#nails-emergency)
* [`nails status`↴](#nails-status)
* [`nails init`↴](#nails-init)
* [`nails media`↴](#nails-media)
* [`nails unfence`↴](#nails-unfence)
* [`nails verify`↴](#nails-verify)
* [`nails config`↴](#nails-config)
* [`nails config path`↴](#nails-config-path)
* [`nails config show`↴](#nails-config-show)
* [`nails config validate`↴](#nails-config-validate)
* [`nails config set`↴](#nails-config-set)
* [`nails config unset`↴](#nails-config-unset)
* [`nails completions`↴](#nails-completions)

## `nails`

Run a hidden system on a decoy Linux system.

NAILS starts the hidden system that lives on an encrypted volume: `activate`
checks the decoy, shuts it down and starts the volume's own kernel with kexec.
The decoy's disks stay closed while the hidden system runs; what the decoy held
in memory stays there until it is overwritten or the power is off. A hidden
session never goes back to the decoy: it ends in a power-off.
The program lives on the volume, so you run it by its full path from the
mounted volume (e.g. `sudo /mnt/data/nails check`), never from a copy on the
decoy disk.

The workflow has four steps:
  1. Open and mount the volume (e.g. unlock the LUKS volume).
  2. `init` once, to install the hidden system onto the volume: a NixOS
     configuration (`init <flake>#<configuration>`) or a copy of this system
     (`init --clone`).
  3. `check`, then `activate` to enter the hidden system.
  4. `deactivate` to end the session and power off, or `emergency` to power
     off at once.

**Usage:** `nails [OPTIONS] <COMMAND>`

EXAMPLES:
  # Run by full path from the mounted volume, never from a decoy copy.
  # In the hidden session the volume is /, so the program is /nails.
  sudo /mnt/data/nails init --clone     Copy this system onto the volume (once)
  sudo /mnt/data/nails check            The readiness report, entering nothing
  sudo /mnt/data/nails activate         Enter the hidden system
  sudo /nails deactivate                End the hidden session and power off
  sudo /nails emergency                 Power off at once
  source <(/nails completions bash)     Load completions in the session

EXIT STATUS:
  0    success
  1    the operation failed or was refused
  2    command-line usage error
  3    verify, config: the configuration file could not be used
  4    config set, config unset: refused for where the file lies
  10   verify: found warnings
  11   verify: found critical artifacts
  130  verify, config: stopped by Ctrl+C

###### **Subcommands:**

* `activate` — Enter the hidden system: check the decoy, then start the volume's kernel
* `check` — The readiness report: activate's checks, entering nothing
* `deactivate` — End the hidden session and power off
* `emergency` — Power off at once: unsaved work is lost
* `status` — Show the last entry and whether a kernel is loaded
* `init` — Install the hidden system onto the volume
* `media` — In a hidden session: list the disks and whether each is open
* `unfence` — In a hidden session: open the removable disk of this identity
* `verify` — Check for known NAILS traces (evidence, not proof)
* `config` — Inspect and check the configuration file (nails.toml)
* `completions` — Print a shell completion script on stdout (for `source <(...)`)

###### **Options:**

* `-c`, `--config <PATH>` — Path to the configuration file (overrides binary-relative discovery)
* `-v`, `--verbose` — More diagnostics on stderr: -v for debug, -vv for trace
* `-q`, `--quiet` — Print only errors and the final result
* `--color <WHEN>` — When to use colour

  Default value: `auto`

  Possible values:
  - `auto`:
    Colour a stream only when it is a terminal, TERM is not `dumb` and NO_COLOR is unset or empty
  - `always`:
    Always colour, even when piped
  - `never`:
    Never colour

* `--ascii` — Use ASCII markers instead of Unicode symbols and box drawing
* `--json` — Print machine-readable JSON on stdout
* `--no-log-file` — Accepted for the window, which passes it; no command writes a log file



## `nails activate`

Enter the hidden system: check the decoy, then start the volume's kernel

**Usage:** `nails activate [OPTIONS]`

WHAT HAPPENS:
  activate runs again from a sealed copy of itself in RAM, checks the decoy
  and the volume, mutes the decoy kernel's crash stores, tries the volume's
  kernel and asks once. After `yes` the decoy shuts down and the volume's
  system starts: save your work first, what is not saved is lost. The hidden
  system's first process keeps the decoy's disks closed, and every ending
  powers off. docs/threat-model.md lists the residual channels.

EXAMPLES:
  sudo /mnt/data/nails activate              Enter the hidden system
  sudo /mnt/data/nails activate --kernel 6.18.2   Enter with this kernel release
  sudo /mnt/data/nails activate --cancel     Unload a kernel left loaded, power off at once

###### **Options:**

* `--kernel <RELEASE>` — Enter with this kernel release of the volume's system
* `--cancel` — Unload a kernel left loaded, which may hold the keys, and power off at once: asks first on a terminal, since unsaved work is lost



## `nails check`

The readiness report: activate's checks, entering nothing

**Usage:** `nails check`

EXAMPLES:
  sudo /mnt/data/nails check          Each check, its result and its fix



## `nails deactivate`

End the hidden session and power off

**Usage:** `nails deactivate`

EXAMPLES:
  sudo /nails deactivate              In the hidden session: end it, power off



## `nails emergency`

Power off at once: unsaved work is lost

**Usage:** `nails emergency`

EXAMPLES:
  sudo /nails emergency               Power off now, no questions



## `nails status`

Show the last entry and whether a kernel is loaded

**Usage:** `nails status`

EXAMPLES:
  sudo /mnt/data/nails status         On the decoy: how the last entry ended
  sudo /nails status                  In the hidden session: its network mode



## `nails init`

Install the hidden system onto the volume

**Usage:** `nails init [OPTIONS] [FLAKE#CONFIGURATION]`

EXAMPLES:
  sudo /mnt/data/nails init '/mnt/data/nixos#<name>'
                                                Install this NixOS configuration
  sudo /mnt/data/nails init --clone             Copy the running system
  sudo /mnt/data/nails init --clone --with /opt Copy it with /opt

Keep the NixOS configuration on the volume, never in the decoy's own
configuration folder: there it would show the hidden system.

###### **Arguments:**

* `<FLAKE#CONFIGURATION>` — The NixOS configuration to install, `<flake directory>#<configuration>`

###### **Options:**

* `--clone` — Copy the running system onto the volume instead
* `--with <DIRECTORY>` — A directory the copy adds: /opt, /usr/local or /var/lib/sss (repeat for more)



## `nails media`

In a hidden session: list the disks and whether each is open

**Usage:** `nails media`

EXAMPLES:
  sudo /nails media                   Each disk, its identity and whether it is open



## `nails unfence`

In a hidden session: open the removable disk of this identity

**Usage:** `nails unfence <IDENTITY>`

EXAMPLES:
  sudo /nails unfence 8:16:42         Open the disk media lists as 8:16:42

###### **Arguments:**

* `<IDENTITY>` — The disk's identity as `media` prints it, `<major>:<minor>:<diskseq>`



## `nails verify`

Check for known NAILS traces (evidence, not proof)

**Usage:** `nails verify [OPTIONS]`

EXAMPLES:
  nails verify                        Scan the live host for NAILS artifacts
  nails verify --deep                 Slower, more thorough scan
  nails verify --offline --root /mnt  Scan a mounted decoy image
  nails verify --offline --root /mnt --examiner --disk /dev/sdb
                                      Add the examiner's view of setup traces

###### **Options:**

* `--deep` — Perform deep scan (slower, more thorough)
* `--offline` — Scan a decoy image or partition, mounted so that nothing can write to it (see `--root`), instead of the live host. Requires `--root`; live checks (processes, mounts, block devices) are skipped and every path is read from under the image root
* `--root <MOUNT>` — Root of the mounted decoy image to scan in `--offline` mode: the decoy's root filesystem, with what its /etc/fstab mounts on the folders below it

   Mount them so that nothing can write to the disk: a plain `ro` mount can replay a journal onto it. A device that findmnt shows mounted already, as the decoy root is in a hidden session, is mounted again and that mount made read-only (`mount -o remount,bind,ro <mount>`), or mounted with `ro` where its filesystem is read-only already. Any other device is made read-only first (`blockdev --setro`), then mounted with `ro,noload` for ext4, `ro,rescue=nologreplay` and the `subvol=` of the system for btrfs, or `ro,norecovery` for XFS and f2fs. A path that does not exist, is not a folder or holds no etc folder is refused, since nothing would be scanned, and a place the decoy's fstab mounts or a login account's home that holds nothing under the root is listed as not checked, with how to mount it.
* `--examiner` — Also report setup traces an examiner looks for (encryption headers, containers, crypttab, LVM archives, tooling and history), grouped by what they suggest. Reports only; changes nothing. Needs `--offline`
* `--disk <DEVICE>` — The raw disk or disk image behind `--root`, read-only, for the partition-level examiner checks (LUKS headers, random-looking space)



## `nails config`

Inspect, check and change the configuration file (nails.toml)

**Usage:** `nails config <COMMAND>`

EXAMPLES:
  nails config path                         Print the resolved config file path
  nails config show                         Print the effective configuration
  nails config show --example               Print a commented example config
  nails config validate ./nails.toml        Strictly check a config file
  nails config set persona.mode fresh-home  Change a key, keeping the comments
  nails config unset nixos_flake            Remove a key, so its default applies

###### **Subcommands:**

* `path` — Print the resolved configuration file path and whether it exists
* `show` — Print the effective configuration and where each value comes from
* `validate` — Check a configuration file strictly (syntax, types, unknown keys)
* `set` — Set a key in the configuration file, keeping its comments and other keys
* `unset` — Remove keys from the configuration file, so their defaults apply



## `nails config path`

Print the resolved configuration file path and whether it exists

**Usage:** `nails config path`



## `nails config show`

Print the effective configuration and where each value comes from

**Usage:** `nails config show [OPTIONS]`

###### **Options:**

* `--example` — Print a commented example configuration instead (not with --json)
* `--nixos-flake <FLAKE_REF>` — Show the configuration with nixos_flake set to FLAKE_REF



## `nails config validate`

Check a configuration file strictly (syntax, types, unknown keys)

**Usage:** `nails config validate [PATH]`

###### **Arguments:**

* `<PATH>` — File to check (default: the resolved configuration file)



## `nails config set`

Set a key in the configuration file, keeping its comments and other keys

**Usage:** `nails config set <KEY> <VALUE>...`

WHAT IT CHANGES:
  The configuration beside the running nails on its hidden volume, or the
  file --config names there. Only the keys named change: the comments, the
  order and every other key stay as they were. The new file is checked as
  `config validate` checks one, and replaces the old one at once. Nothing is
  written when it is not valid, when the file lies on another volume, or when
  a link or another filesystem is on the way to it. A nails kept in a folder
  of its volume writes only once the file names that volume's mount point as
  hidden_volume_root, and no edit moves that key away. The entry (activate,
  check, deactivate, emergency, status, init) does not read this file: only
  `verify` and `config` do, so most keys, those of the soft-reboot engine,
  change nothing.

EXAMPLES:
  nails config set persona.mode fresh-home
  nails config set minimum_space_mb 2000
  nails config set persona.mask_inherited dropbox syncthing.service
  nails config unset persona.mode nixos_flake

###### **Arguments:**

* `<KEY>` — The key, as docs/configuration.md lists it (`persona.mode`)
* `<VALUE>` — The value; a list such as `persona.mask_inherited` takes one per entry



## `nails config unset`

Remove keys from the configuration file, so their defaults apply

**Usage:** `nails config unset <KEY>...`

WHAT IT CHANGES:
  The configuration beside the running nails on its hidden volume, or the
  file --config names there. Only the keys named change: the comments, the
  order and every other key stay as they were. The new file is checked as
  `config validate` checks one, and replaces the old one at once. Nothing is
  written when it is not valid, when the file lies on another volume, or when
  a link or another filesystem is on the way to it. A nails kept in a folder
  of its volume writes only once the file names that volume's mount point as
  hidden_volume_root, and no edit moves that key away. The entry (activate,
  check, deactivate, emergency, status, init) does not read this file: only
  `verify` and `config` do, so most keys, those of the soft-reboot engine,
  change nothing.

EXAMPLES:
  nails config set persona.mode fresh-home
  nails config set minimum_space_mb 2000
  nails config set persona.mask_inherited dropbox syncthing.service
  nails config unset persona.mode nixos_flake

###### **Arguments:**

* `<KEY>` — The keys, as docs/configuration.md lists them



## `nails completions`

Print a shell completion script on stdout (for `source <(...)`)

**Usage:** `nails completions <SHELL>`

EXAMPLES:
  source <(nails completions bash)    Load completions in the current shell
  nails completions zsh               Print the zsh completion script
  nails completions fish              Print the fish completion script

The script is written to stdout only; nothing is installed, so running this from
the hidden session leaves no completion file on the decoy.

###### **Arguments:**

* `<SHELL>` — Shell to generate a completion script for

  Possible values: `bash`, `elvish`, `fish`, `powershell`, `zsh`




<hr/>

<small><i>
    This document was generated automatically by
    <a href="https://crates.io/crates/clap-markdown"><code>clap-markdown</code></a>.
</i></small>
## Exit status

A code means the same for every command, and each command returns only its own.

| Command | Codes |
|---|---|
| `activate`, `check`, `deactivate`, `emergency`, `status`, `init`, `media`, `unfence` | 0, 1, 2 |
| `verify` | 0, 1, 2, 3, 10, 11, 130 |
| `config path`, `config show`, `config validate` | 0, 1, 2, 3, 130 |
| `config set`, `config unset` | 0, 1, 2, 3, 4, 130 |
| `completions` | 0, 1, 2 |
| `gui` | 0, 1, 2, 3, 4, 5, 8 |

| Code | Meaning |
|---|---|
| 0 | Success. For `check`: `activate` would go on. For `verify`: no trace found |
| 1 | The operation failed or was refused. A refusal of the first row's commands ends with its id in parentheses |
| 2 | Command-line usage error |
| 3 | The configuration file or the environment could not be used |
| 4 | Refused: for `config`, for where the file lies; for `gui`, because this computer keeps records |
| 5 | `gui` was not started as root |
| 8 | `gui` was not tested on this desktop |
| 10 | `verify` found warnings |
| 11 | `verify` found critical artifacts |
| 130 | Stopped by Ctrl+C |

A command that a signal kills has no code of its own: the shell shows 128 plus
the signal's number, so 130 for Ctrl+C.

## `nails gui` (preview)

**Usage:** `sudo <root>/nails gui`

Open the window, with the engine's root helper behind it. It is built with
the `gui` cargo feature, which the release enables, and the release archive
carries the window in `gui/` (see [docs/gui.md](gui.md#installing-the-window)).
It is hidden from `--help` and takes no arguments.

As root, the launcher refuses to run the window as root, decides whether the
window may open here, and starts the root helper (`nails helper --stdio`) and
the window (`<root>/gui/bin/session`, as the calling user) on one socket pair.
Its prompt comes back at once. In a hidden session the window always opens. On
the decoy it opens only where the decoy keeps no persistent record and the
desktop's trace test has passed; no desktop has passed yet. With `--json` it
reports the two process ids. [docs/gui.md](gui.md) describes the window.

## `nails-kexec` (preview)

**Usage:** `sudo <volume>/nails-kexec <verb>`

The kexec entry's program, an unreleased preview with no safety claim (see
[docs/kexec-preview.md](kexec-preview.md)). It is a program of its own, built
with `nix build .#nails-kexec`, and runs from the mounted volume as root. It
takes exactly one of these lines; any other line prints the usage and exits
with 2.

| Verb | Where | What it does |
|---|---|---|
| `activate [--kernel <release>]` | decoy | Check this computer, ask, then close the volume, shut down and start the volume's system. `--kernel` picks a kernel release on the volume. |
| `activate --cancel` | decoy | Unload a kernel an earlier entry left loaded, which may hold the volume's keys, and power off at once. With no kernel loaded it does nothing. |
| `check` | decoy | The readiness report: `activate`'s checks, without entering. Exits 0 only when `activate` would go on. |
| `status` | either | The last entry from the volume's entry journal and whether a kernel is loaded; first, the network mode of the running system where it has one. |
| `init <flake directory>#<configuration>` | decoy | Build and install a NixOS configuration's system onto the volume, once, before the first `activate`. |
| `init --clone [--with <directory>]...` | decoy | Copy this Debian, Ubuntu, Fedora or Arch system onto the volume, with a new password for the copy's accounts. `--with` adds `/opt`, `/usr/local` or `/var/lib/sss`. |
| `deactivate` | session | Power off through systemd's orderly shutdown. |
| `emergency` | session | Power off at once, with no shutdown. |
| `listen` | session | Run by a unit of the session: power off at once on Ctrl+Alt+Backspace pressed twice, or when a lid closes. |
| `media` | session | List the disks: `media <major>:<minor>:<diskseq> <entry\|fixed\|fenced\|unfenced> <bytes> <name>`. |
| `unfence <major>:<minor>:<diskseq>` | session | Open one USB disk or SD card that showed up since the session started to the session. |

Two more verbs are not for typing: `guard`, which `activate` starts to power
off if the shutdown that would boot the volume stops, and `refence`, which
systemd runs when a disk changes or goes, to keep open only what is still
there (or power off).

It prints for a terminal. A refusal is a line `<text> (<id>)` and exits with 1;
`docs/kexec-refusals.md` lists the identifiers. Installing
is in `docs/kexec-install.md`.
