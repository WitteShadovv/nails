# Command-Line Help for `nails`

This document contains the help content for the `nails` command-line program.

**Command Overview:**

* [`nails`↴](#nails)
* [`nails activate`↴](#nails-activate)
* [`nails deactivate`↴](#nails-deactivate)
* [`nails emergency`↴](#nails-emergency)
* [`nails recover`↴](#nails-recover)
* [`nails status`↴](#nails-status)
* [`nails verify`↴](#nails-verify)
* [`nails rehearse`↴](#nails-rehearse)
* [`nails rehearse plant`↴](#nails-rehearse-plant)
* [`nails rehearse scan`↴](#nails-rehearse-scan)
* [`nails rehearse status`↴](#nails-rehearse-status)
* [`nails rehearse reset`↴](#nails-rehearse-reset)
* [`nails check`↴](#nails-check)
* [`nails init`↴](#nails-init)
* [`nails config`↴](#nails-config)
* [`nails config path`↴](#nails-config-path)
* [`nails config show`↴](#nails-config-show)
* [`nails config validate`↴](#nails-config-validate)
* [`nails config set`↴](#nails-config-set)
* [`nails config unset`↴](#nails-config-unset)
* [`nails completions`↴](#nails-completions)

## `nails`

Run a hidden session on a decoy Linux system.

NAILS runs a hidden session on a decoy system: one OverlayFS over the whole
decoy root, with every change kept on the hidden volume, entered with
`systemctl soft-reboot` (systemd 254 or newer). A hidden session never goes
back to the decoy: it ends in a power-off. The binary and its
configuration live on the hidden volume, so you run it by its
full path from the mounted volume (e.g. `sudo /mnt/data/nails status`),
never from a copy on the decoy disk.

The workflow has four steps:
  1. Open and mount the hidden backend (e.g. unlock the LUKS/VeraCrypt volume).
  2. `init <root>` once, to lay out the hidden volume.
  3. `activate` to soft-reboot into the hidden session. You are logged out;
     the hidden session starts at its own login screen (a display manager set
     to log an account in automatically logs it in again, as at boot).
  4. `deactivate` to end the session and power off, or `emergency` to kill
     the hidden session at once and power off (or reboot). If an activation
     was interrupted, `recover` removes what it left behind.

**Usage:** `nails [OPTIONS] <COMMAND>`

EXAMPLES:
  # Run by full path from the mounted backend, never from a decoy copy.
  sudo /mnt/data/nails init /mnt/data   Lay out the hidden volume (once)
  sudo /mnt/data/nails activate         Soft-reboot into the hidden session
  sudo /mnt/data/nails status --json    Machine-readable state and uptime
  sudo /mnt/data/nails deactivate       End the hidden session and power off
  sudo /mnt/data/nails emergency        Kill the hidden session and power off now
  source <(/mnt/data/nails completions bash)   Load completions in the session

EXIT STATUS:
  0    success
  1    the operation failed
  2    command-line usage error
  3    the configuration file or environment was unusable
  4    a pre-flight check refused the operation
  5    the operation needs privileges it did not have
  6    the on-disk state could not be trusted
  7    a degraded or interrupted session, or an incomplete cleanup
  8    the host is not one NAILS can operate on
  9    completed, but with a warning the caller should act on
  10   verify found warnings
  11   verify found critical artifacts, or rehearse scan found its canary
  130  cancelled: a declined prompt, or a signal (SIGINT/SIGTERM)

###### **Subcommands:**

* `activate` — Soft-reboot into the hidden session (whole-root overlay on the hidden volume)
* `deactivate` — End the hidden session and power off
* `emergency` — Kill the hidden session at once and power off (or reboot)
* `recover` — Remove what an interrupted activation left in /run
* `status` — Show the session, security posture and hidden volume
* `verify` — Check for known NAILS traces (evidence, not proof)
* `rehearse` — Rehearse: plant a canary in a hidden session, then scan the raw decoy for it
* `check` — Check readiness to activate, leaving no file or mount behind but in rare cases
* `init` — Initialize NAILS directory structure on a hidden volume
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
* `--no-log-file` — Do not write the log file on the hidden volume (diagnostics still go to stderr)



## `nails activate`

Soft-reboot into the hidden session (whole-root overlay on the hidden volume)

**Usage:** `nails activate [OPTIONS]`

WHAT HAPPENS:
  Activation builds one overlay over the whole decoy root at /run/nextroot,
  with every change stored on the hidden volume, and soft-reboots into it
  (systemd 254 or newer). Every program is closed and you are logged out; the
  hidden session starts at its own login screen (a display manager set to log
  an account in automatically logs it in again, as at boot). Nothing the
  hidden session writes through the decoy's filesystems reaches the decoy
  disk: the ESP is read-only, other decoy filesystems are overlaid, and decoy
  swap is never used. docs/threat-model.md lists the residual channels.

EXAMPLES:
  nails activate                      Enter the hidden session
  nails activate --overlay-only       Enter with the decoy's own system (NixOS)
  nails activate --dry-run            Preview, as check does

###### **Options:**

* `-y`, `--yes` — Proceed without the confirmation prompt

   Without this flag activation prompts on a terminal and refuses to run without one, because it logs you out.
* `--nixos-flake <FLAKE_REF>` — NixOS: the hidden configuration as a flake reference <path>#<host>

   The hidden system is built from it into the hidden root's store before the soft-reboot. Supports attribute selection after the `#`.
* `--dry-run` — Preview activation steps, leaving no file or mount behind but in rare cases
* `--overlay-only` — NixOS: enter with the decoy's own system, without building the hidden configuration (the hidden /etc and home still apply)
* `--allow-persistent-decoy` — Allow a persistent decoy posture instead of refusing activation

   By default activation refuses a host that keeps forensic traces on the decoy disk: a persistent systemd-journald journal, an active rsyslog/syslog-ng/auditd or an enabled auditd, tuned or tuned-ppd logging to a file, an armed kdump, or unattended-upgrades set to install at shutdown. What the decoy logs while it shuts down for the soft-reboot, and while it starts again afterwards, would survive on the decoy disk, a kernel crash during the session would leave a dump of its memory in /var/crash there, and unattended-upgrades would install the pending updates there at the switch. This flag allows that risk for this activation only and cannot be stored.
* `--allow-decoy-storage` — Use a hidden root that this computer's own storage seems to hold

   By default activation refuses a root that this computer's own storage holds (a subvolume or a bind mount of one of its filesystems, a volume inside its storage, an image file on it): everything the session writes there lands on this computer's disk. It refuses a root on a network or userspace block device (nbd, ublk) too, since the program that serves it can keep the data on this computer's disk. With this flag or without it, activation refuses a root on a filesystem this computer has mounted (a subvolume or a bind mount of a folder of it, an image file on it), which the session would have to keep writable. The flag turns the other refusals into a warning: a volume of its own inside this computer's storage, such as a logical volume in its volume group, and an nbd or ublk device. Use it only for a volume you know this computer does not use, or a device you know is served from storage it does not use. It also adds a line to the logout confirmation and records the choice for `status`. A folder that is no mount point, a root with a second filesystem mounted over it, a root whose files another mount of its filesystem reaches too (one that neither / nor a line of its fstab makes), storage that cannot be judged (a ZFS volume among it), and a decoy entry that opens the volume are still refused.
* `--allow-discards` — Accept discards over the hidden volume for this run (expert override)

   By default activation refuses when discards (TRIM) reach the hidden volume: forwarding TRIM to the physical device leaves a readable map of used and free blocks where a deniable volume should look like random data, and writing an outer volume with discards on can destroy a hidden volume inside it. This expert override turns that refusal into a warning for this activation only and cannot be stored. It is distinct from cryptsetup's open-time `--allow-discards`, which is what enables discards; prefer re-opening the volume with discards off instead.



## `nails deactivate`

End the hidden session and power off

**Usage:** `nails deactivate [OPTIONS]`

WHAT HAPPENS:
  In the hidden session, deactivation stops every hidden program in order and
  powers the machine off. A hidden session never goes back to the decoy: the
  kernel that ran it ends with it. Leave the machine off for a few minutes
  before you hand it over. Deactivation refuses while a program blocks
  shutdown; `emergency` does not wait for it.

EXAMPLES:
  nails deactivate                    End the session and power off
  nails deactivate -y                 Skip the confirmation prompt

###### **Options:**

* `-y`, `--yes` — Proceed without the confirmation prompt

   Deactivation ends the hidden session. Without this flag it prompts on a terminal and refuses to run without one.



## `nails emergency`

Kill the hidden session at once and power off (or reboot)

**Usage:** `nails emergency [OPTIONS]`

WHAT HAPPENS:
  In the hidden session: every interactive shell is killed, the power-off is
  enqueued and every hidden program is killed at once. A hidden session never
  goes back to the decoy. With --reboot the machine reboots fully instead. On
  the decoy, emergency removes what an interrupted activation left in /run.

EXAMPLES:
  nails emergency                     Kill the hidden session and power off now
  nails emergency --countdown 5       Wait 5s (Ctrl+C to abort), then act
  nails emergency --reboot            Kill the hidden session and reboot fully

###### **Options:**

* `--countdown <SECS>` — Wait this many seconds before acting, printing a Ctrl+C abort hint.

   Omitted (the default) acts immediately. The wait is never affected by `--quiet` or `--json`, so output flags never change the timing.
* `--poweroff` — Power off, also on the decoy side, where the emergency otherwise only cleans up. In the hidden session it powers off without the flag too. RAM decays: leave the machine off for a few minutes. Mutually exclusive with `--reboot`
* `--reboot` — Reboot fully (firmware and bootloader) instead of powering off.

   A warm reboot does not clear RAM. Prefer the power-off when RAM residue matters. Mutually exclusive with `--poweroff`.



## `nails recover`

Remove what an interrupted activation left in /run

**Usage:** `nails recover`

EXAMPLES:
  nails recover                       Remove an interrupted activation's leftovers



## `nails status`

Show the session, security posture and hidden volume

**Usage:** `nails status [OPTIONS]`

EXAMPLES:
  sudo /mnt/data/nails status             Show the current state and uptime
  sudo /mnt/data/nails status --details   Add resolved paths and overlay details
  sudo /mnt/data/nails status --json      Emit a machine-readable envelope

The configuration `init` writes is readable by root only, so status runs with
sudo like the other commands, by the binary's full path: sudo's secure_path
never includes the hidden volume.

###### **Options:**

* `--details` — Show resolved paths and overlay mount details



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



## `nails rehearse`

Rehearse: plant a canary in a hidden session, then scan the raw decoy for it

**Usage:** `nails rehearse [COMMAND]`

STEPS:
  1. In an active hidden session:     nails rehearse plant
  2. Deactivate as usual, then on the decoy unlock and mount the hidden volume
  3. From the decoy, after the power-off: nails rehearse scan
  Then `nails rehearse reset` removes the rehearsal from the hidden volume.

EXAMPLES:
  nails rehearse                      Show where the rehearsal stands
  nails rehearse plant --user alice   Plant the canary for alice's session
  nails rehearse scan                 Scan the mounted decoy devices
  nails rehearse scan --offline --image decoy.raw
                                      Scan an image of the unlocked decoy

The scan exits 0 when no canary is found, 11 when one is, and 9 when a device
could not be scanned completely or its storage can hide the canary from a raw
scan (reported not checked).

###### **Subcommands:**

* `plant` — Step 1, in an active hidden session: plant a random canary in the session's files, log, a process, recent files and a notification
* `scan` — Step 3, after deactivating: scan the raw decoy devices for the canary
* `status` — Show where the rehearsal stands and the next step
* `reset` — Remove the rehearsal state and its planted files from the hidden volume



## `nails rehearse plant`

Step 1, in an active hidden session: plant a random canary in the session's files, log, a process, recent files and a notification

**Usage:** `nails rehearse plant [OPTIONS]`

###### **Options:**

* `--user <NAME>` — The operator whose home, recent files and notifications are used (default: the user who ran sudo)



## `nails rehearse scan`

Step 3, after deactivating: scan the raw decoy devices for the canary

**Usage:** `nails rehearse scan [OPTIONS]`

###### **Options:**

* `--device <DEVICE>` — Scan this block device instead of the mounted decoy devices (repeatable)

   Name the unlocked decoy filesystem. A mounted device is classified by its mount, and an ext4 or f2fs also by its superblock, which shows the encrypt feature no mount option does. One that is not mounted is identified from its raw superblock, a whole disk partition by partition. An encrypted container (scan its unlocked mapping instead), a compressing, copy-on-write or NTFS filesystem, an ext4 or f2fs with the encrypt feature, a device that holds the folder of an eCryptfs mount (the filesystem the folder lies on, a disk with that filesystem in a partition, a device below or above it), or storage the scan does not identify is reported not checked rather than clean.
* `--offline` — Scan disk images or devices given with --image, not this machine's mounts
* `--image <IMAGE>` — An image or device to scan in --offline mode (repeatable)

   An image of the unlocked decoy filesystem, or of a whole disk, whose partitions are then classified one by one from their raw superblocks. An encrypted container (scan its unlocked mapping instead), a compressing, copy-on-write or NTFS filesystem, an ext4 or f2fs with the encrypt feature, or storage the scan does not identify is reported not checked rather than clean. So is an image cut short: an ext4, xfs, f2fs, vfat, exFAT or swap image that ends before its filesystem or swap area does, or a whole-disk image that ends before a partition its table lists or before the disk its GPT was written for. An empty image is not scanned. The targets of an offline scan never use the mount table, so it does not see an eCryptfs folder: scan a live device with --device instead.
* `--token-file <FILE>` — Read the canary token from this file instead of the hidden volume's rehearsal state (--offline only)
* `--allow-same-boot` — Scan even in the session the canary was planted in (proves little: the session's writes may not have reached the disk yet)
* `--max-bytes <BYTES>` — Stop each device after this many bytes



## `nails rehearse status`

Show where the rehearsal stands and the next step

**Usage:** `nails rehearse status`



## `nails rehearse reset`

Remove the rehearsal state and its planted files from the hidden volume

**Usage:** `nails rehearse reset`



## `nails check`

Check readiness to activate, leaving no file or mount behind but in rare cases

**Usage:** `nails check [OPTIONS]`

EXAMPLES:
  nails check                         Report readiness to activate
  nails check --overlay-only          Skip the hidden NixOS build checks

###### **Options:**

* `--overlay-only` — Check as for `activate --overlay-only` (skip the hidden NixOS build checks)
* `--nixos-flake <FLAKE_REF>` — NixOS layer: check a specific flake reference as <path>#<host> (e.g. /mnt/data/nixos#my-host)
* `--allow-persistent-decoy` — Report a persistent decoy posture as a warning instead of a failure

   Mirrors `activate --allow-persistent-decoy` so `check`/`--dry-run` reflects what activation would do.
* `--allow-decoy-storage` — Report a hidden root on this computer's own storage as a warning

   Mirrors `activate --allow-decoy-storage`: a root this computer's own storage seems to hold, or one on a network or userspace block device (nbd, ublk), then warns instead of failing. A folder that is no mount point, a covered root, a root whose files another mount of its filesystem reaches too (one that neither / nor a line of the fstab makes) and storage that cannot be judged (a ZFS volume among it) still fail. Activation refuses a root on a filesystem this computer has mounted (a subvolume or a bind mount of a folder of it, an image file on it) all the same, with the flag or without it, which `check` only warns about.
* `--allow-discards` — Report discards over the hidden volume as a warning instead of a failure (expert override)

   Mirrors `activate --allow-discards` so `check`/`--dry-run` reflects what activation would do. A per-run expert override that is never stored and is distinct from cryptsetup's open-time `--allow-discards`.



## `nails init`

Initialize NAILS directory structure on a hidden volume

**Usage:** `nails init [OPTIONS] <PATH>`

EXAMPLES:
  nails init /mnt/data                Lay out the hidden volume at /mnt/data
  nails init /mnt/data --no-hardware-config   Skip the hidden NixOS layout

###### **Arguments:**

* `<PATH>` — Path to the mounted hidden volume to initialize

###### **Options:**

* `--allow-decoy-storage` — Initialize a volume that this computer's own storage seems to hold

   By default `init` refuses a target that this computer's own storage holds (a subvolume or a bind mount of one of its filesystems, a volume inside its storage, an image file on it), because writing the NAILS layout there leaves an identifying tree on this computer's disk, and one on a network or userspace block device (nbd, ublk), whose server can keep the data there. Use this flag only for storage you know this computer does not use, or a device you know is served from such storage; it turns those refusals into a warning. A folder that is no mount point, a target with a second filesystem mounted over it, and one whose storage cannot be judged (a ZFS volume among it) are still refused.
* `--hardware-config <PATH>` — Base hardware configuration to seed the hidden NixOS layout from

   Overrides the default `/etc/nixos/hardware-configuration.nix`. On a non-NixOS host the layout is skipped unless this is given.
* `--no-hardware-config` — Do not create the hidden NixOS layout at all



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
* `--nixos-flake <FLAKE_REF>` — Preview the effect of `activate --nixos-flake FLAKE_REF`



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
  hidden_volume_root, and no edit moves that key away. Change settings inside a
  hidden session: the watcher and the sleep guard of a running session keep
  the settings it started with until the next activation. While a session
  runs or an activation enters one, the hidden volume root and the state
  file stay where the session recorded them.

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
  hidden_volume_root, and no edit moves that key away. Change settings inside a
  hidden session: the watcher and the sleep guard of a running session keep
  the settings it started with until the next activation. While a session
  runs or an activation enters one, the hidden volume root and the state
  file stay where the session recorded them.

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

Every command shares one set of exit codes.

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | The operation failed |
| 2 | Command-line usage error |
| 3 | The configuration file or environment was unusable |
| 4 | A pre-flight check refused the operation |
| 5 | The operation needs privileges it did not have |
| 6 | The on-disk state could not be trusted |
| 7 | A degraded or interrupted session, or an incomplete cleanup; `nails status` names the fix (usually `nails recover`) |
| 8 | The host is not one NAILS can operate on |
| 9 | Completed, but with a warning the caller should act on |
| 10 | `verify` found warnings |
| 11 | `verify` found critical artifacts, or `rehearse scan` found its canary |
| 130 | Cancelled: a declined prompt, or a signal (SIGINT/SIGTERM) |

Notable per-command codes: `verify` returns 0/10/11 for secure/warning/critical;
`rehearse scan` returns 0 when the canary is not found, 11 when it is, and 9
when a device could not be scanned completely or its storage can hide the
canary from a raw scan (reported not checked);
`status` returns 7 on a degraded posture and 6 on an untrusted state file; every
mutating command returns 5 when run without root.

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
