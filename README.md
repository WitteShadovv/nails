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
[![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-orange.svg)](rust-toolchain.toml)
[![Platforms](https://img.shields.io/badge/platforms-NixOS%20%7C%20Debian%2013%20%7C%20Ubuntu%2024.04%20%26%2026.04-5277C3.svg)](#requirements)
[![systemd 254+](https://img.shields.io/badge/systemd-254%2B-555.svg)](#requirements)
[![Status: alpha](https://img.shields.io/badge/status-alpha-yellow.svg)](#project-status)

</div>

NAILS is a command-line tool that runs a hidden session on an ordinary-looking
("decoy") Linux system. It soft-reboots the machine into one OverlayFS overlay
over the whole decoy root, with every change written to an encrypted hidden
volume you provide. When you are done it powers the machine off, and the decoy
boots afresh at the next power-on. Nothing that starts the hidden session is
installed on the decoy.

Website and documentation: [nails.run](https://nails.run)

NixOS is the first-class platform (a declarative hidden configuration is built
and entered in the same step); Debian 13, Ubuntu 24.04, Ubuntu 26.04 and,
provisionally, the Cloud edition of Fedora 44 and 45 run the same session with
whatever the hidden `/etc` holds.

> [!WARNING]
> NAILS is **alpha** security software. It is meant for technically experienced
> users who can test their exact machine, storage backend and procedure before
> relying on it. It narrows what a forensic examination of the decoy can find; it
> does not make you invisible. Read the [operator guide](docs/operator-guide.md)
> and the [threat model](docs/threat-model.md) first.

**Contents:** [Threat model in brief](#threat-model-in-brief) ·
[Requirements](#requirements) · [Installation](#installation) ·
[Quick start](#quick-start) · [The session lifecycle](#the-session-lifecycle) ·
[Safety notes](#safety-notes) · [Commands](#commands) ·
[Documentation](#documentation) · [Development](#development)

## What NAILS does

There are two environments on one machine:

- the **decoy**: the installed system, which should stay mundane and plausible;
- the **hidden session**: the same system started again on an overlay whose
  writable layer lives on a hidden volume that you unlock and mount yourself
  (for example a VeraCrypt hidden volume or a LUKS2 volume).

`nails activate` builds the overlay at `/run/nextroot` and enters it with
`systemctl soft-reboot`: systemd stops every decoy program, switches root into the
overlay and starts a fresh userspace there. Every process of the hidden session,
from the desktop to the services, starts inside the overlay, so whatever it
writes through the decoy's mounted filesystems lands in the upper on the hidden
volume. The few writes that go around the mount layer (a disk the session mounts
itself, EFI variables) are listed under
[residual channels](docs/threat-model.md#residual-channels).
`nails deactivate` stops every hidden program and powers the machine off. A
hidden session never goes back to the decoy: the kernel that ran it ends with
it. `nails emergency` kills the hidden session at once and powers off too.

NAILS does **not** encrypt anything itself. The hidden volume, and its
deniability, come from the storage backend you choose; see
[docs/backends.md](docs/backends.md).

The [architecture overview](docs/architecture.md#why-one-overlay-over-the-whole-root)
explains why the session takes the whole root and what that costs.

## Non-goals

NAILS keeps a small, fixed feature set and adds to it only with a reason. It
deliberately does not, and will not, provide:

- autologin of any kind;
- a text-mode (TUI) interface, or remote control;
- more than one hidden session or privilege level;
- a duress password, or any wipe-on-duress mechanism;
- support for phones, or for cloud servers;
- an in-app updater;
- a settings editor, autostart, or notifications on the decoy;
- a tray icon;
- an inactivity trigger that ends a session on its own;
- configuration presets;
- telemetry of any kind.

Several of these are safety choices, not missing conveniences: a duress
password, an autologin or an inactivity trigger would each add a secret, or a
way for a session to end, that a person under stress could not reason about.

## Threat model in brief

NAILS is built for one adversary: someone who gets **offline access to the
disks** after the fact, typically by seizing a powered-off machine, and may make
you unlock the **decoy** once. After a clean session on a correctly prepared
decoy, the decoy disk holds nothing of the hidden session except a short, documented
list of residual channels, and no hook that would start it.

What it helps with:

- keeping the hidden session's files, logs, shell history and package builds off
  the decoy disk (they all land in the overlay's upper on the hidden volume);
- leaving no enabler on the decoy: no boot entry, initrd change, unit or binary;
- checking your own setup: `nails check` before entry, `nails verify` for known
  artifacts, and `nails rehearse` to plant a canary and search the raw decoy disk
  for it.

What it does **not** protect against:

- anyone with access to the **running** machine, memory forensics, or cold-boot
  attacks (every session ends in a power-off, but RAM keeps data for a while
  after it);
- **network and remote records**: the hidden session shares the decoy's kernel,
  machine-id, hostname, MAC addresses and, by default, its user account and
  home; ISPs, VPNs and online services see whatever it does;
- compelled disclosure of the **hidden** volume, physical or repeated coercion,
  or an adversary who images the disk more than once and compares;
- a persistent decoy: a journal, syslog or audit log on the decoy disk records
  the soft-reboot into the session. Activation refuses such a decoy unless you
  override it;
- firmware or hardware compromise, keyloggers, side channels, or a compromised
  root on the decoy.

The full adversary, assumptions, residual channels and evaluation scope are in
[docs/threat-model.md](docs/threat-model.md). It is the only place the threat
model is written down; read it before relying on NAILS.

Read also the operator guide's
[advice for you](docs/operator-guide.md#advice-for-you): returned laptops, typing
the passphrase, its strength, and backups.

## Requirements

| Requirement | Notes |
|---|---|
| A supported host | NixOS, Debian 13, Ubuntu 24.04 or 26.04, or, provisionally, the Cloud edition of Fedora 44 or 45, with **systemd 254 or newer**. A later Debian, Ubuntu or Fedora release, or another Fedora edition, runs with a warning that NAILS has not been tested on it; other hosts are refused (see below). |
| Linux 6.1 or newer | The default kernel of Debian 13 (6.12), Ubuntu 24.04 (6.8) and 26.04, Fedora 44 and 45 (6.19 and 7.2 on the images the tests pin) and of current NixOS is new enough. NAILS keeps the programs it starts as root from changing the decoy's access times, and the service manager while it reads the decoy from changing those on the decoy's local disk mounts, through `mount_setattr` (Linux 5.12). The `kernel-version` check refuses an older kernel, and one whose release it cannot read or tell the version of, and names the running release. |
| An amnesic decoy | The decoy must keep no durable record of the session: volatile journald, no rsyslog, syslog-ng or auditd, no tuned logging to a file, no armed kdump, no unattended-upgrades set to install at shutdown, no disk swap. Activation fails closed otherwise; `--allow-persistent-decoy` overrides the journal, syslog, audit, tuned, kdump and install-at-shutdown refusals for one run, never the swap check. See [docs/decoy-requirements.md](docs/decoy-requirements.md). |
| A decoy root on a block device | ext4, xfs, btrfs or f2fs. Activation refuses a RAM, overlay or ZFS root. |
| A hidden volume | Storage of its own: a partition or a whole drive, behind a LUKS or VeraCrypt mapping where it shares a disk with the decoy. Not a folder, a subvolume or a bind mount of a filesystem the computer uses, nor a volume inside its storage. Activation also refuses a container file on any disk, a drive of its own included, and a filesystem straight on a partition of the decoy's disk, which the [write fence](docs/threat-model.md#the-write-fence) would have to keep writable. Mounted, writable and kernel-managed (dm-crypt, or a plain partition or drive, not a FUSE mount), with a filesystem that can host an overlayfs upper: ext4, xfs, btrfs or f2fs. See [docs/backends.md](docs/backends.md). |
| Host tools | `systemctl` and `loginctl` (systemd), `dmsetup` when the hidden volume is on device-mapper, and `nix` on NixOS. Activation is refused while one is missing; `nails check` names it and the package that provides it. The decoy needs no `ip`, `nft` or `iw`. |
| Root (`sudo`) | `activate`, `deactivate`, `emergency`, `recover` and the writing `rehearse` steps refuse to run without it. Run `init`, `check`, `status`, `verify`, `config` and `discard` with `sudo` too, as the examples do, so they can read and write root-owned files: the configuration `init` writes is readable by root only. |
| A local account | The account you run `sudo` from must be in `/etc/passwd`: the static binary does not use NSS, so LDAP or SSSD accounts cannot be resolved. |

<details>
<summary><b>Platform matrix and refused setups</b></summary>

NAILS detects the host from `/etc/os-release` and the running init and names it
in the `platform` row of `nails check`; the pre-flight checks then confirm it can
soft-reboot.

| Platform | Support | Notes |
|---|---|---|
| NixOS | Full | A hidden NixOS configuration (flake or `configuration.nix`) is built into the hidden root's store and entered in the same soft-reboot. It must run on the decoy's kernel. Pinned nixpkgs without `soft-reboot.target`/`systemd-soft-reboot.service` need a small module, which `nails check` prints. |
| Debian 13 (trixie) | Root overlay | The same whole-root session; the hidden configuration is whatever the upper's `/etc` holds. Requires the merged-`/usr` layout. |
| Ubuntu 24.04 and 26.04 | Root overlay | As Debian. On 26.04, chrony and CUPS fail in the hidden session (the decoy's next boot starts them afresh); see [the Ubuntu notes](docs/decoy-requirements.md#ubuntu). |
| Fedora 44 and 45, Cloud edition | Root overlay, provisional | The same whole-root session, with SELinux enforcing and the targeted policy as Fedora installs it; a permissive SELinux, or none, makes `nails check` warn, another policy refuses. Its support is provisional until a run on real hardware has passed. The Workstation and KDE Plasma Desktop editions, any other edition and a host whose os-release names none run with a warning that NAILS has not been tested on them; see [the Fedora notes](docs/decoy-requirements.md#fedora). |
| Other releases: Debian after 13, Ubuntu after 24.04, Fedora after 45 | Untested | Accepted on the same terms, with a warning in `init`, `check` and `activate` that NAILS has not been tested on the release, such as Ubuntu 25.04 or 26.10. |
| Debian-family and Fedora derivatives | Provisional | A host whose `ID_LIKE` names `debian` or `ubuntu` runs with a warning that NAILS has not tested it, when its systemd is new enough; its base release is not version-gated. One whose `ID_LIKE` also names Fedora, RHEL, CentOS or Arch is refused, wherever each stands in the list. Of Fedora's derivatives, Nobara and Ultramarine run from release 44 on with the same warning, and any other is refused. |
| Debian 12, Ubuntu 22.04, Fedora before 44 | Refused | Debian 12 and Ubuntu 22.04: systemd is too old for a soft-reboot (252 and 249). Fedora before 44: below the release NAILS supports from. |
| Arch, other distributions | Refused | No validated backend yet. Planned; see [ROADMAP.md](ROADMAP.md). |
| ostree and image-based hosts | Refused | NAILS cannot overlay an immutable system. |
| Non-systemd hosts (OpenRC, runit, ...) | Refused | The session is entered with a systemd soft-reboot. |

Also refused by the pre-flight checks:

- a decoy root on tmpfs (an impermanent root), ZFS or an overlay (`decoy-root`);
- active disk swap; only RAM-backed zram is allowed (`swap`);
- a persistent journal, an active syslog or audit daemon, an enabled audit
  daemon or tuned logging to a file, unless overridden (`decoy-persistence`);
- an updatedb (plocate, mlocate, findutils, NixOS's `services.locate`) that
  runs now, or that a unit that is not masked, a cron job or an `at` job may
  start, whatever it prunes, since a run while the hidden volume is mounted
  writes the name of every file on it into the decoy's locate database; no
  flag lifts this refusal, and the docs list what the check does not read
  (`locate-database`);
- a pending offline system update, staged on the decoy or left in the root
  overlay's upper by a hidden session (`pending-offline-update`);
- a hidden volume that is not storage of its own: a folder, a btrfs subvolume
  or bind mount of a filesystem the decoy uses, a volume stacked on the
  decoy's storage, an image file on a decoy filesystem, a network or userspace
  block device (`nbd`, `ublk`), a filesystem that shows no disk it stores its
  data on (an overlay, FUSE, a network filesystem) or that lies on a ZFS volume,
  or a root with a second filesystem mounted over it. The attach gate refuses
  these before anything is written; `--allow-decoy-storage`
  turns the refusal of the decoy's storage, and of an `nbd` or `ublk` device,
  into a warning, and never covers a folder, a covered root or storage that
  cannot be judged (`hidden-volume`). Activation still refuses a subvolume or
  a bind mount of a filesystem the decoy has mounted, and an image file on
  one, with the flag or without it (the write fence, below), so for
  activation the flag is left with a volume of its own stacked on the decoy's
  storage, such as a logical volume in its volume group, and with an `nbd` or
  `ublk` device;
- a hidden volume whose filesystem is also mounted at another place in the
  decoy's mount table, as a desktop that mounts drives by itself can mount it
  once it is unlocked, by the device number of the mount at the root or through
  another loop device over its container file or image; no flag lifts this
  refusal, and for a root on a filesystem the decoy uses that
  `--allow-decoy-storage` accepted, only the decoy's own mounts of it, at `/`
  and by its fstab, and mounts that show none of the root's folder are left out
  (`hidden-volume`, see
  [Attaching the drive](docs/decoy-requirements.md#attaching-the-drive));
- a decoy `/etc/crypttab` or `/etc/fstab` line that opens or mounts the hidden
  volume, its container file or image by its path or by any path to the same
  file (a hard link, a bind of its folder), or, for a root that
  `--allow-decoy-storage` accepted on a filesystem the decoy uses, that
  filesystem, or that has the boot write to a device of the hidden volume's
  drive (`x-systemd.makefs`, a random-key swap, `journal_path=`,
  `tpm2-device=` and the like); for a root that is a folder or a btrfs
  subvolume of it, the flag lets be only the decoy's own fstab lines that its
  boot mounted at `/` or at a system folder outside the hidden root (`/usr`,
  `/var`, `/home`, `/srv`, `/boot`, `/efi`, `/boot/efi`, `/nix`, `/opt`, a
  folder below `/var` and `/.snapshots`) for another part of that filesystem,
  while the mount there shows it, and, while the decoy mounts another part of
  it at `/` or by such a line, the crypttab lines without `tcrypt-hidden`,
  `swap` or `tmp` that its boot opens as LUKS for the LUKS device that
  filesystem lies on, as on an encrypted decoy (`backend-entries`);
- a hidden volume on a partition of a disk the decoy boots from that has the
  GPT type of a swap partition, or of a `/home`, `/srv`, `/var` or `/var/tmp`
  partition without the no-auto flag, which turns those four into a warning
  (`backend-partition-type`): on the one disk systemd-gpt-auto-generator
  reads, below the root file system, systemd can mount it or use it as swap at
  boot unless the decoy masks the generator, as Ubuntu 24.04 and 26.04 do by
  default, and on any disk the partition table shows its type;
- a hidden volume whose filesystem cannot host an overlayfs upper: NFS,
  CIFS/SMB, 9p, most FUSE mounts, FAT, exFAT and NTFS, or, where SELinux may
  run, one that cannot keep the SELinux label activation copies onto it
  (`upper-fs-capability`);
- a host where SELinux runs and `/etc/selinux/config` names a policy other
  than `targeted`, or changed after the boot, where SELinux runs without a
  policy loaded, where `nails` runs in a confined SELinux domain, where the
  loaded policy would not start the processes systemd starts from NAILS's
  copy in `/run` unconfined or, with `[session_mounts] read_only`, would deny
  the disk guard udev starts what it does (a denial that comes only from the
  policy's rules for single `ioctl` numbers, or from the labels a relabel of
  `/run` gives the guard's files, is not asked), or whose SELinux facts cannot
  be read. A host where it does not run, such as Debian or Ubuntu with AppArmor,
  passes, but a Fedora host where it does not run warns, and the check names
  the security modules the kernel runs (`lsm-status`);
- running inside a container or another mount namespace than PID 1's
  (`mount-namespace`).

Activation also refuses what the
[write fence](docs/threat-model.md#the-write-fence), which keeps the decoy's
disks read-only for the whole session, cannot cover. Only `activate` checks
this, after the confirmation and before the soft-reboot: `check` and
`activate --dry-run` do not. It refuses:

- a hidden root that shares a filesystem with the decoy, with
  `--allow-decoy-storage` or without it: a folder, a btrfs subvolume or a bind
  mount of a filesystem the decoy has mounted, or a container or image file on
  any disk filesystem mounted at activation, a drive of its own included;
- a hidden filesystem straight on a partition or the whole of a decoy disk,
  with no mapping between (put it behind LUKS or VeraCrypt);
- a decoy disk under a device that writes to it on its own: md, LVM RAID,
  thin, cache and every other device-mapper target but `linear`, `striped` and
  `crypt`, bcache, drbd;
- a decoy ZFS dataset, and a decoy filesystem or swap area on a ZFS volume, an
  `nbd` or `ublk` device, a loop device bound to a device node or a `zram`
  device that writes pages back to a device;
- a decoy filesystem whose device cannot be found, an ext3 or ext4 one whose
  journal cannot be told, and a decoy with no disk found at all;
- a writable loop device bound to a file on a decoy filesystem;
- a crash store the fence cannot mute: a `ramoops` console region, ACPI ERST
  unless the decoy boots with `erst_disable`, mtd or a block device;
- a kernel that does not load the fence's device program.

`nails check` runs every pre-flight check and prints what activation would
do, all but these refusals of the write fence. It leaves no file behind, and
no mount but in two rare cases: its probes write only on
the hidden volume and remove what they write, the small overlay it tries there
is mounted detached, so no mount table ever lists it, and in the places where
an automount point can be, such as `/usr/local`, `/var`, `/boot`,
`/.snapshots` and the homes, it makes no lookup that the mount table, as read
when each check starts, shows would mount one that nothing is mounted on yet:
it names the path and the point and says to mount the point. Nor does it try
the overlay where the overlay module is not loaded yet and one of the
directories the kernel's modprobe and udevd read their settings from lies
behind such a point. The two cases: where that module is not loaded yet, a
settings file in those directories that links behind such a point, or a
program a setting runs, can still make the module's load mount it, and a name
of an indirect map, such as a home, whose mount expires while `check` runs can
be mounted again by `check`'s own reading of the way there.
The operator guide says
[exactly what `check` touches](docs/operator-guide.md#what-check-touches).
For the strongest posture, keep state such as `/var` and `/home` on storage that
is wiped at boot (impermanence-style); the decoy *root* itself must stay on a
disk. See
[docs/decoy-requirements.md](docs/decoy-requirements.md).

</details>

## Installation

NAILS is installed by copying a verified static binary onto the mounted hidden
volume, and in no other way. No package, registry or decoy-side install is
supported; [docs/distribution.md](docs/distribution.md) explains why.

1. Outside the decoy system (a live environment that keeps nothing, such as
   [Tails](docs/install-from-tails.md), or a separate machine), download a
   release bundle from
   [GitHub Releases](https://github.com/WitteShadovv/nails/releases) and verify
   it as [docs/verify-release.md](docs/verify-release.md) describes (checksum
   and build provenance). For more assurance, rebuild it:
   [docs/release-artifact-reproducibility.md](docs/release-artifact-reproducibility.md).

   This README and the docs describe NAILS 0.4.0. Until 0.4.0 is released, it
   exists only as release candidates (`v0.4.0-rc.N`, marked *Pre-release*),
   and the newest one can lack changes that
   [CHANGELOG.md](CHANGELOG.md) lists under *Unreleased*. Until then the
   release marked *Latest* is 0.2.0, the earlier per-directory live-overlay
   design for NixOS, which these docs do not describe: its documentation,
   including how to check its provenance, is at the
   [v0.2.0 tag](https://github.com/WitteShadovv/nails/tree/v0.2.0).
   [SECURITY.md](SECURITY.md#supported-versions) says which release line is
   supported.
2. Unlock and mount the hidden volume, then put the binary directly on it. Never
   leave a copy on the decoy disk:

   ```bash
   sudo cryptsetup open --type tcrypt --veracrypt --tcrypt-hidden /dev/sdX2 data
   sudo mount /dev/mapper/data /mnt/data
   sudo install -m0755 /path/to/verified/nails /mnt/data/nails
   ```

   The unreleased kexec preview's `nails-kexec init` makes `/mnt/data/nails`
   a link to itself and refuses a volume where that path holds the engine.
   To try it on the same volume, move the engine into a folder of its own
   first and change every command and unit that names `/mnt/data/nails`, as
   [docs/kexec-preview.md](docs/kexec-preview.md#sharing-a-volume-with-the-engine)
   says: afterwards that path runs the preview, not the engine.

   `/dev/sdX2` stands for the partition, or the whole drive, that holds the
   volume. A hidden volume in a container file does not activate, not even on
   a drive of its own; [docs/backends.md](docs/backends.md) has the commands
   for each kind of volume that does.

The examples use the mapping name `data` and the mount point `/mnt/data`. Keep
yours neutral too, and give the filesystem no label: names surface in
`/dev/mapper`, `/dev/disk/by-label`, mount unit names and the journal. NAILS
warns when one contains a telling word, and about any filesystem label.

<details>
<summary><b>Upgrading the binary</b></summary>

New releases appear in the
[releases feed](https://github.com/WitteShadovv/nails/releases.atom), which any
feed reader can follow without a GitHub account. Follow it inside a hidden
session or on another device, never on the decoy.

Replace the binary only while no session is active, as the
[operator guide](docs/operator-guide.md#updating-nails) says. Fetch or build the
new one inside a hidden session, so the downloads and build caches (`~/.cargo`,
`/nix/store`, the `result` GC root) land on the hidden upper and never on the
decoy, and leave it next to the old one on the hidden volume:

```bash
# Inside a hidden session: a verified release (see docs/verify-release.md) ...
sudo install -m0755 /path/to/verified/nails /mnt/data/nails.new

# ... or a build from source
git clone https://github.com/WitteShadovv/nails /mnt/data/src/nails
cd /mnt/data/src/nails
cargo build --release          # or: nix build .#nails (then use ./result/bin/nails)
sudo install -m0755 ./target/release/nails /mnt/data/nails.new
```

Then end the session. The next time you have mounted the hidden volume on the
decoy, and before you activate, put the new binary in place:

```bash
sudo mv /mnt/data/nails.new /mnt/data/nails
```

Never build or download on the decoy: before a session there is no hidden upper
to catch the caches.

Zero-config path discovery trusts the binary installed on the hidden volume. If
you run NAILS from a build directory or `/nix/store`, set `hidden_volume_root`
explicitly or pass `--config`.

</details>

## Quick start

The shortest runnable path. The [operator guide](docs/operator-guide.md) walks the
same steps in full, organised by where each one runs, with a recovery runbook.
Type the decoy-side commands in a shell with history off (`set +o history`).

1. **Mount the hidden volume** (see [Installation](#installation)).
   [docs/backends.md](docs/backends.md) has the commands for a whole-device
   VeraCrypt volume and for LUKS2. Never add cryptsetup's `--allow-discards`.

2. **Lay out the hidden volume** once:

   ```bash
   sudo /mnt/data/nails init /mnt/data
   ```

   `init` refuses a directory that is not a volume of its own (a folder, or a
   subvolume, bind mount or image file on the computer's own storage) before it
   writes or probes anything, so the layout never lands on the decoy disk; see
   [Where setup happens](docs/operator-guide.md#where-setup-happens). On NixOS
   it seeds the hidden NixOS layout from
   `/etc/nixos/hardware-configuration.nix`. It ends by printing the next steps.

3. **Optionally change the configuration**, but not on the decoy: an editor
   leaves its own traces there (swap and backup files, `~/.viminfo`, recent-file
   lists), and so does a command line. Every key is optional, and the template
   `init` writes uses the defaults. Inside a hidden session, `config set` and
   `config unset` change a key in place: they keep the file's comments and every
   other key, check the result as `config validate` does, and write nothing
   anywhere but the configuration on the hidden volume
   ([Changing settings](docs/configuration.md#changing-settings)). Or prepare
   `config/nails.toml` on the separate machine, before you copy it to the hidden
   volume (`init` keeps a file that is already there):

   ```bash
   # inside a hidden session
   sudo /mnt/data/nails config set persona.mode fresh-home
   sudo /mnt/data/nails config show   # effective values and their sources
   ```

   Leave `hidden_volume_root` unset to derive it from the binary's location. On
   NixOS, change the hidden module `/mnt/data/config/nixos/configuration.nix`
   inside a hidden session (see the operator guide's
   [Changing the hidden configuration](docs/operator-guide.md#changing-the-hidden-configuration)),
   or build the hidden system from a flake that imports that module. Activation
   finds one in `/mnt/data/nixos` by itself, and a decoy whose `/etc/nixos` is a
   flake needs one: write and lock it inside a hidden session, which
   `activate --overlay-only` enters, never on the decoy, and keep it
   self-contained (see the operator guide's
   [How it works](docs/operator-guide.md#how-it-works)). `nixos_flake` names
   another flake or attribute:

   ```toml
   nixos_flake = "/mnt/data/nixos#my-host"
   ```

   [docs/configuration.md](docs/configuration.md) lists every key.

4. **Check, then activate:**

   ```bash
   sudo /mnt/data/nails check
   sudo /mnt/data/nails activate
   ```

   `check` runs the same pre-flight checks as `activate` and leaves no file
   and no mount behind, but in two rare cases
   ([what it touches](docs/operator-guide.md#what-check-touches)).
   `activate` asks for confirmation, prepares the hidden root and soft-reboots:
   **every program closes and you are logged out.** Log in again at the hidden
   session's login screen. NAILS logs nobody in, but a display manager set to
   log an account in automatically logs it in again, as at boot; the
   operator guide says how to
   [turn that off for the hidden session alone](docs/operator-guide.md#inherited-autostart-services-and-autologin).

5. **Verify, then end the session** from inside the hidden session:

   ```bash
   sudo /mnt/data/nails verify --deep
   sudo /mnt/data/nails deactivate
   ```

   `deactivate` stops every hidden program and powers the machine off. RAM
   keeps data for a while after that. Leave the machine off for a few minutes
   before you hand it over. The decoy boots afresh at the next power-on.

<details>
<summary><b>What <code>nails check</code> prints</b></summary>

<img src="docs/assets/screenshots/check.svg" alt="Terminal output of nails check as it was on 2026-10-26: each pre-flight check of that version with PASS, among them the platform row that names the detected release, the effective configuration, the decision for each decoy filesystem, nothing to review in the inherited decoy state, and a final Ready to activate line with 0 warnings" width="820">

Captured on 2026-10-26 from the `session-readme-captures` NixOS VM test (run
40383365802 of the E2E workflow), on a decoy set up as
[docs/decoy-requirements.md](docs/decoy-requirements.md) recommends; see
[docs/assets/README.md](docs/assets/README.md) for how each screenshot is made.
Checks added or changed since then are not in it: NAILS now prints more rows,
`kernel-version` among them, `host-tools` no longer asks for `ip`, and there is
no `network-tools` row any more.
The test VM also has an emulated IOMMU that remaps DMA, so `dma-protection`
passes there. It warns when the IOMMU is off or in passthrough, or when a
Thunderbolt or USB4 controller reports no DMA protection, and with Linux 5.14 or
newer also when an IOMMU group is identity-mapped. A device the IOMMU leaves out
entirely, such as an integrated GPU excluded with `igfx_off`, has no group and is
not seen. The
[operator guide](docs/operator-guide.md#cold-boot-and-running-memory-attacks)
says how to turn the IOMMU on.

</details>

## The session lifecycle

```mermaid
flowchart LR
    D["Decoy<br/>plain decoy root"]
    H["Hidden session<br/>whole-root overlay,<br/>upper on the hidden volume"]
    O["Powered off<br/>RAM decays"]
    D -->|"nails activate<br/>(soft-reboot)"| H
    H -->|"nails deactivate<br/>(orderly stop, power-off)"| O
    H -->|"nails emergency<br/>(kill everything, power-off)"| O
    D -.->|"entry fails at the switch<br/>(power-off)"| O
    O -->|"power on<br/>(fresh boot)"| D
    D -.->|"nails recover<br/>(after an interrupted activation)"| D
```

| Step | Runs on | What happens | What you see |
|---|---|---|---|
| `activate` | the decoy | Pre-flight checks, a read-only residue baseline of the decoy (report on the hidden volume), the root overlay at `/run/nextroot`, on NixOS the hidden system built into the overlay, then the soft-reboot. Ctrl+C before the switch rolls everything back. | Progress and a summary, then your terminal closes and the screen shows a text console for a few seconds. The hidden session starts at its own login screen; a display manager set to log an account in automatically logs it in again. |
| `deactivate` | the hidden session | Refuses while a program blocks shutdown. Otherwise it records the session as ended and starts an orderly power-off: every hidden program stops, every filesystem is unmounted, the hidden volume's mappings are removed, and the machine turns off. | Programs close as at a shutdown, then the machine turns off. |
| `emergency` | the hidden session | Kills every interactive shell, enqueues the power-off, then kills every hidden program at once (`cgroup.kill`), all but the emergency command itself and the service manager's own units. It acts immediately; `--countdown` adds an abortable wait. `--reboot` reboots fully through the firmware instead. When the power-off cannot be enqueued, it asks the kernel directly. | The machine turns off within seconds. |
| `recover` | the decoy | Removes what an interrupted activation left in `/run` and resets the state. Never reboots. | A short report. |

Activation logs you out, and every ending powers off. Save your work first.

If the last step before the switch cannot do its work, the machine powers off
instead of entering the hidden session. The screen gives no reason. `nails
status` shows it once you open the hidden volume again. A failure before that
step can read the session plan keeps no reason.

<img src="docs/assets/screenshots/activate.svg" alt="Terminal output of nails activate: the residue baseline line with no known residue, Hidden session prepared in 0.8s with no pre-flight warning, the decoy filesystems that are overlaid, and the soft-reboot notice" width="820">

<details>
<summary><b>What <code>nails status --json</code> reports in the hidden session</b></summary>

<img src="docs/assets/screenshots/status-json.svg" alt="The data object of nails status --json in the hidden session: place hidden, attention null, the hidden system path, the overlaid mounts, the masked boot-loader and root-filesystem units, and the last activation's duration" width="820">

`place` says where the machine is (`decoy`, `hidden` or `activating`, or
`unknown`, next to an error, when reading the state file was refused, so no
report could be built), and `attention` names the one thing that needs you,
such as `interrupted`, `no_way_back` (a hidden root without its session plan,
the name kept from older releases) or `record_unreadable`, or is `null`. The
object is the `data` of a one-line versioned envelope (`schema_version` 2);
[Commands](#commands) describes the envelope and the exit codes, and
[docs/schemas/](docs/schemas/) has a schema per command.

</details>

## Safety notes

- **NAILS does not mount, unlock or protect the hidden volume.** That is your
  backend's job, and so is its deniability.
- **Run it by its full path on the hidden volume** (`sudo /mnt/data/nails ...`).
  Never put a copy, symlink or `PATH` entry on the decoy: the binary holds
  identifiable strings that survive deletion.
- **The hidden volume must stay mounted for the whole session.** It is
  kernel-managed for that reason: a FUSE mount dies with the programs at the
  soft-reboot.
- **Every session ends in a power-off.** A hidden session never goes back to
  the decoy. `deactivate`, `emergency`, the backend watcher and the window's
  Emergency control all power the machine off, and so does a switch that
  hangs for 30 minutes. The kernel's memory, its log, its network state and
  its process counter end with it, and the decoy boots afresh at the next
  power-on. RAM keeps data for a while after the power-off: leave the machine
  off for a few minutes before you hand it over. A warm reboot
  (`emergency --reboot`) does not clear RAM. See the
  [operator guide](docs/operator-guide.md#how-it-works).
- **Do not suspend during a session.** Suspend keeps the whole hidden session
  and the volume key in RAM. Set the lid switch to `lock` and
  consider `sleep_policy` (see [docs/configuration.md](docs/configuration.md#sleep-policy)).
- **Do not start the decoy's sync and account clients** in the hidden session
  for sensitive work: what they send stays on the remote side, and a decoy client
  can pull it back after the session. See the
  [operator guide](docs/operator-guide.md#remote-state-and-sync-clients).
- **A clean `nails verify` is evidence, not proof.** It checks for known
  artifacts and lists what it did not check.
- **Panic button:** bind a key to a root-owned unit that runs the RAM
  copy, `/run/overlay-runtime/control emergency --poweroff`, never the binary
  on the hidden volume, and powers off when that fails. Define it only in the
  hidden configuration, and never give the binary a passwordless `sudo` rule.
  See the
  [operator guide](docs/operator-guide.md#panic-switch).

<details>
<summary><b>Hidden-volume space, copy-up and shadowed decoy updates</b></summary>

The hidden root's upper persists across sessions. OverlayFS copies a decoy file
into the upper **in full** the first time it is written, truncated or
re-chmod/chowned, so the first write to a large file (the Nix database, a browser
profile, a VM image) can stall on a slow or encrypted backend, and the upper only
grows. On NixOS the first entry also copies the hidden system's whole closure
onto the hidden volume, which can take several GB and minutes. A file copied up
earlier also **shadows** later decoy updates of that file: after a decoy package
upgrade or rebuild, the hidden session still sees its own older copy.

- watch free space with `df -h /mnt/data`; `nails check` fails when it drops
  below `minimum_space_mb`;
- run `nix-collect-garbage -d` and clear caches **inside** the hidden session;
- from the decoy, `sudo /mnt/data/nails discard <PATH>` deletes a path's
  hidden copy so the decoy's own files show through again (it asks first, and is
  refused in the hidden session).

See [the operator guide](docs/operator-guide.md#copy-up-cost-and-shadowed-decoy-updates).

</details>

<details>
<summary><b>Troubleshooting</b></summary>

In the hidden session the way out is `deactivate`, then `emergency`, then the
power button. Each ends in a power-off. A power-off is always safe: nothing of
the session is installed on the decoy and everything NAILS puts in `/run` is
gone at power-off.

| Situation | What to do |
|---|---|
| `nails check` fails | Read the `->` hint under each failing check; it names the fix. |
| Activation was interrupted (killed, crashed) | `nails status` exits 7 and says to run `nails recover`. Run it on the decoy. Ctrl+C during activation rolls back by itself. |
| `deactivate` refuses or fails | Run `nails emergency`. |
| The hidden session hangs | Switch to a text console (Ctrl+Alt+F2), log in and run `nails emergency`. A stuck service can delay `deactivate` by up to 90 s; `emergency` does not wait. |
| The hidden volume failed (USB pulled, I/O errors) | Run the RAM copy activation left behind: `sudo /run/overlay-runtime/control emergency`. Power off if that does not respond. |
| The hidden volume is full | Free space inside the session, or deactivate and `discard` a large path from the decoy. Never delete files out of the upper by hand. |
| Power loss or crash | The decoy boots normally. If `nails status` reports a mismatched state, run `nails recover` once. |
| The machine turned off during `activate` | The last step before the switch refused the entry. Boot the decoy, open the hidden volume and run `nails status`: it names the reason. |

The full runbook, including cleaning up by hand when `recover` cannot run, is in
[the operator guide](docs/operator-guide.md#when-things-go-wrong).

</details>

<details>
<summary><b>FAQ</b></summary>

**Does NAILS hide that a hidden volume exists?** No. That depends on the backend:
VeraCrypt's own claim is conditional — it should be impossible to prove a hidden
volume exists *if* VeraCrypt's requirements are followed, and its documentation
notes that multiple disk snapshots over time, wear-levelling or TRIM can still
betray one — while a LUKS volume is visibly an encrypted volume. NAILS adds
nothing to the backend's claim. It keeps the *session* off the decoy.

**Can I keep working on the decoy while the hidden session runs?** No. Only one
of them runs at a time. Activation logs you out of the decoy, and the session
ends in a power-off.

**Why does it need a soft-reboot?** Every process of the hidden session then
starts inside the overlay, so there is nothing on the decoy side to find,
restart or kill. The older design that overlaid a running system directory by
directory could miss a writer silently; see
[the architecture overview](docs/architecture.md#why-one-overlay-over-the-whole-root).

**Does the hidden session get its own account?** Not yet. By default it runs as
the decoy user in the decoy home seen through the overlay; the `fresh-home`
persona gives it an empty home instead. See
[persona modes](docs/configuration.md#persona-modes).

**Does it work on a persistent decoy?** Only with `--allow-persistent-decoy`,
and then the decoy's journal records the soft-reboot and the activation
command, tuned logging to a file records them in its log, an armed kdump can
write a crashed session's memory to the decoy disk, and unattended-upgrades
set to install at shutdown installs the pending updates there at every
activation. Prefer an amnesic decoy.

**How do I know it works on my machine?** Run `nails rehearse` (plant a canary in
a hidden session, then search the raw decoy disk for it) and
`nails verify --offline --examiner` against an image of the decoy. See
[the operator guide](docs/operator-guide.md#rehearsing-before-you-rely-on-it).

</details>

## Commands

The binary lives on the hidden volume, so every invocation uses its full path.
`sudo`'s `secure_path` does not include the hidden volume, so a bare
`sudo nails` would not resolve.

| Command | Where | Purpose |
|---|---|---|
| `init <PATH>` | decoy | Lay out a mounted hidden volume |
| `check` | decoy | Report readiness to activate, leaving no file or mount behind but in rare cases |
| `activate` | decoy | Soft-reboot into the hidden session |
| `deactivate` | hidden session | End the hidden session and power off |
| `emergency` | either | Kill the hidden session at once and power off (or reboot). On the decoy, remove an interrupted activation |
| `recover` | decoy | Remove what an interrupted activation left in `/run` |
| `status` | either | The live session, security posture and hidden-volume space |
| `verify` | hidden session | Scan for known artifacts (live, or `--offline` against a decoy image) |
| `rehearse` | both | Plant a canary in a hidden session, then scan the raw decoy disk for it |
| `discard <PATH>` | decoy | Delete a path's hidden copy from the hidden root's upper |
| `config path\|show\|validate` | either | Locate, inspect or check the configuration file |
| `completions <SHELL>` | either | Print a shell completion script |
| `gui` | hidden session | Open the window (preview, built only with the `gui` feature; see [docs/gui.md](docs/gui.md)) |

The full reference, generated from the code, is [docs/cli.md](docs/cli.md) (also
shipped as the `nails.1` man page).

The unreleased kexec preview (design A, see
[docs/kexec-preview.md](docs/kexec-preview.md)) is a program of its own,
`nails-kexec`, run from the volume as `sudo <volume>/nails-kexec <verb>`:

| Command | Where | Purpose |
|---|---|---|
| `init <flake directory>#<configuration>` | decoy | Install a NixOS configuration's system onto the volume |
| `init --clone [--with <directory>]...` | decoy | Copy this Debian, Ubuntu, Fedora or Arch system onto the volume |
| `check` | decoy | Report whether `activate` would go on, without entering |
| `activate [--kernel <release>]` | decoy | Close the volume, shut down and start the volume's system |
| `activate --cancel` | decoy | Unload a kernel an earlier entry left loaded and power off |
| `status` | either | The last entry and whether a kernel is loaded |
| `deactivate` | session | Power off through the orderly shutdown |
| `emergency` | session | Power off at once |
| `media` | session | List the disks and whether each is open to the session |
| `unfence <major>:<minor>:<diskseq>` | session | Open a disk plugged in during the session |

[docs/cli.md](docs/cli.md#nails-kexec-preview) has every verb.

<details>
<summary><b><code>nails -h</code></b></summary>

<img src="docs/assets/screenshots/help.svg" alt="Terminal output of nails -h: the command list and the global options" width="820">

</details>

<details>
<summary><b>Exit codes and JSON output</b></summary>

Every command returns one of these codes; scripts can rely on them.

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | The operation failed |
| `2` | Command-line usage error |
| `3` | The configuration file or environment was unusable |
| `4` | A pre-flight check refused the operation |
| `5` | The operation needs privileges it did not have |
| `6` | The on-disk state could not be trusted |
| `7` | A degraded or interrupted session, or an incomplete cleanup; `nails status` names the fix (usually `nails recover`) |
| `8` | The host is not one NAILS can operate on |
| `9` | Completed, but with a warning the caller should act on |
| `10` | `verify` found warnings |
| `11` | `verify` found critical artifacts, or `rehearse scan` found its canary |
| `130` | Cancelled: a declined prompt, or a signal (SIGINT/SIGTERM); an entry in progress is rolled back |

With `--json`, every command but `completions` writes exactly one line on
stdout, `activate` included: a stable envelope with `schema_version` (currently
`2`), the `command` name, an `ok` boolean that is `true` only for exit `0` or
`9`, and a typed `data` object, an `error` object, or both (a failed `activate`
still reports its data). An `error` has a snake_case `code`, a `message` that
may run to several lines, and `next`: the command to run next, without the
binary's path (`{"command": "recover"}`), or `null`. A cancel, whether a "no"
at a prompt or a Ctrl+C (or SIGTERM) that stops a command before its result,
reports the error `cancelled` (with no `data`) and exits `130`. A change that
cannot stop halfway (the end of a session, `recover`, the deletion of `discard`, an
activation past its point of no return) runs to its end and reports its result.
An internal error reports the error `internal_error` and exits `1`; one that
comes after the command printed its result leaves that envelope as it is, `ok`
included, and still exits `1`. Each command's schema is in
[docs/schemas/](docs/schemas/). A new schema version signals an incompatible
change.

</details>

<details>
<summary><b>Upgrading from an earlier release</b></summary>

Upgrade only while NAILS is inactive: end a 0.2 session with its own
`nails deactivate` (a reboot ends it too) before replacing the binary. This
release changes operator-facing interfaces, with no compatibility shim: convert
your setup before running the new binary.

- **Session mode.** The per-directory overlays (`/etc`, `/home`, `/var`, ...) are
  gone. The only mode is the whole-root session entered and left with a
  soft-reboot, which needs systemd 254 or newer. Besides NixOS, Debian 13,
  Ubuntu 24.04, Ubuntu 26.04 and, provisionally, the Cloud edition of Fedora 44
  and 45 are now supported as decoys, and a later Debian, Ubuntu or Fedora
  release runs with a warning. The hidden root's layers
  live under `<hidden-root>/root/` (among them `upper`, `work` and `mounts`);
  the uppers of the old mode (`<hidden-root>/<name>` and
  `<hidden-root>/.work`) are not read. Move what you need from them into the
  hidden session, then delete them. On NixOS the hidden hardware configuration
  moves to `<hidden-root>/root/upper/etc/nixos/`; run `nails init` again to
  place it.
- **NixOS flake decoys.** A decoy whose `/etc/nixos` is a flake needs a hidden
  flake: activation refuses to build the decoy's own flake, also when
  `nixos_flake` or `--nixos-flake` names it
  (`/etc/nixos#host`, the form 0.2's examples used, `path:/etc/nixos`,
  `git+file:///etc/nixos`, `path:/etc?dir=nixos` or a link to it) and when
  `<hidden-root>/nixos` is a link to it, because it would leave out the hidden
  module and the hidden hardware configuration. Write a self-contained flake
  in `<hidden-root>/nixos` that imports the hidden module
  (`<hidden-root>/config/nixos/configuration.nix`) and reads none of the
  decoy's files, write and lock it inside a hidden session
  (`activate --overlay-only` enters one), never on the decoy, and build it
  there with `nixos-rebuild build --flake <hidden-root>/nixos#<host> --impure`,
  `<host>` being the decoy's hostname; `nixos_flake` names such a flake
  elsewhere (see [How it works](docs/operator-guide.md#how-it-works) in the
  operator guide).
- **A volume of its own.** The hidden root must be a volume of its own. NAILS
  now refuses a root that 0.2 accepted: a folder (no mount point), a btrfs
  subvolume or bind of a folder of a filesystem the decoy uses, a logical volume
  in the decoy's volume group, an image file on a decoy filesystem, a hidden
  volume in a container file on any disk, a drive of its own included, an
  unencrypted filesystem or a bound folder of one straight on a partition of the
  decoy's disk, and an overlay, FUSE, network or ZFS filesystem. Move the hidden
  volume to a partition or a whole drive, behind LUKS or VeraCrypt where it
  shares a disk with the decoy (see
  [Where setup happens](docs/operator-guide.md#where-setup-happens) in the
  operator guide). An unprivileged `check` or `status` on a distribution whose
  `/etc/crypttab` only root can read gets `storage_unjudged` and logs to stderr
  only; run it with `sudo`.
- **Configuration format.** Configuration is strict TOML, in
  `config/nails.toml` next to the binary on the hidden volume. The new binary
  never reads the YAML file of 0.2 and does not warn about it: an unconverted
  setup runs with the defaults. Convert each key by hand (see
  [docs/configuration.md](docs/configuration.md)); the hidden volume's key is
  now `hidden_volume_root`, which you can leave unset to derive it from the
  binary's location. Unknown keys, wrong types and syntax errors are rejected
  with a one-line message, and so are the keys 0.3 dropped, those of the
  per-directory overlay mode among them; the changelog's "Removed" section
  lists every one.
  `nails init` writes a documented template, and
  `nails config show --example` prints every key.
- **Invocation.** Always run the binary by its full path on the hidden volume.
  No copy, symlink or `PATH` entry on the decoy is supported.
- **Flags and commands.** The output flags are global and accepted in any
  position, and the old per-command output flags are replaced by `--color`,
  `--ascii`, `--quiet`, `--verbose` and `--no-log-file`. `activate --flake` is
  now `--nixos-flake`, and `status -v` is now `status --details`. The flags of
  the live-overlay mode (the history, session, pivot and prompt options of
  `activate` and `deactivate`, and the countdown switch of `emergency`) and its
  notification command are removed; the changelog's "Removed" section names
  each of them.
- **Confirmation.** `activate` and `deactivate` now ask for confirmation, and
  without a terminal they refuse with exit 2 (`needs_confirmation`); 0.2
  skipped the prompt unless `--interactive` was given. Add `-y` to every
  script, keybinding or unit that runs them; `emergency` never prompts.
- **Exit codes and JSON.** The process returns the documented exit codes, and
  `--json` prints one versioned envelope per command (`schema_version = 2`).
  Scripts written for version 1, which the 0.3.0 release candidates printed,
  must be updated: `status` reports `place` and `attention` instead of
  `posture`, `session`, `state` and `state_source`; an error carries a typed
  `next` instead of `hint`; `ok` is `true` only for exit 0 or 9; and a "no"
  at a prompt exits 130 instead of 1. `activate` prints one envelope instead
  of a progress line and a result line: the fields of that result line other
  than `schema_version`, `command`, `ok` and `type` (`status`, `duration`,
  `filesystems`, `masked_units`, `message` and the rest) are now under
  `data`, and `type` is gone. A failure that version 1 gave the `status`
  `error` now carries an `error`, whose `code` names the cause (`not_ready`
  for a refused pre-flight check), and `data` with the `status` `failed`; a
  cancel, which version 1 gave the `status` `cancelled`, is the error
  `cancelled` with no `data`.
- **State schema.** `state.json` carries a `version` field. The states are
  `Inactive`, `Active` and `Degraded`; `nails status` reads the live session from
  the mount table and the session plan in `/run`, because a soft-reboot keeps the
  boot ID. The new binary cannot verify a state file that 0.2 wrote: `status`
  reports the state as unknown and `activate` refuses (exit 6) until you delete
  the file, from a clean inactive system; do not hand-edit it.

The release changelog mirrors these notes under its "Upgrade notes" heading; keep
[CHANGELOG.md](CHANGELOG.md) and this section in step when cutting a release.

</details>

## Documentation

The full index is [docs/README.md](docs/README.md). The essentials:

- [Operator guide](docs/operator-guide.md): the whole workflow by where each step
  runs, the recovery runbook and the honest limits
- [Threat model](docs/threat-model.md): adversary, assumptions, residual channels
- [Decoy requirements](docs/decoy-requirements.md): what the decoy must and must
  not keep, per platform
- [Storage backends](docs/backends.md): which backends work and the hazards of each
- [Configuration](docs/configuration.md) and [CLI](docs/cli.md) reference
- [The window](docs/gui.md): every page of the GUI (preview)
- [Verify a release](docs/verify-release.md)
- [Kexec preview install](docs/kexec-install.md): per-distribution steps for the unreleased kexec entry, and [its refusals](docs/kexec-refusals.md) with each fix
- [Architecture](docs/architecture.md): why the session takes the whole root,
  the crates and the runtime layers
- [Project site](https://nails.run), [changelog](CHANGELOG.md),
  [roadmap](ROADMAP.md)

## Development

NAILS is a Cargo workspace of seven crates (the `nails` binary and six
libraries); [docs/architecture.md](docs/architecture.md) shows how they fit
together.

<details>
<summary><b>Developer quick start</b></summary>

```bash
git clone https://github.com/WitteShadovv/nails.git
cd nails
nix develop          # the pinned toolchain and every tool the checks use
just check           # formatting, lints, file sizes and the tests
nix flake check      # Nix, shell and workflow linters (no VM tests)
nix build .#e2e.session-lifecycle --no-link -L   # one NixOS VM test (needs KVM)
```

- [CONTRIBUTING.md](CONTRIBUTING.md): setup, conventions, sign-off
- [Development guide](docs/development-guide.md) and
  [testing strategy](docs/testing-strategy.md)
- [VM test suite](nix/e2e-tests/README.md) and [CI](docs/ci.md)
- [Releasing](RELEASING.md)

</details>

## Related projects

- **NAILS** (this repository) is the CLI and workflow for running a hidden session
  over an existing decoy system you operate.
- **[NAILS OS](https://github.com/WitteShadovv/nails-os)** is a separate
  installable NixOS distribution with its own live ISO, installer, persistence
  model and system-level security design. Its root is a tmpfs, and NAILS needs
  a decoy root on a block device (the `decoy-root` check), so NAILS does not run
  on NAILS OS.

They are related, but not interchangeable, and do not share the same installation
or threat-model boundaries.

## Project status

NAILS is actively maintained and released as **alpha** software.

- Interfaces and operator workflows can still change between alpha releases.
- Use it only after testing your exact hardware, storage backend, activation path
  and recovery procedure.
- Security claims are bounded by the documented threat model and by the checks
  you run on your own setup.
- How releases are produced, numbered and verified: [RELEASING.md](RELEASING.md).

Policies: [contributing](CONTRIBUTING.md) · [security](SECURITY.md) ·
[support](SUPPORT.md) · [code of conduct](CODE_OF_CONDUCT.md) ·
[code owners](CODEOWNERS)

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
