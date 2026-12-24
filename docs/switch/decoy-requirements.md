# Decoy requirements for design A

> **For the switch.** This page says what the decoy needs for design A, the
> entry by kexec (`nails-kexec`), as it is to stand once the switch commit
> makes it the default. Until that commit lands, design A is an unreleased
> preview that makes no safety claim, and the
> [decoy requirements](../decoy-requirements.md) of the soft-reboot entry are
> the ones that hold.

The commands for each distribution are in
[kexec-install.md](../kexec-install.md), and every identifier `activate` can
print, with its fix, in [kexec-refusals.md](../kexec-refusals.md). This page
says which rules apply under design A and why, and what the tests cover on
each distribution.

## Why the decoy matters less, and where it still does

Under design A the session never runs on the decoy's kernel and never mounts
a decoy disk. What the decoy can still record is what happens between the
moment you type `activate` and the kexec: the command in your shell and in
`sudo`'s logs, the volume held open and mounted, and the decoy's own orderly
shutdown. The decoy's rules are the ones that keep that window off its disk,
and the rules of the hardware the entry restarts warm.

A soft-reboot check is kept when the fact it guards can still cause a write
or a record on the decoy in that window. The kept checks are these:

| Check | Why it stays |
|---|---|
| `binary-location` | A program started from the decoy's disk stamps that file's access time. |
| `hidden-volume` | A second mount of the volume stays open to the decoy's desktop and indexers until the close. |
| `backend-detect` | The unmount can flush pending discards, and a trim timer can fire while the volume is open. |
| `outer-volume` | The decoy's shutdown flushes a read-write outer volume of the same device, which can write over the volume. |
| `decoy-persistence` | A persistent journal, syslog or audit log records `activate` and the shutdown; an upgrade set to install at shutdown runs then; a crash while the volume is open writes a dump. Its warnings stay too (core dumps, sssd, firewalld's log file, ABRT, sudo's log file and I/O logs). |
| `incremental-history-flush` | A shell that writes each command as it starts writes the `activate` line. |
| `locate-database` | An updatedb run while the volume is mounted writes the volume's names to the decoy. |
| `unattended-upgrade-run` | The shutdown makes a running upgrade stop and log that on the decoy's disk. |
| `swap` | A swap on the decoy's disks can take the pages of the process that holds the keys. |
| `shutdown-blockers` | A program that blocks the shutdown stops the restart after the volume is closed. |
| `tools` | The entry starts only `busctl` and `systemctl`, from the system's own directories. |

The other soft-reboot checks (among them `pending-offline-update`,
`sleep-policy`, `inherited-autostart`, `memory-wipe`, `dma-protection` and
`upper-fs-capability`) guard what happens while the decoy runs beside a
session, or what acts at the decoy's next boot, which the kexec replaces.
Design A does not make them. It has checks of its own where the
same concern remains: `iommu-off` for devices that can write memory, and
before its question `activate` names the programs of the volume's system
that may reach other machines.

## What the decoy must have

### Records

- **No log on a disk.** journald keeps its journal in RAM (`Storage=volatile`).
  No syslog daemon and none of its sockets, no audit daemon, no tuned that
  writes its own log file. Change these, restart, and unlock the volume only
  after that.
- **No crash dump on a disk.** kdump off and no crash kernel loaded; no
  apport, no kerneloops while every user may read the kernel log, no abrt that
  does not stop. Core dumps set to `Storage=none` and `ProcessSizeMax=0`.
- **No record of the terminal.** Remove every sudo I/O logging option
  (`log_input`, `log_output`, the `LOG_INPUT` and `LOG_OUTPUT` tags) from
  sudoers, and use no recorder such as `script` or tlog: `terminal-recorded`
  refuses them before anything else is printed. Remove `Defaults logfile=` too:
  it holds the `activate` command line, as the journal does, and
  `decoy-persistence` warns of it.
- **No disk swap and no hibernation.** zram swap is fine.
- **No locate database run**, no unattended upgrade at shutdown, none in
  progress at the entry.
- **No smartd attribute log**, and, until #424 lands, no smartd saved state
  file either: turn off smartd's `-A` and `-s` options. The state file
  records the drive's counters just before an entry.
- **No fapolicyd**, nothing that watches the volume's files, no saved disk
  passphrase in a GNOME keyring or KWallet.
- **A shell that writes no command as it starts it.** Type the commands with
  history off.

### Hardware

- **An IOMMU** on in the firmware and on the kernel command line
  (`intel_iommu=on`, on AMD `amd_iommu=force_isolation`), with no passthrough.
- **Graphics that start again warm**: not only an NVIDIA GPU driving the
  displays, and no AMD Raven, Raven2, Dali or Picasso APU.
- **No hardware watchdog** left running, and none kept armed across the
  restart.
- **No firmware event log in flash** (coreboot, GSMI).
- **No other removable media** at the entry, and the volume's disk not
  behind Thunderbolt or USB4.
- **A hardware clock nothing else holds**, kept in one convention (UTC or
  local time) since the last restart.

### The kexec itself

- Loading a kernel allowed (no `kexec_load_disabled`, no load limit), no
  kexec-tools that loads its own kernel at shutdown, and systemd's
  `kexec.target` and `systemd-kexec.service` not masked.
- systemd 254 or newer.
- `activate` started from a login on a console, over ssh, or from a terminal
  in a scope of its own, not from a service or a container.

### The volume

- dm-crypt over a partition or a whole disk, with nothing between, and ext4 in
  it. No discards, no integrity layer, no LRW mode.
- Opened with `--disable-keyring`, or from a terminal where `activate` can
  refresh it.
- A LUKS header on the disk only when you accept that it shows
  (`accept-visible-header`).
- No NVMe drive in the computer with a persistent event log, and no management
  controller, unless you accept its log (`accept-drive-log`,
  `accept-controller-log`).
- The two programs root's, from one build, beside each other on the volume.

## Per distribution

The tests below are VM cells of the kexec lane (`ci/kexec_distro.py`, and the
flow cells of [nix/kexec-tests](../../nix/kexec-tests/README.md)). Each runs
the distribution's cloud image, or for NixOS a test decoy, under QEMU. None
runs a desktop image yet, and none runs on real hardware.

### NixOS

The volume's system is a NixOS configuration of its own, which `init` builds
into the volume's Nix store. The decoy needs a volatile journal, no syslog,
audit, tuned or locate service, no `swapDevices`, discarded core dumps and
`intel_iommu=on` ([kexec-install.md](../kexec-install.md#nixos)).

What `init` asks of the configuration: no boot loader, initrd, etc overlay,
nixos-init, swap or specialisation, and no timer or cron job turned back on.
It does not remove mount units, automounts, `/etc/crypttab` entries or
network mounts from it: take those out yourself. The configuration's source
is copied into the volume's store, readable by every user of the volume's
system.

Covered: the flow cells run a NixOS decoy (LUKS2 and two VeraCrypt volumes,
on virtio, NVMe, USB and SATA), and the init cell `kexec-init-n1` runs the
real `init` and boots what it built.

### Debian 13

The volume's system is a copy of the running decoy (`init --clone`). Use the
distribution's generic kernel: cloud kernels build the NVMe driver in, which
the entry cannot keep unused (`kernel-storage`). Install `python3-gi`, which keeps
unattended-upgrades' shutdown helper from writing to its log as it starts
([kexec-install.md](../kexec-install.md#debian-13)).

Covered: `kexec-clone-d13` (clone and entry, the decoy's root judged during
the clone and from the kexec to the power-off) and `kexec-clone-d13-posture`
(the session's posture with power-profiles-daemon and UPower on the decoy).

### Ubuntu 24.04 and 26.04

As Debian, and a default install also needs rsyslog and `syslog.socket`
masked, apport off, kdump-tools off where installed (armed by default from
24.10), plocate removed and `/swap.img` removed. 24.04's 6.8 kernel keeps
`pci_stub` in `linux-modules-extra`: install it for the running kernel before
the clone. Stop snapd for the copy
([kexec-install.md](../kexec-install.md#ubuntu-2404-and-2604)).

Covered: `kexec-clone-u2404`, `kexec-clone-u2604`, `kexec-clone-u2604-sb`
(Secure Boot, the decoy in lockdown, the session on the decoy's own kernel),
`kexec-clone-u2404-upgrade` and `kexec-clone-u2604-load-kexec`. That a
default Ubuntu install is refused until it is prepared has no test of its
own yet.

### Fedora 44 and 45

Fedora keeps its journal on disk and runs auditd by default: make the
journal volatile and turn auditd off (its unit does not take a plain
`systemctl stop`), then
restart. Turn off kdump, sssd unless you log in through a domain, and core
dumps; remove plocate where installed; start tuned without its log file and
point firewalld's log away from a file. Fedora's zram swap is fine. Image-based
editions (Silverblue, Kinoite, CoreOS, bootc images) cannot be cloned
([kexec-install.md](../kexec-install.md#fedora-44-and-45)).

SELinux stays enforcing, and the clone labels the copy with its own policy.
One limit: in the copy, systemd-oomd and systemd-ssh-issue may not send to
the journal's socket where their domains enforce, so their log lines are
lost; a desktop copy will likely lose more of this kind.

Covered: `kexec-clone-f44` and `kexec-clone-f45` (SELinux enforcing, no
denial in the copy's boot but the named ones), each also ended with
`kexec -f` and `halt -f`, which must end in a power-off.

### Arch

The soft-reboot entry refuses Arch; design A supports it as a clone. Make the
journal volatile, turn core dumps off, remove any disk swap (the cloud image
has one) and any syslog daemon, auditd or plocate you added. Do not upgrade
the kernel between the restart and the clone, and remove pacman's
`db.lck` only when no pacman runs
([kexec-install.md](../kexec-install.md#arch)).

Arch's kernel is not locked down, even under Secure Boot; the clone boots
with `lockdown=integrity`, so modules from outside the kernel's package
(DKMS, `nvidia-open`) do not load in the session. Arch's systemd runs a
forced shutdown without a verb, and the power-off hook powers off for that
too.

Covered: `kexec-clone-arch`, ended with `systemctl reboot -f`, and
`kexec-clone-arch-kexec` and `kexec-clone-arch-halt`, ended with `kexec -f`
and `halt -f`. Each must end in a power-off.
