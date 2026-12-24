# Installing the kexec entry

This guide installs the kexec entry (`nails`) on each distribution it
supports, from an empty disk to the first session. The kexec entry is an
unreleased **preview**: no release contains it, and it makes no safety claim.
What NAILS claims is in the [threat model](threat-model.md), which describes
the released tool only. How the entry works and what it does not cover is in
[the kexec preview](kexec-preview.md). Every refusal you can meet on the way,
with its fix, is in [kexec-refusals.md](kexec-refusals.md).

| Decoy | How the volume's system is made | Section |
|---|---|---|
| NixOS | `init <flake>#<configuration>`: a NixOS configuration of its own | [NixOS](#nixos) |
| Debian 13 | `init --clone`: a copy of the running system | [Debian 13](#debian-13) |
| Ubuntu 24.04, 26.04 | `init --clone` | [Ubuntu](#ubuntu-2404-and-2604) |
| Fedora 44, 45 | `init --clone` | [Fedora](#fedora-44-and-45) |
| Arch | `init --clone` | [Arch](#arch) |

Image-based systems (Fedora Silverblue, Kinoite, CoreOS, bootc images) cannot
be cloned (`clone-image-based`).

In the commands, `/dev/sdX2` stands for the partition (or whole disk) of the
volume, `data` for its mapping name and `/mnt/data` for its mount point. Keep
names neutral and set no file system label. Type the commands with shell
history off (`set +o history` in bash).

## The steps in short

1. Prepare the computer's firmware ([The computer](#the-computer)).
2. Prepare the decoy as its section below says, and restart it.
3. Make the volume, unlock it and mount it ([The volume](#the-volume)).
4. Put both programs on it ([The programs](#the-programs)).
5. Run `init` (NixOS) or `init --clone` (the others).
6. Write the volume's settings file if your disk needs it
   ([The settings file](#the-settings-file)).
7. Run `check`, then `activate` ([The first entry](#the-first-entry)).

## Every distribution

### The computer

`activate` reads the hardware. These are the firmware settings and hardware
it needs; the identifier is what it prints when one is missing.

- **IOMMU on** (`iommu-off`). Turn on VT-d (Intel) or the IOMMU (AMD) in the
  firmware, and add `intel_iommu=on` (Intel) or `amd_iommu=force_isolation`
  (AMD) to the decoy's kernel command line. Do not use `iommu=pt` or
  `iommu.passthrough=1`. Each distribution's section shows where the word
  goes. A computer with AMD graphics also needs a decoy kernel older than
  Linux 7.4, the long-term 6.18 or 6.12 for one: from 7.4 on the kernel
  leaves those graphics out of the IOMMU whatever the word says
  ([why](kexec-preview.md#how-the-entry-ends)).
- **ACPI ERST off** (`crash-collector`), on firmware that has the table
  (`ls /sys/firmware/acpi/tables/ERST` finds it; servers and some desktops).
  The kernel writes the record of a fatal machine check into it, so add
  `erst_disable` to the decoy's kernel command line. Each distribution's
  section shows how.
- **A display that can start again warm.** When only the NVIDIA GPU drives the
  displays (`display-nvidia-only`), set the firmware to hybrid or integrated
  graphics, or connect the display to other graphics. An AMD Raven, Raven2,
  Dali or Picasso APU (Ryzen 2000 and 3000 laptops, Ryzen 2200G to 3400G
  desktops; `display-no-reset`) cannot run the entry at all.
- **No hardware watchdog left running** (`hardware-watchdog`, `watchdog`):
  `RuntimeWatchdogSec=off` in systemd's settings, or the watchdog disabled in
  the firmware.
- **No Intel VMD** driving other disks while the volume's disk is not behind
  it (`vmd`): turn VMD off in the firmware.
- **No firmware event log in flash** (`firmware-log`). Machines whose firmware
  logs every boot to flash (coreboot's event log, Google's GSMI) are not
  supported. On Dell, HP, Lenovo and Chrome OS machines `activate` adds a note
  that the firmware may keep its own record.
- **No management controller** (`management-log`), or one whose log you accept in
  the settings file. Servers have one (IPMI), and it logs every start and
  power-off with the time.
- **No other removable media** at the entry (`storage-attached`): unplug USB
  sticks, memory cards and other disks, and eject discs. The volume's own disk
  may be a USB disk, but not one behind Thunderbolt or USB4 (`disk-tunnel`).
- **NVMe drives without a persistent event log**, or whose log you accept
  (`drive-log`, see [The settings file](#the-settings-file)). Every NVMe drive
  in the computer counts, not only the volume's: each logs the power cycles of
  a session. Other NVMe drives
  beside the volume's are kept from every driver in the session; one that
  cannot be kept apart, such as one behind VMD, is refused (`nvme-other`).

### The volume

The volume is an empty ext4 file system on dm-crypt over a partition or a
whole disk, with nothing else between (`stack-not-crypt`). Do not allow
discards on it (`backend-detect`). With LUKS2:

```bash
sudo cryptsetup luksFormat --type luks2 /dev/sdX2   # erases /dev/sdX2
sudo cryptsetup open --disable-keyring /dev/sdX2 data
sudo mkfs.ext4 /dev/mapper/data
sudo mkdir -p /mnt/data
sudo mount /dev/mapper/data /mnt/data
```

`--disable-keyring` keeps the key out of the kernel keyring, which `init`
refuses (`crypt-keyring`). A volume opened later without it, as a desktop's
disk tool opens it, needs no new `open`: `activate` runs the
`cryptsetup refresh --disable-keyring` itself on your terminal and asks for the
passphrase.

A LUKS volume keeps its header at the start of its partition, where anyone who
reads the disk sees it, and `activate` refuses it (`visible-header`) until the
settings file accepts it. A VeraCrypt volume, plain dm-crypt and a LUKS volume
with its header kept apart have no such header. The cipher must be one the
entry carries, such as LUKS2's default `aes-xts-plain64`, with no integrity
layer (`crypt-cipher`, `crypt-feature`, `crypt-iv`). Other volume types are in
[backends.md](backends.md).

### The programs

The release archive holds both programs, `nails` and `nails-init`. Download and
verify it as [verify-release.md](verify-release.md) says, not on the decoy, then
unpack the two straight onto the mounted volume:

```bash
release=nails-<version>-x86_64-unknown-linux-musl
sudo tar -xzf /path/to/verified/$release.tar.gz -C /mnt/data \
  --strip-components=1 $release/nails $release/nails-init
```

Built from source on another machine or in a hidden session,
`nix build .#nails-release` makes the same archive. They must come from one build (`init-version`), and
`nails-init` must be beside `nails` (`init-missing`). Root must own
them, and nobody else may be able to write them or a directory above them:
`tar`, run as root, gives them that owner and mode.

To check, install and enter from the window instead of a terminal, the
window's folder `gui/` goes on the volume's top too:
[Installing the window](gui.md#installing-the-window) has the command, and
`nails gui` finds the window there.

Always run `nails` from its own file on the mounted volume, by its path,
as root (`binary-location`, `volume-mount`). Run it from a terminal of a local
login, a text console or ssh, not from a service or a container (`unit`,
`pid-namespace`). Under `systemd-run -t`, and under `run0` where it opens no
login session, the shell runs as a service and is refused; start it with
`systemd-run --scope` instead.

### Sharing a volume with the engine

`init` puts both programs in place in the volume's system and leaves
`/mnt/data/nails` as a link to the program, so the same path works before and
after it, and `/nails` is the program in the session. If something else is at
`/mnt/data/nails`, `init` refuses (`init-link-taken`). The engine of the
soft-reboot entry had that path: copying the new `nails` there replaces it
([migration.md](switch/migration.md)).

## What the decoy needs

The decoy must keep no record of the entry on its own disk. `activate` makes
these checks while the volume is still open, and none of them has an override.
[decoy-requirements.md](decoy-requirements.md) explains each rule; the
distribution sections below give the commands.

- **No log on a disk.** journald keeps its journal in RAM
  (`Storage=volatile`; `log-journal`). No syslog daemon and none of its sockets
  (`log-syslog`), no audit daemon (`log-audit`), no process accounting and no
  atop daemon (`log-accounting`), and no tuned that writes its own
  log file (`decoy-persistence`). The journal, the syslog daemon, the audit
  daemon and the accounting must be set so before you unlock the volume: change them, restart, and
  unlock only after that.
- **No record of the terminal** (`terminal-recorded`): no sudo I/O logging
  (`log_input`, `log_output`) and no `script`, tlog or other recorder. NAILS
  asks this before it prints anything else.
- **No crash dump on a disk.** kdump off and no crash kernel loaded
  (`decoy-persistence`, `crash-kernel`). No apport running, no kerneloops while
  every user may read the kernel log, and no abrt that does not stop
  (`crash-reporter`). Core dumps set to `Storage=none` and `ProcessSizeMax=0`;
  `decoy-persistence` warns otherwise.
- **No disk swap and no hibernation** (`swap`). zram swap is fine.
- **No locate database run** (`locate-database`): plocate, mlocate or another
  updatedb removed, or its timer and service masked.
- **No update at shutdown.** unattended-upgrades must not install at shutdown
  (`decoy-persistence`), and no run may be in progress (`unattended-upgrade-run`,
  wait for it). No offline update may be pending when you clone (`clone-busy`).
- **No kexec of its own.** No `LOAD_KEXEC=true` in `/etc/default/kexec`
  (`load-kexec`), no `kexec_load_disabled` and no load limit (`kexec-disabled`,
  `kexec-limit`), and systemd's `kexec.target` and `systemd-kexec.service` not
  masked (`kexec-target`).
- **No record of smartd's** (`smartd-log`): no attribute log, saved state or
  JSON state in `/var/lib/smartmontools`, and no running smartd that writes one.
  Debian's and Ubuntu's smartd writes both by default: start it with `-A -` and
  `-s -`, or disable it.
- **No fapolicyd** (`fapolicyd`), off for good before you unlock the volume.
- **Nothing that watches the volume's files** (`watch-mark`): close file manager
  windows on the volume and stop indexers that look into it.
- **No saved disk passphrase** in a GNOME keyring or KWallet (`secret-store`):
  never let the desktop "remember" the volume's passphrase.
- **A hardware clock nothing else holds** (`clock`): no `hwclock` running and no
  clock sync writing the RTC at the entry. If you switch the hardware clock
  between UTC and local time, restart once before the entry.
- **No program blocking shutdown** (`shutdown-blockers`): `systemd-inhibit --list`
  names it.
- **A shell that writes no command as it starts it**
  (`incremental-history-flush`): no `INC_APPEND_HISTORY` in zsh, no
  `history -a` or `history -w` in bash's `PROMPT_COMMAND`.
- **The volume mounted once**, read-write, from its own crypt layer
  (`hidden-volume`, `unreadable`), and no read-write outer volume of the same
  device (`outer-volume`).

## NixOS

### The decoy

Add this to the decoy's configuration, rebuild and restart (use
`amd_iommu=force_isolation` on AMD):

```nix
{ lib, ... }:
{
  # erst_disable: only needed with an ERST table, harmless without one
  boot.kernelParams = [ "intel_iommu=on" "erst_disable" ];
  services.journald.settings.Journal.Storage = "volatile";
  systemd.coredump.settings.Coredump = { Storage = "none"; ProcessSizeMax = 0; };
  swapDevices = lib.mkForce [ ];
}
```

Leave `services.rsyslogd`, `services.syslog-ng`, `security.auditd`,
`services.tuned`, `services.locate` and `boot.resumeDevice` off. To turn a
running auditd off, set `security.auditd.enable = false`, run
`sudo auditctl --signal stop` and rebuild.

### The volume's system

The volume's system is a NixOS configuration of its own,
`nixosConfigurations.<name>` in a flake. Keep the flake on the volume, for
example in `/mnt/data/nixos`: on the decoy, a configuration for another system
points at that system. Let only root write it: whoever writes it decides what
runs as root in the volume's system. A flake on the decoy serves only to reuse
the decoy's own ordinary configuration, with nothing in it about NAILS or the
volume.

- `init` turns off the configuration's boot loader and initrd, and replaces its
  file systems and swap with the volume's root. It does not remove mount units,
  automounts or `/etc/crypttab` entries, and does not stop network mounts:
  take those out of the configuration.
- `init` turns off every timer, cron, fcron and at job of the configuration and
  names each. A configuration that turns one back on, or writes a timer as a
  raw unit, is refused.
- On a dual-boot computer whose hardware clock keeps local time, set the
  decoy's `time.hardwareClockInLocalTime` and `time.timeZone` in it too.
- Give no account a password in the configuration that you would mind being
  readable: the configuration's source is copied into the volume's store,
  readable by every user of the volume's system. `init` sets the passwords
  itself (below).

### Install it

If the volume's disk is an NVMe drive with a persistent event log, write the
`accept-drive-log` line first ([The settings file](#the-settings-file)):
`init` makes the drive check before it writes anything. Then:

```bash
sudo /mnt/data/nails init /mnt/data/nixos#<name>
```

`init` asks, before it builds, for a login password of the volume's system
for each account that logs in: root, every normal user and every user the
configuration gives a password. Type each twice at the prompt; do not pipe
them in, since a piped password lands in the shell's history and, through
`sudo`, in the decoy's journal. A password that opens any account of the
decoy is refused (`init-password`). The hashes go to
`/mnt/data/etc/nails/passwords/`, and the configuration's own password
settings for these accounts are replaced.

With `users.mutableUsers` on (NixOS's default), NixOS sets a password from
that file only when it creates the account, so a later `init` on a volume that
has booted once changes no password.

`init` builds the system into the volume's own Nix store, which needs room on
the volume (`init-space`). Every step of `init` can run again, so a stopped
`init` is repaired by running it again. The
window's page "Install the Volume's System" runs the same `init`.

## Debian 13

```bash
sudo apt install cryptsetup python3-gi
# IOMMU (AMD: amd_iommu=force_isolation)
sudo mkdir -p /etc/default/grub.d
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX intel_iommu=on"' |
  sudo tee /etc/default/grub.d/50-iommu.cfg
# ACPI ERST off, where /sys/firmware/acpi/tables/ERST exists
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX erst_disable"' |
  sudo tee /etc/default/grub.d/50-erst.cfg
sudo update-grub
# journal in RAM
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
sudo systemctl restart systemd-journald
# core dumps, where systemd-coredump is installed
sudo mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
```

python3-gi keeps unattended-upgrades' shutdown helper from writing two lines
to its log each time it starts. Then turn off what your install has; the table
in [kexec-refusals.md](kexec-refusals.md#debian-13) lists each case. Use the
distribution's generic kernel: cloud kernels build the NVMe driver in
(`kernel-storage`). Restart, unlock and mount the volume, put the programs on
it, then:

```bash
sudo /mnt/data/nails init --clone
```

[About `init --clone`](#about-init---clone) says what it copies.

## Ubuntu 24.04 and 26.04

Do everything in the Debian section except `init --clone`. A default Ubuntu
install also needs these:

```bash
sudo systemctl mask --now syslog.socket rsyslog.service
sudo systemctl disable --now apport.service          # crash reporter
sudo systemctl mask apport-coredump-hook@.service    # where systemd-coredump is installed
sudo systemctl disable --now kdump-tools             # where installed; armed by default from 24.10
sudo apt purge plocate                               # where installed
sudo swapoff -a                                      # and remove /swap.img from /etc/fstab
```

**Ubuntu 24.04 with its 6.8 kernel** keeps `pci_stub`, which the entry needs,
in `linux-modules-extra`. Install it for the running kernel before the clone,
so the copy has it too:

```bash
sudo apt install linux-modules-extra-$(uname -r)
```

Without it `activate` refuses (`module-missing`). The same holds for any other
module the refusal names: install the distribution's extra modules package for
that kernel. Ubuntu 26.04's kernel needs no extra package.

The clone refuses while snapd runs (`clone-busy`). Restart after the steps
above, then stop it for the copy:

```bash
sudo systemctl stop snapd.socket snapd.service
sudo /mnt/data/nails init --clone
```

## Fedora 44 and 45

```bash
sudo dnf install cryptsetup tar policycoreutils
sudo grubby --update-kernel=ALL --args=intel_iommu=on   # AMD: amd_iommu=force_isolation
# ACPI ERST off, where /sys/firmware/acpi/tables/ERST exists
sudo grubby --update-kernel=ALL --args=erst_disable
# journal in RAM (Fedora keeps it on disk by default)
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
sudo systemctl restart systemd-journald
# auditd (its unit refuses a plain `systemctl stop`)
sudo systemctl disable auditd.service
sudo systemctl mask auditd.service
sudo auditctl --signal stop
# core dumps
sudo mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
# sssd: a warning, not a refusal; skip this if you log in through a domain
sudo systemctl disable --now sssd.service sssd-kcm.socket
```

Remove plocate if installed (`sudo dnf remove plocate`). If tuned, firewalld
or ABRT are installed, see
[tuned, firewalld and ABRT](decoy-requirements.md#tuned-firewalld-and-abrt).
Fedora's swap on zram is in RAM and fine. Restart, then:

```bash
sudo /mnt/data/nails init --clone
```

SELinux stays enforcing: `init --clone` labels the copy with the copy's own
policy, through the decoy's `setfiles` (from `policycoreutils`). A copy whose
SELinux configuration it cannot read for certain is refused (`selinux`).

## Arch

```bash
sudo pacman -S --needed cryptsetup
# IOMMU with GRUB (AMD: amd_iommu=force_isolation). With another boot loader,
# add the word to its kernel options (systemd-boot: the options line of the
# entry in loader/entries).
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="/&intel_iommu=on /' /etc/default/grub
# ACPI ERST off, where /sys/firmware/acpi/tables/ERST exists
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="/&erst_disable /' /etc/default/grub
sudo grub-mkconfig -o /boot/grub/grub.cfg
# journal in RAM, core dumps off
sudo mkdir -p /etc/systemd/journald.conf.d /etc/systemd/coredump.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
sudo systemctl restart systemd-journald
```

Turn off any swap on a disk (`sudo swapoff -a` and its line in `/etc/fstab`),
and any syslog daemon, auditd or plocate you added
([kexec-refusals.md](kexec-refusals.md#arch)). Do not upgrade the kernel
between the restart and the clone: the copy needs the running kernel's
modules. Restart, then:

```bash
sudo /mnt/data/nails init --clone
```

The clone refuses while pacman's lock `/var/lib/pacman/db.lck` exists
(`clone-busy`). If no pacman runs, the lock was left by one that stopped
halfway: remove it.

Arch's kernel packages ship no kernel configuration, so the lockdown check
before the entry passes without one, and the session itself stops when the
kernel did not start the lockdown module.

## About `init --clone`

- It copies the running system once, after its checks: an empty volume
  (`clone-not-empty`), no disk swap (`swap`), no package manager at work and no
  offline update pending (`clone-busy`), no idle automount point where it reads
  (`clone-source`). Updates on the decoy later do not reach the copy; update
  it inside a session.
- It asks for one new password, twice, for root and every normal account. The
  decoy's passwords do not open the copy, and a new one that opens an account
  of the decoy is refused (`clone-password`). It asks before the copy, up to
  three times.
- Also before the copy, it refuses a system whose kernels do not start the
  lockdown module (`kernel-lockdown-lsm`) and a volume without room for the
  copy (`init-space`). When the volume has a visible LUKS or BitLocker header,
  it says what that shows and asks whether you accept it: `yes` writes
  `accept-visible-header` for you, and any other answer stops with nothing
  copied.
- During the copy it says every ten seconds how much is copied.
- Home directories start empty but for `/etc/skel`. `/opt`, `/usr/local` and
  `/var/lib/sss` are copied only when you ask: `--with /opt`,
  `--with /usr/local`, `--with /var/lib/sss`.
- `/etc` is copied without `fstab` and `crypttab`, so the copy has the decoy's
  host name, network settings and SSH host keys.
- On GNOME and KDE Plasma the copy shows a locked dark teal pattern on the
  desktop, the lock screen and the login screen, so you can tell it from the
  decoy at a glance.
- It boots locked down (`lockdown=integrity`), so modules from outside the
  kernel's package (DKMS, NVIDIA's) do not load in it.
- When it fails or you stop it after the copy began, make a new file system on
  the volume, which erases everything on it, put both programs back
  ([The programs](#the-programs)) and run it again.

## The settings file

The volume's settings live in `/mnt/data/etc/nails/kexec.conf`, one setting per
line. A line the program does not read is refused (`settings-line`).

| Line | When you need it |
|---|---|
| `accept-visible-header` | The volume is LUKS (or BitLocker) with its header on the disk (`visible-header`). |
| `accept-drive-log <serial>` | An NVMe drive of the computer, the volume's or another, keeps a persistent event log (`drive-log`); the refusal prints the line with the serial, one for each drive. |
| `accept-controller-log <uuid>` | The computer has a management controller, as servers do (`management-log`); the refusal prints the line with the computer's UUID. |
| `network tor` | A NixOS volume's system whose every connection goes through Tor ([the Tor mode](kexec-preview.md#the-tor-mode)); write it before `init`. |

On NixOS write the file before `init`. For a clone write it **after**
`init --clone`: the clone refuses a volume that already holds an `etc`
directory. `accept-visible-header` is there already when you typed `yes` to the
clone's question.

```bash
sudo mkdir -p /mnt/data/etc/nails
echo accept-visible-header | sudo tee -a /mnt/data/etc/nails/kexec.conf
```

## The first entry

Run the readiness report first. It makes every check `activate` makes before
the close and enters nothing; each refusal has a `fix:` line under it:

```bash
sudo /mnt/data/nails check
```

Fix what it refuses and run it again until it ends with `Ready`. Then:

```bash
sudo /mnt/data/nails activate
```

`activate` checks again, lists the start settings it will not carry over and
asks you to type `yes`. **The decoy then shuts down**: unsaved work in programs
that do not close cleanly is lost. A refusal before the final kernel load leaves
the decoy running, with the volume still open when it came before the close;
from that load on, any failure powers the computer off.

The first entry with a kernel and firmware is a trial: `activate` says so. If
the screen stays dark, wait: the computer turns off by itself within about ten
minutes. Do not hold the power button before that.

Inside the session, `/nails` is the program:

```bash
sudo /nails deactivate   # orderly power-off
sudo /nails emergency    # power off at once
```

The session ends only in a power-off, and the next power-on starts the decoy.
If an entry stopped halfway and `check` or `activate` reports a loaded kernel
(`kexec-loaded`), save your work, then run this. It asks for a `yes`, unloads
the kernel and powers the computer off at once:

```bash
sudo /mnt/data/nails activate --cancel
```

`sudo /mnt/data/nails status` shows the last entry and whether a kernel
is loaded.

## After an update

- **Outside lockdown** the entry boots the newest kernel on the volume, or the
  one `activate --kernel <release>` names (`kernel-release`).
- **Under Secure Boot or lockdown** the session runs the decoy's running
  kernel. After a kernel update on the decoy, the copy has no modules for it
  and `activate` refuses (`kernel-modules`): install that kernel in the
  volume's system, or start the decoy on a kernel the copy has.
- **A new `nails`** needs the `nails-init` of the same build beside it
  (`init-version`), and the volume's system must hold both, or `activate`
  refuses (`kernel-hook`). On NixOS copy both to `/mnt/data/` again, as in
  [The programs](#the-programs), and run `init` again. Use `tar`
  or `install`, not `cp`, which writes through the link `/mnt/data/nails`. For
  a copied system, put them in place yourself, on the decoy with the volume mounted:

  ```bash
  cd /mnt/data
  sudo install -m0755 /path/to/nails /path/to/nails-init usr/local/sbin/
  sudo install -m0755 /path/to/nails-init usr/lib/systemd/system-shutdown/nails-power-off
  sudo ln -sfn usr/local/sbin/nails nails
  sudo rm -f usr/local/sbin/nails-kexec   # the name of an earlier preview
  ```
