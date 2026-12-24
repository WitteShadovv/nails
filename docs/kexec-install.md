# Installing NAILS

This guide sets NAILS up on each distribution it supports, from an empty disk
to the first session. NAILS is alpha software and 0.4.0, which this guide is
written for, is not released yet: use a test computer. What it protects, and
what is still open, is in the [threat model](threat-model.md). The day-to-day
use is in the [operator guide](operator-guide.md), and every refusal you can
meet, with its fix, in [kexec-refusals.md](kexec-refusals.md).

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

On another computer, or on this one started from a live system:

1. Make the volume ([The volume](#the-volume)).
2. Get both programs and put them on it ([The programs](#the-programs)). For
   NixOS, write the volume's flake there too
   ([The volume's system](#the-volumes-system)).

On the computer you will use:

3. Prepare its firmware ([The computer](#the-computer)).
4. Prepare the decoy as its section below says, and restart it.
5. Unlock and mount the volume
   ([Opening the volume on the decoy](#opening-the-volume-on-the-decoy)).
6. Run `init` (NixOS) or `init --clone` (the others), and write the volume's
   settings file if your disk needs it: before `init` on NixOS, after
   `init --clone` on the others ([The settings file](#the-settings-file)).
7. Run `check`, then `activate` ([The first entry](#the-first-entry)).

## Every distribution

### The computer

`activate` reads the hardware. These are the firmware settings and hardware
it needs; the identifier is what it prints when one is missing.

- **IOMMU on** (`iommu-off`). Turn on VT-d (Intel) or the IOMMU (AMD) in the
  firmware, and add `intel_iommu=on` (Intel) or `amd_iommu=force_isolation`
  (AMD) to the decoy's kernel command line. Do not use `iommu=pt` or
  `iommu.passthrough=1`. Each distribution's section shows where the word
  goes. A computer with AMD graphics also needs a kernel older than Linux 7.4 in
  the decoy and in the volume, the long-term 6.18 or 6.12 for one: from 7.4 on the kernel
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
whole disk, with nothing else between (`stack-not-crypt`), and not in a
container file or on software RAID (`stack-disk`). Do not allow discards on it
(`backend-detect`).

**Once, on another computer** or a live system, never on the decoy, where making
it leaves traces ([why](operator-guide.md#where-setup-happens)). With LUKS2:

```bash
sudo cryptsetup luksFormat --type luks2 /dev/sdX2   # erases /dev/sdX2
sudo cryptsetup open /dev/sdX2 data
sudo mkfs.ext4 /dev/mapper/data                     # erases the volume
sudo mkdir -p /mnt/data
sudo mount /dev/mapper/data /mnt/data
```

Leave it mounted for the next step. Never run this block again: it erases the
volume. To open the volume later, use the commands of
[Opening the volume on the decoy](#opening-the-volume-on-the-decoy).

A LUKS volume keeps its header at the start of its partition, where anyone who
reads the disk sees it, and `activate` refuses it (`visible-header`) until the
settings file accepts it. A VeraCrypt volume, plain dm-crypt and a LUKS volume
with its header kept apart have no such header. The cipher must be one the
entry carries, such as LUKS2's default `aes-xts-plain64`, with no integrity
layer (`crypt-cipher`, `crypt-iv`, `stack-not-crypt`). Other volume types are in
[backends.md](backends.md).

### The programs

NAILS is two programs, `nails` and `nails-init`. Get them on another computer
or a live system, never on the decoy: a deleted copy can be recovered. The
release archive holds both. Until 0.4.0 is released you have to build it, which
needs an x86-64 Linux computer with `git` and [Nix](https://nixos.org/download/):

```bash
git clone --branch next https://github.com/WitteShadovv/nails.git
cd nails
nix --extra-experimental-features 'nix-command flakes' build .#nails-release -o out
```

`out/` then holds the archive a release will have. For a downloaded one, follow
[verify-release.md](verify-release.md) first.

If you made the volume on a different computer than the one that builds, carry
the volume's disk or the archive over, but not by way of the decoy.

Unpack the two programs straight onto the top of the mounted volume:

```bash
release=nails-<version>-x86_64-unknown-linux-musl
sudo tar -xzf out/$release.tar.gz -C /mnt/data \
  --strip-components=1 $release/nails $release/nails-init
```

They must come from one build (`init-version`), and `nails-init` must be beside
`nails` (`init-missing`). Root must own them, and nobody else may be able to
write them or a directory above them: `tar`, run as root, gives them that owner
and mode.

For a NixOS decoy, write [the volume's flake](#the-volumes-system) now too, while
the volume is mounted here. Then close the volume:

```bash
sudo umount /mnt/data
sudo cryptsetup close data
```

`init` later moves both into the volume's system and leaves `/mnt/data/nails` as a
link, so the same path works before and after it.

### Opening the volume on the decoy

Each time, on the prepared and restarted decoy, with shell history off:

```bash
sudo mkdir -p /mnt/data
sudo cryptsetup open --disable-keyring /dev/sdX2 data
sudo mount /dev/mapper/data /mnt/data
```

`--disable-keyring` keeps the key out of the kernel keyring, which `init`
refuses (`crypt-keyring`). If a desktop's disk tool opened the volume without
it, `activate` runs `cryptsetup refresh --disable-keyring` itself on your
terminal and asks for the passphrase.

**Does this computer fit?** You can ask before you install a system:
`sudo /mnt/data/nails check` looks at the IOMMU, the display, the disks and the
decoy already now. It still refuses for the missing system.

The window is optional. Its folder `gui/` goes beside `nails`:
[Installing the window](gui.md#installing-the-window) has the command.

Always run `nails` from its own file on the mounted volume, by its path,
as root (`binary-location`, `volume-mount`). Run it from a terminal of a local
login, a text console or ssh, not from a service or a container (`unit`,
`pid-namespace`). Under `systemd-run -t`, and under `run0` where it opens no
login session, the shell runs as a service and is refused; start it with
`systemd-run --scope` instead.

If the volume still holds the engine of a release before 0.4.0, follow the
[migration guide](migration.md): the new `nails` takes the old one's place. If
anything else is at `/mnt/data/nails`, `init` refuses (`init-link-taken`).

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
- **No disk swap and no hibernation** (`swap`): no swap on a disk, no `resume=` on
  the kernel command line and no resume device (`/sys/power/resume` reads
  `0:0`). zram swap is fine.
- **No locate database run** (`locate-database`): plocate, mlocate or another
  updatedb removed, or its timer and service masked.
- **No update at shutdown.** unattended-upgrades must not install at shutdown
  (`decoy-persistence`), and no run may be in progress (`unattended-upgrade-run`,
  wait for it). No offline update may be pending when you clone (`clone-busy`).
- **No kexec of its own.** No `LOAD_KEXEC=true` in `/etc/default/kexec`
  (`load-kexec`), no `kexec_load_disabled` and no load limit (`kexec-disabled`,
  `kexec-limit`), and systemd's `poweroff.target` and `systemd-poweroff.service`
  not masked (`kexec-target`).
- **systemd 254 or newer** (`systemd-version`). `init` refuses an older one too.
- **No record of smartd's** (`smartd-log`): no attribute log or saved
  state in `/var/lib/smartmontools`, and no running smartd that writes one.
  Debian's and Ubuntu's smartd writes both by default. Start it with `-A -` and
  `-s -` or disable it. Add `-j -` if your smartd has that option, because it
  saves its state as JSON too.
- **No fapolicyd** (`fapolicyd`), off for good before you unlock the volume.
- **No program that uses the volume** (`volume-busy`): type `cd /` in a terminal
  that stands in one of its folders, and close programs that run from it or
  have a file of it open. The entry could not close the volume otherwise.
- **Nothing that watches the volume's files** (`watch-mark`): close file manager
  windows on the volume and stop indexers that look into it, or
  [open it where the desktop does not see it](kexec-preview.md#each-day-the-line-that-opens-the-volume).
- **No saved disk passphrase** in a GNOME keyring or KWallet (`secret-store`):
  never let the desktop "remember" the volume's passphrase.
- **A hardware clock nothing else holds** (`clock`): no `hwclock` running and no
  clock sync writing the RTC at the entry. If you switch the hardware clock
  between UTC and local time, restart once before the entry.
- **No program blocking shutdown** (`shutdown-blockers`): `systemd-inhibit --list`
  names it.
- **A shell that writes no command as it starts it**
  (`incremental-history-flush`, a warning only): no `INC_APPEND_HISTORY` in zsh, no
  `history -a` or `history -w` in bash's `PROMPT_COMMAND`.
- **The volume mounted once**, read-write, from its own crypt layer
  (`hidden-volume`, `journal-write`), with some space free (`volume-full`). An outer volume of the same device that is
  open for writing only warns (`outer-volume`): close it.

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
`nixosConfigurations.<name>` in a flake. **Keep the flake on the volume**, for
example in `/mnt/data/nixos`: a configuration for another system on the decoy
points at that system. Let only root write it, since whoever writes it decides
what runs as root in the volume's system. A flake on the decoy serves only to
reuse the decoy's own ordinary configuration, with nothing in it about NAILS or
the volume.

**Write it on the other computer**, while the volume is mounted there to receive the
programs. Change it later in a session, where it is `/nixos/flake.nix`. Do not
open it with an editor on the decoy: editors and desktops keep the names of the
files you open, and some keep copies, on the decoy's disk. If you have to write
it on the decoy, turn the shell's history off, run the two commands below, paste
the text and press Enter, then Ctrl+D:

```bash
sudo mkdir -p /mnt/data/nixos
sudo tee /mnt/data/nixos/flake.nix > /dev/null
```

A small one to start from, `/mnt/data/nixos/flake.nix`:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  outputs = { nixpkgs, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        {
          networking.hostName = "laptop";
          networking.networkmanager.enable = true;
          # Firmware for Wi-Fi and graphics. Without it most Wi-Fi cards do not
          # work, and with AMD graphics the screen can stay dark.
          hardware.enableRedistributableFirmware = true;
          users.users.alice = {
            isNormalUser = true;
            extraGroups = [ "wheel" "networkmanager" ];
          };
          # A desktop; leave these two lines out for a text console.
          services.displayManager.gdm.enable = true;
          services.desktopManager.gnome.enable = true;
          system.stateVersion = "26.05";
        }
      ];
    };
  };
}
```

`laptop` after `nixosConfigurations.` is the `<name>` below. The file systems and
the boot loader are missing on purpose: `init` sets them.

**Give it the decoy's network program** (NetworkManager, systemd-networkd or
dhcpcd). On the local network the session then looks like the decoy, whose host
name, machine-id and addresses every `activate` hands over. With another program
its DHCP requests differ, and `check` and `activate` say so
([the network identity](kexec-preview.md#the-network-identity)).

- `init` turns off GRUB, systemd-boot, the extlinux boot loader and the initrd,
  and replaces the configuration's file systems and swap with the volume's root.
  Turn any other boot loader off yourself (`init-option`). It does not remove mount units,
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

Before it writes anything, `init` lists every record and header `activate`
refuses until [the settings file](#the-settings-file) accepts it, with the
lines to add. It goes on: add them now or when it is done.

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
# no swap on a disk: also remove its line from /etc/fstab
sudo swapoff -a
# no resume device, where /etc/initramfs-tools exists
echo RESUME=none | sudo tee /etc/initramfs-tools/conf.d/resume
sudo update-initramfs -u -k all
```

python3-gi keeps unattended-upgrades' shutdown helper from writing two lines
to its log each time it starts. Then turn off what your install has; the table
in [kexec-refusals.md](kexec-refusals.md#debian-13) lists each case. Use the
distribution's generic kernel: cloud kernels build the NVMe driver in
(`kernel-storage`). Restart,
[open the volume](#opening-the-volume-on-the-decoy), then:

```bash
sudo /mnt/data/nails init --clone
```

For a LUKS volume, write [the settings file](#the-settings-file) now, or `activate`
refuses its header.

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
above, [open the volume](#opening-the-volume-on-the-decoy), then stop snapd for the
copy:

```bash
sudo systemctl stop snapd.socket snapd.service
sudo /mnt/data/nails init --clone
```

For a LUKS volume, write [the settings file](#the-settings-file) now, or `activate`
refuses its header.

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
Fedora's swap on zram is in RAM and fine. Restart,
[open the volume](#opening-the-volume-on-the-decoy), then:

```bash
sudo /mnt/data/nails init --clone
```

For a LUKS volume, write [the settings file](#the-settings-file) now, or `activate`
refuses its header.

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
modules. Restart,
[open the volume](#opening-the-volume-on-the-decoy), then:

```bash
sudo /mnt/data/nails init --clone
```

For a LUKS volume, write [the settings file](#the-settings-file) now, or `activate`
refuses its header.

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
- **Most of `/var` starts empty too.** Of `/var/lib` only the package databases,
  the saved networks, Bluetooth pairings, the login screen's state, flatpak, snapd
  and a few more are copied ([the list](kexec-preview.md#cloning-a-debian-ubuntu-fedora-or-arch-system)).
  Containers and images of Docker or Podman, virtual machines of libvirt,
  databases, mail and the users' crontabs are not in the copy. A service that
  needs its files there may not start until you set it up again in a session.
- `/etc` is copied without `fstab`, `crypttab`, `crypttab.initramfs`,
  `clonetab`, `veritytab` and `integritytab`, which name the decoy's drives. The
  copy has the decoy's host name, network settings and SSH host keys.
- On GNOME and KDE Plasma the copy shows a locked dark teal pattern on the
  desktop and the lock screen, so you can tell it from the decoy at a glance.
  GNOME's login screen shows only a small tile of it, and KDE Plasma's shows
  nothing.
- It boots locked down (`lockdown=integrity`), so modules from outside the
  kernel's package (DKMS, NVIDIA's) do not load in it.
- When it fails or you stop it after the copy began, make a new file system on
  the volume, which erases everything on it, put both programs back
  ([The programs](#the-programs)) and run it again.
- It copies system-wide autostart entries and user units from `/etc` and does not
  list them. Look through `/etc/xdg/autostart` and `/etc/systemd/user` in the copy
  for programs that contact other computers.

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

`check` and `activate` name everything these `accept-` lines cover in one run,
and end with one block: the file and every line to add. `init` and
`init --clone` show the same block as a warning before they build or copy.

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

Fix what it refuses and run it again until it ends with `Ready`. A log you turn off
keeps what it wrote before, with the commands that opened the volume: delete it
too ([how](kexec-refusals.md)). Then:

```bash
sudo /mnt/data/nails activate
```

`activate` checks again, lists the start settings it will not carry over and
asks you to type `yes`. **The decoy then shuts down**: unsaved work in programs
that do not close cleanly is lost. A refusal before the final kernel load leaves
the decoy running, with the volume still open when it came before the close;
from that load on, any failure that NAILS sees powers the computer off.

The first entry with a kernel and firmware is a trial: `activate` says so. If
the screen stays dark, wait about ten minutes (two hours when `activate` said
that an update or an SELinux relabel is waiting), then hold the power button
([why](operator-guide.md#the-first-entry)).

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
- **A new release of NAILS.** The new `nails` needs the `nails-init` of the same
  build beside it (`init-version`), and the volume's system must hold both, or
  `activate` refuses (`kernel-hook`).
  - On NixOS unpack both onto the volume again, as in
    [The programs](#the-programs), and run `init` again. Use `tar` or `install`,
    not `cp`, which writes through the link `/mnt/data/nails`.
  - For a clone no command does it yet: `init --clone` takes only an empty
    volume. Save the new files on the volume in a session, for example in
    `/new`. Then, on the decoy with the volume mounted, put them in place
    yourself. Do this only for a copy you have entered before. After an
    `init --clone` that was stopped (a power loss, say) these lines would make
    an unfinished copy look finished, perhaps with this system's own password
    hashes in it: make a new file system and run `init --clone` again.

    ```bash
    cd /mnt/data
    sudo install -m0755 new/nails new/nails-init usr/local/sbin/
    sudo install -m0755 new/nails-init usr/lib/systemd/system-shutdown/nails-power-off
    sudo ln -sfn usr/local/sbin/nails nails
    sudo rm -f usr/local/sbin/nails-kexec   # the name of an earlier preview
    cd /                                    # leave it, or it cannot be closed
    ```

    No VM test covers this. Run `check` afterwards.
