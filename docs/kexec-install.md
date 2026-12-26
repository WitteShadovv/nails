# Installing NAILS

This guide goes from an empty disk to the first session. Read it on another device such
as a phone, because the decoy's browser remembers the pages you open. Bring the longer
blocks over as a text file on an ordinary USB stick. Make a backup of the computer before
you start.

After that, the [operator guide](operator-guide.md) covers the daily use, and
[kexec-refusals.md](kexec-refusals.md) has the fix for every refusal you can meet. The
[threat model](threat-model.md) says what NAILS protects against and what is still
open.

| Decoy | How the volume's system is made | Section |
|---|---|---|
| NixOS | `init <flake>#<configuration>`: a NixOS configuration of its own | [NixOS](#nixos) |
| Debian 13 | `init --clone`: a copy of the running system | [Debian 13](#debian-13) |
| Ubuntu 24.04, 26.04 | `init --clone` | [Ubuntu](#ubuntu-2404-and-2604) |
| Fedora 44, 45 | `init --clone` | [Fedora](#fedora-44-and-45) |
| Arch | `init --clone` | [Arch](#arch) |

Image-based systems (Fedora Silverblue, Kinoite, CoreOS, bootc images) cannot
be cloned (`clone-image-based`).

In the commands, `/dev/sdX2` is the partition or whole disk of the volume. `data` is
its mapping name and `/run/data` its mount point. Keep names neutral and set no file
system label.

Turn the shell's history off in every terminal you use for this guide. Do it before
the first command. Type the line for your shell and press Enter, and only then paste
anything:

- bash: `set +o history`
- zsh: `unset HISTFILE`
- fish: `fish --private` with a space before it

With default settings bash and zsh then save nothing from that terminal, and fish saves
nothing after that line. A bash or zsh that saves each command as it runs still keeps
that one line. Delete it in the same terminal with
`sed -i '/^set +o history$/d' ~/.bash_history` or
`sed -i '/unset HISTFILE$/d' ~/.zsh_history`.
If you forgot it in bash or zsh, type `unset HISTFILE` before you close that terminal. The
shell then saves none of it, unless it saves each command as it runs.

`su`, `sudo -i` and `sudo -s` start a new shell with its history on, also when you turned
it off before. Type the line again as the first thing in that shell.

## The steps in short

On another computer, or on this one started from a live system such as Tails:

1. Make the volume ([The volume](#the-volume)).
2. Get both programs and put them on it ([The programs](#the-programs)). For
   NixOS, write the volume's flake there too
   ([The volume's system](#the-volumes-system)).

The release archive has a [script](#with-the-script) that makes the volume and puts the
programs on it.

On the computer you will use:

3. Prepare its firmware ([The computer](#the-computer)).
4. Prepare the decoy as its section below says, and restart it.
5. Unlock and mount the volume
   ([Opening the volume on the decoy](#opening-the-volume-on-the-decoy)).
6. Run `check` and fix what it refuses ([how](#check-before-you-install)).
7. Run `init` on NixOS or `init --clone` on the others. Some disks also need the
   volume's [settings file](#the-settings-file). Write it before `init` on NixOS and
   after `init --clone` on the others.
8. Run `check` again and then `activate` ([The first entry](#the-first-entry)).

## Every distribution

### The computer

These are the firmware settings and the hardware `activate` needs. The identifier in
parentheses is what it prints when one is missing.

- **IOMMU on** (`iommu-off`). Turn on VT-d (Intel) or the IOMMU (AMD) in the
  firmware, and add `intel_iommu=on` and `amd_iommu=force_isolation` to the decoy's
  kernel command line. Each word acts only on its own vendor's processors, so both can
  stand there. Do not use `iommu=pt` or `iommu.passthrough=1`. Each distribution's
  section shows where the words go. A computer with AMD graphics also needs a kernel
  older than Linux 7.4 in the decoy and in the volume, such as the long-term 6.18 or
  6.12. From 7.4 on the kernel leaves those graphics out of the IOMMU whatever the word
  says ([why](kexec-preview.md#how-the-entry-ends)).
- **A kernel that guards the Intel graphics and camera** (`iommu-off`). Look before you
  choose a distribution. Ubuntu's kernel leaves many Intel graphics of the 6th, 7th and
  10th Core generation and some of the 8th out of the IOMMU, and the camera unit (IPU) of
  many Intel laptops too. No word on the kernel command line changes that. Debian, Fedora,
  Arch and NixOS guard those graphics. Every kernel leaves out the 5th generation and some
  older ones, so they need another computer. To look, start the distribution, for example from a USB
  stick, and run `sudo dmesg | grep -e "IOMMU for graphics" -e "IOMMU for integrated"`:
  - `Disabling IOMMU for graphics on this chipset` means that you need another
    distribution for the decoy and the volume. If the others print it too, you need another
    computer.
  - `Passthrough IOMMU for integrated Intel IPU` is the camera. Turn it off in the
    firmware or use another distribution.
  - No line means that neither applies ([more](kexec-preview.md#how-the-entry-ends)).

  If the volume keeps a kernel that leaves one of them out, the computer turns off at the
  start of the session.
- **ACPI ERST off** (`crash-collector`). Servers and some desktops have this table, and
  `ls /sys/firmware/acpi/tables/ERST` finds it. The kernel writes the record of a fatal
  machine check into it, so add `erst_disable` to the decoy's kernel command line. Each
  distribution's section shows how.
- **A display that can start again warm.** When only the NVIDIA GPU drives the displays
  (`display-nvidia-only`), set the firmware to hybrid or integrated graphics or connect
  the display to other graphics. An AMD Raven, Raven2, Dali or Picasso APU
  (`display-no-reset`) cannot run the entry at all. Those are in Ryzen 2000 and 3000
  laptops and in Ryzen 2200G to 3400G desktops.
- **No hardware watchdog left running.** For `hardware-watchdog` set
  `RuntimeWatchdogSec=off` in systemd's settings or disable the watchdog in the
  firmware. For `watchdog` remove `KExecWatchdogSec=` from systemd's settings and
  `systemd.watchdog_sec=` from the kernel command line. Then restart.
- **No Intel VMD** driving other disks while the volume's disk is not behind it (`vmd`).
  Turn VMD off in the firmware.
- **No firmware event log in flash** (`firmware-log`). Machines whose firmware logs
  every boot to flash with coreboot's event log or Google's GSMI are not supported. On Dell, HP, Lenovo and Chrome OS machines `activate` adds a note
  that the firmware may keep its own record.
- **No management controller** (`management-log`), or one whose log you accept in the
  settings file. Servers have one (IPMI), and it logs every start and power-off with the
  time.
- **No other removable media** at the entry (`storage-attached`). Unplug USB sticks,
  memory cards and other disks, and eject discs. The volume's own disk may be a USB disk
  but not one behind Thunderbolt or USB4 (`disk-tunnel`).
- **NVMe drives without a persistent event log** (`drive-log`), or whose log you accept in
  [the settings file](#the-settings-file). This is about every NVMe drive in the
  computer, because each logs the power cycles of a session. In the session, NVMe drives
  other than the volume's get no driver. One that cannot be kept apart, such as one
  behind VMD, is refused (`nvme-other`).

### The volume

The volume is an empty ext4 file system on dm-crypt over a partition or a whole disk
with nothing else between (`stack-not-crypt`). It can't be in a container file or on
software RAID (`stack-disk`). Do not allow discards on it (`backend-detect`). NAILS also
takes ext2 and ext3 but refuses any other file system (`volume-filesystem`).

The simplest place is a USB disk of its own. An examiner who gets it sees the LUKS header,
or only random data if there is none, and the computer's own disk holds no volume.

Make it once, on another computer or a live system. Never make it on the decoy, where
that leaves traces ([why](operator-guide.md#where-setup-happens)).

A LUKS volume keeps its header at the start of its partition, where anyone who reads
the disk sees it. `activate` refuses it (`visible-header`) until the settings file
accepts it. A VeraCrypt volume, plain dm-crypt and a LUKS volume with its header kept
apart have no such header.

The cipher must be one the entry carries, such as LUKS2's default `aes-xts-plain64`
(`crypt-cipher`, `crypt-iv`). There can't be an integrity layer (`stack-not-crypt`). Other volume types are in
[backends.md](backends.md).

Some disks need an option for their driver. The session takes these over from the decoy when
they stand in `/etc/modprobe.d` or on its kernel command line:

- `options usb-storage quirks=152d:0578:u` for a USB enclosure that needs UAS off, with the
  numbers `lsusb` shows for yours. On the command line it is
  `usb_storage.quirks=152d:0578:u`.
- `options nvme_core default_ps_max_latency_us=0` for an NVMe drive that must not enter its
  power-saving states. On the command line it is `nvme_core.default_ps_max_latency_us=0`.

Restart the decoy after you add one. Write the quirks in lowercase letters and with at most 64
characters. They stay in the decoy's settings, so they name your enclosure. A
`libata.force` counts on the command line only
([the whole list](kexec-preview.md#how-the-entry-ends)).

#### With the script

The script makes a LUKS2 volume with a visible header. Get the release archive first
([The programs](#the-programs)). On the other computer or in the live system, unpack it in
the folder it is in and start the script:

```bash
release=nails-<version>-x86_64-unknown-linux-musl
tar -xzf $release.tar.gz
sudo sh $release/prepare/volume.sh
```

If you built the archive with Nix, stay in the `nails` folder and write
`out/$release.tar.gz` in the `tar` line.

The script first asks if the running system is the one you will use NAILS on. It stops if
you answer `yes`. Then it lists the USB disks and shows what is on the one you choose.
Type its name again and answer `cryptsetup` with `YES` and the new passphrase. That
erases the whole disk.
At the end `nails` and `nails-init` are on the volume and the volume is closed.

To use another disk or only a partition, add its name, as in
`sudo sh $release/prepare/volume.sh /dev/sdX2`. The script refuses a disk when any part of
it is mounted or in use.

For a NixOS decoy, open the volume again with the commands of
[Opening the volume on the decoy](#opening-the-volume-on-the-decoy) on this same computer.
Write [its flake](#the-volumes-system) and close it as [The programs](#the-programs)
shows. For the others go on with [the computer you will use](#the-steps-in-short).

#### By hand

These commands use LUKS2 and erase everything on `/dev/sdX2`:

```bash
sudo cryptsetup luksFormat --type luks2 /dev/sdX2
sudo cryptsetup open /dev/sdX2 data
sudo mkfs.ext4 /dev/mapper/data
sudo mkdir -p /run/data
sudo mount /dev/mapper/data /run/data
```

Leave it mounted for the next step. Never run this block again, because it erases the
volume. To open the volume later, use the commands of
[Opening the volume on the decoy](#opening-the-volume-on-the-decoy).

### The programs

NAILS is two programs, `nails` and `nails-init`. Get them on another computer or a live
system. Never get them on the decoy, because a deleted copy can be recovered.

The release archive holds both. Until 0.4.0 is released, build the archive on an x86-64
Linux computer with `git` and [Nix](https://nixos.org/download/):

```bash
git clone --branch next https://github.com/WitteShadovv/nails.git
cd nails
nix --extra-experimental-features 'nix-command flakes' build .#nails-release -o out
```

`out/` then holds the archive a release will have. For a downloaded one, follow
[verify-release.md](verify-release.md) first.

If you made the volume on a different computer than the one that builds, carry the
volume's disk or the archive over. Don't go by way of the decoy.

[The script](#with-the-script) puts both programs on the volume. By hand, unpack them
straight onto the top of the mounted volume:

```bash
release=nails-<version>-x86_64-unknown-linux-musl
sudo tar -xzf out/$release.tar.gz -C /run/data \
  --strip-components=1 $release/nails $release/nails-init
```

Take both from one build. NAILS refuses a `nails-init` of another release (`init-version`)
but does not notice two builds of one release. `nails-init` must be beside `nails`
(`init-missing`). Root must own them. Nobody else may be able to write them or a
directory above them. `tar`, run as root, gives them that owner and mode.

For a NixOS decoy, write [the volume's flake](#the-volumes-system) now too while the
volume is mounted here. Then close the volume:

```bash
sudo umount /run/data
sudo cryptsetup close data
```

`init` later moves both into the volume's system. It leaves `/run/data/nails` as a link,
so the same path keeps working.

### Opening the volume on the decoy

Do this each time on the prepared and restarted decoy with the shell's history off:

```bash
sudo mkdir -p /run/data
sudo cryptsetup open --disable-keyring /dev/sdX2 data
sudo mount /dev/mapper/data /run/data
```

`/run` is in RAM, so the folder leaves nothing on the decoy's disk. It is gone after every
restart, and the first line makes it again.

`--disable-keyring` keeps the key out of the kernel keyring. `init` refuses a key that
is in it (`crypt-keyring`). If a desktop's disk tool opened the volume without
it, `activate` runs `cryptsetup refresh --disable-keyring` itself on your
terminal and asks for the passphrase.

While the volume is mounted, other accounts on this computer can read files on it, so
let nobody else be logged in then.

The [window](gui.md#installing-the-window) is optional. Its folder `gui/` goes beside
`nails`. Unpack it where you unpacked `nails`, never on the decoy.

Always run `nails` as root by the path of its own file on the mounted volume
(`binary-location`, `volume-mount`). Run it from a terminal of a local login, a text
console or ssh. A service or a container is refused (`unit`, `pid-namespace`). Under
`systemd-run -t` the shell runs as a service and is refused too. The same goes for
`run0` where it opens no login session. Start it with `systemd-run --scope` instead.

If the volume still holds a release before 0.4.0, follow the
[migration guide](migration.md). The new `nails` takes the old one's place. If anything
else is at `/run/data/nails`, `init` refuses (`init-link-taken`).

### Check before you install

Run `check` once before `init`. It looks at the decoy, the computer and the volume's disk
and changes nothing:

```bash
sudo /run/data/nails check
```

It still ends with `Not ready`, because the volume holds no system yet (`kernel-none`).
`visible-header`, `drive-log` and `management-log` can stay until you write
[the settings file](#the-settings-file). Fix everything else now and run it again. It can
judge the volume's kernel and its modules only after `init`.

If it refuses a log (`log-journal`, `log-syslog`, `log-audit`, `log-accounting`), that log
may already show that you opened the volume. Run `sudo umount /run/data` and
`sudo cryptsetup close data`. Turn the log off, restart and
[delete the old logs](kexec-refusals.md#how-a-refusal-reads) before you open the volume
again. Also delete the logs that an `old-records` warning names.

## What the decoy needs

The decoy must keep no record of the entry on its own disk. `activate` makes these
checks while the volume is still open, and none of them has an override. The
distribution sections below give the commands, and
[decoy-requirements.md](decoy-requirements.md) explains each rule.

Set the journal, the syslog daemon, the audit daemon and the accounting up before you
unlock the volume. Change them, restart and unlock only after that.

**Logs**

- journald keeps its journal in RAM with `Storage=volatile` (`log-journal`).
- There is no syslog daemon and none of its sockets (`log-syslog`).
- There is no audit daemon (`log-audit`).
- There is no process accounting and no atop daemon (`log-accounting`).
- No program saves the disks' counters with the time (`log-accounting`). sysstat does, and
  a default Ubuntu has it on.
- There is no tuned that writes its own log file (`decoy-persistence`).
- Nothing records the terminal (`terminal-recorded`). That means no sudo I/O logging
  (`log_input`, `log_output`) and no `script`, tlog or other recorder. NAILS asks this
  before it prints anything else.
- smartd keeps no attribute log or saved state in `/var/lib/smartmontools`, and no
  running smartd writes one (`smartd-log`). Debian's and Ubuntu's smartd writes both by
  default. Start it with `-A -` and `-s -` or disable it. Add `-j -` if your smartd has
  that option, because it saves its state as JSON too.
- The shell saves no command as it runs it (`incremental-history-flush`, a warning
  only). Some settings of bash and zsh do that, and fish does it outside private mode
  ([the list](decoy-requirements.md#shell-history-hardening)). In zsh the warning always
  appears, also when you turned the history off.

**Crash dumps and swap**

- kdump is off and no crash kernel is loaded (`decoy-persistence`, `crash-kernel`).
- No apport runs. No kerneloops runs while every user may read the kernel log. There is no
  abrt that does not stop (`crash-reporter`).
- Core dumps are set to `Storage=none` and `ProcessSizeMax=0`. `decoy-persistence` warns
  otherwise.
- There is no swap on a disk and no hibernation (`swap`). The kernel command line has no
  `resume=` and there is no resume device (`/sys/power/resume` reads `0:0`). zram swap is
  fine.

**Background jobs**

- plocate, mlocate or another updatedb is removed, or its timer and service are masked
  (`locate-database`).
- unattended-upgrades does not install at shutdown (`decoy-persistence`). If a run is in
  progress, wait for it (`unattended-upgrade-run`).
- No offline update is pending when you clone (`clone-busy`).
- fapolicyd is off for good before you unlock the volume (`fapolicyd`).
- No `hwclock` runs and no clock sync writes the RTC at the entry (`clock`). If you switch
  the hardware clock between UTC and local time, restart once before the entry.

**kexec and shutdown**

- The decoy has systemd 254 or newer (`systemd-version`).
- `/etc/default/kexec` has no `LOAD_KEXEC=true` (`load-kexec`).
- There is no `kexec_load_disabled` and no load limit (`kexec-disabled`, `kexec-limit`).
- systemd's `poweroff.target` and `systemd-poweroff.service` are not masked
  (`kexec-target`).
- No program blocks the shutdown (`shutdown-blockers`). `systemd-inhibit --list` names it.

**The volume**

- No program uses the volume (`volume-busy`), because the entry could not close it. Type
  `cd /` in a terminal that stands in one of its folders. Close programs that run from it
  or have a file of it open.
- Nothing watches the volume's files (`watch-mark`). Close file manager windows on the
  volume and stop indexers that look into it. You can also
  [open it where the desktop does not see it](kexec-preview.md#each-day-the-line-that-opens-the-volume).
- The disk passphrase is not saved in a GNOME keyring or KWallet (`secret-store`). Never
  let the desktop "remember" it.
- The volume is mounted once and read-write from its own crypt layer (`hidden-volume`,
  `journal-write`). It has some space free (`volume-full`).
- An outer volume of the same device that is open for writing only warns
  (`outer-volume`). Close it.

## NixOS

### The decoy

Add this to the decoy's configuration, rebuild and restart:

```nix
{ lib, ... }:
{
  # erst_disable: only needed with an ERST table, harmless without one
  boot.kernelParams = [ "intel_iommu=on" "amd_iommu=force_isolation" "erst_disable" ];
  services.journald.storage = "volatile";
  systemd.coredump.settings.Coredump = { Storage = "none"; ProcessSizeMax = 0; };
  swapDevices = lib.mkForce [ ];
}
```

NixOS keeps its journal on the disk by default. After the restart, delete the old one with
`sudo rm -rf /var/log/journal`. If a logger below was on,
[delete its logs](kexec-refusals.md#how-a-refusal-reads) too.

Leave these off:

- `services.rsyslogd` and `services.syslog-ng`
- `security.auditd`
- `services.tuned`
- `services.locate`
- `services.sysstat`
- `boot.resumeDevice`

To turn a running auditd off, set `security.auditd.enable = false`, run
`sudo auditctl --signal stop` and rebuild.

### The volume's system

The volume's system is a NixOS configuration of its own, `nixosConfigurations.<name>`
in a flake. **Keep the flake on the volume**, for example in `/run/data/nixos`. On the
decoy, a configuration for another system points at that system. Let only root write the
flake, because whoever writes it decides what runs as root in the volume's system. Use a
flake on the decoy only to reuse the decoy's own ordinary configuration, with nothing in
it about NAILS or the volume.

Write it on the other computer while the volume is mounted there to receive the
programs. Change it later in a session, where it is `/nixos/flake.nix`. If no session has
started yet, or none starts any more, change it on the other computer again. After each
change run `init` again on the decoy.

Do not open it with an editor on the decoy. Editors and desktops keep the names of the
files you open on the decoy's disk, and some keep copies.

If you have to write it on the decoy, turn the shell's history off and run the two
commands below. Paste the text, press Enter and then Ctrl+D:

```bash
sudo mkdir -p /run/data/nixos
sudo tee /run/data/nixos/flake.nix > /dev/null
```

A small one to start from, `/run/data/nixos/flake.nix`:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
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
          system.stateVersion = "26.11";
        }
      ];
    };
  };
}
```

`laptop` after `nixosConfigurations.` is the `<name>` below. The file systems and the
boot loader are missing on purpose, because `init` sets them.

Give it the decoy's network program, which is NetworkManager, systemd-networkd or dhcpcd.
On the local network the session then looks like the decoy, because every `activate` hands
over the decoy's host name, machine-id and addresses. With another program its DHCP
requests differ, and `check` and `activate` say so
([the network identity](kexec-preview.md#the-network-identity)).

- `init` turns off GRUB, systemd-boot, the extlinux boot loader and the initrd,
  and replaces the configuration's file systems and swap with the volume's root.
  Turn any other boot loader off yourself (`init-option`).
- `init` does not remove mount units, automounts or `/etc/crypttab` entries, and it does
  not stop network mounts. Take those out of the configuration.
- `init` turns off every timer, cron, fcron and at job of the configuration and names
  each. It refuses a configuration that turns one back on or writes a timer as a raw
  unit.
- On a dual-boot computer whose hardware clock keeps local time, set the
  decoy's `time.hardwareClockInLocalTime` and `time.timeZone` in it too.
- Do not put a password in the configuration that others may not read. Its source is
  copied into the volume's store, where every user of the volume's system can read it.
  `init` sets the passwords itself (below).

### Install it

[Open the volume](#opening-the-volume-on-the-decoy) and
[run `check`](#check-before-you-install) first. `init` looks at the decoy and the computer
again as `check` does. When `activate` would refuse them it stops there (`init-not-ready`)
and names what to do.

Before it writes anything, `init` lists every record and header `activate` refuses until
[the settings file](#the-settings-file) accepts it. It prints the lines to add and goes
on. You can add them now or when it is done.

```bash
sudo /run/data/nails init /run/data/nixos#<name>
```

Before it builds, `init` asks for a login password for each account of the volume's
system that logs in. These are root, every normal user and every user the configuration
gives a password. Type each twice at the prompt. Do not pipe them in, because a piped
password lands in the shell's history and through `sudo` in the decoy's journal. A
password that opens any account of the decoy is refused (`init-password`). The hashes go
to `/run/data/etc/nails/passwords/` and replace the configuration's own password settings
for these accounts.

With `users.mutableUsers` on (NixOS's default), NixOS sets a password from
that file only when it creates the account, so a later `init` on a volume that
has booted once changes no password.

`init` builds the system into the volume's own Nix store, which needs room on the volume
(`init-space`). If it stopped halfway, run it again. The window's page "Install the
Volume's System" names this command and does not run it.

## Debian 13

Your account has no `sudo` if you gave root a password in Debian's installer. Then set it up
first. Run `su -`, type `set +o history` in the new shell and run these with your user name:

```bash
apt install -y sudo
adduser <you> sudo
```

Type `exit`, log out and log in again. Turn the history off in the new terminal too.

The next block is for a default install from Debian's installer. You can paste it as one
block.

```bash
sudo apt install -y cryptsetup python3-gi
sudo mkdir -p /etc/default/grub.d
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX intel_iommu=on amd_iommu=force_isolation"' |
  sudo tee /etc/default/grub.d/50-iommu.cfg
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX erst_disable"' |
  sudo tee /etc/default/grub.d/50-erst.cfg
sudo update-grub
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
sudo systemctl restart systemd-journald
sudo rm -rf /var/log/journal
sudo mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
sudo swapoff -a
sudo systemctl mask swap.target
echo RESUME=none | sudo tee /etc/initramfs-tools/conf.d/resume
sudo update-initramfs -u -k all
```

What it does:

- It turns the IOMMU on and the ACPI ERST crash store off. A computer without ERST
  ignores that word.
- It moves the journal into RAM, deletes the old one and turns core dumps off.
- It turns off the swap and the resume device for hibernation that the installer sets up.
  The swap partition or volume stays where it is.

python3-gi keeps unattended-upgrades' shutdown helper from writing two lines to its log
each time it starts.

If you added a syslog daemon, auditd, plocate, sysstat or a crash reporter, turn those off
too. The table in [kexec-refusals.md](kexec-refusals.md#debian-13) lists each case. Use the
distribution's generic kernel, because cloud kernels build the NVMe driver in
(`kernel-storage`).
Restart, [open the volume](#opening-the-volume-on-the-decoy) and run `check`. Then run:

```bash
sudo /run/data/nails init --clone
```

For a LUKS volume it asks whether you accept the visible header. Type `yes` and it writes
that into [the settings file](#the-settings-file). Any other answer stops the clone.

[About `init --clone`](#about-init---clone) says what it copies.

## Ubuntu 24.04 and 26.04

`activate` refuses Ubuntu's kernel on computers with many Intel graphics of the 6th, 7th
and 10th generation. [The computer](#the-computer) says how to look before you start.

Do everything in the Debian section except `init --clone`. A default Ubuntu install also
needs this:

```bash
sudo systemctl mask --now syslog.socket rsyslog.service
sudo systemctl disable --now apport.service
sudo systemctl mask apport-coredump-hook@.service
sudo systemctl disable --now kdump-tools
sudo apt purge -y plocate sysstat
sudo rm -rf /var/log/sysstat
```

It turns off rsyslog, the crash reporter apport and the kernel's crash dumps, and it removes
plocate and sysstat. sysstat saves the disks' counters every ten minutes, and its old
records can show each time the volume was open. Not every release has all of these
programs. An error about a unit that does not exist is fine.

The Debian block turns off Ubuntu's swap file `/swap.img` too. Leave out its last two lines
if there is no `/etc/initramfs-tools`.

Ubuntu 24.04 with its 6.8 kernel keeps `pci_stub` in `linux-modules-extra`, and the entry
needs it. Install the package for the running kernel before the clone, so the copy has it
too:

```bash
sudo apt install linux-modules-extra-$(uname -r)
```

Without it `activate` refuses (`module-missing`). If the refusal names another module,
install the distribution's extra modules package for that kernel. The 7.0 kernels of Ubuntu
24.04 and 26.04 need no extra package. `uname -r` shows which one runs.

Restart after the steps above and
[delete the old logs](kexec-refusals.md#how-a-refusal-reads). rsyslog's files stay when it
is off. Then [open the volume](#opening-the-volume-on-the-decoy) and run `check`.

The clone refuses while snapd runs (`clone-busy`), so stop it for the copy. It can run again
when you enter:

```bash
sudo systemctl stop snapd.socket snapd.service
sudo /run/data/nails init --clone
```

For a LUKS volume it asks whether you accept the visible header. Type `yes` and it writes
that into [the settings file](#the-settings-file). Any other answer stops the clone.

Programs installed as snaps, such as Firefox and the App Center, do not start in the copy.
It has `/snap` and `/var/snap` without their contents.

## Fedora 44 and 45

This is for a default Workstation install. You can paste it as one block. Leave
out the last two lines if you log in through a domain.

```bash
sudo dnf install -y cryptsetup tar policycoreutils
sudo grubby --update-kernel=ALL --args="intel_iommu=on amd_iommu=force_isolation"
sudo grubby --update-kernel=ALL --args=erst_disable
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
sudo systemctl restart systemd-journald
sudo systemctl disable auditd.service
sudo systemctl mask auditd.service
sudo auditctl --signal stop
sudo systemctl mask --now syslog.socket rsyslog.service
sudo dnf remove -y plocate
sudo mkdir -p /etc/systemd/system/tuned.service.d /etc/systemd/system/tuned-ppd.service.d
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/tuned -P\nStandardError=journal\n' |
  sudo tee /etc/systemd/system/tuned.service.d/50-journal.conf
printf '[Service]\nExecStart=\nExecStart=/usr/sbin/tuned-ppd\nStandardError=journal\n' |
  sudo tee /etc/systemd/system/tuned-ppd.service.d/50-journal.conf
echo 'FIREWALLD_ARGS=--log-target=syslog' | sudo tee /etc/sysconfig/firewalld
sudo systemctl disable --now abrtd.service
sudo mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
sudo systemctl disable --now sssd.service sssd-kcm.socket
sudo rm -f /var/lib/sss/db/config_kcm.ldb /var/lib/sss/secrets/secrets.ldb
```

What it does:

- It turns the IOMMU on and the ACPI ERST crash store off. A computer without ERST
  ignores that word.
- It moves the journal into RAM and turns off auditd, rsyslog, ABRT and core dumps.
- It removes plocate and turns sssd off.
- It makes tuned and firewalld log to the journal
  ([more](decoy-requirements.md#tuned-firewalld-and-abrt)).

Fedora's swap on zram is in RAM and fine. Restart and
[delete the old logs](kexec-refusals.md#how-a-refusal-reads). Then
[open the volume](#opening-the-volume-on-the-decoy), run `check` and then run:

```bash
sudo /run/data/nails init --clone
```

For a LUKS volume it asks whether you accept the visible header. Type `yes` and it writes
that into [the settings file](#the-settings-file). Any other answer stops the clone.

SELinux stays enforcing. `init --clone` labels the copy with the copy's own policy
through the decoy's `setfiles`, which is in `policycoreutils`. Without `setfiles`, or with an
SELinux configuration it cannot read for certain, it refuses before it copies (`selinux`).

## Arch

First add `intel_iommu=on amd_iommu=force_isolation erst_disable` to the kernel command
line. This turns the IOMMU on and the ACPI ERST crash store off. If the file
`/etc/kernel/cmdline` exists, the line is there. A default archinstall has that file, also
when you chose GRUB in its menu:

```bash
sudo sed -i 's/$/ intel_iommu=on amd_iommu=force_isolation erst_disable/' /etc/kernel/cmdline
sudo mkinitcpio -P
```

With GRUB and without that file:

```bash
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="/&intel_iommu=on amd_iommu=force_isolation erst_disable /' /etc/default/grub
sudo grub-mkconfig -o /boot/grub/grub.cfg
```

With another boot loader, add the words to its kernel options. For systemd-boot without
`/etc/kernel/cmdline` that is the `options` line of the entry in `loader/entries`.

Then install cryptsetup, move the journal into RAM, delete the old one and turn core dumps
off:

```bash
sudo pacman -S --needed --noconfirm cryptsetup
sudo mkdir -p /etc/systemd/journald.conf.d /etc/systemd/coredump.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
sudo systemctl restart systemd-journald
sudo rm -rf /var/log/journal
```

Turn off any swap on a disk with `sudo swapoff -a` and `sudo systemctl mask swap.target`.
Turn off any syslog daemon, auditd, plocate or sysstat you added
([kexec-refusals.md](kexec-refusals.md#arch)). Restart and
[open the volume](#opening-the-volume-on-the-decoy). Do not upgrade the kernel between the
restart and the clone, because the copy needs the running kernel's modules. Run `check` and
then run:

```bash
sudo /run/data/nails init --clone
```

For a LUKS volume it asks whether you accept the visible header. Type `yes` and it writes
that into [the settings file](#the-settings-file). Any other answer stops the clone.

The clone refuses while pacman's lock `/var/lib/pacman/db.lck` exists
(`clone-busy`). If no pacman runs, one that stopped halfway left the lock. Remove it.

Arch's kernel packages ship no kernel configuration, so the lockdown check before the
entry passes without one. The session itself stops when the kernel did not start the
lockdown module.

## About `init --clone`

`init --clone` copies the running system once. Later updates on the decoy do not reach the
copy, so update it inside a session.

It checks these things before the copy:

- The decoy and the computer are ready for `activate` (`init-not-ready`). It runs the same
  checks as `check`, on the newest kernel installed here too.
- The volume is empty (`clone-not-empty`) and has room and free inodes for the copy
  (`init-space`).
- No package manager is at work and no offline update is pending (`clone-busy`). It
  looks again after the copy and refuses it if a package manager ran meanwhile
  (`clone-copy`).
- There is no idle automount point where it reads (`clone-source`).
- A normal account has a login shell that is copied (`clone-source`). A shell in `/usr/local` needs
  `--with /usr/local`. One in a home directory is never copied, so set another one first with
  `sudo usermod -s /bin/bash <name>`. When only some accounts lack their shell, a note names them.

When the volume has a visible LUKS or BitLocker header, it then says what that shows and
asks whether you accept it. `yes` writes `accept-visible-header` for you. Any other answer stops
with nothing copied.

After that it asks for one new password for root and every normal account. You type it twice
and get up to three tries. The decoy's passwords do not open the copy, and a new one that
opens an account of the decoy is refused (`clone-password`).

During the copy it says every ten seconds how much is copied.

What is in the copy:

- Home directories start empty except for `/etc/skel`. `/opt`, `/usr/local` and
  `/var/lib/sss` are copied only when you ask with `--with /opt`, `--with /usr/local` or
  `--with /var/lib/sss`.
- Most of `/var` starts empty too. Of `/var/lib` only the package databases, the saved
  networks, Bluetooth pairings, the login screen's state, flatpak, snapd and a few more are
  copied ([the list](kexec-preview.md#cloning-a-debian-ubuntu-fedora-or-arch-system)).
  Containers and images of Docker or Podman, virtual machines of libvirt,
  databases, mail and the users' crontabs are not in the copy. A service that
  needs its files there may not start until you set it up again in a session.
- `/etc` is copied without the files that name the decoy's drives. These are `fstab`,
  `crypttab`, `crypttab.initramfs`, `clonetab`, `veritytab` and `integritytab`. The copy has the decoy's host name,
  network settings and SSH host keys.
- On GNOME and KDE Plasma the copy shows a locked dark teal pattern on the
  desktop and the lock screen, so you can tell it from the decoy at a glance.
  GNOME's login screen shows only a small tile of it, and KDE Plasma's shows nothing.
- The copy boots locked down (`lockdown=integrity`), so modules from outside the kernel's
  package such as DKMS or NVIDIA's do not load in it.
- System-wide autostart entries and user units from `/etc` are copied and not listed. Look
  through `/etc/xdg/autostart` and `/etc/systemd/user` in the copy for programs that
  contact other computers.

If it fails or you stop it after the copy began, start over. Make a new file system on the
volume, which erases everything on it. Put both programs back
([The programs](#the-programs)) and run it again.

## The settings file

The volume's settings are in `/run/data/etc/nails/kexec.conf` with one setting per line. A
line the program does not know is refused (`settings-line`).

Do not open this file with an editor on the decoy either, for the reason given
[above](#the-volumes-system). There you add a line with `tee -a` as shown below. To change or
remove a line, open the file in a session, where it is `/etc/nails/kexec.conf`, or on the
other computer.

| Line | When you need it |
|---|---|
| `accept-visible-header` | The volume is LUKS (or BitLocker) with its header on the disk (`visible-header`). |
| `accept-drive-log <serial>` | An NVMe drive of the computer, the volume's or another, keeps a persistent event log (`drive-log`). The refusal prints the line with the serial for each drive. |
| `accept-controller-log <uuid>` | The computer has a management controller, as servers do (`management-log`). The refusal prints the line with the computer's UUID. |
| `network tor` | You want every connection of a NixOS volume's system to go through Tor ([the Tor mode](kexec-preview.md#the-tor-mode)). Write it before `init`. |

On NixOS write the file before `init`. For a clone write it **after** `init --clone`,
because the clone refuses a volume that already holds an `etc` directory.
`accept-visible-header` is there already when you typed `yes` to the clone's question.

`check` and `activate` name everything these `accept-` lines cover in one run. One block in
their output has the file and every line to add. In `check` it starts with
`warning  settings:`. `init` shows the same block as a warning before it builds.
`init --clone` shows it before it copies but without `accept-visible-header`, because it asks
you about that.

```bash
sudo mkdir -p /run/data/etc/nails
echo accept-visible-header | sudo tee -a /run/data/etc/nails/kexec.conf
```

## The first entry

Run `check` again. Now it makes every check `activate` makes before the close, and it
enters nothing. Each refusal has a `fix:` line under it:

```bash
sudo /run/data/nails check
```

The clone may already have said that `check` will refuse a setting it copied. Delete the
path it names, such as `/run/data/etc/systemd/system/service.d`. No new copy is needed.

Fix what it refuses and run it again until the last line starts with `Ready`. Then run:

```bash
sudo /run/data/nails activate
```

`activate` checks again, lists the start settings it will not carry over and asks you to
type `yes`. The decoy then shuts down, and unsaved work in programs that do not close
cleanly is lost.

A refusal before the final kernel load leaves the decoy running. The volume is still open
when the refusal came before the close. From that load on, any failure that NAILS sees
powers the computer off.

The first entry with a kernel and firmware is a trial, and `activate` says so. If the screen
stays dark, wait about ten minutes and then hold the power button. Wait two hours when
`activate` said that an update or an SELinux relabel is waiting
([why](operator-guide.md#the-first-entry)).

Log in as your normal user within ten minutes. The session powers off when nobody has
logged in by then, also while the login screen waits.

Inside the session, `/nails` is the program. This is an orderly power-off:

```bash
sudo /nails deactivate
```

This powers the computer off at once:

```bash
sudo /nails emergency
```

The session ends only in a power-off, and the next power-on starts the decoy.

If an entry stopped halfway, `check` or `activate` can report a loaded kernel
(`kexec-loaded`). Save your work and run this. It asks for a `yes`, unloads the kernel and
powers the computer off at once:

```bash
sudo /run/data/nails activate --cancel
```

`sudo /run/data/nails status` shows the last entry and whether a kernel
is loaded.

## After an update

- **Outside lockdown** the entry boots the newest kernel on the volume or the one
  `activate --kernel <release>` names (`kernel-release`). If the last start with the newest
  kernel did not finish, `activate` can offer one that worked before
  ([when](kexec-preview.md#the-entry-journal-and-status)). Press Enter to take it or type
  `n` to keep the newest.
- **Under Secure Boot or lockdown** the session runs the decoy's running kernel. After a
  kernel update on the decoy, the copy has no modules for it and `activate` refuses
  (`kernel-modules`). Install that kernel in the volume's system, or start the decoy on a
  kernel the copy has.
- **A new release of NAILS.** The new `nails` needs its own `nails-init` beside it. One of
  another release is refused (`init-version`). The volume's system must hold both, or
  `activate` refuses (`kernel-hook`).
  - On NixOS unpack both onto the volume again, as in
    [The programs](#the-programs), and run `init` again. Use `tar` and not a plain
    `cp`, which writes through the link `/run/data/nails`.
  - For a clone no command does it yet, because `init --clone` takes only an empty volume.
    Save the new files on the volume in a session, for example in `/new`. Then put them in
    place yourself on the decoy with the volume mounted. Do this only for a copy you have
    entered before. After an `init --clone` that was stopped, by a power loss for example,
    these lines would make an unfinished copy look finished. It could hold this system's own
    password hashes. Make a new file system and run `init --clone` again instead.

    ```bash
    cd /run/data
    sudo chmod 0755 new/nails new/nails-init
    sudo cp --remove-destination new/nails new/nails-init usr/local/sbin/
    sudo cp --remove-destination new/nails-init usr/lib/systemd/system-shutdown/nails-power-off
    sudo ln -sfn usr/local/sbin/nails nails
    sudo rm -f usr/local/sbin/nails-kexec
    cd /
    ```

    Use `cp` here and not `install`. On Fedora `install` gives files below `/run` an
    SELinux label that takes away rights they need in the session. `nails-kexec` is the
    program's name in an earlier preview. The last line leaves the volume, because it
    can't be closed while a shell is in it. No VM test covers this. Run `check`
    afterwards.
  - If you use the window, unpack `gui/` of the same release again too, as
    [Installing the window](gui.md#installing-the-window) says. `nails` refuses a window
    of another release.
