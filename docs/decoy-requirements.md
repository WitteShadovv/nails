# Decoy requirements

This page explains what the decoy system must keep, and must not keep, before
you enter a hidden session. The commands for each distribution are in
[kexec-install.md](kexec-install.md). Every refusal of `check` and `activate`
is in [kexec-refusals.md](kexec-refusals.md) with its fix.

**Contents:** [Why the decoy matters](#why-the-decoy-matters) ·
[What is refused](#fail-closed-activation-is-refused) ·
[What only warns](#warn-surfaced-never-blocking) ·
[Hardware](#hardware) · [Per distribution](#per-distribution) ·
[Background on single rules](#background-on-single-rules) ·
[Decoys joined to a domain](#decoys-joined-to-a-domain) ·
[Setup traces](#setup-traces-an-examiner-looks-for)

## Why the decoy matters

The session never runs on the decoy's kernel and never mounts a decoy disk.
What the decoy can still record is what happens between the moment you type
`activate` and the kexec. That is the command itself, the open and mounted
volume and the decoy's own shutdown. An *amnesic* decoy keeps none of that on
its disk.

Make every change here **before you unlock the volume** and restart the computer
afterwards.

## Fail closed (activation is refused)

`check` reports these and `activate` refuses on them. There is no override.

| On the decoy | Identifier | Why |
|---|---|---|
| A journal kept on disk | `decoy-persistence`, `log-journal` | It records `activate` with the volume's path, and the shutdown. |
| A syslog daemon (rsyslog, syslog-ng) or an audit daemon | `decoy-persistence`, `log-syslog`, `log-audit` | It records the same in files of its own. |
| Process accounting (`acct`, `psacct`), or atop's daemon with its lists on a disk | `log-accounting` | It writes a dated record of each program that ends. That includes those `activate` starts. |
| A program that has saved the disks' counters since the start: sysstat's collector, PCP's pmlogger, collectd or munin | `log-accounting` | A sample taken while the volume is open can show one more disk, with its reads, its writes and the time. The old records can show every earlier opening. A default Ubuntu has sysstat on. |
| sudo's I/O logging, or a recorder such as `script` or tlog | `terminal-recorded` | It stores what NAILS prints on the disk. |
| tuned that writes its own log file | `decoy-persistence` | It logs its stop, which dates the entry. |
| kdump armed, or a crash kernel loaded | `decoy-persistence`, `crash-kernel` | A crash would write memory to a disk, and the volume's key with it. |
| A crash store the entry cannot mute: ACPI ERST, an IPMI panic event, `mtdoops`, a Hyper-V guest | `crash-collector` | A crash during the entry would leave a record in the firmware, a controller or the host. |
| apport, kerneloops while every user may read the kernel log, or an abrt that does not stop | `crash-reporter` | They write reports of crashes to the disk. |
| unattended-upgrades set to install at shutdown | `decoy-persistence` | It would run at the entry's shutdown. |
| A daily unattended-upgrades run in progress | `unattended-upgrade-run` | The shutdown makes it stop and log that. |
| Swap on a disk | `swap` | It can take the pages that hold the keys. zram without a backing disk passes. |
| An updatedb that runs or that something can start | `locate-database` | It writes the names of the volume's files to the decoy. |
| smartd's attribute log or saved state | `smartd-log` | They date the drive's power-on hours. |
| fapolicyd | `fapolicyd` | It sees and may log every file you open. |
| A program that watches the volume's files | `watch-mark` | It may note their names on the decoy. |
| A saved disk passphrase in a GNOME keyring or KWallet | `secret-store` | Whoever unlocks the decoy could read it. |
| A line in `/etc/fstab`, `/etc/crypttab` or `/etc/crypttab.initramfs` that opens or mounts the volume. Also one in `/etc/clonetab`, `/etc/veritytab` or `/etc/integritytab` that names it, or any line that cannot be read plainly. | `backend-entries` | The decoy's own configuration would name the volume. |
| On NixOS, an `/etc/nixos` that names the volume or NAILS | `suspicious-nails-reference` | The same. |
| The volume on a disk the decoy boots from, in a partition typed as swap, `/home`, `/srv`, `/var` or `/var/tmp` | `backend-partition-type` | systemd can mount or use it at the decoy's next boot. |
| The volume mounted a second time | `hidden-volume` | The decoy's desktop and indexers can read it there. |
| The volume in an encrypted container file | `stack-disk` | Its blocks lie in a file of the decoy. Starting `nails` from it can already have changed that file's access time on the decoy's disk ([backends.md](backends.md#container-files)). |
| The volume on Linux software RAID (md) | `stack-disk` | The entry opens a volume on one physical disk only. |
| LVM, multipath or dm-integrity above or below the volume's crypt layer | `stack-not-crypt` | The entry carries crypt layers only. |
| Discards allowed on the volume | `backend-detect` | They can show or destroy hidden data ([backends.md](backends.md#discards-trim)). |

What could stop the restart is refused too:

- a program that blocks the shutdown (`shutdown-blockers`)
- a masked `poweroff.target` (`kexec-target`)
- a systemd older than 254 (`systemd-version`)
- a kernel load that is not allowed (`kexec-disabled`, `kexec-limit`)
- a kexec-tools that loads its own kernel (`load-kexec`)
- a watchdog (`watchdog`, `hardware-watchdog`)
- a hardware clock that something else holds (`clock`)

Start `activate` from a text console, ssh or a terminal in a scope of its own.
Do not start it from a service or a container (`unit`, `pid-namespace`).

## Warn (surfaced, never blocking)

These are printed as warnings and do not stop the entry. Fix them all the same.

- A shell that writes each command to its history as it runs
  (`incremental-history-flush`). See
  [Shell history hardening](#shell-history-hardening).
- An outer VeraCrypt volume of the same device open for writing
  (`outer-volume`). Close it because a write to it can overwrite the hidden
  volume.
- These findings of `decoy-persistence`:
  - core dumps kept by systemd-coredump
  - sudo's own log file
  - sssd in use
  - firewalld logging to a file
  - abrt
  - crash records in pstore
  - a root file system that records access times
- Traces of the volume in LVM's archives or in udisks2's state
  (`residue-catalog`).
- An unusual partition type (`backend-partition-type`). This is one of the root,
  EFI or boot types, or one the check cannot read.
- A telling name for the volume's mapping, mount point or label
  (`hidden-volume`). Use neutral names and no label.

## Hardware

- No management controller (`management-log`) and no NVMe drive with a
  persistent event log (`drive-log`), unless you accept its log in the
  [settings file](kexec-install.md#the-settings-file).
- An IOMMU that is on in the firmware and on the kernel command line
  (`intel_iommu=on`, on AMD `amd_iommu=force_isolation`) and not in passthrough.
  With AMD graphics the decoy's kernel and the volume's must be older than Linux
  7.4. From 7.4 on the kernel leaves AMD graphics out of the IOMMU whatever the
  word says. This was read in the kernel's source.
- Linux 6.3 or newer as the volume's kernel (`kernel-too-old`).
- A kernel that puts the Intel graphics and camera behind the IOMMU, in the
  decoy and in the volume. Ubuntu's leaves out many Intel graphics of the 6th,
  7th and 10th generation and the camera unit (IPU) of many Intel laptops. Every
  kernel leaves out the graphics of the 5th generation.
  [The install guide](kexec-install.md#the-computer) says how to look before you
  choose a distribution.
- Graphics that start again warm. An NVIDIA GPU must not be the only one that
  drives the displays. There must be no AMD Raven, Raven2, Dali or Picasso APU.
- No hardware watchdog left running and none kept armed across the restart.
- No firmware event log in flash (coreboot, GSMI). An ACPI ERST table is
  accepted only with `erst_disable` on the kernel command line.
- No other removable media at the entry. The volume's disk must not be behind
  Thunderbolt or USB4.
- A hardware clock kept in one convention (UTC or local time) since the last
  restart.
- systemd 254 or newer (`systemd-version`).

The volume's own rules are in [backends.md](backends.md).

## Per distribution

[kexec-install.md](kexec-install.md) has the commands. The tests named here run
in VMs under QEMU (`nix/kexec-tests` and `ci/kexec_distro.py`). The distributions
run as cloud images without a desktop, except for one test with Fedora KDE
Plasma.

### NixOS

The volume's system is a NixOS configuration of its own. `nails init` builds it
into the volume's Nix store. The decoy needs:

- a volatile journal
- no syslog, audit, tuned or locate service
- no `swapDevices`
- discarded core dumps
- `intel_iommu=on`, or `amd_iommu=force_isolation` on AMD

`init` turns these off in the configuration:

- the initrd
- swap
- timers and cron jobs
- the boot loader (GRUB, systemd-boot and extlinux). Turn off any other
  yourself.

It does not remove mount units, automounts, `/etc/crypttab` entries or network
mounts. Take those out yourself.

The flow tests cover LUKS2 and two VeraCrypt volumes, on virtio, NVMe, USB and
SATA. `kexec-init-n1` runs the real `init` and boots the system it installed.
That test puts the system into the volume's Nix store first, so no test covers a
real build or download.

### Debian

This covers Debian 13. The volume's system is a copy of the running decoy
(`nails init --clone`). Use the distribution's generic kernel because cloud
kernels build the NVMe driver in (`kernel-storage`).

A default install keeps its journal on disk and has a swap with a resume device
for hibernation. All of them have to go.
[The block in the guide](kexec-install.md#debian-13) does that.

Tested by `kexec-clone-d13` and `kexec-clone-d13-posture`.

### Ubuntu

Ubuntu 24.04 and 26.04 work as Debian does. A default install also has rsyslog,
sysstat, apport and a swap file. Servers and desktops from 24.10 also have
kdump-tools. The installer arms it on a computer with enough CPU threads, memory and
disk space. All of them have to go. 24.04's 6.8 kernel needs
`linux-modules-extra`. Stop snapd for the copy. Ubuntu's kernels leave many Intel
graphics of the 6th, 7th and 10th generation out of the IOMMU
([Hardware](#hardware)).

Tested by:

- `kexec-clone-u2404`
- `kexec-clone-u2604`
- `kexec-clone-u2604-sb` (Secure Boot)
- `kexec-clone-u2404-upgrade`
- `kexec-clone-u2604-load-kexec`

No test shows each refusal on a stock install.

### Fedora

This covers Fedora 44 and 45. Fedora keeps its journal on disk and runs auditd
by default. Both have to go. A default Workstation install also has rsyslog, plocate,
tuned, tuned-ppd, firewalld and ABRT. Its zram swap is fine. Image-based editions
(Silverblue, Kinoite, CoreOS, bootc images) cannot be cloned.

SELinux stays enforcing, and the clone labels the copy with its own policy. In
the copy, systemd-oomd and systemd-ssh-issue may not send to the journal's
socket where their domains enforce. Their log lines are lost there.

Tested by `kexec-clone-f44` and `kexec-clone-f45`, each with SELinux enforcing,
by their `-kexec` and `-halt` variants and by `kexec-clone-f44-deactivate`.

### Arch

Do not upgrade the kernel between the restart and the clone. The clone boots
with `lockdown=integrity`. Because of that, modules from outside the kernel's
package (DKMS, `nvidia-open`) do not load in the session.

Tested by `kexec-clone-arch`, `kexec-clone-arch-kexec`,
`kexec-clone-arch-halt` and `kexec-clone-arch-deactivate`.

## Background on single rules

### The sudo-log exposure and its mitigation

sudo logs every command line with its full path to the journal or to syslog.
With a volatile journal that record is in RAM only. sudo can also keep files of
its own. Remove these from `/etc/sudoers` and `/etc/sudoers.d/`:

- `Defaults logfile=`, which `decoy-persistence` warns about
- every I/O logging option (`log_input`, `log_output`, the `LOG_INPUT` and
  `LOG_OUTPUT` tags)

Do not use a recorder such as `script` or tlog either. `terminal-recorded`
refuses I/O logging and recorders before anything else is printed.

### What the decoy journal keeps

The journal holds your unlock and mount commands, `activate` and the decoy's
shutdown. On a volatile journal all of it is in RAM and is not carried into
the session. The next power-on starts an empty journal. `init` and
`init --clone` refuse while the journal is on the disk (`log-journal`). By then it
holds the unlock, the mount and that command, so make it volatile before you open
the volume. A journal that was on the disk until then stays there and keeps those
commands. [Delete it](kexec-refusals.md).

### Shell history hardening

Type every command that names the volume in a shell that keeps no history:

- bash: `set +o history`
- zsh: `unset HISTFILE`
- fish: start one with `fish --private`, with a space before it

Do it before the first such command, and again in a root shell from `su` or
`sudo -i`. `activate` kills the decoy's interactive shells right before the
restart, so a shell that saves its history only when it ends does not write the
last commands. That does not help with a shell that writes each command as it
runs:

- zsh with `INC_APPEND_HISTORY`, `SHARE_HISTORY` or `INC_APPEND_HISTORY_TIME`
  (NixOS and Oh My Zsh turn `SHARE_HISTORY` on)
- bash with `history -a` or `history -w` in `PROMPT_COMMAND`
- fish outside private mode
- tools such as atuin

`check` does not read zsh's startup files, so it always warns for zsh.
[bash-history-forensics.md](bash-history-forensics.md) has the details.

### tuned, firewalld and ABRT

**tuned** started with `-l` or `-d` writes a log file and is refused. Fedora's
units start it that way. Give each unit a drop-in and restart both:

```ini
# /etc/systemd/system/tuned.service.d/50-journal.conf
[Service]
ExecStart=
ExecStart=/usr/sbin/tuned -P
StandardError=journal
```

```ini
# /etc/systemd/system/tuned-ppd.service.d/50-journal.conf
[Service]
ExecStart=
ExecStart=/usr/sbin/tuned-ppd
StandardError=journal
```

Disabling tuned is not enough while tuned-ppd is installed because D-Bus starts
it. Masking both works too but takes the power profiles from the desktop.

**firewalld** appends its warnings to `/var/log/firewalld` and only warns. On
Fedora set `FIREWALLD_ARGS=--log-target=syslog` in `/etc/sysconfig/firewalld`.
On NixOS set `services.firewalld.extraArgs = [ "--log-target=syslog" ];`. Then
restart it.

**ABRT** keeps crash reports in `/var/spool/abrt`. `activate` stops it and
refuses if it does not stop. Turn it off with
`sudo systemctl disable --now abrtd.service`.

### Unattended upgrades

Debian's and Ubuntu's unattended-upgrades has a helper that waits for the
shutdown. A daily run in progress at that moment is stopped and logs it, so
`activate` refuses until the run has ended
(`systemctl status apt-daily.service apt-daily-upgrade.service`).

With `Unattended-Upgrade::InstallOnShutdown` on, the helper would install
updates during the entry. Set it to `false`. Install `python3-gi` too. Without
it the helper writes two lines to its log each time it starts.

### Pending offline updates

GNOME Software and `dnf system-upgrade` can stage an update for the next boot
(the link `/system-update`). `init --clone` refuses while one is pending
(`clone-busy`). Let it run at a boot first. `activate` does not check the
decoy for one. The decoy installs it at its next power-on, as it would have
anyway.

### The locate database

An updatedb run (plocate, mlocate, `services.locate`) while the volume is
mounted writes the names of its files into a database on the decoy. `check`
refuses while an updatedb runs or while a unit, cron job or `at` job could
start one, whatever its configuration tells it to skip. Remove the package or
mask both its timer and its service. On Debian and Ubuntu purge it because
`apt remove` leaves a cron script behind.

### Attaching the drive

A desktop may mount the volume a second time as soon as you unlock it. `check`
then refuses (`hidden-volume`) until you unmount that copy. The refusal names
it. Turn off automatic mounting in the desktop's settings. Unlock with
`cryptsetup` in a terminal and not from the file manager.

### The window

You can enter without the window, with `activate` in a terminal. The desktop
sees the window, so [the window](gui.md#on-the-decoy) asks more of the decoy:

- GNOME on Debian 13, Fedora 44, NixOS 26.11 or Ubuntu 26.04, or KDE Plasma on
  Fedora 44 or NixOS 26.11. These passed the [trace test](gui.md#the-trace-test).
- A Wayland session, no swap on a disk, and no journal, syslog or audit log on a
  disk. See the [whole list](gui.md#on-the-decoy).
- No program you added that records windows, commands or the clipboard. The
  launcher does not look for such programs.
- No program of your account that you do not trust, because
  [it could operate the window](threat-model.md#the-window-on-the-decoy).

Close the window before you log out, and before you unplug a stick that was
mounted when it started. Close open terminals yourself before you enter, because
a terminal can keep what you typed in it.

### Session-time records

Some records only say that the computer was on or off and not what happened. An
examiner can compare them with each other:

- timesyncd's clock stamp (`/var/lib/systemd/timesync/clock`) and chrony's drift
  file date the decoy's shutdown at the entry and its next boot.
- Persistent timers that came due during the session run at the decoy's next
  boot, and their stamps show it.
- The drive's power-on hours go on during a session. No software can change
  that.

Between them they leave hours in which the drive ran and the decoy has no
records. Use the decoy normally so that such gaps are ordinary.

## Decoys joined to a domain

A decoy that logs in through a domain (sssd with Active Directory or FreeIPA)
is not tested. The domain controller keeps its own records of the decoy's
logins. Nothing on this computer can get at them. `check` warns while sssd is in
use or has left its state files.

Fedora turns `sssd-kcm.socket` on by default, so the warning also comes on a
Fedora decoy that is in no domain. If nothing on the decoy needs sssd, turn it
off and delete the files the warning looks for:

```bash
sudo systemctl disable --now sssd.service
sudo systemctl disable --now sssd-kcm.socket
sudo rm -f /var/lib/sss/db/config.ldb /var/lib/sss/db/config_kcm.ldb \
  /var/lib/sss/mc/passwd /var/lib/sss/mc/group /var/lib/sss/mc/initgroups \
  /var/lib/sss/mc/sid /var/lib/sss/secrets/secrets.ldb \
  /var/lib/sss/pipes/nss /var/lib/sss/pipes/pam
```

Skip the second command where that socket does not exist. On NixOS do not use
the two `systemctl` commands. Set `services.sssd.enable` and
`services.sssd.kcm` to `false` and rebuild instead. You lose the Kerberos
tickets sssd kept. On Fedora `kinit` uses that cache by default. Other files of
sssd stay, such as the cache of each domain.

## Setup traces an examiner looks for

Setting up and opening an encrypted volume leaves traces that have nothing to
do with a session. `nails verify --offline --examiner` reports those it knows
on an image of the decoy
([how to run it](operator-guide.md#checking-the-decoy-for-traces)).

### LVM metadata archives

LVM keeps copies of volume group metadata in `/etc/lvm/archive` and
`/etc/lvm/backup`, with command lines and times. Never run LVM tools on the
volume from the decoy.

A decoy installed on LVM has a backup of its own group. That is no trace of the
volume, and `check` does not warn about it.

### udisks2 state

Unlocking through the desktop leaves state in `/var/lib/udisks2` and may save
the passphrase. Use `cryptsetup` and `mount` in a terminal.

### crypttab and fstab

Never list the volume in the decoy's `/etc/crypttab` or `/etc/fstab`, not even
with `noauto`. The entry refuses while such a line is there
(`backend-entries`). Remove it long before you use the volume again because
backups and snapshots of the file keep it.

The same rules apply to `/etc/crypttab.initramfs`. On Arch the `sd-encrypt` hook
of mkinitcpio copies that file into the initramfs as its crypttab.

The same goes for `/etc/clonetab`, `/etc/veritytab` and `/etc/integritytab`.
systemd 262 and newer copy one device over another at boot for a line of
`/etc/clonetab`, which could overwrite the volume. The entry also refuses a line
there, or a `data-device=` in `/etc/integritytab`, that writes to any part of the
volume's drive.

The lines an installer writes for an encrypted system pass. That includes the
line of Debian's live images, which has `keyscript=/bin/cat` and the key file
`/crypto_keyfile.bin`. Any other `keyscript=` with a path as its key is refused.
So are a key file in the volume and any text after a line's options, even a
comment.

### Encryption headers, high-entropy space and containers

A LUKS header, a partition full of random-looking data and a large file with no
known header all suggest an encrypted volume. If you fill the disk's free space
with random data when you set the disk up, the volume's region does not stand
out by itself.

### Partition types systemd acts on

On the disk the decoy boots from, systemd can mount or use a partition at every
boot by its GPT type alone. Give the volume's partition the generic Linux type.
Never give it the type of a `/home`, `/srv`, `/var`, `/var/tmp` or swap partition
(`backend-partition-type`). Change it from another system and not from the decoy.

### Backend tooling and history

These all say that an encrypted volume was opened:

- VeraCrypt on the decoy
- a recently used `cryptsetup`
- VeraCrypt's `History.xml`
- a line in a shell history

Turn VeraCrypt's history off, mount the decoy's root `noatime` and harden the
shell history as above.
