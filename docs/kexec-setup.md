# Setting up the kexec entry

This guide sets up the kexec preview (`nails-kexec`) on a supported
distribution. The preview is unreleased and makes no safety claim; the
[threat model](threat-model.md) describes the released tool only. How it works
and what it does not cover is in [kexec-preview.md](kexec-preview.md).

"(needs #NNN)" marks something that works only once that pull request is
merged. Without any mark it works on `next` today.

| Decoy | How the hidden system is made | Status |
|---|---|---|
| NixOS | `init <flake>#<configuration>` | on `next` |
| Debian 13 | `init --clone` | needs #312 |
| Ubuntu 24.04, 26.04 | `init --clone` | needs #312 and #324 |
| Fedora 44, 45 | `init --clone` | needs #329 |
| Arch | `init --clone` | needs #331 |

Fedora Silverblue, Kinoite, CoreOS and other image-based systems are refused.

## 1. Every distribution

In the commands, `/dev/sdX2` is the partition (or whole disk) for the volume,
`data` the mapping name and `/mnt/data` the mount point. Keep names neutral and
set no file system label. Type the commands with shell history off
(`set +o history` in bash).

### The computer

`activate` refuses until these hold. The identifier in parentheses is what it
prints.

| Refusal | Fix |
|---|---|
| No working IOMMU (`iommu-off`) | Turn on VT-d or the AMD IOMMU in the firmware. Add `intel_iommu=on` (Intel) or `amd_iommu=force_isolation` (AMD) to the decoy's kernel command line and restart. Do not use `iommu=pt` or `iommu.passthrough=1`. |
| A USB disk, memory card or disc is attached (`storage-attached`) | Unplug it, or eject the disc. The volume's own disk may be a USB disk, but not behind Thunderbolt or USB4 (`disk-tunnel`). |
| Only an NVIDIA GPU drives the displays (`display-nvidia-only`) | Set the firmware to hybrid or integrated graphics. |
| AMD Raven, Dali or Picasso APU (`display-no-reset`) | No fix. |
| A second NVMe drive beside an NVMe volume disk (`nvme-other`) | Use another disk. No longer refused (needs #348). |
| The NVMe drive keeps a persistent event log (`drive-log`) | Use another disk, or accept the record: put the `accept-drive-log <serial>` line the refusal names in `/mnt/data/etc/nails/kexec.conf`. |
| NVMe or VMD driver built into the volume's kernel (`kernel-storage`) | Use the distribution's generic kernel, not a cloud kernel. |
| A visible LUKS or BitLocker header (`visible-header`, needs #321) | A VeraCrypt volume, plain dm-crypt or a LUKS volume with a detached header passes. To keep an ordinary LUKS volume, add the line `accept-visible-header` to `/mnt/data/etc/nails/kexec.conf`. |
| A running hardware watchdog (`hardware-watchdog`, `watchdog`) | Set `RuntimeWatchdogSec=off`, or disable it in the firmware. |
| `activate` runs inside a service (`unit`) | Start it from a console or ssh login, or with `systemd-run --scope`. |
| A program blocks shutdown (`shutdown-blockers`) | Finish or close it. `systemd-inhibit --list` names it. |

### The decoy

The decoy must keep no record on its own disk. The kexec entry has no override
for these checks. Per-distribution commands are below;
[decoy-requirements.md](decoy-requirements.md) explains each rule.

- journald keeps its journal in RAM (`Storage=volatile`).
- No syslog daemon, no `auditd`, no `tuned` that writes its own log file.
- kdump is off.
- No disk swap and no hibernation. zram swap is fine.
- Nothing may run `updatedb` (`locate-database`).
- unattended-upgrades does not install at shutdown, and no run is in progress.

### The volume

The volume is an empty ext4 file system on dm-crypt over a partition or a whole
disk. Do not allow discards. With LUKS2:

```bash
sudo cryptsetup luksFormat --type luks2 /dev/sdX2   # erases /dev/sdX2
sudo cryptsetup open --disable-keyring /dev/sdX2 data
sudo mkfs.ext4 /dev/mapper/data
sudo mkdir -p /mnt/data
sudo mount /dev/mapper/data /mnt/data
```

`init` refuses a key kept in the kernel keyring, hence `--disable-keyring`.
Other volume types are in [backends.md](backends.md).

### The programs

Build both on another machine or in a hidden session, not on the decoy:

```bash
nix build .#nails-kexec -o kexec
nix build .#nails-init -o init
```

Copy them onto the volume. Root must own them, and nobody else may be able to
write them or a directory above them:

```bash
sudo install -m0755 kexec/bin/nails-kexec init/bin/nails-init /mnt/data/
```

### Volume layout

```text
/mnt/data/
  nails-kexec        the program you run
  nails-init         must be beside nails-kexec
  nails              link to nails-kexec, made by init
  etc/nails/         settings (kexec.conf)
  usr/, etc/, ...    the hidden system, written by init
```

If the volume also holds the NAILS engine at `/mnt/data/nails`, `init` refuses
(`init-link-taken`). Move the engine into `/mnt/data/engine/` and put both
kexec programs beside it, then use `/mnt/data/engine/nails-kexec` in the
commands below. The engine's configuration and window folder move too: follow
[Sharing a volume with the engine](kexec-preview.md#sharing-a-volume-with-the-engine).

## 2. Prepare the decoy and run `init`

Do the decoy preparation once, restart, then unlock and mount the volume and
run `init`.

### NixOS

Add to the decoy's configuration, rebuild and restart (use
`amd_iommu=force_isolation` on AMD):

```nix
{ lib, ... }:
{
  boot.kernelParams = [ "intel_iommu=on" ];
  services.journald.storage = "volatile";
  systemd.coredump.settings.Coredump = { Storage = "none"; ProcessSizeMax = 0; };
  swapDevices = lib.mkForce [ ];
}
```

Leave `services.rsyslogd`, `services.syslog-ng`, `security.auditd`,
`services.tuned`, `services.locate` and `boot.resumeDevice` off.

The hidden system is its own `nixosConfigurations.<name>` in a flake. Give it a
user with a password (`hashedPassword` or `hashedPasswordFile`) and no network
mounts. With #286, `init` asks for a separate login password of each account
itself (needs #286). `init` turns off the boot loader and the initrd and
replaces the file systems and swap. It does not remove other references to
disks (mount units, `crypttab`), so take those out.

```bash
sudo /mnt/data/nails-kexec init /etc/nixos#<name>
```

### Debian 13 (needs #312)

```bash
sudo apt install cryptsetup python3-gi
# IOMMU (amd_iommu=force_isolation on AMD)
echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX intel_iommu=on"' |
  sudo tee /etc/default/grub.d/50-iommu.cfg
sudo update-grub
# journal in RAM
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
sudo systemctl restart systemd-journald
```

Then fix what applies to your install:

| Refused because | Fix |
|---|---|
| A syslog daemon | `sudo systemctl disable --now rsyslog.service syslog.socket`, then `sudo systemctl mask rsyslog.service syslog.socket`, or remove the package. |
| auditd | `sudo systemctl disable auditd.service`, `sudo systemctl mask auditd.service`, `sudo auditctl --signal stop`. |
| kdump | `sudo systemctl disable --now kdump-tools`, then restart. |
| Swap | `sudo swapoff -a` and remove the swap line from `/etc/fstab`. |
| plocate | `sudo apt purge plocate` |
| unattended-upgrades installs at shutdown | Set `Unattended-Upgrade::InstallOnShutdown` to `false`, or leave it unset. |
| An upgrade is running (`unattended-upgrade-run`) | Wait for it to end. |
| `LOAD_KEXEC=true` in `/etc/default/kexec` (`load-kexec`) | Set it to `false`. |

```bash
sudo /mnt/data/nails-kexec init --clone
```

### Ubuntu 24.04 and 26.04 (needs #312, #324)

Do everything in the Debian section except `init --clone`. A default Ubuntu
install also needs these:

```bash
sudo systemctl disable --now rsyslog.service syslog.socket
sudo systemctl mask rsyslog.service syslog.socket
sudo systemctl disable --now apport.service          # crash-reporter
sudo systemctl disable --now kdump-tools             # armed by default on 26.04
sudo apt purge plocate                               # if installed
sudo swapoff -a                                      # and remove /swap.img from /etc/fstab
```

If `systemd-coredump` is installed, set `Storage=none` and `ProcessSizeMax=0`
in `/etc/systemd/coredump.conf.d/50-discard.conf` and mask
`apport-coredump-hook@.service`.

The clone refuses while snapd runs (needs #324). Stop it for the copy:

```bash
sudo systemctl stop snapd.socket snapd.service
sudo /mnt/data/nails-kexec init --clone
```

### Fedora 44 and 45 (needs #329)

```bash
sudo dnf install cryptsetup tar policycoreutils
sudo grubby --update-kernel=ALL --args=intel_iommu=on   # AMD: amd_iommu=force_isolation
# journal in RAM (Fedora keeps it on disk by default)
sudo mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
sudo systemctl restart systemd-journald
# auditd (it refuses `systemctl stop`)
sudo systemctl disable auditd.service
sudo systemctl mask auditd.service
sudo auditctl --signal stop
# plocate, if installed
sudo dnf remove plocate
# sssd: a warning, not a refusal
sudo systemctl disable --now sssd.service sssd-kcm.socket
# core dumps
sudo mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
```

Skip the sssd line if the computer logs you in through a domain. If `tuned`,
firewalld or ABRT are installed, see
[tuned, firewalld and ABRT](decoy-requirements.md#tuned-firewalld-and-abrt).
Restart, then:

```bash
sudo /mnt/data/nails-kexec init --clone
```

SELinux stays enforcing. `init` labels the copy with its own policy.

### Arch (needs #331)

```bash
sudo pacman -S --needed cryptsetup
# IOMMU with GRUB (AMD: amd_iommu=force_isolation). With another boot loader,
# add the word to its kernel options.
sudo sed -i 's/^GRUB_CMDLINE_LINUX_DEFAULT="/&intel_iommu=on /' /etc/default/grub
sudo grub-mkconfig -o /boot/grub/grub.cfg
# journal in RAM, core dumps off
sudo mkdir -p /etc/systemd/journald.conf.d /etc/systemd/coredump.conf.d
printf '[Journal]\nStorage=volatile\n' |
  sudo tee /etc/systemd/journald.conf.d/50-volatile.conf
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' |
  sudo tee /etc/systemd/coredump.conf.d/50-discard.conf
sudo systemctl restart systemd-journald
```

Also disable any swap, syslog daemon, auditd or plocate you added (see the
table in the Debian section; remove plocate with `sudo pacman -Rns plocate`).
Restart, then:

```bash
sudo /mnt/data/nails-kexec init --clone
```

## 3. About `init --clone`

- It copies the running system once. Updates on the decoy do not reach the
  copy; update it inside a hidden session.
- Close package managers first. It refuses while one holds its lock or an
  offline update is pending.
- It asks for one new password, twice, for root and all normal accounts. The
  decoy's passwords do not open the copy.
- Home directories start empty (only `/etc/skel`). `/opt`, `/usr/local` and
  `/var/lib/sss` are copied only if you ask: `--with /opt`,
  `--with /usr/local`, `--with /var/lib/sss`.
- `/etc` is copied, apart from `fstab` and `crypttab`, so the copy has the
  decoy's host name, network settings and SSH host keys.
- On GNOME and KDE Plasma the copy shows a locked dark teal pattern on the
  desktop, the lock screen and the login screen, so you can tell it from the
  decoy at a glance.
- If it fails after copying began, make a new file system on the volume and
  run it again.

## 4. Daily use

Unlock and mount the volume, then:

```bash
sudo cryptsetup open --disable-keyring /dev/sdX2 data
sudo mount /dev/mapper/data /mnt/data
sudo /mnt/data/nails-kexec activate
```

`activate` runs its checks, lists the start settings it will not carry over and
asks you to type `yes`. **The decoy then shuts down.** Unsaved work in programs
that do not close cleanly is lost. A refusal before the final kernel load leaves
the decoy running; from that load on, any failure powers the computer off.
`Ctrl-C` stops the entry under the same rule.

Inside the hidden session, `/nails` is the program:

```bash
sudo /nails deactivate   # orderly power-off
sudo /nails emergency    # power off at once
```

On the decoy, if an entry stopped halfway and `activate` reports a loaded
kernel (`kexec-loaded`), this powers the computer off:

```bash
sudo /mnt/data/nails-kexec activate --cancel
```

## What the hidden session looks like

- It is a separate system, booted from the volume by kexec. It is not an
  overlay on the decoy: what you write stays on the volume for next time.
- The decoy's disks are off limits to it, and it mounts nothing from their
  `fstab` or `crypttab`.
- You log in at its own login screen or console.
- It ends only in a power-off. The next power-on starts the decoy.
- **NixOS:** the system built from your configuration.
- **Clones:** the decoy's installed programs and `/etc`, empty home
  directories and the new password. The kernel is locked down
  (`lockdown=integrity`, needs #331), so DKMS and other out-of-tree modules,
  such as NVIDIA's, do not load.
- **Under Secure Boot or lockdown** the session runs the decoy's running
  kernel. After a kernel update on the decoy, `activate` can refuse with
  `kernel-modules` because the copy has no modules for it.
