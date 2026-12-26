# What NAILS refuses, and what to do

This page lists what a stock install of each distribution must change before
`nails init` and `nails activate` go on. After that it lists every identifier
a refusal can have and what to do about it. The install steps are in
[kexec-install.md](kexec-install.md). The reasons behind the decoy's rules are
in [decoy-requirements.md](decoy-requirements.md).

## How a refusal reads

Most commands print a refusal as one line that ends with its identifier in
parentheses:

```text
the hardware clock does not read (/dev/rtc0: ...) (clock)
```

A line below it that starts with `fix:` says what to do. A check of the decoy
prints its name first instead. Its line reads `<name>: refused: <message>`
(or `warning:`) and has its own `fix:` line. Then `activate` ends with
`kept-check`.

`sudo <mount>/nails check` runs every check `activate` makes before the close
and enters nothing. It puts the identifier first and a `fix:` line under each
refusal:

```text
refused  clock: the hardware clock does not read (/dev/rtc0: ...)
```

Fix what it refuses and check again. One run finds most of it. A
line that starts with `skipped` means that checks were left out because of an
earlier refusal. After a `crypt-` or `stack-` refusal, `init-missing` or
`init-version` those can be the checks of the disks, the IOMMU and the display.
The window's "Enter by Restart"
page shows the same identifiers with the remedy for each.

`init` and `init --clone` first run the part of `check` that needs no system on the
volume. That is everything about the decoy, the computer and the disk. They print what
warns or refuses and stop with `init-not-ready` before they ask for or copy anything. A
copy starts the newest kernel installed on the decoy, or the running one under lockdown, so
`init --clone` judges that kernel too. On NixOS the volume's kernel is only built by `init`,
and `check` judges it afterwards. Some refusals are only about the moment of the entry. At
`init` they are warnings:

- `clock`
- `shutdown-blockers`
- `storage-attached`
- `unattended-upgrade-run`
- `unit`
- `volume-busy`
- `watch-mark`

Some fixes change a file on the volume, such as its NixOS configuration or its settings
file. Do not open those with an editor on the decoy, whose disk would keep their names. The
install guide says how to change [the configuration](kexec-install.md#the-volumes-system) and
[the settings](kexec-install.md#the-settings-file).

Most refusals come while the volume is still open and nothing was entered. By
then `activate` may have stopped abrt, turned off the kernel's crash store and
taken the volume's key out of the keyring. The first two last until the decoy
restarts. The third lasts until you close the volume.

A few need the change made **before you unlock the volume**. Turn the service
off, restart the computer and only then unlock. This goes for:

- `log-journal`
- `log-syslog`
- `log-audit`
- `log-accounting`
- `smartd-log`
- `fapolicyd`

Turning a logger off stops new records and leaves the old ones. If you unlocked
the volume, mounted it or ran `init` while the journal, a syslog daemon or
auditd wrote to the disk, sudo logged those commands with their dates and the
volume's path. `check` warns (`old-records`) while such files are there. It does
not read them. After the restart and before you unlock the volume, delete them:

```bash
sudo rm -r /var/log/journal
sudo rm -r /var/log/audit
sudo rm -rf /var/log/sysstat /var/log/sa
sudo find /var/log -maxdepth 1 -type f -regextype posix-extended \
  -regex '/var/log/(acpid|auth|cron|crond|daemon|debug|dhcpd|error|errors|everything|iptables|kern|kernel|lpr|mail|maillog|messages|news|ppp|secure|spooler|syslog|user|uucp|warn)([.-].*)?' -delete
```

The first command deletes the journal and the second auditd's records. One that finds
nothing to delete says so, and that is fine. The third deletes what sysstat saved, which can
show each time the volume was open.
The last command takes the files that rsyslog, syslog-ng and syslogd write by
the rules your distribution installs them with. The kernel's lines (`kern.log`)
date each mount of the volume. If you gave the daemon rules of your own, delete
their files too. `check` knows only these names.

`journalctl --vacuum-time` is not enough because it leaves the journal file that
was in use. Deleting does not erase. On an SSD, and on a file system with
snapshots or copy-on-write, the old data can stay readable. An examiner can also
see that a system in use has no old logs. The one sure way is never to have had
the record. Set up a decoy's logging before the first unlock.

## Stock setups, by distribution

### Everywhere

| Found | Identifier | What to do |
|---|---|---|
| The IOMMU is off, or on in passthrough | `iommu-off` | Turn on VT-d or the AMD IOMMU in the firmware. Add `intel_iommu=on` (AMD: `amd_iommu=force_isolation`) to the kernel command line. Do not use `iommu=pt` or `iommu.passthrough=1`. With AMD graphics on Linux 7.4 or newer the word does not help. Start a kernel older than 7.4 ([why](kexec-preview.md#how-the-entry-ends)). |
| The kernel leaves Intel graphics out of the IOMMU by its own choice. Ubuntu's does it to many of the 6th, 7th and 10th generation and some of the 8th, and every kernel to the 5th and some older ones. | `iommu-off` | No word on the kernel command line helps. Use another distribution than Ubuntu for the decoy and the volume. A volume that keeps such a kernel turns the computer off at the start of the session. If every kernel leaves them out, use another computer. If `intel_iommu=igfx_off` is on the command line, remove `igfx_off` first ([why](kexec-preview.md#how-the-entry-ends)). |
| Ubuntu's kernel leaves the Intel camera unit in passthrough | `iommu-off` | Turn the camera off in the firmware, or use another distribution for the decoy and the volume. A volume that keeps such a kernel turns the computer off at the start of the session. |
| The firmware has an ACPI ERST table and the kernel was not started with `erst_disable` | `crash-collector` | Add `erst_disable` to the kernel command line and restart ([how, by distribution](kexec-install.md)). |
| The IPMI driver would send a panic event to the BMC (`panic_op` is not `none`) | `crash-collector` | Add `ipmi_msghandler.panic_op=none` to the kernel command line and restart, the same way as `erst_disable`. |
| `mtdoops` has a flash partition to write a panic to | `crash-collector` | Remove `mtdoops.mtddev` from the kernel command line and from the modprobe configuration, then restart. |
| The system runs under Hyper-V, which reports every panic to the host | `crash-collector` | Use NAILS on hardware or under another hypervisor. |
| The volume was opened with its key in the kernel keyring, the default of `cryptsetup open` and of desktop disk tools | `crypt-keyring` | Open it with `cryptsetup open --disable-keyring`. On a terminal `activate` runs `cryptsetup refresh --disable-keyring` itself and asks for the passphrase. From a pipe it cannot do that and refuses. |
| A LUKS or BitLocker header at the start of the volume's partition | `visible-header` | `init --clone` asks about it and adds the line itself. Otherwise add `accept-visible-header` to `<mount>/etc/nails/kexec.conf`, or use a volume with no header on the disk (VeraCrypt, plain dm-crypt, LUKS with a detached header). |
| The volume's NVMe drive or another one of the computer keeps a persistent event log | `drive-log` | Add the `accept-drive-log <serial>` line the refusal prints for each drive to the settings file, or use a computer whose drives keep none. |
| A server's management controller (IPMI), which logs every start and power-off | `management-log` | Add the `accept-controller-log <uuid>` line the refusal prints to the settings file, or use a computer without one. |
| atop's daemon is installed and running and keeps lists of the running programs | `log-accounting` | Run `sudo systemctl mask --now atop.service atopacct.service`. Delete the files in `/var/log/atop` and restart. On NixOS set `programs.atop.enable = false`. |
| sysstat's collector is on. It saves a dated sample every ten minutes. On Debian, Ubuntu and Fedora a sample holds the counters of every disk, and an open volume shows there as one more. | `log-accounting` | Remove it with your distribution's command below. Delete its records, restart, and unlock the volume only after that. |
| Another program of that kind has written since the start: PCP's `pmlogger`, collectd or munin. Debian and Ubuntu turn each on when you install it. Fedora does so for PCP. | `log-accounting` | Remove it and delete its records. For PCP run `sudo apt purge pcp` (Fedora: `sudo dnf remove pcp`) and delete `/var/log/pcp/pmlogger`. For collectd run `sudo apt purge collectd collectd-core` and delete `/var/lib/collectd/rrd`. For munin run `sudo apt purge munin munin-node` and delete `/var/lib/munin`. Then restart. |
| A USB stick, memory card, disc or virtual CD is attached | `storage-attached` | Unplug it or eject the disc. |
| The volume's disk is behind Thunderbolt or USB4 | `disk-tunnel` | Plug it into a USB port on another controller. |
| Only the NVIDIA GPU drives a connected display | `display-nvidia-only` | Set the firmware to hybrid or integrated graphics, or connect the display to the other graphics. |
| An AMD Raven, Raven2, Dali or Picasso APU (Ryzen 2000 and 3000) | `display-no-reset` | There is no fix. These graphics cannot start again warm. Use another computer. |
| A hardware watchdog runs (the chipset's `iTCO_wdt`, systemd's `RuntimeWatchdogSec=`) | `hardware-watchdog` | Set `RuntimeWatchdogSec=off`, stop the program that holds `/dev/watchdog` or disable the watchdog in the firmware. |
| A watchdog kept armed across the restart (`systemd.watchdog_sec=`, `KExecWatchdogSec=`) | `watchdog` | Remove the setting the text names and restart. |
| smartd keeps an attribute log or saved state. Either there are files in `/var/lib/smartmontools`, or smartd was started with `-A` or `-s`, or it was built with a default place for them (Debian, Ubuntu). | `smartd-log` | Start smartd with `-A -` and `-s -`, or disable it. Then remove those files and restart. On Debian and Ubuntu set `smartd_opts="-A - -s -"` in `/etc/default/smartmontools`. On Fedora use `smartd_opts` in `/etc/sysconfig/smartmontools` and on NixOS `services.smartd.extraOptions`. |
| The desktop saved the passphrase of any encrypted disk in a GNOME keyring or KWallet | `secret-store` | Remove the saved passphrase from the keyring. |
| A terminal stands in a folder of the volume, or a program runs from it or has a file of it open | `volume-busy` | Type `cd /` in that terminal. Close the program. |
| A file manager window, an indexer or another program watches the volume's files | `watch-mark` | Close the window or end the program. |
| The hardware clock is held open or was set back, or its convention was switched between UTC and local time since the start | `clock` | End the program that holds `/dev/rtc0` (hwclock, a clock sync writing the RTC). After a switch of the convention, restart once. |
| A program blocks the shutdown, or a shutdown or sleep is under way | `shutdown-blockers`, `shutdown-under-way` | `systemd-inhibit --list` names it. Close it or wait. |
| logind, the login service, did not answer. It was asked twice, up to three seconds each time. | `logind-silent`, or `shutdown-blockers` with the text "logind did not answer" | Wait a moment and try again. The computer may be busy. If logind stays silent, restart. |
| `activate` runs in a service. That is so under `systemd-run -t`, under `run0` where it opens no login session, or from a desktop's service. | `unit` | Run it from a terminal of a local login, a text console or ssh. Or run it with `systemd-run --scope`. |
| A disk swap, or a resume device for hibernation | `swap` | Run `sudo swapoff -a` and `sudo systemctl mask swap.target`. The mask keeps it off after a restart. Without it systemd can turn on a swap partition that is no longer in `/etc/fstab`. On NixOS set no `swapDevices`. For a resume device, remove `resume=` from the kernel command line. On Debian and Ubuntu with initramfs-tools also put `RESUME=none` in `/etc/initramfs-tools/conf.d/resume` and run `sudo update-initramfs -u -k all`. Then restart. `/sys/power/resume` must read `0:0`. zram without a backing disk is fine. |
| A shell that writes or may write each command as it runs | `incremental-history-flush` warns | Type the decoy commands in a shell whose history is off. Use `set +o history` in bash, `unset HISTFILE` in zsh or a new shell started with `fish --private` ([more](operator-guide.md#history-off-on-the-decoy)). In bash and zsh the warning can stay, because the check does not see what you typed. |
| An entry stopped halfway and left a kernel loaded | `kexec-loaded` | `sudo <mount>/nails activate --cancel`, which unloads it and powers off. |
| Under Secure Boot or lockdown, the decoy was updated to a kernel the copy has no modules for | `kernel-modules` | Install that kernel in the volume's system, or start the decoy on a kernel the copy has. |

### Debian 13

| Found | Identifier | What to do |
|---|---|---|
| The journal kept on disk | `decoy-persistence`, `log-journal` | Set `Storage=volatile` in `/etc/systemd/journald.conf.d/50-volatile.conf`. Then restart and delete `/var/log/journal`. |
| A syslog daemon (rsyslog, syslog-ng, a syslogd) | `decoy-persistence`, `log-syslog` | Run `sudo systemctl mask --now syslog.socket rsyslog.service` or remove the package. Then restart and delete its files in `/var/log`. |
| auditd | `decoy-persistence`, `log-audit` | Run `sudo systemctl disable auditd.service`, `sudo systemctl mask auditd.service` and `sudo auditctl --signal stop`. Then restart and delete `/var/log/audit`. |
| The `acct` package, whose unit turns process accounting on when it is installed | `log-accounting` | Run `sudo systemctl mask --now acct.service` or remove the package. Delete the files in `/var/log/account` and restart. |
| sysstat, if you installed it and its collector is on | `log-accounting` | Run `sudo apt purge sysstat`. Delete `/var/log/sysstat` if it is still there and restart. |
| kdump-tools armed, or a crash kernel loaded | `decoy-persistence`, `crash-kernel` | `sudo systemctl disable --now kdump-tools`, then restart. |
| plocate | `locate-database` | Run `sudo apt purge plocate`. Or mask `plocate-updatedb.timer` and `plocate-updatedb.service` and remove `/etc/cron.daily/plocate`. |
| unattended-upgrades with `Unattended-Upgrade::InstallOnShutdown` on | `decoy-persistence` | Set it to `false` or leave it unset. |
| A daily unattended-upgrades run in progress | `unattended-upgrade-run` | Wait until it ends. |
| An old kexec-tools with `LOAD_KEXEC=true` in `/etc/default/kexec` | `load-kexec` | Set it to `false`. |
| A cloud kernel, which builds the NVMe driver in | `kernel-storage` | Install and boot the generic kernel. |
| systemd-coredump keeps core dumps | `decoy-persistence` warns | Set `Storage=none` and `ProcessSizeMax=0` in `/etc/systemd/coredump.conf.d/50-discard.conf`. |
| A package manager at work | `clone-busy` | Wait until it is done, then clone. |
| The installer's swap partition or volume and the resume device on it | `swap` | Run the swap and resume lines of [the block for Debian](kexec-install.md#debian-13), then restart. |

### Ubuntu 24.04 and 26.04

Everything in the Debian table applies here too. Ubuntu adds:

| Found | Identifier | What to do |
|---|---|---|
| rsyslog, started by `syslog.socket` | `decoy-persistence`, `log-syslog` | Mask both with `sudo systemctl mask --now syslog.socket rsyslog.service`. Then restart and delete its files in `/var/log`. |
| sysstat, which every default desktop and server install has with its collector on | `log-accounting` | Run `sudo apt purge sysstat`. Delete `/var/log/sysstat` if it is still there and restart. |
| apport | `crash-reporter` | `sudo systemctl disable --now apport.service`. Where systemd-coredump is installed, also mask `apport-coredump-hook@.service`. |
| kerneloops where installed, while every user may read the kernel log | `crash-reporter` | Stop and disable it, or set `kernel.dmesg_restrict=1`. |
| kdump-tools, which the installer arms from 24.10 on a computer with enough CPU threads, memory and disk space | `decoy-persistence`, `crash-kernel` | `sudo systemctl disable --now kdump-tools`, then restart. |
| The swap file `/swap.img` | `swap` | Run `sudo swapoff -a` and `sudo systemctl mask swap.target`. |
| snapd runs, at `init --clone` | `clone-busy` | `sudo systemctl stop snapd.socket snapd.service` for the copy. |
| 24.04's 6.8 kernel keeps `pci_stub` in `linux-modules-extra` | `module-missing` | `sudo apt install linux-modules-extra-$(uname -r)` before `init --clone`. For any other module the text names, install the extra modules package of that kernel. |

### Fedora 44 and 45

| Found | Identifier | What to do |
|---|---|---|
| The journal kept on disk, Fedora's default | `decoy-persistence`, `log-journal` | Set `Storage=volatile` in `/etc/systemd/journald.conf.d/50-volatile.conf`. Then restart and delete `/var/log/journal`. |
| auditd, Fedora's default. Its unit refuses a plain `systemctl stop`. | `decoy-persistence`, `log-audit` | Run `sudo systemctl disable auditd.service`, `sudo systemctl mask auditd.service` and `sudo auditctl --signal stop`. Then restart and delete `/var/log/audit`. |
| rsyslog, on by default in Workstation | `decoy-persistence`, `log-syslog` | Run `sudo systemctl mask --now syslog.socket rsyslog.service`. Then restart and delete its files in `/var/log`. |
| psacct, where enabled | `log-accounting` | Run `sudo systemctl mask --now psacct.service`. Delete the files in `/var/account` and restart. |
| sysstat, if you installed it. Its collector is on from the next start. | `log-accounting` | Run `sudo dnf remove sysstat`. Delete `/var/log/sa` and restart. |
| kdump armed | `decoy-persistence`, `crash-kernel` | `sudo systemctl disable --now kdump`, then restart. |
| tuned and tuned-ppd, on by default in Workstation, started with a log file (`-l`) | `decoy-persistence` | Add a drop-in for each that starts it without `-l`. See [tuned, firewalld and ABRT](decoy-requirements.md#tuned-firewalld-and-abrt). |
| abrt runs, as by default in Workstation | `crash-reporter` | `activate` stops it and refuses only when it does not stop. `sudo systemctl disable --now abrtd.service` keeps it off. |
| fapolicyd runs or starts at boot | `fapolicyd` | Turn it off for good and restart. Unlock the volume only after that. |
| plocate, installed by default in Workstation | `locate-database` | `sudo dnf remove plocate`, or mask its timer and service. |
| sssd, enabled by default through `sssd-kcm.socket` | `decoy-persistence` warns | `sudo systemctl disable --now sssd.service sssd-kcm.socket`, unless you log in through a domain. |
| systemd-coredump keeps core dumps | `decoy-persistence` warns | Set `Storage=none` and `ProcessSizeMax=0` in `/etc/systemd/coredump.conf.d/50-discard.conf`. |
| firewalld logging to a file, Fedora's default | `decoy-persistence` warns | Set `FIREWALLD_ARGS=--log-target=syslog` in `/etc/sysconfig/firewalld`. |
| A SELinux configuration the clone cannot read for certain | `selinux` | Keep `/etc/selinux/config` as Fedora writes it. That is `SELINUX=enforcing` or `permissive` with a known policy and each key once. |
| Silverblue, Kinoite, CoreOS or a bootc image | `clone-image-based` | There is no fix. Use an edition installed from packages. |
| An rpm transaction runs, or an offline update is pending | `clone-busy` | Let the transaction finish. Let a pending offline update run at a boot first. |

Fedora's swap on zram passes.

### Arch

| Found | Identifier | What to do |
|---|---|---|
| pacman's lock `/var/lib/pacman/db.lck` exists | `clone-busy` | Wait for pacman. If none runs, the lock is left over. Remove it. |
| A swap file or partition (the cloud image has one) | `swap` | Run `sudo swapoff -a` and `sudo systemctl mask swap.target`. |
| The kernel was upgraded and the system not restarted | `clone-source` | Restart into the new kernel, then clone. The copy needs the running kernel's image and module index. |
| A syslog daemon, auditd or plocate you added | as in the Debian table | As in the Debian table. Remove plocate with `sudo pacman -Rns plocate`. |
| sysstat, if you turned its collector on | `log-accounting` | Run `sudo pacman -Rns sysstat`. Delete `/var/log/sa` and restart. |
| The copy's kernel would not start the lockdown module | `kernel-lockdown-lsm` | Use a kernel whose configuration builds and starts it. Arch's packages ship no configuration, so this check passes. The session itself stops when lockdown did not start. |

Modules from outside the kernel's package (DKMS, `nvidia-open`) do not load in
a clone because it boots locked down. That is not a refusal.

### NixOS

The same records count on a NixOS decoy. Set them in the decoy's configuration
as [kexec-install.md](kexec-install.md#nixos) shows:

- `services.journald` volatile
- no `services.rsyslogd` or `services.syslog-ng`
- no `security.auditd`
- no `services.tuned` or `services.locate`
- `services.sysstat.enable = false`, which is the default. If it was on, delete `/var/log/sa`.
- no `swapDevices`

`init` itself can also stop:

| Found | Identifier | What to do |
|---|---|---|
| Something other than this program is at `<mount>/nails` | `init-link-taken` | For the engine of a release before 0.4.0 see the [migration guide](migration.md). Move anything else aside and run `<mount>/nails init` again. |
| The configuration sets what the volume's system may not have (a specialisation, for one) | `init-option` | Change the options the text names. |
| A job that runs on its own that `init` cannot name or turn off | `init-jobs` | Remove it from the configuration. |
| A password that opens an account of the decoy, or two that differ | `init-password` | Choose one that opens no account of this computer and type it twice the same. |
| The source is not `<flake directory>#<configuration>` | `init-source` | Name a flake's `nixosConfigurations.<name>`. |
| Too little free space on the volume | `init-space` | Use a larger volume, or free space on it. |
| A volume whose settings ask for `network tor`, with a system built without it | `network-mode` | Run `init` again. |

## Every identifier

The tables list every identifier a refusal can have, grouped by where it comes
from. A test of the repository checks that the list is complete. It does not
check the advice. `check` also prints lines with other names, such as `battery`
or `update`. Those never stop an entry.

### Setting up the volume

| Identifier | When | What to do |
|---|---|---|
| `clone-busy` | A package manager is at work or an offline update is pending. A package manager counts as at work while a lock of dpkg, rpm or snapd is held or pacman's `db.lck` is there. | Wait until it is done. Stop snapd with `systemctl stop snapd.socket snapd.service`. Let an offline update run at a boot first. |
| `clone-check` | The finished copy could not be opened for the final check. | Make a new file system on the volume and clone again. |
| `clone-copy` | The copy failed after it began, for example because a file was removed between the walk and tar's read. Or a package manager ran during the copy, so it can hold old and new files of one package. | Make a new file system on the volume and clone again, best with such programs stopped. |
| `clone-image-based` | The system is image-based (Silverblue, Kinoite, CoreOS, a bootc image). | There is no fix. Use a system installed from packages. |
| `clone-not-empty` | The volume already holds what the copy writes (`etc`, `usr`, `var`, `home` and the like). | Clone onto an empty file system. Write the settings file after the clone. |
| `clone-password` | The new password was not taken in three tries. It was empty, the two differed or it opens an account of the decoy. Or the decoy has a password hash that cannot be compared with, or an `/etc/login.defs` whose `ENCRYPT_METHOD` is not yescrypt, SHA-512 or SHA-256. Nothing was copied, unless setting the password failed after the copy. | Clone again, on a new file system if the copy was made. Choose a password that opens no account of this computer and type it twice the same. If the text names `/etc/login.defs`, set `ENCRYPT_METHOD YESCRYPT` there and keep only that one line of the name. |
| `clone-source` | The system cannot be copied as it is. There is an automount point where the copy reads, or there is no systemd, or there is no image and module index of the running kernel. Or `/etc/passwd` is a link. Or only root can log in, and a session of root alone is powered off after ten minutes. That is also so when no normal account has a login shell that is copied. NixOS is not copied either. | Mount the automount point. Restart into an upgraded kernel. Put the file itself in place of the link. Make a normal account with `sudo useradd -m <name>`. Give an account another shell with `sudo usermod -s /bin/bash <name>`, or copy the shell's directory too with `--with /usr/local` or `--with /opt`. On NixOS run `init <flake directory>#<configuration>`. |
| `init-build` | The volume's system did not build. | Read Nix's output above the line. |
| `init-evaluate` | Nix could not evaluate the configuration, or did not start. | Nix's output above the line names the error in the configuration, or the line gives the reason. Correct it [without an editor on the decoy](#how-a-refusal-reads) and run `init` again. |
| `init-install` | The programs or the system could not be installed, or a link on the volume leads out of it. | Run `init` on a volume you prepared yourself. |
| `init-jobs` | The configuration runs a job on its own that `init` cannot name or turn off. | Remove the job from the configuration [without an editor on the decoy](#how-a-refusal-reads). |
| `init-link-taken` | Something other than this program or its link is at `<mount>/nails`. | For the engine of a release before 0.4.0 see the [migration guide](migration.md). Move anything else aside. |
| `init-missing` | `nails-init` is not beside the program. | Copy it there from the same build. |
| `init-namespace` | Set up does not run as root in the system's own user namespace. | Run it as root outside containers. |
| `init-not-ready` | `activate` would refuse this decoy or this computer. The lines above it name each refusal. Nothing was asked or copied and the volume is as it was. | Do what each `fix:` line says and run it again. Before you close the terminal, type `unset HISTFILE` in bash or zsh, so that its history file does not get these commands. If a `log-` line refused, the decoy's logs hold the unlock, the mount and this command. [Delete them](#how-a-refusal-reads) after the restart and before you unlock the volume again. |
| `init-option` | The configuration sets what the volume's system may not have, or `--with` names another directory than `/opt`, `/usr/local` or `/var/lib/sss`, or one that is a link or missing on this system. | Change what the text names. Change the configuration [without an editor on the decoy](#how-a-refusal-reads). |
| `init-password` | A password was not taken because it opens an account of the decoy, the two differ or none was read. | Choose one that opens no account of this computer and type it twice the same. |
| `init-source` | The source is not one `init` takes, this system has no Nix, or the path of the volume's mount point has unusual characters. | Give `<flake directory>#<configuration>`. On Debian, Ubuntu, Fedora and Arch run `init --clone`. Mount the volume at a plain path such as `/run/data`. |
| `init-space` | The volume has too little free space for the system or the copy, or it could not be read. Or its file system has too few free inodes for the files of a copy. | Free space or use a larger volume. For the inodes make the file system again with plain `mkfs.ext4`, without `-T`, `-i` or `-N`. This erases everything on it. |
| `init-unfinished` | `<mount>/nails` is not the link that `init` makes at its end. The set-up was stopped, or the program there was replaced since. | On NixOS run `init` again. If `init --clone` was stopped, make a new file system and run it again. For a copy you entered before, put the programs in place as [kexec-install.md](kexec-install.md#after-an-update) says. Emptying the volume erases its files. |
| `init-version` | `nails-init` beside the program is of another version. | Copy both programs from one build. |
| `init-write` | The volume is mounted read-only, set up could not write to it, a link on the way leads out of it, or another `init` is at work on it. | Mount the volume read-write. Use a volume you prepared yourself. If another `init` runs, wait until it ends. |
| `selinux` | The SELinux configuration cannot be read for certain, `setfiles` is missing, or labelling the copy failed. | Keep `/etc/selinux/config` in the form Fedora writes. Install `policycoreutils` for `setfiles`. |

### How the program runs

| Identifier | When | What to do |
|---|---|---|
| `binary-location` | This is a warning. The program does not run from the volume, or a directory of its `PATH` holds a link to it. Under `sudo` that is usually sudo's `secure_path` and not your own `PATH`. | Run it from the mounted volume by its path `<mount>/nails` (a link inside the volume after `init`). Delete the link on the decoy because it shows where the program is. |
| `cancelled` | A signal stopped the run. | Start again when ready. |
| `copy` | The program could not run from its copy in RAM. | Start it as root from the mounted volume, by its path. |
| `core-dump` | The program could not turn its core dumps off, so a crash could write its memory to a disk. | Run it as root on the computer itself, not in a container or sandbox. `emergency` and the other verbs that end a session go on. |
| `journal-write` | The volume is mounted read-only, or does not take the entry's line in its journal. | Mount it read-write. `var/lib/entry/journal` on it must be a file root can write. |
| `kept-check` | One or more kept checks refused. | Fix each one listed above it. |
| `memory` | The program could not lock its memory. | Run it as root, with no memory lock limit below its size. |
| `not-confirmed` | A question was not answered `yes`. | Nothing was started. `activate` leaves the volume open and `init --clone` copied nothing. After `activate --cancel` the kernel is still loaded. The question is on standard error, so do not redirect it. |
| `pid-namespace` | It runs in a container or under `unshare`. | Run it from the computer itself. |
| `platform` | This system could not be identified, or the volume's system holds what the session's posture cannot stop (a vendor daemon's udev rule that writes firmware settings, a unit or drop-in folder that would change the session's units, a kernel that builds `firmware_attributes_class` or `gsmi` in). | Read the text. It says whether to change the volume's configuration or to delete something on the mounted volume. Change the configuration [without an editor on the decoy](#how-a-refusal-reads) and run `init` again. |
| `root` | It does not run as root. | Run it with `sudo`. |
| `settings-line` | The settings file has a line this version does not read. | Correct that line [without an editor on the decoy](#how-a-refusal-reads). Remove it only if you do not want that setting. |
| `settings-unreadable` | The settings file could not be read. | Make it readable as root. |
| `signals` | The program could not set its signal handlers. | Run it from a terminal where it may. |
| `tools` | `busctl`, `systemctl` or `ip` is missing from the system's directories. | Install the one the text names. `ip` is in the package `iproute2` (Fedora: `iproute`). |
| `unit` | It runs inside a service, or in a login whose programs logind ends with it. | Run it from a local login, a text console or ssh. Or run it with `systemd-run --scope`. |
| `unreadable` | Something a check needs could not be read. | Make it readable as root. |
| `volume-filesystem` | The program runs from a file system such as xfs or btrfs. The text names it. A session can only start from ext4 (ext2 and ext3 work too). | Mount the volume and start the program from it. If your volume has another file system, make it again as in [The volume](kexec-install.md#the-volume). That erases everything on it. |
| `volume-full` | The volume has no free space, or can hold no more files, for the entry's line in its journal. | Delete files you no longer need on the volume, then check again. |
| `volume-mount` | The program does not run from the mounted volume. It can also mean that the program runs from a place of this system's own, such as `/home` or `/opt`. | Mount the volume at a place of its own, such as `/run/data`, and start the program from it. |

### The decoy's own records

| Identifier | When | What to do |
|---|---|---|
| `backend-detect` | Discards are allowed on the volume, or a trim could reach it. | Open the volume without `--allow-discards` and with no stored `allow-discards` flag. |
| `backend-entries` | A line of the decoy's `/etc/fstab`, `/etc/crypttab` or `/etc/crypttab.initramfs` opens or mounts the volume (`noauto` too). Or a line of `/etc/clonetab`, `/etc/veritytab` or `/etc/integritytab` names it or writes to its drive. A line that may do so is refused too, when its path cannot be told or it is not written plainly. | Remove the line or write it plainly as the text says. Earlier copies of the file can remain on the disk. |
| `backend-partition-type` | The volume's partition is on a disk the decoy boots from and has a GPT type systemd mounts or uses as swap (`/home`, `/srv`, `/var`, `/var/tmp`, swap). Other types systemd knows warn. | Give the partition the generic Linux type with the command the text names, from where setup happens. |
| `crash-collector` | A crash store would keep a record on this system. | Restart to clear the kernel's crash state, and turn off the store the text names. If the text says that this changed after the mute, another program mounted pstore or loaded a crash module, so stop that program first. For ERST, add `erst_disable` to the kernel command line ([how, by distribution](kexec-install.md)). |
| `crash-kernel` | A crash kernel is loaded. | Turn kdump off (unload its kernel, disable its service), then restart. |
| `crash-reporter` | apport runs, kerneloops runs while every user may read the kernel log, or abrt did not stop. | Stop and disable the reporter the text names. |
| `decoy-persistence` | A journal, syslog or audit log on the disk, a tuned log file, an armed kdump, or unattended-upgrades set to install at shutdown. Its warnings (core dumps, sssd, firewalld, ABRT, sudo logs, atime) do not block. | Make the decoy amnesic as the text says. There is no override. |
| `fapolicyd` | fapolicyd runs, or systemd starts it at boot. | Turn it off for good and restart. Unlock the volume only after that. |
| `hidden-volume` | The volume is mounted a second time, cannot be written or is not mounted as NAILS needs it. The text says which. | Unmount the other mount. Mount the volume read-write at a place of its own. |
| `incremental-history-flush` | This is a warning. The shell writes or may write each command as it runs. | Type the decoy commands in a shell whose history is off ([how](operator-guide.md#history-off-on-the-decoy)). Lines the shell already wrote are in its history file, and [deleting them is not enough](bash-history-forensics.md#why-deletion-alone-is-not-enough). |
| `locate-database` | An updatedb runs now, or a unit, cron or at job could start one. | Remove plocate or mlocate, or mask its timer and service. |
| `log-accounting` | Process accounting (`acct`, `psacct`) is on, or atop's daemon keeps its lists on a disk. Or sysstat or another program has saved the disks' counters since the start. | Turn it off for good or remove it. Delete the records it kept. Those in `/var/log/account`, `/var/account` and `/var/log/atop` date the programs that ran, `nails` too. Those in `/var/log/sysstat` or `/var/log/sa` can show every earlier opening of the volume. Restart and unlock the volume only after that. |
| `log-audit` | An audit daemon runs, or a program that gets the audit records writes to a disk. | Turn it off, restart and delete the records it kept. Unlock the volume only after that. |
| `log-journal` | The journal is kept on a disk. | Make it volatile, restart and delete the old journal. Unlock the volume only after that. |
| `log-syslog` | A syslog daemon takes the system's messages. | Turn it and its socket off, restart and delete the files it kept. Unlock the volume only after that. |
| `logind-silent` | logind, the login service, did not answer twice, so it could not be asked about the power-off. | Wait a moment and try again. If logind stays silent, restart. |
| `outer-volume` | This is a warning. A read-write outer volume of the same device is open. | Close the outer volume. |
| `residue-catalog` | This only warns. LVM's metadata archive, udisks2's state or another channel of the [residue catalog](residue-catalog.md) is live. | Read what the text says of each. It does not block. |
| `secret-store` | A keyring holds a saved disk passphrase. | Remove it from the keyring. |
| `shutdown-blockers` | A program blocks the shutdown, or logind could not be asked about it. In `activate` a logind that did not answer twice shows here and not as `logind-silent`. The text says which it is. | Close the program (`systemd-inhibit --list` names it). If logind did not answer, wait a moment and try again. If it stays silent, restart. |
| `shutdown-under-way` | A shutdown or sleep is under way. | Wait for it, then try again. |
| `smartd-log` | smartd keeps the drive's counters in files, or would write them when it stops. | Turn its attribute log and saved state off, remove their files and restart. A smartd after 7.5 can also write a JSON state (`-j`). The refusal names that option where your smartd has it. An older one does not start with it. |
| `suspicious-nails-reference` | On NixOS, a `.nix` file in the decoy's `/etc/nixos` names the volume, its device or mount point, or NAILS. | Take the line out. Keep a configuration of the volume's own on the volume (`<volume>/nixos#<name>`). |
| `swap` | A swap on a disk, or a resume device for hibernation. | Turn the swap off and take the resume device out as [Everywhere](#everywhere) says. zram without a backing disk is fine. |
| `terminal-recorded` | sudo's I/O logging (`log_input`, `log_output`, a `LOG_OUTPUT:` tag) or a program such as `script` or tlog records the terminal, or sudo's settings cannot be told. On the decoy this stops `check`, `init`, `activate`, `activate --cancel`, `status` and `media`. In a session `status` and `media` go on. | Take the setting out of sudoers or end the program. Delete the records in `/var/log/sudo-io` and start again in a new terminal. |
| `unattended-upgrade-run` | A daily unattended-upgrades run is in progress. | Wait until it ends. |
| `volume-busy` | A program uses the volume, so it cannot be closed. This is a shell (and the `sudo` typed in it) that stands in one of its folders, or a program that runs from it or has a file of it open. The text names each with its process number. | Type `cd /` in that terminal, close the other programs and try again. |
| `watch-mark` | A program watches the volume's files. | Close the window or end the program. |
| `mount-elsewhere` | `activate` or `check` runs in a mount namespace of its own ([the daily line](kexec-preview.md#each-day-the-line-that-opens-the-volume)), and the desktop has mounted the volume too. | Unmount it there (`udisksctl unmount`), then try again. Turn the automount of encrypted and removable disks off long before the next entry and not right before it. The change leaves a date on the decoy. |

### Loading a kernel

| Identifier | When | What to do |
|---|---|---|
| `kexec-disabled` | Loading a kernel is switched off (`kexec_load_disabled`). | Remove what sets it (the text names it) and restart. |
| `kexec-limit` | A kexec load limit counts the loads. | Remove `kernel.kexec_load_limit_reboot` from `/etc/sysctl.conf`, `/etc/sysctl.d/` and the kernel command line if it is set there, then restart. |
| `kexec-load` | The kernel did not load, for example because Secure Boot or lockdown refuse it. | Use a kernel this computer's Secure Boot and lockdown accept. |
| `kexec-loaded` | A kernel is loaded already. | Run `activate --cancel`, which unloads it and powers off. |
| `kexec-target` | `poweroff.target` or `systemd-poweroff.service` is masked or missing. | Unmask both. |
| `kexec-unload` | The kernel of the trial load did not unload. It holds no key. | Save your work, then `sudo <mount>/nails activate --cancel`, which unloads it and powers off. |
| `load-kexec` | kexec-tools loads a kernel of its own at shutdown (`LOAD_KEXEC`). | Turn it off in `/etc/default/kexec` and its service. |
| `systemd-version` | The decoy runs a systemd older than 254, or systemd did not tell its version. | Use a release with systemd 254 or newer. |
| `watchdog` | A watchdog stays armed across the restart. | Remove the setting the text names and restart. |
| `hardware-watchdog` | A hardware watchdog runs, or does not show whether it runs. | Set `RuntimeWatchdogSec=off`, stop its program or disable the watchdog in the firmware. |

### The hardware and the volume

| Identifier | When | What to do |
|---|---|---|
| `clock` | The hardware clock is held open, does not read, stands, runs slow or was set back. | End the program that holds `/dev/rtc0`. After a switch between UTC and local time, restart once. |
| `close-align` | The volume's range does not lie on whole blocks. | Check the partition table. Recreate the volume aligned. |
| `crypt-cipher` | A crypt layer uses LRW mode or a cipher this version does not read. | Use a volume with another mode, such as `aes-xts-plain64`. |
| `crypt-feature` | A crypt layer uses an option this version does not map. | Open it without that feature. |
| `crypt-iv` | A crypt layer uses an IV mode the entry cannot carry. | Use a volume with another mode. |
| `crypt-keyring` | A crypt layer's key is in the kernel keyring. | Open with `--disable-keyring`, or run on a terminal so `activate` can refresh it. |
| `disk-driver` | The volume's disk needs a driver the entry cannot load. | Use a disk on another controller. |
| `disk-tunnel` | The volume's disk is behind Thunderbolt or USB4. | Plug it into a USB port on another controller. |
| `display-no-reset` | AMD Raven, Raven2, Dali or Picasso graphics. | There is no fix. Use another computer. |
| `display-nvidia-only` | No connected display is on graphics other than NVIDIA. | Set hybrid or integrated graphics in the firmware. |
| `drive` | The volume's drive could not be told, an NVMe drive has more than one controller or path, or an NVMe drive of the computer could not be opened or asked for its identity. | Read the text. Use a computer whose drives answer and have one controller. |
| `drive-log` | An NVMe drive of the computer keeps a persistent event log the settings do not accept. | Add one `accept-drive-log <serial>` line for each drive to the settings file, or use another computer. |
| `firmware-log` | The firmware keeps an event log in flash of every start. | There is no fix. Use another computer. |
| `management-log` | The computer has a management controller (IPMI), whose log the settings do not accept. | Add `accept-controller-log <uuid>` to the settings file, or use another computer. |
| `iommu-off` | The IOMMU is off or does not guard every device. | Turn it on in the firmware and on the kernel command line. If the text says that the kernel leaves a device out by its own choice, do what the text says. |
| `nvme-other` | Another NVMe controller cannot be kept from its driver (behind VMD, not a PCI function, two on one function). | Unplug it, or put the volume on the only one. |
| `stack-disk` | The crypt layers do not lie on a partition or a whole disk of a physical disk. The volume is in an encrypted container file or on Linux software RAID (md), or its range does not fit its partition. | Use a volume on a partition or a whole disk. With a container file, starting the program from it can already have changed the file's access time ([why](backends.md#container-files)). |
| `stack-not-crypt` | The volume is not dm-crypt alone. It has no crypt layer, or there is LVM, multipath, dm-integrity (LUKS2 with its integrity option too) or another device-mapper layer above or below it. | Use dm-crypt over a partition or a whole disk, with nothing else between. |
| `stack-unreadable` | The volume's crypt stack could not be read. | Read the text. |
| `storage-attached` | A disk that can be unplugged holds media. | Unplug it or eject the disc. |
| `storage-unreadable` | The attached disks could not be read. | Read the text. |
| `visible-header` | A LUKS or BitLocker header at the start of the volume's partition. | `init --clone` asks about it and adds the line itself. Otherwise add `accept-visible-header` to the settings file, or use a volume with no header on the disk. |
| `vmd` | Intel VMD drives disks of this computer, and the volume's disk is not behind it. | Turn VMD off in the firmware. |

### The kernel to boot

| Identifier | When | What to do |
|---|---|---|
| `identity` | The volume's system was built with a host name or machine-id of its own. It also stops the entry when this computer's name, machine-id or card address could not be read or put on the volume. | Run `init` again. Or put `identity own` in the volume's settings, and the network sees a second computer. |
| `kernel-amd-graphics` | The volume's kernel is Linux 7.4 or newer, or its release names no version, on a computer with an AMD IOMMU and AMD graphics. | If the volume's system holds another kernel, name it with `check --kernel <release>` and then `activate --kernel <release>`. Otherwise install a kernel older than 7.4 there. A volume that starts the decoy's running kernel needs the decoy on such a kernel. |
| `kernel-header` | The kernel image is not the build its name says. | Reinstall the kernel. |
| `kernel-hook` | The volume's system holds no `/usr/local/sbin/nails` of the build you run, or its copies of `nails-init` are not the one beside the program. | Run `init` again (NixOS). For a copied system, put both programs in place as [kexec-install.md](kexec-install.md#after-an-update) says. |
| `kernel-init` | The volume's system has no init to start. | If the volume holds no system yet, run `init`. Emptying a volume erases its files. |
| `kernel-lockdown` | The running kernel's lockdown mode is unknown, or stands in the way. | Read the text. |
| `kernel-lockdown-lsm` | The copy's kernel would not start the lockdown module. `init --clone` says so before it copies when it can. | Before the copy, install a kernel that starts the module as the newest one. In a finished copy, if the volume's system holds another kernel, name it with `check --kernel <release>` and then `activate --kernel <release>`. Otherwise install one there. |
| `kernel-modules` | The volume's system has no modules for the kernel to boot. | Install that kernel in the volume's system. Under lockdown you can also start the decoy on a kernel the copy has. |
| `kernel-none` | No kernel with an image and a module index is on the volume. If the text says `the running kernel`, the decoy lacks them for its own kernel, which the entry boots under Secure Boot or lockdown. | For the running kernel, restart the decoy into its installed kernel. If the volume holds no system yet, run `init --clone`, or `init` on NixOS. Otherwise install a kernel with its modules in the volume's system. Emptying a volume erases its files. |
| `kernel-pci-stub` | The kernel builds an NVIDIA driver in and `pci-stub` as a module. | If the volume's system holds another kernel, name it with `check --kernel <release>` and then `activate --kernel <release>`. Otherwise install one that builds `pci-stub` in. |
| `kernel-release` | The release `--kernel` names is not there, or cannot boot in lockdown. | Name one that is there. In lockdown only the running release can boot. |
| `kernel-storage` | The kernel builds the NVMe or VMD driver in. | If the volume's system holds another kernel, name it with `check --kernel <release>` and then `activate --kernel <release>`. Otherwise install the distribution's generic kernel, which has them as modules. |
| `kernel-too-old` | The kernel the volume starts is older than Linux 6.3, or its release names no version. The computer would power off at its start. | If the volume's system holds another kernel, name it with `check --kernel <release>` and then `activate --kernel <release>`. Otherwise install Linux 6.3 or newer there. |
| `kernel-unreadable` | The kernel could not be read. | Read the text. |
| `module-missing` | A module the entry needs is missing. | Install the distribution's extra kernel modules for that kernel (on Ubuntu `linux-modules-extra-<kernel version>`). |
| `module-name` | Two modules the entry needs have the same file name. | Use another kernel in the volume's system. |
| `module-unreadable` | A module could not be read. | Read the text. |
| `network-mode` | The settings ask for a network mode the system was not built with. | Run `init` again. |

### The end of an entry or a session

These come at the end. The text may say that the power-off did not happen or
that the running kernel may hold the volume's keys. In both cases switch the
computer off by hand at once with its power button.

| Identifier | When | What to do |
|---|---|---|
| `cancel` | `activate --cancel` could not power off, or could not tell whether a kernel is loaded. | Power off with the power button or with `nails emergency`. |
| `close` | The volume could not be closed. | Close every program that uses it. If it is not mounted any more, close what is left with `cryptsetup close`, then [open and mount it](kexec-install.md#opening-the-volume-on-the-decoy) and try again. |
| `deactivate` | The power-off through systemd did not start. | Switch the computer off by hand. |
| `emergency` | The immediate power-off did not happen. | Switch the computer off by hand. |
| `end` | The entry stopped at its end. | Read the text. If it does not say to switch off by hand, the volume is closed. [Open and mount it](kexec-install.md#opening-the-volume-on-the-decoy) to try again. |
| `ending` | The session's quick power-off did not happen. | Hold the power button until the computer is off. |
| `guard` | The guard's power-off did not happen. | Switch the computer off by hand. |

### Removable media in a session

| Identifier | When | What to do |
|---|---|---|
| `media-changed` | The disk on that number is not the one listed. | List again, then open it from the new list. |
| `media-empty` | The reader holds no medium. | Put one in, list again, then open it from the new list. |
| `media-entry` | The disk was present when the session started, so it never opens. | Use a USB disk or an SD card plugged in after the start. |
| `media-fence` | The session's fence did not change, so the disk stays closed. | Read the text. If it says the power-off returned, switch off by hand now. |
| `media-fixed` | The disk is no USB disk and no SD card, so it never opens, even though the kernel found it after the start. | Use a USB disk or an SD card. |
| `media-identity` | That is no disk identity. | Open a disk from the list. |
| `media-node` | The disk is open, but its device node was not made. For example something else has its name in `/dev`, and then the text names that. | Delete what the text names, if it names something. Then unplug the disk and plug it in again. |
| `media-partition` | That is a partition. | Open its whole disk. |
| `media-revoke` | The session cannot close a disk again once it is unplugged or its medium is changed. | Restart into the volume's system with a `nails-init` of the same version as its `nails`, which writes the revocation. |
| `media-unreadable` | The session's disks could not be read. | Read the text. |
| `no-diskseq` | The kernel numbers no disk. | Removable media need Linux 5.15 or later in the volume's system. |
| `not-session` | This runs only in a session the entry started. | Run it in the session. |
