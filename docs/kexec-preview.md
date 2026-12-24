# How the entry works

This page describes in detail what `nails init`, `nails check`, `nails activate`
and a hidden session do, and which tests cover it. It is for readers who want
to check the design. To use NAILS, start with the
[operator guide](operator-guide.md) and [kexec-install.md](kexec-install.md).
What NAILS claims, and the findings that are still open, are in the
[threat model](threat-model.md); what each refusal means is in
[kexec-refusals.md](kexec-refusals.md).

`nails` enters a session by kexec: it loads the session's kernel from the
running decoy and restarts into it without going through the firmware. The
code is in the crates `nails-kexec`, `nails-enter`, `nails-fence` and
`nails-init` ([architecture](architecture.md)). "`init`" and "`activate`" stand
for `sudo <mount>/nails init` and `sudo <mount>/nails activate`, where
`<mount>` is where the volume is mounted.

## Setting up a volume

`nails init <flake directory>#<configuration>` installs the system of a
NixOS configuration onto the volume, once, before the first `activate`. Unlock
the empty volume with `cryptsetup open --disable-keyring` (`init` refuses a LUKS2
key kept in the kernel keyring, the default), mount it, copy `nails` and `nails-init` onto it with `sudo install -m0755`
(the window runs `nails` only when root owns it and every directory above
it, and nobody else can write them), and run
`<mount>/nails init <mount>/nixos#<name>` as root. The configuration must be
a flake's `nixosConfigurations.<name>`, kept on the volume.

A LUKS volume keeps its header at the start of its partition, which
`activate` refuses unless the volume's `etc/nails/kexec.conf` has the line
`accept-visible-header` (see below).

The volume must be dm-crypt over a partition or a whole disk, as for
`activate`. A volume opened later with its key in the kernel keyring (as a
desktop's disk tool opens it) needs no new `open`: `activate` runs `cryptsetup
refresh --disable-keyring` for each such layer on your terminal, which asks for
the passphrase, and reads the volume's devices again. With no terminal on
its standard input (a pipe, as `printf yes |` gives), the refresh reads no
passphrase and `activate` refuses (`crypt-keyring`). The refresh puts the key
in the table; the key also stays in the kernel keyring, which is RAM only and is
gone at the kexec. `activate` checks only that no table refers to the keyring
any more. The refresh makes the kernel send a udev change event for each
mapping, which the decoy's udev rules see like any other. The refresh changes the
live mapping before every check has passed: it keeps the same key and drops the
discard and performance flags, and a later refusal does not undo it. A refresh
that fails, as for a LUKS2 header kept apart from its data, refuses with the
command to run yourself. A layer in LRW mode (an old TrueCrypt volume) refuses (`crypt-cipher`). `init` adds a module that turns off GRUB, systemd-boot and the extlinux boot loader, the initrd,
the etc overlay and nixos-init, and replaces the configuration's file systems
and swap with the volume's root at the highest priority. After the evaluation
it refuses unless every boot loader, the initrd, the etc overlay and
nixos-init are off, the file systems are the volume's root alone, there is no
swap and no specialisation, the boot loader program is NixOS's default, and the
power-off hook and the user timers' mask are in place.

Two more things serve a volume on a USB disk. In every session, a clone's too,
a udev rule that nails-init writes sets `manage_shutdown` on every USB disk
(usb-storage, its `ums-*` drivers and uas), so at the power-off the kernel sends
the disk a stop and it does not count an unsafe shutdown. The attribute exists from Linux 6.6 (and in late 6.1
stable kernels); an older hidden kernel sends no stop. The stop waits for the
disk, which can add seconds to every power-off, the emergency ones too.

A USBGuard the configuration enables blocks, at its start, every device its
rules do not allow, and with no rules (as upstream ships it) that includes the
volume's disk, which would end the session. So before the daemon starts, the
module writes one rule for each USB device the root lies on: the disk and any
hub between it and the controller, by vendor and product id, serial (when it
has one of plain letters and digits) and port, into
`/var/lib/usbguard/nails-volume.conf`. Every other device, present at the start
or plugged in later, is judged by your rules as before. The daemon reads that
rule first and then your rule file and, where your NixOS has the
`services.usbguard.ruleFolder` option, the files of your rule folder, in their
usual order. A rule you add in the session with `usbguard append-rule` or
`allow-device -p` still lands in your last rule file. The module starts the
daemon with NixOS's daemon settings and these two rule sources in place of
NixOS's; the repository's checks compare the rest with NixOS's own, so a
setting a newer NixOS adds is caught there. A `presentControllerPolicy` other
than `keep` still blocks the controller and the disk with it.

The check does not read everything else in the configuration that names a
disk. Mount units and automounts (`systemd.mounts`, `systemd.automounts`),
`/etc/crypttab` entries, smartd, the fstrim timer and zram with a writeback
device pass the check and are built into the volume's system as they are. In
the session only the device fence and the kernel's `luks=no` stand between
them and the decoy's disks, and network mounts in mount units are not stopped
at all: remove them from the configuration. `boot.initrd.luks.devices` has no
effect, since the system has no initrd. The configuration's `nix.settings` and
`nix.buildMachines` do not affect `init`, but they become the volume system's
`/etc/nix/nix.conf` and build machines, so in the session its Nix uses the
decoy's hooks and build machines. A flake's `nixConfig` is ignored.

`init` then builds the
system into the volume's own Nix store, sets the system profile there, and
installs both programs at `/usr/local/sbin`, with `/nails` as a link to
`/usr/local/sbin/nails`. Every file and directory `init` itself writes (the wrapper
flake, Nix's directories, both programs and the links) is resolved below the
volume's top without following a link or leaving the mount: a link on the
way, such as a planted `usr -> /`, refuses (`init-write` or `init-install`)
instead of writing to the decoy. `nails-init` beside the program must be a
regular file, not a link. `/etc/static` is replaced only when it is a link to
a system's `etc` in the store, and `/etc/systemd/system-shutdown` only when it
is the link to `/etc/static/systemd/system-shutdown`; a file, a directory or
any other link there refuses and stays. Nix's own writes are not resolved
that way: its store, its database and profiles under `nix/var/nix`, its logs
and its caches follow a link planted inside them, and Nix then writes where
that link points. Run `init` only on a volume you prepared yourself.

`init` stops Nix with itself. While Nix runs, SIGINT, SIGTERM or SIGHUP to
`init` alone (the interrupt key, systemd or `kill`) makes it send SIGTERM to
Nix's process group, SIGKILL ten seconds later while Nix still runs and once
more when Nix has ended, and refuse with `cancelled`; nothing is installed
then. At any other time the three signals end `init` at once. Should `init`
be killed, the kernel sends Nix SIGTERM. Nix runs in a background process
group, so a prompt for a password of a flake input (ssh, git) does not reach
the terminal: give such inputs without a prompt.

On GNOME (any system with dconf on) and on Plasma 6 the volume's system
shows a marker: a striped image in one dark colour on the desktop and the
lock screen, with the accent colour to match. GNOME's login screen shows a
small tile of it. Pick the colour with `desktop.colour` (`teal`, the default,
`green`, `blue`, `purple`, `red` or `slate`). Set it only in a configuration
kept on the volume, or leave the default: a configuration on the decoy should
hold nothing that only the volume's system understands. The image lives only
in the volume's store, and the settings are locked (dconf locks on GNOME,
KDE's Kiosk locks on Plasma, where the desktop's widgets stay locked too), so
a wallpaper change cannot remove it. If you do not see your colour, you are
not in the volume's system. Other desktops get no marker yet.

### Each day: the line that opens the volume

You can mount the volume where the desktop does not see it: in a mount
namespace of its own, below `/run`, with `activate` started in it. It is one
line, typed with shell history off, on the prepared and restarted decoy:

```bash
sudo unshare --mount --propagation private sh -c 'trap : INT HUP; trap "" QUIT
  mkdir -p /run/data &&
  cryptsetup open --disable-keyring /dev/sdX2 data &&
  mount -o noatime /dev/mapper/data /run/data && /run/data/nails activate
  mountpoint -q /run/data && umount /run/data
  [ ! -e /dev/mapper/data ] || cryptsetup close data ||
    { findmnt -N 1 /dev/mapper/data
      echo "STILL OPEN: the volume is held by the mount above or by a program."
      echo "End that, then: sudo umount -A /dev/mapper/data"
      echo "and then:       sudo cryptsetup close data"; }'
```

The mount exists only in that namespace, so a file manager or an indexer of
the desktop cannot open its files and set a watch on them (`watch-mark`). The
mapping does not: device-mapper has no namespaces, so `/dev/mapper/data` is
visible to the whole system, udisks included. `/run` is RAM, so the mount point
leaves nothing on a disk.

After a refusal, or Ctrl+C, the end of the line closes the volume again, and the
whole line can be run once more. Ctrl+\ does nothing here: at the password prompt
it could leave a core dump of `cryptsetup`. When it cannot close it, for one because
the desktop has mounted the volume too, it prints `STILL OPEN`, where the desktop
mounted it and the two commands that close it. Until you have run them the volume
is open to the decoy, and the line stops with "Device data already exists".

Some fixes need the volume open, such as a line in `etc/nails/kexec.conf`
([the settings](kexec-install.md#the-settings-file)). Type the daily line once
with this in place of `/run/data/nails activate`:

```text
mkdir -p /run/data/etc/nails && tee -a /run/data/etc/nails/kexec.conf
```

`tee` waits for your input: type the setting, press Enter, then Ctrl+D. The line
closes the volume again, and you can run it with `activate`. Another fix
that is one command goes in the same place, with `/run/data` as the mount point.

The programs of this line run outside NAILS: `sudo`, `unshare`, `sh`, `mkdir`,
`cryptsetup` and `mount` before it, and `mountpoint` after `activate` has handed
over. On a root file system that records access times they get a new one, which
dates the entry: mount the decoy's root `noatime`.

Turn the desktop's automount of encrypted and removable disks off long before
the first unlock. If the desktop mounts the mapping all the same, it does so in
the system's first mount namespace. `activate` looks there too, and refuses
(`mount-elsewhere`).

Such a mount can also leave traces on the decoy's disk. Debian 12 and 13, and
Ubuntu before 26.04, build udisks so that it mounts at
`/media/<user>/<label or UUID>`, on the disk. While the volume is mounted there,
`/var/lib/udisks2/mounted-fs-persistent` names that mount point. An unmount
through udisks removes the entry and the mount point, but `/media/<user>` and the
file stay, and the disk may still hold the old contents. Ubuntu 26.04 mounts
below `/run/media` and keeps this record in `/run`, both in RAM. Either way, see
[udisks2 state](decoy-requirements.md#udisks2-state).

To check without entering, put `check` in place of `activate`.

For a VeraCrypt volume give `cryptsetup open` its type, its hash and its
cipher, such as `--type tcrypt --tcrypt-hidden --hash sha512 --cipher aes`:
without the last two it tries every hash and every cipher on the header, which
takes long. Use a neutral mapping name and mount point.

A test runs the line's script with stand-ins for its tools, in `sh`, `bash` and,
where it is installed, `dash`. A VM test opens a real volume with it on Ubuntu
26.04, with the passphrase piped in, not typed.

### The program's place on the volume

The program has one name and one place. You copy `nails` and `nails-init` to
the volume's top. `init` and `init --clone` put them in place, as
`/usr/local/sbin/nails` and `/usr/local/sbin/nails-init` of the volume's
system, and leave `<mount>/nails` as a link to the first. So `<mount>/nails` on
the decoy and `/nails` in the session are the same program, before and after
`init`. The two copies at the top are gone afterwards.

For a copy the link is the last thing `init --clone` makes, once the copy is
labelled and has passed every check; a link of its own that was there before is
taken away before the copy starts. `activate` and `check` refuse a volume without that link
(`init-unfinished`), so a clone that was stopped on the way is never entered.

`init` refuses (`init-link-taken`) before it writes or builds anything when `/nails` on the
volume is anything but that link or the running program itself: another
program, a directory, a FIFO or a link to somewhere else. It never replaces
one of those. For the engine of a release before 0.4.0, which had the same path,
see the [migration guide](migration.md).

A volume that an earlier preview set up holds the program as `nails-kexec`.
`activate` refuses it (`kernel-hook`), since the session's units run `nails`.
It also refuses a volume whose `/usr/local/sbin/nails` is another build than the
program you run.
On NixOS `init` replaces the old link and the old file. For a copied system,
[kexec-install.md](kexec-install.md#after-an-update) has the commands.

### How `init` runs Nix


Nix runs with the volume as its working directory and with its store,
evaluation store, state directory, caches and temporary files on the volume,
and reading the configuration changes no access time. It reads its settings
from a directory on the volume (`etc/nails/init-state/conf`), where every `init`
writes a `nix.conf` of its own over whatever is there. So the decoy's `nix.conf`
does not apply: its substituters, trusted keys, build machines and hooks are not
used, and Nix's own defaults are (the official binary cache). Its builds run as user ids from Nix's
own range (`auto-allocate-uids`), locked on the volume, so they never share a
build user with a build of the decoy's Nix daemon running at the same time. A
decoy whose daemon also allocates ids from that range should build nothing
while `init` runs.

Before it builds, `init` asks for a login password of the hidden system's own
for each account that logs in: root, every normal user and every user the
configuration gives a password in any way. Each is asked twice, without echo.
A password that opens any account of the decoy's `/etc/shadow` is refused, and
so is every password while the decoy has a hash this program cannot compare
with (it checks yescrypt and SHA-512 or SHA-256 crypt). Only the yescrypt hash
is written, to `/etc/nails/passwords/<account>` on the volume, readable by root
alone. The configuration's own password settings (`hashedPassword`,
`password`, `initialPassword`, `initialHashedPassword`, `hashedPasswordFile`)
are replaced for these accounts, so a decoy password written into the
configuration does not carry over. The clear text stays in this program's
locked memory and is wiped once hashed; it is never written or logged by
`init`. Type the passwords at the prompts: piped in (`printf … | init`), they
land in the shell's history and, through `sudo`, in the decoy's journal.

What the password does not cover:
- With `users.mutableUsers` on (NixOS's default), NixOS sets the password from
  the file only when it creates the account, so on a volume that has booted
  once a later `init` writes a new hash that changes nothing.
- Only the decoy's `/etc/shadow` is compared: not systemd-homed accounts, the
  old passwords in `/etc/security/opasswd`, or the decoy disk's passphrase.
- The decoy's other ways in carry over unchanged when the configuration has
  them: SSH authorized keys, an automatic login.
- The configuration's source is copied into the volume's store, as every
  flake's is, readable by every user of the hidden system. A hash or a clear
  `initialPassword` written in it stays readable there, though no account uses
  it.

What `init` cannot keep off the decoy: started through `sudo`, the command line,
with the mount path and the configuration's name, goes into the decoy's journal,
and into the shell's history. A flake input fetched over `git+ssh` runs ssh,
which uses root's home from the password database whatever `HOME` says, and may
add to `/root/.ssh/known_hosts`. When Nix crashes, systemd-coredump writes
"Process N (nix) of user 0 terminated abnormally" into the decoy's journal;
`init` turns core files off for itself and Nix, but a crash handler that
ignores that limit still stores the core on the decoy's disk. Each run adds a profile generation, and Nix's
caches and the wrapper flake stay in the volume.

Whoever can write the flake directory decides what runs as root in the
volume's system, and can have `init` read any file root can read into the
volume's store (a `path:` input). Keep the flake where only root writes.

The window's page "Install the Volume's System" runs the same `init` through
its helper, for a source of the shape `init` takes. Like `init` itself
(`init-link-taken`), it refuses when `<volume>/nails` is anything but the link
`init` makes or the window's own engine, and it does so before the build starts. Closing the
window stops the install and every build it started. A stopped install
leaves a partly filled store and maybe a new profile generation; running it
again repairs it, as every step of `init` can run again.

Before `init` writes anything, and before `init --clone` copies, both warn of
what `activate` will refuse until the volume's settings file
(`etc/nails/kexec.conf`) accepts it: every NVMe drive that keeps the persistent
event log, a management controller and a visible header, with the lines to add.
A drive that cannot be asked stops `init`; the clone only says so.

`init` turns off every job of the configuration's options that would run on
its own in the session, and names each with its reason: every timer of
`systemd.timers` and `systemd.user.timers`, and cron, fcron and at. Inherited
backup and sync jobs would copy hidden files to other machines. No timer is
kept. A configuration that turns one back on at a higher priority is refused,
and so is a timer written directly as a unit (`systemd.units` or
`systemd.user.units`). Not read: timers a package ships with its own links
(`systemd.packages`) and the jobs of declarative containers; remove those
from the configuration. `nails-init` also masks `timers.target` and the cron
daemons at every entry, which stops the timers it wants, not one another unit
wants.

Where the configuration runs UPower, the system powers off at a critical
battery instead of hibernating or sleeping, at 5 % (with the low and critical
levels at 20 % and 10 %, since UPower takes them only in descending order).
UPower reads drop-ins in `/etc/UPower/UPower.conf.d/` after that file, and
`init` does not read them: a drop-in from `environment.etc` that sets another
action wins.

The kexec lane's init cell (`kexec-init-n1`) runs `init` as root in a test decoy and boots what
it installed.

## Cloning a Debian, Ubuntu, Fedora or Arch system

`nails init --clone [--with /opt] [--with /usr/local] [--with /var/lib/sss]`
copies the running system, one that is not NixOS, onto the volume as its
hidden system. Prepare the volume as above, with an empty ext4 file system, and
run `<mount>/nails init --clone` as root.

Where the copy has GNOME or KDE Plasma, the clone marks it as the NixOS volume
system is marked: a striped dark teal image on the desktop and the lock screen,
a small tile as the GDM login logo and a teal accent colour, all locked. It
writes these files only inside the copy, never on the decoy.

Arch's systemd (262) runs a forced shutdown (`systemctl reboot -f`, `kexec -f`,
`halt -f`) without a verb; the power-off hook powers the machine off for that
too.

It refuses without changing anything when the system is image-based
(`/run/ostree-booted` or `/sysroot/ostree`: Silverblue, Kinoite, CoreOS, bootc
images, whose `/home`, `/root`, `/opt` and `/srv` are links and would be copied
in part), when the volume is not dm-crypt or not
empty, when a lock of dpkg or rpm (at `/var/lib/rpm` or `/usr/lib/sysimage/rpm`) is
held or pacman's `db.lck` exists (a package manager at work; the kernel is asked
for the locks, so it works on btrfs too, and a lock behind a link, as Fedora's
`/var/lib/rpm` is, is opened through a `noatime` copy of the mounts, so the
link's access time stays) or snapd runs (it holds its state for as
long as it runs: stop it with `systemctl stop snapd.socket snapd.service` for the
copy), when an offline update is pending
(`/system-update` or `/etc/system-update`, a dangling link included), when any directory the copy would read is
an idle automount point (mount it first), and when the
system has no systemd at `/usr/lib/systemd/systemd` or no image and module index
of its running kernel.

On a default Ubuntu 24.04 or 26.04 the clone and the entry refuse until the
system is prepared as [the decoy requirements](decoy-requirements.md) ask. Each
refusal names its fix:
- `init --clone` refuses while snapd runs (`clone-busy`).
- `activate` refuses rsyslog (`decoy-persistence`); mask its socket with it,
  `systemctl mask --now syslog.socket rsyslog.service`.
- `activate` refuses an active apport (`crash-reporter`);
  `systemctl disable --now apport.service`.
- `activate` refuses an armed kdump-tools (`decoy-persistence`). Ubuntu's
  Server and Desktop installs arm it from 24.10; its cloud images do not ship it.
- `activate` refuses unattended-upgrades while its daily run holds the lock
  (`unattended-upgrade-run`: wait for it), or with `InstallOnShutdown` on
  (`decoy-persistence`).
- `activate` refuses plocate while its updatedb units are not masked
  (`locate-database`): `apt purge plocate`, or mask its timer and service.

`init` first walks every entry the copy will read, directories opened
without changing their access time, entering no automount point and no other
file system, and the system's own GNU tar (`/usr/bin/tar`) then reads exactly
that list, without recursion of its own. tar runs on both sides in a mount
namespace whose mounts keep no access time, with a clean environment, with extended attributes, ACLs, file capabilities,
sparse files and numeric owners (no SELinux labels). Copied: `/usr` without
`/usr/local`, `/etc` without `fstab`, `crypttab`, `crypttab.initramfs`, `clonetab`,
`veritytab` and `integritytab`, `/boot` without `grub`,
Fedora's `grub2` and `loader` (its boot entries) and `efi`, the merged-usr links, and these state directories of `/var/lib`: the
package databases (`dpkg`, `apt`, `ucf`, `pacman`), NetworkManager, iwd, dhcpcd,
Bluetooth,
AccountsService, the display managers (`gdm3`, `gdm`, `lightdm`, `sddm`), flatpak,
snapd, polkit, colord, cloud-init's (so it does not run again as on a new
machine, with new SSH host keys), and systemd's without its random seed, coredumps and
pstore. `/var/.updated`, systemd's stamp that `/var` matches `/usr`, is copied too, and the copy's `/usr` keeps the system's modification time after the copy's own writes, so the copy's first start runs no update units. `/opt`, `/usr/local` and `/var/lib/sss` are copied only with `--with`,
since agents of an employer's device management often live there. Every other
directory of `/`, `/var` and `/var/lib` is created empty with its owner and mode,
and the homes of root and the normal accounts are empty but for `/etc/skel`.

Every password hash of the copy's `shadow` and `gshadow` and of their backups
(`shadow-`, `gshadow-`) is removed and `security/opasswd` emptied, so no password
of the system opens the copy. A new password that opens any account of the
decoy's `/etc/shadow` is refused, as `init` refuses it on NixOS.
`--with /var/lib/sss` leaves out what sssd keeps of
a domain's passwords (each domain's `db/cache_*.ldb` and what `secrets` and
`mc` hold, both copied empty), so a
domain account logs in to the copy only where its domain answers. One new password, asked twice without echo
(Ctrl+C cancels), is set for root and every normal account with `chpasswd -c
<method> --root` with the copy's `ENCRYPT_METHOD` from its `login.defs`
(yescrypt, SHA-512 or SHA-256; anything else refuses). That is the copy's own
setting, but not always what its `passwd` does: Ubuntu 24.04 and Debian 12 say
`SHA512` there while their `passwd` hashes with yescrypt through PAM, so their
copies get SHA-512 hashes (on the encrypted volume). chpasswd hashes it itself and runs in the
caller's own SELinux domain: no PAM runs, so even with the kernel's
audit on no record of a password change reaches the system. The password is held
in one fixed buffer of this program's locked memory, which no core dump holds, and wiped after
use, and when a signal stops the run (not on a SIGKILL or a crash). Root
gets it even where the system's root account is locked; an account whose home is
not under `/home` gets it and no home. It is asked before the copy, up to three
times, so a refused answer costs nothing, and it stays in that buffer during the copy. Two refusals also come after the copy and
leave a written volume, which the next run refuses as not empty: a
`login.defs` without a hash method it takes, and a copy whose SELinux
configuration it cannot read for certain.

Before it asks for the password, `init --clone` refuses a volume without room for the copy
(`init-space`). It also says when the volume's partition starts with a LUKS or BitLocker header
and what that shows, and on a terminal it asks whether you accept it. Only `yes` adds
`accept-visible-header` to the copy's settings, and any other answer stops with nothing copied.
Without a terminal it asks nothing and accepts nothing.

`nails-init` goes to `/usr/local/sbin` and, as the
power-off hook, to `/usr/lib/systemd/system-shutdown`, the directory
systemd-shutdown runs on these systems (NixOS's runs `/etc/systemd/system-shutdown`).
The directories `init` puts them in (`/usr/local`, `/usr/local/sbin` and the
hook's) are root's with mode 0755, whatever the umask and whoever owned a
`/usr/local` copied with `--with`, and so are the three files. A directory above
them, the volume's top included, that is not root's or that its group or others
may write refuses (`init-install`) before they are written: its owner could
replace what root runs at the next `activate`. A link on that way refuses the
same way unless it leads to a directory right beside it (as `sbin -> bin`). Like `init`, the clone refuses
(`init-link-taken`) before it copies anything when `/nails` on the volume is
anything but its link or the running program itself. At every
entry `activate` carries the system's clock convention into the copy: whether the
hardware clock keeps local time (`/etc/adjtime`) and the time zone
(`/etc/localtime`), read without changing access times; `nails-init` writes both
into the hidden root before it starts (a NixOS system's configuration sets its
own). A dual-boot computer whose clock keeps local time therefore keeps it across
a session. A NixOS hidden system is not changed: give its configuration the decoy's
`time.hardwareClockInLocalTime` and `time.timeZone`, or the session keeps the
hardware clock as its configuration says. Where the copy's `adjtime` is a link or
cannot be written, `nails-init` stops (25) before the switch. A copy whose
`/etc/selinux/config` does not turn SELinux off is labelled next with its own
policy's file contexts by the system's `setfiles` (`setfiles -F -r <root>
<contexts> <root>`), so the files made on the volume carry labels too; a
configuration it cannot read for certain refuses. Last,
`init` makes the check `activate` makes: a kernel with its module index, systemd,
and the hook. No initrd is made, so mkinitcpio or dracut need not be there:
`nails-init` is the RAM disk.

The kernel image is found by the release its header names: the image in the
module tree (`/usr/lib/modules/<release>/vmlinuz`, which Arch's packages hold),
else `/boot/vmlinuz-<release>`. A name such as Arch's `/boot/vmlinuz-linux` is
never read.

A clone boots locked down: its command line holds `lockdown=integrity`, which a
Nix profile's does not, and `nails-init` refuses a command line that does not
fit the init it starts. Arch leaves its kernel unlocked even under Secure Boot;
the word keeps root in the session from writing kernel memory or loading an
unsigned module. A kernel without the lockdown module would ignore the word,
so `nails-init`, before it loads a module or looks at a disk, mounts securityfs
in the session and stops unless `/sys/kernel/security/lsm` lists `lockdown` (a
built-in module that was never started still shows a mode, up to Linux 6.18)
and `/sys/kernel/security/lockdown` reads `integrity` or `confidentiality`. Before that, while the volume is still open,
`activate`, and `init --clone` at its end, refuse (`kernel-lockdown-lsm`) a clone's kernel whose own
configuration in the volume (the first of `/usr/lib/modules/<release>/config`,
`/boot/config-<release>` and `/usr/lib/modules/<release>/build/.config`) does
not build the module in (`CONFIG_SECURITY_LOCKDOWN_LSM=y`) and start it
(`CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`, or `lockdown` in `CONFIG_LSM`). A
volume without a configuration passes that check: Arch's kernel packages ship
none (only its headers do), and the session's own check decides.
Before the copy, `init --clone` refuses a system when the configurations of all its kernels fail this check.
`init --clone` makes this check after the copy: when it refuses, the copy is
complete but cannot be entered, so fix the kernel, empty the volume and clone
again. It checks the copy's own newest kernel, so on a decoy in lockdown, where
`activate` boots the running kernel instead, a newer installed kernel without
the module makes `init --clone` refuse although `activate` would enter.

Debian, Ubuntu, Fedora and Arch sign their kernels' own modules with a key built
into the kernel, so those load. A module from outside the kernel's package does
not: one built on the machine (DKMS), and packaged ones such as Arch's
`nvidia-open`, carry no such signature and do not load in a clone. A hybrid
laptop's discrete NVIDIA graphics stays off there (`activate` already refuses a
machine whose only display needs NVIDIA).

What the clone cannot keep off the system: started through `sudo`, the command
line goes into the journal and the shell's history. A file that changes while
tar reads it is copied as tar found it, but a file removed between `init`'s walk
and tar's read (a program that writes through a temporary name, as snapd or
NetworkManager do) fails the copy after it has begun: make a new file system on
the volume and run `init --clone` again, best with such programs stopped.

### Checking before you try

`nails check`, run as root from the volume like `activate`, makes every
check `activate` makes before the close and enters nothing. It prints one line
per check: `ready`, `warning`, `refused` or `skipped`, the check's identifier
(the one `activate` would refuse with) and its text, and under each refusal a
`fix:` line with what to do. It exits 0 only when every check passed; a check
it could not make because an earlier one refused counts against it.

It changes nothing `activate` would change: it reads the crash stores and
judges them as the mute would leave them, names a running abrt without stopping
it, and names a crypt layer whose key is in the kernel keyring without
refreshing it (the stack, disk and kernel checks are then not made). It does
make the trial load and its unload, as `activate` does, with a RAM disk that
holds no key, but only when no check before it refused, and with Ctrl-C read
between the steps so the load never stays without its unload. It reads the
entry journal on the volume and does not write the attempt's line: a volume
mounted read-only or full is refused instead. A pass is no promise: `activate` checks again, and what changes in
between (a stick plugged in, a shutdown blocker) still refuses there.

## The network identity

The local network recognises a computer by its host name, its MAC address, its
DHCP client id and DUID, and its IPv6 addresses. So that a router's log shows
one computer, every `activate` puts these on the volume as the decoy has them
at that moment:

- the host name and the machine-id, from which systemd-networkd and
  NetworkManager make the DUID and the stable IPv6 addresses;
- the state and profiles of NetworkManager (its `secret_key` and the profiles'
  own settings among them), dhcpcd, dhclient and iwd, and the settings of
  systemd-networkd and systemd-resolved; a copied system also gets those of
  NetworkManager, wpa_supplicant, Avahi, netplan and ifupdown;
- NetworkManager's defaults for MAC addresses. A card it gives a random address
  gets a new random one in the session, as at the decoy's next start;
- a MAC address that something else set, exactly as it is now. The card is known
  by its permanent address, which the kernel tells. Where a card with such an
  address reports none, or NetworkManager's settings do not tell whether it chose
  the address, `check` and `activate` say so;
- the kernel's IPv6 settings for new cards: IPv6 on or off, and temporary
  addresses.

DHCP requests can also hold a number for the card (the IAID). systemd-networkd
makes it from the card's place in the computer, so it is the same in both
systems. NetworkManager makes it from the card's name and sends it over IPv6:
it is the same as long as both systems give the card the same name.
systemd-networkd's `stable-privacy` link-local address depends on that name too.
The decoy's `net.ifnames`, `net.naming_scheme` and `biosdevname` words come into
the session, so a decoy with the old names (`eth0`) keeps them. Two distributions
with different systemd versions, or a naming rule of only one of them, can still
name a card differently.

A profile the decoy no longer has goes from the volume too; one you made in a
session stays, but a file of the same name takes the decoy's version. The
decoy's Wi-Fi passwords are therefore on the volume. Nothing is written to the
decoy.

What cannot be made equal:

- the network programs of a NixOS system come from its configuration. If the
  decoy uses NetworkManager and the volume dhcpcd, the DHCP requests differ;
  `activate` names such a difference before its question. Use the decoy's
  programs in the configuration;
- another version of the same program, or another kernel, can show too: dhcpcd
  sends its version and the kernel's in its vendor class;
- the Wi-Fi settings of a NixOS system that runs wpa_supplicant without
  NetworkManager come from its configuration;
- Bluetooth: the adapter's address is the hardware's, the same in both, and
  BlueZ makes the adapter's name from the host name. A name you gave the
  adapter yourself, and pairings made after a copy, are not handed over;
- a MAC address you set by hand on a bridge, a bond or a VLAN. It is handed over
  only where a network program's own settings hold it;
- a MAC address that something else than NetworkManager's settings gave a Wi-Fi
  card NetworkManager manages, if the card has no connection at that moment.
  It is not handed over, and `activate` does not say so;
- how the volume's system names cards and sets their addresses, if its
  `systemd/network/99-default.link` differs from the decoy's: `check` and
  `activate` say so;
- a NixOS system has SSH host keys of its own, if it runs an SSH server;
- time servers, update servers and connectivity checks are the distribution's;
- the network still sees that the computer restarted, when, and what it does.

The VM tests compare the host name, the machine-id, the MAC address, the IPv6
addresses and the DHCPv4 client id on a wired card, and in one test the DHCPv4
requests themselves as another computer on the network records them. Nothing has
tested DHCPv6, the names mDNS and LLMNR announce, Wi-Fi, Bluetooth, dhcpcd, iwd
or wpa_supplicant: for those, this section says what the code does or what the
programs' own documentation says.

To show a second computer on purpose, see `identity own` in the
[volume's settings](configuration.md).

## The Tor mode

The Tor mode is a network mode of the hidden session, off unless you switch it on.

To switch it on, put this line in `etc/nails/kexec.conf` on the volume:

```
network tor
```

> Tor mode hides where you connect. It does not hide that you use Tor. Your internet provider and
> the local network see that this computer talks to Tor, and when. If the decoy system never uses
> Tor, Tor appears on your line only while a hidden session runs. That is a record outside this
> computer which dates your sessions, and nothing NAILS does can remove it. Turn this mode on only
> if the decoy also uses Tor regularly, in a way you can explain. Otherwise leave it off.
>
> This is not Tails. Browse with Tor Browser inside the session. The local network still sees this
> computer's MAC address and name, and devices on it stay reachable without Tor.

Then run `nails init` again, as in [Setting up a volume](#setting-up-a-volume).
`activate` refuses when the line is there and the system it would boot was built
without the mode. The mode exists only for a NixOS system that `init`
builds: with a cloned system, `activate` refuses the line. To switch the mode off, remove the line and run `init` again.

### What it does

The volume's system runs a local tor behind the packet filter of
[Tails](https://tails.net). The filter rules do not depend on tor.

- TCP from the desktop user, user id 1000, goes through tor. It is the only
  torified user: its other traffic to the outside is rejected, UDP included.
- Root, system services and every other user get no outside network. Only tor
  itself connects out. A name lookup by root is also answered through tor.
- IPv6 is dropped, in and out. Only loopback traffic on one port passes.
- Private IPv4 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) stay
  reachable in clear, for every user, except for DNS and NetBIOS names.
- It fails closed. The rules load before the network is set up, and the computer
  powers off when they do not load. While tor starts, or after it dies,
  connections are refused and nothing leaves.

The mode turns off the configuration's own firewall, nftables and
systemd-resolved, and points `resolv.conf` at the local machine.

The rules are Tails' `ferm.conf` (tag 7.19.1, GPL-3.0-or-later), vendored
unchanged and installed with a pinned adaptation that deletes the rows of users
and interfaces this system does not have and spells tor's user as NixOS does.
[The notice](../nails-kexec/src/tails-ferm.NOTICE) lists the changes. Tails
reviewed these rules for its own system, not for what your configuration runs.

Never rebuild the system inside the session (`nixos-rebuild switch`). A
configuration that loads other rules replaces the filter at once, and the
session runs in clear until it ends. Change the configuration on the decoy
and run `init` again.

The mode also refuses container engines, hypervisors, bridges and other
interfaces beside the network stack, and forwarding: their traffic would
pass the filter.

Two more locks hold while the session runs, whatever the configuration
declares:

- The kernel drops every frame a bridge would pass from one port to another,
  and every packet it would route. Frames that cross a bridge never meet the
  filter rules, of any kind, so the mode does not rely on them for bridges.
  The tables load before the network, next to the rules; a kernel without
  nftables for bridges powers off there.
- With NetworkManager, no user but root can add, change, apply, connect or
  disconnect a connection profile, or ask for a Wi-Fi scan, without the
  administrator's password. A user who could would be able to bridge the
  wired card to a tap device of its own, redirect frames with a traffic
  control rule, share a connection, or put chosen bytes in the host name
  and client id sent to the DHCP server in clear. Changing the active
  profile (`nmcli device modify`) needs the same permission as connecting,
  and NetworkManager does not tell polkit which of the two it is, so both
  need the password. This holds for members of the `networkmanager` group
  too. Turning Wi-Fi and networking on and off needs no password, and
  NetworkManager still connects on its own to every network that has a
  profile. Joining a new Wi-Fi network, or switching networks by hand,
  needs the administrator's password, in the desktop's password dialog or
  with `sudo nmcli`; or put the network in the configuration
  (`networking.networkmanager.ensureProfiles`). `init` refuses a
  configuration that changes this rule or moves it, puts a polkit rule file
  at or before it, turns NetworkManager's use of polkit off, or adds files
  to `/etc/NetworkManager/conf.d`, judging each `/etc` entry by where it
  lands.

### Known limit: name lookups

Ordinary name lookups do not work in the mode. NixOS sends every lookup of
the C library through its name service cache daemon, which runs as its own
user, and Tails' rules give that user no DNS. Programs that resolve names
through tor's SOCKS port, as Tor Browser does, work.

### What it does not do

- No bridges or pluggable transports. On a network that blocks Tor the session
  has no network.
- No Tor Browser and none of its protection against fingerprinting. Another
  browser sent through tor can be told apart.
- No onion services of your own and no separate tor circuit for each program.
- No exception for plain connections to the internet, such as for a sign-in page
  of a Wi-Fi.
- No second torified user. A desktop user with another user id gets no outside
  network.
- No time sync. The session keeps the hardware clock's time.
- No Nix downloads inside the session, since root has no outside network.
- No change to the MAC address or to the host name sent to the DHCP server.
- No protection against root, or a program that may open packet sockets. Either
  can get around the filter, as in Tails. The same holds for anyone who knows
  the administrator's password, and for a polkit rule that a package installs
  under `share/polkit-1/rules.d` with a name that sorts before
  `00-nails-tor-network.rules`.

### What it leaves behind

- **Decoy disk:** the mode adds nothing to it. tor, ferm and the rules are in the
  volume's own store. `init` downloads them over the decoy's connection, like
  every other package of the volume's system.
- **Volume:** tor's state in `/var/lib/tor` (its choice of entry relays with
  dates, the cached network list and keys) and the filter's log lines about
  rejected packets in the session's journal. Whoever can read the volume sees
  that it uses Tor.
- **Network:** your internet provider and the local network see Tor use and its
  times. When the decoy uses Tor too, the line shows two sets of entry relays.

## How the entry ends

`activate` asks once, closes the volume and puts the volume's keys into the RAM
disk of the kernel it loads. When an offline update or an SELinux relabel waits
in the volume's system (`/system-update`, `/etc/system-update` or
`/.autorelabel`), the question says so first: it runs during that start, and the
computer then turns off
([the limit](#an-offline-update)). From there it ends in one of three ways.

- **A refusal, up to the final load.** `activate` overwrites the RAM disk and
  stops. The running system keeps running, with the volume closed. (Should a
  kernel be loaded then that does not unload, it powers off instead.)
- **The restart into the loaded kernel.** `activate` asks logind for an ordinary
  power-off. Two systemd units that `activate` started before the load, held in
  memory only, turn its last step into the restart. The first one lets the
  network cards go once the services, login prompts and sessions have ended and
  it has had systemd-udevd stopped, so none of these reads a file or runs a
  rule because a card went away. If one of the two units fails, for one because
  systemd-udevd does not stop or a card does not let go within twenty seconds,
  the power-off stays an ordinary one. The units have names like
  `run-1a2b3c4d.service`, which the running system's journal, in RAM only,
  shows, and so does the screen when it lists what stops. Both also show
  systemd-udevd's stop, which an ordinary power-off does not have.
- **A power-off, from the final load on.** While it loads, the running kernel
  copies the RAM disk into memory of its own, and it frees that memory as it
  is: when the load fails, and when the kernel is unloaded. Nothing `activate`
  can do wipes it. So once the final load has begun there is no way back to the
  running system. A failed load, a signal, a guard or a unit
  that is gone, a power-off that logind refuses: each powers the computer
  off at once, after a sync of at most a second, with no orderly shutdown and
  with nothing printed first. Only when that power-off fails does `activate`
  unload the kernel and say why, and that the computer must be switched off by
  hand.

The loaded kernel's RAM disk also carries the hardware clock's reading from
when `activate` formed it. Its first program, `nails-init`, reads the same
clock the same way before it loads any other module, opens a disk or uses a
key, and powers the computer off at once, after a sync of at most a second,
when the clock reads more than 15 minutes later than that, more than a minute
earlier, or does not read at all. Its one line on the screen names only the
stop's number. So a restart into a kernel an entry left loaded, more than 15
minutes after `activate` formed it, ends in that power-off and not in the
volume's system. Both readings come from the
hardware clock (the RTC) and neither from the system clock, so a hardware
clock kept in local time, as on a computer that also starts Windows, counts as
one kept in UTC. The 15 minutes are fixed in `nails-init`: nothing read when
it runs changes them.

The power-off has a price. Unsaved work in the running system is lost, and its
file systems replay their journals at its next start, which dates an abrupt
stop. Nothing records why the computer went off: no trace may go to the running
system's disk, and the volume is closed. That is why
`activate` makes its checks before the question or right after it. And on a computer where a
network card needs more than ten seconds to let go, every attempt ends in a
power-off, an orderly one.

A second process, the guard, watches the restart. It stops watching when the
shutdown that boots the kernel does not come within 30 seconds of its start,
for one because `activate` was killed, when a SIGTERM reaches it before that
shutdown, and when the shutdown is cancelled after logind took it. Then, with
the kernel loaded or when it cannot tell, the guard powers the computer off.
With no kernel loaded it ends. It unloads a kernel only when its power-off
failed. `activate --cancel` unloads a kernel that is still loaded and powers off
too: it may be one an entry left behind. On a terminal it asks for a `yes` first.
With no kernel loaded it does nothing.
When it cannot tell whether a kernel is loaded (`/sys/kernel/kexec_loaded` does
not read 0 or 1), it unloads nothing and does not power off: it refuses, and
says to power off with `emergency` if an entry stopped halfway.

What would stop the restart and can be known before, `activate` refuses before
the keys are formed. Before its question it refuses a program that blocks a
shutdown, a masked or missing `poweroff.target` or `systemd-poweroff.service`, a
container or another process namespace, a systemd unit that stops when the
shell ends, a hardware clock that does not read (`/dev/rtc0`, which another
program may hold open), and a kernel in the volume without a driver for that
clock. Right after the answer, while the volume is still open, and once
more after the close, before the keys are formed, it asks logind again for a
program that blocks a shutdown and for a shutdown or a sleep that is under way.
Right before the keys are formed it reads the clock a second time, and refuses
when it does not read, when it reads earlier than the first reading, or when
it moved less than the time `activate` measured since the first reading, by
more than two seconds: a clock that stands, runs slow or
was set back would make the kernel it loads look younger to `nails-init` than
it is. A clock switched between UTC and local time without a restart reads
that way too, since the running kernel keeps writing UTC to it: restart once
after changing that setting.

`activate` refuses while a disk that can be unplugged holds media and is not
the volume's own disk (`storage-attached`). That covers a disk on USB or
FireWire, a memory card whose type is not an eMMC's (`MMC`: SD, SDHC, SDXC,
SDcombo and SDIO cards all refuse), a disk whose media is removable, and one
behind a port the kernel marks removable. The hidden kernel would bind it. Its
device program denies it to every program, but the bind and the device's own
records stay.

An optical drive is asked for its medium (`CDROM_DRIVE_STATUS`): an empty drive
passes; a drive with a disc, with its tray open, or that does not say it is
empty refuses, internal or not, and the refusal says which. A remote KVM's
virtual CD with an image loaded refuses, so eject the image first. With the
image ejected, the drive passes even though it stays on the bus. Another disk
with no medium (size 0, as an empty card reader shows) passes.

`activate` checks the attached storage before its question and again after the
answer. A disk plugged in after that is a named limit.

Not seen as unpluggable: eSATA and hot-plug SATA disks (libata marks only
removable media), and an old removable MMC card (its type is `MMC`, the same
as a soldered eMMC). Unplug them yourself before `activate`.

The volume's own disk may be a USB disk, but not one reached through a
Thunderbolt or USB4 controller (`disk-tunnel`). A PCI function on its path that
the kernel marks removable refuses. So does a PCI function on its path at or
above a Thunderbolt host interface (the PCI parent of a
`/sys/bus/thunderbolt/devices/domain<n>`). The second rule also refuses a USB
stick in a USB-C port of a laptop with a discrete Thunderbolt 3 chip, because
that port's USB controller sits on the chip: use another USB port. On AMD
laptops with integrated USB4 (Rembrandt, Phoenix and later), the ordinary USB
controllers share a bridge with the USB4 host interfaces, so a USB stick on
them refuses too, though nothing is tunnelled: a known false refusal, on the
closed side. Use a USB port on another controller. A Thunderbolt or USB4 disk
beside the volume refuses as unpluggable (`storage-attached`). A
Thunderbolt disk behind an integrated controller (on the processor) on firmware
that marks no port external is not seen.

`activate` also refuses graphics that a restart without a power cycle cannot
bring back. AMD's Raven, Raven2, Dali and Picasso APUs (PCI `1002:15dd` and
`1002:15d8`: Ryzen 2000 and 3000 mobile, the desktop Ryzen 2200G, 2400G, 3200G
and 3400G, the Athlon 200GE and 3000G families, the Athlon 3000 mobile parts
and Ryzen Embedded V1000 and R1000) are refused by ID (`display-no-reset`): no
reset is known for them after a restart without a power cycle. Other AMD APUs
are not refused. When the computer has an
NVIDIA GPU, at least one connected display must hang on other PCI graphics,
such as a laptop's panel on the Intel iGPU; otherwise `activate` refuses
(`display-nvidia-only`): no reset is known to bring an NVIDIA display back
after such a restart. A display on a firmware
framebuffer or on USB does not count, and an NVIDIA computer with no display
connected is refused too. A laptop gets this refusal when its panel is wired to
the NVIDIA GPU or its firmware is set to discrete graphics; set the firmware to
hybrid or integrated graphics. The check reads the connector state the kernel
reports, so it cannot tell an open lid from a shut one.

The hidden system drives no NVIDIA PCI function. `activate` lists every NVIDIA
display function, and the NVIDIA audio function on the same slot, in the
configuration the same way as another NVMe drive (below): `nails-init` checks
each one's vendor and device, writes `none` to its `driver_override` before it
loads any module, and writes `auto` to its `power/control`, so the unbound GPU
may sleep. The command line keeps `nouveau`, `nova_core`, `nova_drm`, `nvidia`,
`nvidia_drm`, `nvidia_modeset` and `nvidia_uvm` from loading as well.

Every other NVIDIA function, whenever it appears, goes to `pci-stub`, a driver
that drives nothing: the command line holds `pci_stub.ids=10de:ffffffff`
(vendor NVIDIA, any device). That covers the GPU's other functions (the USB-C
controller that `xhci_pci` and, through `i2c_nvidia_gpu`, UCSI would take), a
GPU that a switching tool had removed from the bus in the decoy and the hidden
kernel finds again, a function back from a `remove` and `rescan`, and a
Thunderbolt eGPU plugged in during the session. The kernel offers a new PCI
function to its drivers in the order they registered and the first match
binds it, so the stub has to register first: built into the kernel it does,
since the PCI drivers start before the USB, graphics and sound ones; as a
module `nails-init` loads it before any other PCI driver, with the same IDs.
`activate` refuses (`kernel-pci-stub`) a kernel whose stub is a module while
`nouveau`, `nova_core`, `nvidia`, `nvidiafb`, `rivafb`, `snd_hda_intel` or
`i2c_nvidia_gpu` is built in, and a kernel with no stub at all
(`module-missing`; Ubuntu 24.04's 6.8 kernel ships it in
`linux-modules-extra`). On a kernel with `xhci_pci` built in and the stub a
module (Ubuntu's kernels from 6.17), the GPU's USB-C controller keeps its USB
driver, as before; its UCSI function still goes to the stub. A listed function
that a built-in stub took at the kernel's scan is unbound from it, so the
override keeps it unbound and the GPU may sleep. After its modules load, every
listed function must have no driver, and every other NVIDIA function none, the
stub or the USB driver of a USB-C controller; otherwise the entry stops with a
power-off. A function the stub holds keeps its power on, so a GPU slot with
such a function does not sleep. Whether the GPU stays quiet through a
session has not been measured on a real laptop yet.

`activate` refuses a machine whose firmware keeps an event log that the
kernel writes to (`firmware-log`): coreboot's flash event log, found as an
SMBIOS type 15 structure with coreboot's header format (0x88) in the raw table
`/sys/firmware/dmi/tables/DMI`, or any type 15 log on firmware whose vendor is
`coreboot`, or any machine with the GSMI driver. That log records every
shutdown and boot. The decoy could clear it, but a clear writes an event of its
own, and the session's power-off is logged after the decoy has gone. A type 15
log of other firmware refuses nothing, and a table that cannot be read or
parsed refuses (`unreadable`). On a machine with a Chrome embedded controller
(Chromebooks, Framework laptops) and on Dell, HP and Lenovo machines, whose
firmware keeps records of its own that no interface shows, `activate` goes on
and prints a note that the firmware may date the session.

`activate` refuses a computer with a management controller (`management-log`),
found as an SMBIOS type 38 structure or the ACPI device `IPI0001`: it runs
while the computer is off and keeps a dated log of its power that the session
cannot take back. A line `accept-controller-log <uuid>` in the volume's settings
accepts that for the computer with that system UUID.

`activate` refuses a volume whose partition (or whole disk) starts with a LUKS
or BitLocker header (`visible-header`): anyone who reads the disk sees that an
encrypted volume is there. A line `accept-visible-header` in the volume's
`etc/nails/kexec.conf` accepts that. A VeraCrypt volume, plain dm-crypt and a
LUKS volume whose header is kept apart from its data show no header and enter.
A read that fails or comes back short refuses (`stack-unreadable`). Only the
first 4,096 bytes of the partition are read, so BitLocker To Go and a LUKS2
volume whose first header was wiped but whose second header (at 16 KiB) is
left are not seen. The check runs after the keyring refresh: a LUKS2 volume
opened with its key in the keyring is refreshed first, and only then refused.

When the volume's disk is an NVMe drive and the computer has other NVMe
drives, `activate` lists each other drive's PCI function (its address, vendor
and device) in the configuration. Before it loads any module, `nails-init`
checks each one and writes `none` to its `driver_override`, so the hidden
kernel binds no driver to it; a function that does not match or does not take
the write stops the entry with a power-off. `activate` refuses (`nvme-other`) a
controller that is no PCI function, two controllers on one function, or one
whose details do not read. A drive behind a VMD controller refuses too: nails-init writes the
overrides before the VMD driver makes its functions. The other drives' power
state is left as the firmware left it. A function that changes between the
entry and the kexec (a drive re-plugged, or two drives of one model that swap
addresses) is not told apart by its vendor and device: then the volume's drive
can be the one kept unbound, the other drive is bound until its disk is not
found (up to 60 seconds), and the session powers off. A drive re-plugged during
the session comes back without the override, and the hidden kernel binds it.

The next kernel boots with NAILS's own command line. Of the decoy's command
line it keeps the words that only select output and these storage drivers'
parameters: `usb_storage.quirks`, `usbcore.quirks`, `libata.force`,
`nvme_core.default_ps_max_latency_us` and `nvme_core.io_timeout`. The first
three take 1 to 64 digits, lowercase letters, `:`, `.` and `,`, the NVMe numbers
1 to 9 digits; any other value (a quoted one too) is dropped. A built-in driver reads them from the command line, `nails-init`
passes them to the modules it loads, and modprobe reads them for a later load.
`activate` lists every other word it drops before it asks, the keyboard
driver's (`i8042.debug`, `i8042.unmask_kbd_data`) among them. It also keeps the
words that choose how udev names the network cards: `net.ifnames` (alone or with
a yes or no), `biosdevname` (`0` or `1`) and `net.naming_scheme`.

`activate` also refuses a decoy that runs without a working IOMMU (`iommu-off`):
when `/sys/class/iommu` lists no unit, or when the IOMMU group of any PCI
function that can master the bus (every class but a bridge and the IOMMU
itself: graphics, USB, Thunderbolt, FireWire, every NVMe and SATA controller,
network, sound and the rest) or of the controller of the volume's disk is not
translated (its `/sys/kernel/iommu_groups/*/type` is not `DMA` or `DMA-FQ`),
or when any of this cannot be read. A device that still holds a page address
from the decoy could otherwise write the new system's memory once its driver
turns it back on.

The case most machines hit: the firmware turns VT-d on (Kernel DMA
Protection), `dmesg` even says "Default domain type: Translated", and yet
every group is `identity`. A kernel whose IOMMU is off by default (NixOS's is)
then puts every trusted device in passthrough. The fix is to add
`intel_iommu=on` to the decoy's kernel command line; on AMD, add
`amd_iommu=force_isolation`, since an AMD IOMMU gives a PASID-capable device
(a Radeon iGPU) passthrough by default. Also turn on VT-d (on AMD, the IOMMU)
in the firmware's settings, and do not use `iommu=pt` or
`iommu.passthrough=1`.

AMD graphics on Linux 7.4 or newer are a case of their own. From that
version on, `amd_iommu=force_isolation` no longer covers them.
The AMD IOMMU driver gives an `identity` group to every AMD display function
(PCI vendor `1002`, class VGA or "other display") that has no AMD graphics
bridge right above it, whatever the command line says. That is the graphics
of every AMD APU, and an AMD card that sits right below a port of the
processor. The kernel lifts this while memory encryption is active
(`mem_encrypt=on`, on a processor that has it), which the entry has not been
tried with. Linux 7.3 and the long-term kernels 6.18 and 6.12 do not have the
rule. This was read in the kernel's source (`quirks_force_identity_mapping` in
`drivers/iommu/amd/iommu.c`, in 7.4 and absent from 7.3.11, 6.18.71 and
6.12.123) and has not been run on an AMD computer.

`activate` refuses such a decoy with `iommu-off` as before, and on a kernel
of release 7.4 or newer the text names what works instead: start the decoy
with a kernel older than 7.4 and with `amd_iommu=force_isolation`. A clone of
the decoy then runs that kernel too.

The session's own kernel starts with `intel_iommu=on`,
`amd_iommu=force_isolation`, `iommu.passthrough=0` and `iommu.strict=1`, so it
translates every device wherever the kernel lets its command line decide.
Three limits follow from the AMD word.

Under the word the kernel offers a device no PASID, so the driver of AMD's NPU
(amdxdna), which asks for one, does not work in the session as it comes. From
Linux 7.3 that driver has a mode without one (`force_iova`), which has not
been tried here. The graphics driver asks the IOMMU for none.

AMD graphics that are translated this way can flicker on some laptops with
integrated graphics. Under the word the kernel also leaves ATS off for the
device, and such a display reads its picture from system memory through the
IOMMU. The decoy runs in the same state, since the entry asks it for the same
word, so the flicker shows there first, and what cures it there cures it in
the session. The graphics driver's own remedy is its parameter
`sg_display=0`, which keeps the picture in the graphics' own memory. The
session's command line is fixed and carries no such word, so set it in the
volume's system: a file under its `/etc/modprobe.d` with the line
`options amdgpu sg_display=0` (on NixOS,
`boot.extraModprobeConfig = "options amdgpu sg_display=0";` in the volume's
configuration). modprobe reads it when the session loads the driver, from the
next entry on. A clone takes the file over from the decoy when it is made.
Neither the flicker nor the remedy was run here on an AMD computer.

And a kernel of Linux 7.4 or newer leaves AMD graphics in passthrough in the
session whatever these words say, also when the decoy runs an older kernel: a
stale access of the graphics would then not be stopped, and a flaw in their
driver would reach all memory.

So the volume's kernel is held to the decoy's rule. On a computer with an AMD
IOMMU and AMD graphics of that kind, `activate` refuses a volume whose kernel
is Linux 7.4 or newer (`kernel-amd-graphics`), before it closes or loads
anything, and `check` reports the same. It goes by
the release the kernel's image names, and a release that names no version
refuses too, as does whatever of the computer does not read. A kernel older
than 7.4 passes. What to do is in the text: install a kernel older than 7.4 in
the volume's system (6.18, 6.12 or any other up to 7.3), or, where the volume
starts the decoy's running kernel, start the decoy with it.

The next kernel writes to the screen only. A serial console on this system's
command line (`console=ttyS0,115200n8`) is not carried over, since another
machine, a VM's host or a serial-over-LAN controller can record that line with
its time; `check` and `activate` name the word among the start settings they
drop. On a machine with a serial line and no screen you see no message from the
start of the session: not that it runs, and not why a start stopped and powered
the machine off.

While the volume is mounted, the hidden homes are open to the accounts of this
system with the same user number: a program of yours on the decoy can read them
and leave a file there that the session starts. Only a directory above the
mount point that is root's with mode 0700 keeps them out, such as `/root` for
`/root/volume`. The window runs as your user from the volume and cannot start
from there, so mount it there only when you use the command line alone.

Start `activate` from a login on a console or over ssh, or from a terminal
window that runs in a scope of its own. `activate` refuses to run in a systemd
service, which stops when its terminal closes or its shell ends: under
`systemd-run -t`, for one, and under `run0` where `run0` opens no login session
(no `pam_systemd` in its PAM stack, or `--slice` or `--slice-inherit`, which
skip the session). A terminal that runs inside a compositor's service is
refused too, though it would have worked.
`systemd-run --scope <program> activate` runs it in a scope of its own from
anywhere. In a login session (a console, ssh, `machinectl shell`, `run0` with
`pam_systemd` and without `--slice`) the login rule applies: where logind is
set to end a login's programs when the login ends (`KillUserProcesses`,
`KillOnlyUsers`, `KillExcludeUsers`), `activate` refuses in such a login. An
empty `KillExcludeUsers=` protects root's login only before systemd 259.11,
260.7, 261.5 and 262.2, so with systemd 259 or newer `activate` refuses there
too. Name `root` in it. Removing the empty line is enough only from those point
releases on, because earlier releases of systemd 259 to 262 give the same answer
without the line.

The interrupt key (`Ctrl-C`) stops `activate` at its next step: before the
final load as a refusal, from it on as a power-off. The quit key (`Ctrl-\`)
does nothing.

### Ending the session at once

In the session, `nails listen` runs from its start, as a unit of the
session's system, on NixOS and on a cloned system alike (nails-init writes the
unit into `/run` at every entry). It powers the computer off at once, after a
sync of at most a second, on:

- the chord: Ctrl+Alt+Backspace pressed twice within two seconds on one
  keyboard, at the desktop, the lock screen or a text console;
- a lid that closes. A lid that is closed already when the session starts (a
  laptop on a dock) ends nothing until it opens and closes again.

It reads the kernel's input devices, masked in the kernel to those five keys
and the lid switch, so it sees no other key and works under any desktop. It
reads the lid itself, so a desktop that holds logind's lid lock (KDE Plasma's
PowerDevil always does, GNOME with an external monitor) does not stop the lid
from ending the session. It fails closed: an error of a keyboard or a lid it
cannot open or read powers off, as does an error of the device directory or of
the wait, and so does any end of the unit, a failure, a `kill` or a `systemctl
stop` alike. Only a device that went away, and one that has neither the chord's
keys nor a lid (an ACPI button, a touchpad), are left out, with a line in the
journal. The unit has no default dependencies, so an orderly shutdown never
stops it: when logind powers off on the same lid's close, the listener's own
power-off still goes on. It writes no file. Its power-off, like `emergency`'s,
clears a wake alarm set in the session, so the computer does not start by
itself later.

The card to keep: "the chord. If the screen is not dark within 3 seconds, hold
the power button." Holding the power button leaves the firmware's own record of
a forced power-off, and both systems note at their next start that they were
not shut down properly. Tested on clones: the chord over QMP at a Debian text
console, and the lid through uinput on KDE Plasma with logind's lid lock held
(the cells below). Still owed: the chord at the desktop and the lock
screen, and the lid on GNOME, with a dock present.

### What this does not cover

- A command root sends in the session through a RAID controller's own node
  (MegaRAID, Adaptec, 3ware), such as `smartctl -d megaraid,0 -t short`: the
  fence denies the nodes of SCSI, NVMe, FireWire and Fusion-MPT controllers,
  but these take a number only once their driver loads. The drive logs a
  self-test with its power-on hours. Nothing sends one by itself.
- `activate` killed (SIGKILL, the out-of-memory killer) between the close and
  the end of the final load. The keys are then in memory the kernel frees as it
  is, and the guard sees no loaded kernel. Only a running kernel that clears
  freed memory (`init_on_free=1` on its command line) wipes them, and not a
  compressed copy in a zram swap.
- One kill that takes `activate` and the guard together after the load, as a
  kill of their control group does (systemd-oomd, `systemctl kill`). The kernel
  stays loaded, and a restart within 15 minutes of its forming, by the hardware
  clock, boots it. A later one ends in `nails-init`'s power-off (above).
  `activate --cancel` or `emergency` powers off. A later `activate` refuses and
  says so.
- The guard killed after `activate`'s last look at it, and a restart that then
  comes to nothing. The kernel stays loaded, as above.
- What the 15 minutes cannot see. Somebody who sets the hardware clock back
  before the restart, with root on the running system or in the firmware's
  setup, makes an old kernel look fresh, and so does a clock that stands or
  runs slow after `activate` formed the RAM disk. The running system can do
  it with nobody's intent: a hardware clock ahead of the true time when
  `activate` reads it (one a dual-booted Windows wrote in local time, east of
  UTC) is set back by the first NTP sync after it, and a kernel left loaded
  then reads as fresh for as long as the clock was ahead, plus the 15
  minutes. Until the power is cut the keys stay
  in the running kernel's memory: the 15 minutes act at the restart only, and
  the loaded kernel starts, on the screen, before `nails-init` powers off.
- A hardware clock that something sets during the entry's last seconds by more
  than a minute back or 15 minutes forward, as the running kernel does when an
  NTP service first corrects a wrong clock (its 11-minute sync), a clock that
  runs backwards, and a shutdown of the running system that takes longer than
  15 minutes: the entry ends in the power-off. `activate` checks that the
  volume's kernel has the clock's driver, not that it reads the same clock
  through `/dev/rtc0`: a kernel built without that node ends every entry in the
  power-off, and in one whose first clock is another clock than the running
  system's, `nails-init` compares the readings of two clocks.
- A restart into the loaded kernel that fails at its last step. systemd then
  restarts the computer plainly, and a restart does not clear memory.
- A shutdown that somebody else starts in the last moment before the restart is
  asked for. The guard takes it for the entry's own.
- A power-off that does not happen. `activate` then unloads the kernel and says
  to switch the computer off by hand. A power-off that hangs in the kernel
  needs the power button.
- A trial kernel left loaded by a kill during the trial load. It holds no key.

## The entry journal and `status`

Each entry leaves a line in a journal on the volume, `var/lib/entry/journal`,
and the session adds one:

- `activate` appends `attempted`, with the entry's key: the running
  kernel's release, the entered kernel's release and the firmware's version.
  It is the last write to the volume before it closes. A volume mounted
  read-only or full cannot take it, and `activate` refuses before its question.
- In the session, the tripwire appends `arrived`, with whether a display and
  a Wi-Fi device have a driver, once a user has logged in: logind holds a
  session of the class `user` or `user-light` for a UID from 1000 to 60513
  (systemd-homed's users included, though not one whose home is a LUKS image:
  the session has no device mapper to open it) or above 65535 (a domain's
  users). A login
  screen, a cron job, a service, root, and a domain user with a UID below 1000
  do not count. When none comes within ten minutes, it appends `no-arrival` and
  powers off. A user who waits at the login screen that long is powered off
  too. A start into an offline update has [another limit](#an-offline-update).
- Before its confirmation, the next `activate` judges the kernel it would
  boot by that kernel's own newest entry. When that one did not arrive, it
  says so and, without `--kernel` and outside lockdown, offers once the newest
  other kernel that arrived (`[Y/n]`, Enter takes it), but only when that
  kernel can boot from the volume. A Nix profile boots its one kernel, and a
  removed kernel cannot boot, so there is no offer then. An `activate` that
  stopped after it had unmounted the volume leaves such an entry too, though
  nothing is wrong with its kernel. Answer `n` then. Otherwise it says when
  the last entry did not arrive. On a key with no entry at all it announces a
  trial: wait, the computer turns off by itself within about ten minutes; do
  not hold the power button before that. With an update waiting it gives the two
  hours of the [update](#an-offline-update) instead. A kernel that hangs before
  the session starts never turns off by itself.
- `status` shows the last entry, and whether a kernel is loaded. In a session
  it shows the network mode, if there is one, and whether this session's own
  start is recorded as finished, which it is once a user has logged in.

Every name of the journal is looked up inside the volume's root, so no link
on the volume leads a read or a write elsewhere, and only a regular file is
taken. A line that is no text is skipped and counted. There is no record of
a clean end (the hidden root is read-only by then), and the key holds no
graphics firmware version.

### An offline update

GNOME Software's "Restart & Install", `dnf system-upgrade reboot` and
PackageKit install their packages at the next start, before anyone can log in.
In a session that restart is a power-off, and the next `activate` starts the
update. systemd shows such a start by the generator's link of `default.target`
to `system-update.target`, which the tripwire reads once, when it starts:

- It appends `update` to the journal and waits two hours instead of ten
  minutes. Nothing in the session renews the two hours, and an ordinary start
  has ten minutes again.
- The update's own restart powers the computer off. The next `activate` says
  that the last start was for an update or a relabel, not that it failed, and starts the
  updated system.
- An update that hangs, or needs more than two hours, is cut off by a
  power-off, which can leave the system half updated. The journal then says
  `no-arrival`. The next `activate` says that the update was cut off and offers
  no older kernel for it. The package managers take the link away before they
  install, so the next start is an ordinary one: log in and repair the system with its
  package manager. When the link is still there, the next start tries the
  update again.
- For up to two hours the volume is open with nobody logged in, so stay with
  the computer.

An SELinux relabel has the same two hours by the same rule. On Fedora
`fixfiles onboot` or a file `/.autorelabel` makes the next start relabel every
file, before anyone can log in, and then restart, which a session turns into a
power-off. The start after that is an ordinary one. The file goes away only when
the relabel is done, so one that is cut off starts again at every start. To stop
that, remove `.autorelabel` from the root of the opened volume, with the shell's
[history off](operator-guide.md#history-off-on-the-decoy). `init --clone` labels
the copy itself and does not copy the decoy's `/.autorelabel`, so it causes no
relabel.

## Firmware-setting drivers and services that reach other machines

A QEMU virtual machine can carry a pvpanic device, through which a guest
whose kernel panics tells the host so (the event only, none of the crash's
text). The command line keeps its two drivers, `pvpanic_mmio` and
`pvpanic_pci`, from loading, so a panic of the hidden system is not reported
that way, and a decoy with the device is not refused. Debian, Ubuntu, Fedora
and Arch build both as modules or not at all, and NixOS's kernels not at all. A
kernel of your own that builds one in still reports the panic.

The command line keeps `firmware_attributes_class` and `gsmi` from loading,
so no driver writes firmware settings through the firmware-attributes class
or coreboot's SMI variables in the session. A word on the command line keeps
out only a module, so `activate` refuses a kernel whose `modules.builtin`
lists either of them. Drivers that write firmware settings by other means
(`dell_laptop`'s SMBIOS tokens, asus-wmi's older attributes) are not kept
out by this.

Before its confirmation `activate`, and `status` too, name what the volume's
system starts that may reach other machines: sync and backup clients,
remote access, device management and endpoint agents. They are matched by
name, with a list of words, in the wants links of `/etc/systemd/system` and
`/etc/systemd/user` and in the autostart entries of `/etc/xdg/autostart`. On
NixOS these are read in the system profile, which is the system that boots;
the volume's `/etc` is what its last boot left, and a volume `init` installed
has none until it first boots. The posture masks scheduled jobs, not these
services: the operator decides. Names are printed escaped. Not read: a home's
`~/.config/autostart` and `~/.config/systemd/user`, and the vendor units' own
wants links. A client whose name holds none of the words is not named.

`activate` also refuses, before the volume closes, what the session's
posture would stop at after it:

- a udev rule of a firmware-setting daemon (TLP, thinkfan, asusd and the
  like) in the `/etc/udev/rules.d` of the system that boots, which the
  session's masks in `/run` cannot outrank. On NixOS every rule is there:
  turn off `services.tlp` (or the nixos-hardware option that turns it on) in
  the volume's configuration and run `init` with it again. `nixos-rebuild` on
  the decoy does not change the volume. In a copied system delete the rule on
  the mounted volume;
- a system with none of the udev rules directories;
- a `/etc/systemd/system.control` entry that names a unit the posture masks
  or a tmpfs unit it writes;
- a wake alarm that cannot be read.

## Removable media in a session

In the session the fence denies every disk but the volume's root. The device
program allows by number and denies the rest, so a disk plugged in or found
later is denied from the moment the kernel adds it, and gets no node in `/dev`.
As root in the session:

- `nails media` lists every whole disk, one line each:
  `media <identity> <state> <bytes> <name>`. The identity is
  `<major>:<minor>:<diskseq>`: the kernel gives each disk it adds the next disk
  sequence number, never twice in one boot, and a new one when it sees that the
  medium in a reader changed, so another disk or card on the same number shows
  another identity. The state is `entry` for a disk that was there when the
  session started, `fixed` for one that came later and is no removable medium,
  and `fenced` or `unfenced` for a removable medium that came later. The name
  is the disk's vendor and model (a memory card's name) in printable ASCII, or
  `-`; for a removable medium with a serial number, `#` and eight hexadecimal
  digits follow, a hash of that number, so two disks of one model and size
  can be told apart. While a disk is `fenced`, a last line says to open only
  a disk you plugged in during the session.
- `nails unfence <identity>` opens that disk and its partitions to the
  session's programs, makes their nodes in `/dev` (the kernel's devtmpfs made
  none while the fence denied them) and asks udev to take them in again, and
  warns that files saved on it leave the session. It
  refuses a disk that was there at the start (`media-entry`), a disk that is
  no removable medium (`media-fixed`), a reader that holds no medium
  (`media-empty`), a partition
  (`media-partition`), an identity no disk holds now (`media-changed`) and any
  use outside a session (`not-session`).

`unfence` opens a disk only when both of these hold:

- It came after the start: its sequence number is not below the session
  root's (`nails-root`), which nails-init makes before it fences. The volume's
  own disk and every other disk the kernel had found by then stay closed.
- It is a removable medium, read from the devices above the disk in sysfs
  (each one's `subsystem`) and not from its name: a SCSI disk whose host hangs
  off a USB interface (a USB stick, disk or card reader, on usb-storage or
  UAS), or a memory card of type `SD` on the MMC bus (SD, SDHC and SDXC).

The sequence number alone is not enough. The RAM disk carries only the driver
of the volume's own disk, so the kernel finds a SATA disk beside a volume on
NVMe or USB only once the session's udev loads its driver, after the root was
made: such a disk has a later sequence number than the root. It is listed
`fixed`, and `unfence` refuses it whenever the kernel found it, as it does
every disk on SATA or AHCI, on NVMe, on virtio and on a SCSI host of a PCI
function, an eMMC, and a disk whose place in sysfs cannot be read. The kexec
lane's cell E21 boots a volume on NVMe beside a SATA disk that is found late:
`unfence` must refuse it, and a write through a node of its number must be
refused before and after.

The rule also keeps closed some disks that can be unplugged: FireWire, eSATA
and hot-plug SATA, a Thunderbolt enclosure, an old MMC card (its type is `MMC`,
as an eMMC's; the kernel marks no card's disk as removable, so the type is all
that tells them apart), SDIO combo cards and Memory Sticks.

A volume system that runs USBGuard blocks a new USB device before it becomes
a disk, so `media` does not show it: allow the device there first.

The two tests cannot tell a disk you plugged in during the session from a USB
disk or an SD card that was in the computer before. The entry's check of the
attached storage (`storage-attached`, above) sees only what the system before
the session showed as a disk with a medium. A USB disk or card it did not
show that way passes the check, the volume's kernel finds it with its medium,
and `media` lists it `fenced` like a stick: one that was ejected and left
plugged in, one that USBGuard blocked there, one handed to a virtual machine,
one whose driver that system did not have or had not loaded, and a card in a
built-in reader under the same conditions. `unfence` opens it if you ask. So
open only a disk you plugged in yourself during the session, and check its
name, its size and the mark of its serial number first: `media`, `unfence`
and the window's question show them.

A disk that stays closed is denied by the device program alone. It does not
get the read-only flag that nails-init sets on the disks present at the claim:
setting it takes an open of the disk, which the program denies to every process
of the session, `nails` included.

The fence changes in one step: a new device program, for the session's
policy plus the opened disks, takes the old one's place (`BPF_F_REPLACE`),
which stays on any failure. `unfence` acts only where the root cgroup holds
exactly one device program; no unit test reaches that rule, it needs a
kernel. The opened disks are kept in `/run` (RAM), each with its size at the
open.

The kernel looks at a reader for a changed medium, and reads a removable
disk's size, at an open, which the fence denies a closed disk. So `unfence`
opens the disk once itself right after the fence changed, and reads the disks
again. Where that open shows another medium than the one named, the disk is
closed again and the answer is `media-changed`; where it shows none, the
answer is `media-empty`, since an empty reader left open would take the next
card with no question. The size recorded is the one read then, which may
differ from the size `media` listed: for a card put into a closed reader,
`media` shows the size the kernel last read, which may be 0.

nails-init's posture writes, for every family, a udev rule into
`/run/udev/rules.d` that asks systemd for an instance of
`nails-refence@.service` per disk or partition, but not for a loop, RAM,
zram, device-mapper, md, optical, nbd or ZFS device, and that unit into
`/run`. The instance starts with no process. It runs `nails refence` as a
systemd service, outside udevd's seccomp filter, on three occasions: at every
`change` event of its device, which systemd passes on as a reload of the unit;
at its stop, when the device goes away; and after any stop (`ExecStopPost`),
since a stop that comes during a reload skips the stop's own command. Such a
stop ends the reload's `refence` by a signal; the reload's command is marked
(`ExecReload=-`) so that this does not count as the unit's failure, which
would power off at an unplug.
`refence` keeps open only the opened disks still there with the same identity
and the same size that are still a removable medium, with their partitions
present then, and powers off when it cannot change the program. The unit
itself powers off (`FailureAction=poweroff-force`) when a `refence` at the
stop fails. A `refence` at a `change` that fails powers off by itself only:
systemd does not count a failed reload as the unit's failure. So one that
cannot start at all changes nothing, and one that hangs is never ended: the
unit is `Type=oneshot` with no start timeout, so a hung `refence` runs until
the device's stop. Until then, a card changed in an opened reader stays open.

A card changed in an opened reader is closed as an unplugged disk is. The
kernel gives the reader a new sequence number when it sees the change and
sends a `change` event, and `refence` drops the old identity; a reader whose
size changed under the same sequence number is dropped too. The new card
shows as `fenced` and opens only by its own identity. What remains:

- The kernel sees a change when it asks the reader, every two seconds where
  udev's rules turn the polling on (systemd's own do), or at the next open.
  Until `refence` has run after that, the new card is open.
- What the session holds open on the reader at the change (a mounted file
  system, an open node) stays open and reaches the new card. Unmount before
  taking a card out.
- A card of the same size in a reader that reports no change to the kernel
  cannot be told from the one before it.

A partition that appears after its disk's `unfence` opens at the disk's next
`refence`. `unfence` refuses while the rule or the unit is missing in
`/run`, or the unit lacks a line this version relies on (a `refence` at the
reload, marked as above, at the stop and after it, both bound to the device,
and the power-off), as one an older nails-init wrote does (`media-revoke`). A
rule of the same name in the volume system's
`/etc/udev/rules.d` outranks `/run` and is not checked. Between the kernel's
removal of an opened disk and that run, a disk that takes the freed number is
open: the tripwire does not yet compare the identity behind each open number.
The kexec lane's cells E19, E20 and E22 plug a USB disk into a session: a
second disk on a freed number is refused again, a `refence` that fails
powers off, and a medium changed in an opened reader is closed again; E22 then
unplugs the opened reader while change events of it keep coming, and the
session must stay up. E19 also
plugs in a disk on an internal bus, which `unfence` must refuse. These cells
run on NixOS only.

## Its tests

- The unit tests of the four crates: `cargo test -p nails-kexec -p nails-enter
  -p nails-fence -p nails-init`.
- `nails-core/tests/core_crate_rules.rs`: the rules of the core crates (their
  dependencies, their `unsafe` code, their code-line budgets, the shapes their
  code may not use, the one NVMe command they send), the pinned refusal
  identifiers of `nails-kexec` and `nails-enter`, and a check of their texts
  against a list of denied words (among them `nails`, `hidden` and `decoy`).
  That text check covers the string literals of `nails-enter` and
  `nails-kexec`, read across lines. The kept checks' texts come from
  `nails-core`; `activate` prints them with those words replaced by plain ones,
  and a text that still holds one shows only the check's name. A test of
  `nails-kexec` holds the replacements to every text of the kept checks'
  sources. `nails-core/tests/crate_graph.rs`: the
  crates' place in the dependency graph.
- `nails-fence/tests/kernel_facts.rs`: kernel facts that need root, run by
  CI's `fence-kernel` job.
- The kexec harness in [`nix/kexec-tests`](../nix/kexec-tests/README.md): the
  fence lane's cells, which boot the hidden kernel into `nails-init`, and the
  flow cells, which run `nails activate` on a decoy NixOS, each under a
  strict oracle on the host. `python3 -m ci.kexec run <cell>` runs one, and
  `.github/workflows/kexec.yml` runs the lane in CI. Every flow cell with an
  entry first runs `activate` straight from a service, where it must refuse up
  front, and with signals at its question, where the interrupt key must cancel
  and the quit key and the terminal's hangup and stop keys must do nothing; and
  its guard must leave within 15 s of the reboot call, at the shutdown's
  SIGTERM. The cell `kexec-flow-p1` ends boots in the decoy's own
  power-off: `activate` killed right after the final load, where the guard
  powers off, and logind's refusal after the load, where `activate` powers off
  within ten seconds with nothing printed first. In the same cell a reboot
  load limit (`kexec_load_limit_reboot` set to 2) must refuse the entry, and a
  kernel left loaded with no guard (made with kexec-tools) must refuse it and
  name `activate --cancel`, which then powers off within ten seconds. Two
  more of its boots crash the decoy kernel with SysRq-C while efi_pstore is
  registered: without the entry's mute the crash writes into the firmware's
  variable store, which shows the row is live, and after a declined entry's
  mute it must write nothing there. The cell `kexec-flow-n1` runs the entry
  with an NVMe drive beside the virtio hidden disk: after the decoy's shutdown
  notification to that drive, QEMU's trace must show no admin command and no
  controller disable. The cell `kexec-flow-x1` kills `activate` and the guard
  together right after the final load, through their control group, and
  restarts the decoy with `systemctl reboot`, which boots the kernel they
  left: once with the hardware clock moved 20 minutes forward, where
  `nails-init` must power off with nothing written, and once without, where
  the volume's system must start. The cell moves the clock instead of waiting,
  so the 15 minutes it tests are the ones that ship. Three stops of the fence
  lane give `nails-init` a reading an hour old, one an hour ahead and no
  driver of the clock, and each must power off with nothing written.
- The distribution cell `kexec-clone-d13` (`ci/kexec_distro.py`, in the same
  lane): a Debian 13 cloud image as the decoy on the runner under QEMU, cloned
  with `init --clone` onto a LUKS2 second disk and entered with `activate`. A
  probe unit in the copy only checks that the system is `running` with no failed
  unit, its root on device-mapper, the decoy's password failing and the new one
  working, `/opt` empty, the hook executable at its path and the kernel locked
  down at `integrity`, then powers off.
  The decoy gets an IOMMU first (QEMU's `intel-iommu` and `intel_iommu=on`), as
  `activate` asks. Two windows are judged on the decoy: while `init --clone` runs,
  no file of its root file system may change its modification or change time
  (a list of every entry before and after), but a named few that the cell's own
  ssh logins and the clock service write; and from the kexec (the decoy's last
  kernel line, or the hidden kernel's first) to the power-off, a QEMU dirty
  bitmap on the decoy drive must stay empty. It also checks that the decoy's
  clock mode and time zone reach the copy. It is not the fence lane's strict
  oracle, which starts at the first instruction.
- The Ubuntu cells in the same file: `kexec-clone-u2404` and
  `kexec-clone-u2604` as the Debian one, plus a clone refused while snapd runs,
  AppArmor on, the network netplan configures up and the decoy's SSH host key
  kept in the copy; `kexec-clone-u2604-sb` with Secure Boot on (OVMF with
  Microsoft's keys), where the decoy runs in lockdown and the copy runs on the
  decoy's own kernel; `kexec-clone-u2404-upgrade`, where the decoy restarts
  into a newer kernel after the clone and `activate` refuses (`kernel-modules`);
  and `kexec-clone-u2604-load-kexec`, where `LOAD_KEXEC=true` in
  `/etc/default/kexec` is refused (`load-kexec`). kexec-tools on Debian 13 and
  Ubuntu 24.04 and 26.04 has no LOAD_KEXEC any more (its postinst deletes the
  line) and ships no unit, so it loads nothing at shutdown; the refusal stays
  for older packages.
- `kexec-clone-arch` does the same with Arch's cloud image, ending the session
  with `systemctl reboot -f`; `kexec-clone-arch-kexec` and `kexec-clone-arch-halt`
  end it with `kexec -f` and `halt -f`. Each must end in a power-off, and a
  kernel booting again after the probe fails the cell as a restart.
- `kexec-clone-f44` and
  `kexec-clone-f45` do the same as the Debian one with Fedora's cloud images, SELinux enforcing:
  they also need no denial in the copy's boot (the decoy's boot has none) and
  `/run/keys`, `/etc/localtime` and `/etc/adjtime` (which the clock step
  writes anew at each entry) labelled as the copy's policy says, with one
  named limit:
  systemd-oomd and systemd-ssh-issue may not send to the journal's socket
  (`sendto` to `syslogd_t` on `/run/systemd/journal/socket`), so their log
  lines are lost where those domains enforce (Fedora 45's oomd; on Fedora 44
  both are permissive and log). These two are the ones the cloud images run:
  23 to 25 domains of Fedora's policy, by version, are in the same position
  (among them systemd-hwdb, systemd-notify, tuned-ppd, iio-sensor-proxy and
  GNOME Remote Desktop), so a desktop copy will likely log more denials of
  this kind. Fedora's policy lets them send only to a socket labelled
  `init_t` or `kernel_t`, the label the socket has when an initrd's systemd
  makes it before the policy is loaded. The entry starts the copy's systemd
  without an initrd, so systemd makes the socket after the load, with
  journald's label. Each cell accepts exactly its own: both on Fedora 44,
  systemd-oomd's alone on Fedora 45; any other, or the same one from another
  service, fails it, and so does a journal that cannot be read. The probe looks once,
  when the system is up: denials at shutdown, where the power-off hook
  runs, are not looked at. As on Arch, each ends the session with
  `systemctl reboot -f`, and `kexec-clone-f44-kexec`, `kexec-clone-f44-halt`,
  `kexec-clone-f45-kexec` and `kexec-clone-f45-halt` end it with `kexec -f`
  and `halt -f`: each must end in a power-off.
- In every clone cell that enters, a person's account runs `sudo /nails status`
  in the session, with the password given to `init --clone`. The Debian cells,
  `kexec-clone-u2404`, `kexec-clone-u2604`, `kexec-clone-arch-deactivate` and
  `kexec-clone-f44-deactivate` end the session by `sudo /nails deactivate` from
  that account, and `kexec-clone-u2604-sb` by `sudo /nails emergency`. The two
  cells of the quick endings end it by those.
- `kexec-clone-d13-posture` is the Debian cell with power-profiles-daemon and
  UPower on the decoy. In the session it checks the posture: the vendor and
  firmware-setting daemons are masked, the restorers' state directories are on
  tmpfs, and the wake alarm the entry found is kept. It sets a wake alarm, and
  the power-off hook must write to the kernel log, which reaches the
  session's screen, that it cleared it.
- `kexec-clone-d13-chord` and `kexec-clone-f44-plasma-lid` are the quick
  endings on clones: every clone cell asks that `nails-endings.service` runs,
  and these two end the session with it. The Debian cell sends
  Ctrl+Alt+Backspace twice over QMP to the guest's PS/2 keyboard at a text
  console; the Plasma cell boots the project's Fedora 44 KDE test image with its
  desktop logged in, waits up to two minutes for PowerDevil to hold logind's
  `handle-lid-switch` lock, takes the same lock as root where it does not (in
  the session PowerDevil was not seen to start), and only then closes a uinput
  lid switch. Each sets a wake alarm first, and must
  power off within 20 seconds without systemd-shutdown, with the program's line
  that it cleared the alarm on the session's screen.
- `nails-kexec/tests/boot_mounts.rs`: how `activate` reads the decoy's `/boot`
  under lockdown on real mounts (kernel lane), and an idle autofs that must not
  fire (real root, CI's `privileged-mounts` job).
- Two endings stay with the unit tests of `nails-kexec`, since the harness
  cannot place them without a hook in the binary or a race: a signal during the
  close or between the load and the reboot call (the close takes under a tenth
  of a second, that stretch tens of milliseconds; the tests of `finish` pin all
  three of its cancel checks), and the guard killed before `activate`'s last
  look at it (one killed after that look lets the entry go through; the tests
  run the real start and look against a stand-in guard, killed and stopped).
