# How the entry works

This page describes in detail what `nails init`, `nails check`, `nails activate`
and a hidden session do, and which tests cover it. It is for readers who want
to check the design. To use NAILS, start with the
[operator guide](operator-guide.md) and [kexec-install.md](kexec-install.md).
The [threat model](threat-model.md) says what NAILS claims and which findings
are still open. [kexec-refusals.md](kexec-refusals.md) explains each refusal.

`nails` enters a session by kexec. It loads the session's kernel from the
running decoy and restarts into it without going through the firmware. The
code is in the crates `nails-kexec`, `nails-enter`, `nails-fence` and
`nails-init` ([architecture](architecture.md)). On this page `init` and
`activate` stand for `sudo <mount>/nails init` and `sudo <mount>/nails activate`.
`<mount>` is where the volume is mounted.

## Setting up a volume

`nails init <flake directory>#<configuration>` installs the system of a
NixOS configuration onto the volume. Run it once before the first `activate`:

1. On the other computer that made the volume, unpack `nails` and `nails-init` onto it
   [as root with `tar`](kexec-install.md#the-programs). The window runs `nails` only when
   root owns it and every directory above it, and nobody else can write them. Write the
   [configuration](kexec-install.md#the-volumes-system) onto it there too.
2. On the decoy, unlock the volume with `cryptsetup open --disable-keyring`. By default
   a LUKS2 key is kept in the kernel keyring, and `init` refuses that.
3. Mount it.
4. Run `<mount>/nails check` as root and follow its `fix:` lines. Without a system on the
   volume it still looks at the decoy, the computer and the volume's disk. Then it stops
   with `kernel-none`.
5. Run `<mount>/nails init <mount>/nixos#<name>` as root. The configuration must
   be a flake's `nixosConfigurations.<name>`, kept on the volume.

A LUKS volume keeps its header at the start of its partition. `activate` refuses
such a volume unless its `etc/nails/kexec.conf` has the line
`accept-visible-header` (see below).

The volume must be dm-crypt over a partition or a whole disk, as for
`activate`.

A volume opened later with its key in the kernel keyring (as a desktop's disk
tool opens it) needs no new `open`. `activate` runs `cryptsetup refresh
--disable-keyring` for each such layer on your terminal, which asks for the
passphrase. Then it reads the volume's devices again. With no terminal on its
standard input (a pipe, as `printf yes |` gives), the refresh reads no
passphrase and `activate` refuses (`crypt-keyring`).

The refresh puts the key in the table. The key also stays in the kernel keyring,
which is RAM only and is gone at the kexec. `activate` checks only that no table
refers to the keyring any more. The refresh makes the kernel send a udev change
event for each mapping, which the decoy's udev rules see like any other.

The refresh changes the live mapping before every check has passed. It keeps the
same key and drops the discard and performance flags, and a later refusal does
not undo it. A refresh that fails, as for a LUKS2 header kept apart from its
data, refuses with the command to run yourself. A layer in LRW mode (an old
TrueCrypt volume) refuses (`crypt-cipher`).

`init` adds a module that turns these off:

- GRUB, systemd-boot and the extlinux boot loader
- the initrd
- the etc overlay
- nixos-init

The module also replaces the configuration's file systems and swap with the
volume's root at the highest priority. After the evaluation `init` refuses unless
all of these hold:

- Every boot loader, the initrd, the etc overlay and nixos-init are off.
- The file systems are the volume's root alone.
- There is no swap and no specialisation.
- The boot loader program is NixOS's default.
- The power-off hook and the user timers' mask are in place.

Two more things serve a volume on a USB disk. The first is a udev rule that
nails-init writes in every session, a clone's too. It sets `manage_shutdown` on
every USB disk (usb-storage, its `ums-*` drivers and uas). At the power-off the
kernel then sends the disk a stop, and the disk does not count an unsafe
shutdown. The attribute exists from Linux 6.6 (and in late 6.1 stable kernels).
An older hidden kernel sends no stop. The stop waits for the disk, which can add
seconds to every power-off, the emergency ones too.

The second concerns USBGuard. When the configuration enables it, it blocks at its
start every device its rules do not allow. With no rules (as upstream ships it)
that includes the volume's disk, which would end the session. So before the
daemon starts, the module writes one rule for each USB device the root lies on.
That is the disk and any hub between it and the controller. A rule names the
vendor and product id, the port, and the serial when the device has one of plain
letters and digits. The rules go into `/var/lib/usbguard/nails-volume.conf`.

Every other device is judged by your rules as before, whether present at the
start or plugged in later. That includes the keyboard. A USB keyboard without a
rule types nothing in the session and Ctrl+Alt+Backspace does not work on it.
The daemon reads the volume's rules first and then your rule file. Where your
NixOS has the `services.usbguard.ruleFolder` option, it also reads the files of
your rule folder. Your files keep their usual order. A rule you add in the
session with `usbguard append-rule` or `allow-device -p` still lands in your
last rule file.

The module starts the daemon with NixOS's daemon settings and these two rule
sources in place of NixOS's. The repository's checks compare the rest with
NixOS's own, so a setting a newer NixOS adds is caught there. A
`presentControllerPolicy` other than `keep` still blocks the controller and the
disk with it.

The check does not read everything else in the configuration that names a
disk. These pass the check and are built into the volume's system as they are:

- mount units and automounts (`systemd.mounts`, `systemd.automounts`)
- `/etc/crypttab` entries
- smartd
- zram with a writeback device

In the session only the device fence and the kernel's `luks=no` stand between
them and the decoy's disks. Network mounts in mount units are not stopped at
all, so remove them from the configuration. `boot.initrd.luks.devices` has no
effect, since the system has no initrd.

The configuration's `nix.settings` and `nix.buildMachines` do not affect `init`.
They do become the volume system's `/etc/nix/nix.conf` and build machines, so in
the session its Nix uses the decoy's hooks and build machines. A flake's
`nixConfig` is ignored.

`init` then builds the system into the volume's own Nix store and sets the system
profile there. It installs both programs at `/usr/local/sbin`, with `/nails` as a
link to `/usr/local/sbin/nails`.

`init` itself writes the wrapper flake, Nix's directories, both programs and the
links. It resolves every one of these files and directories below the volume's
top without following a link or leaving the mount. A link on the way, such as a
planted `usr -> /`, refuses (`init-write` or `init-install`) instead of writing
to the decoy. `nails-init` beside the program must be a regular file and not a
link.

`/etc/static` is replaced only when it is a link to a system's `etc` in the
store. `/etc/systemd/system-shutdown` is replaced only when it is the link to
`/etc/static/systemd/system-shutdown`. A file, a directory or any other link in
either place refuses and stays.

Nix's own writes are not resolved that way. Its store, its database and profiles
under `nix/var/nix`, its logs and its caches follow a link planted inside them,
and Nix then writes where that link points. Run `init` only on a volume you
prepared yourself.

`init` stops Nix with itself. While Nix runs, SIGINT, SIGTERM or SIGHUP to `init`
alone (the interrupt key, systemd or `kill`) makes it end Nix and refuse with
`cancelled`. It sends SIGTERM to Nix's process group. It sends SIGKILL ten
seconds later if Nix still runs, and once more when Nix has ended. Nothing is
installed then. At any other time the three signals end `init` at once. If
`init` is killed, the kernel sends Nix SIGTERM. At a password prompt each of the
three signals sets the terminal back, so it shows what you type again, and ends
`init`.

Nix runs in a background process group. A password prompt of a flake input (ssh,
git) therefore does not reach the terminal, so give such inputs without a prompt.

On GNOME (any system with dconf on) and on Plasma 6 the volume's system shows a
marker. It is a striped image in one dark colour on the desktop and the lock
screen, with the accent colour to match. GNOME's login screen shows a small tile
of it. Pick the colour with `desktop.colour` (`teal`, the default, `green`,
`blue`, `purple`, `red` or `slate`). Set it only in a configuration kept on the
volume, or leave the default. A configuration on the decoy should hold nothing
that only the volume's system understands.

The image lives only in the volume's store. The settings are locked, so a
wallpaper change cannot remove it. GNOME uses dconf locks. Plasma uses KDE's
Kiosk locks, and there the desktop's widgets stay locked too. If you do not see
your colour, you are not in the volume's system. Other desktops get no marker
yet.

### Each day: the line that opens the volume

You can mount the volume where the desktop does not see it. It then sits in a
mount namespace of its own below `/run`, and `activate` is started in that
namespace. It is one line, typed with shell history off on the prepared and
restarted decoy:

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
mapping is not hidden this way, because device-mapper has no namespaces.
`/dev/mapper/data` is visible to the whole system, udisks included. `/run` is
RAM, so the mount point leaves nothing on a disk.

After a refusal or Ctrl+C the end of the line closes the volume again, and you can
run the whole line once more. Ctrl+\ does nothing here, because at the password
prompt it could leave a core dump of `cryptsetup`.

Sometimes the line cannot close the volume, for example because the desktop has
mounted it too. Then it prints `STILL OPEN`, where the desktop mounted it and the
two commands that close it. Until you have run them the volume is open to the
decoy, and the line stops with "Device data already exists".

Some fixes need the volume open, such as a line in `etc/nails/kexec.conf`
([the settings](kexec-install.md#the-settings-file)). Type the daily line once
with this in place of `/run/data/nails activate`:

```text
mkdir -p /run/data/etc/nails && tee -a /run/data/etc/nails/kexec.conf
```

`tee` waits for your input. Type the setting, press Enter, then Ctrl+D. The line
closes the volume again, and you can run it with `activate`. Another fix
that is one command goes in the same place, with `/run/data` as the mount point.

The programs of this line run outside NAILS. `sudo`, `unshare`, `sh`, `mkdir`,
`cryptsetup` and `mount` run before it. `mountpoint` runs after `activate` has
handed over. On a root file system that records access times they get a new
one, which dates the entry. Mount the decoy's root `noatime`.

Turn the desktop's automount of encrypted and removable disks off long before
the first unlock. If the desktop mounts the mapping all the same, it does so in
the system's first mount namespace. `activate` looks there too and refuses
(`mount-elsewhere`).

Such a mount can also leave traces on the decoy's disk. Debian 12 and 13, and
Ubuntu before 26.04, build udisks so that it mounts at
`/media/<user>/<label or UUID>`, on the disk. While the volume is mounted there,
`/var/lib/udisks2/mounted-fs-persistent` names that mount point. An unmount
through udisks removes the entry and the mount point. `/media/<user>` and the
file stay, and the disk may still hold the old contents. Ubuntu 26.04 mounts
below `/run/media` and keeps this record in `/run`, both in RAM. Either way, see
[udisks2 state](decoy-requirements.md#udisks2-state).

To check without entering, put `check` in place of `activate`.

For a VeraCrypt volume give `cryptsetup open` its type, its hash and its
cipher, such as `--type tcrypt --tcrypt-hidden --hash sha512 --cipher aes`.
Without the last two it tries every hash and every cipher on the header, which
takes long. Use a neutral mapping name and mount point.

A test runs the line's script with stand-ins for its tools in `sh`, `bash` and,
where it is installed, `dash`. A VM test opens a real volume with it on Ubuntu
26.04. The passphrase is piped in there and not typed.

### The program's place on the volume

The program has one name and one place. You copy `nails` and `nails-init` to
the volume's top. `init` and `init --clone` move them to
`/usr/local/sbin/nails` and `/usr/local/sbin/nails-init` of the volume's
system and leave `<mount>/nails` as a link to the first. So `<mount>/nails` on
the decoy and `/nails` in the session are the same program, before and after
`init`. The two copies at the top are gone afterwards.

For a copy the link is the last thing `init --clone` makes, once the copy is
labelled and has passed every check. A link of its own that was there before is
taken away before the copy starts. `activate` and `check` refuse a volume without
that link (`init-unfinished`), so a clone that was stopped on the way is never
entered.

`init` refuses (`init-link-taken`) before it writes or builds anything when
`/nails` on the volume is anything but that link or the running program itself.
That can be another program, a directory, a FIFO or a link to somewhere else. It
never replaces one of those. For the engine of a release before 0.4.0, which had
the same path, see the [migration guide](migration.md).

A volume that an earlier preview set up holds the program as `nails-kexec`.
`activate` refuses it (`kernel-hook`), since the session's units run `nails`.
It also refuses a volume whose `/usr/local/sbin/nails` is another build than the
program you run.
On NixOS `init` replaces the old link and the old file. For a copied system,
[kexec-install.md](kexec-install.md#after-an-update) has the commands.

### How `init` runs Nix

Nix runs with the volume as its working directory. Its store, evaluation store,
state directory, caches and temporary files are on the volume too. Reading the
configuration changes no access time.

Nix reads its settings from a directory on the volume (`etc/nails/init-state/conf`).
Every `init` writes a `nix.conf` of its own there over whatever is there. So the
decoy's `nix.conf` does not apply. Its substituters, trusted keys, build machines
and hooks are not used. Nix's own defaults are used (the official binary cache).

The builds run as user ids from Nix's own range (`auto-allocate-uids`), locked on
the volume. They never share a build user with a build of the decoy's Nix daemon
running at the same time. A decoy whose daemon also allocates ids from that range
should build nothing while `init` runs.

Before it builds, `init` asks for a login password of the hidden system's own
for each account that logs in. Those are root, every normal user and every user
the configuration gives a password in any way. Each is asked twice, without echo.
A password that opens any account of the decoy's `/etc/shadow` is refused, and
so is every password while the decoy has a hash this program cannot compare
with (it checks yescrypt and SHA-512 or SHA-256 crypt).

Only the yescrypt hash is written, once the system is built, to
`/etc/nails/passwords/<account>` on the volume, readable by root alone. The
configuration's own password settings (`hashedPassword`, `password`,
`initialPassword`, `initialHashedPassword`, `hashedPasswordFile`) are replaced for
these accounts, so a decoy password written into the configuration does not carry
over.

The clear text stays in this program's locked memory and is wiped once hashed.
It is never written or logged by `init`. Type the passwords at the prompts. If you pipe
them in (`printf … | init`), they land in the shell's history and, through `sudo`,
in the decoy's journal.

What the password does not cover:
- With `users.mutableUsers` on (NixOS's default), NixOS sets the password from
  the file only when it creates the account. On a volume that has booted once, a
  later `init` writes a new hash that changes nothing.
- Only the decoy's `/etc/shadow` is compared. systemd-homed accounts, the old
  passwords in `/etc/security/opasswd` and the decoy disk's passphrase are not.
- The decoy's other ways in carry over unchanged when the configuration has
  them. These are SSH authorized keys and an automatic login.
- The configuration's source is copied into the volume's store, as every
  flake's is, readable by every user of the hidden system. A hash or a clear
  `initialPassword` written in it stays readable there, though no account uses
  it.

What `init` cannot keep off the decoy:

- When you start it through `sudo`, the command line goes into the decoy's
  journal and into the shell's history. It holds the mount path and the
  configuration's name.
- A flake input fetched over `git+ssh` runs ssh, which uses root's home from the
  password database whatever `HOME` says. It may add to `/root/.ssh/known_hosts`.
- When Nix crashes, systemd-coredump writes "Process N (nix) of user 0 terminated
  abnormally" into the decoy's journal. `init` turns core files off for itself and
  Nix, but a crash handler that ignores that limit still stores the core on the
  decoy's disk.

Each run adds a profile generation, and Nix's caches and the wrapper flake stay in
the volume.

Whoever can write the flake directory decides what runs as root in the
volume's system. They can also have `init` read any file root can read into the
volume's store (a `path:` input). Keep the flake where only root writes.

`init` runs in a terminal only, since it asks for the accounts' passwords. The window's
page "Install the Volume's System" names the command. A stopped `init` leaves a partly
filled store and maybe a new profile generation. Run it again to repair that, as every
step of `init` can run again. That holds after a power cut too. `init` has Nix write each
store path to the disk before its database lists the path.

Before they ask for or write anything, `init` and `init --clone` run the checks of
`check` that need no system on the volume. What `activate` would refuse the decoy or the
computer for refuses here too (`init-not-ready`,
[what counts](kexec-refusals.md#how-a-refusal-reads)).

Before `init` writes anything and before `init --clone` copies, both warn of
what `activate` will refuse until the volume's settings file
(`etc/nails/kexec.conf`) accepts it. That is every NVMe drive that keeps the
persistent event log, a management controller and a visible header. The warning
has the lines to add. A drive that cannot be asked stops both.

`init` turns off every job of the configuration's options that would run on
its own in the session and names each with its reason. That covers every timer of
`systemd.timers` and `systemd.user.timers`, and cron, fcron and at. Inherited
backup and sync jobs would copy hidden files to other machines. No timer is
kept. A configuration that turns one back on at a higher priority is refused,
and so is a timer written directly as a unit (`systemd.units` or
`systemd.user.units`).

Two kinds of job are not read: timers a package ships with its own links
(`systemd.packages`) and the jobs of declarative containers. Remove those from the
configuration. `nails-init` also masks `timers.target` and the cron daemons at
every entry. That stops the timers `timers.target` wants but not one that another
unit wants.

Where the configuration runs UPower, the system powers off at a critical
battery instead of hibernating or sleeping. It does so at 5 %. The low and
critical levels are at 20 % and 10 %, since UPower takes them only in descending
order. These settings are in `/etc/UPower/UPower.conf`. UPower reads drop-ins in
`/etc/UPower/UPower.conf.d/` after that file, and `init` does not read them. A drop-in from `environment.etc` that sets another
action wins.

The kexec lane's init cell (`kexec-init-n1`) runs `init` as root in a test decoy
and boots what it installed.

## Cloning a Debian, Ubuntu, Fedora or Arch system

`nails init --clone [--with /opt] [--with /usr/local] [--with /var/lib/sss]`
copies the running system onto the volume as its hidden system. It is for systems
that are not NixOS. Prepare the volume as above, with an empty ext4 file system, run `check`
and then `<mount>/nails init --clone` as root.

Where the copy has GNOME or KDE Plasma, the clone marks it the way the NixOS volume
system is marked. The desktop and the lock screen get a striped dark teal image.
The GDM login logo is a small tile of it and the accent colour is teal. All of it
is locked. The clone writes these files only inside the copy, never on the decoy.

Arch's systemd (262) runs a forced shutdown (`systemctl reboot -f`, `kexec -f`,
`halt -f`) without a verb. The power-off hook powers the machine off for that
too.

`init --clone` refuses without changing anything in any of these cases:

- The system is image-based (`/run/ostree-booted` or `/sysroot/ostree`). That is
  Silverblue, Kinoite, CoreOS and bootc images. Their `/home`, `/root`, `/opt` and
  `/srv` are links and would be copied in part.
- The volume is not dm-crypt or not empty.
- A package manager is at work. That means a lock of dpkg or rpm (at `/var/lib/rpm`
  or `/usr/lib/sysimage/rpm`) is held or pacman's `db.lck` exists. The kernel is
  asked for the locks, so it works on btrfs too. A lock behind a link, as Fedora's
  `/var/lib/rpm` is, is opened through a `noatime` copy of the mounts, so the link's
  access time stays.
- snapd runs. It holds its state for as long as it runs, so stop it with
  `systemctl stop snapd.socket snapd.service` for the copy.
- An offline update is pending (`/system-update` or `/etc/system-update`, a
  dangling link included).
- Any directory the copy would read is an idle automount point. Mount it first.
- The system has no systemd at `/usr/lib/systemd/systemd`, or no image and module
  index of its running kernel.
- The system has no normal account in `/etc/passwd`. A session where only root logs
  in is powered off after ten minutes. Accounts of systemd-homed, winbind or LDAP
  without sssd are not in that file and do not count here. With `--with /var/lib/sss`
  this is not asked, because an account of the domain may log in.
- No normal account has a login shell that will be in the copy. The links on the way to
  the shell are followed as they will be in the copy. When only some accounts lack their
  shell, a note names them. `--with /var/lib/sss` turns this refusal into the note too.

On a default Ubuntu 24.04 or 26.04 the clone and the entry refuse until the
system is prepared as [the decoy requirements](decoy-requirements.md) ask. Each
refusal names its fix:
- `init --clone` refuses while snapd runs (`clone-busy`).
- `activate` refuses rsyslog (`decoy-persistence`). Mask its socket with it:
  `systemctl mask --now syslog.socket rsyslog.service`.
- `activate` refuses an active apport (`crash-reporter`). Run
  `systemctl disable --now apport.service`.
- `activate` refuses an armed kdump-tools (`decoy-persistence`). Ubuntu's
  Server and Desktop installs arm it from 24.10. Its cloud images do not ship it.
- `activate` refuses unattended-upgrades while its daily run holds the lock
  (`unattended-upgrade-run`: wait for it), or with `InstallOnShutdown` on
  (`decoy-persistence`).
- `activate` refuses plocate while its updatedb units are not masked
  (`locate-database`). Run `apt purge plocate`, or mask its timer and service.

`init --clone` makes these checks too before it copies (`init-not-ready`). Only the daily run
of unattended-upgrades is a warning there.

`init` first walks every entry the copy will read. It opens directories without
changing their access time and enters no automount point and no other file system.
The system's own GNU tar (`/usr/bin/tar`) then reads exactly that list, without
recursion of its own. tar runs on both sides in a mount namespace whose mounts keep
no access time, with a clean environment. It carries extended attributes, ACLs,
file capabilities, sparse files and numeric owners, but no SELinux labels.

These are copied:

- `/usr` without `/usr/local`
- `/etc` without `fstab`, `crypttab`, `crypttab.initramfs`, `clonetab`, `veritytab` and
  `integritytab`
- `/boot` without `grub`, Fedora's `grub2` and `loader` (its boot entries) and `efi`
- the merged-usr links
- `/var/.updated`, systemd's stamp that `/var` matches `/usr`
- the state directories of `/var/lib` listed below

The state directories are those of:

- the package databases (`dpkg`, `apt`, `ucf`, `pacman`)
- NetworkManager, iwd and dhcpcd
- Bluetooth
- AccountsService
- the display managers (`gdm3`, `gdm`, `lightdm`, `sddm`)
- flatpak and snapd
- polkit
- colord
- SELinux, the modules an update of the policy is built from
- cloud-init, so it does not run again as on a new machine, with new SSH host keys
- systemd, without its random seed, coredumps and pstore

The copy's `/usr` keeps the system's modification time after the copy's own
writes, so the copy's first start runs no update units. `/opt`, `/usr/local` and
`/var/lib/sss` are copied only with `--with`, since agents of an employer's device
management often live there. Every other directory of `/`, `/var` and `/var/lib` is
created empty with its owner and mode. The homes of root and the normal accounts
are empty but for `/etc/skel`.

Every password hash of the copy's `shadow` and `gshadow` and of their backups
(`shadow-`, `gshadow-`) is removed and `security/opasswd` is emptied, so no password
of the system opens the copy. A new password that opens any account of the
decoy's `/etc/shadow` is refused, as `init` refuses it on NixOS.
`--with /var/lib/sss` leaves out what sssd keeps of a domain's passwords. That is
each domain's `db/cache_*.ldb` and what `secrets` and `mc` hold, both copied empty.
A domain account therefore logs in to the copy only where its domain answers.

One new password is set for root and every normal account. It is asked twice
without echo, and Ctrl+C cancels. It is set with
`chpasswd -c <method> --root` and the copy's `ENCRYPT_METHOD` from its
`login.defs`. Anything but yescrypt, SHA-512 or SHA-256 there ends in a refusal. This
is the copy's own setting, but not always what its `passwd` does. Ubuntu 24.04 and Debian
12 say `SHA512` there while their `passwd` hashes with yescrypt through PAM, so
their copies get SHA-512 hashes (on the encrypted volume).

chpasswd hashes the password itself and runs in the caller's own SELinux domain. No
PAM runs, so even with the kernel's audit on no record of a password change reaches
the system. The password is held in one fixed buffer of this program's locked
memory, which no core dump holds. It is wiped after use and when a signal stops the
run (not on a SIGKILL or a crash). Root gets the password even where the system's
root account is locked. An account whose home is not under `/home` gets it and no
home.

It is asked before the copy, up to three times, so a refused answer costs nothing.
It stays in that buffer during the copy. Some refusals come only after the copy and
leave a written volume, which the next run refuses as not empty. They are for:

- a package manager that ran during the copy
- a kernel of the copy without a lockdown module that starts (`kernel-lockdown-lsm`)
- a `setfiles` or `chpasswd` that fails on the copy

Before it asks for the password, `init --clone` refuses a volume without room or free
inodes for the copy (`init-space`). It also refuses a system whose copy it could not finish:

- a `login.defs` without a hash method it takes (`clone-password`)
- an SELinux configuration it cannot read for certain, or one that is on where
  `setfiles` is missing (`selinux`)

It looks at both again in the finished copy. It also says when the volume's
partition starts with a LUKS or BitLocker header and what that shows. On a terminal
it asks whether you accept it. Only `yes` adds `accept-visible-header` to the copy's
settings, and any other answer stops with nothing copied. Without a terminal it asks
nothing and accepts nothing.

`nails-init` goes to `/usr/local/sbin`. As the power-off hook it also goes to
`/usr/lib/systemd/system-shutdown`, the directory systemd-shutdown runs on these
systems (NixOS's runs `/etc/systemd/system-shutdown`). The directories `init` puts
them in (`/usr/local`, `/usr/local/sbin` and the hook's) are root's with mode 0755,
whatever the umask and whoever owned a `/usr/local` copied with `--with`. So are the
three files.

A directory above them that is not root's, or that its group or others may write,
refuses (`init-install`) before they are written. This includes the volume's top.
The owner of such a directory could replace what root runs at the next `activate`. A
link on that way refuses the same way unless it leads to a directory right beside it
(as `sbin -> bin`). Like `init`, the clone refuses (`init-link-taken`) before it
copies anything when `/nails` on the volume is anything but its link or the running
program itself.

At every entry `activate` carries the system's clock convention into the copy. That
is whether the hardware clock keeps local time (`/etc/adjtime`) and the time zone
(`/etc/localtime`), read without changing access times. `nails-init` writes both
into the hidden root before it starts. A dual-boot computer whose clock keeps local
time therefore keeps it across a session. Where the copy's `adjtime` is a link or
cannot be written, `nails-init` stops (25) before the switch.

A NixOS hidden system is not changed, since its configuration sets its own. Give its
configuration the decoy's `time.hardwareClockInLocalTime` and `time.timeZone`, or the
session keeps the hardware clock as its configuration says.

A copy whose `/etc/selinux/config` does not turn SELinux off is labelled next with
its own policy's file contexts by the system's `setfiles` (`setfiles -F -r <root>
<contexts> <root>`), so the files made on the volume carry labels too, and a
configuration it cannot read for certain refuses. Last, `init` makes the check
`activate` makes: a kernel with its module index, systemd, and the hook. No initrd is
made, because `nails-init` is the RAM disk. So mkinitcpio or dracut need not be there.

The kernel image is found by the release its header names. That is the image in the
module tree (`/usr/lib/modules/<release>/vmlinuz`, which Arch's packages hold), or
else `/boot/vmlinuz-<release>`. A name such as Arch's `/boot/vmlinuz-linux` is
never read.

A clone boots locked down. Its command line holds `lockdown=integrity`, which a
Nix profile's does not, and `nails-init` refuses a command line that does not
fit the init it starts. Arch leaves its kernel unlocked even under Secure Boot.
The word keeps root in the session from writing kernel memory or loading an
unsigned module.

A kernel without the lockdown module would ignore the word. So `nails-init` mounts
securityfs in the session before it loads a module or looks at a disk. It stops
unless both of these hold:

- `/sys/kernel/security/lsm` lists `lockdown`. (A built-in module that was never
  started still shows a mode, up to Linux 6.18.)
- `/sys/kernel/security/lockdown` reads `integrity` or `confidentiality`.

There is an earlier check while the volume is still open. `activate`, and
`init --clone` at its end, refuse (`kernel-lockdown-lsm`) a clone's kernel whose own
configuration in the volume does not build the module in
(`CONFIG_SECURITY_LOCKDOWN_LSM=y`) and start it
(`CONFIG_SECURITY_LOCKDOWN_LSM_EARLY=y`, or `lockdown` in `CONFIG_LSM`). The
configuration is the first of these files:

- `/usr/lib/modules/<release>/config`
- `/boot/config-<release>`
- `/usr/lib/modules/<release>/build/.config`

A volume without a configuration passes that check, and the session's own check
decides. Arch's kernel packages ship none (only its headers do).
Before the copy, `init --clone` makes this check for the newest kernel installed here,
which the copy starts.

`init --clone` also makes this check after the copy. When it refuses then, the copy is
complete but cannot be entered. Fix the kernel, empty the volume and clone again. It
checks the copy's own newest kernel. On a decoy in lockdown `activate` boots the
running kernel instead. There a newer installed kernel without the module makes
`init --clone` refuse although `activate` would enter.

Debian, Ubuntu, Fedora and Arch sign their kernels' own modules with a key built
into the kernel, so those load. Two of these kernels hold more certificates of their
distribution. Ubuntu's has Canonical's for separate modules and for live patches. Fedora's
has the one for its file signatures (IMA). A module signed with one of them loads too.

A module with no such signature does not load in a clone. That goes for one built on the
machine (DKMS) and for Arch's `nvidia-open`. Enrolling your own key with `mokutil` does
not help. The session starts with `efi=noruntime`, and then the kernel takes no keys from
the firmware. This was read in the source and the build files of these kernels.

NVIDIA's driver loads in no session, whoever signed it, because the command line keeps it
out. A hybrid laptop's discrete NVIDIA graphics stays off (`activate` already refuses a
machine whose only display needs NVIDIA).

When you start the clone through `sudo`, it cannot keep the command line out of the
journal and the shell's history.

A file that changes while tar reads it is copied as tar found it. A file removed
between `init`'s walk and tar's read fails the copy after it has begun. Programs that
write through a temporary name do that, as snapd or NetworkManager do. Make a new file
system on the volume then and run `init --clone` again, best with such programs
stopped.

### Checking before you try

`nails check` makes every check `activate` makes before the close and enters
nothing. Run it as root from the volume like `activate`. It prints one line per check
with a result (`ready`, `warning`, `refused` or `skipped`), the check's identifier
(the one `activate` would refuse with) and its text. Under each refusal there is a
`fix:` line with what to do. It exits 0 only when every check passed. A check it could
not make because an earlier one refused counts against it.

It changes nothing `activate` would change:

- It reads the crash stores and judges them as the mute would leave them. It opens
  what the mute would set and writes nothing.
- It names a running abrt without stopping it.
- It names a crypt layer whose key is in the kernel keyring without refreshing it.
  The stack, disk and kernel checks are then not made.

It does make the trial load and its unload as `activate` does, with a RAM disk that
holds no key. It does so only when no check before it refused. It reads Ctrl-C between
the steps, so the load never stays without its unload.

It reads the entry journal on the volume and does not write the attempt's line. A
volume mounted read-only or full is refused instead. A pass is no promise. `activate`
checks again, and what changes in between (a stick plugged in, a shutdown blocker)
still refuses there.

## The network identity

The local network recognises a computer by these:

- its host name
- its MAC address
- its DHCP client id and DUID
- its IPv6 addresses

A router's log should show one computer. So every `activate` puts these on the volume as
the decoy has them at that moment:

- the host name and the machine-id. systemd-networkd and NetworkManager make the DUID and
  the stable IPv6 addresses from them.
- the state and profiles of NetworkManager, dhcpcd, dhclient and iwd. NetworkManager's
  `secret_key` and the profiles' own settings are among them.
- the settings of systemd-networkd and systemd-resolved
- on a copied system also the settings of NetworkManager, wpa_supplicant, Avahi, netplan
  and ifupdown
- NetworkManager's defaults for MAC addresses. A card it gives a random address gets a new
  random one in the session, as at the decoy's next start.
- a MAC address that something else set, exactly as it is now
- the kernel's IPv6 settings for new cards. These are IPv6 on or off and temporary
  addresses.

A card with a MAC address that something else set is known by its permanent address, which
the kernel tells. `check` and `activate` say so when such a card reports no permanent
address. They also say so when NetworkManager's settings do not tell whether it chose the
address.

A profile the decoy no longer has goes from the volume too. One you made in a session
stays, but a file of the same name takes the decoy's version. The decoy's Wi-Fi passwords
are therefore on the volume. Nothing is written to the decoy.

### The names of the network cards

DHCP requests can also hold a number for the card (the IAID). systemd-networkd makes it
from the card's place in the computer, so it is the same in both systems. NetworkManager
makes it from the card's name and sends it over IPv6. It is the same as long as both
systems give the card the same name. systemd-networkd's `stable-privacy` link-local address
depends on that name too.

The decoy's `net.ifnames`, `net.naming_scheme` and `biosdevname` words come into the
session, so a decoy with the old names (`eth0`) keeps them. Two distributions can still
name a card differently when their systemd versions differ or when only one of them has a
naming rule.

### What can still differ

- **Network programs.** Those of a NixOS system come from its configuration. If the decoy
  uses NetworkManager and the volume dhcpcd, the DHCP requests differ. `activate` names
  such a difference before its question. Use the decoy's programs in the configuration.
- **Versions.** Another version of the same program or another kernel can show too. dhcpcd
  sends its version and the kernel's in its vendor class.
- **Wi-Fi settings.** On a NixOS system that runs wpa_supplicant without NetworkManager
  they come from its configuration.
- **Bluetooth.** The adapter's address is the hardware's and the same in both. BlueZ makes
  the adapter's name from the host name. A name you gave the adapter yourself is not handed
  over. Neither are pairings made after a copy.
- **A MAC address you set by hand** on a bridge, a bond or a VLAN. It is handed over only
  where a network program's own settings hold it.
- **A Wi-Fi card without a connection.** NetworkManager manages it, but something other than
  its settings gave the card a MAC address. If the card has no connection at that moment,
  the address is not handed over and `activate` does not say so.
- **Names and addresses of cards.** The volume's system can have another
  `systemd/network/99-default.link` than the decoy. `check` and `activate` say so.
- **SSH.** A NixOS system has SSH host keys of its own if it runs an SSH server.
- **Servers.** Time servers, update servers and connectivity checks are the distribution's.
- **The restart.** The network still sees that the computer restarted, when, and what it
  does.

The VM tests compare the host name, the machine-id, the MAC address, the IPv6 addresses and
the DHCPv4 client id on a wired card. In one test another computer on the network records
the DHCPv4 requests themselves. No test covers these:

- DHCPv6
- the names mDNS and LLMNR announce
- Wi-Fi and Bluetooth
- dhcpcd, iwd and wpa_supplicant

For those this section says what the code does or what the programs' own documentation says.

To show a second computer on purpose, see `identity own` in the
[volume's settings](configuration.md).

## The Tor mode

The Tor mode is a network mode of the hidden session. It is off unless you switch it
on.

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

[The settings file](kexec-install.md#the-settings-file) has the command that adds a line
without an editor on the decoy. Then run `nails init` again, as in
[Setting up a volume](#setting-up-a-volume).
`activate` refuses when the line is there and the system it would boot was built
without the mode. The mode exists only for a NixOS system that `init`
builds, and with a cloned system `activate` refuses the line. To switch the mode off,
remove the line and run `init` again.

### What it does

The volume's system runs a local tor behind the packet filter of
[Tails](https://tails.net). The filter rules do not depend on tor.

- TCP from the desktop user, user id 1000, goes through tor. It is the only
  torified user. Its other traffic to the outside is rejected, UDP included.
- Root, system services and every other user get no outside network. Only tor
  itself connects out. A name lookup by root is also answered through tor.
- IPv6 is dropped, in and out. Only loopback traffic on one port passes.
- Private IPv4 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) stay
  reachable in clear for every user, except for DNS and NetBIOS names.
- It fails closed. The rules load before the network is set up, and the computer
  powers off when they do not load. While tor starts, or after it dies,
  connections are refused and nothing leaves.

The mode turns off the configuration's own firewall, nftables and
systemd-resolved. It points `resolv.conf` at the local machine.

The rules are Tails' `ferm.conf` (tag 7.19.1, GPL-3.0-or-later), vendored
unchanged. They are installed with a pinned adaptation. It deletes the rows of users
and interfaces this system does not have and spells tor's user as NixOS does.
[The notice](../nails-kexec/src/tails-ferm.NOTICE) lists the changes. Tails
reviewed these rules for its own system and not for what your configuration runs.

Never rebuild the system inside the session (`nixos-rebuild switch`). A
configuration that loads other rules replaces the filter at once, and the
session runs in clear until it ends. Change only the text of the configuration in
the session, where it is `/nixos/flake.nix`. Then end the session and run `init`
again on the decoy. Do not open the configuration with an editor on the decoy, whose
disk would keep its name ([the volume's system](kexec-install.md#the-volumes-system)).

The mode also refuses container engines, hypervisors, bridges and other
interfaces beside the network stack, and forwarding. Their traffic would
pass the filter.

Two more locks hold while the session runs, whatever the configuration
declares.

The first is in the kernel. The kernel drops every frame a bridge would pass from one
port to another, and every packet it would route. Frames that cross a bridge never
meet the filter rules, of any kind, so the mode does not rely on them for bridges. The
tables load before the network, next to the rules. A kernel without nftables for
bridges powers off there.

The second is for NetworkManager. Without the administrator's password no user but
root can do any of these:

- add, change, apply, connect or disconnect a connection profile
- ask for a Wi-Fi scan

This holds for members of the `networkmanager` group too. A user who could do these
things would be able to:

- bridge the wired card to a tap device of its own
- redirect frames with a traffic control rule
- share a connection
- put chosen bytes in the host name and client id sent to the DHCP server in clear

Changing the active profile (`nmcli device modify`) needs the same permission as
connecting. NetworkManager does not tell polkit which of the two it is, so both need
the password. Turning Wi-Fi and networking on and off needs no password, and
NetworkManager still connects on its own to every network that has a profile.

Joining a new Wi-Fi network, or switching networks by hand, needs the administrator's
password. Give it in the desktop's password dialog or use `sudo nmcli`. Or put the
network in the [configuration](kexec-install.md#the-volumes-system)
(`networking.networkmanager.ensureProfiles`).

`init` refuses a configuration that does any of these:

- It changes this rule or moves it.
- It puts a polkit rule file at or before it.
- It turns NetworkManager's use of polkit off.
- It adds files to `/etc/NetworkManager/conf.d`.

Each `/etc` entry is judged by where it lands.

### Known limit: name lookups

Ordinary name lookups do not work in the mode. NixOS sends every lookup of
the C library through its name service cache daemon. That daemon runs as its own
user, and Tails' rules give that user no DNS. Programs that resolve names
through tor's SOCKS port work, as Tor Browser does.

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
- No protection against root or a program that may open packet sockets. Either
  can get around the filter, as in Tails. The same holds for anyone who knows
  the administrator's password. It also holds for a polkit rule that a package
  installs under `share/polkit-1/rules.d` with a name that sorts before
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
disk of the kernel it loads. An offline update or an SELinux relabel may wait in the
volume's system (`/system-update`, `/etc/system-update` or `/.autorelabel`). Then the
question says so first. The update or relabel runs during that start, and the
computer then turns off ([the limit](#an-offline-update)). From there the
entry ends in one of three ways.

- **A refusal, up to the final load.** `activate` overwrites the RAM disk and
  stops. The running system keeps running, with the volume closed. (Should a
  kernel be loaded then that does not unload, it powers off instead.)
- **The restart into the loaded kernel.** `activate` asks logind for an ordinary
  power-off. It started two systemd units before the load, which are held in memory
  only. They turn the last step of that power-off into the restart
  ([how](#the-units-of-the-restart)).
- **A power-off, from the final load on.** While it loads, the running kernel
  copies the RAM disk into memory of its own. It frees that memory as it is, both
  when the load fails and when the kernel is unloaded. Nothing `activate` can do
  wipes it. So once the final load has begun there is no way back to the running
  system.

Each of these powers the computer off at once, after a sync of at most a second, with
no orderly shutdown and with nothing printed first:

- a failed load
- a signal
- a guard or a unit that is gone
- a power-off that logind denies

Only when that power-off fails does `activate` unload the kernel and say why, and that
the computer must be switched off by hand.

The loaded kernel's RAM disk also carries the hardware clock's reading from
when `activate` formed it. Its first program, `nails-init`, reads the same
clock the same way before it loads any other module, opens a disk or uses a
key. It powers the computer off at once, after a sync of at most a second, when the
clock:

- reads more than 15 minutes later than that
- reads more than a minute earlier
- does not read at all

Its one line on the screen names only [the stop's number](#the-stop-numbers). So a
restart into a kernel an entry left loaded, more than 15 minutes after `activate` formed
it, ends in that power-off and not in the volume's system. Both readings come from the
hardware clock (the RTC) and neither from the system clock. A hardware clock kept in
local time, as on a computer that also starts Windows, therefore counts as one kept in
UTC. The 15 minutes are fixed in `nails-init`, and nothing read when it runs changes
them.

The power-off has a price. Unsaved work in the running system is lost. Its file
systems replay their journals at its next start, which dates an abrupt stop. Nothing
records why the computer went off, because no trace may go to the running system's disk
and the volume is closed. That is why `activate` makes its checks before the question
or right after it.

A second process, the guard, watches the restart. It stops watching in these cases:

- The shutdown that boots the kernel does not come within 30 seconds of the guard's
  start, for example because `activate` was killed.
- A SIGTERM reaches it before that shutdown.
- The shutdown is cancelled after logind took it.

Then the guard powers the computer off if the kernel is loaded or if it cannot tell.
With no kernel loaded it ends. It unloads a kernel only when its power-off failed.

`activate --cancel` unloads a kernel that is still loaded and powers off too, because it
may be one an entry left behind. On a terminal it asks for a `yes` first. With no
kernel loaded it does nothing. When it cannot tell whether a kernel is loaded
(`/sys/kernel/kexec_loaded` does not read 0 or 1), it unloads nothing and does not
power off. It refuses and says to power off with `emergency` if an entry stopped
halfway.

When something that would stop the restart can be known before, `activate` refuses
before the keys are formed. Before its question it refuses any of these:

- a program that blocks a shutdown
- a masked or missing `poweroff.target` or `systemd-poweroff.service`
- a container or another process namespace
- a systemd unit that stops when the shell ends
- a hardware clock that does not read (`/dev/rtc0`, which another program may hold
  open)
- a kernel in the volume without a driver for that clock

It asks logind again right after the answer, while the volume is still open, and once
more after the close, before the keys are formed. It asks for a program that blocks a
shutdown and for a shutdown or a sleep that is under way. Both times it also reads the
crash stores again and refuses if one is no longer muted. A mount of pstore can do that.

Right before the keys are formed it reads the clock a second time and refuses in any of
these cases:

- The clock does not read.
- It reads earlier than the first reading.
- It moved less than the time `activate` measured since the first reading, by more
  than two seconds.

A clock that stands, runs slow or was set back would make the kernel it loads look
younger to `nails-init` than it is. A clock switched between UTC and local time without
a restart reads that way too, since the running kernel keeps writing UTC to it. Restart
once after changing that setting.

`activate` refuses a volume whose kernel is older than Linux 6.3 (`kernel-too-old`).
`nails-init` would stop at it ([number 24](#the-stop-numbers)). Older kernels count a
write to an encrypted volume when it is sent and not when it is done, and the session's
watch over the disks compares those counts. A release that names no version counts as too
old, because `nails-init` stops there as well. `check` looks at this too, and
`init --clone` does before it copies.

`activate` refuses while a disk that can be unplugged holds media and is not
the volume's own disk (`storage-attached`). That covers:

- a disk on USB or FireWire
- a memory card whose type is not an eMMC's (`MMC`). SD, SDHC, SDXC, SDcombo and SDIO
  cards all refuse.
- a disk whose media is removable
- a disk behind a port the kernel marks removable

The hidden kernel would bind such a disk. Its device program denies the disk to every
program, but the bind and the device's own records stay.

An optical drive is asked for its medium (`CDROM_DRIVE_STATUS`). An empty drive
passes. A drive with a disc, with its tray open, or that does not say it is empty
refuses, internal or not, and the refusal says which. A remote KVM's virtual CD with an
image loaded refuses, so eject the image first. With the image ejected the drive passes
even though it stays on the bus. Another disk with no medium (size 0, as an empty card
reader shows) passes.

`activate` checks the attached storage before its question and again after the
answer. A disk plugged in after that is a named limit.

eSATA and hot-plug SATA disks are not seen as unpluggable, because libata marks only
removable media. Neither is an old removable MMC card. Its type is `MMC`, the same as a
soldered eMMC. Unplug them yourself before `activate`.

The volume's own disk may be a USB disk, but not one reached through a
Thunderbolt or USB4 controller (`disk-tunnel`). A PCI function on its path that
the kernel marks removable refuses. So does a PCI function on its path at or
above a Thunderbolt host interface (the PCI parent of a
`/sys/bus/thunderbolt/devices/domain<n>`). The second rule also refuses a USB
stick in a USB-C port of a laptop with a discrete Thunderbolt 3 chip, because
that port's USB controller sits on the chip. Use another USB port.

On AMD laptops with integrated USB4 (Rembrandt, Phoenix and later), the ordinary USB
controllers share a bridge with the USB4 host interfaces. A USB stick on them refuses
too, though nothing is tunnelled. This is a known false refusal, on the closed side.
Use a USB port on another controller.

A Thunderbolt or USB4 disk beside the volume refuses as unpluggable
(`storage-attached`). A Thunderbolt disk is not seen when it is behind an integrated
controller (on the processor) on firmware that marks no port external.

`activate` also refuses graphics that a restart without a power cycle cannot
bring back. AMD's Raven, Raven2, Dali and Picasso APUs (PCI `1002:15dd` and
`1002:15d8`) are refused by ID (`display-no-reset`), because no reset is known for them
after a restart without a power cycle. Other AMD APUs are not refused. The refused ones
are:

- Ryzen 2000 and 3000 mobile
- the desktop Ryzen 2200G, 2400G, 3200G and 3400G
- the Athlon 200GE and 3000G families
- the Athlon 3000 mobile parts
- Ryzen Embedded V1000 and R1000

When the computer has an NVIDIA GPU, at least one connected display must hang on other
PCI graphics, such as a laptop's panel on the Intel iGPU. Otherwise `activate` refuses
(`display-nvidia-only`), because no reset is known to bring an NVIDIA display back
after such a restart. A display on a firmware framebuffer or on USB does not count, and
an NVIDIA computer with no display connected is refused too. A laptop gets this refusal
when its panel is wired to the NVIDIA GPU or its firmware is set to discrete graphics.
Set the firmware to hybrid or integrated graphics. The check reads the connector state
the kernel reports, so it cannot tell an open lid from a shut one.

The hidden system drives no NVIDIA PCI function. `activate` lists every NVIDIA
display function in the configuration, and the NVIDIA audio function on the same slot.
It does this the same way as for another NVMe drive (below). `nails-init` checks each
one's vendor and device and writes `none` to its `driver_override` before it loads any
module. It also writes `auto` to its `power/control`, so the unbound GPU may sleep. The
command line keeps these from loading as well:

- `nouveau`, `nova_core` and `nova_drm`
- `nvidia`, `nvidia_drm`, `nvidia_modeset` and `nvidia_uvm`

Every other NVIDIA function, whenever it appears, goes to `pci-stub`, a driver
that drives nothing. The command line holds `pci_stub.ids=10de:ffffffff`
(vendor NVIDIA, any device). That covers:

- the GPU's other functions (the USB-C controller that `xhci_pci` and, through
  `i2c_nvidia_gpu`, UCSI would take)
- a GPU that a switching tool had removed from the bus in the decoy and the hidden
  kernel finds again
- a function back from a `remove` and `rescan`
- a Thunderbolt eGPU plugged in during the session

The kernel offers a new PCI function to its drivers in the order they registered and
the first match binds it, so the stub has to register first. Built into the kernel it
does, since the PCI drivers start before the USB, graphics and sound ones. When it is a
module, `nails-init` loads it before any other PCI driver, with the same IDs.

`activate` refuses (`kernel-pci-stub`) a kernel whose stub is a module while
`nouveau`, `nova_core`, `nvidia`, `nvidiafb`, `rivafb`, `snd_hda_intel` or
`i2c_nvidia_gpu` is built in. A kernel with no stub at all ends in the refusal
`module-missing`. Ubuntu 24.04's 6.8 kernel ships the stub in `linux-modules-extra`.

On a kernel with `xhci_pci` built in and the stub a module (Ubuntu's kernels from
6.17), the GPU's USB-C controller keeps its USB driver, as before. Its UCSI function
still goes to the stub. A listed function that a built-in stub took at the kernel's
scan is unbound from it, so the override keeps it unbound and the GPU may sleep.

After its modules load, every listed function must have no driver. Every other NVIDIA
function must have none, the stub or the USB driver of a USB-C controller. Otherwise
the entry stops with a power-off. A function the stub holds keeps its power on, so a
GPU slot with such a function does not sleep. Whether the GPU stays quiet through a
session has not been measured on a real laptop yet.

`activate` refuses a machine whose firmware keeps an event log that the
kernel writes to (`firmware-log`). It takes any of these as such a machine:

- one with coreboot's flash event log, found as an SMBIOS type 15 structure with
  coreboot's header format (0x88) in the raw table `/sys/firmware/dmi/tables/DMI`
- one with any type 15 log on firmware whose vendor is `coreboot`
- one with the GSMI driver

That log records every shutdown and boot. The decoy could clear it, but a clear writes
an event of its own, and the session's power-off is logged after the decoy has gone. A
type 15 log of other firmware refuses nothing, and a table that cannot be read or
parsed refuses (`unreadable`).

Some machines have firmware that keeps records of its own that no interface shows.
These are machines with a Chrome embedded controller (Chromebooks, Framework laptops)
and Dell, HP and Lenovo machines. On them `activate` goes on and prints a note that the
firmware may date the session.

`activate` refuses a computer with a management controller (`management-log`),
found as an SMBIOS type 38 structure or the ACPI device `IPI0001`. The controller runs
while the computer is off and keeps a dated log of its power that the session
cannot take back. A line `accept-controller-log <uuid>` in the volume's settings
accepts that for the computer with that system UUID.

`activate` refuses a volume whose partition (or whole disk) starts with a LUKS
or BitLocker header (`visible-header`). Anyone who reads the disk sees that an
encrypted volume is there. A line `accept-visible-header` in the volume's
`etc/nails/kexec.conf` accepts that. A VeraCrypt volume, plain dm-crypt and a
LUKS volume whose header is kept apart from its data show no header and enter.

A read that fails or comes back short refuses (`stack-unreadable`). Only the
first 4,096 bytes of the partition are read. BitLocker To Go is therefore not seen, nor
is a LUKS2 volume whose first header was wiped but whose second header (at 16 KiB) is
left. The check runs after the keyring refresh, so a LUKS2 volume opened with its key in
the keyring is refreshed first and only then refused.

When the volume's disk is an NVMe drive and the computer has other NVMe
drives, `activate` lists each other drive's PCI function (its address, vendor
and device) in the configuration. Before it loads any module, `nails-init`
checks each one and writes `none` to its `driver_override`, so the hidden
kernel binds no driver to it. A function that does not match or does not take
the write stops the entry with a power-off.

`activate` refuses (`nvme-other`) a controller that is no PCI function, two controllers
on one function, or one whose details do not read. A drive behind a VMD controller
refuses too, because nails-init writes the overrides before the VMD driver makes its
functions. The other drives' power state is left as the firmware left it.

Linux runs some NVMe drives with its own multipath. The disk then hangs below a virtual
device, so `activate` looks up its drivers and its IOMMU group from the drive's
controller. A drive with more than one controller or path is refused, and the text says so.

A function can change between the entry and the kexec, when a drive is re-plugged or two
drives of one model swap addresses. Its vendor and device do not tell it apart. Then the
volume's drive can be the one kept unbound. The other drive is bound until its disk is
not found (up to 60 seconds), and the session powers off. A drive re-plugged during
the session comes back without the override, and the hidden kernel binds it.

The next kernel boots with NAILS's own command line. It takes over
[a few settings of the decoy](#settings-taken-from-the-decoy).

`activate` also refuses a decoy that runs without a working IOMMU (`iommu-off`). It does
so in any of these cases:

- `/sys/class/iommu` lists no unit.
- The IOMMU group of any PCI function that can master the bus is not translated. That is
  every class but a bridge and the IOMMU itself: graphics, USB, Thunderbolt, FireWire,
  every NVMe and SATA controller, network, sound and the rest.
- The IOMMU group of the controller of the volume's disk is not translated.
- Any of this cannot be read.

A group is not translated when its `/sys/kernel/iommu_groups/*/type` is not `DMA` or
`DMA-FQ`. A device that still holds a page address from the decoy could otherwise write
the new system's memory once its driver turns it back on.

This is the case most machines hit. The firmware turns VT-d on (Kernel DMA
Protection), `dmesg` even says "Default domain type: Translated", and yet
every group is `identity`. A kernel whose IOMMU is off by default (NixOS's is)
then puts every trusted device in passthrough. To fix it:

- Add `intel_iommu=on` to the decoy's kernel command line. On AMD, add
  `amd_iommu=force_isolation`, since an AMD IOMMU gives a PASID-capable device
  (a Radeon iGPU) passthrough by default.
- Turn on VT-d (on AMD, the IOMMU) in the firmware's settings.
- Do not use `iommu=pt` or `iommu.passthrough=1`.

AMD graphics on Linux 7.4 or newer are a case of their own. From that
version on, `amd_iommu=force_isolation` no longer covers them.
The AMD IOMMU driver gives an `identity` group to every AMD display function
(PCI vendor `1002`, class VGA or "other display") that has no AMD graphics
bridge right above it, whatever the command line says. That is the graphics
of every AMD APU, and an AMD card that sits right below a port of the
processor. The kernel lifts this while memory encryption is active
(`mem_encrypt=on`, on a processor that has it). The entry has not been tried with
that. Linux 7.3 and the long-term kernels 6.18 and 6.12 do not have the rule.

This was read in the kernel's source. The rule
is `quirks_force_identity_mapping` in `drivers/iommu/amd/iommu.c`. It is in 7.4 and
absent from 7.3.11, 6.18.71 and 6.12.123.

`activate` refuses such a decoy with `iommu-off` as before, and on a kernel
of release 7.4 or newer the text names what works instead. Start the decoy
with a kernel older than 7.4 and with `amd_iommu=force_isolation`. A clone of
the decoy then runs that kernel too.

Some kernels leave Intel graphics out as well, whatever the command line says. The
graphics are then in no IOMMU group. Linux does it for the 5th Core generation (Broadwell)
and for some graphics older than the 2nd, because they do not work well behind the IOMMU.
Ubuntu's kernels also do it for many graphics of the 6th, 7th and 10th generation
(Skylake, Kaby Lake and Comet Lake) and for the few of the 8th that are Kaby Lake too. The
kernels of Debian 13, Fedora 44, Arch and NixOS translate those.

Ubuntu's kernels also put the camera unit (IPU) of many Intel laptops in passthrough. Its
group is `identity`. Linux itself has no such rule. Turning the camera off in the firmware
can take the unit away.

Both rules were read in the source, in `quirk_iommu_igfx` and `quirk_iommu_ipu` of
`drivers/iommu/intel/iommu.c`. The first is in Linux and in Ubuntu's 7.0.0-56, the second
only in Ubuntu's. The kernel logs a line when it applies one, also while the IOMMU is off.
`sudo dmesg | grep -e "IOMMU for graphics" -e "IOMMU for integrated"` finds it:

- `Disabling IOMMU for graphics on this chipset`
- `Passthrough IOMMU for integrated Intel IPU`

With the IOMMU on, `grep . /sys/bus/pci/devices/*/iommu_group/type` lists the devices that
are in a group. `DMA` and `DMA-FQ` mean guarded. A device that is missing from the list is
in no group. Intel's integrated graphics are `0000:00:02.0`.

`activate` refuses such a decoy with `iommu-off` too. When the other devices are guarded,
the text says that the kernel leaves this one out by its own choice and names what works.
The graphics need another distribution's kernel, or another computer where every kernel
leaves them out. If `intel_iommu=igfx_off` is on the command line, the text says to remove
that. Move the volume's system to the other distribution as well. A copy of an Ubuntu
decoy keeps Ubuntu's kernel, and `activate` does not check the volume's kernel for these
two rules.

The session's own kernel starts with `intel_iommu=on`,
`amd_iommu=force_isolation`, `iommu.passthrough=0` and `iommu.strict=1`. It
translates every device wherever the kernel lets its command line decide.
Three limits follow from the AMD word.

First, under the word the kernel offers a device no PASID. The driver of AMD's NPU
(amdxdna) asks for one, so it does not work in the session as it comes. From
Linux 7.3 that driver has a mode without one (`force_iova`), which has not
been tried here. The graphics driver asks the IOMMU for none.

Second, AMD graphics that are translated this way can flicker on some laptops with
integrated graphics. Under the word the kernel also leaves ATS off for the
device, and such a display reads its picture from system memory through the
IOMMU. The decoy runs in the same state, since the entry asks it for the same
word. So the flicker shows there first, and what cures it there cures it in
the session.

The graphics driver's own remedy is its parameter `sg_display=0`, which keeps the
picture in the graphics' own memory. The session's command line is fixed and carries no
such word, so set it in the volume's system. Put the line `options amdgpu sg_display=0`
in a file under its `/etc/modprobe.d`. On NixOS, put
`boot.extraModprobeConfig = "options amdgpu sg_display=0";` in the volume's
[configuration](kexec-install.md#the-volumes-system). modprobe reads it when the session loads the driver, from the
next entry on. A clone takes the file over from the decoy when it is made.
No NAILS test covers the flicker or the remedy.

Third, a kernel of Linux 7.4 or newer leaves AMD graphics in passthrough in the
session whatever these words say, also when the decoy runs an older kernel. A
stale access of the graphics would then not be stopped, and a flaw in their
driver would reach all memory.

So the volume's kernel is held to the decoy's rule. On a computer with an AMD
IOMMU and AMD graphics of that kind, `activate` refuses a volume whose kernel
is Linux 7.4 or newer (`kernel-amd-graphics`), before it closes or loads
anything. `check` reports the same. It goes by the release the kernel's image names. A
release that names no version refuses too, as does whatever of the computer does not
read. A kernel older than 7.4 passes. The text says what to do. Install a kernel older
than 7.4 in the volume's system (6.18, 6.12 or any other up to 7.3). Where the volume
starts the decoy's running kernel, start the decoy with such a kernel instead.

The next kernel writes to the screen only. A serial console on this system's
command line (`console=ttyS0,115200n8`) is not carried over. Another machine, a VM's
host or a serial-over-LAN controller can record that line with its time. `check` and
`activate` name the word among the start settings they drop. On a machine with a serial
line and no screen you see no message from the start of the session. You see neither
that it runs nor why a start stopped and powered the machine off.

While the volume is mounted, the hidden homes are open to the accounts of this
system with the same user number. A program of yours on the decoy can read them
and leave a file there that the session starts. Only a directory above the
mount point that is root's with mode 0700 keeps them out, such as `/root` for
`/root/volume`. The window runs as your user from the volume and cannot start
from there, so mount it there only when you use the command line alone.

Start `activate` from a login on a console or over ssh, or from a terminal
window that runs in a scope of its own. `activate` refuses to run in a systemd
service, which stops when its terminal closes or its shell ends. That is the case under
`systemd-run -t`, for example. It is also the case under `run0` where `run0` opens no
login session (no `pam_systemd` in its PAM stack, or `--slice` or `--slice-inherit`,
which skip the session). A terminal that runs inside a compositor's service is
refused too, though it would have worked.
`systemd-run --scope <program> activate` runs it in a scope of its own from
anywhere.

In a login session (a console, ssh, `machinectl shell`, `run0` with `pam_systemd` and
without `--slice`) the login rule applies. Where logind is set to end a login's programs
when the login ends (`KillUserProcesses`, `KillOnlyUsers`, `KillExcludeUsers`),
`activate` refuses in such a login. An empty `KillExcludeUsers=` protects root's login
only before systemd 259.11, 260.7, 261.5 and 262.2, so with systemd 259 or newer
`activate` refuses there too. Name `root` in it. Removing the
empty line is enough only from those point releases on. Earlier releases of systemd 259
to 262 give the same answer without the line.

The interrupt key (`Ctrl-C`) stops `activate` at its next step. Before the
final load that is a refusal, and from it on a power-off. The quit key (`Ctrl-\`)
does nothing.

### Settings taken from the decoy

Of the decoy's command line the next kernel keeps the words that only select output
and these storage drivers' parameters:

- `usb_storage.quirks`, `usbcore.quirks` and `libata.force`, which take 1 to 64 digits,
  lowercase letters, `:`, `.` and `,`
- `nvme_core.default_ps_max_latency_us` and `nvme_core.io_timeout`, which take 1 to 9
  digits

A setting in `/etc/modprobe.d` counts too. When the command line does not name one of these
parameters, `activate` takes the value the loaded driver shows below `/sys/module`. That
does not work for `libata.force`, which the kernel does not show. Put that one on the
decoy's kernel command line.

Any other value (a quoted one too) is dropped. A built-in driver reads them from the
command line, `nails-init` passes them to the modules it loads, and modprobe reads them
for a later load. `check` warns about the words and driver options it drops
(`start-settings`), and `activate` lists them before it asks. The keyboard driver's (`i8042.debug`,
`i8042.unmask_kbd_data`) are among them. Left out of the list are the words NAILS sets
itself and those that only the decoy's own start needs, such as `BOOT_IMAGE=`, `root=`,
`resume=`, `rd.luks.uuid=` and `splash`.

The next kernel also keeps the words that choose how udev names the network cards. These are
`net.ifnames` (alone or with a yes or no), `biosdevname` (`0` or `1`) and
`net.naming_scheme`.

### The stop numbers

When `nails-init` stops, it writes one line such as `nails-init: stop 6` and powers the
computer off. The line stands for ten seconds at 4, 5, 6, 7 and 21, when a driver or the
volume was missing. By then the keys are wiped and nothing is mapped or mounted. At every
other stop the computer goes off at once. So take a photo or a video of the screen. Delete
it afterwards, because it shows that you use NAILS. The screen can stay dark at this point,
depending on the graphics card.

"Try again" in the table means to run `activate` once more. If the same number comes
back, try another kernel of the volume with `activate --kernel <release>`. If that does
not help, [report the number](../SUPPORT.md).

| Number | What it means | What to do |
|---|---|---|
| 1 | A system folder such as `/proc` or `/run` could not be mounted. | Try again. |
| 2 | The kernel's command line is not the one NAILS wrote, or the kernel of a copied system is not locked down. | Try again. |
| 3 | The settings `activate` put into the RAM disk are missing or damaged. | Try again. |
| 4 | A kernel module did not load. The number after the dot is its place in the list, as in `4.3`. | Try again. |
| 5 | A driver whose devices the fence must block did not register them. | Try again. |
| 6 | The volume's disk did not appear within 60 seconds. | Plug it straight into the computer or use another port. Its driver may need [an option](kexec-install.md#the-volume). |
| 7 | Two disks hold the same volume. | Unplug the one you do not want to use. |
| 8 | A device-mapper, RAID or loop device was there before NAILS made its own. | Try again. |
| 9 | The volume's place on the disk could not be claimed. | Try again. |
| 10 | A disk could not be made read-only. | Try again. |
| 11 | The volume's encryption could not be set up. | Try again. |
| 12 | The write fence could not be loaded. | Try again. |
| 13 | The write fence or another protection failed its test. The number after the dot is the test. | Try again. |
| 14 | The disk's counters could not be read or saved. | Try again. |
| 15 | The volume's file system did not mount. | Open and mount it on the decoy. If that works, the volume is fine, so try again. If it does not, you need your [backup](operator-guide.md#backups). |
| 16 | `nails-init` or the power-off hook in the volume's system is not the version that started. | Follow [After an update](kexec-install.md#after-an-update). |
| 17 | The session's own settings could not be written, or the volume's system overrides them. | Run `check`. It names what overrides them, such as a folder `service.d` in the volume's `/etc/systemd/system`, and says how to remove it (`platform`). If it names nothing, try again. |
| 18 | The change into the volume's system failed. | Try again. |
| 19 | `nails-init` crashed. | Try again. |
| 20 | An NVMe drive or an NVIDIA device is not as `activate` found it, or has a driver it must not have. | Run `activate` again and do not plug or unplug anything meanwhile. |
| 21 | The volume did not appear within 60 seconds, and a disk of the right size holds something else in its place. | Do what stands at 6 and unplug other disks of the same size. If you changed the partitions, run `activate` again. |
| 22 | The hardware clock could not be read. | Try again. |
| 23 | More than 15 minutes passed since `activate` prepared the start, or the hardware clock went back by more than a minute. | Run `activate` again. |
| 24 | The volume's kernel is older than Linux 6.3. | `check` and `activate` refuse such a kernel (`kernel-too-old`). Install a newer one in the volume's system. |
| 25 | The decoy's time zone could not be written to the volume. | Make sure the volume has free space and its `/etc/adjtime` is an ordinary file. |

### The units of the restart

The first unit waits until the services, login prompts and sessions have ended. Then it
has systemd-udevd stopped and lets the network cards go. So none of these reads a file or
runs a rule because a card went away. The second unit turns the power-off into the
restart. That is only for the power-off that `activate` asks for, and `activate`
announces it to the first unit right before. At any other shutdown with the kernel loaded
the first unit powers the computer off at once.

If one of the two units fails, the power-off stays an ordinary one. This is so when
systemd-udevd does not stop or a card does not let go within twenty seconds, for example.
On a computer where a network card always needs longer, every attempt ends in an ordinary
power-off.

The units have names like `run-1a2b3c4d.service`. The running system's journal shows
them, and it is in RAM only. The screen shows them too when it lists what stops. Both
also show the stop of systemd-udevd, which an ordinary power-off does not have.

### Ending the session at once

In the session, `nails listen` runs from its start. It is a unit of the session's
system, on NixOS and on a cloned system alike (nails-init writes the unit into `/run`
at every entry). It powers the computer off at once, after a sync of at most a second,
on:

- the chord. That is Ctrl+Alt+Backspace pressed twice within two seconds on one
  keyboard, at the desktop, the lock screen or a text console.
- a lid that closes. A lid that is closed already when the session starts (a
  laptop on a dock) ends nothing until it opens and closes again.

It reads the kernel's input devices, masked in the kernel to those five keys
and the lid switch. So it sees no other key and works under any desktop. It
reads the lid itself. A desktop that holds logind's lid lock (KDE Plasma's
PowerDevil always does, GNOME with an external monitor) therefore does not stop the lid
from ending the session.

The listener fails closed on an error of a keyboard or a lid it cannot open or read, and
powers off. An error of the device directory or of the wait powers off too. So does any
end of the unit, whether a failure, a `kill` or a `systemctl stop`. Only two kinds of
device are left out, with a line in the journal. One is a device that went away. The
other is one that has neither the chord's keys nor a lid (an ACPI button, a touchpad).

The unit has no default dependencies, so an orderly shutdown never stops it. When logind
powers off on the same lid's close, the listener's own power-off still goes on. It
writes no file. Its power-off, like `emergency`'s, clears a wake alarm set in the
session, so the computer does not start by itself later.

The card to keep: "the chord. If the screen is not dark within 3 seconds, hold
the power button." Holding the power button leaves the firmware's own record of
a forced power-off, and both systems note at their next start that they were
not shut down properly.

Two cases were tested on clones (the cells below). One is the chord over QMP at a Debian
text console. The other is the lid through uinput on KDE Plasma with logind's lid lock
held. Tests are still owed for the chord at the desktop and the lock screen, and for the
lid on GNOME, with a dock present.

### What this does not cover

- A command root sends in the session through a RAID controller's own node
  (MegaRAID, Adaptec, 3ware), such as `smartctl -d megaraid,0 -t short`. The
  fence denies the nodes of SCSI, NVMe, FireWire and Fusion-MPT controllers,
  but these take a number only once their driver loads. The drive logs a
  self-test with its power-on hours. Nothing sends one by itself.
- `activate` killed (SIGKILL, the out-of-memory killer) between the close and
  the end of the final load. The keys are then in memory the kernel frees as it
  is, and the guard sees no loaded kernel. Only a running kernel that clears
  freed memory (`init_on_free=1` on its command line) wipes them. It does not wipe a
  compressed copy in a zram swap.
- One kill that takes `activate` and the guard together after the load, as a
  kill of their control group does (systemd-oomd, `systemctl kill`). The kernel
  stays loaded with the keys in memory. The first of the
  [two units](#the-units-of-the-restart) still runs. At an ordinary restart or
  power-off it powers the computer off, as `activate` would. With that unit's program
  killed too, an ordinary restart boots the kernel. Within 15 minutes of its forming, by
  the hardware clock, the kernel starts the volume's system. Later it ends in
  `nails-init`'s power-off (above). `activate --cancel` or `emergency` powers off. A
  later `activate` refuses and says so.
- The guard killed after `activate`'s last look at it, and a power-off that then comes
  to nothing. The kernel stays loaded, as above.
- A power-off by somebody else in the 30 seconds after `activate` announced its own to
  the first unit, when `activate`'s never came. That takes a kill of `activate` between
  the announcement and the call to logind, or a logind that drops the call. The computer
  then restarts into the loaded kernel, even with a live guard: it takes that shutdown
  for the entry's and ends. After the 30 seconds the first unit asks whether a shutdown
  is under way, and forgets the announcement when none is.
- What the 15 minutes cannot see. An old kernel looks fresh when somebody sets the
  hardware clock back before the restart, with root on the running system or in the
  firmware's setup. So does one whose clock stands or runs slow after `activate` formed
  the RAM disk.

  The running system can do it with nobody's intent. A hardware clock may be ahead of
  the true time when `activate` reads it (one a dual-booted Windows wrote in local time,
  east of UTC). The first NTP sync after that sets it back. A kernel left loaded then
  reads as fresh for as long as the clock was ahead, plus the 15 minutes.

  Until the power is cut the keys stay in the running kernel's memory. The 15 minutes act
  at the restart only, and the loaded kernel starts, on the screen, before `nails-init`
  powers off.
- A clock or a shutdown that is off by too much. The entry ends in the power-off in each
  of these cases:
  - Something sets the hardware clock during the entry's last seconds by more than a
    minute back or 15 minutes forward. The running kernel does that when an NTP service
    first corrects a wrong clock (its 11-minute sync).
  - The clock runs backwards.
  - The shutdown of the running system takes longer than 15 minutes.
- A volume's kernel that reads another clock. `activate` checks that the volume's kernel
  has the clock's driver. It does not check that it reads the same clock through
  `/dev/rtc0`. A kernel built without that node ends every entry in the power-off. In
  one whose first clock is another clock than the running system's, `nails-init`
  compares the readings of two clocks.
- A restart into the loaded kernel that fails at its last step. systemd then
  restarts the computer plainly, and a restart does not clear memory.
- A shutdown that somebody else starts in the last moment before the restart is
  asked for. The guard takes it for the entry's own.
- A power-off that does not happen. `activate` then unloads the kernel and says
  to switch the computer off by hand. A power-off that hangs in the kernel restarts the
  computer after about 30 seconds ([when](threat-model.md#how-a-session-ends)). Turn it off then.
- A trial kernel left loaded by a kill during the trial load. It holds no key.

## The entry journal and `status`

Each entry leaves a line in a journal on the volume, `var/lib/entry/journal`,
and the session adds one:

- `activate` appends `attempted` with the entry's key. The key is the running
  kernel's release, the entered kernel's release and the firmware's version.
  It is the last write to the volume before it closes. A volume mounted
  read-only or full cannot take it, and `activate` refuses before its question.
- In the session, the tripwire appends `arrived` once a user has logged in. The line
  says whether a display and a Wi-Fi device have a driver. When no user comes within ten
  minutes, the tripwire appends `no-arrival` and powers off. A user who waits at the
  login screen that long is powered off too. A start into an offline update has
  [another limit](#an-offline-update).
- Before its confirmation, the next `activate` judges the kernel it would
  boot by that kernel's own newest entry, as described below.
- `status` shows the last entry and whether a kernel is loaded. In a session it shows the
  network mode, if there is one. It also shows whether this session's own start is recorded
  as finished, which it is once a user has logged in.

A user has logged in when logind holds a session of the class `user` or `user-light`
for a UID from 1000 to 60513 or above 65535 (a domain's users). The first range includes
systemd-homed's users, though not one whose home is a LUKS image, because the session
has no device mapper to open it. These do not count: a login screen, a cron job, a
service, root, and a domain user with a UID below 1000.

When the kernel's newest entry did not arrive, `activate` says so. Without `--kernel` and
outside lockdown it then offers once the newest other kernel that arrived (`[Y/n]`,
Enter takes it), but only when that kernel can boot from the volume. A Nix profile boots
its one kernel, and a removed kernel cannot boot, so there is no offer then. Without a
terminal, as in the window, it asks nothing. It names that kernel and how to start it,
and goes on with the one it would boot. An
`activate` that stopped after it had unmounted the volume leaves such an entry too, though
nothing is wrong with its kernel. Answer `n` then. Otherwise
`activate` says when the last entry did not arrive.

On a key with no entry at all it announces a trial. It tells you to wait, because the
computer turns off by itself within about ten minutes. Do not hold the power button
before that. With an update waiting it gives the two hours of the
[update](#an-offline-update) instead. A kernel that hangs before the session starts never turns off by itself.

Every name of the journal is looked up inside the volume's root, so no link
on the volume leads a read or a write elsewhere. Only a regular file is
taken. A line that is no text is skipped and counted. There is no record of
a clean end (the hidden root is read-only by then). The key holds no
graphics firmware version.

### An offline update

GNOME Software's "Restart & Install", `dnf system-upgrade reboot` and
PackageKit install their packages at the next start, before anyone can log in.
In a session that restart is a power-off, and the next `activate` starts the
update. systemd shows such a start by the generator's link of `default.target`
to `system-update.target`. The tripwire reads that link once, when it starts:

- It appends `update` to the journal and waits two hours instead of ten
  minutes. Nothing in the session renews the two hours, and an ordinary start
  has ten minutes again.
- The update's own restart powers the computer off. The next `activate` says
  that the last start was for an update or a relabel. It does not say that it failed.
  Then it starts the updated system.
- An update that hangs, or needs more than two hours, is cut off by a
  power-off, which can leave the system half updated. The journal then says
  `no-arrival`. The next `activate` says that the update was cut off and offers no
  older kernel for it. The package managers take the link away before they install, so
  the next start is an ordinary one. Log in and repair the system with its
  package manager. When the link is still there, the next start tries the
  update again.
- For up to two hours the volume is open with nobody logged in, so stay with
  the computer.

An SELinux relabel has the same two hours by the same rule. On Fedora
`fixfiles onboot` or a file `/.autorelabel` makes the next start relabel every
file before anyone can log in, and then restart. A session turns that restart into a
power-off. The start after that is an ordinary one. The file goes away only when
the relabel is done, so one that is cut off starts again at every start. To stop
that, remove `.autorelabel` from the root of the opened volume, with the shell's
[history off](operator-guide.md#history-off-on-the-decoy). `init --clone` labels
the copy itself and does not copy the decoy's `/.autorelabel`, so it causes no
relabel.

## Firmware-setting drivers and services that reach other machines

A QEMU virtual machine can carry a pvpanic device. Through it a guest whose kernel
panics tells the host so (the event only, none of the crash's text). The command line
keeps its two drivers, `pvpanic_mmio` and `pvpanic_pci`, from loading, so a panic of the
hidden system is not reported that way, and a decoy with the device is not refused.
Debian, Ubuntu, Fedora and Arch build both as modules or not at all, and NixOS's kernels
not at all. A kernel of your own that builds one in still reports the panic.

The command line keeps `firmware_attributes_class` and `gsmi` from loading.
No driver then writes firmware settings through the firmware-attributes class
or coreboot's SMI variables in the session. A word on the command line keeps
out only a module, so `activate` refuses a kernel whose `modules.builtin`
lists either of them. Drivers that write firmware settings by other means
(`dell_laptop`'s SMBIOS tokens, asus-wmi's older attributes) are not kept
out by this.

Before its confirmation `activate` names what the volume's system starts that may reach
other machines. `status` does so too. That is sync and backup clients, remote access,
device management and endpoint agents. They are matched by name with a list of words, in
these places:

- the wants links of `/etc/systemd/system` and `/etc/systemd/user`
- the autostart entries of `/etc/xdg/autostart`

On NixOS these are read in the system profile, which is the system that boots. The
volume's `/etc` is what its last boot left, and a volume `init` installed has none until
it first boots. The posture masks scheduled jobs but not these services, so the operator
decides. Names are printed escaped. A home's `~/.config/autostart` and
`~/.config/systemd/user` are not read, and neither are the vendor units' own wants links.
A client whose name holds none of the words is not named.

`activate` also refuses, before the volume closes, what the session's
posture would stop at after it:

- A udev rule of a firmware-setting daemon (TLP, thinkfan, asusd and the
  like) in the `/etc/udev/rules.d` of the system that boots. The session's masks in
  `/run` cannot outrank it. On NixOS every rule is there. Turn off `services.tlp` (or the
  nixos-hardware option that turns it on) in the volume's
  [configuration](kexec-install.md#the-volumes-system) and run `init` with it again.
  `nixos-rebuild` on the decoy does not change the volume. In a copied system delete the
  rule on the mounted volume.
- A system with none of the udev rules directories.
- An entry in `/etc/systemd/system.control` for a unit the posture writes or masks, such as
  `reboot.target` or `cron.service`, or a drop-in folder of one.
- A drop-in folder that applies to NAILS's own units. That is `nails-tripwire.service.d`,
  `nails-endings.service.d` or `nails-.service.d` in any unit folder. In `/etc` and
  `/usr/local` it is `service.d` too. The refusal names the path. Fedora's `service.d` in
  `/usr/lib` is fine.
- A wake alarm that cannot be read.

## Removable media in a session

In the session the fence denies every disk but the volume's root. The device
program allows by number and denies the rest. A disk plugged in or found
later is therefore denied from the moment the kernel adds it and gets no node in `/dev`.
As root in the session you have two commands.

On a terminal `nails media` shows each whole disk's name and size, whether it is open
and how to open it. A program gets one line for each disk instead:
`media <identity> <state> <bytes> <name>`.

- The identity is `<major>:<minor>:<diskseq>`. The kernel gives each disk it adds the
  next disk sequence number, never twice in one boot. It gives a new one when it sees
  that the medium in a reader changed. So another disk or card on the same number shows
  another identity.
- The state is `entry` for a disk that was there when the session started. It is `fixed`
  for one that came later and is no removable medium. It is `fenced` or `unfenced` for a
  removable medium that came later.
- The name is the disk's vendor and model (a memory card's name) in printable ASCII, or
  `-`. For a removable medium with a serial number, `#` and eight hexadecimal digits
  follow. They are a hash of that number, so two disks of one model and size can be told
  apart.

While a disk is `fenced`, a last line says to open only a disk you plugged in during the
session.

`nails unfence <identity>` opens that disk and its partitions to the session's programs.
It makes their nodes in `/dev` (the kernel's devtmpfs made none while the fence denied
them) and asks udev to take them in again. It warns that files saved on the disk leave
the session. `unfence` refuses all of these:

- a disk that was there at the start (`media-entry`)
- a disk that is no removable medium (`media-fixed`)
- a reader that holds no medium (`media-empty`)
- a partition (`media-partition`)
- an identity no disk holds now (`media-changed`)
- any use outside a session (`not-session`)

`unfence` opens a disk only when both of these hold:

- It came after the start. Its sequence number is not below the session
  root's (`nails-root`), which nails-init makes before it fences. The volume's
  own disk and every other disk the kernel had found by then stay closed.
- It is a removable medium. This is read from the devices above the disk in sysfs
  (each one's `subsystem`) and not from its name. One kind is a SCSI disk whose host
  hangs off a USB interface (a USB stick, disk or card reader, on usb-storage or
  UAS). The other is a memory card of type `SD` on the MMC bus (SD, SDHC and SDXC).

The sequence number alone is not enough. The RAM disk carries only the driver
of the volume's own disk. The kernel therefore finds a SATA disk beside a volume on
NVMe or USB only once the session's udev loads its driver, after the root was
made. Such a disk has a later sequence number than the root. It is listed
`fixed`, and `unfence` refuses it whenever the kernel found it. The same goes for:

- every disk on SATA or AHCI, on NVMe, on virtio and on a SCSI host of a PCI function
- an eMMC
- a disk whose place in sysfs cannot be read

The kexec lane's cell E21 boots a volume on NVMe beside a SATA disk that is found late.
There `unfence` must refuse the SATA disk, and a write through a node of its number must
be refused before and after.

The rule also keeps closed some disks that can be unplugged:

- FireWire
- eSATA and hot-plug SATA
- a Thunderbolt enclosure
- an old MMC card. Its type is `MMC`, as an eMMC's. The kernel marks no card's disk as
  removable, so the type is all that tells them apart.
- SDIO combo cards and Memory Sticks

A volume system that runs USBGuard blocks a new USB device before it becomes
a disk, so `media` does not show it. Allow the device there first.

The two tests cannot tell a disk you plugged in during the session from a USB
disk or an SD card that was in the computer before. The entry's check of the
attached storage (`storage-attached`, above) sees only what the system before
the session showed as a disk with a medium. A USB disk or card it did not
show that way passes the check. The volume's kernel finds it with its medium,
and `media` lists it `fenced` like a stick. It can be one that:

- was ejected and left plugged in
- USBGuard blocked there
- was handed to a virtual machine
- needs a driver that system did not have or had not loaded
- is a card in a built-in reader under the same conditions

`unfence` opens it if you ask. So open only a disk you plugged in yourself during the
session. Check its name, its size and the mark of its serial number first. `media`,
`unfence` and the window's question show them.

A disk that stays closed is denied by the device program alone. It does not
get the read-only flag that nails-init sets on the disks present at the claim.
Setting it takes an open of the disk, which the program denies to every process
of the session, `nails` included.

The fence changes in one step. A new device program, for the session's
policy plus the opened disks, takes the old one's place (`BPF_F_REPLACE`).
The old one stays on any failure. `unfence` acts only where the root cgroup holds
exactly one device program. No unit test reaches that rule, because it needs a
kernel. The opened disks are kept in `/run` (RAM), each with its size at the
open.

The kernel looks at a reader for a changed medium at an open, and it reads a removable
disk's size then too. The fence denies a closed disk that open. So `unfence`
opens the disk once itself right after the fence changed and reads the disks
again. Where that open shows another medium than the one named, the disk is
closed again and the answer is `media-changed`. Where it shows none, the
answer is `media-empty`, since an empty reader left open would take the next
card with no question. The size recorded is the one read then, which may
differ from the size `media` listed. For a card put into a closed reader,
`media` shows the size the kernel last read, which may be 0.

The kernel reads a disk's partition table when it adds the disk, and the fence denies
that read too. So when the disk named shows no partition, `unfence` asks the kernel to
read the table again. It asks for that disk only, by its number and its sequence number,
through a descriptor opened for reading. The kernel writes nothing to the disk for it.
It does not read the table of a disk that is mounted whole. `unfence` then says that the
disk is in use as a whole disk, and the disk stays open.

nails-init's posture writes two things for every family. One is a udev rule in
`/run/udev/rules.d` that asks systemd for an instance of `nails-refence@.service` per
disk or partition. It does not ask for a loop, RAM, zram, device-mapper, md, optical, nbd
or ZFS device. The other is that unit, in `/run`. The instance starts with no process.
It runs `nails refence` as a systemd service, outside udevd's seccomp filter, on three
occasions:

- at every `change` event of its device, which systemd passes on as a reload of the unit
- at its stop, when the device goes away
- after any stop (`ExecStopPost`), since a stop that comes during a reload skips the
  stop's own command

Such a stop ends the reload's `refence` by a signal. The reload's command is marked
(`ExecReload=-`) so that this does not count as the unit's failure, which
would power off at an unplug.

`refence` keeps open only the opened disks still there with the same identity
and the same size that are still a removable medium, with their partitions
present then. It powers off when it cannot change the program. The unit
itself powers off (`FailureAction=poweroff-force`) when a `refence` at the
stop fails.

A `refence` at a `change` that fails powers off by itself only, because
systemd does not count a failed reload as the unit's failure. So one that
cannot start at all changes nothing, and one that hangs is never ended. The
unit is `Type=oneshot` with no start timeout, so a hung `refence` runs until
the device's stop. Until then, a card changed in an opened reader stays open.

A card changed in an opened reader is closed as an unplugged disk is. The
kernel gives the reader a new sequence number when it sees the change and
sends a `change` event, and `refence` drops the old identity. A reader whose
size changed under the same sequence number is dropped too. The new card
shows as `fenced` and opens only by its own identity. What remains:

- The kernel sees a change when it asks the reader or at the next open. It asks every
  two seconds where udev's rules turn the polling on (systemd's own do).
  Until `refence` has run after that, the new card is open.
- What the session holds open on the reader at the change (a mounted file
  system, an open node) stays open and reaches the new card. Unmount before
  taking a card out.
- A card of the same size in a reader that reports no change to the kernel
  cannot be told from the one before it.

A partition that appears after its disk's `unfence` opens at the disk's next
`refence`.

`unfence` refuses (`media-revoke`) while the rule or the unit is missing in `/run`, or
while the unit lacks a line this version relies on. A unit that an older nails-init wrote
lacks one. The lines are:

- a `refence` at the reload, marked as above
- a `refence` at the stop and one after it, both bound to the device
- the power-off

A rule of the same name in the volume system's `/etc/udev/rules.d` outranks `/run` and is
not checked. Between the kernel's removal of an opened disk and that run, a disk that
takes the freed number is open. The tripwire does not yet compare the identity behind
each open number.

The kexec lane's cells E19, E20 and E22 plug a USB disk into a session. They check that:

- a second disk on a freed number is refused again
- a `refence` that fails powers off
- a medium changed in an opened reader is closed again

E22 then unplugs the opened reader while change events of it keep coming, and the
session must stay up. E19 also plugs in a disk on an internal bus, which `unfence` must
refuse. It then plugs in a USB disk with a partition table whose partition must show and
open after the `unfence`. These cells run on NixOS only.

## Its tests

- The unit tests of the four crates: `cargo test -p nails-kexec -p nails-enter
  -p nails-fence -p nails-init`.
- `nails-core/tests/core_crate_rules.rs` holds three things:
  - the rules of the core crates (their dependencies, their `unsafe` code, their
    code-line budgets, the shapes their code may not use, the one NVMe command they send)
  - the pinned refusal identifiers of `nails-kexec` and `nails-enter`
  - a check of their texts against a list of denied words (among them `nails`, `hidden`
    and `decoy`)

  That text check covers the string literals of `nails-enter` and `nails-kexec`, read
  across lines. The kept checks' texts come from `nails-core`. `activate` prints them with
  those words replaced by plain ones, and a text that still holds one shows only the
  check's name. A test of `nails-kexec` holds the replacements to every text of the kept
  checks' sources.
- `nails-core/tests/crate_graph.rs` checks the crates' place in the dependency graph.
- `nails-fence/tests/kernel_facts.rs` checks kernel facts that need root. CI's
  `fence-kernel` job runs it.
- The kexec harness is in [`nix/kexec-tests`](../nix/kexec-tests/README.md). It has the
  fence lane's cells, which boot the hidden kernel into `nails-init`, and the
  flow cells, which run `nails activate` on a decoy NixOS. Each runs under a
  strict oracle on the host. `python3 -m ci.kexec run <cell>` runs one, and
  `.github/workflows/kexec.yml` runs the lane in CI.
- Every flow cell with an entry first runs `activate` straight from a service, where it
  must refuse up front. It also runs `activate` with signals at its question. There the interrupt
  key must cancel, and the quit key and the terminal's hangup and stop keys must do
  nothing. The guard must leave within 15 s of the power-off call, at the shutdown's
  SIGTERM.
- The cell `kexec-flow-p1` ends boots in the decoy's own power-off. In one, `activate` is
  killed right after the final load and the guard powers off. In another, logind denies
  the restart after the load, and `activate` powers off within ten seconds with nothing
  printed first.

  In the same cell a reboot load limit (`kexec_load_limit_reboot` set to 2) must refuse
  the entry, and so must a kernel left loaded with no guard (made with kexec-tools). The
  refusal for that kernel must name `activate --cancel`, which then powers off within ten
  seconds.

  Two more of its boots crash the decoy kernel with SysRq-C while efi_pstore is
  registered. Without the entry's mute the crash writes into the firmware's variable
  store, which shows the row is live. After a declined entry's mute it must write nothing
  there. `kexec-flow-f1` makes the same two boots on a newer kernel. Linux 6.12.123,
  6.18.69 and 7.3.10 took away the switch that turns efi_pstore off in a running system.
  There the mute only sets pstore's dump size to 0. `check` runs first and must leave both
  settings as they were.
- The cell `kexec-flow-n1` runs the entry with an NVMe drive beside the virtio hidden
  disk. After the decoy's shutdown notification to that drive, QEMU's trace must show no
  admin command and no controller disable.
- The cell `kexec-flow-n3` has the decoy and the volume on one NVMe drive that Linux runs
  with its own multipath. `check` must pass and the session must start. The decoy's part
  of the drive may take no write from the decoy's last moment on.
- The cell `kexec-flow-x1` kills `activate` and the guard together right after the final
  load, through their control group. Then it restarts the decoy with `systemctl reboot`,
  and in another boot powers it off with `systemctl poweroff`. The first unit must power
  the decoy off both times, with nothing written that an ordinary power-off does not
  write. In two more boots the cell kills that unit's program too, so the restart boots
  the kernel they left. It does this once with the hardware clock moved 20 minutes
  forward, where `nails-init` must power off with nothing written. It does it once
  without, where the volume's system must start. The cell moves the clock instead of
  waiting, so the 15 minutes it tests are the ones that ship.
- Three stops of the fence lane give `nails-init` a reading an hour old, one an hour ahead
  and no driver of the clock. Each must power off with nothing written.
- The distribution cell `kexec-clone-d13` (`ci/kexec_distro.py`, in the same
  lane) has a Debian 13 cloud image as the decoy on the runner under QEMU. The release
  archive's `prepare/volume.sh` makes a LUKS2 volume on a second disk. The decoy is cloned
  onto it with `init --clone` and entered with `activate`. A
  probe unit in the copy only checks the following and then powers off:
  - The system is `running` with no failed unit.
  - Its root is on device-mapper.
  - The decoy's password fails and the new one works.
  - `/opt` is empty.
  - The hook is executable at its path.
  - The kernel is locked down at `integrity`.

  The decoy gets an IOMMU first (QEMU's `intel-iommu` and `intel_iommu=on`), as
  `activate` asks. Two windows are judged on the decoy:
  - While `init --clone` runs, no file of its root file system may change its
    modification or change time (a list of every entry before and after). The exceptions
    are a named few that the cell's own ssh logins and the clock service write.
  - From the kexec (the decoy's last kernel line, or the hidden kernel's first) to the
    power-off, a QEMU dirty bitmap on the decoy drive must stay empty.

  The cell also checks that the decoy's clock mode and time zone reach the copy. It is
  not the fence lane's strict oracle, which starts at the first instruction.
- The Ubuntu cells are in the same file:
  - `kexec-clone-u2404` and `kexec-clone-u2604` do the same as the Debian one,
    plus a clone refused while snapd runs, AppArmor on, the network netplan configures up
    and the decoy's SSH host key kept in the copy.
  - The image of `kexec-clone-u2604` has sysstat on, as every default Ubuntu. Before the
    clone `check` must name its record file (`log-accounting`), and no longer once sysstat
    is purged. The other Ubuntu cells purge it first.
  - `kexec-clone-u2604-sb` runs with Secure Boot on (OVMF with Microsoft's keys). The
    decoy runs in lockdown and the copy runs on the decoy's own kernel.
  - `kexec-clone-u2404-upgrade` restarts the decoy into a newer kernel after the clone.
    `activate` must then end in the refusal `kernel-modules`.
  - `kexec-clone-u2604-load-kexec` sets `LOAD_KEXEC=true` in `/etc/default/kexec`, which
    must end in the refusal `load-kexec`.

  kexec-tools on Debian 13 and Ubuntu 24.04 and 26.04 has no LOAD_KEXEC any more (its
  postinst deletes the line) and ships no unit, so it loads nothing at shutdown. The
  refusal stays for older packages.
- `kexec-clone-arch` does the same with Arch's cloud image and ends the session
  with `systemctl reboot -f`. `kexec-clone-arch-kexec` and `kexec-clone-arch-halt`
  end it with `kexec -f` and `halt -f`. Each must end in a power-off, and a
  kernel booting again after the probe fails the cell as a restart.
- `kexec-clone-f44` and `kexec-clone-f45` do the same as the Debian one with Fedora's
  cloud images, SELinux enforcing. They also need no denial in the copy's boot (the
  decoy's boot has none). `/run/keys`, `/etc/localtime` and `/etc/adjtime` (which the
  clock step writes anew at each entry) must be labelled as the copy's policy says.

  There is one named limit. systemd-oomd and systemd-ssh-issue may not send to the
  journal's socket (`sendto` to `syslogd_t` on `/run/systemd/journal/socket`). Their log
  lines are lost where those domains are not permissive. That is Fedora 45's oomd. On Fedora 44 both
  are permissive and log. These two are the ones the cloud images run. 23 to 25 domains of
  Fedora's policy, by version, are in the same position (among them systemd-hwdb,
  systemd-notify, tuned-ppd, iio-sensor-proxy and GNOME Remote Desktop). A desktop copy
  will therefore likely log more denials of this kind.

  Fedora's policy lets them send only to a socket labelled `init_t` or `kernel_t`. The
  socket has that label when an initrd's systemd makes it before the policy is loaded. The
  entry starts the copy's systemd without an initrd, so systemd makes the socket after the
  load, with journald's label.

  Each cell accepts exactly its own denials: both on Fedora 44, systemd-oomd's alone on
  Fedora 45. Any other, or the same one from another service, fails it. So does a journal
  that cannot be read. The probe looks once, when the system is up. Denials at shutdown,
  where the power-off hook runs, are not looked at.

  As on Arch, each ends the session with `systemctl reboot -f`. `kexec-clone-f44-kexec`,
  `kexec-clone-f44-halt`, `kexec-clone-f45-kexec` and `kexec-clone-f45-halt` end it with
  `kexec -f` and `halt -f`. Each must end in a power-off.
- `kexec-clone-f44-stuck` ends the session with `sudo /nails deactivate` while a disk's
  driver hangs in the kernel's power-off. The power-off hook must restart the machine, so
  SELinux must let it open `/proc/sysrq-trigger`.
- In every clone test that enters, a person's account runs `sudo /nails status`
  in the session with the password given to `init --clone`. The Debian tests,
  `kexec-clone-u2404`, `kexec-clone-u2604`, `kexec-clone-arch-deactivate`,
  `kexec-clone-f44-deactivate` and `kexec-clone-f44-stuck` end the session with `sudo /nails deactivate` from
  that account. `kexec-clone-u2604-sb` uses `sudo /nails emergency`. The two tests
  of the quick endings end it by those.
- `kexec-clone-d13-posture` is the Debian cell with power-profiles-daemon and
  UPower on the decoy. In the session it checks the posture. The vendor and
  firmware-setting daemons are masked, the restorers' state directories are on
  tmpfs, and the wake alarm the entry found is kept. It also sets a wake alarm. The
  power-off hook must write to the kernel log, which reaches the session's screen, that it
  cleared it.
- `kexec-clone-d13-chord` and `kexec-clone-f44-plasma-lid` are the quick
  endings on clones. Every clone cell asks that `nails-endings.service` runs,
  and these two end the session with it. The Debian cell sends
  Ctrl+Alt+Backspace twice over QMP to a USB keyboard at a text console. It is
  the guest's only keyboard and stays plugged in through the entry.

  The Plasma cell boots the project's Fedora 44 KDE test image with its desktop logged in.
  It waits up to two minutes for PowerDevil to hold logind's `handle-lid-switch` lock and
  takes the same lock as root where it does not (in the session PowerDevil was not seen to
  start). Only then does it close a uinput lid switch.

  Each sets a wake alarm first. Each must power off within 20 seconds without
  systemd-shutdown, with the program's line that it cleared the alarm on the session's
  screen.
- `nails-kexec/tests/boot_mounts.rs` tests how `activate` reads the decoy's `/boot`
  under lockdown on real mounts (kernel lane). It also tests an idle autofs that must not
  fire (real root, CI's `privileged-mounts` job).
- Two endings stay with the unit tests of `nails-kexec`, since the harness
  cannot place them without a hook in the binary or a race:
  - A signal during the close or between the load and the power-off call. The close takes
    under a tenth of a second, that stretch tens of milliseconds. The tests of `finish`
    pin all three of its cancel checks.
  - The guard killed before `activate`'s last look at it. One killed after that look lets
    the entry go through. The tests run the real start and look against a stand-in guard,
    killed and stopped.
