# Operator guide

> **Required reading before any security-sensitive use.** This guide describes
> what NAILS actually does, organised by *where* each step runs. Following it
> literally should not leave an avoidable trace on the decoy. For the adversary
> model it assumes, read [threat-model.md](threat-model.md); to report a
> vulnerability, see [SECURITY.md](../SECURITY.md). For returned laptops,
> passphrases and backups, read [Advice for you](#advice-for-you).

> **Amnesic decoy first.** NAILS requires a decoy base that keeps no durable
> record of the hidden session. Activation fails closed on a persistent journald
> journal, an active syslog/audit daemon, an enabled audit daemon, tuned
> logging to a file, an armed kdump or unattended-upgrades set to install at
> shutdown. Read
> [decoy-requirements.md](decoy-requirements.md) and set the decoy up before you
> rely on NAILS.

---

## Where each step runs

Every instruction in this guide belongs to exactly one of three places. Keeping
them straight is the difference between a clean session and a decoy that records
what you did.

1. **A separate machine** — creating the hidden volume, building, verifying and
   copying the release onto it. The decoy never sees this work.
2. **Inside the hidden session** — everything after activation's soft-reboot and
   until the session ends in a power-off. The whole root is an overlay whose
   upper is on the hidden volume, so every write lands there, not on the decoy.
3. **The decoy shell** — the plain decoy system, before activation and after
   the decoy boots again. This is the surface a forensic examiner images.

> **Type as little as possible on the decoy.**
>
> - On the decoy you unlock and mount the hidden volume and run `nails check`
>   and `nails activate` (once, before the first session, `nails init`; when
>   needed, `nails recover` or `nails discard`). Do nothing else with the
>   tool there, and do not edit its configuration there either (`nails config
>   set` belongs in the hidden session): do not read `state.json`, and do not
>   name the hidden volume, its mapper, its mount point or the tool in any
>   other command.
> - Type those commands in a shell with history off — see
>   [History off on the decoy](#history-off-on-the-decoy). Activation also kills
>   the decoy's interactive shells, yours included, right before it starts the
>   soft-reboot, so none of them writes the activation command to its history
>   file. Your terminal closes at that point; what activation printed up to then
>   is already on it.
> - Choose neutral names. A mapper called `data` and a mount at `/mnt/data`
>   reveal nothing; `hidden`, `veracrypt`, `tcrypt`, `decoy` or `nails` do.
>   Give the filesystem no label: even a plain one shows in
>   `/dev/disk/by-label` and in the tools that list disks, and `check` warns
>   about any. **Renaming alone is not enough** — the names still
>   surface in sudo logs, the kernel ring buffer, generated mount units and
>   `/dev/disk/by-label` (see [Pre-activation residue](#pre-activation-residue)).

Throughout, `<hidden-root>` is wherever you mounted the hidden volume (the
examples use `/mnt/data`), and the binary lives at `<hidden-root>/nails`. Always
invoke it by its absolute path. A volume that also holds the unreleased kexec
preview keeps the binary at `<hidden-root>/engine/nails` instead, since the
preview's `init` makes `<hidden-root>/nails` its own: read every
`<hidden-root>/nails` and `/mnt/data/nails` below as that path, as
[docs/kexec-preview.md](kexec-preview.md#sharing-a-volume-with-the-engine)
explains.

---

## Where setup happens

Everything NAILS writes goes to the hidden root, so the hidden root must be
storage of its own: a whole device, or a partition that the decoy does not use,
behind LUKS or VeraCrypt where it lies on the decoy's disk (activation refuses a
filesystem straight on a partition of the decoy's disk, and a container file on
any disk). Do not put it on a loop device over a partition of the decoy's disk:
activation does not refuse that yet, but once the write fence is up every write
through it fails. A folder, a btrfs subvolume or a bind mount of a filesystem
the decoy uses, a logical volume or other device stacked on the decoy's own
storage or swap, or an image file on a decoy filesystem is not: everything
written there lands on the decoy's disk, where an examination can find it. Nor
is a network or userspace block device (`nbd`, `ublk`), which a program can
serve from an image file on the decoy's disk, or a ZFS volume, whose pool can
lie there.

Prepare the volume where nothing reaches the decoy's disk:

- **on an external drive prepared on another computer** (recommended): create
  and format the volume there, then attach the drive to this computer, unlock
  and mount it, and run `nails` from it;
- **or from a setup medium**: a live system started from a USB stick on this
  computer, which writes nothing to its internal disk. Tails is one;
  [First install from Tails](install-from-tails.md) shows the first
  installation from it.

`init`, `activate`, `check` and the other commands that write ask the attach
gate first and refuse anything else before they write or probe a single file.
The refusal reads `<root> is not a volume of its own: <reason>. Nothing was
written.` (code `not_separate_volume`, exit 4), names the storage, and says so
too when the running `nails` binary is itself on this computer's disk. A root
with a second filesystem mounted over it is refused with `root_covered`, and
one whose storage cannot be judged with `storage_unjudged`: on an unprivileged
run on a distribution whose `/etc/crypttab` only root can read, or on a root in
a file container (only root can read the loop device's record of where the file
lives), run the command with sudo. A filesystem that shows no disk it stores its data on (an overlay,
FUSE, a network filesystem, a ZFS dataset) is never accepted as storage of its own, and a root whose
data reaches a ZFS volume is never accepted, not even on a filesystem of the decoy's. A decoy `/etc/crypttab` or
`/etc/fstab` line that opens or mounts the hidden volume fails the
`backend-entries` check: remove it long
before the next use and open the volume by hand each time. If the boot mounts
the volume through such a line, the gate refuses it as the decoy's own
filesystem and says to remove the line, unless the line is for `/` or for a
system folder (`/usr`, `/var`, `/home`, `/srv`, `/boot`, `/efi`, `/boot/efi`,
`/nix`, `/opt`, unless the hidden root is that folder or lies above it), which
is the decoy's own line and never one to remove, or the volume is on ZFS (a
dataset or a volume), which the gate refuses as storage it cannot judge. A line the decoy's own boot needs, one
that mounts its root or another of its filesystems or its swap or that opens a
device below one of them, cannot go: the hidden root then lies on the decoy's
own storage, and the check says to put it on storage of its own instead. The
lines only the hidden volume needs still go, and where both kinds are flagged
the check says both.

An encrypted container file on a decoy filesystem only warns in `check`: the
filesystem's journal and copy-on-write snapshots (btrfs, snapper) can keep old
copies of the parts of the container that changed. Activation refuses every
container file on a disk: the filesystem that holds it is mounted when you
activate, so the [write fence](threat-model.md#the-write-fence) counts it as
the decoy's and would have to keep it writable, and that holds for a drive of
its own too. Put the hidden volume on a partition or a whole drive, behind
LUKS or VeraCrypt where that drive holds decoy data. Where that filesystem
lies on an `nbd` or `ublk` device, the container is refused as one on that device, and where it lies
on a ZFS volume, as one on that volume. `--allow-decoy-storage` (on `init`,
`activate`, `check` and `discard`) turns the refusal of the decoy's own storage
into a warning; use it only for storage the gate takes for the decoy's that you
know the decoy does not use (such as a logical volume of its own in the
decoy's volume group), since everything written there lands on it. It turns the refusal of an
`nbd` or `ublk` device into a warning too: use it there only when you know the
program that serves the device keeps the data on storage this computer does not
use, such as another computer. With the flag or without it, activation refuses
a root on a filesystem the decoy has mounted (a btrfs subvolume or a bind mount
of a folder of it, an image file on it), which the write fence would have to
keep writable, though `check` passes such a root with the flag's warning: for
activation the flag is left with a volume of the hidden volume's own stacked
on the decoy's storage, such as a logical volume in its volume group, and with
an `nbd` or `ublk` device. It never covers a folder, a covered root, a root
whose files another mount of its filesystem reaches too (one that neither `/`
nor a line of the fstab makes), storage that cannot be judged (a ZFS volume
among it, wherever the root's data reaches one) or a decoy entry for the
volume, other than the decoy's own fstab lines that its boot mounted at `/` or
at a system folder outside the hidden root (`/usr`, `/var`, `/home`, `/srv`,
`/boot`, `/efi`, `/boot/efi`, `/nix`, `/opt`, a folder below `/var` and
`/.snapshots`) for another part of the filesystem that a root it accepted is
a folder or a subvolume of, while the mount there shows it, and the crypttab
lines its boot opens as LUKS for the LUKS device that filesystem lies on
while the decoy mounts another part of it at `/` or by such a line, as on an
encrypted decoy. A line for that filesystem at any other folder, a line whose
mount is not there (a drive mounted only at a folder bound at the root, say),
a line that mounts the volume itself (a bind line from the root's folder, any
line for a root that is the whole filesystem), a `noauto` crypttab line, one
with `tcrypt-hidden`, `swap` or `tmp`, one that opens the device in plain mode
or as another kind and any other crypttab line still fail `backend-entries`.
On NixOS, `suspicious-nails-reference` still refuses such a root while
`/etc/nixos` names a device that filesystem lies on, as the
`hardware-configuration.nix` of most installs does for `/` and `/home`, and
the flag does not cover it: the check reads the configuration as text and
cannot tell whether Nix uses such a name only for the decoy's own mounts. Its
fix says so. A later release may tell these apart by evaluating the
configuration; until then keep the hidden root of a NixOS decoy on storage of
its own. For such a root the check also refuses a line that names the root's
own folder or subvolume, with the flag or without it.
See
[the attach gate](threat-model.md#the-attach-gate),
[Attaching the drive](decoy-requirements.md#attaching-the-drive) and
[the NixOS decoy requirements](decoy-requirements.md#nixos).

Read this guide on another device, not on the decoy: opening it there leaves
viewer traces such as `~/.lesshst`. The guide ships in the release bundle.

---

## What NAILS does

NAILS runs the hidden session in one OverlayFS over the whole decoy root. The
decoy root is the read-only lower; the writable upper is on the hidden volume.
Activation builds that overlay at `/run/nextroot` and enters it with
`systemctl soft-reboot` (systemd 254 or newer): systemd stops every decoy
program, switches root into the overlay and starts a fresh userspace there. The
hidden desktop, its applications and its services all start inside the overlay,
and after the switch no userspace process can reach the decoy filesystem by any
path. A hidden session never goes back to the decoy. Every ending powers the
machine off, and the decoy boots again from power-on.

The overlay separates *files*, not the machine: the hidden session runs on the
decoy's kernel and shares its network identity (see
[What the hidden environment shares with the decoy](threat-model.md#what-the-hidden-environment-shares-with-the-decoy)).
Activation logs you out: every program closes, and the hidden session starts at
its own login screen. NAILS logs nobody in, but a display manager set to log an
account in automatically logs it in again after the switch, as at boot (see
[Inherited autostart, services and autologin](#inherited-autostart-services-and-autologin)).
The decoy's next boot after the session is an ordinary one.

Two safeguards bracket the session:

- **Pre-activation residue baseline.** Before it builds anything, `nails
  activate` runs the read-only decoy residue scan and writes the result to
  `<hidden-root>/reports/`, then prints a one-line summary: `no known residue`,
  or the number of warnings and critical findings (the notes stay in the
  report). The scan only reads the decoy; the report lives on the hidden
  volume. It is a baseline, so if a later examination finds a trace you can tell
  whether it predated the session.
- **No shell history reaches the decoy.** Right before it starts the
  soft-reboot, activation SIGKILLs the decoy's interactive shells: stopping a
  login session sends its shells SIGHUP, on which bash writes its history, so
  they must be gone first. They die the newest first, as one shell's death can
  hang up the shells started after it (see
  [the flush race](bash-history-forensics.md#the-flush-race)). None of them can
  flush the activation command to a history file. `nails emergency` kills them
  the same way before it powers off. Shells in the hidden session write their history
  into the hidden home, which is in the upper (see [Shell history](#shell-history)).

Hardening the decoy's *own* shell history (environment, symlinks, boot-time
enforcement) is decoy configuration, not something NAILS does at runtime; it is
covered in [decoy-requirements.md](decoy-requirements.md).

---

## How it works

This is the operator's view of the design. Why it takes the whole root, in
short: an earlier design overlaid the running decoy directory by directory and
had to find, restart or kill every process that could still write to it, and a
writer it missed wrote to the decoy without any sign. Here every process of the
hidden session starts inside the overlay, so there is nothing left to find. The
[architecture overview](architecture.md#why-one-overlay-over-the-whole-root)
gives the full reasoning and the price.

**Hidden-root layout.** The hidden volume holds:

| Path | Content |
|---|---|
| `<hidden-root>/nails` | the binary |
| `<hidden-root>/config/` | `nails.toml` and, on NixOS, the hidden module `config/nixos/configuration.nix` |
| `<hidden-root>/nixos/` | on NixOS, optionally a hidden flake, built instead of the legacy configuration; it must import the hidden module |
| `<hidden-root>/root/upper`, `root/work` | the hidden root's upper and its overlayfs work directory |
| `<hidden-root>/root/mounts/<path>/upper` | the upper of each other decoy filesystem that is overlaid (a separate `/home`), named by its systemd path escape |
| `<hidden-root>/root/cache` | the Nix evaluation cache used while the hidden system is built |
| `<hidden-root>/logs/`, `state.json`, `reports/` | the log, the recorded state and the residue reports |

Keep all of it `root`-owned on the hidden volume.

**Activation, step by step.** `nails activate` runs on the decoy:

1. It runs the pre-flight checks, among them `platform` (the host is one NAILS
   supports; a Debian, Ubuntu or Fedora release it has not been tested on
   warns, and so does a Fedora edition other than Cloud),
   `lsm-status` (it names the Linux Security Modules the kernel runs; where
   SELinux runs, its policy must be the targeted one, NAILS must run
   unconfined, the disk guard of `[session_mounts] read_only` in a domain the
   loaded policy grants every operation the check asks about (not its rules
   for single `ioctl` numbers, nor the labels a relabel of `/run` gives the
   guard's files), and permissive mode warns, as does a Fedora host where
   SELinux does not run,
   see [the decoy
   requirements](decoy-requirements.md#fail-closed-activation-is-refused)),
   `systemd-version` (254 or newer), `kernel-version` (Linux 6.1 or newer,
   read from the kernel without starting a program: NAILS changes mounts
   with `mount_setattr`, which Linux 5.12 added; an older kernel than 6.1,
   or a release it cannot read or tell the version of, fails it, naming the
   running release and the floor), `soft-reboot-units` (the units that
   implement `systemctl soft-reboot` are installed), `decoy-root` (the decoy
   root is on a block device: a RAM root is not supported), `session-state` (no
   session and no leftovers of an interrupted one), `shutdown-inhibitors` (no
   program blocks shutdown: one that does, such as a package or firmware
   update, is in the middle of something the switch would cut short; a logind
   that does not answer whether one does fails it too, unless PID 1 says
   logind does not run), `unattended-upgrade-run` (no daily unattended-upgrade
   run is in progress, which the switch would make unattended-upgrades'
   shutdown helper stop and log on the decoy disk, nor `apt-daily.service`,
   whose download run can take the same lock as the switch begins; try again
   in a few minutes, see
   [the decoy requirements](decoy-requirements.md#unattended-upgrades)),
   `fstab-policy`,
   `kernel-modules` (no hidden session deleted or replaced the running
   kernel's module tree or its index; it only warns, see
   [below](#copy-up-cost-and-shadowed-decoy-updates)), `package-drift`
   (hidden sessions' package database still follows the decoy's; it only
   warns, see [below](#package-changes-in-hidden-sessions)),
   `hidden-volume`, `upper-fs-capability`,
   `backend-entries`, `suspicious-nails-reference` (NixOS: nothing in the
   decoy's `/etc/nixos` names the hidden volume's device, mount point or the
   storage it is on, opens its mapping, or names NAILS; [the decoy
   requirements](decoy-requirements.md#nixos) list each form), `backend-detect`,
   `backend-encryption` (the hidden volume has encryption of its own; it only
   warns, see [the backends](backends.md#encryption-in-preflight)),
   `outer-volume` (no other VeraCrypt or TrueCrypt mapping of the hidden
   volume's storage, such as its outer volume, is open read-write; it only
   warns, see [the backends](backends.md#outer-volume-in-preflight)),
   `backend-partition-type` (on a disk the decoy boots from, the hidden
   volume's partition has no type systemd mounts or uses as swap, even where
   the decoy masks the generator that does, see [the
   backends](backends.md#partition-type-in-preflight)),
   `storage-readiness`, `swap`,
   `memory-wipe`, `sleep-policy`, `decoy-persistence`, `inherited-autostart`,
   `incremental-history-flush` and `space`. `nails check` runs the same checks
   and leaves no file and no mount behind, but in two rare cases (see
   [What `check` touches](#what-check-touches)).
2. It snapshots `/run` and writes the session plan to `/run/overlay-runtime`,
   together with a RAM copy of the binary and the configuration, and a copy of
   libmount's `utab` with the mount table lines of the mounts it names.
3. It mounts the root overlay at `/run/nextroot`: the decoy root, read-only, as
   the lower; `<hidden-root>/root/upper` as the upper.
4. On NixOS with a hidden configuration it builds and activates the hidden
   system (see below).
5. It applies the **fstab policy** to every filesystem the hidden systemd would
   mount from the decoy's fstab:
   - the ESP and `/boot` filesystems are bound read-only, so nothing in the
     hidden session rewrites `loader/random-seed`, `grubenv` or a boot entry;
     the units that write there at every start
     (`systemd-boot-random-seed.service`; GRUB's `grub-common.service` on
     Debian and Ubuntu 24.04, `grub2-common.service` from Ubuntu 26.04 and
     `grub-initrd-fallback.service` on Ubuntu) are masked in the hidden
     session, so they do not fail there, and run as usual on the decoy;
   - a filesystem mounted read-only in the decoy is bound read-only;
   - every other mounted local filesystem (a separate `/home`, `/var` or
     `/nix`) gets an overlay of its own, with its upper under
     `<hidden-root>/root/mounts/`;
   - swap, local filesystems that are not mounted now, network filesystems and
     overlay entries that are not mounted now but have their upper on a disk
     are kept off, so the hidden systemd never activates them: masked in
     `/run`, or skipped where a boot target requires them (an entry without
     `nofail`), so that `local-fs.target`, `remote-fs.target` and `swap.target`
     are still reached. An entry a target requires whose device is not there
     is masked, and activation warns that the hidden session will not reach
     that target. In the session `nails status` lists these units, skipped or
     masked, with why;
   - an entry whose mount point is the hidden root or lies below it, `noauto`
     or not, refuses the activation: the hidden systemd would mount it over the
     hidden volume or inside it. Mount the hidden volume where the decoy
     mounts nothing.
   - a `noauto` entry of a local filesystem that is not mounted now is
     masked, with its automount, whatever pulls it in: a unit outside the
     fstab that pulls in its mount (a mount unit with `Requires=` on it that a
     boot target wants, say) would have the hidden systemd mount the disk
     read-write. Masked, the disk is mounted for none of them: a unit that
     requires the mount by name (`Requires=`) cannot start in the hidden
     session, and systemd 260.5 started one that requires it by a path
     (`RequiresMountsFor=`, a mount point below it) without the mount.
     Where NAILS reads that a boot target requires the mount through a unit
     the boot starts (an entry that needs it, below, or a mount unit linked
     in a target's `.requires` directory), the entry is kept off as one the boot
     mounts: skipped where its device is there, masked with a warning where
     it is not. Where NAILS does not read the pull, a unit that requires the
     mount by name does not start, and a target that requires that unit is not
     reached, with no warning. The
     `noauto` entries of the fstab a hidden NixOS generation brings get the
     same mask, as NAILS cannot tell their disks from the decoy's. Each option is
     read by its name as systemd's fstab generator reads it:
     `noauto,auto=1` is mounted at boot and `noauto,x-systemd.automount=0`
     on access, and both are kept off as above. A `noauto` entry with an
     option outside the lists `backend-entries` reads a plain line by
     (see [decoy-requirements.md](decoy-requirements.md#attaching-the-drive)),
     one of them in another form, or an option with a backslash or a quote,
     is masked, and `nails check` names the option. A `noauto` entry for
     `/usr` is kept off like any entry the boot mounts, as systemd mounts
     `/usr` whatever `noauto`, `nofail`, `x-systemd.automount`,
     `x-systemd.wanted-by=` and `x-systemd.required-by=` say, and its target
     requires it; and so is a `noauto` entry, masked as above or kept off for
     another reason, whose mount another entry the boot starts needs, where
     that entry is left to the hidden systemd or put in place: a tmpfs
     mounted on a directory of it, an entry with its path as its source, or
     an entry that names its path with `x-systemd.requires-mounts-for=` or
     `x-systemd.wants-mounts-for=`, or its mount or path with
     `x-systemd.requires=` or `x-systemd.wants=`, as systemd has that entry's
     unit require or want the `noauto` mount. Every such entry counts, and
     where a boot target requires one, or may, the `noauto` mount is
     skipped, or masked with a warning where its device is not there. The
     warning says that the target will not be reached where an entry names the
     mount with `x-systemd.requires=`, and that it may not be reached where the
     entries require it only as the mount for a path (a mount point below it, a
     source, `x-systemd.requires-mounts-for=`): systemd 260.5 started a tmpfs
     below a masked mount, and one naming it with
     `x-systemd.requires-mounts-for=`, without the mount. Where a mount, swap
     or automount unit linked in a target's `.requires` directory names the
     mount with `Requires=`, `BindsTo=` or a link in a `.requires`
     directory, itself or as the last step of a chain of requirements NAILS
     reads (through a service, say), or the entry's own unit
     is linked there, the warning says that the target will not be reached
     all the same.
     `nofail` with any value counts as `nofail`. An entry kept off that gives
     an option of systemd's own (`x-systemd.`, `x-initrd.`) whose effect on
     what its units pull in NAILS does not read, or one with a backslash, is
     masked rather than skipped, and activation warns that the hidden session
     will not reach the target that requires it. A backslash anywhere in an
     entry's options means NAILS cannot read them as systemd does, which
     keeps a comma after a backslash in an option and reads `\054` as one.
     So the warning for such an entry kept off, other than one for `/usr`,
     says that the target may require it, whatever `noauto`, `nofail` or
     `x-systemd.wanted-by=` NAILS reads on it. Such an entry that needs a
     `noauto` mount counts as one a target may require, never as one it
     surely requires, though an entry that surely requires such an entry
     still requires it, with what that entry names before its first option
     with a backslash. A quote does not change how systemd splits the
     options, so it keeps the skip. An overlay entry that gives `upperdir`
     more than once, or with no value, is kept off.

   An activation without a build (`--overlay-only`, and on Debian and Ubuntu
   every activation) applies the same policy to the fstab the hidden session
   runs with, the hidden `/etc`'s: on NixOS the one the last activation of the
   hidden system wrote, unless you wrote a file in its place in a session, and
   elsewhere one you wrote in a hidden session. Each line of it that the
   decoy's fstab does not hold is decided as above, with one difference: a line
   at or below the hidden root is kept off with a warning instead of refusing
   the activation, so the session you enter to remove it still starts. Remove
   it there: from the hidden NixOS configuration, then rebuild, or from
   `/etc/fstab` where a session wrote the line there. A hidden fstab that
   cannot be read refuses the activation, and so does one with a line that
   the hidden systemd may read otherwise than NAILS, such as one with a
   no-break space in its mount point
   (see [configuration.md](configuration.md#what-the-session-covers)).

   The decoy's own mount, swap and automount units that a boot target links
   in its `.wants` or `.requires` directory outside the fstab (a NixOS
   `systemd.mounts` unit, the GPT auto-generator's ESP) get the same
   decisions. zram-generator does not run in the hidden session, which runs
   without its zram swap. The decoy's next boot sets its zram swap up
   again. Any other zram swap unit stays on in the hidden session as
   RAM-only swap while its zram device has no backing device, and is kept off
   like disk swap when it has one. A mount unit that only another unit pulls in is not
   decided: the hidden systemd mounts it as the decoy's would, and the session
   watcher alerts on its read-write mount. A mount or automount unit of the
   hidden system's own that a boot target links at or below the hidden root
   refuses the activation as well, with a build or without one.

   Whatever the fstab says, the hidden session also masks
   `systemd-remount-fs.service` and `systemd-growfs-root.service`, which fail
   there or do nothing: the root filesystem they remount and grow is the root
   overlay in the hidden session. It masks systemd's GPT auto-generator as
   well, so the generator mounts no partition the fstab does not list, and
   zram-generator, so the hidden session runs without zram-generator's swap. The full
   table is in [configuration.md](configuration.md#what-the-session-covers).

   `nails check` lists the decision for each entry and each unit it reads.
6. It binds `/run` and the hidden volume into the next root (the hidden volume
   appears at the same path in the hidden session) and checks the init the way
   PID 1 will, so a broken tree is refused before the switch instead of freezing
   the machine.
7. It installs the transition step (`systemd-soft-reboot.service`, written
   whole as a runtime unit in `/run/systemd/system.control`, which PID 1 reads
   before `/etc/systemd/system`) and prints its result. While a program
   holds a shutdown block inhibitor (a package or firmware update in the
   middle of its work), or logind does not answer whether one does, it stops
   here: activation fails with the reason, takes down the next root and
   removes what it set up in `/run`, as a cancel does (below), with the
   decoy's shells and every other program left as they were.
   It stops here too while a daily unattended-upgrade run is in progress
   (`apt-daily-upgrade.service` or `apt-daily.service` active, or a process
   holding `/run/unattended-upgrades.lock`), looked at once more right before
   logind is asked, as one can start while the entry is prepared.
   Otherwise it kills the decoy's interactive shells and soft-reboots the way
   `systemctl soft-reboot` does, through logind. logind first tells the
   programs that wait for its shutdown signal that the system is going down
   and waits for them, as at an ordinary shutdown, for at most
   `InhibitDelayMaxSec=` (5 seconds by default; unattended-upgrades on Debian
   and Ubuntu raises it to 30). unattended-upgrades' shutdown helper is one of
   them: stopped without that signal, it writes a line to its log in
   `/var/log/unattended-upgrades` that an ordinary shutdown does not. On the
   signal it stops a run it finds in progress and logs that, and with
   `Unattended-Upgrade::InstallOnShutdown` on it installs the pending updates,
   at every activation as at every shutdown; the pre-flight checks refuse both
   ([decoy requirements](decoy-requirements.md#unattended-upgrades)).
   Activation stays
   until PID 1 holds the soft-reboot's job: until then `status` shows it
   activating and `recover` leaves it alone, and the decoy's desktop runs on,
   so activation keeps killing every interactive shell opened meanwhile
   (within about a tenth of a second after it starts), and kills them once
   more when PID 1 holds the job. A terminal you open on the decoy in that
   time closes again as soon as its shell is killed. When logind refuses
   the soft-reboot, or
   drops it (`shutdown -c`), or PID 1 refuses it when logind's delay ends,
   nothing is queued: activation fails with the reason, takes down the next
   root and removes what it set up in `/run`. A soft-reboot dropped or refused
   that late was refused after logind's signal, so it is not free of traces:
   every program that waited for the signal has acted on it.
   unattended-upgrades' helper has sent an
   upgrade it found running SIGTERM and logged `Unattended-upgrade in progress
   during shutdown` on the decoy disk, and has exited until the next boot. When
   logind still holds the soft-reboot past its delay, activation drops it and
   fails (systemd 257 and newer) or, where logind cannot drop it (systemd 256
   and older), enqueues it with PID 1 directly, as logind would. It waits out
   at most 120 seconds of logind's delay, and 10 more for logind and PID 1:
   with `InhibitDelayMaxSec=` above 120 and a program that holds the switch
   back that long, activation fails at 130 seconds on systemd 257 and newer,
   and on 256 and older the direct soft-reboot stops that program, so
   unattended-upgrades' helper then writes its stop line after all. A second
   runtime drop-in clears the
   stop command of `blk-availability.service`, which Debian's and Ubuntu's
   lvm2 package enables: its `blkdeactivate -u` would unmount the hidden volume
   below `/run/nextroot` during the switch. Debian's copy of that unit has no other command, so the drop-in
   also gives it a start command that does nothing; without one, systemd would
   refuse to load the unit. Another makes a switch that hangs until
   `soft-reboot.target`'s job timeout (30 minutes) power the machine off, in
   place of the forced switch that would skip the transition step (see "The
   switch stops halfway" under [Specific situations](#specific-situations)).
   It sets that by force, `JobTimeoutAction=poweroff-force`: systemd skips a
   plain `poweroff` there, as the switch's shutdown is under way. It stays
   for the whole session, or until the activation is undone, and covers every
   soft-reboot in that time, one you start by hand in the hidden session
   included. The activation refuses when, once loaded, the timeout would not
   power the machine off: a drop-in of the decoy's that sorts after it sets
   the action again, service watchdogs are off (PID 1 then takes no action at
   a job timeout), or `JobTimeoutSec=infinity` turns the timeout off. Its own
   reload sets service watchdogs to what the kernel command line says, and
   with systemd 257 and older the `SystemdOptions` EFI variable
   (`bootctl systemd-efi-options`), as every reload of PID 1 does, so they are
   off then only where one of those turns them off with
   `systemd.service_watchdogs=`: remove it there and boot again. The
   activation also refuses where `soft-reboot.target`'s job timeout is longer
   than systemd's own 30 minutes. It refuses where PID 1 loads the
   transition's unit from another file of that name (one in
   `/etc/systemd/system.control`), or with a drop-in that makes a setting
   other than `TimeoutStopFailureMode=` (Fedora ships one with that setting
   for every service). It reads a drop-in's lines as systemd does: a carriage
   return or a NUL ends a line as a newline does. It refuses where
   `shutdown.target`, `umount.target` or `final.target` has a job timeout no
   longer than the switch's, whose end would fail the switch before its
   power-off. It refuses where `soft-reboot.target`, the transition's unit or
   one of those targets requires, needs active or binds to a unit that is not
   active or has a job queued (a link in a `.requires/` directory counts too),
   or conflicts with any unit: a start or a stop of that unit that fails would
   fail the switch before the transition step runs, with no power-off. And it
   refuses where a unit has an action that would switch at once past the
   transition step (`soft-reboot-force`) or end the switch in a forced reboot,
   kexec or halt instead of a power-off (`reboot-force`, `reboot-immediate`,
   `kexec-force`, `halt-force`, `halt-immediate`), each of which leaves the
   hidden volume's key in RAM, and PID 1 could take that action during the
   switch: the unit runs, so its stop at the switch can fire it, or PID 1 may
   start it then by itself. The check does not work out which of those
   starts PID 1 keeps; it counts every start but one kind, and not every
   restart (see the limits below). The switch's own start of
   `soft-reboot.target`, a start of a unit with a job queued, what a unit names
   in `OnFailure=`, `OnSuccess=`, `Upholds=` or `Triggers=` (a timer that
   elapses, a unit that fails), and a restart of a unit that runs (`Restart=`,
   or an exit status in `RestartForceExitStatus=`) count whatever the unit's
   state, and each pulls in what its unit requires, wants, binds to, upholds,
   triggers or starts when it fails or succeeds, and so on through every unit
   pulled in so. A start pulled in counts as dropped, with what only it would
   pull in, only where its unit is active, reloading or refreshing and
   conflicts with `shutdown.target` or `umount.target`, which the switch
   starts: inside the switch's own transaction PID 1 deletes such a start. A
   start of any other unit that is active counts, as PID 1 keeps one where a
   stop job of that unit joins it in the switch and is merged away. systemd
   skips the plain actions
   while a shutdown runs, and a job timeout's action never fires on a unit
   without a job timeout. A unit that does not run, and that nothing starts
   during the switch, passes whatever its name: systemd's reboot, kexec and
   halt units, and its measured boot steps (`systemd-pcr*`) where the machine
   did not boot measured, as what wants them (`sysinit.target`, and a mount
   that conflicts with `umount.target`) conflicts with one of those two
   targets itself. The root mount conflicts with neither: where it wants
   `systemd-pcrfs-root.service` (systemd's GPT auto-discovery mounted the
   root, or the root's fstab line has `x-systemd.pcrfs`), the check refuses
   that step even where the machine did not boot measured. Where it booted measured, systemd 258 and newer run
   its measured boot steps with `FailureAction=reboot-force`
   (`systemd-pcrphase.service`, `systemd-pcrphase-sysinit.service`,
   `systemd-pcrmachine.service`, `systemd-pcrfs-root.service` and
   `systemd-pcrfs@*.service` among them, and in systemd 259 and 260
   `systemd-pcrnvdone.service`; from systemd 261 on that one and
   `systemd-pcrosseparator.service` run only in the initrd, never on the
   booted decoy), and the two `systemd-pcrphase` units extend the TPM again
   at their stop. A `systemd-validatefs@*.service` that runs, for a partition
   systemd's GPT auto-discovery mounted or a mount with
   `x-systemd.validatefs`, has `FailureAction=reboot-immediate`. The check
   refuses each such unit that runs, whether or not its stop can fail, one
   unit at a time: the refusal names the unit, and a drop-in of that unit that
   sets the action to `poweroff-force` lets the activation go on.
   `systemctl edit --runtime <unit>` keeps that drop-in in `/run` for one boot
   and the drop-in writes nothing to the decoy disk; `systemctl edit <unit>`
   writes it there (see [the decoy requirements](decoy-requirements.md)). The
   editor `systemctl edit` opens may still keep history on the decoy disk (vim
   keeps the file's name in `~/.viminfo`), and the shell or sudo may record the
   command line; systemctl 262 has `edit --stdin`, which avoids the editor. The
   check does not judge a start that comes from outside the switch: one a
   program or a person asks for during the switch (`systemctl`, a D-Bus
   activation, a connection to a socket that starts a unit for each,
   Ctrl+Alt+Del, a filesystem mounted by hand), and one a device's uevent asks
   for through its udev property `SYSTEMD_WANTS` (a device plugged in, or one
   that changes). Where the unit such a start reaches has such an action, it
   can still end the switch in a forced reboot, kexec or halt with the hidden
   volume's key in RAM. The check also has these limits. An active unit that
   conflicts with `shutdown.target` or `umount.target` has its pulled-in start
   deleted only inside the switch's own transaction: a start PID 1 makes in a
   transaction of its own before the switch's jobs are queued (a timer, a
   restart) is dropped as done already, and what it pulls in can still start. A
   restart of a unit that does not run when the entry asks, but is started and
   fails during the switch, can restart units bound to it (`PartOf=`,
   `Requires=`, `Requisite=`, `BindsTo=`), and what those pull in is not
   counted. `OnFailureJobMode=flush` or `OnSuccessJobMode=flush` on a unit that
   fails or succeeds during the switch cancels the switch's jobs, and the
   switch ends without its power-off: the check does not read those job modes.
   A required unit that is up when the entry asks, then fails and is restarted
   by PID 1 during the switch, can fail the switch's jobs, and the switch ends
   without its power-off. And the check reads each unit's state as PID 1 lists
   it when the activation asks, not as the switch leaves it. The activation
   asks PID 1 all of this again after its last reload, which loads what a
   decoy process wrote while the hidden root was built. The transition step itself
   powers off where it runs outside PID 1's mount namespace. The unit and
   these drop-ins live in `/run`: a rollback removes them, and the power-off at
   the session's end clears them with the rest of RAM. Ctrl+C (or a
   SIGTERM) up to this point cancels the activation: it stops at the next step,
   takes down the next root and removes what it set up in `/run` (the runtime
   files, and the drop-ins and masks there), and the command exits with status
   130. A step that runs a program to its end, such as the hidden system's
   activation, finishes first. What the activation wrote to the hidden volume
   stays there, such as its log, the residue baseline in
   `<hidden-root>/reports/`, what the entry wrote into the upper, and the
   parts of the hidden NixOS system its build had finished, which the next
   activation uses rather than building them again. Where the attach gate
   found the hidden root a volume of its own, with no warning, the activation
   has written nothing to the storage the decoy uses, and the notice says so:
   `Activation cancelled. It wrote nothing to this computer's disk.` Once the
   entry of an activation that builds a hidden NixOS system had begun, a
   second line follows:
   `Anything already built stays on the hidden volume for the next activation.`
   Where the gate warned about the hidden root, the activation's writes went to
   that storage, and the notice says only that they stay:
   `Activation cancelled. What it wrote to the hidden volume stays there.` On
   storage you allowed with `--allow-decoy-storage`, it says that what the
   activation wrote there stays.

**The hidden NixOS system.** Activation builds the hidden toplevel into the
next root's store (`nix build --store /run/nextroot`) from the first of:

1. a flake given with `--nixos-flake` or `nixos_flake`, unless it is the
   decoy's own `/etc/nixos` or a directory below it, which is refused while
   `/etc/nixos` holds a flake. Directories count by what they are, their
   device and inode, so a link to `/etc/nixos` and a bind mount of it
   (impermanence's `/persist/etc/nixos`) count too. The reference is read
   as a local path, a `path:` reference or a URL whose transport is a local
   file (`git+file:`, `hg+file:`, `file:`) with no authority or an empty
   one, also percent-encoded (`path:/etc/%6Eixos`), with a query
   (`?ref=main`), a `dir` parameter (`path:/etc?dir=nixos`) or through the
   repository's `.git` directory (`git+file:///etc/nixos/.git`), and as the
   path relative to the working directory that Nix reads a reference it
   cannot parse as a URL as (`git+file://../../etc/nixos`,
   `github:/../../etc/nixos`). Each reading counts as written, its links and
   `..` resolved by the kernel as Nix resolves a path and `git+file:`
   (`/var/run/../etc/nixos`, where `/var/run` is a link to `../run`), and
   with `.` and `..` applied by the text as Nix applies them to `path:`
   (`/etc/nixos/x/..`). Besides a local path or URL, only a plain remote
   reference passes (`github:owner/repo`, `git+https://example.org/repo`):
   any other reference is refused whatever it names, among them a local URL
   with an authority, a scheme Nix does not take (`a_b:x`) and a registry
   alias (`flake:nixos-config`, or a name alone such as `nixos-config`,
   which the check takes for a relative path without `./`). A remote URL
   with a trailing slash, a percent-escape, an IPv6 host or a
   `user:token@` in it is no plain one and is refused too. Other spellings
   are not recognised, so the refusal does not catch them, among them a git
   directory of its own that holds the decoy's flake
   (`git+file:///var/lib/cfg.git`) and `git+ssh://localhost/etc/nixos`,
   which reaches the decoy's `/etc/nixos` through an SSH login to the
   machine itself. Name the hidden flake by its absolute path or a plain
   URL;
2. a flake in `<hidden-root>/nixos`, built for this machine's hostname. A link
   there to `/etc/nixos` or a directory below it, or a bind mount of it, is
   the decoy's own flake by device and inode and refused the same way, and
   an error looking at either flake, other than a missing `flake.nix`,
   refuses too;
3. the legacy configuration: the decoy's `/etc/nixos` plus the hidden hardware
   configuration `init` placed in `<hidden-root>/root/upper/etc/nixos/`, which
   imports the hidden module `<hidden-root>/config/nixos/configuration.nix`.

Only the legacy configuration imports the hidden module by itself. A flake must
import it, or the hidden system lacks its settings (`system.autoUpgrade` forced
off, no shell history file) and whatever you added there, such as the [panic
switch](#panic-switch); the build runs with `--impure`, so a flake can import
it by its absolute path. A decoy whose `/etc/nixos` holds its own flake is
refused unless one of the first two applies: a build
of the decoy's flake reads only the decoy's files, so neither the hidden module
nor the hidden hardware configuration (the decoy's without its swap) would be
part of the hidden system. Give such a decoy a self-contained hidden flake:

1. Enter a hidden session with the decoy's own system:
   `sudo /mnt/data/nails activate --overlay-only`.
2. There, `/etc/nixos` shows the decoy's `configuration.nix` beside the hidden
   hardware configuration (`hardware-configuration.base.nix` is the decoy's
   without its swap). Copy what the hidden system needs into
   `<hidden-root>/nixos` and write a `flake.nix` there that builds this
   machine's hostname from those copies and imports the hidden module
   `<hidden-root>/config/nixos/configuration.nix` by its absolute path.
3. Lock it there with `nix flake lock`. Activation never updates `flake.lock`,
   so it must exist.
4. Build it there before you rely on it:
   `sudo nixos-rebuild build --flake <hidden-root>/nixos#<host> --impure`.
   `<host>` is the decoy's hostname, the configuration activation builds (in
   a session that uses the network-identity module, `hostname` prints the
   hidden name instead), and `--impure` lets the flake import the hidden
   module by its absolute path. `test` in place of `build` also applies it to
   the running session.
5. Deactivate. The next activation builds the hidden flake.

Never write or lock the flake on the decoy: the editor's state, root's
`~/.cache/nix` and the nixpkgs the lock fetches would land on the decoy disk.
Keep it self-contained, too. A flake that imports `/etc/nixos/configuration.nix`
by its absolute path reads the decoy's own files at every activation, which
updates their access times on a `relatime` decoy, and its
`./hardware-configuration.nix` is then the decoy's, swap included. `nails check`
names the choice under "NixOS profile". The build reads the decoy store through
the lower and writes every new path, the Nix database included, into the upper;
nothing reaches the decoy `/nix`.

Right after the build, activation decides the fstab the hidden toplevel brings
by the [fstab policy](configuration.md#what-the-session-covers). A line the
policy refuses, such as one that mounts a disk below the hidden root, refuses
the entry before anything runs from the build. To remove it, enter with
`--overlay-only`: if the last activation's `/etc/fstab` has the line too, that
session keeps it off and warns of it.

Before it activates the toplevel, activation **copies the hidden system's
whole closure onto the hidden volume**: every store path the hidden toplevel
needs that is still read from the decoy store is copied up into the store
overlay's upper (`<hidden-root>/root/upper/nix/store`, or
`<hidden-root>/root/mounts/<store>/upper` when the decoy store is a separate
filesystem). The decoy can then garbage-collect or rebuild its own store
between sessions without breaking the hidden system: a path it deletes leaves
the lower only. The copy reads the decoy store through the read-only lower and
never writes it. It costs space and time once: the first entry copies the whole
closure (several GB for a desktop, minutes on a slow or encrypted backend; the
activation reports the megabytes copied every 15 seconds and the total time at
the end), later entries copy only the paths that are new
to the closure, which `<hidden-root>/root/store-kept` records. Activation is
refused before it copies anything when the hidden volume lacks the space.
Before the build, `nix-store --verify` also drops from the hidden store
database the paths the decoy deleted since the last session, so the build
realises them again instead of trusting them. What is not kept: store paths
only the hidden session's own profiles or results use (a `nix profile install`
in the hidden session); install them through the hidden configuration to keep
them. Building a changed hidden configuration after the decoy collected its
garbage may need build inputs that are gone; without a binary cache that build
fails, and the entry is refused and rolled back.

It then runs the toplevel's activation chrooted into the next root with a private
`/run`, in a process group of its own that a Ctrl+C on the terminal does not
reach, and the transition step repoints `/run/current-system` only after every
decoy unit has stopped, so PID 1 executes the hidden systemd against the hidden
`/etc`. The activation points the running kernel's module loader, hotplug
helper and firmware path at the hidden system's store, and so does a
`nixos-rebuild test` in a session entered without a build; every entry records
the decoy's values first, and an entry rolled back or recovered writes them
back. A session ends in a power-off, which ends the kernel that holds them. No bootloader is installed and no system profile changes. The hidden
toplevel must run on the decoy's kernel: the kernel modules come from
`/run/booted-system`. `--overlay-only` skips the build and enters with the
decoy's own system plus the hidden `/etc` and home, whose fstab activation
decides as in step 5 above.

**Debian and Ubuntu.** The same root overlay, with no build step: the hidden
configuration is whatever the upper's `/etc` holds. Change it from inside the
hidden session like any system configuration. Activation decides the upper's
`/etc/fstab` as in step 5 above.

**How a session ends.** A hidden session never goes back to the decoy. The
kernel that ran it holds its traces: in memory, in its kernel log, in its
network state, in its process counter and in `/run`. A decoy started again on
that kernel would take them in. So every ending powers the machine off:

- `nails deactivate` refuses while a program blocks shutdown, or while logind
  does not answer whether one does (`emergency` does not wait for it).
  Otherwise it records the state as inactive and asks PID 1 for
  `poweroff.target`. The orderly shutdown stops every hidden program, unmounts
  every filesystem, removes the device-mapper devices and powers off. It needs
  no session plan. `--poweroff` is still accepted, for scripts, and changes
  nothing.
- `nails emergency` kills every hidden program and powers off, or reboots fully
  with `--reboot` (see [What emergency does](#what-emergency-does)).
- The backend watcher's automatic emergency and the sleep guard's `teardown`
  mode power off. So does the window's Emergency control, unless you set it to
  a full reboot.
- A switch that hangs until the job timeout of `soft-reboot.target` powers off
  (see "The switch stops halfway" under [Specific situations](#specific-situations)).
- The last step before the switch into the hidden session powers off when it
  cannot do its work. Three cases let the switch go on: no session plan in
  `/run` (NAILS staged nothing in this boot), a plan armed for nothing with
  nothing at `/run/nextroot`, and a `/run/nextroot` that nobody armed, which
  the step detaches, but only when nothing stays mounted there. Everything else
  powers off: a plan or a mount table it cannot read, an arming that expired,
  a required part of its work that fails, a detach that leaves something
  mounted. A step that exits with an error, dies or whose program cannot be
  run powers off too: its unit sets `FailureAction=poweroff-force`. A step
  that never starts at all, because a setting of the decoy's fails a target
  the switch requires, does not (see the limits in the threat model).

So a failed entry leaves the machine off, not at the decoy's login screen.
Nothing on the screen says why. Before it powers off, the step keeps the reason
on the hidden volume, and `nails status` shows it once the volume is open again
(see "The switch is refused" under [Specific situations](#specific-situations)).
After every ending, the decoy boots again from power-on, as after any other
power-off. Leave the machine off for a few minutes before you hand it over.

**What a session leaves.** On the decoy disk, none of the hidden session's
files. The decoy's shutdown before the entry writes what an ordinary shutdown
writes: the random seed, a wtmp record, the journal if it is persistent. The
power-off that ends the session unmounts the decoy root, and that writes the
ext4 superblock of the decoy root and a block of its journal, as any shutdown
does. The next start is an ordinary boot. With the ESP read-only in the hidden session,
`loader/random-seed` changes only when the decoy itself starts. The kernel that
ran the session ends with the power-off. So the decoy never takes over the
session's kernel ring buffer, its journald sockets, its network state, its
process numbers or its files in `/run`, and `SoftRebootsCount` and the boot ID
start from a cold boot. RAM keeps data for a while after the power-off (see
[Cold-boot and running-memory attacks](#cold-boot-and-running-memory-attacks)).

**Limits.** These are known and not closed:

- A machine that powers off on a failed entry or a failed check shows no
  reason on the screen. `status` reads it from the hidden volume once the
  volume is open again. A failure before the plan can be read keeps no reason.
- `systemctl --force soft-reboot` typed in the hidden session while a tree is
  at `/run/nextroot` skips every unit and the last step: PID 1 switches
  straight into the tree. NAILS cannot stop a root user from doing that.
  Nothing of NAILS does it.
- The drop-in, the guards and the masks live in `/run`. A root user in the
  hidden session can remove them, and a soft-reboot then runs without the
  last step.
- On the decoy, a NAILS tree at `/run/nextroot` whose runtime directory
  someone deleted by hand is entered like any other tree there. NAILS itself
  never removes that directory without detaching the tree first. In a hidden
  session every soft-reboot powers off, with the plan or without.
- RAM keeps data for a while after the power-off. Leave the machine off for a
  few minutes.

**Swap the binary only while inactive.** Replace the binary, flake or config on
the hidden volume only when no session is active. Never stage any of them on the
decoy, even briefly — see [Keeping NAILS off the decoy](#keeping-nails-off-the-decoy).

### Trusted computing base

NAILS runs as `root` and replaces the running userspace, so everything it loads
at activation is part of root's trusted computing base (TCB): the binary, its
config, and the hidden flake and `configuration.nix` it builds and enters. Keep
all of these on the hidden volume, `root`-owned, and treat their integrity as a
precondition for every run.

- **Root integrity is assumed.** NAILS performs no runtime self-integrity check
  and cannot detect a modified binary, config or flake while it runs. A root
  that is already compromised, or a hidden backend written to while it was
  unlocked, is outside the threat model. Protect the hidden volume's
  confidentiality and integrity at rest (strong passphrase, trusted hardware, no
  shared write access).
- **No unauthenticated or remote backends.** The flake, configuration and binary
  must come from storage you control and have verified. Building a
  configuration fetched from an unauthenticated source or a remote builder you
  do not trust is unsupported. NAILS gives root child processes a fixed,
  root-owned tool search path and a cleared environment so the caller's `PATH`
  and Nix settings cannot redirect which binaries run; do not reintroduce that
  exposure by pointing the backend at untrusted inputs.

---

## Standard vs emergency vs recover

NAILS has three ways to end or clean up a session. `deactivate` and `emergency`
run in the hidden session and end it with a power-off. `recover` runs on the
decoy and removes what an interrupted activation left.

| Action | `deactivate` (standard) | `emergency` | `recover` |
|--------|-------------------------|-------------|-----------|
| Runs in | the hidden session | the hidden session (or the decoy, see below) | the decoy |
| Hidden programs | stopped in order by the shutdown | killed at once (`cgroup.kill`), all but the emergency command itself and the service manager's own units ([below](#what-emergency-does)) | — |
| Hidden backend | closed by the shutdown, or ended with the power | closed by the shutdown, or ended with the power | — |
| Ends at | off | off (`--reboot`: a full reboot) | the decoy, unchanged |
| Detaches a leftover `/run/nextroot` and removes `/run/overlay-runtime` and the drop-in | — | on the decoy: Yes | Yes |
| Gives the decoy's mounts an interrupted activation left `noatime` their own access-time mode back | — | on the decoy: Yes | Yes |
| Reads the configuration first | Yes (falls back to defaults) | No: it runs before argument parsing, the configuration and logging | Yes |

### When to use each

- **`deactivate`** — the normal end of a session. Every hidden program gets an
  orderly stop, so applications can save, and the machine powers off.
- **`emergency`** — an imminent threat. It acts immediately and powers off.
  Pass `--countdown <SECS>` for an abortable wait, or `--reboot` for a full
  reboot (which does not clear RAM).
- **`recover`** — on the decoy, after an activation that died part-way (a crash,
  a killed process, a failed `systemctl`). It detaches `/run/nextroot`, removes
  `/run/overlay-runtime` and the transition's unit, reloads the service manager
  and resets the state. It also closes the hidden volume's device-mapper
  devices when nothing uses them, so the key leaves RAM; if the hidden volume
  is still mounted (for example because the configuration lives on it), it
  leaves the devices open and says so: unmount and close the volume yourself
  when you are done. It never reboots. In the hidden session it refuses and
  points at `deactivate`. It refuses as well while the interrupted
  activation's soft-reboot may still come (PID 1 has started it, logind holds
  it back for a delay inhibitor and cannot drop it, as systemd 256 and older
  cannot, or logind does not answer, unless PID 1 says logind does not run),
  and drops one logind can drop first. A plain `reboot` after an interrupted activation
  needs no `recover`: the leftover next root is detached during it and the
  hidden volume's devices are closed, as a full reboot would.

### What emergency does

In the hidden session, emergency:

1. kills every interactive shell, the newest first, so none writes its
   history;
2. enqueues the power-off (`poweroff.target`, or with `--reboot` the full
   reboot) directly with PID 1, with every other job replaced, so the pending
   stop jobs keep `Restart=` from reviving anything;
3. kills every hidden program at once: each cgroup with `cgroup.kill`, and in
   a cgroup that holds the emergency command every other process one by one.
   Spared until the power-off are PID 1, the service manager's own units (its
   `systemd-*` services such as journald, udevd and logind, the bus, and its
   mount, swap and socket units), which the shutdown stops moments later, and
   the emergency command itself: the `nails` process and, when you typed
   `nails emergency` into a terminal's shell, the rest of its job, or when you
   typed `sudo nails emergency` there and sudo runs commands on a
   pseudo-terminal of their own (`use_pty`, the default since sudo 1.9.14),
   that `sudo`, its monitor and the rest of their job.
   Everything else dies at once: the shell you typed it into, the terminal,
   the desktop shell, the display server, every app, and a wrapper that keeps
   the command in its own process group, such as `timeout` or `su`. Two
   exceptions are kept with the command: a terminal emulator you started from
   a shell to run it, as in `xterm -e sudo nails emergency &`, which dies with
   the display server moments later, and a window manager you started from a
   login shell that starts the command in a process group but not a session
   of its own.

   The shells are killed before the power-off is enqueued, and a shell's
   death hangs up its terminal's foreground job. A reader you piped the report
   to, such as `less`, `tee` or `base64` in `sudo nails emergency | less`,
   ends there, unless it ignores SIGHUP or the job runs in the background,
   while `sudo` and `nails` go on. A `timeout -k` you typed the command with
   can still end it in the moments between the shell kill and the kill.

The orderly shutdown then has nothing left to wait for, and the machine powers
off. Nothing the kill takes can stop that: PID 1 has the power-off queued by
then. RAM decays: the strongest answer to a seizure. Leave the machine off for a
few minutes. Nothing on the screen says why it went off, so to an observer it
looks like a plain shutdown.

- With `--reboot` the machine reboots fully, through the firmware, and the
  decoy boots afresh. A warm reboot does not clear RAM.
- `--poweroff` is the default in the hidden session and changes nothing there.
- If even the power-off cannot be enqueued, emergency asks the kernel to power
  off directly.
- With the session plan but a mount table it cannot read, emergency cannot
  tell the hidden root from the decoy. It then takes the hidden session's end,
  which is safe on either side, never the decoy side's cleanup, which would
  leave a hidden session running.
- Without the session plan, emergency tells a hidden root by its root
  overlay, which no supported decoy has, and powers off there too. Where it
  cannot read the mount table at all, it also powers off. On a plain root
  without a plan it does nothing.
- Emergency runs before argument parsing, the configuration and logging, and
  reads nothing on the hidden volume to act. It logs its timed phases to the
  hidden-volume log afterwards, while it still can.
- If the hidden volume itself has failed, run the RAM copy that activation left
  in `/run`: `sudo /run/overlay-runtime/control emergency`.
- On the decoy, emergency removes what an interrupted activation left (it
  detaches `/run/nextroot` and removes `/run/overlay-runtime` and the drop-in),
  like `recover`, and drops the soft-reboot logind may still hold for that
  activation: that soft-reboot would restart the decoy's userspace a few
  seconds later, with records an ordinary boot never writes. A plain
  `emergency` drops it first, and `--poweroff` and `--reboot` right after
  their power action is enqueued, so they lose no time. Where it may still
  come (logind cannot drop it on systemd 256 and older, or does not answer,
  or PID 1 has already started it), emergency powers off (or reboots, as
  asked) at once, without the orderly stop of the decoy's services, so that
  soft-reboot cannot run first. A plain `emergency` that leaves the decoy
  running kills no shell: the shell you typed it into keeps the line and
  writes it to its history file when it exits, so run it, as `recover`, from
  a shell with history off (`set +o history`).

The backend watcher (`[backend_watch]`) and the sleep guard (`[sleep_policy]`)
run as runtime units of the hidden session from the RAM copy. The watcher's
opt-in automatic emergency powers off, with the session plan or without it. The
sleep guard's `teardown` mode powers off before the machine sleeps.

The window's Emergency control runs the same emergency through the window's
helper, with no question at that moment, so how it ends is chosen in advance
with `window.emergency`, on the window's Settings page: a power-off (the
default) or a full reboot (`--reboot`). A file of an older release that says
`return` reads as a power-off. The hidden session's page names the choice. The
control powers off where the window cannot be sure the session ends as chosen,
and the page then says why: for example while Verify or Rehearsal waits for
NAILS, which finishes that before it reads the emergency, or where the window
cannot read the setting. Where the window cannot reach NAILS in time, it asks
logind for the power-off itself. Holding the power button always powers off.
A plain `nails emergency` does not read this
setting: its flags choose. See
[the window's Emergency control](configuration.md#the-windows-emergency-control).

### Panic switch

Because emergency acts immediately, a single key that starts it is the fastest
panic button. Two things decide how to wire it.

- **Run the RAM copy, not the file on the volume.** At entry NAILS copies its
  own binary to `/run/overlay-runtime/control`, on the decoy's `/run` tmpfs
  (root-owned, mode 0700, in a directory of mode 0700), and the session's
  watcher and sleep guard already run from there. A panic unit that runs
  `<hidden-root>/nails` reads the hidden volume at the moment it matters most:
  when that volume hangs, or its disk has been pulled out, the start hangs or
  fails and nothing powers off. The emergency's hot path reads neither the
  configuration nor the state file. It starts `systemctl` from the session's
  root to queue the power-off, which is usually in RAM already; where that
  cannot start, it asks the kernel for the power-off directly.
- **Never give the binary a passwordless `sudo` rule.** It is runnable by your
  account, and such a rule is a privilege escalation. Drive the panic switch
  through a root-owned systemd unit and a polkit rule scoped to that one unit,
  and define both **only in the hidden configuration** (the hidden NixOS
  generation, or the upper's `/etc` on Debian and Ubuntu) so the decoy carries
  no unit and nothing that names the tool.

The unit fails closed: where the RAM copy is not there, cannot start or fails,
systemd itself powers off (`FailureAction=poweroff-immediate`), with no program
read from any disk. A start that runs past its 30 seconds is killed at once
(`TimeoutStartFailureMode=kill`; the emergency ignores the gentler SIGTERM on
purpose) and fails the same way. `poweroff-immediate` makes PID 1 call
`sync()` before it cuts the power: data still waiting for a volume that hangs
holds it up until the kernel gives that device up, while a disk that was
pulled out fails at once. A healthy press that is still running after the
5-second stop limit is killed too and ends the same way, without the orderly
shutdown, which is fine for a panic button.

PID 1 reads a unit file only when something first names the unit. Nothing
names `panic.service` until the key is pressed, so without help the first
press, which is every real press, reads the unit file from the hidden root,
on the volume: with the disk pulled out that read fails, the unit never loads,
and `FailureAction` never fires. The small `panic-loaded` unit below starts
at boot and names `panic.service` (`Before=`), so PID 1 loads it at boot and a
press reads no unit file:

```nix
# Root-owned one-shot emergency. Kill the hidden session, then power off to clear RAM.
systemd.services.panic = {
  description = "Session teardown";
  unitConfig = {
    # Fail closed: a copy that is missing or fails, or a start that hangs,
    # powers off from PID 1 directly.
    FailureAction = "poweroff-immediate";
  };
  serviceConfig = {
    Type = "oneshot";
    # The RAM copy of the engine, on /run: never the file on the hidden volume.
    ExecStart = "/run/overlay-runtime/control emergency --poweroff";
    TimeoutStartSec = "30s";
    # The emergency ignores SIGTERM: kill a start past its limit at once.
    TimeoutStartFailureMode = "kill";
    TimeoutStopSec = "5s";
  };
};

# Keeps panic.service loaded in PID 1 from boot, so a press reads no unit file.
systemd.services.panic-loaded = {
  description = "Session teardown readiness";
  wantedBy = [ "multi-user.target" ];
  before = [ "panic.service" ];
  serviceConfig = {
    Type = "oneshot";
    RemainAfterExit = true;
    # systemd refuses a service with no ExecStart=; this one does nothing.
    ExecStart = "/run/current-system/sw/bin/true";
  };
};

# Let the operator start that one unit without a password — a scoped rule, not a
# blanket sudoers entry. It names the exact unit, so it grants nothing else.
security.polkit.extraConfig = ''
  polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        action.lookup("unit") == "panic.service" &&
        subject.user == "operator") {
      return polkit.Result.YES;
    }
  });
'';
```

Bind a key to `systemctl start panic.service`. For a full reboot instead, which
does not clear RAM, put `--reboot` in place of `--poweroff` and
`reboot-immediate` in place of `poweroff-immediate`. The path is the same
wherever the engine lives on the volume (`<hidden-root>/nails`, or
`<hidden-root>/engine/nails` beside the [kexec preview](kexec-preview.md)),
since it names the copy the entry made. Keep `<hidden-root>/nails`
root-owned and not writable by any other account: the RAM copy is made from
it, so a file another account can replace is the same escalation the
passwordless-sudo warning is about.

Check after a boot of the hidden system that `systemctl list-units --all`
lists `panic.service` (`systemctl status` or `show` would load it themselves
and prove nothing). `systemctl` and the program that reads the key are part of
the hidden system and come from RAM only where they were used before; where
the volume hangs and the key does nothing, hold the power button, which always
powers off.

---

## On the separate machine

### Keeping NAILS off the decoy

The `nails` binary contains identifiable strings (path references, status
messages, environment-variable names). A raw string scan of a decoy disk that
ever held the binary will reveal them, and deletion does not help: the data can
survive in filesystem journals, unallocated blocks, SSD reserved areas and
backups.

- Build and verify the release on a separate machine, then copy it onto the
  hidden volume only. Never download or stage the binary on the decoy.
- Correct: `<hidden-root>/nails`, source under `<hidden-root>/src`.
- Wrong: anywhere on the decoy disk (`/usr/local/bin`, a persisted home, a
  downloads directory).

### Updating NAILS

New releases appear in the releases feed,
<https://github.com/WitteShadovv/nails/releases.atom>, which any feed reader can
follow without a GitHub account. Follow it inside a hidden session or on
another device, never on the decoy, where the reader's subscription would name
the tool. The feed shows a version as soon as its tag is pushed, before its
release is published, and keeps tags that never got a release (`v0.3.0-rc.1`):
a version is out once the
[Releases page](https://github.com/WitteShadovv/nails/releases) lists it with
its files. Versions ending in `-rc.N` are release candidates.

Update by replacing the binary (and, when they change, the flake and config) on
the hidden volume with a freshly built, verified release — never by downloading
onto the decoy:

1. Build or obtain a release following
   [release-artifact-reproducibility.md](release-artifact-reproducibility.md).
2. Verify it before trusting it: check the published `checksums.txt`, and prefer
   a build you reproduced yourself. An unverified binary is an untrusted addition
   to root's TCB.
3. Install on the hidden root only, `root`-owned, and only while no session is
   active. Download or build the new binary inside a hidden session and leave it
   on the hidden volume as `<hidden-root>/nails.new`; after the session, with
   the hidden volume mounted on the decoy and before you activate, move it over
   `<hidden-root>/nails`. Do not stage the new binary on the decoy at any point.
   Still in the session, run `<hidden-root>/nails.new config validate`: a new
   version can refuse a key the old one accepted, and the session is where the
   hidden configuration can be changed, not the decoy.
4. Re-read this guide after a version change; operational requirements can change
   between releases.

---

## On the decoy shell (before activation)

### History off on the decoy

Unlocking and mounting the hidden volume happens *before* NAILS runs, so the
unlock and mount commands you type are on the decoy. Run them, and `nails
activate`, in a shell with history off:

```bash
set +o history        # this session records nothing more to the history file
```

In zsh, run `unset HISTFILE` instead: zsh saves no history without a history
file. In fish, type the decoy commands in one you start with
`fish --private`, which writes no history. Turn history off before the first
decoy command: a shell that writes each command line as it runs (see
[Shell history](#shell-history)) has written what you typed before.

If you rely on `HISTCONTROL=ignorespace`, prefix each sensitive command with a
single leading space instead. Do not type the tool name, the mapper, the mount
point or the container path in any shell that still records history.

### Pre-activation residue

NAILS cannot clean up what happens before it runs. Account for this residue
yourself:

- **sudo command logging** records a `COMMAND=` line for every privileged
  command, including the full unlock and mount lines with the mapper name, label
  and container or device path, and the activation command itself.
- **Kernel ring-buffer messages** from opening the dm-crypt mapping and mounting
  the filesystem name the mapping and device, and reach the journal.
- **Generated systemd units**: systemd synthesises `.device` and `.mount` units
  named after the mapper and mount point, visible in `systemctl list-units`.
- **by-label / by-uuid symlinks**: udev creates `/dev/disk/by-label/<label>` and
  `/dev/mapper/<name>` while the volume is open.
- **The decoy's shutdown for the soft-reboot** writes what an ordinary shutdown
  writes (the random seed, a wtmp record, the journal if it is persistent).
- **Shell history**: covered above.

For the journal and kernel-message residue, the fix is to keep the journal off
persistent disk rather than to scrub it afterwards: configure journald with
`Storage=volatile` (or put the journal on impermanent storage) so these lines
never land on the decoy. See the "Common host traces" guidance in
[backends.md](backends.md). NAILS never touches a journal on the decoy disk; a
volatile journal loses these lines at the power-off that ends the session,
together with the hidden session's records (see "What a session leaves" under
[How it works](#how-it-works)).

### What `check` touches

`nails check` (and `activate --dry-run`, which is the same command) writes no
log file, no state file and nothing in `/run`, and it leaves no file behind,
and no mount but in two rare cases, which the list below names: the overlay
module's first load, and a name of an indirect map, such as a home, whose
mount expires while `check` runs. Activation runs the same checks and touches
the same things with them. On NixOS, unless it runs with `--overlay-only`, it first stages the
hidden configuration on the hidden volume, just before the checks: it
writes the hidden module in `config/nixos/`, and the link to it and the hidden
hardware configuration in `root/upper/etc/nixos/`, where they are missing.
`check` stages nothing. In detail:

- **Probes on the hidden volume.** Four checks try what the session needs and
  remove what they wrote before they finish. `hidden-volume` makes the file
  `.nails_write_test` in the hidden root, and `symlink-support` the link
  `.nails_symlink_probe`. `upper-fs-capability` makes the directory
  `.probe-<pid>-<time>` in the hidden root, sets and removes a `trusted.*`
  extended attribute on it, gives the upper inside it the SELinux label of the
  decoy's `/` where that has one, and tries a small overlay whose layers are
  inside it. `storage-readiness` makes the file `.nails_write_test` in
  `root/upper` and `root/work` when they exist. The hidden root, `root/upper`
  and `root/work` keep new modification times, and so does the container file
  of a hidden volume in a file container. A `check` killed in the middle of a
  probe can leave that probe's file or directory on the hidden volume, never on
  the decoy; remove it from inside a hidden session, not from the decoy shell.
- **With `--allow-decoy-storage`, on the decoy's storage.** The flag accepts a
  hidden root on storage the attach gate takes for the decoy's, or on an `nbd`
  or `ublk` device you know is served from elsewhere. The write and
  symlink probes then write there, and the modification times they move and
  anything a killed `check` leaves are on that storage too.
  `upper-fs-capability` does not run on such a root: it reports itself
  skipped.
- **A trial overlay the system cannot see.** The trial overlay is mounted
  detached, through the kernel's mount API: no mount table lists it at any
  moment, so systemd never sees it and writes no `.mount` unit line about it
  to the journal. It is gone when the probe ends, and also when `nails` is
  killed. Where the kernel cannot mount it that way (without root, before
  Linux 5.2, or in a sandbox that blocks the call), `upper-fs-capability`
  fails before it writes anything; it never falls back to an ordinary mount.
- **The overlay module's first load.** Trying the overlay loads the kernel's
  overlay module if it is not loaded yet, as activation does. The kernel then
  starts modprobe, which reads its settings, and udevd reads its rules as it
  handles the module's event, both below `/usr/local/lib` too. So where
  `/proc/filesystems` does not list `overlay` and one of those directories
  lies behind an automount point that nothing is mounted on yet,
  `upper-fs-capability` makes no trial: it refuses, since it cannot tell, and
  names the point. What is in those directories is not looked at: a settings
  file there that links behind such a point, or a program a setting runs, can
  still make the load mount it. This is one of the two cases in which `check`
  can leave a mount behind.
- **A kernel log line, in two cases.** When the filesystem under the trial
  overlay lacks something overlayfs wants (such as `upper fs does not support
  tmpfile`), overlayfs writes a warning to the kernel log, and journald keeps
  kernel messages like any other. ext4, xfs, btrfs and f2fs made with their
  default options, the filesystems [backends.md](backends.md) expects to work,
  lack none of it. And where an administrator has set the overlay module's
  parameter `nfs_export=Y`, the `index=off` that NAILS pins on each overlay it
  mounts, the trial overlay included, turns NFS export off for that overlay,
  and overlayfs logs `overlayfs: disabling nfs_export due to index=off`. This
  happens only with that parameter set: it is off by default, also in the
  kernels NixOS, Debian and Ubuntu ship.
- **Reads on the decoy.** `check` reads the decoy's configuration and state and
  runs three of the decoy's own programs to ask what they report: `systemctl`
  (the systemd version, the units), `busctl` (the service manager's
  properties) and `loginctl` (the sessions). Activation does the same and
  more. `upper-fs-capability` reads the SELinux label of the decoy's `/`,
  which changes no access time, and `lsm-status` reads `/etc/selinux/config`,
  as root without changing its access time, and looks up when it last changed,
  which changes nothing. The questions it asks the loaded policy go through
  selinuxfs, `/proc` and `/run`, none of them on the decoy disk. On a decoy
  root mounted without `noatime`, a read updates an access time that is older
  than a day, or older than the file's last change, to the moment of the read,
  so run as root NAILS keeps its reads off them:
  - it reads the decoy's files and lists its directories with `O_NOATIME`,
    the operator's entry in `/etc/passwd` included;
  - it starts each of those programs in a mount namespace of its own whose
    every mount of a disk is `noatime`, so neither the program's file nor its loader,
    libraries and data files, nor what it reads, get a new access time, while
    its question reaches the system as before;
  - it asks the service manager for its version alone (`busctl
    get-property`): `systemctl show` asks for every property of the service
    manager, which then works out its taint list as well and reads
    `/etc/os-release` and `/etc/adjtime` for it;
  - from the moment activation has the service manager reload its units to
    the end of its preparation, the decoy's local disk mounts that keep access
    times (which ones, below) are `noatime`: the reload makes PID 1 run every
    generator and read every unit file again, each mount activation makes
    shows to PID 1 as a unit (a bind of the root's device makes it read
    `blockdev@.target`), and a drop-in activation writes makes it list the
    unit directories again. Activation ends its preparation with a second
    reload, so PID 1 has taken all of it in before each mount gets its own
    mode back. A bind made meanwhile takes `noatime` from the mount it copies,
    and gets that mount's mode back then only where the bind itself lies in
    this window. None of the binds activation leaves in place does: each lies
    below the next root's overlay at `/run/nextroot`, so a bind of a changed
    mount that activation makes there, such as the hidden volume's or a decoy
    filesystem's, stays `noatime` after activation, in the hidden session too.
    The mounts the window changes are those of local disk filesystems (ext4,
    xfs, btrfs, f2fs,
    vfat and the other local disk filesystems NAILS lists) whose mount points
    a lookup reaches through local filesystems alone: local disk filesystems,
    the kernel's in-memory ones such as tmpfs and proc, and read-only images
    such as squashfs. NAILS decides which they are from `/proc/self/mountinfo`
    alone. A FUSE mount (`fuse`, `fuse.*`, `fuseblk`), a network or cluster
    filesystem's (NFS, SMB, 9p, virtiofs and the like), a mount of any type
    NAILS does not list as local (an overlay, an automount point, an unknown
    type), and every mount inside one of them, by the mount table's parents,
    or below its mount point are left out of this window, which changes none
    of them, as earlier releases changed the access-time mode of none of the
    decoy's mounts. The window never looks them up, opens or stats them, nor
    anything inside them, so a dead or hung FUSE daemon neither makes it
    refuse nor makes it wait. Activation itself still resolves the operator's
    home inside the decoy root, which looks up each name on the way to it, on
    such a mount too. Access times on a FUSE or network mount are its daemon's
    or its server's to keep, which a mount flag on this side does not change.
    A mount that another mount covers, so that a lookup of its mount point
    leads elsewhere or nowhere, is left as it is, since no lookup reaches it.
    Activation refuses, naming the mount and its type, where it cannot look up
    a mount it must change or make it `noatime`. It refuses as well where it
    runs in a user namespace of its own, which may not change the system's
    mounts. Before it changes a mount it writes the mount and its mode to the
    session plan: where activation is killed before it gives the modes back,
    `nails recover` gives them back (see [Interrupted
    activation](#specific-situations));
  - it asks the kernel itself for the network state over netlink: no `ip`,
    `nft` or `iw` runs. It asks for the firewall tables only where nf_tables
    is in the kernel already: asking otherwise makes the kernel load the
    module, and the decoy's modprobe then reads its settings and the
    module's file.

  What still gets a new access time:
  - every symbolic link a lookup of NAILS' own follows or reads on the decoy
    root during `check` and activation, such as `/bin`, `/sbin` and `/lib` on
    a merged `/usr`, `/etc/os-release` and the links in the unit directories
    (the units enabled, the masks): no open flag covers a link on the way;
  - the files modprobe and udevd read for the overlay module's first load,
    where it is not loaded yet (see above);
  - what the service manager reads during activation on a mount the quiet
    mounts leave out (see above): a mount of a type NAILS does not list as
    local, or a disk mounted inside or below a FUSE, network, overlay,
    automount or unknown mount;
  - the directories udevd lists for its rules and link files, which it does
    whenever it handles a kernel event, whatever made the event, every three
    seconds at most;
  - what the privilege tool reads when it starts NAILS: `sudo`, `doas` or
    `pkexec` reads its own file and libraries, its configuration, the PAM
    stack and the account databases, so their access times show the moment
    of the check or the activation. NAILS starts after them and cannot keep
    that off. Start NAILS from a shell that is root already, or mount the
    decoy root `noatime`;
  - without root, all of it: an unprivileged `check` reads the files it does
    not own with their access times updated, and starts the programs as they
    are. Run `check` with `sudo`.

  The access-time scenario of the distribution tests checks this on a Debian
  13 decoy mounted `relatime`, and on Fedora 44 and 45 ones with SELinux
  enforcing:
  it ages every entry of the decoy disk but apt's
  configuration and `/etc/selinux/config`, whose change times NAILS judges,
  runs `check` and two sessions with their ways back for an operator account
  named as `sudo` names it (without starting `sudo`), lists the links and
  udevd's directories, and fails on any other read of the decoy disk that a
  plain soft-reboot of the decoy does not make, though it may not see a read
  of `/etc/selinux/config`. Mount the decoy root `noatime` to leave no access
  time at all, the links' included.
- **No lookup that would mount an automount point.** A lookup that passes an
  automount point that nothing is mounted on yet mounts it: a direct or
  offset one, such as the one systemd makes for an `x-systemd.automount` line
  in the fstab, or a name in the directory of an indirect map, such as a home
  an automounter mounts on first use. So the checks that look into places
  where such a point can be, such as `/usr/local`, `/var`, `/boot`,
  `/.snapshots` and the homes, read the links on the way one by one, without
  following them, before each lookup, and ask the mount table, as they read
  it when the check starts, whether the lookup would pass such a point,
  whether a link on the way leads there or not. Where it would, the check
  makes no lookup and says it cannot tell: it names the path and the
  automount point, and says to mount the point (for example with `ls` on it)
  and run `check` again. A check that only warns warns. `decoy-persistence`
  refuses where it cannot tell about the journal, a log daemon, kdump or
  unattended-upgrades' install at shutdown (`--allow-persistent-decoy` lifts
  that, as it lifts the refusal of what it finds), and `fstab-policy` and
  `unattended-upgrade-run` refuse. Where the hidden root or the state
  file lies behind such a point, `check` runs no check at all, since the
  state file, the discovery of the build target and most checks look the root
  up: it prints the attach gate's refusal of the root,
  says that the checks could not be assembled, names the point and exits
  with `1` (`check_error` under `--json`, which then carries no refusal and
  no rows). A hidden root that is itself a direct automount point is refused
  as covered once it is mounted, since the automount point stays below the
  volume. On NixOS the decoy's `/etc/nixos` can link into a home:
  `suspicious-nails-reference` refuses where its walk of `/etc/nixos` would
  pass such a point, `nixos-config` where its lookup of the base
  configuration there would, and where finding the NixOS build target would,
  which `check` does unless it runs with `--overlay-only`, it runs no check,
  naming the point. `memory-wipe` and `cryptsetup-argon2id`, which
  only inform, keep their pass, and where what they could read leaves the
  answer open, name the path and the point. Without the mount table these
  checks look up nothing on the decoy, and each says so where its answer
  depends on what it did not read: `memory-wipe`, whose answer the kernel's
  command line can give, then leaves out the RAM-wipe mechanism it could not
  look for. On NixOS, unless it runs with `--overlay-only`, `check` then runs
  no check, since it cannot find the build target without a lookup. The table
  is the one read
  when each check starts, and at the root of each mount on the way a check
  also asks the kernel which filesystem is on top there, which mounts
  nothing. So a direct automount point the table does not show, such as one
  whose mount expires while `check` runs, is not looked up either. A name of
  an indirect map that expires in that time can be mounted again by the
  check's own reading of the way there: this is the other case in which
  `check` can leave a mount behind. For example,
  with an `x-systemd.automount` line for `/usr/local` that nothing has
  mounted yet, `decoy-persistence` and `fstab-policy` refuse until it is
  mounted, since journald's drop-ins and systemd's units below it may hold
  what they look for, and so does `upper-fs-capability` where the overlay
  module is not loaded yet, `locate-database` refuses too, naming
  `/usr/local` and each home that is not mounted yet, since units, cron jobs
  and updatedb programs may lie behind a point, and `sleep-policy` warns.
- **A path that cannot be looked up is not a missing one.** Where a check
  asks whether something is at a path, or whether it is a directory, a
  regular file or a link, and the lookup fails for another reason than that
  nothing is there (no permission, an I/O error, a loop of links), the path
  is one it cannot tell about, never a missing one: the check says so, names
  the path, and warns or refuses as it does for what it finds. Some readers
  still take a place they cannot list, read or follow for an empty one: among
  them the lookups of its units below the decoy root in `soft-reboot-units`,
  which then refuses as for a missing unit, the reads activation makes in
  the operator's home below the next root, and the name audit of
  `hidden-volume`, which takes a device-mapper name or a filesystem label of
  the volume's source it cannot read for none, so it does not warn about a
  name that betrays hidden storage. The persona reader of
  `inherited-autostart`, and of activation's persona masks where they read
  the system's files (`/etc/xdg/autostart` and the display managers'
  autologin files), reads a file that holds bytes that are not UTF-8 as an
  empty one, so an autologin or autostart setting in such a file is not
  read. Two checks see less without root. Where `/proc` is mounted with
  `hidepid=invisible` or `hidepid=ptraceable`, the search of
  `decoy-persistence` for a syslog or audit daemon started outside systemd
  lists no other user's process: no read fails, so it passes on what it
  sees (activation runs as root and sees every process). And
  `backend-detect` usually cannot read the LUKS header below a mapping: the
  read fails, and the check takes that for a header that tells it nothing,
  so it does not see an `allow-discards` flag stored in that header and judges
  discards by the mapping's `queue/discard_max_bytes` alone (see
  [backends.md](backends.md#backend-detection-in-preflight)).

### Pre-activation checklist

```
[ ] Hidden volume mounted and writable at its own mount point (e.g. under /mnt),
    on storage of its own (see "Where setup happens"), with nothing mounted
    over it
[ ] The desktop's automatic mounting of removable media turned off long before,
    and the hidden volume mounted nowhere else, no /media or /run/media mount
    of it (see "Attaching the drive" in decoy-requirements.md)
[ ] No line in the decoy's /etc/crypttab or /etc/fstab opens or mounts it
[ ] Neither the outer nor the hidden volume opened with cryptsetup's --allow-discards
[ ] Hidden backend is a local Linux filesystem that can host an overlayfs upper
    (ext4/xfs/btrfs/f2fs; NOT NFS/SMB/9p/FUSE or FAT/exFAT/NTFS)
[ ] Hidden backend is kernel-managed (dm-crypt, or a plain partition or drive),
    not a FUSE process that the soft-reboot would kill
[ ] `nails check` passes: systemd 254 or newer, the soft-reboot units, a decoy
    root that can be mounted again by device
[ ] Reviewed the fstab-policy decisions in `nails check`: the ESP read-only,
    other decoy filesystems overlaid, swap and unmounted disks masked
[ ] backend-detect preflight warnings resolved or accepted (see backends.md)
[ ] backend-encryption passes: encryption of the hidden volume's own, not only
    the decoy's
[ ] outer-volume passes: the outer volume closed, or open read-only
[ ] backend-partition-type passes: on the decoy's disk, the hidden volume's
    partition has the generic Linux type
[ ] nails binary exists ONLY on the hidden volume; no copies on the decoy
[ ] Reviewed inherited decoy state in `nails check` (autostart, user services,
    lingering, autologin)
[ ] Accepted that shared accounts and network identifiers are not isolated by the
    overlay, or applied the hidden network-identity snippet
[ ] Decoy has plausible recent activity (generated with sync/account clients
    disconnected — see "Remote state and sync clients")
[ ] All unsaved work saved: activation logs you out
[ ] Emergency practiced
```

---

## Inside the hidden session

Everything in this section runs after activation's soft-reboot, logged in to the
hidden session (at its own login screen, or by the display manager's autologin).
The hidden volume is at the same path as on the decoy.

### Verifying the decoy

The `nails` binary lives on the hidden volume, so run `verify` from the hidden
side. A verify run never claims the system is clean; a run with no findings
prints "no known artifacts found" plus the list of areas it did not inspect.
Exit codes: `0` no known artifacts, `10` warnings, `11` critical, `1` the scan
could not run, `3` the configuration could not be loaded. A path verify cannot
look up for another reason than that it is not there (no permission, an I/O
error, a loop of links) is never taken for one that is not there: verify says
it could not tell and names the path, as a finding at the severity of what it
looks for there, but a warning where that would be critical, or among the
areas it did not check. Where it had no permission, as in root's home for a
run without `sudo`, the finding says to run it again with `sudo`. So a path
it cannot look up gives `10` at most, and `11` still means that verify found
something critical. Two walks still leave out an entry they cannot look up:
the one through the configured log directory, and the one through the
temporary folders of `--deep`, which lists a folder it cannot open as not
checked.

```bash
sudo /mnt/data/nails verify            # standard
sudo /mnt/data/nails verify --deep     # homes, histories, temp dirs, journal
sudo /mnt/data/nails verify --json     # machine-readable
```

Inside the session the live root is the session's overlay, and what belongs to
the session is not reported as residue. One note (`[INFO]`) says that its
runtime files in `/run`, the mounted hidden volume and its active state are
expected, and a NAILS path that the hidden layer holds, such as the link
`nails init` stages at `/etc/nixos/nails/configuration.nix` on NixOS, is a note
as well. The hidden layer hides whatever the decoy holds beneath such a path,
so check the decoy itself offline (below). The header counts warnings and
critical findings, not notes.

With `--deep`, verify also searches the systemd journal for the tool name, the
configuration file name, `cryptsetup` and the hidden volume path. sudo logs
every command run with it, so its records of your own commands (the unlock,
the mount, this verify run) match; verify names them as sudo's records. While
the journal is in RAM they are notes, as is every entry of the session's own
journal inside the session, because the power-off at the session's end removes
them.
When the journal keeps files on disk, every entry is a warning. On the decoy
any other entry is a warning too: only you can tell whether it is the decoy's
own record or one a hidden session left.

To inspect the decoy itself for leftovers, scan its root filesystem offline
(again from the hidden side). `--root` is the folder that filesystem is mounted
on, with what the decoy's `/etc/fstab` mounts mounted on the folders below it,
as the decoy mounts them at boot: the scan reads only what is there.

```bash
sudo /mnt/data/nails verify --offline --root /mnt/decoy
```

In offline mode every path is read under `--root`, and the live-only checks
(running processes, the kernel mount table, open block devices, platform package
drift) are skipped. So is the state file on the hidden volume: it records this
computer's own session, active when you scan from a hidden session, and says
nothing about the image, so the report shows no state-file line (under `--json`,
`state_file_status` has the kind `not_checked`).

Mount the decoy so that nothing can write to its disk. A plain `mount -o ro` is
not enough: on a filesystem that was not cleanly unmounted, ext4 replays its
journal and cleans up orphaned files, btrfs replays its tree log, and XFS and
f2fs recover their logs, all onto the disk, read-only mount or not.

- **In a hidden session, a filesystem the decoy mounted at entry**: the
  decoy root and each filesystem the session carries. The
  [write fence](threat-model.md#the-write-fence) keeps it read-only at its
  superblock and keeps its device closed, so a read-write mount is refused
  (`mount` without `-w` then mounts it read-only with the warning "source
  write-protected, mounted read-only").
  Mount an ext4, XFS or f2fs read-only and name its type: the kernel then
  finds the live read-only filesystem by its device number without opening
  the device, and nothing is replayed onto the disk. A mount without `-t`
  fails, since `mount` cannot read the device to find out the type. A btrfs
  cannot be mounted again in the session: its mount scans its devices, which
  the fence keeps closed. Read it through the mount the session carries
  below `<hidden_volume_root>/root/decoy`.

  ```bash
  sudo mount -t ext4 -o ro /dev/sda2 /mnt/decoy
  ```

  A filesystem the session masked, or a `noauto` entry, on a disk the decoy
  mounts at entry cannot be mounted in the session at all: its device is
  closed. Scan it from the decoy after the session, or from another machine.

- **On the decoy, a device that `findmnt` shows mounted already**, the decoy
  root among them. A second mount of such a device shares its filesystem, so
  nothing is replayed onto the disk. A read-only mount would make that
  filesystem read-only, which ext4, XFS and f2fs refuse as busy (btrfs serves
  a subvolume read-only beside it). Mount the device again and make that mount
  read-only right away, or, where `findmnt` shows its filesystem mounted
  read-only already, mount it with `-o ro`:

  ```bash
  sudo mount /dev/sda2 /mnt/decoy && sudo mount -o remount,bind,ro /mnt/decoy
  ```

- **Any other device**: the disk attached to another machine, an image, and
  on the decoy each filesystem it does not mount, such as a `noauto` entry.
  Its first
  mount would be read-write, so make its device read-only first, so that every
  write to it fails, then mount it with the option that skips the replay:
  `ro,noload` for ext4, `ro,rescue=nologreplay` for btrfs and `ro,norecovery`
  for XFS and f2fs. A filesystem that was not cleanly unmounted then shows what
  it held before its journal: what the decoy wrote last may be missing from the
  scan. Make the device writable again when you are done. For an image,
  `sudo losetup --read-only --find --show --partscan decoy.img` gives a
  read-only loop device to mount the same way.

  ```bash
  sudo blockdev --setro /dev/sdb2
  sudo mount -o ro,noload /dev/sdb2 /mnt/decoy
  sudo /mnt/data/nails verify --offline --root /mnt/decoy
  sudo umount /mnt/decoy && sudo blockdev --setrw /dev/sdb2
  ```

On btrfs the system lies in a subvolume, and a plain mount of the device shows
the top level of the filesystem instead. Name the subvolume with `subvol=`
(`@` on Ubuntu and archinstall, `root` on Fedora), then mount each subvolume
the decoy's fstab mounts on its folder below it: `@home` (Fedora: `home`) on
`home`, and on archinstall `@log` on `var/log`:

```bash
sudo mount -o ro,rescue=nologreplay,subvol=@ /dev/sdb2 /mnt/decoy
sudo mount -o ro,rescue=nologreplay,subvol=@home /dev/sdb2 /mnt/decoy/home
sudo mount -o ro,rescue=nologreplay,subvol=@log /dev/sdb2 /mnt/decoy/var/log
```

Where the device is mounted already, give each of these mounts its `subvol=`
alone and make it read-only right after, as above.

A `--root` that does not exist, is not a folder or holds no `etc` folder is
refused before anything is scanned (the error `nothing_to_scan`, exit 1),
since a scan of it would find nothing. An empty folder is what a mount point
looks like when the image is not mounted on it, and the top level of a btrfs
filesystem holds no `etc` either: the refusal names the subvolumes it finds
there. Each mount point of the decoy's `/etc/fstab` that is missing or empty
under `--root`, or that cannot be looked at there, and each home of a login
account of its `/etc/passwd` that is, is listed as not checked, in the
examiner's view as well, so a scan of the system subvolume alone does not
read as complete. The line of a mount point
says which of the two mounts above it needs, by whether `findmnt` shows its
device mounted, with the command. A file the decoy mounts, such as a disk
image in a home, is attached to a loop device first with
`losetup --read-only`, and a `/dev/mapper` device that is not open is opened
first with `cryptsetup open --readonly`, as the decoy's `/etc/crypttab` opens
it where it names the mapping: from its source, as its kind of volume, a
plain one with its cipher, key size and hash (systemd's defaults where the
line gives none), and with its detached header, VeraCrypt PIM and TrueCrypt
key files. A key file or a token the line opens it with is named instead, as
it needs parameters of its own. The kernel keeps such a device read-only, so
it needs no `blockdev --setro`, only the option that skips the replay. A bind
entry is left out, since its source lies in the image and was scanned. Below
`--root`, what the scan and the examiner's view read is looked up inside the
root, as the decoy sees it: a
link is followed there, an absolute one included, so NixOS's `/etc/fstab` and
`/etc/crypttab` are read from the image's store, and no link leads to the
folders of the machine running verify. The one exception is the probe for the
known NAILS paths (mostly under `/run` and `/etc/nixos`), which follows a link
on the way to such a path as the machine running verify does. A file that is
there but does not resolve inside the root, such as a link into a store that
is not mounted there, is listed as not read, with where it leads, and the
examiner's view says when the decoy's `/nix/store` is missing or empty, so
that its tool check had nothing to read. A link to `/dev/null`, as a history
kept from being written is, holds nothing and is passed over. A path that
does not resolve inside the root at all, as through a loop of links, is not
read on the machine running verify either, where it would leave the image:
it is listed as not checked.
These checks write nothing and, run as root, change no access time of the
folder `--root` names or of what it holds, except that following a link
updates the link's own access time on a read-write mount, which the mounts
above are not. `verify` does not check that a filesystem is mounted at
`--root`, so a folder that holds an `etc` folder is scanned as it is, whether
it is a copy of the decoy's files or the wrong folder: mount the image before
you scan it.

To see the decoy the way an examiner would, add `--examiner`, and `--disk` with
the raw disk or image behind the mounted root. In a hidden session the write
fence keeps the decoy's disk closed, so `--disk` reads nothing there: run it on
the decoy, or on an image of its disk.

```bash
sudo /mnt/data/nails verify --offline --root /mnt/decoy --examiner --disk /dev/sda
```

The examiner's view lists setup traces rather than session residue: LUKS headers
on partitions and in gaps, random-looking unpartitioned space, files that look
like encrypted containers, crypttab and fstab entries, LVM metadata archives,
udisks2 state, encryption tools and their access times, and recent-files or
history entries that name a container. Each trace is grouped under what an
examiner would conclude from it. It reports only, reads the disk read-only and
never changes the exit status; a LUKS header for the decoy's own full-disk
encryption is expected, and only you can tell which traces are explained.
[Setup traces an examiner looks for](decoy-requirements.md#setup-traces-an-examiner-looks-for)
says how to avoid each one.

`verify` reports only what the verify engine actually checks: known artifact
paths, running NAILS processes by binary identity, open crypt mappers and loop
devices, swap/memory warnings, platform package drift, and — with `--deep` —
shell history files, temp and log directories, `recently-used.xbel`/VeraCrypt
config naming the hidden root, and journal entries naming the tool or the
hidden volume. A clean result is evidence against *known* artifacts, not proof
the decoy is untouched.

### Rehearsing before you rely on it

The forensic E2E tests prove the leak claims on CI's virtual machines.
`nails rehearse` proves them on your machine, with your decoy, backend and
desktop, before you rely on them:

```bash
sudo /mnt/data/nails rehearse plant   # 1. inside an active hidden session
sudo /mnt/data/nails deactivate       # 2. end the session as usual (it powers off)
# power on, and on the decoy unlock and mount the hidden volume again, then:
sudo /mnt/data/nails rehearse scan    # 3. from the decoy, after the power-off
sudo /mnt/data/nails rehearse reset   # remove the rehearsal when done
```

`plant` puts a random token where a session most often leaks: a file named after
it in the hidden root and in your home, a `recently-used.xbel` bookmark, a
system-log line, a process command line and a desktop notification. Every file
write is checked first to land in the upper on the hidden volume; nothing is
written to the decoy. The notification, titled `Reminder` with `rehearse-` and
the token as its text, has normal urgency, as an ordinary message has, so that
the desktop shows it as it shows any other: a desktop may show one of low
urgency without a banner. `plant` counts the channel as planted once the
desktop's notification service has taken the notification, whether or not the
desktop showed it. The token stays on the hidden volume
(`rehearse/state.json`) and is never printed, only a six-character fingerprint.

`scan` reads every mounted decoy block device (and active swap) raw and
read-only, without mounting anything, and searches allocated and unallocated
space for the token in ASCII and UTF-16LE. It skips the hidden volume, which it
tells by the device mounted at the hidden root, so without `--device` or
`--offline` it refuses while a second filesystem is mounted over that root, as
`plant` does: it cannot tell which of the two is the volume. It refuses to run
inside the session the canary was planted in, which `plant` records by the
session's entry time. Run it on the decoy after the session's power-off: in a
later session the write fence keeps the decoy's disks closed, so the scan
cannot read them and reports them as not checked (exit `9`). It runs on every
systemd version
(`--allow-same-boot` overrides the check, but a scan in the planting session
proves little). Exit
`0` means the token was not found,
`11` that it was (with the device and byte offset of each hit), `9` that a
device could not be scanned completely (it could not be read, it is empty, or
`--max-bytes` stopped it) or that its storage can hide the token from a raw
scan, which the result reports as not checked. Exit `9` is not a clean result,
although under `--json` its `ok` is `true` as for `0`: `ok` says only that the
scan ran to its end, so tell a clean result by the exit code. A channel the
canary could not be planted in (a notification with no desktop session to show
it, say) is listed with the result as not tested. `nails rehearse` alone shows
where you are and the next step.

A raw scan finds the token only where the decoy stores file contents as they
are. Where the storage can hide it, the result reports the device as not
checked, never as clean:

- a filesystem that can compress file contents: btrfs, bcachefs, zfs, or an
  f2fs made with the compression feature (`mkfs.f2fs -O compression`), which a
  mounted f2fs shows in its mount options and an image or an unmounted device
  in its superblock; an f2fs made without it stores every file as it is. A zfs
  dataset has no block device of its own to read, so it is listed as not
  scanned and not checked;
- NTFS, which can compress the files of a folder marked compressed: an `ntfs`
  or `ntfs3` mount, an NTFS image or unmounted device, and any `fuseblk`
  mount, the type ntfs-3g mounts NTFS as, which does not name the format;
- file-level encryption: an ext4 or f2fs with the encrypt feature (fscrypt),
  which the scan reads from its superblock whether it is mounted or not, and a
  device that holds the folder of an eCryptfs mount (an encrypted home or
  `Private` folder). That is the filesystem the folder lies on, and for a
  device named with `--device` also a whole disk with that filesystem in a
  partition, or a device below or above it (the partition under a LUKS or LVM
  mapping, an md array's member, a loop device or a mapping built on the
  partition or its disk, and a partition of such a device). Where the path to
  the folder runs through a mount point that the path to the eCryptfs mount
  does not, each filesystem mounted there counts, and so does the one below
  them, since the mount table does not show which of them was there when the
  folder was mounted. A `--device` the scan cannot place against such a folder,
  because the folder lies on a tmpfs, an overlay, a FUSE or network filesystem
  or in an image file stored on one, because more devices lie below its
  filesystem or below the device than the scan follows, because the device
  reads through a loop device a path that leads to no file (a deleted file, a
  device node outside `/dev`), or because sysfs lists no block device at the
  path, is reported as not checked too;
- an encrypted container (LUKS or BitLocker), of which a raw read is
  ciphertext: scan its unlocked mapping (`/dev/mapper/<name>`) instead;
- an LVM physical volume: scan each logical volume (`/dev/mapper/<vg>-<lv>`)
  instead;
- storage on which the scan identifies no filesystem at all;
- an image cut short, as a copy that stopped early leaves it: an ext4, xfs,
  f2fs, vfat or exFAT image that ends before its filesystem does, a swap image
  that ends before its swap area does, or a whole-disk image that ends before a
  partition its table lists, or before the disk its GPT was written for.

File-level encryption escapes that list in these cases, and a device that
holds it can read as clean:

- an eCryptfs folder that is not mounted while the scan runs, since the scan
  sees one only through its mount;
- an eCryptfs mount that was moved (`mount --move`) after it was made, or
  whose folder's filesystem was moved or detached (`umount -l`), since the
  scan places the folder by the paths the mount table shows;
- every eCryptfs folder in an `--offline` scan, whose targets never use the mount
  table;
- a device that a program serves from the storage of an eCryptfs folder (an
  NBD or ublk device), which sysfs does not link to that storage, and one that
  reaches the image file holding such a folder by another path than its loop
  device shows (a hard link, another mount of the image's filesystem), as the
  scan knows an image file by its path;
- a vault a FUSE tool encrypts (gocryptfs, CryFS or EncFS, as Plasma Vaults
  use), which the scan does not recognise at all.

Log in as the eCryptfs folder's owner, which mounts it, and scan the decoy's
devices on the decoy itself rather than an image of them. Do not take a clean
scan of a disk that holds a FUSE tool's vault as proof.

A mounted device is judged by its mount. A device that is not mounted
(`--device`) or an image (`--offline --image`) has no mount to judge it by, so
the scan identifies it from its raw superblock. Give it the unlocked decoy
filesystem: the unlocked mapping itself, or an image of it. An image of a whole
disk is classified partition by partition, and the result names each partition
it could not check; on an encrypted disk that is the encrypted partition, whose
unlocked mapping is the one to scan. An empty image or device is reported as not
scanned.

A clean scan covers only what a host can read. It cannot see SSD cells the
drive has remapped or keeps in reserve, blocks discarded with TRIM, disks that
are not mounted (name them with `--device`), the encryption header area or
firmware storage; the scan prints this list with every result. To scan an image
of the unlocked decoy instead, use
`nails rehearse scan --offline --image <file>`.

### Shell history

NAILS keeps shell history off the decoy by where shells run, not by scrubbing
afterwards:

- Every shell of the hidden session runs inside the overlay. Its history file is
  in the hidden home, so it lands in the upper on the hidden volume, and the
  shell is stopped (or, in an emergency, killed) before the power-off. Nothing of
  it reaches the decoy.
- As its last step activation SIGKILLs the decoy's interactive shells, including
  the one you ran it from, so none runs an exit trap or flushes its in-memory
  history with the activation command in it. A SIGKILLed shell writes nothing.
  A shell counts when its process has the name of one NAILS knows (bash, zsh,
  fish, dash, the Korn and C shells, yash, nu, elvish and xonsh;
  [bash-history-forensics.md](bash-history-forensics.md#the-flush-race) lists
  every name) and it reads its commands from a terminal, whatever its other
  descriptors are, so `zsh 2>/dev/null` counts. A shell of any other name is
  not killed and writes its history at the switch as at any shutdown: type
  the decoy commands in one NAILS knows, with its history off, since the kill
  cannot take back what a shell writes as each command runs (see the next
  points).
- NAILS makes no write to, and no read of, the decoy history after the fact,
  because such an access is itself an artifact. Your protection is that the
  history never reaches the decoy in the first place, backed by an amnesic decoy.
- The `incremental-history-flush` **preflight** warns when the shell you typed
  the command into writes each command line to its history file as it runs:
  bash with `history -a` or `history -w` in `PROMPT_COMMAND` at the next
  prompt, fish, unless it runs in private mode, as it starts a command, and
  zsh, whose startup files it does not read and which may write a line as you
  enter it (`INC_APPEND_HISTORY`, `SHARE_HISTORY`), once its command ends
  (`INC_APPEND_HISTORY_TIME`) or from a hook (`fc -A`, `fc -W`). Such a shell has written the unlock
  and mount commands before activation starts, and the activation command too
  when it writes a line as it is entered or started, and killing it cannot take
  them back. A refusal would not take them back either, and a refused
  activation ends, so a shell that writes once a command ends would write the
  activation command as well: the check only warns, and names the shell and
  the setting. Clear that warning before activating.

  It finds the shell you typed the command into by the process tree: the
  shell `sudo` and its monitor run under. When `sudo` gets no terminal of its
  own, or `su -c` or a script you typed runs the command, it takes the
  nearest interactive shell on the command's terminal, if the command runs in
  that terminal's foreground. That shell is only likely the one you typed
  into, since a program that a desktop started from a console login shares
  the console, so it reads that shell as any shell you may use, and every
  other shell it knows beside it. When it finds none, as for a command a
  window or `run0` starts, it reads every shell it knows instead: your login
  shell, bash, zsh when one of its startup files is there, and fish when your
  home has its configuration in `~/.config/fish`, and warns about each one
  that writes as it runs.

  It reads bash's startup files in `/etc` and in the home of the account the
  shell runs as, and in yours when that is another (a root shell `sudo -i` or
  `sudo -s` opened can run with either), the files bash reads when it starts,
  and never a history file. Run as root, it reads them without changing their
  access times; a link on the way, such as one into a dotfiles repository, is
  followed, which can change the link's (see
  [What `check` touches](#what-check-touches)). bash's files it reads for
  `history -a` or `history -w` in a file that names `PROMPT_COMMAND`, outside
  comments. Its reader starts a comment at a `#` that starts a word after a
  space, a tab or an operator, in the file's code or in a `$(...)` or `<(...)`,
  and ends it with its line, a backslash at its end too. It starts none in a
  quote, a backquote pair, a `${...}`, arithmetic or a here-document's body. The
  check's tests hold setups that bash 5.3 ran, and in those the reader drops
  only what bash read as a comment. A `((` whose first `(` group a lone `)`
  closes bash reads as a subshell that starts with that group, and the reader
  reads the rest of it as code. A `$((` that one closes bash reads as a `$(...)`
  it parses as code only where it expands the word. Where the reader cannot tell
  what bash reads, it keeps the text: in such a `$((...)`, in the first group of
  a `((` and after the `)` that ends such a subshell, in a `(` it keeps open, as
  an extended glob's or a regular expression's group is part of a word
  (`@(a| #b)`), and after a `)` that closes nothing it saw open. Kept text can
  make the check warn where bash runs nothing, as where bash expands such a
  `$((...)` and a comment in it takes the `PROMPT_COMMAND` assignment along. It
  can also make the check pass where bash runs that assignment. Where bash reads
  the text as a comment, a quote in it means nothing to bash, but the reader
  takes it for one that opens, and may then start a comment inside a quote bash
  opened. A `case` in a `$(...)` it may read otherwise than bash, as a pattern's
  `)` ends the `$(...)` for it. Where that `$(...)` stands in a `"..."`, a
  `${...}`, a `$((...)` or an arithmetic command, the reader may end that too
  soon and start a comment in it that bash never starts, and the check may pass.
  A line whose code ends in a backslash goes on in the next.

  zsh's startup files it does not read. A zsh you typed the command into, or
  likely typed it into, and a login shell that is zsh, always warn, whatever
  their files hold, with the fix to type the decoy commands in a shell the
  check reads: a bash whose `PROMPT_COMMAND` runs no `history -a` or
  `history -w`, a `fish --private`, or dash. Where it reads every shell you may
  use, it reads zsh too wherever one of its startup files is there (`zshenv`,
  `zprofile`, `zshrc`, `zlogin` or `zlogout` in `/etc` or `/etc/zsh`, NixOS's
  `/etc/zshenv.local`, or their dot files in your home), and warns for it
  then, and warns that it cannot tell where it cannot look one up. It does not
  count NixOS's `/etc/set-environment`, which the zsh of nixpkgs reads where
  there is no `/etc/zshenv`: every NixOS has it. Nor does it count a
  `ZDOTDIR` that `/etc/set-environment` or the environment exports: zsh then
  reads its dot files from that directory instead of your home, and the check
  does not read it, so a zsh set up only there does not count. Earlier, it read zsh's files, every hook,
  widget and function they reach, by a list of commands it knew to be
  harmless. That reader only ever warned, and warned for nearly every real
  `.zshrc`, since zsh's own completion code, which `compinit` loads, runs what
  programs print as code, and what may change what they print cannot all be
  listed: in practice only `zsh -f` passed, and that still reads
  `/etc/zshenv`. It was cut. If you type the decoy commands in zsh anyway,
  check yourself that its files turn on none of `INC_APPEND_HISTORY`,
  `INC_APPEND_HISTORY_TIME` and `SHARE_HISTORY` (NixOS's `programs.zsh` and
  Home Manager's turn `SHARE_HISTORY` on by default), that no hook runs
  `fc -A`, `fc -W` or `fc -p`, and that nothing ends or signals the shell
  before activation, and leave that shell open until activation: a zsh writes
  its history as it ends.

See [bash-history-forensics.md](bash-history-forensics.md) for the mechanics, and
[decoy-requirements.md](decoy-requirements.md) for the decoy-side history
hardening you configure yourself.

### Changing settings

Change `nails.toml` here, never on the decoy, and without an editor:

```bash
sudo <hidden-root>/nails config set persona.mode fresh-home
sudo <hidden-root>/nails config unset nixos_flake
sudo <hidden-root>/nails config show   # every effective value and its source
```

`config set` and `config unset` keep the file's comments and every other key,
check the result as `config validate` does and replace the file at once, only
when it lies on the hidden volume `nails` runs from. The backend watcher and the
sleep guard of the running session keep the settings it started with, so a
change reaches them at the next activation. The hidden volume root and the
state file stay where the session recorded them: `deactivate` records the
session's end there.
[Changing settings](configuration.md#changing-settings) has the rules.

### Changing the hidden configuration

On NixOS, `nixos-rebuild test` applies a change to the running hidden session.
Give it the target activation builds:

- the legacy configuration, when there is no hidden flake and `nixos_flake` is
  unset: `sudo nixos-rebuild test`. Inside the hidden session `/etc/nixos` is
  the hidden configuration (the decoy's files plus the hidden hardware
  configuration in the upper);
- a hidden flake: `sudo nixos-rebuild test --flake <hidden-root>/nixos#<host>
  --impure`, with `<host>` the decoy's hostname, the configuration activation
  builds (in a session that uses the network-identity module, `hostname`
  prints the hidden name instead), and `--impure` because the flake imports
  the hidden module by its absolute path. For a flake named with
  `nixos_flake`, pass that reference instead.

On a decoy whose `/etc/nixos` holds a flake, a plain `nixos-rebuild test`
builds that flake, the decoy's own, which activation refuses to build: it
fails, or it puts the decoy's own system into the session, without the hidden
module (no panic switch, `system.autoUpgrade` no longer forced off). Always
name the hidden flake there.

Do not use `switch` or `boot`: they try to install a bootloader into the
read-only ESP and fail. The next activation builds the hidden configuration
again from `<hidden-root>/config/nixos/` or your flake, so keep that source in
step with what you test.

On Debian and Ubuntu, change the hidden system like any other: `apt`, edits in
`/etc`, `systemctl enable`. Every change lands in the upper and is the hidden
configuration from then on. A package change also gives hidden sessions a
record of their own, which a later update of the decoy does not reach: see
[Package changes in hidden sessions](#package-changes-in-hidden-sessions).

### Copy-up cost and shadowed decoy updates

The hidden root's upper persists across sessions. OverlayFS copies a lower file
into the upper **in full** the first time you open it for writing, truncate it
or change its mode or owner — even a one-byte edit of a multi-gigabyte file
copies the whole file. On a slow or encrypted backend this can stall for
seconds or minutes.

- The first write to a large file (the Nix database, browser profiles, VM images)
  is slow; later writes are fast.
- The upper only grows: copied-up files and whiteouts persist across sessions.
  Watch space with `df -h <hidden-root>` (`nails check` fails when free space is
  below `minimum_space_mb`); run `nix-collect-garbage -d` and clear caches
  inside the session.
- **A copied-up file shadows later decoy updates.** Once a file is in the upper,
  the hidden session sees that copy, whatever the decoy does to its own file
  afterwards. After the decoy updates itself between sessions, the hidden session
  can see an outdated mix: the Nix database copied up in one session does not
  list store paths the decoy built later, and a hidden `/etc` keeps its old files
  after a decoy rebuild or package upgrade. Store paths the decoy garbage-collects
  do not break the hidden NixOS system: its closure is kept on the hidden volume
  (see "The hidden NixOS system").
- **A kernel update in the hidden session deletes the running kernel's
  modules.** Every hidden session runs on the decoy's kernel and loads its
  modules from `/usr/lib/modules/<release>`. A kernel package update inside the
  session (on Arch Linux, a `pacman -Syu` that brings a new `linux`) deletes
  that tree in the upper, so every later session starts without modules for the
  kernel it runs on: a USB stick, a filesystem or a network card whose driver is
  not loaded yet does not work there. Update the kernel on the decoy instead.
  The `kernel-modules` check warns, and never refuses, when a hidden session
  deleted or replaced that tree, a directory above it or its index
  (`modules.dep`, or `modules.dep.bin`, the form `modprobe` reads), made one
  of those directories anew so the decoy's copy no longer shows through, or
  wrote its own index before the decoy last rebuilt its own; and when the
  decoy itself lacks the tree, as after a kernel update without a reboot. It
  names the path that holds the change and the `discard` that deletes the
  hidden sessions' copy of it. When that path is `/usr/lib/modules/<release>`
  itself, updating the decoy's kernel to a new release and rebooting the decoy
  into it works too, since the new kernel's modules are in a tree of their
  own; a change above it (to `/usr/lib/modules`, `/usr/lib` or `/usr`) hides
  the decoy's modules for every kernel, so there a kernel update does not
  bring them back. For an outdated index, `sudo depmod <release>` in a hidden
  session rebuilds it. An index a hidden session wrote no earlier than the
  decoy's (a `depmod` after installing a module) passes with a note, and a
  decoy without `/usr/lib/modules`, such as NixOS, keeps its modules elsewhere
  and passes. Only root can see whether a directory was made anew, so an
  unprivileged `nails check` that needs to know says it cannot tell and names
  the `sudo` line.
- To drop a path's hidden copy so the decoy's own files show through again, run
  `discard` **on the decoy**, with the hidden volume mounted:
  `sudo /mnt/data/nails discard /etc/nixos` (it lists what it deletes and
  confirms first; discarding `/nix` drops the hidden Nix store and warns first).
  For a separately overlaid filesystem it also removes that filesystem's upper.
  It is refused in the hidden session, where the upper is the live root.

### Package changes in hidden sessions

A hidden session can install, update and remove packages with the
distribution's package manager, and the changes land in the upper like any
other. The package manager keeps its record of what is installed there too,
and that record is where hidden sessions and the decoy drift apart:

- **dpkg** (Debian, Ubuntu) writes each change of a run to its journal in
  `/var/lib/dpkg/updates` first, and its whole record, `/var/lib/dpkg/status`,
  again at the end of the run (and after every 250 changes). The first
  package a hidden session installs, updates or removes gives hidden sessions
  a copy of the record of their own, which
  they keep whatever the decoy does afterwards: after an update of the decoy
  they run its new files under a record that still lists the old versions,
  does not know the packages the decoy installed since, and lists the ones it
  removed. Their `apt` then works from that old record.
- **pacman** (Arch Linux) keeps one directory per package in
  `/var/lib/pacman/local`, which the overlay merges: hidden sessions see the
  decoy's packages with their own changes on top. A package that both a
  hidden session and the decoy changed is listed twice in hidden sessions, and
  they keep their own, older files of it over the decoy's; one a hidden
  session removed and the decoy updated since is listed without its files.
  After a full update in a hidden session and a later one on the decoy, a
  hidden session can fail to start.
- **rpm** (Fedora) keeps a SQLite database,
  `/usr/lib/sysimage/rpm/rpmdb.sqlite`, with its write-ahead log next to it,
  which hidden sessions copy at their first change and keep from then on, as
  with dpkg.

The `package-drift` check warns, and never refuses, when hidden sessions'
record no longer follows the decoy's. For dpkg it names each package the decoy
installed, updated or removed since hidden sessions made their copy of the
record, with its version on each side, and leaves out the packages a hidden
session changed itself: dpkg writes or deletes a package's files in
`/var/lib/dpkg/info` whenever it changes the package, so their copies in the
upper show which packages those are. For pacman it names each package listed
twice or without its files. For rpm it reads both databases with a reader of
its own (no SQLite library, no `rpm` command, nothing written), the
transactions rpm committed to the write-ahead log but has not copied into the
database yet included, and names each package the decoy installed, updated or
removed since, as for dpkg. rpm keeps no file per package beside its database,
so a package counts as one a hidden session changed when the upper holds, or
deleted, one of the files the package installs by either side's record (not
its directories, configuration files or ghost files, which other packages
share or the operator edits), at the place rpm installed it: through the
directory links that rpm's own records give, never read on the decoy. Fedora
records a kernel's modules below `/lib`, which its `filesystem` package
installs as a link to `usr/lib`, so a kernel update in a hidden session
counts as its own by the modules it wrote below `/usr/lib` or the tree it
deleted there. A package that installs no such file, other
than the public keys rpm records as `gpg-pubkey`, which the check leaves out,
is named when its record differs. Activation shows
the same warning before it asks to log you out (unless `-y` skips the
question), so you can answer no, and again among the warnings of its result,
which then exits `9`. A hidden session that deleted or replaced the database
itself draws a warning that names the `discard` that brings the decoy's back.
Where the mount table cannot be read, the check looks up nothing on the decoy
and says it cannot tell, since the table shows where a lookup would mount an
automount point that nothing is mounted on yet.

The check says it cannot tell only where nothing can decide without leaving a
trace or reading what cannot be read:

- an unprivileged `nails check` that would need to read the decoy's database
  on a filesystem that keeps access times: only root reads it without changing
  its access time, so it names the `sudo` line (on a filesystem mounted
  `noatime` no read changes one, and the check reads it without root);
- a symbolic link on the way to the decoy's database: following it changes the
  link's access time;
- a database or an upper that cannot be read (an I/O error, a file larger than
  any package database, a dpkg record in a format NAILS does not know whose
  copy differs from it, an rpm database whose pages or headers do not hold, an
  rpm database or log over 4 GiB, one that records a directory, a file's path
  or a link's target of 4096 bytes or more, longer than a path can be, one
  whose packages, with the links they record and the paths resolved through
  them, would take more than the 256 MiB of memory the check keeps for both
  databases, or one rpm wrote while it was read, twice in a row);
- links in rpm's records on the way to a package's file that make a loop, or
  that lead to a path of 4096 bytes or more: no system resolves such a path,
  so the check cannot tell where the file lies;
- an rpm transaction stopped half way that left a rollback journal: rpm rolls
  it back the next time it opens the database, so the check names neither
  state;
- a dpkg run stopped half way, in a hidden session or on the decoy, that left
  its journal in `/var/lib/dpkg/updates` where hidden sessions see it: dpkg
  adds the journal to its record the next time it runs, so the check names
  neither record and gives the `sudo dpkg --configure -a` that finishes the
  run, which apt asks for there too (the decoy's journal counts only once
  hidden sessions keep a copy of the record, since before that they see the
  decoy's record as the decoy does);
- no mount table;
- a database, a package's file or a directory on the way to one that lies
  behind an automount point that nothing is mounted on yet: the check makes no
  lookup that would mount it, names the point and says to mount it (see
  [What `check` touches](#what-check-touches)).

To bring hidden sessions back in line, make the decoy's changes in a hidden
session too:

- Debian and Ubuntu: `sudo apt-get update` and `sudo apt-get full-upgrade`,
  then install there what the decoy installed and remove what it removed;
- Arch Linux: install the decoy's version of each package the warning names
  again from the decoy's package cache, `sudo pacman -U
  /var/cache/pacman/pkg/<name>-<version>-<arch>.pkg.tar.zst`, or remove one a
  hidden session had removed there again with `sudo pacman -R <name>`. A full
  `pacman -Syu` in a hidden session also updates the kernel package when a
  newer one is out, which deletes the running kernel's modules for every later
  session (see [above](#copy-up-cost-and-shadowed-decoy-updates));
- Fedora: `sudo dnf upgrade --refresh`, then install there what the decoy
  installed and remove what it removed.

Update the system on the decoy, and install in hidden sessions only what the
hidden system needs and the decoy must not have. While no hidden session has
changed a package, hidden sessions see the decoy's record as it is, updates
included. With dpkg or rpm, the first package change in a hidden session means
that every later update of the decoy needs the same update in a hidden
session.

### On-screen visibility

Any on-screen tell that you are in the hidden environment is a shoulder-surfing
and screen-recording liability. NAILS adds none: it changes no prompt and no
terminal colours, and the end of a session writes nothing on the screen, nor
does the power-off of a failed entry. The hidden PID 1 does not name the decoy
filesystems the session carries either, which it unmounts as the session
powers off: a
runtime drop-in keeps its status lines and its log lines about them off the
console unless an unmount fails. Its other lines show as at any shutdown, where
the console shows them (systemd's status lines without `quiet` on the kernel
command line): the units that stop, and the hidden volume's own mount point as
it is unmounted. What the hidden session looks like is up to its configuration;
a hidden desktop that looks different from the decoy's, or a login screen that
does, is itself a tell.

### Disks mounted during the session

The fstab policy covers what the decoy's fstab names. A disk you mount in the
hidden session — a USB drive the desktop automounts, a decoy partition the
policy masked, a Windows partition — is a real disk outside every overlay, and a
read-write mount of it takes your writes (mounting it read-write alone already
writes its superblock).

- The session watcher raises a desktop alert ("Disk mounted with write access")
  for every read-write mount of a disk that is not the session's own storage,
  one mounted below the hidden root included, but not one below
  `<hidden-root>/root` (`session_mounts.alert`, on by default). Its alerts
  appear on the desktop of the account logged in on the machine's own screen;
  while nobody is logged in there, none can be shown.
- A disk mounted over the hidden root itself (with `/mnt` as the root, an
  ordinary `mount /dev/sdc1 /mnt`) takes every file saved under `/mnt` from
  then on. The watcher raises "Disk mounted over a folder in use", naming the
  disk, and `nails status` shows it under the hidden volume; `sudo umount
  /mnt` takes it off. A disk mounted on a parent of the root (`/mnt` over a
  root at `/mnt/data`) hides it the same way and is reported the same way,
  naming its own mount point. NAILS writes nothing there meanwhile, and the
  cover triggers no emergency.
- With `session_mounts.read_only = true`, every disk the session does not use is
  read-only for the session, a disk present at entry once the session watcher
  has started with the hidden boot's default units, and every disk attached
  later as it appears: mounts come up read-only (`mount` warns "write-protected, mounted
  read-only"), `mount -o rw` fails, and writes fail. Turn it on unless you need
  to write to an external disk in the hidden session.
- The shutdown at the session's end unmounts these disks, and the read-only
  setting ends with the power-off, so the decoy's next boot mounts them as
  usual.

A root shell can always set a disk writable again and mount it; the guard is
against automounts and mistakes. Below `<hidden-root>/root`, where NAILS keeps
its layers, every mount counts as the session's own: a disk mounted there raises
no alert and is not set read-only again once mounted. Mount nothing there. See
[Disks mounted during the session](configuration.md#disks-mounted-during-the-session).

### During the session

```
[ ] Work only inside the hidden session; every write lands on the hidden volume
[ ] Do not mount decoy partitions or external disks read-write: the fstab
    policy covers only what the hidden systemd mounts (session_mounts.read_only
    enforces this; the watcher alerts otherwise)
[ ] On NixOS, apply changes with `nixos-rebuild test` (with a hidden flake:
    `--flake <hidden-root>/nixos#<host> --impure`), never `switch` or `boot`
[ ] Keep the emergency command ready: sudo /mnt/data/nails emergency
[ ] Know your physical emergency procedure
```

---

## When things go wrong

Every recovery here follows the same shape. In the hidden session, the way out
is `deactivate`, then `emergency`, then a power-off; a power-off is always safe,
because nothing of the session is installed on the decoy. On the decoy, the
cleanup is `nails recover`, run from a shell with **history off**
(`set +o history`).

### Cleaning up by hand

If `nails recover` cannot run on the decoy (the hidden volume is gone, the binary
does not start), remove an interrupted activation's leftovers yourself:

```bash
set +o history

# 1. Detach the next root and everything below it.
umount -R /run/nextroot

# 2. Remove the session plan and RAM copy, the transition's unit and the
#    runtime guards (blk-availability's stop, NixOS's static addresses, the
#    D-Bus units and the switch's timeout).
rm -rf /run/overlay-runtime
rm -f /run/systemd/system.control/systemd-soft-reboot.service
rm -f /run/systemd/system/blk-availability.service.d/zz-overlay-runtime.conf
rm -f /run/systemd/system/network-addresses-.service.d/zz-overlay-runtime.conf
rm -f /run/systemd/system/dbus.service.d/zz-overlay-runtime.conf
rm -f /run/systemd/system/dbus.socket.d/zz-overlay-runtime.conf
rm -f /run/systemd/system/soft-reboot.target.d/zz-overlay-runtime.conf
systemctl daemon-reload

# 3. Confirm nothing is left.
findmnt -R /run/nextroot          # prints no rows
ls /run/overlay-runtime           # no such file or directory
```

Then close the backend as usual (`umount <hidden-root>`, `cryptsetup close
<mapper>`). If `cryptsetup close` reports the device busy, a service that
started during the activation holds a copy of the next root's mounts in a
mount namespace of its own: `grep -l /run/nextroot /proc/*/mountinfo` names
its processes; restart that service, or power off. Powering off instead does
the same: everything above lives in `/run` and is gone at power-off.

If the activation built a hidden NixOS system, or its switch failed, power
off instead. `nails recover` also writes back the kernel's module loader,
hotplug helper and firmware path, which the hidden system's activation
pointed at its store (the decoy then loads no module and no firmware), and
removes the session's masks in `/run/systemd/system`,
`/run/systemd/system.control` and `/run/systemd/system-generators`, which
keep the decoy's swap, its boot-loader units and the other units the hidden
root does not need masked, and systemd's GPT auto-generator and
zram-generator from running. By
hand, only a power-off does.

**Do not edit or delete `state.json` by hand** — `recover` resets it once the
hidden volume is back.

A plain `reboot` with a leftover populated `/run/nextroot` would be turned into a
soft-reboot into that tree by systemd 255 and newer. The transition step refuses
any tree the plan did not arm and detaches it, so this cannot enter the hidden
root. The decoy then starts its userspace again in place instead of rebooting,
with the records a soft-reboot leaves. Clean up first.

### Specific situations

**Interrupted activation** (the activation was killed, crashed or failed after it
built `/run/nextroot`). `nails status` reports an interrupted entry and exits 7
with "run `nails recover`". Run it. Residue: whatever the build wrote stays in the
upper on the hidden volume; the decoy is untouched. Ctrl+C during activation
rolls the entry back by itself. An activation killed while it held the decoy's
mounts `noatime` (see [What `check` touches](#what-check-touches)) leaves them so:
`findmnt` shows `noatime` where the fstab says otherwise, and the decoy records
no access time meanwhile. `nails recover` gives each mount the mode it had,
from the session plan; a reboot does too.

**Deactivation refuses or fails** in the hidden session. Use `nails emergency`:
it kills every hidden program and powers off, with the session plan or
without.

**The session plan is gone** (`nails status` reports the hidden root without
its session plan: the plan in `/run/overlay-runtime` is missing, unreadable, or
was written by another NAILS version). `deactivate` still powers off, as it
needs no plan. `emergency` needs none either: it tells the hidden root by its
root overlay and powers off.

**The mount table cannot be read** (`nails status` reports the place as unknown
and names `/proc/self/mountinfo`). Without the table NAILS cannot tell the
hidden session from the decoy, so nothing that needs it goes on: `activate`,
`deactivate`, `discard`, `recover` and the `rehearse` steps refuse (an
`--offline` scan, which scans only the images it is given, still runs, and the
next step it names then reads as it does on the decoy), the last
step before a switch powers off, and `emergency` with a session plan powers off
at once (`--reboot` reboots). The
window refuses a menu entry's start, and opened from a terminal it takes itself
for a hidden session: it shows its Emergency control from the start, and of its
tools it offers at most a hidden session's (Verify, Rehearsal and Settings),
never Discard Hidden Changes, Set Up Hidden Volume or Activation Options. Run
the command again where `/proc` is mounted and readable. A mount whose path or
options hold a byte that is not valid UTF-8 is read as any other, and is no such
case.

**The switch is refused** (the decoy's programs close for the entry, then the
machine powers off). Right before PID 1 switches, NAILS checks the hidden
root's init the way PID 1 will and masks the decoy units the hidden system must
not start. When that or another required part of its work fails, it keeps the
reason, never on the decoy disk, and powers the machine off. It does not start
the decoy's userspace again: a soft-reboot back into the decoy writes records an
ordinary boot never writes. Power on and open the volume again: `nails status`
shows `Last switch: refused at <time>` with the reason, which was kept on the
hidden volume (`switch_refused` in `status --json`). The record still says
active, so run `nails recover` once, fix the cause and activate again. The next
`activate` or `deactivate` clears the reason. A hidden root accepted on the
decoy's own storage (`--allow-decoy-storage`) keeps no reason: the step writes
nothing to the decoy's disk. A failure before the plan can be read keeps no
reason either.

**The switch stops halfway** (the programs have closed, but the screen stays
dark or still and no login screen comes). Once the old system's units have
stopped, PID 1 can go to sleep with work still queued and wait until something
wakes it. This matches a fault in systemd,
[systemd issue #44107](https://github.com/systemd/systemd/issues/44107). In
NAILS's NixOS VM tests 7 of about 13,000 switches stopped this way, one more in
a test run set up to provoke it, and one more in an ordinary run
(`session-console-history`, where the stall report's key press woke PID 1
after 600 s). Press Alt+Up
with the left Alt key on the computer's keyboard: in the tests that woke PID 1
and the switch went on. If nothing happens, power off. If you leave it, the
machine powers itself off about 30 minutes after the switch began. That is the
job timeout of `soft-reboot.target`, at which systemd's own unit switches by
force and skips NAILS's last step before the switch: the hidden session would
start without the masks that keep its systemd from swapping onto a decoy disk
or mounting one read-write. NAILS makes that timeout power the machine off
instead, from activation to the end of the session, so the hidden session never
starts that way. The same holds for a switch that anything else holds up that
long, such as a service whose stop never ends, and for any other soft-reboot in
that time, one in the hidden session included. Activation refuses
where nothing would happen by itself: when service watchdogs are off, as
systemd then takes no action at a job timeout, and when a drop-in sets
`JobTimeoutSec=infinity` for `soft-reboot.target`. After the reload activation
makes, service watchdogs are off only where `systemd.service_watchdogs=` on
the kernel command line, or with systemd 257 and older in the `SystemdOptions`
EFI variable, turns them off, as every reload of PID 1 sets them to what those
say. A drop-in with a shorter value moves the 30 minutes. Activation refuses a
longer one.
Once the machine is off, the decoy comes up as after a power loss (see
below).

systemd fixed that issue in 259.10, 260.6, 261.4 and 262.1. The releases before
them in each series have it (259 to 259.9, 260 to 260.5, 261 to 261.3 and 262).
On 3 November 2026 every release of 254 to 258 had it too (258.12 was the
newest), and no supported decoy had the fix, neither in its systemd release nor
as a patch of its package: Debian 13 had systemd 257.13, Ubuntu 24.04 255.4,
Ubuntu 26.04 259.9, NixOS 26.05 260.5 and NixOS unstable 262. The nixpkgs
update to 262.1
([NixOS/nixpkgs#577812](https://github.com/NixOS/nixpkgs/pull/577812)) was not
merged yet. On NixOS a hidden system that activation builds runs its own
systemd in the session, and that systemd runs every soft-reboot in the
session, so its release counts too.

**The hidden session hangs.** Switch to a text console (Ctrl+Alt+F2), log in and
run `nails emergency`; if nothing responds, power off. A stuck user service can
delay an orderly `deactivate` by up to `DefaultTimeoutStopSec` (90 s by
default); `emergency` does not wait for it.

**Suspend / resume.** Suspend keeps the whole hidden session — the overlay, the
open mapper and the master key — resident behind the hidden lock screen, and the
decoy is not running at all. Do not suspend during a session. Set the decoy's
logind lid switch to `lock`
([decoy-requirements.md](decoy-requirements.md)), and set `sleep_policy.mode` in
`nails.toml`: `block` keeps the host awake for the session, a closed lid
included, `teardown` powers off when the host is about to sleep.

**Power loss / crash / hang.** On the next boot the decoy comes up normally:
nothing of the session is installed on the decoy, and `/run` is gone. If
`nails status` reports a recorded state that does not match, run `nails recover`
once. Residue: the upper on the hidden volume only.

**Backend loss** (USB pulled, I/O errors) in the hidden session. The hidden
root's upper is on the backend, so the session itself starts failing. The backend
watcher alerts you. Run emergency from the RAM copy: `sudo
/run/overlay-runtime/control emergency`; it needs nothing from the hidden volume.
Power off if that does not respond.

**Volume full (ENOSPC).** Copy-up or a session write fails. Free space from
inside the session (`nix-collect-garbage -d`, clear caches) or deactivate
normally and `discard` a bloated path from the decoy. Do not delete files
directly out of an upper or work directory by hand.

**OOM.** If the kernel killed the NAILS process during activation, treat it as
an interrupted activation above.

---

## Advice for you

This is advice about you and your habits. NAILS cannot check or enforce any of
it. The limits behind it are in the [threat model](threat-model.md).

### A laptop that was out of your control

This covers a border check, a repair, a seizure, or a laptop left where someone
could work on it.

- Assume it was changed and its disks were copied. You cannot prove otherwise.
- Do not type the hidden volume's passphrase on it. Do not unlock or attach the
  hidden volume there, and do not run `nails` from it.
- NAILS does not detect tampering. Someone with the machine can change the
  unencrypted boot partition or the firmware, or add a hardware keylogger, and
  capture what you type later (the "evil maid" attack). This is
  [out of scope](threat-model.md#out-of-scope).
- Reinstalling the decoy does not remove changed firmware or added hardware.
- If the hidden volume was on a disk they had, stop writing to that disk. Two
  copies taken at different times can show that space which looked unused has
  changed.
- To get your data back, unlock the volume read-only on a computer you trust,
  for example one started from Tails, and copy the files out. Do not run
  programs from that volume. Move to new storage with a new passphrase.

### Typing the passphrase safely

- NAILS releases never ask for the hidden volume's passphrase. You type it into
  the unlock tool you started yourself, such as `cryptsetup` or VeraCrypt. If
  something else asks for it, do not type it.
- Read the prompt first. A `sudo` password prompt is not the volume's prompt.
- Do not put the passphrase on a command line or in a file. A command line can
  end up in shell history and logs.
- Do not let a desktop disk dialog or password manager on the decoy save it.
- Cover your hands. Do not type it near cameras, windows or other people.
- A keylogger, in hardware or in a compromised decoy, records it. NAILS cannot
  see that. If you doubt the machine, do not type it.

### Passphrase strength

- Use at least seven words picked by dice from a diceware list, such as the EFF
  long list. Seven words are about 90 bits. Eight are better for data that must
  stay secret for many years.
- Do not use quotes, lyrics, names, dates or words you chose yourself.
- Whoever has a copy of the disk can guess offline for as long as they like.
  The key derivation function (PBKDF2 or Argon2id) makes each guess slower. It
  does not save a short or predictable passphrase. VeraCrypt volumes for NAILS
  use [PBKDF2](backends.md#veracrypt-volumes-made-with-argon2id).
- Use different passphrases for the decoy, the outer volume and the hidden
  volume. They should not resemble each other.

### Backups

The hidden volume can fail or be lost. Keep a backup of the files you need.

- Copy files, from inside a hidden session, to a second encrypted drive that
  was [prepared elsewhere](#where-setup-happens). Or copy them on another
  computer or a live system, with the hidden volume unlocked read-only. Do not
  copy them while on the decoy: the copy would leave traces there.
- With `session_mounts.read_only = true`, the backup drive is read-only in the
  session. Use the other way then.
- Unmount and close the backup drive before you unplug it. Store it away from
  the laptop. It shows that you keep encrypted data.
- Do not keep images of the whole disk or partition that holds the hidden
  volume. Comparing an old image with the disk can reveal the hidden volume.
- Do not sync hidden files to a cloud service. The provider keeps its own
  records of the account, times, sizes and addresses. A sync client under the
  decoy's account can also [pull the files back](#remote-state-and-sync-clients)
  onto the decoy.
- A header backup is as sensitive as the volume. An old one still opens with
  the old passphrase, so changing the passphrase does not protect a copied
  header. A separate LUKS header backup also shows that a LUKS volume exists.
  Never store a header backup on the decoy. A detached header is different: the
  volume cannot be opened without it, so back it up with the same care.

---

## Threat-model limitations

The adversary, assumptions and out-of-scope list are defined in
[threat-model.md](threat-model.md). This section covers the operational side of
the limits operators most often miss.

### Compelled disclosure

NAILS is built for one coercion case: you are made to unlock the **decoy**
once, and the decoy is then examined offline. For that case to hold:

- The decoy's credentials must open the decoy and nothing else. Use a deniable
  backend for the hidden volume and never reuse a passphrase between the two.
- The decoy must be amnesic, the last session must have ended with a clean
  `deactivate` or `emergency`, and the machine must have been powered off.
- Check before you rely on it: `nails rehearse` on the real machine, and
  `verify --offline --examiner` against an image of the decoy. Remove, or be
  ready to explain, every setup trace it lists: encryption tooling, headers,
  random-looking space, crypttab entries, history.
- Use the decoy normally between sessions, so its logs account for the hours
  the machine ran.

NAILS does not help if you are made to disclose the **hidden** volume's
credentials, if coercion continues after the decoy is unlocked, if the disk is
imaged more than once and compared, or against an examiner who concludes a
hidden volume exists from the setup traces even without proof. The
[threat model](threat-model.md#compelled-disclosure-of-the-decoy) states the
line precisely.

### Shared decoy account and persona modes

The hidden root's lower is the decoy root, so the hidden session starts with the
decoy's users and **the decoy's homes**: every account, credential store and
application profile in the decoy home is visible and usable inside the hidden
session — browser profiles and cookies, SSH/GPG keys and agents, password-manager
databases, shell/editor/application history and caches. Changes made in the
hidden session go to the upper, so the decoy home on disk stays as it was.

`[persona]` in `nails.toml` sets how the hidden session relates to the decoy
account. `persona.mode = "fresh-home"` gives the hidden session an empty home,
created once in the upper at the first entry, so nothing of the decoy home shows
through. `persona.mask_inherited` writes masks for the named autostart entries
and user units into the upper at each entry. See
[configuration.md](configuration.md#persona-modes). In the default
`shared-home` mode, sign in to the hidden session's own accounts for sensitive
work rather than the decoy's, and treat using the decoy's logins in the hidden
session as an informed choice.

#### Inherited autostart, services and autologin

The hidden session inherits what the decoy starts automatically: enabled system
services, autostart entries (`~/.config/autostart`, `/etc/xdg/autostart` and, on
NixOS, the autostart directories of the Nix profiles), enabled user services and
timers, lingering, and display-manager autologin. Sync, cloud and messaging
clients therefore run under the decoy identity and can contact remote servers
and your other devices. `nails check`, and the `inherited-autostart` warning in
activation's pre-flight output, report what needs review: what you or
third-party software added, lingering, autologin, and the clients on a short
list of known trace writers, tagged remote-linked (a name-only heuristic). The
desktop's and the distribution's own components are counted but not reported;
see [Inherited decoy state](configuration.md#inherited-decoy-state). In
`shared-home`, `nails check` also says on a line of its own that the hidden
session starts in the decoy home.

Disable what you do not want **inside the hidden session**: mask the unit
(`systemctl --user mask syncthing.service`), remove or override the autostart
entry, or, on NixOS, leave it out of the hidden configuration. The change lands
in the upper, so it takes effect for the hidden session only and the decoy is
unchanged. **Lingering is a decoy setting** — disable it on the decoy itself.
Disabling changes what *runs*; it does not roll back remote or account state.

**Autologin repeats at the switch.** The soft-reboot starts a fresh display
manager, and one set to log an account in automatically logs it in again, as
at boot: after `activate` the hidden desktop opens without a password. The
session ends in a power-off, and at the decoy's next boot its desktop opens the
same way, as at any boot. Plasma Login Manager 6.7 and
later are the exception on systemd 256 and later, which counts soft-reboots:
they log in on their own after a full boot, and after a soft-reboot, such as
the entry, only with
`Relogin=true` under `[Autologin]` or, from 6.8, under the seat's
`[Autologin][seat0]`, whose `Relogin` counts first where it sets one. NAILS
logs nobody in and leaves the setting alone; `nails check` lists an autologin
it finds in the decoy's GDM, SDDM, Plasma Login Manager or LightDM
configuration, whatever `Relogin` says, and keeps listing it while the decoy
has it, even once the hidden session turns it off. It reads the files as the
display manager does, in its order (in each order it may take, where its
locale decides), so an empty setting in a file read later turns autologin off
(see [Inherited decoy state](configuration.md#inherited-decoy-state)). To keep
autologin on the decoy but have the hidden session start at its login screen,
turn it off in the hidden session only:

- NixOS, with any display manager: add
  `services.displayManager.autoLogin.enable = lib.mkForce false;` to the hidden
  configuration (`config/nixos/configuration.nix` on the hidden volume, or the
  hidden flake). The next activation builds it in.
- Debian and Ubuntu: inside a hidden session, edit the display manager's file.
  For GDM set `AutomaticLoginEnable=false` in the `[daemon]` section of
  `/etc/gdm3/daemon.conf` (Debian) or `/etc/gdm3/custom.conf` (Ubuntu). For
  the others, empty the setting in the file the display manager reads last,
  which overrides its drop-ins: `autologin-user=` in the `[Seat:*]` section
  of `/etc/lightdm/lightdm.conf` for LightDM, `User=` under `[Autologin]` in
  `/etc/sddm.conf` for SDDM or in `/etc/plasmalogin.conf` for Plasma Login
  Manager; create the file if it is missing. Empty it in the same file under
  the sections for the seat as well, wherever a file sets it there: LightDM
  applies each `[Seat:…]` section that matches the seat, such as
  `[Seat:seat0]` or `[Seat:seat*]`, after `[Seat:*]`, and Plasma Login
  Manager 6.8 and later read `[Autologin][seat0]` instead of `[Autologin]`
  when a file has it. A Plasma Login Manager drop-in that marks the setting
  immutable with `[$i]` has to be edited itself. The edit lands in the upper,
  so it applies from the next activation and the decoy keeps its own setting.

#### Remote state and sync clients

Ending a session keeps the hidden changes in the upper, out of the decoy's view.
It cannot reach state a remote server or another device already holds. For
two-way sync and account-bound clients (Syncthing, Nextcloud/Dropbox, an IMAP
Sent folder, browser sync, messaging apps) running under the decoy identity:

1. The hidden session writes to a synced folder (in the upper, invisible on the
   decoy).
2. The live client pushes that data to the server or peer before the session
   ends.
3. Back on the decoy, the client reconciles and **pulls it back onto the decoy
   disk**, where an examiner can recover it.

The overlay cannot prevent this. **Ending the session is not a rollback of your
online accounts.** Mitigations, strongest first: do not start the decoy's
account-bound clients in the hidden session (mask them as above), and quit or
disconnect every sync/cloud/mail/messaging client before sensitive work; treat
anything they touched as already on the remote.

#### Shared network identifiers

The hidden session shares the host's network identity. It also starts with the
decoy's machine-id, hostname, MAC addresses and NetworkManager profiles
(including VPN autoconnect), because they come from the decoy root; NAILS changes
none of them. Correlation through these is out of scope for the overlay. To
present a different identity, apply it in the hidden configuration (the hidden
NixOS generation, or the upper's `/etc`); NAILS ships optional snippets
(`nix/modules/hidden-network-identity.nix`,
`nix/modules/network-identity/00-hidden-identity.conf`). NetworkManager has no
global VPN-autoconnect switch, so disable it per profile with `nmcli connection
modify <vpn> connection.autoconnect no`. What the snippet changed on the
running system (a random MAC address, another hostname) lives in the kernel,
and every session ends in a power-off, so it ends with that kernel. The decoy
boots with its own addresses and hostname. `nails emergency --reboot` reboots
fully, and the decoy then boots afresh as well.

### Network anonymity and Tor

NAILS hides the hidden session from an offline examiner of the decoy disk, not
from a network observer. The session reaches the network over the decoy's own IP
address and connection, with the decoy's machine-id, hostname and MAC addresses
([Shared network identifiers](#shared-network-identifiers) above). It does not
anonymise traffic and routes nothing through Tor. For anonymity against an ISP,
a Wi-Fi operator or a remote service, use a tool built for it — Tor Browser,
Tails or Whonix. NAILS is itself installed from [Tails](install-from-tails.md).

You may run Tor Browser, or route the hidden session through a Whonix gateway,
inside the session if you choose. Run it from inside the session so its files
live in the upper and never reach the decoy disk: a Tor Browser bundle or
flatpak in the hidden home, Tor Browser added to the hidden NixOS generation,
or a Whonix gateway VM the session routes through. A gateway VM's virtual
network is kernel state, which ends with the power-off at the session's end.
One caveat, and it matters: doing so is
deniability-neutral only if the decoy plausibly uses Tor too. Tor traffic is
recognisable on the wire, so if the decoy never touches Tor, even occasional Tor
use from the hidden session leaves an ISP-visible "Tor from this machine, at
these times" signal — a network record that places Tor use on this machine
during the hours a hidden session ran, and so works against the decoy.

The rule: keep the hidden session's network behaviour consistent with the
decoy's, or do not route it through Tor.

#### Tor mode of the kexec preview

The unreleased [kexec preview](kexec-preview.md), which makes no safety claim,
has an opt-in [Tor mode](kexec-preview.md#the-tor-mode) for its hidden session.
The released tool does not have it. The line `network tor` in the volume's
`etc/nails/kexec.conf`, followed by `nails-kexec init`, switches it on. Read this
first:

> Tor mode hides where you connect. It does not hide that you use Tor. Your internet provider and
> the local network see that this computer talks to Tor, and when. If the decoy system never uses
> Tor, Tor appears on your line only while a hidden session runs. That is a record outside this
> computer which dates your sessions, and nothing NAILS does can remove it. Turn this mode on only
> if the decoy also uses Tor regularly, in a way you can explain. Otherwise leave it off.
>
> This is not Tails. Browse with Tor Browser inside the session. The local network still sees this
> computer's MAC address and name, and devices on it stay reachable without Tor.

### SSD wear-levelling

SSDs distribute writes and keep spare blocks, so `shred`/`truncate`/`wipe` on an
SSD are mostly ineffective and old data can survive in remapped cells. Use
full-disk encryption so wear-levelled blocks are encrypted, use a whole-device
or partition hidden volume (a file container does not activate), and **never enable TRIM/discard
on, or `fstrim` through, a volume that contains a hidden volume** — discards
destroy or expose it.

### Storage backend hazards

[backends.md](backends.md) has the support matrix and per-backend guidance.
Across all setups:

- **Discards destroy or expose hidden volumes.** Never pass cryptsetup's `--allow-discards`,
  never mount with `-o discard`, never `fstrim` the outer or hidden volume.
- **File containers expose timestamps.** Using a container updates its
  mtime/ctime; ctime cannot be restored, so it shows when it was last used.
  Activation refuses a hidden volume in a file container on any disk.
- **Do not open a container file for writing during a session** — overlayfs
  copies the whole file up.
- **Copy-on-write filesystems and SSDs keep old blocks.** Put the hidden volume
  on a whole device or partition on CoW/SSD decoys, and disable automatic
  snapshots of any filesystem that holds a container.

### Outer-volume maintenance

For a VeraCrypt hidden volume, **write to the outer volume only in protection
mode** (`--protect-hidden=yes`): without it, writing to the outer volume can
overwrite and destroy the hidden volume. `cryptsetup --type tcrypt` **cannot**
provide this protection, so do not use cryptsetup to write to the outer volume of
a VeraCrypt container that holds a hidden volume. Seed the decoy content of the
outer volume **once**, when the volume is created, so you rarely need to write to
it again.

### Cold-boot and running-memory attacks

DRAM retains data briefly after power-off (longer when cold). Every session
ends in a power-off, but the contents fade only with time. A warm reboot, as
`nails emergency --reboot` asks for, does not clear RAM: the memory stays
powered across the reset, and the firmware wipes it only if it honours the TCG
Platform Reset Attack Mitigation request (the MOR bit). Setting MOR writes an EFI
variable, that is NVRAM on the decoy machine, so NAILS does not set it. Only a
power-off, followed by a few minutes without power, lets the contents decay:

- Do not suspend during a session. `nails emergency` and `nails deactivate`
  both power off. Leave the machine off for a few minutes before you hand it
  over.
- Harden the decoy kernel so freed memory is wiped: add `init_on_free=1` to the
  decoy kernel command line. The hidden session runs on the same kernel, so this
  covers it too. Do not add `page_poison=1`: on a kernel built with page
  poisoning (the NixOS kernel is) it takes precedence over `init_on_free` and
  turns it off, so the kernel overwrites freed pages with a pattern but leaves
  its freed small allocations (slab objects, such as the names of files the
  session opened) as they were. The `memory-wipe` pre-flight check reads the
  booted command line and, when it is silent, the kernel config
  (`CONFIG_INIT_ON_FREE_DEFAULT_ON`, from the running kernel's own
  `/proc/config.gz` or the copy in `/boot` or `/usr/lib/modules`), and warns
  when the decoy kernel does not zero freed memory, `page_poison=1` included.
  A copy behind an automount point that nothing is mounted on yet, such as a
  `/boot` that systemd mounts on first use, is not looked up: where nothing
  else it reads tells, its pass says it cannot tell and names that path and
  the point.
- There is no complete software defense against a memory dump of a running
  system; the protection is preventing access while it runs.

Keeping the key out of RAM or encrypting idle RAM does not cover a live
seizure. TRESOR holds the master key in the CPU's debug registers instead of
RAM, and FridgeLock encrypts pages while the machine is suspended, but both
protect only the *key* and *cold* memory: the live working set — the overlay's
writable upper, the page cache and every running process's memory — must be
plaintext in RAM to be usable at all while the volume is mounted, and neither
mechanism touches it. A DMA-capable peripheral (a Thunderbolt or USB4 device, a
PCIe or NVMe/M.2 card, an ExpressCard) makes this worse: it reads RAM straight
off the bus without involving the CPU, so a register-only key is no defence —
the TRESOR-HUNT attack (ACSAC 2012) used a DMA write to inject kernel code that
spilled TRESOR's key out of the debug registers into ordinary RAM and then
DMA-read it. An IOMMU set to remap DMA is the hardware defence against this. The
`dma-protection` pre-flight check reads whether the IOMMU is remapping DMA
(from `/sys` and the kernel command line) and whether a Thunderbolt/USB4
controller reports DMA protection (`iommu_dma_protection`), and warns when a
live memory attacker could read RAM over the bus. It judges each IOMMU group:
where the kernel leaves the IOMMU off by default (no `intel_iommu=on`, as on
NixOS), the firmware's Kernel DMA Protection still turns it on, but remaps only
the devices behind a Thunderbolt or USB4 port and leaves every internal device,
and any card added to an internal PCIe or M.2 slot, identity-mapped, so the
check warns about the identity-mapped groups even while a docked device's group
is remapped. The warning names the devices in those groups, and
`lspci -s <address>` tells you what each is: a kernel also identity-maps some
built-in devices on purpose, as AMD's does for an APU's integrated GPU while
memory encryption is off, and the names tell such a device from a card in a
slot or a docked one. Like the MOR bit it cannot enable the firmware's DMA
protection for you, so the fix is to turn VT-d/AMD-Vi and Kernel DMA Protection
on in BIOS/UEFI setup (and `intel_iommu=on` on the decoy kernel command line
where the kernel does not remap by default) and, above all, to power off before
the machine leaves your control.

### What has not been validated on hardware

The session is validated in virtual machines. Fedora's support is provisional
until a run on real hardware has passed (see the
[Fedora notes](decoy-requirements.md#fedora)). These are open until measured on
real hardware:

- the time from the trigger to the power-off on a real desktop;
- GPU, Wi-Fi, VPN and Bluetooth coming back after the switch into the hidden
  session, NVIDIA's proprietary driver, docks and external displays;
- decoy roots unlocked with a TPM-sealed key (the mapping survives the
  soft-reboot, but anything in the hidden session that measures into PCRs changes
  them for the rest of the uptime);
- decoy roots on storage the initrd assembled beyond LUKS and LVM (mdraid,
  multipath, an iSCSI root): a soft-reboot never assembles that storage again,
  so no service stopped at the switch may tear it down;
- GRUB's `grubenv` (keep `/boot` read-only, as the fstab policy does);
- user services that do not stop promptly, delaying an orderly switch or
  power-off up to `DefaultTimeoutStopSec`.

Secure Boot does not affect a soft-reboot, which loads no new kernel.

Rehearse on your own machine before relying on it.

---

## Additional resources

- [threat-model.md](threat-model.md) — the adversary model NAILS assumes
- [decoy-requirements.md](decoy-requirements.md) — amnesic decoy setup and
  decoy-side history hardening
- [backends.md](backends.md) — storage backend matrix and deniability notes
- [architecture.md](architecture.md) — how the session is built, and why it
  takes the whole root with a soft-reboot
- [bash-history-forensics.md](bash-history-forensics.md) — history-protection
  mechanics
- [SECURITY.md](../SECURITY.md) — vulnerability reporting policy
- [README](../README.md) — project overview
