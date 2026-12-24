# Changelog

All notable changes to NAILS (NixOS Anti-forensics Isolation & Layering System) are documented in
this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and the project
uses [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) for commit history.

Each release is one annotated `v*` tag: a single workflow builds, rebuilds, tests and attests it
and drafts the GitHub release, which a maintainer then publishes (see `RELEASING.md`). The section
of this changelog for that version becomes the release notes word for word, and
`docs/verify-release.md` explains how to verify the assets.

## [Unreleased]

### Upgrade notes

- The kexec entry's program has one name and one place. `nails` and `nails-init` go to the volume's
  top, `init` and `init --clone` move them to `/usr/local/sbin` of the volume's system, and
  `<volume>/nails` stays as a link, so the same path works before and after. A volume set up by an
  earlier preview holds the program as `nails-kexec`: `activate` refuses it (`kernel-hook`) until
  you run `init` again on NixOS, or put the programs in place by hand for a copied system
  ([docs/kexec-install.md](docs/kexec-install.md#after-an-update)). A unit of your own that runs
  `/usr/local/sbin/nails-kexec` must name `/usr/local/sbin/nails` instead.
- `nails gui` and the window run the engine, the window's program and `nails-kexec` only when root
  owns each of them and every directory above it, and neither group nor others can write any of
  them; otherwise they refuse (`untrusted_file`) and name the lines that fix it. Files put in place
  with `sudo install -m0755`, as the README shows, on a volume whose filesystem root is root's
  (`mkfs` makes it so) already pass. On a volume whose root belongs to your account, run
  `sudo chown root:root /mnt/data && sudo chmod go-w /mnt/data` once, with your mount point.
  A file the refusal names is replaced by a root-owned copy (the line it names, `sudo install`
  then `mv`), not changed with `chown`: a program that held the old file open for writing would keep
  writing to it.
- The window and its helper speak protocol 2; a window and a helper of different builds do not
  talk.

### Added

- `check` makes every check of the computer's hardware and the volume's disk (the drive, the
  volume's header, attached disks, the IOMMU, the display) in one run, also before the first `init`,
  instead of stopping at the first refusal.
- `activate` and the other verbs print a `fix:` line under a refusal, as `check` does. They name the
  kept checks as `check` and `docs/kexec-refusals.md` do (`decoy-persistence`, not
  `system-persistence`).
- `media` lists the disks in words on a terminal, with the `unfence` line that opens each one. Piped,
  its lines are as before.
- `init --clone` checks and asks everything before it copies: the new password, whether a kernel can
  start the lockdown module, whether the copy fits, and, on a terminal, whether you accept a visible
  LUKS or BitLocker header. It writes `accept-visible-header` only when you type `yes`. During the
  copy it says every ten seconds how much is copied.
- `activate --cancel` asks for a `yes` on a terminal before it powers off. `emergency` never asks.
- The release carries the window. The archive holds `gui/`, a bundle with its own glibc loader and
  every library the window loads, so no library of the computer is loaded, NixOS included. Unpack
  it beside the engine on the hidden volume ([docs/gui.md](docs/gui.md#installing-the-window)), and
  `nails gui` opens it; the release's engine now has the window's launcher and root helper. On the
  decoy the window still opens only on a desktop whose trace test has passed. The launcher judges
  every file of the bundle as it judges the window's program (`untrusted_file`), and reports a
  window that ends with a failure as it starts (`launch_failed`) instead of success. The release SBOM
  lists the window's crates and the bundle's C libraries, and the bundle ships their licence texts.

### Security

- The entry no longer carries a serial console (`console=ttyS0,115200n8`) into the session's kernel,
  whose whole start then went out on a line another machine can record. `check` and `activate` name
  the word among the start settings they drop.
- `init --clone --with /var/lib/sss` leaves out sssd's cached password hashes, its secrets and its
  memory cache, so a domain password of the decoy no longer opens the copy.
- The fence denies FireWire and DAX nodes and those of Fusion-MPT controllers. A MegaRAID, Adaptec or
  3ware controller's own node stays open to root in the session.
- `KExecWatchdogSec = 10min`, with blanks around the `=`, refuses the entry as it does without them. A
  FIFO named like a keyring no longer hangs `check` and `activate`. Names other users chose reach
  root's terminal escaped. `init` runs the system's own `nix`, not one the caller's `PATH` leads to.
  The keys enter the RAM disk only at the load. The window's helper wipes the line that held the
  clone's password.
- `nails-kexec check` and `activate` change no access time on the decoy. They read systemd's,
  sysctl's and modprobe's settings files, `/etc/default/kexec` and `/etc/passwd` with a plain open, so
  on a decoy mounted `relatime` each of those not read for a day took the minute of the check or of
  the entry, and so did every link on the way to a file. Every read now goes through a copy of the
  mounts that keeps no access time. A settings file that holds a byte that is no UTF-8, or a link
  that leads nowhere, no longer refuses the entry.
- The check of a NixOS decoy's `/etc/nixos` enters no directory of the Nix store through a link: a
  `result` link led it through a whole system. It names such a link, and refuses a tree deeper than
  32 directories.
- `nails-kexec activate` and the soft-reboot entry refuse a machine whose firmware has an ACPI ERST
  table unless the decoy booted with `erst_disable`, whatever pstore's backend reads: the kernel
  writes the record of a fatal machine check into ERST past pstore. On such a machine add
  `erst_disable` to the decoy's kernel command line: `boot.kernelParams` on NixOS,
  `/etc/default/grub` and `update-grub` on Debian and Ubuntu, `grubby` on Fedora, the boot loader's
  entry or `/etc/default/grub` on Arch (`docs/kexec-install.md`). A backend turned off with
  `pstore.backend=none` or an empty value is no longer refused by name.
- A second ERST table, which shows as `ERST1` and `ERST2`, refuses like the first. `erst_disable`
  counts only where the kernel's own parser reads it as one of its options: not after `--`, not
  inside quotes, with the kernel's spaces (tab, line feed, vertical tab, form feed, carriage return,
  space and byte 0xA0).
- Three more writers of a panic refuse the kexec entry and the soft-reboot entry: the IPMI driver
  unless its `panic_op` reads `none` (add `ipmi_msghandler.panic_op=none` to the kernel command
  line), `mtdoops` with a flash partition, and Hyper-V, which reports every panic to the host. The
  hidden kernel boots with `ipmi_msghandler.panic_op=none`.
- `nails-kexec init --clone` refuses a new password that opens an account of the decoy, as `init`
  on NixOS does (`clone-password`), and asks again, up to three tries.
- Nix builds, checks and parses the hidden system with NAILS' settings only, written on the hidden
  volume, on the soft-reboot entry and in `nails-kexec init` alike. The decoy's `/etc/nix/nix.conf`,
  `/etc/xdg/nix/nix.conf`, `NIX_CONFIG` and remote builders (`/etc/nix/machines`) no longer
  apply, so a decoy `post-build-hook`, cache or builder cannot see the hidden system's store paths.
  A hidden build that relied on a substituter or builder set in the decoy's settings now builds
  locally or from cache.nixos.org. The global flake registry is off (`flake-registry =`), so no
  hidden build asks channels.nixos.org for it. A `name=flake:<id>` entry in `NIX_PATH`, as a
  flake-built NixOS sets it, is resolved through the decoy's registry to its local path before a
  channel build; an id pinned to nothing local refuses the build.

### Fixed

- `nails-kexec init --clone` gives every file it takes from `/etc/skel` to the account whose home it
  fills. They stayed root's, so on Fedora's KDE Plasma `~/.config` could not be written: the desktop
  showed "Configuration file not writable" dialogs and PowerDevil never started. A clone made before
  this change is repaired in its session with `sudo chown -R USER: /home/USER`.
- An octal escape in the type or the options of an fstab line is read as `libmount` reads it, so that
  `tmpf\163` is `tmpfs`. NAILS kept it as written. Such a line is still not plain, and `verify` also
  reads its options as written, as systemd up to 258 does, and lists what either reading would
  leave unchecked. The mount commands `verify` prints quote their options.
  this change is repaired in its session with
  `sudo find /home/USER -xdev -uid 0 -exec chown -h USER: {} +`.
- The advice for the `drive` refusal, in the window and in the CLI report, and for `vmd` in the window,
  now says what they refuse.
- Activation still refuses when the system manager does not answer in time about the units of the
  switch (`switch-units`), and now says to try again when the computer is less busy, not to remove a
  setting.
- The sleep guard powers the machine off when it cannot read or write its count of starts in
  `/run` (a full `/run`, say). It used to guard on uncounted, so a guard that kept crashing there
  was restarted for ever and never powered off.
- The sleep guard powers the machine off when it does not hold its inhibitors within a minute of
  starting. A start that hung, on a logind that never answered say, left the session unguarded.
- The SELinux check no longer refuses NixOS with nixos-selinux, where `/etc/selinux/config` is a
  link into the Nix store: it reads the file the link leads to and warns that a switch since the
  boot may have changed it. A link anywhere else, or one whose file cannot be read, still fails.
- A hidden NixOS system whose setup script (`activate`) fails is now a warning in the `activate`
  output and in `nails status` until the next activation, not only a log line.
- The operator guide's panic unit runs the RAM copy, `/run/overlay-runtime/control emergency
  --poweroff`, instead of the binary on the hidden volume, so it works when that volume hangs or is
  pulled out, and powers off from PID 1 (`FailureAction=poweroff-immediate`) when the copy is missing,
  fails or hangs (killed after 30 seconds). A second small unit keeps it loaded from boot, so a press
  reads no unit file from the volume. Replace a panic unit made from an older guide.
- The sleep guard is started again whenever it ends, with a watchdog. Each restart raises a desktop
  alert and a warning in `status`; a guard that keeps ending powers off.
- The help of `init`, its refusal of a malformed source and the window's hint showed a configuration
  under `/etc/nixos`, which is the decoy's folder. They now show the volume's, `/mnt/data/nixos`. If
  you followed the old example, the decoy's disk holds your hidden configuration.
- The help and `docs/cli.md` list only the exit codes each command returns.

## [0.4.0-rc.1] - 2026-12-11

### Upgrade notes

- A hidden session never goes back to the decoy any more. `deactivate`, `emergency` without a flag,
  the watcher's automatic emergency and the window's Emergency all power the machine off. Scripts
  that waited for the decoy's login after `deactivate` must wait for a power-off instead.
  `deactivate --poweroff` still works and changes nothing. The JSON of `emergency` names the
  request without a flag `default` (it was `return_to_decoy`), and `deactivate` reports
  `poweroff_requested` only. A `nails.toml` that sets `window.emergency = "return"` still loads, and
  that setting now powers off; `config set window.emergency return` is refused, as `return` is no
  longer a choice.
- Activation now refuses layouts that the write fence cannot keep read-only, which 0.3.0-rc.3
  entered: a hidden root that is a folder or subvolume of a decoy filesystem (which
  `check --allow-decoy-storage` still accepts); a hidden volume in a container file on any disk, one
  on a drive of its own included, since the filesystem that holds the file is mounted at entry and
  the fence counts it as the decoy's; a hidden filesystem straight on a partition of a decoy disk
  with no LUKS or VeraCrypt mapping between; a decoy ZFS dataset, and a decoy filesystem or swap
  area on a ZFS volume, an nbd or ublk device; a decoy disk under md, LVM RAID, bcache, drbd or any
  device-mapper target but `linear`, `striped` and `crypt`; a writable loop device bound to a decoy
  file; and a kernel crash store that the mute does not reach (a `ramoops` console region, ACPI ERST
  unless the decoy boots with `erst_disable`, mtd or a block device). `activate` names what it
  found, and nothing is staged. No container file on a disk activates any more: before you activate
  with the new binary, move the hidden volume to a partition or a whole drive, behind LUKS or
  VeraCrypt where it shares a disk with the decoy. In a session the decoy's disks are closed to
  every process, so `nails rehearse scan` and a mount of a decoy partition the session masked run
  on the decoy, after the power-off.
- Entries below that describe what the way back does (the `/run` scrub, the kernel log cursor,
  journald's sockets, the process numbers, the network state put back, the login and boot records
  made to read as a power cycle, the zram reset, the decoy mounts made again) describe code that no
  session reaches any more, and this release removes it. The hidden `nails reconcile-records` and
  `nails boot-writer` command lines, which only units left by that code started, are gone with it:
  either is now an unknown subcommand that ends with exit status 2, and the shell completions no
  longer list them.
  `nails verify` still reports the pieces an older release's way back left in `/run`.
- A `nails.toml` that still sets `accept_persistent_decoy` is refused by the new binary, and the
  decoy is no place to edit it. Before you move `<hidden-root>/nails.new` over `<hidden-root>/nails`,
  run `<hidden-root>/nails.new config validate` inside a hidden session (it checks the
  `config/nails.toml` next to it), delete the key if it is reported, and pass
  `--allow-persistent-decoy` on the activations that need the override.
- NAILS now requires Linux 6.1 or newer. On an older kernel `check` fails the new `kernel-version`
  row (exit 4) and `activate` refuses, and so they do where the running kernel's release cannot be
  read or its version told; the row names the running release and the floor. The check reads the
  release from the kernel (`uname`) and starts no program. NAILS starts the programs it runs as root
  with every mount `noatime` and makes the decoy's local disk mounts `noatime` while the service
  manager reads them, both through `mount_setattr` (Linux 5.12). The default kernel of Debian
  13 (6.12), Ubuntu 24.04 (6.8) and 26.04 and of current NixOS is new enough. On a NixOS decoy that
  boots an older long-term kernel, boot a newer one before you activate with the new binary.
- A decoy whose fstab mounts another disk or a RAM filesystem at or below the hidden root, a
  `noauto` line included, can no longer activate: `check` fails `fstab-policy` (exit 4) and
  `activate` refuses, where 0.3.0-rc.3 left the line to the hidden systemd. (A line that mounts the
  hidden volume itself was refused before, by `backend-entries`.) With the hidden root at
  `/mnt/data`, a line for `/mnt/data/backup` is one. Before you activate with the new binary, mount
  the hidden volume where the decoy's fstab mounts nothing, or move or remove that line. The same
  holds for a mount or automount unit that a boot target links at such a path, and for a hidden
  NixOS configuration whose `fileSystems` mount something there, the hidden volume itself included,
  which 0.3.0-rc.3 entered too: a hardware configuration generated in a session while the volume was
  mounted has such an entry. Activation now refuses that build before it activates it. Remove the
  entry from the hidden configuration in a session entered with `nails activate --overlay-only`.
  That session runs with the hidden `/etc` of the last activation, whose fstab may still have the
  line: activation keeps the line off there, so the hidden systemd does not mount it, and warns of
  it, until a build without the entry replaces that `/etc`. A mount or automount unit of the hidden
  configuration (`systemd.mounts`, `systemd.automounts`) that a boot target links at such a path
  refuses that session too, since the last activation wrote it into the hidden `/etc`. Remove such
  a unit from the hidden configuration in a hidden session before you move the new binary into
  place, and apply that there with `nixos-rebuild test` (see Changing the hidden configuration in
  docs/operator-guide.md): a later activation that builds the configuration would replace that
  `/etc` too, but not one that refuses the build for a `fileSystems` entry at such a path.
- On Debian and Ubuntu every activation, and on NixOS `nails activate --overlay-only`, now decides
  the fstab the hidden session runs with as it decides the decoy's. A line a hidden session added
  to its own `/etc/fstab` gets the decision a line of the decoy's gets, where 0.3.0-rc.3 left it to
  the hidden systemd: a disk the decoy has not mounted when you activate, or a network filesystem,
  is kept unmounted in the session, and has to be mounted by hand there. A line for a disk that is
  not there at activation, such as one the hidden crypttab opens, is masked, and without `nofail`
  the session then runs without `local-fs.target`, as activation warns: give such a line `nofail`.

### Changed

- Every hidden session ends in a power-off. The kernel that ran the session never hands the machine
  back to the decoy: its memory, kernel log, network state and process counter end with it.
  `deactivate` refuses only while a program blocks shutdown, then records the session inactive and
  powers off. It no longer mounts the decoy root, marks the hidden volume for deferred removal or
  arms a second soft-reboot, and it no longer refuses where the hidden session's PID 1 lacks the
  switch's guards or where the session plan in `/run` cannot be read. `emergency` without a flag
  powers off in the hidden session, and `--reboot` still reboots fully. The watcher's automatic
  emergency powers off with or without the session plan. The window offers Power Off alone when you
  deactivate. A hidden session whose PID 1 crashes now powers off, a kernel panic in it reboots at
  once through the firmware, and a switch that hangs until `soft-reboot.target`'s job timeout (30
  minutes) powers off (see Security).
- The write fence: the decoy's disks are read-only in the kernel for the whole hidden session, so a
  program that writes to them around the overlays gets an error instead of leaving a trace. The
  fence stays up until the power-off that ends every session. At entry NAILS makes every decoy
  filesystem read-only at the superblock, mutes the kernel's crash store, sets every decoy disk, its
  partitions and the devices stacked on them read-only with `BLKROSET`, turns discard off on them,
  makes efivarfs and pstore read-only, and denies every open of those devices and their raw
  passthrough nodes through a device-cgroup program. Activation refuses layouts the fence cannot
  keep read-only, as the upgrade notes list. A step of the fence that fails at the switch ends the
  session in a power-off. What the fence does not cover is in Security and in [The write
  fence](docs/threat-model.md#the-write-fence).
- NAILS now requires Linux 6.1 or newer: `check` fails the new `kernel-version` row (exit 4) on an
  older kernel and `activate` refuses.
- Fedora is admitted, provisionally (see Added). The platform table gates Fedora on its edition
  (os-release `VARIANT_ID`) as well as its release: Cloud is the tested edition, and Workstation,
  KDE Plasma Desktop, any other edition and a Fedora host that names none run with a warning that
  NAILS has not been tested on that edition, in `init`, `check` and `activate`. The `platform` row
  of `check` names a tested edition (`Fedora 44 Cloud`). Nobara and Ultramarine are refused below
  release 44 or without a release, and from 44 run with the untested-derivative warning.
- Arch and its known derivatives, Enterprise Linux rebuilds (RHEL, CentOS, AlmaLinux, Rocky, Oracle)
  and SteamOS are each refused with a reason that names them and says NAILS has not yet validated
  them or does not target them. Arch is not admitted yet. A derivative whose os-release `ID_LIKE`
  names `debian` or `ubuntu`, such as Linux Mint, now runs with a warning that NAILS has not tested
  it, instead of being accepted silently. A host whose `ID_LIKE` names `debian` or `ubuntu` and also
  `fedora`, `rhel`, `centos` or `arch` is refused, naming that family. A host that boots from a
  sealed composefs image is refused even when it does not set `/run/ostree-booted`. The refusals of
  an unsupported host end with every release NAILS supports.
- `check` and activation now warn on Ubuntu 26.04 instead of treating it as a clean tested release.
  A known upstream issue affects it: after the switch into the hidden session, AppArmor blocks
  chrony and CUPS from reaching systemd and the journal, so the clock does not sync and printing
  times out. 26.04 remains a tested release. The fault is upstream, not in NAILS. Ubuntu 26.04 joins
  the automated distribution tests, beside Debian 13 and Ubuntu 24.04.
- Discards (TRIM) reaching the hidden volume now refuse activation instead of only warning:
  forwarding TRIM leaves a readable map of used and free blocks, and writing an outer volume with
  discards on can destroy a hidden volume inside it. A LUKS2 mapping with runtime or stored discards
  is included, and a stack that rests on RAM-only zram devices alone is excepted. The new per-run
  expert flag `--allow-discards` on `activate` and `check` turns the refusal into a warning for one
  activation. It is listed by `--help`, not `-h`, changes nothing about the encryption mapping, is
  never stored in `nails.toml`, and is distinct from cryptsetup's open-time `--allow-discards`. See
  docs/backends.md.
- An armed kdump on the decoy now refuses activation instead of only warning (see Security).
  `--allow-persistent-decoy` accepts it for one run, with a warning.
- The persistent-decoy risk override is a per-run flag only. `--accept-persistent-decoy` is renamed
  `--allow-persistent-decoy` (on `activate` and `check`), matching `--allow-decoy-storage`, and the
  storable `accept_persistent_decoy` key is removed from `nails.toml`. A config file that still sets
  the key is refused with a note that it is now the per-run flag.
- The `--no-preflight` flag is removed. Activation always runs the full pre-flight registry, so the
  decoy-entry (`backend-entries`), decoy-flake (`nixos-build-target`) and discard (`backend-detect`)
  refusals run as part of every activation. Drop `--no-preflight` from any script.
- `reset-upper` is renamed `discard` and hidden from the command list. It still takes a path, lists
  what it would delete and confirms first, and its `--json` envelope reports the command and its
  error code as `discard`. `discard` now takes `--allow-decoy-storage`, as `init`, `activate` and
  `check` do.
- The `doctor` alias for `check` is removed. Run `check`.
- The hidden `nails reconcile-records` and `nails boot-writer` command lines are gone with the way
  back. Either is now an unknown subcommand that ends with exit status 2.
- A decoy whose fstab mounts something at or below the hidden root is now refused: `check` fails
  `fstab-policy` (exit 4) and activation refuses the entry (see the upgrade notes). The refusal
  covers an automount, a tmpfs and a line for the hidden volume itself, in the decoy's fstab and in
  a hidden NixOS build's, which activation decides right after the build, and a mount or automount
  unit that a boot target links outside the fstab. It names the root and what to do.
- An activation without a build (`activate --overlay-only`, and every activation on a host other
  than NixOS) now decides the fstab the hidden session runs with as well, not only the decoy's own.
  Each line the decoy's fstab does not hold gets the decision the decoy's lines get, but one at or
  below the hidden root is kept off (masked, or skipped where a boot target requires it) rather than
  refused, so the session entered to remove it still starts, and activation warns of it. A hidden
  fstab that is not a regular file, cannot be read, or holds a line the hidden systemd may read
  otherwise than NAILS refuses the activation, unless the file is the decoy's own, byte for byte.
  See docs/configuration.md.
- `nails check` and activation refuse while anything on the decoy may run updatedb (the new
  `locate-database` check). updatedb writes the name of every file it finds into a database on the
  decoy disk, so a run while the hidden volume is mounted writes every name on the volume there. No
  flag lifts it, and a `PRUNEPATHS` or `services.locate.prunePaths` that skips the volume does not
  lift it either. The fix it prints is to purge the locate package (`sudo apt purge plocate`, `sudo
  dnf remove plocate`, `sudo pacman -Rns plocate`) or set `services.locate.enable = false;` on
  NixOS, or to mask and stop each unit and remove the cron or `at` entries that name updatedb.
  Fedora installs and enables plocate by default. Earlier in this cycle the check read the prune
  lists and passed a run that skipped the volume. That reader was cut and replaced by this stricter
  rule.
- The `incremental-history-flush` check no longer reads zsh's startup code. Earlier in this cycle it
  read zsh's startup code and every hook it reaches, which warned for nearly every real `.zshrc`. It
  was cut, and no refusal went with it. A zsh the commands were typed into, the operator's login
  zsh, and a zsh where one of the startup files the check lists is there always warn, with the fix
  to type the decoy commands in a bash whose `PROMPT_COMMAND` runs no `history -a` or `history -w`,
  a `fish --private` or dash. The check now reads the settings of the shell the command was typed
  into, names the shell and the setting, reads bash's startup files in `/etc` and the home, and
  knows fish.
- The decoy needs no `ip`, `nft` or `iw` any more: NAILS asks the kernel over netlink instead of
  starting them. `host-tools` no longer requires `ip`, and the `network-tools` warnings of `check`
  and `activate` and `deactivate`'s warnings about a missing tool are gone. The host-tools check
  requires only the tools NAILS actually spawns: `systemctl`, `loginctl` on every host, `dmsetup`
  when the hidden volume is on device-mapper, and `nix` on NixOS, and names a missing one with an
  install hint for `apt`, `dnf` or `pacman`.
- On a decoy root mounted `relatime`, `nails check`, activation and the way back no longer leave the
  moment they ran in the access times of the decoy's programs, libraries, data files and unit files
  (see Security).
- The machine-readable `--json` output moves to contract version 2 (`schema_version` is now `2`), a
  breaking change for scripts. Every command but `completions` prints exactly one envelope on
  stdout, and `activate` no longer streams progress lines before its result. The envelope's `ok` is
  `true` only when the exit code is `0` or `9`. `status` reports where the machine is as `place`
  (`decoy`, `hidden`, `activating` or `unknown`) and the one thing that needs the operator as
  `attention`, replacing the version-1 `posture`, `session`, `state` and `state_source` fields. An
  error carries a stable `code`, the human `message` and a typed `next` step in place of the
  free-form `hint`. A cancel reports an error with the code `cancelled`, no data, and exit `130`. An
  internal error is the error `internal_error`, with exit `1` (it exited 101). A JSON schema per
  command ships under `docs/schemas/`.

  Exit codes that changed in this release:

  | Code | Before | Now |
  |---|---|---|
  | 1 | failed; also a "no" at the `activate` or `deactivate` question | failed, or not possible here. A "no" at any prompt now exits 130 instead |
  | 130 | Ctrl+C | Ctrl+C, and a "no" at any prompt |

  Codes 2, 3, 4, 5, 6, 7, 8 and 9 keep their meaning. Scripts that read the removed JSON field
  names, that treated a declined prompt as exit 1, or that parsed `activate --json` as a stream of
  lines must be updated.
- `config show --json` now names in `data.sources` the source of each key of a table too, written
  `table.key` (`persona.mode`, `sleep_policy.mode`). A table the file holds, even as the empty
  header an `unset` leaves, no longer makes each of its keys look set by the file. The schema
  version stays 2.
- An error that a flag of its command accepts for one run names that flag as its `allowable` under
  `--json`: `activate`, `check`, `init` and `discard` name `decoy_storage` when they refuse a hidden
  root on this computer's own storage. A refused check in `check --json` names `persistent_decoy`,
  `decoy_storage` or `discards`. A refusal no flag covers names none.
- `recover` on the plain decoy now also resets a record on the hidden volume that cannot be read or
  trusted (malformed, failing its integrity check, from a newer release, or unreadable), which left
  activation refusing with no command to clear it. `--json` reports the outcome `record_reset`.
  `recover` gives each refusal the next step that fits it, and a recovery that itself fails exits 1
  with the error `recover_failed` instead of 6.
- `decoy-persistence` warns of a `kernel.core_pattern` that hands core dumps to a handler other than
  systemd-coredump, and of a unit systemd-coredump starts for each crash. Ubuntu 24.04 and 26.04 run
  apport, which logs the path and the command line of each crashing program to
  `/var/log/apport.log`, so a stock Ubuntu decoy warns until apport is stopped (`systemctl disable
  --now apport.service`). A pipe to `/bin/false` or `/bin/true` passes.
- `check` and activation warn (`hidden-volume`) about any label on the hidden volume's filesystem,
  not only one with a telling word in it. Even a neutral label such as `data` shows in
  `/dev/disk/by-label`, systemd's device units, file managers and `lsblk`. The warning says to
  remove the label where setup happens, not on the decoy (on ext4, `e2label <device> ''`).
- `backend-detect` reads LUKS1 as well as LUKS2 headers, describes a device opened with a detached
  header, warns where a header of another volume or a LUKS2 secondary header was left at the start,
  follows a loop device over a block device into that device, warns of one attached without
  autoclear, names a VeraCrypt mapping and refuses it like a cryptsetup mapping when it forwards
  discards, and names cascade layers, dm-integrity, dm-verity and the LUKS2 sub-devices for what
  they are. See docs/backends.md.
- Every check of `nails check` and activation that looks where a filesystem can be mounted on demand
  (`/usr/local`, `/var`, `/boot`, `/.snapshots`, the homes) makes no lookup that would mount an
  automount point that nothing is mounted on yet. Where it would, the check says it cannot tell,
  names the path and the automount point, and says to mount the point (for example `ls /usr/local`)
  and run `check` again. Warn-only checks warn, and `decoy-persistence`, `fstab-policy` and
  `unattended-upgrade-run` refuse. `check --json` lists such places as `inherited.not_read`, and
  `status` and the window count such a decoy as one that may keep a record.
- `rehearse` reports a decoy on a copy-on-write or compressed filesystem (btrfs, bcachefs, zfs or an
  f2fs with compression) as "not checked" rather than "clean" for leaked-then-deleted traces, since
  a raw plaintext scan can neither reach old copies nor read a compressed extent. A plain f2fs gets
  a clean result.
- The operator is now resolved from `PKEXEC_UID` before `SUDO_UID`.
- When systemd is too old for a soft-reboot, `check` and activation say how to upgrade this host the
  way its distribution documents it, instead of naming the Debian, Ubuntu and NixOS releases
  whatever the host.
- `check` shows the "NixOS profile" section only on NixOS, or where an explicit NixOS build target
  is configured.
- The checks that need the hidden volume, skipped once the `hidden-volume` check fails, now give the
  reason `requires the hidden-volume check to pass`.
- On a host that runs SELinux, activation gives the root of each overlay's upper, and each directory
  on the way to the operator's home, the SELinux label of the decoy directory it stands for, so the
  hidden `/` is no longer `unlabeled_t`. Where the kernel may run SELinux, a label that cannot be
  copied refuses the activation and undoes it. Every copy of the binary in `/run` that PID 1 starts
  NAILS's own steps from gets the label `system_u:object_r:bin_t:s0`, and activation refuses where
  the loaded policy would not start such a program from PID 1 in `unconfined_service_t`. Elsewhere,
  as on a stock Debian, Ubuntu or NixOS host, nothing changes. See docs/decoy-requirements.md.
- `--nixos-flake` and `nixos_flake` refuse the decoy's own `/etc/nixos`, and every directory below
  it, in more spellings, and compare directories by device and inode, so a link and a bind mount of
  `/etc/nixos` count. The `nixos-build-target` check now passes only a path or a `path:` reference,
  a URL whose transport is a local file with no authority, and a plain remote reference
  (`github:owner/repo`, `git+https://example.org/repo`). Name the flake by its absolute path or a
  plain URL.
- A cancelled activation says what it left. On a hidden volume of its own it reads "Activation
  cancelled. It wrote nothing to this computer's disk.", followed, once a hidden NixOS build has
  begun, by "Anything already built stays on the hidden volume for the next activation." The
  `--json` cancel envelope and the window carry the same words.
- `rehearse plant` sends its notification canary with normal urgency, where it used low urgency,
  which a desktop may show without a banner.
- On NixOS, for a hidden root that is a folder or a btrfs subvolume of a filesystem the decoy uses,
  `suspicious-nails-reference` also refuses a line of `/etc/nixos` that names the root's own place,
  with `--allow-decoy-storage` or without it.
- The time code no longer uses chrono, which RustSec lists as unmaintained (RUSTSEC-2026-0543). The
  times NAILS writes stay as they were, and the local times `status` shows stay the same for the
  zones of the tz database. OpenWrt's `/etc/config/system` is no longer read. A timestamp in the
  state file in a form NAILS never wrote now makes the file corrupt.
- The hidden session's state file can now record which Linux family the host belongs to, without
  changing its on-disk format. A state file written by a 0.3.0 pre-release loads unchanged.

### Added

- Fedora is admitted, provisionally: the Cloud edition of Fedora 44 and 45 runs the same whole-root
  session as Debian and Ubuntu, with SELinux enforcing and the targeted policy. A permissive
  SELinux, or a Fedora host where SELinux does not run, makes `lsm-status` warn, and another policy
  fails it. Other editions run with a warning, a release after 45 runs with a warning too, and one
  before 44 is refused. Its support stays provisional until a run on real hardware has passed. What
  a Fedora decoy needs is in the Fedora section of docs/decoy-requirements.md.
- `nails config set <key> <value>...` and `nails config unset <key>...` change settings in
  `nails.toml` in place, so no editor touches it. Only the keys named change: comments, order and
  every other key stay. The result is checked as `config validate` checks a file and replaces the
  old one atomically, under a lock. A setting is written only on the volume the running binary lies
  on: a `--config` file on any other volume, the decoy's included, a link at the file, a file with a
  second name and a mount inside the volume are refused (exit 4). While a hidden session runs, the
  hidden volume root and the state file point only where the session recorded them. A key or value
  the file does not take is a usage error (exit 2), a file that would not be valid is the error
  `config` (exit 3), and Ctrl+C or a SIGTERM before the rename stops the change (exit 130). Both
  take `--json`. `init`'s next steps and the README name `config set` inside a hidden session
  instead of a `.new` file moved into place.
- `window.emergency` in `nails.toml` chooses in advance how the window's Emergency control ends a
  hidden session: `poweroff`, the default, or `reboot`, as `--reboot` does. Only the window reads
  it. The control powers off wherever the window cannot be sure of the setting.
- The coming window, `gui/nails-gui`, on the Slint toolkit with its software renderer. It is not
  part of the release yet. With it come a root helper, `nails helper --stdio`, and a launcher,
  `nails gui`, both built only with the `gui` cargo feature, so the released binary has neither
  command (a flake check runs the shipped binary to prove it refuses them). The helper speaks one
  JSON line per request, answers with the envelope and exit code the CLI gives under `--json`, and
  runs what the CLI confirms as a plan and an apply with a single-use token. `nails gui`, run as
  `sudo <hidden-root>/nails gui`, refuses on the decoy on a decoy that keeps a persistent record and
  on every desktop whose disk, journal and D-Bus trace test has not passed, which today is every
  desktop, and in a hidden session always opens. The window runs with no supplementary groups,
  `no_new_privs`, core dumps off and an environment from an allowlist, and its title, app id,
  program and process name are all `session`. A build with the window program writes, at every
  activation, a hidden session menu entry "Session" and a polkit action for the helper, into the
  hidden root's upper only. The window covers the decoy's check and activation (with "Allow for This
  Activation…" for a refusal a flag accepts, after the word "allow" is typed), Activation Options,
  recovery, deactivation, a held Emergency control on every page of a hidden session, Verify with
  Scan an Image, Rehearsal, discard, set up of the hidden volume, and the settings.
- New checks in `nails check` and activation:
  - `decoy-nix-trace` warns when a decoy that is not NixOS holds what a Nix install leaves behind
    (`/nix`, the daemon units, `/etc/nix`, the `nixbld` group and build users, the shell hooks),
    since a Nix on the decoy writes what it installs to the decoy disk under each package's name.
  - `kernel-modules` warns when hidden sessions cannot load the running kernel's modules, as after a
    kernel package update in a hidden session (on Arch Linux, a `pacman -Syu` that brings a new
    `linux`), and prints the `discard` that fixes it.
  - `package-drift` warns when hidden sessions' package database no longer follows the decoy's
    (dpkg, rpm and pacman), names each package with its version on each side, and gives the commands
    to run in a hidden session. Activation shows it before it asks to log you out. It never refuses.
  - `lsm-status` names the Linux Security Modules the kernel runs and judges SELinux where it runs:
    it refuses a policy other than `targeted`, a configuration changed after the boot, a context
    outside `s0`, a `nails` process in a domain other than `unconfined_t` or `unconfined_service_t`,
    and a policy that would not start NAILS's steps or the disk guard as needed, and warns when
    SELinux is permissive.
  - `backend-encryption` warns when the hidden root's storage has no encryption of its own, or only
    the decoy's own, naming the device.
  - `outer-volume` warns when another VeraCrypt or TrueCrypt mapping of the hidden root's storage,
    its outer volume most of all, is open read-write, since cryptsetup has no hidden-volume
    protection.
  - `backend-partition-type` refuses a hidden root on a partition of a disk the decoy boots from
    whose GPT type systemd-gpt-auto-generator acts on at boot (`/home`, `/srv`, `/var`, `/var/tmp`
    or swap). The no-auto flag turns the first four into a warning, and the refusal gives the
    `sgdisk --typecode` command that fixes it.
  - `unattended-upgrade-run` refuses while a daily unattended-upgrade run is in progress (see
    Security).
- `check` notes when the installed cryptsetup cannot open a VeraCrypt volume whose header key is
  derived with Argon2id (VeraCrypt 1.26.29's "Argon2"), and advises making both the outer and the
  hidden VeraCrypt volume with PBKDF2.
- `check` and activation warn when a DMA-capable device could read RAM over the bus: no IOMMU
  remapping, identity-mapped IOMMU groups, or a Thunderbolt or USB4 controller without DMA
  protection. The warning names the devices and says how to change the firmware setting, and to
  power off before the machine leaves your control.
- `nails activate` and `nails check` refuse a decoy with a pending offline system update staged (a
  `/system-update` or `/etc/system-update` marker, on the decoy or in the overlay upper). For a
  marker in the upper the refusal names the `discard` command that deletes it.
- `decoy-persistence` judges tuned, tuned-ppd, firewalld and ABRT by how their units start them and
  by their running processes. tuned or tuned-ppd that logs to a file refuses activation, which
  `--allow-persistent-decoy` turns into a warning for one run. firewalld logging to a file or to a
  persistent journal namespace, and ABRT in use, warn. The residue catalog has a row for each
  (`tuned-log`, `firewalld-log`, `abrt-spool`), and docs/decoy-requirements.md says how to fix each.
- `check` and activation warn (`decoy-persistence`) while sssd is in use on the decoy, including its
  Kerberos ticket cache socket `sssd-kcm.socket`, which Fedora 44 Cloud enables by default. A decoy
  joined to a domain (Active Directory, FreeIPA) is out of scope in the threat model. The advice
  turns sssd off and names the files to remove.
- `check` and the `inherited-autostart` warning list the autologin of Plasma Login Manager, KDE's
  display manager. On systemd 256 and later, Plasma Login Manager 6.7 and later log in after a
  soft-reboot only with `Relogin=true` (docs/operator-guide.md).
- `status` reports why and when the last session switch was refused, instead of a refused switch
  going unexplained. The reason is kept on the hidden volume, never on the decoy disk, and shown
  once you open the volume again. `status --json` reports it as the `switch_refused` attention with
  a `switch_refusal` object (`reason` and `at`). The next `activate` or `deactivate` clears it.
- `check` and `rehearse` document and probe more of the cross-distro residue a session can leave on
  a persistent decoy: chrony's drift and real-time-clock files, NetworkManager connection records,
  the Plymouth boot log, snapper timeline snapshots, copy-on-write and compressed storage history,
  and the GRUB boot-success counter on Fedora. The residue catalog also lists a pending offline
  update and sssd on a decoy joined to a domain, and `verify` lists both among its areas not
  checked.
- docs/backends.md weighs VeraCrypt's rule that on Linux a hidden volume be mounted only from a live
  system, which a NAILS setup does not meet, and passes on VeraCrypt's warning for hidden volumes
  made in file containers with VeraCrypt 1.26.6 through 1.26.28: if you rely on deniability,
  recreate the container and its hidden volume with 1.26.29 or later, away from the decoy, then
  securely erase the old container.
- The NixOS VM tests and the distribution tests count the writes to the decoy disk from the host,
  through QEMU dirty bitmaps the guest cannot reach (the block-write oracle), and report each with
  its sectors and, on ext4, the file or metadata area. The switch phase is judged against a plain
  soft-reboot of the same decoy, and the session phase must write nothing at all. Both only report
  (see The block-write oracle). The distribution
  tests run Fedora 44 and 45 in the smoke and records suites, and a new access-time scenario ages
  Debian 13, Fedora 44 and Fedora 45 decoy disks and fails on any read a plain soft-reboot does not
  make.
- The forensic oracle scans btrfs images, the default root of Fedora and Arch decoys. plaso cannot
  read btrfs, so on btrfs no timeline runs and the verdict says `partial` (exit 3), never `clean`.
  Of a whole-disk image the restore channel now compares every byte outside the root filesystem as
  well. The oracle real-image nightly also images real Fedora 44, Fedora 45 and Arch btrfs decoys,
  the Fedora ones with SELinux enforcing and the release binary, with record-level positive controls
  on Fedora. Two kinds of bulk_extractor line no longer stop a scan, and a carved login record is
  also subtracted by an identical record in the control image's login files (ci/oracle/README.md).

### Fixed

- NAILS reads the mount table byte for byte. One byte that is not valid UTF-8 anywhere in
  `/proc/self/mountinfo` failed the whole read, and most readers then took the table for empty.
  Where the mount table cannot be read at all, each safety path now takes its fail-closed end: the
  last step refuses the switch, the emergency powers off at once (or reboots, as asked) and names
  the side `unknown`, `activate`, `deactivate`, `discard` and `recover` refuse, `status` reports the
  place as unknown, and the window shows its Emergency control from the start. The decoy's fstab is
  read with such a byte kept as its octal escape. A btrfs decoy root whose subvolume name is not
  valid UTF-8 is refused.
- The fstab policy reads every option by its name, alone or with a value, as systemd's fstab
  generator reads it, and takes the last of `noauto` and `auto`. A line such as `noauto,auto`,
  `noauto,auto=1` or `noauto,x-systemd.automount=0` is mounted at boot, and the hidden systemd
  mounted such a disk read-write. `comment=systemd.automount` counts as an automount. A `noauto`
  line is taken for one the boot never mounts only where NAILS reads every option it gives. One with
  any other option, or an option with a backslash or a quote, is masked with its automount, and
  `nails check` names the option. A `noauto` line of a local filesystem that the decoy does not
  mount is masked in the hidden session, also where nothing NAILS reads pulls it in, and a `noauto`
  line whose mount another line needs is kept off. A line for `/usr` is read as one its boot target
  requires. The warnings say whether a boot target will not, or may not, be reached, and `nails
  status` lists the masks a target requires.
- The session decides the decoy's mount, swap and automount units outside the fstab as it decides
  fstab lines. A disk the decoy mounts through a unit of its own (NixOS's `systemd.mounts`, an
  enabled `.mount` unit, `systemd.mount-extra=`) was mounted read-write by the hidden systemd, a
  swap unit of its own swapped onto its disk, and the ESP the GPT auto-generator mounts at `/efi`
  (Arch Linux) was missing from the hidden session. A mask now also goes into
  `/run/systemd/system.control`, where on NixOS it lost to a unit in `/etc/systemd/system`.
- A hidden session reaches `local-fs.target`, `remote-fs.target` and `swap.target` when the session
  keeps off a decoy filesystem or swap that the target requires. On Debian 13 a session entered with
  the ESP unmounted ran without `local-fs.target`. Such a unit is now skipped by a start condition
  that never holds, with its fsck, makefs and mkswap units, and masked where NAILS cannot follow
  what it pulls in. An entry whose device is not there at activation is masked as before, and
  `check` and `activate` warn that the target will not be reached. `nails status` lists each such
  unit with why (`required_units` in `status --json`).
- Units that fail in the hidden root and have no job there are masked there:
  `systemd-remount-fs.service` and `systemd-growfs-root.service` on Debian 13, and GRUB's
  `grub2-common.service` on Ubuntu 26.04. The hidden session no longer runs zram-generator.
- The whole-root session overlay pins `index=off`, `metacopy=off` and `redirect_dir=nofollow` on
  every host. On a kernel that turns these on by default (such as Arch's), data could stay in the
  lower layer after a rollback.
- A decoy mount point that is a symlink (for example `/home` linking to `var/home`, as on
  ostree-based systems) is resolved to its real path inside the decoy root, so NAILS decides, mounts
  and masks the filesystem where the decoy really keeps it, and the hidden session no longer starts
  in emergency mode there.
- A btrfs decoy root is accepted only when the mounted root is a real subvolume. A bind mount of a
  plain folder on btrfs is refused before activation instead of failing later. A subvolume whose
  path holds a comma is refused.
- The attach gate refuses more storage that lies on the decoy's disk: a partition of a loop device
  whose image file lies there (`losetup -P`, or a disk image opened in a file manager), a partition
  of an md array whose devices lie there, a hidden root on an `nbd` or `ublk` device unless
  `--allow-decoy-storage` is given, and one on a ZFS volume outright. It judges nested image files
  as deep as they go, follows a stack of any width, and refuses as `storage_unjudged` where it
  cannot tell. It no longer says `per /etc/fstab` of a root no fstab line mounts, and never says to
  remove a line the decoy's own boot needs.
- `backend-entries` reads only plain fstab and crypttab lines, whose fields NAILS splits and decodes
  as `libmount` and systemd do, and fails every other line, with `--allow-decoy-storage` or without
  it, naming what it could not read and saying to write the line plainly. It reads only the options
  it lists (in `nails-base/src/hidden_root/separation/known.rs`, with why each is harmless). It now
  fails a line that binds, swaps on, mounts or opens the hidden volume, its container file or a file
  in it, through a key file, `header=`, `tcrypt-keyfile=`, a key device or a device or path an
  option names (`journal_path=`, `logdev=`, `device=`, `tpm2-device=` and others). It fails a line
  that has the boot write over a device of the hidden volume's drive (`x-systemd.makefs`, a crypttab
  `swap`, `tmp` or plain-mode line), which could destroy the volume. It follows a device's path in
  `/dev` only while its links stay in `/dev`, fails a line with `_netdev` for the hidden volume's
  device, and refuses a line for another device of the hidden root's btrfs filesystem. It no longer
  says to remove a line the decoy's own boot needs, and with `--allow-decoy-storage` it lets be the
  decoy's own fstab lines for `/` and the system folders, and the crypttab line its boot opens, on
  an encrypted decoy too.
- The check that the state file lies on the hidden volume follows every symlink and `..` on the way
  to the file as the kernel does, and refuses what it cannot settle. Several symlink layouts that
  lead out of the volume passed it before.
- A disk mounted below the hidden root during a session (one at `/mnt/data/usb` with the hidden root
  at `/mnt/data`) counted as part of the hidden volume: it raised no alert, the read-only guard
  never set it read-only, and `rehearse` did not read it. The session now tells its own storage
  below the hidden root by device.
- The residue report of every activation, and `nails verify`, count the loop device under the hidden
  volume's own crypt mapping as the hidden volume's, instead of warning "Open loop device not
  backing the hidden volume".
- `decoy-persistence` catches a syslog or audit daemon whether it runs as a service unit, a template
  instance, `syslog.service` or a bare process, reads the systemd 262 kernel coredump socket pattern
  correctly, and no longer warns about `sudo` logfile settings that sudo-rs ignores. It refuses an
  enabled auditd that does not run, with one fix on Debian, Ubuntu, Fedora and Arch: `systemctl
  disable` and `systemctl mask auditd.service`, then `auditctl --signal stop` (on NixOS
  `security.auditd.enable = false`). It reads enabling links in every unit directory and counts a
  `systemd.wants=` on the kernel command line.
- The `decoy-persistence` check judges journald by the running systemd's built-in default when no
  configuration sets `Storage=`: from systemd 259 (Ubuntu 26.04) the default is `persistent`, so
  such a decoy is now refused. The `journal.storage` credential counts from systemd 256. An empty
  `Storage=` keeps the value set before it. The journald, logind and systemd-coredump configuration
  is read line by line for UTF-8 as systemd reads it, a main file or drop-in that is not a regular
  file leaves the configuration unread, on systemd 255 and older the main file is read from `/etc`
  alone, and `check` no longer hangs on a FIFO or device there.
- The `memory-wipe` check reads the decoy kernel's configuration (`CONFIG_INIT_ON_FREE_DEFAULT_ON`)
  when the command line is silent, warns when the kernel does not zero freed memory, notes the
  dracut `ram-wipe` module, and counts `init_on_free` as off when `page_poison=1` takes precedence.
  If you followed the 0.3.0 pre-release advice `init_on_free=1 page_poison=1`, remove
  `page_poison=1`.
- The lookups and readers of `nails check` and activation no longer take a path or place they cannot
  look up, list or read for one that is not there or empty. They now say they cannot tell, name the
  path, and refuse or warn as for what they look for. A check run without root now warns that it
  cannot read `/etc/sudoers` and `/sys/fs/pstore`.
- `check`, the `inherited-autostart` warning and activation read only autostart entries that are
  regular files, so a FIFO or device named `*.desktop` no longer hangs them. The autologin they list
  is read as each display manager (GDM, SDDM, LightDM) reads its files, in their order, with an
  empty value turning off an earlier one.
- On NixOS, `suspicious-nails-reference` reads the escapes of Nix strings and fstab's octal escapes,
  ends comments where Nix's lexer ends them, knows more names of the hidden storage (kernel names,
  `/dev/dm-N`, `/dev/block/<major>:<minor>`, doubled slashes, systemd's path prefixes), and reads
  each file in time linear in its size, where a crafted file kept it busy for ten minutes or ran it
  out of memory.
- Activation and `emergency` kill the interactive shells the newest first, so a shell can no longer
  write its history, with the activation or emergency command, to the decoy disk before its own
  SIGKILL. They count zsh and fish started with their errors elsewhere as interactive, read fish's
  `-C`, and kill mksh, rbash, nu, ash, ksh93, rksh, lksh, oksh, loksh, pdksh, yash, csh, elvish and
  xonsh too. Keep terminal multiplexer options that end a session when its last client goes off on
  the decoy.
- `emergency` spares only the emergency command itself until the switch, where it spared every
  ancestor, so a desktop shell such as GNOME Shell or niri and its apps no longer survive the kill.
  A console log line that stderr no longer takes is dropped, so an emergency run with `--verbose` no
  longer exits 1 at its first log line.
- Activation and `deactivate` soft-reboot through logind, as `systemctl soft-reboot` does. On Debian
  13 the decoy's unattended-upgrades shutdown helper wrote "SIGTERM or SIGHUP received" to its log
  on the decoy disk at every activation, and on Ubuntu it failed. A program that holds a shutdown
  block inhibitor makes them refuse before anything of the switch happens.
- `activate --json` and `deactivate --json` print their one envelope only once the soft-reboot (or
  the power-off) is enqueued, so a failed switch no longer reads as a success first. The `activate
  --json` schema now ties `ok` to the outcome.
- `nails activate` refuses a state file it is not allowed to read or look up as an unknown state,
  with exit 6, and refuses an unsupported host before it writes anything to the hidden volume (exit
  8). `nails init` refuses an unsupported host with exit 8 before it probes or writes anything, also
  with `--no-hardware-config` or `--hardware-config`.
- `nails deactivate` that cannot take its lock now names `emergency`, which powers off at once.
  `nails deactivate` and `nails emergency` name each hidden backend device left open
  (`backend_left_open` under `--json`).
- A sleep guard whose copy of the settings could not be read now holds `block`'s inhibitors and
  powers off if a sleep starts anyway, where it fell back to `warn` and exited. A session watcher
  that could not read its settings or the session plan now takes another copy, and an automatic
  emergency without a plan powers off.
- `nails rehearse scan` reports more storage it cannot vouch for as "not checked" (exit 9) where it
  reported a clean pass: encrypted containers, LVM physical volumes, unidentified storage, images
  cut short (ext4, xfs, f2fs, vfat, exFAT, swap, whole disks), empty images, NTFS, fscrypt and
  eCryptfs. A whole-disk image is classified partition by partition.
- `nails rehearse plant --user <name>` plants the canary for that account or for none. Under pkexec
  the account pkexec named stood in for the one given. A name no account has is refused (exit 2,
  `no_such_user`).
- `verify --offline` refuses a `--root` that does not exist, is not a folder or holds no `etc`
  folder (error `nothing_to_scan`, exit 1), where it reported such a root as a secure image. It
  lists missing or empty mount points and homes as not checked, with how to mount them without
  writing to the decoy's disk, looks up the decoy's files inside the root (`openat2` with
  `RESOLVE_IN_ROOT`) so a link out of the image no longer reads the scanning machine's files, and no
  longer reports the state file of the live session. The catalog checks no longer panic on a file
  time after the year 262142.
- The operator guide, the `--root` help and the refused-root message mount the decoy so that nothing
  writes to its disk: `blockdev --setro`, then `ro,noload` (ext4), `ro,rescue=nologreplay` (btrfs)
  or `ro,norecovery` (XFS, f2fs), where a plain `mount -o ro` could replay a journal onto the disk.
- `nails discard` deletes a symlink the hidden session left also when it points to nothing, and
  refuses a path below a symlink in the hidden session's copy, which led the deletion onto the
  decoy's own files.
- At the question of `activate`, `deactivate` and `discard`, Ctrl+D cancels as a "no" does. Ctrl+C
  at the `deactivate` and `discard` prompts and during `emergency --countdown` cancels at once with
  exit 130. A terminal hangup during the countdown no longer aborts it as root.
- A hint that names a command to run names it by the binary's real path, quoted for the shell where
  needed, so it pastes as it is. `config path`, `config show` and `config validate` with `--json` no
  longer crash on a configuration path that is not valid UTF-8.
- `status` shows a state file it cannot read or trust as an unknown state, wherever the machine is,
  with what to do about it.
- The optional NixOS module `nix/modules/hidden-network-identity.nix` now builds.

### Security

- The last step before the switch into the hidden session fails closed. It ran with `ExecStart=-`
  and its result was ignored, so a step that failed partway still let PID 1 switch. The step now
  powers off on every failure but a few named cases, and its unit carries
  `FailureAction=poweroff-force`. A refused entry powers off and keeps the reason on the hidden
  volume for `status`.
- After the reload, activation checks over D-Bus that PID 1 starts the last step as NAILS installed
  it, and a drop-in of the decoy's that changes it refuses the entry (`switch-step`). The step now
  runs from `systemd-soft-reboot.service` written whole in `/run/systemd/system.control`, and
  activation refuses unless PID 1 loaded it from that file with no drop-in but
  `TimeoutStopFailureMode=`. The step powers off where its mount namespace is not PID 1's.
- Activation refuses job timeouts, required units, conflicts and failure or success actions around
  the switch that would fail it before the last step runs or end it in a forced reboot, kexec or
  halt instead of a power-off (`switch-units`, `switch-timeout`). A drop-in that sets such a unit's
  action to `poweroff-force` lets the activation go on, and the refusal names `systemctl edit
  --runtime`. Starts from outside the switch are not judged.
- A hidden session whose PID 1 crashes now powers off (systemd 255 reboots), and a kernel panic in
  it reboots at once through the firmware. A hang that is no panic, and an oops the kernel goes on
  after, still leave the machine up.
- A `transition` that PID 1 did not start as root exits non-zero.
- In a hidden session every soft-reboot now powers off, whatever sits at `/run/nextroot`. On NixOS
  the step undoes its repoint of `/run/current-system` before it asks PID 1 to power off.
- The emergency no longer reads a mount table it cannot read as the decoy's: it powers off. A plain
  `emergency` in a hidden root whose session plan is gone powers off too.
- Limits: `systemctl --force soft-reboot` typed in the hidden session with a tree at `/run/nextroot`
  skips the step, and a root user in the session can remove the step's unit and guards from `/run`.
  RAM keeps data for a while after the power-off, so leave the machine off for a few minutes before
  you hand it over.
- The write fence (see Changed) keeps the decoy's disks read-only in the kernel for the whole
  session. It does not cover a root user of the session who undoes it, a `mount -o remount,rw` of a
  decoy btrfs through a mount the session sees, or a btrfs with a second copy of its data, which on
  Linux 6.12 and 6.18 repairs a bad copy on read. Nor does it cover a process that survives the
  switch with a decoy device mapped shared, a kernel storage target left serving a decoy device, a
  USB decoy disk's `/dev/bus/usb` node, a disk's revalidation on Linux 6.8, which gives it discard
  back, disks the decoy does not mount at entry, a `ramoops` region for program messages or function
  traces, or the TPM and the drive's internal state. See [The write
  fence](docs/threat-model.md#the-write-fence).
- `check` and activation refuse a hidden volume whose filesystem is also mounted at another place in
  the decoy's mount table, as a desktop that mounts drives by itself (gnome-shell through gvfs and
  udisks2, KDE Plasma, udiskie) can do under `/media/<user>` or `/run/media/<user>`. The check names
  each mount, gives the `sudo umount` line and advises turning the automatic mounting of removable
  media off. No flag lifts it. `docs/decoy-requirements.md` says where GNOME, KDE Plasma and udiskie
  keep the setting.
- On a decoy root mounted `relatime`, `nails check`, activation and the way back no longer leave the
  moment they ran in the access times of the decoy's files. NAILS asks the kernel over netlink
  instead of starting `ip`, `nft` and `iw`, starts `systemctl`, `busctl` and `loginctl` in a mount
  namespace whose disk mounts are `noatime`, and keeps the decoy's local disk mounts `noatime` while
  the service manager reloads at entry. It reads the operator's account from `/etc/passwd` with
  `O_NOATIME` and asks nscd nothing, so the operator's account belongs in `/etc/passwd`. What still
  gets an access time is in What `check` touches in docs/operator-guide.md.
- A switch into or out of a hidden session that hangs until `soft-reboot.target`'s job timeout (30
  minutes) now powers the machine off, through a runtime drop-in with
  `JobTimeoutAction=poweroff-force`, where systemd forced the switch through without NAILS's last
  step. Activation refuses where the timeout would not power off: another action, service watchdogs
  off (only `systemd.service_watchdogs=` on the kernel command line, or the `SystemdOptions` EFI
  variable with systemd 257 and older, counts), or `JobTimeoutSec=infinity`. `verify` reports the
  drop-in if it is left on the decoy.
- Activation refuses a decoy whose unattended-upgrades (Debian, Ubuntu) installs the pending updates
  at shutdown (`Unattended-Upgrade::InstallOnShutdown`), which ran that install on the decoy disk at
  activation. `--allow-persistent-decoy` turns it into a warning for one run. NAILS reads the
  setting as apt does and refuses where it cannot tell, and a `check` without sudo says to run it as
  root. It warns while the decoy's helper is enabled without python3-gi (`apt install python3-gi`).
  `status` shows the refusal, and `--json` carries it as `decoy_installs_at_shutdown`. Set the
  setting to `false` rather than delete the line.
- Activation refuses while a daily unattended-upgrade run is in progress (the
  `unattended-upgrade-run` check), whose stop at the switch wrote `Unattended-upgrade in progress
  during shutdown` to its log on the decoy disk. It refuses when it cannot tell, says to try again
  in a few minutes, and no flag lifts it.
- An armed kdump on the decoy now refuses activation. A kernel panic during a hidden session would
  have kdump's crash kernel write a dump of the session's memory, which can hold the hidden volume's
  key, to `/var/crash` on the decoy disk. kdump counts as armed when
  `/sys/kernel/kexec_crash_loaded` reads `1` or `kdump-tools.service` or `kdump.service` is enabled
  or active. Ubuntu arms kdump-tools by default from 24.10. `nails status` shows it, and `status
  --json` carries it as `decoy_kdump_armed`.
- The way back powers off instead of returning to the decoy when the network state it sets out to
  undo is still the session's afterwards. Every session now ends in a power-off.
- The hidden session's PID 1 no longer names the decoy filesystems it carries as it unmounts them
  (`Unmounting /mnt/data/root/decoy/boot...`) on the console or in its log: those mount units get
  `LogLevelMax=notice`.
- The hidden session masks systemd's GPT auto-generator, so it never mounts a decoy partition the
  fstab policy did not decide on. `nails verify` warns about a mask left on the decoy.
- `check` and `activate` no longer mount the trial overlay of the `upper-fs-capability` probe where
  the rest of the system can see it. The journal got a line that names the hidden root's mount point
  and the time of the run, which a decoy whose journal was still persistent may hold on its disk.
  The README, the help and `init` now say that `check` leaves no file or mount behind but in rare
  cases, and the operator guide says what it touches.
- Fixes to the boot and login records the way back wrote, which no session reaches any more: on
  Debian 13 the wtmpdb boot row now read as an ordinary `reboot` (the 0.3.0-rc.3 notes wrongly said
  this was already so), a backdated classic-`wtmp` boot record was corrected to the time of the
  switch, and the process-number counter was set back so the decoy's getty got about the number its
  boot gave it. The getty and login records the way back wrote stay on the decoy disk where it keeps
  classic `wtmp` (Ubuntu 24.04, Debian 13 and NixOS), next to the low numbers of earlier boots. Only
  a session ended with `--poweroff` leaves none of them.
- In the `fresh-home` persona, activation no longer follows a symbolic link in the upper when it
  makes the operator's home, which could make the home on the decoy disk. A link on the way refuses
  the activation, and a new home takes its opaque attribute first.
- The access-time scenario masks NetworkManager-dispatcher.service on Fedora 44, as it masks the
  timers, and the soak test's neighbour VMs soft-reboot their plain decoys into themselves.

### Known issues

- The switch into a hidden session still writes to the decoy disk, as the block-write oracle of the
  VM tests measures it: what the decoy's own stop jobs write at a plain soft-reboot (`random-seed`,
  `wtmp`), stamped with the activation's time; the write fence's read-only reconfigure, which writes
  each decoy ext4's superblock once, with the entry's time; dhcpcd's lease and `/etc/resolv.conf`
  where it binds a lease then; and an activation with a hidden NixOS configuration (`--nixos-flake`)
  writes the decoy's `/nix/var/nix` (its store database's `db.sqlite-shm`, `temproots`). In the
  unattended-upgrades scenario on Debian 13 and Ubuntu, which holds an apt run across the switch,
  the switch also writes apt's stamps in `/var/lib/apt/periodic`, which a plain soft-reboot of that
  decoy does not. In the session itself, up to its power-off, the oracle measures no write to a disk
  the decoy mounted at entry, in any NixOS test or distribution scenario: the write fence keeps
  those disks read-only. A disk the session mounts and writes itself takes those writes.
- Some checks still judge what the decoy does at its next boot as they judged its start after the
  way back, which no session takes any more: the auditd findings of `decoy-persistence` (an
  enabled auditd that does not run, or one a timer or socket can start), its core-pattern and
  apport findings (a pattern the decoy's `sysctl.d` or apport sets again at boot), its tuned and
  firewalld texts, its unattended-upgrades polling warning (python3-gi, a pair of WARNING lines at
  every boot), and the readings in `journald-storage`, the systemd configuration and the kernel
  command line that were written for it. Their texts now name the decoy's next boot, but they can
  still warn or refuse where that boot after the power-off is an ordinary one, which leaves nothing
  of the session. A later release rethinks them.
- The history check (`incremental-history-flush`) reads bash's startup files by rules that follow
  bash 5.3 as far as its tests went, so a form they read otherwise than bash does can still pass.
  It passes some setups with which bash 5.3.9 runs a `history -a` from `PROMPT_COMMAND`: with a
  quote in text that bash reads as a comment and the check keeps, after the `)` that ends a
  subshell, in a subshell's `(` or in the first group of a `((` (`(: #'` with
  `) ; X='); : #'; PROMPT_COMMAND='history -a'` on the next line), and with a `case` in a `$(...)`
  that stands in a `"..."`, a `${...}`, a `$((...)` or an arithmetic command
  (`(( $(case x in x) echo 1;; esac) # )); PROMPT_COMMAND='history -a'`). It warns at a
  `PROMPT_COMMAND` assignment in a comment inside a `$((...)` that bash reads as a command
  substitution (`X=$((echo a)#; PROMPT_COMMAND='history -a'` with the `)` on the next line), as it
  cannot tell where bash expands one. It reads no zsh startup file, so it warns for a zsh the
  decoy commands are typed into, the operator's login zsh, and a zsh where one of the startup
  files the check lists is there; a zsh set up only in NixOS's `/etc/set-environment`, or only in
  the directory a `ZDOTDIR` exported there or by the environment names, it does not count. See
  docs/operator-guide.md.
- The switch into a hidden session can stop halfway: the programs have closed, but the
  screen stays dark or still and no login screen comes. Once the old system's units have stopped,
  PID 1 can go to sleep with work still queued and wait until something wakes it. This matches a
  fault in systemd ([systemd issue #44107](https://github.com/systemd/systemd/issues/44107)). In
  NAILS's NixOS VM tests 7 of about 13,000 switches stopped this way on the way in, one on the
  way back in a test run set up to provoke it, and one on the way back in an ordinary run
  (`session-console-history`, where the stall report's key press woke PID 1 after 600 s). Pressing Alt+Up with the left Alt key on the
  computer's keyboard woke PID 1 in the tests, and the switch went on. If that does nothing, power
  off. Left alone, the machine powers itself off about 30 minutes after the switch began, where
  systemd would have switched by force without NAILS's last step before the switch (see
  Security, also for the settings under which nothing would happen then, which activation
  refuses). A session no longer switches out: it ends in a power-off. systemd fixed the issue in 259.10, 260.6, 261.4 and 262.1. On
  3 November 2026 no release of 254 to 258 had the fix, and no supported decoy had it, neither in
  its systemd release nor as a patch of its package: Debian 13 had systemd 257.13, Ubuntu 24.04
  255.4, Ubuntu 26.04 259.9, NixOS 26.05 260.5 and NixOS unstable 262. See docs/operator-guide.md.

## [0.3.0-rc.3] - 2026-10-20

### Changed

- The release binary is built with Rust 1.99.1; 0.3.0-rc.2 was built with 1.93.0.
- A release run boots every NixOS VM test on the tagged commit. Until now it took a test whose
  derivation had passed in an earlier run from the project's binary cache, without booting it.
- NAILS's automated VM tests cover Debian 13 and Ubuntu 24.04, and Ubuntu 26.04 is a supported target checked by hand (its automated image is still to be added). A later release, such as Ubuntu
  26.10 (released on 2026-10-15), still runs, but `init`, `check` and `activate` now warn that
  NAILS has not been tested on it; 0.3.0-rc.2 accepted every release from Debian 13 and Ubuntu
  24.04 on without a word. `check` names the detected host in a new `platform` row, which carries
  that warning.

### Fixed

- The attach gate and the storage checks resolve an `/etc/fstab` or `/etc/crypttab` entry that
  names its device by a tag (`LABEL=`, `UUID=`, `PARTLABEL=`, `PARTUUID=`) whose value holds a
  space, a slash or another character udev encodes in the link it makes for the tag, or is in
  single quotes. Such an entry named a path that no link has, and a value starting with a slash
  named that path itself.
- A command no longer hangs on a mount table that names one mount ID twice, as a read of
  `/proc/self/mountinfo` can while a mount is replaced: the lookup of the mount at a path went
  round in a circle for ever.
- A `utab` line with an empty value is skipped, as libmount skips it, instead of surviving a
  switch under its mount ID.
- The `decoy-persistence` and `sleep-policy` checks read the journald, logind and
  systemd-coredump configuration as systemd reads it: a line also ends at a carriage return or a
  NUL byte, a section name with a control character, a quote or a backslash stops the reading of
  that file and of every file after it, and a byte order mark is dropped from the first line that
  starts with one, not only from the first line. Assignments that systemd never applies counted,
  so a check could pass or fail on a setting the daemon does not use.
- `nails rehearse scan --offline` finds the UTF-16 form of the canary in a sparse disk image also
  when it ends where a hole starts; it reported such a canary as not found.
- `nails verify --disk` no longer wraps round the block numbers of a GPT whose byte offsets do not
  fit in 64 bits, which let a corrupt or crafted table place a partition, the free space or the
  partition entries anywhere on the disk.
- The refusal of a Debian or Ubuntu host below the minimum release, or whose release cannot be
  read, names the minimum as the distribution writes it, `Debian 13` and `Ubuntu 24.04`, instead of
  `Debian 13.0` and `Ubuntu 24.4`.
- `nails check` could report a host ready that `activate` then refused with exit 8, such as Fedora,
  Arch or a Debian host without the merged `/usr`. Its new `platform` row fails there, with the
  reason `activate` gives.

### Security

- The way back no longer leaves a login or boot record on the decoy that an ordinary power cycle
  never writes. On Debian with wtmpdb the boot writer named the boot row `soft-reboot` when the
  service manager reported a soft-reboot; on a service manager that keeps the userspace start time
  across a soft-reboot (systemd 255 and earlier, as on Ubuntu 24.04) the classic-`wtmp` boot record
  carried the decoy's first boot time, so the file held a boot stamped before the shutdown that
  precedes it. The way back now keeps the wtmpdb boot writer from recording `soft-reboot` and
  corrects a backdated `wtmp` boot record to the time the decoy came back, without masking either
  writer, so no shutdown row goes missing and the decoy's login and boot records read as one clean
  power cycle. The process numbers of the getty and login records written after the way back still
  continue from the decoy's boot, a weaker tell a later release will address.
  **Until you run a build with this fix**, end Debian 13 and Ubuntu 24.04 sessions with
  `nails deactivate --poweroff` (or `nails emergency --poweroff`): a power-off has no way back, so
  none of these records are written.
- The hidden session masks a decoy swap or mount under the unit name systemd gives it also when its
  `/etc/fstab` entry names the device by a tag whose value holds a character udev encodes in its
  link or is in single quotes (`LABEL=swap\040space`), or has a path with a `.` component or `..`
  right after the leading `/` (`/dev/disk/by-id/./x`, `/mnt/./backup`). NAILS masked a name systemd
  never generates and left the real unit free, so the hidden session could swap onto a decoy disk or
  mount a decoy filesystem. A decoy filesystem overlaid at such a mount point now keeps its hidden
  layers under the simplified name, the name of its unit (`<hidden-root>/root/mounts/mnt-backup` for
  `/mnt/./backup`, where 0.3.0-rc.2 used `mnt-.-backup`): rename the directory while NAILS is
  inactive, or the hidden files in it stay out of view.
- A release can be verified without a GitHub account. It carries its three attestations as
  Sigstore bundles (`provenance.sigstore.json`, `sbom.sigstore.json`, `vex.sigstore.json`), which
  cosign 3.1.3 or later checks against the downloaded files, also on a computer without a network
  connection; `docs/verify-release.md` shows how. The release workflow runs the same check before
  it drafts the release.

### Known issues

- On Ubuntu 26.04, chrony (time sync) and CUPS (printing) fail after the switch into the hidden
  session: AppArmor blocks their messages to systemd and to the journal, whose sockets were set up
  before the switch. Other services that AppArmor confines may fail the same way. In the hidden
  session the clock is not synchronized and printing times out, and after the way back the decoy
  lists chrony as failed until its next full reboot, which hints that a soft-reboot happened.
  Reboot fully after a session to clear it. The fault lies outside NAILS: a plain
  `systemctl soft-reboot` into another root, without NAILS, breaks chrony the same way.

## [0.3.0-rc.2] - 2026-10-16

NAILS 0.3.0 replaces the per-directory live overlays of 0.2 with one design: the hidden session is
an overlay over the whole decoy root, entered and left with `systemctl soft-reboot`.
Debian 13 or newer, Ubuntu 24.04 or newer and, provisionally, their derivatives join NixOS as
decoys.

0.3.0-rc.1 was tagged but never published: its release run stopped at the SBOM attestation.

### Upgrade notes

Upgrade only while NAILS is inactive: end a 0.2 session with its own `nails deactivate` (a reboot
ends it too) before replacing the binary. This release breaks compatibility with earlier state,
config and CLI surfaces; there are no compatibility shims.

- The decoy needs systemd 254 or newer. The hidden root lives under `<hidden-root>/root/`
  (among them `upper`, `work` and `mounts`); the uppers of the 0.2 per-directory overlays
  (`<hidden-root>/<name>`, `<hidden-root>/.work`) are not read. Move what you need into a hidden
  session and delete them. On NixOS the hidden hardware configuration now lives in
  `<hidden-root>/root/upper/etc/nixos/`; run `nails init` again to place it.
- On NixOS, a decoy whose `/etc/nixos` is a flake needs a hidden flake. 0.2 built that flake through
  its overlay of `/etc`; 0.3 refuses to build the decoy's own flake (`nixos-build-target`,
  `--no-preflight` included), also when `nixos_flake` or `--nixos-flake` names it
  (`/etc/nixos#host`, the form 0.2's examples used, `path:/etc/nixos`, `git+file:///etc/nixos`,
  `path:/etc?dir=nixos` or a link to it) and when `<hidden-root>/nixos` is a link to it, because the
  build would read only the decoy's files and leave out the hidden module and the hidden hardware
  configuration. Write a self-contained flake in `<hidden-root>/nixos` that imports the hidden
  module (`<hidden-root>/config/nixos/configuration.nix`) and reads none of the decoy's files, write
  and lock it inside a hidden session (`activate --overlay-only` enters one), never on the decoy,
  and build it there with `nixos-rebuild build --flake <hidden-root>/nixos#<host> --impure`,
  `<host>` being the decoy's hostname; `nixos_flake` names such a flake elsewhere.
- The hidden root must be a volume of its own. NAILS now refuses a root that 0.2 accepted: a folder
  (no mount point), a btrfs subvolume or bind of a folder of a filesystem the decoy uses, a logical
  volume in the decoy's volume group, an image file on a decoy filesystem, and an overlay, FUSE,
  network or ZFS filesystem. Move the hidden volume to a device of its own (see "Where setup
  happens" in the operator guide). An unprivileged `check` or `status` on a distribution whose
  `/etc/crypttab` only root can read gets `storage_unjudged` and logs to stderr only; run it with
  `sudo`.
- Configuration moves from `config/nails.yaml` (YAML) to strict `config/nails.toml` (TOML) next to
  the binary. 0.3 never reads `config/nails.yaml` and does not warn about it: an unconverted setup
  runs with the defaults. Convert each key by hand: `hidden_volume_path` is now `hidden_volume_root`
  (leave it unset to derive it from the binary's location), unknown keys are rejected, and the keys
  listed under "Removed" must be deleted. `nails init` writes a documented template and
  `nails config show --example` prints every key.
- Invoke the binary from the hidden volume by full path (`sudo "$ROOT/nails" …`); nails is never on
  the decoy `PATH`. `activate --flake` is now `--nixos-flake`, `status -v` is now
  `status --details`, `--plain` and `--no-color` are replaced by `--ascii` and
  `--color auto|always|never`, and `--no-logs` by `--no-log-file`; see "Removed" for the flags
  that are gone.
- `activate` and `deactivate` now ask for confirmation, and without a terminal they refuse with
  exit 2 (`needs_confirmation`); 0.2 skipped the prompt unless `--interactive` was given. Add `-y`
  to every script, keybinding or unit that runs them; `emergency` never prompts.
- Exit codes and JSON output changed. JSON output carries `schema_version = 1`; scripts that
  parsed the old output must be updated against the exit-code table in `nails --help` and the
  schemas under `docs/schemas/`.
- The on-disk state schema changed. 0.3 cannot verify a `state.json` that 0.2 wrote: `status`
  reports the state as unknown and `activate` refuses (exit 6) until you delete the file, from a
  clean inactive system; do not hand-edit it. `nails recover` removes what an interrupted activation
  left.

### Added

- The whole-root session. `nails activate` builds one overlay over the whole decoy root at
  `/run/nextroot` (the decoy root read-only as the lower, `<hidden-root>/root/upper` as the upper),
  applies a fixed policy to every other decoy filesystem (the ESP and `/boot` bound read-only, other
  mounted local filesystems overlaid with an upper under `<hidden-root>/root/mounts/`, swap,
  unmounted disks, network filesystems and disk-backed overlay entries masked), binds `/run` and the
  hidden volume into it, writes the session plan with a RAM copy of the binary and configuration to
  `/run/overlay-runtime`, and soft-reboots. An `/etc/fstab` that cannot be read refuses the entry.
  Every mount below `/run/nextroot` is private from the moment it exists, so none of them propagates
  into the decoy's own mounts; only the next root's own mount stays shared until the switch, so that
  the mount namespaces made before the entry (logind's, a sandboxed service's) see the next root and
  lose it again on a rollback. The policy's mount points and the decoy filesystems the session
  carries for the way back are placed as the hidden root resolves their paths, so an absolute link
  on the way (a `/home` linked elsewhere) never takes them onto the decoy disk. The boot-loader
  units that would write to the read-only ESP and `/boot` at every start
  (`systemd-boot-random-seed`, `grub-common`, `grub-initrd-fallback`) are masked in the hidden
  session only. Every process of the hidden session starts inside the overlay. Activation logs you
  out after a confirmation (`-y` skips it) and, as its last step, kills the decoy's interactive
  shells, so a shell that saves history on exit never writes the activation command (the
  `incremental-history-flush` check warns about shells that save after every command).
- On NixOS the hidden system is built into the next root's store (`nix build --store /run/nextroot`,
  the evaluation cache on the hidden volume), activated chrooted, and entered by repointing
  `/run/current-system` after every decoy unit has stopped: one soft-reboot, no bootloader install,
  no system profile change. It is built from the first of: a flake given with `--nixos-flake` or
  `nixos_flake`, a flake in `<hidden-root>/nixos`, and the legacy configuration (the decoy's
  `/etc/nixos` with the hidden hardware configuration, which imports the hidden module
  `<hidden-root>/config/nixos/configuration.nix`). A flake has the hidden module only if it imports
  it, and a decoy whose own `/etc/nixos` is a flake is refused (`nixos-build-target`,
  `--no-preflight` included) until a hidden flake is given; naming that flake with `--nixos-flake`
  or `nixos_flake` as a local path or a `path:`, `git+file:` or `file:` reference, also with a query
  (`?ref=main`), a `dir` parameter (`path:/etc?dir=nixos`) or through a link, or a
  `<hidden-root>/nixos` that is a link to it, is refused the same way. Inside the hidden session
  `nixos-rebuild test` applies changes: plain for the legacy configuration, and with
  `--flake <hidden-root>/nixos#<host> --impure` for a hidden flake, `<host>` being the decoy's
  hostname (on a flake decoy a plain `nixos-rebuild test` builds the decoy's own flake, without the
  hidden module). `--overlay-only` enters with the decoy's own system plus the hidden `/etc` and
  home; `check` says that no hidden system is built, and `activate` then names none. The paths of
  the hidden system's closure that still come from the decoy store are copied onto the hidden
  volume, so a decoy that garbage-collects or rebuilds between sessions does not break the hidden
  system. On Debian and Ubuntu the hidden configuration is the upper's `/etc`.
- The switch in both directions runs from the RAM copy (`ExecStart=` of
  `systemd-soft-reboot.service`) and acts only on an armed plan. On the way back it deletes the
  runtime journal, which the decoy's journald and the hidden one write alike, so a volatile decoy's
  journal starts again at the return, without the decoy's own records from before the session;
  scrubs the top of `/run` (two levels deep, three below `/run/systemd`) of what else the decoy did
  not leave there when it stopped for the entry, such as a PID file that the hidden session's copy
  of a decoy service wrote again; puts the decoy's name-server records below `/run/resolvconf` back
  as the decoy left them, so the hidden session's name servers and search domains (a VPN's, say) do
  not reach `/etc/resolv.conf` on the decoy disk; removes the session's drop-ins by name, leaving
  the decoy's own; resets units the session left failed; and, once the hidden units have stopped,
  gives the decoy's libmount `utab` lines back under the new mount IDs of the mounts the way back
  restores, without the hidden session's lines, and writes journald's kmsg cursor so the decoy
  journal imports no hidden kernel record. Each switch keeps only the `utab` lines whose mount it
  carries, by the line's mount ID or, for a line without one, by its path, source and root, and
  writes the file as libmount does (a new file renamed over the old one, under libmount's lock): the
  kernel hands the IDs of the mounts a switch leaves behind to later mounts, and a stale line would
  lend its options to one of those or to a new mount at its path; an `x-initrd.mount` lent that way
  could hang the next soft-reboot or power-off. After a session the decoy has its mounts back as it
  had them when the entry began: before the decoy's userspace starts, the way back makes again every
  mount it can take from the decoy root or a filesystem the session carried, in the decoy's order
  and with each mount's own options (NixOS's read-only bind over a store on the root filesystem, a
  mount stacked under a carried one, a RAM filesystem the initrd mounted), each with its `utab` line
  under its new mount ID, so those that the decoy's initrd marked `x-initrd.mount` are left to the
  final unmount at its next shutdown, as after a boot; a decoy line that names no mount the way back
  makes again is not given back. `activate` warns about a decoy mount the way back cannot make again
  where the session carries its filesystem, and about one that a plain soft-reboot keeps (NixOS's
  `/etc` overlay). Where the session itself puts a decoy filesystem behind an automount in place
  (`x-systemd.automount`, often the ESP), it masks that automount, and the way back leaves the
  automount to the decoy's start. Every way back to the
  decoy (the return, an emergency, an entry rolled back or recovered, a leftover next root disarmed
  at a reboot) also writes back the kernel's module loader, hotplug and firmware paths, which every
  entry records before anything runs and which a NixOS activation in the session points at the
  hidden store, and removes the session's unit masks. The session's drop-ins and runtime units are
  readable by all, so PID 1 logs no warning that names them as world-inaccessible. The session keeps
  working with `blk-availability.service` (Debian, Ubuntu), Ubuntu 26.04's D-Bus units and NixOS
  static addresses (`networking.interfaces`), whose stop would otherwise unmount the hidden volume,
  stall the login screen or drop the network.
- `nails deactivate` runs in the hidden session and soft-reboots back to the plain decoy after a
  confirmation (`-y` skips it); `--poweroff` powers off instead. The hidden volume is unmounted and
  its device-mapper stack closed by the switch itself, so dm-crypt wipes the master key from RAM; a
  backend that is not device-mapper based is unmounted but not closed.
- `nails emergency` acts at once, before argument parsing, configuration and logging: in the hidden
  session it prepares the way back, marks the backend for closing, enqueues the soft-reboot with
  PID 1 and kills every hidden cgroup (`cgroup.kill`); the machine returns to the decoy's login
  screen (NAILS logs nobody in, but a display manager set to log an account in automatically logs it
  in again, as at boot). `--countdown <SECS>` waits first with a Ctrl+C hint, `--poweroff` and
  `--reboot` replace the soft-reboot back, and a way back that cannot be prepared powers off. The
  result names the action and any fallback, the cgroups and processes killed, the timed phases and
  any mount left behind; an emergency that leaves a mount behind, or can only ask the kernel to
  power off, exits 7. On the decoy, it removes what an interrupted activation left and enqueues a
  requested `--poweroff` or `--reboot` right after; when it enqueues none, it also reloads PID 1,
  which would otherwise keep the removed drop-ins and masks loaded, and makes `/run` `noexec` again
  where the decoy had it so.
- `nails recover` removes an interrupted activation's leftovers on the decoy (`/run/nextroot`,
  `/run/overlay-runtime`, the session's drop-ins and unit masks), gives the kernel back the decoy's
  helper paths, closes the hidden backend where nothing uses it and resets the state. Like a
  rollback and an emergency on the decoy, it also removes the copies of the next root's mounts that
  every mount namespace made before the activation received (logind's, a sandboxed service's).
- `nails check` (alias `doctor`, and what `activate --dry-run` runs): a read-only readiness report
  built from the same pre-flight registry as activation, with each check's result and fix, the
  effective configuration, the decision for every decoy filesystem and the persona mode. It writes
  nothing, supports `--json` and exits 4 when a check fails.
- The attach gate: `init`, `activate`, `check`, `deactivate`, `reset-upper`, `rehearse plant` and
  the log and state writers accept only a hidden root that is a mounted volume of its own, before
  anything is written or probed. They refuse a folder, a second filesystem mounted over the root
  and, outside the session, storage the decoy uses (per its mount table, `/etc/fstab`,
  `/etc/crypttab` and sysfs); in the session only the volume the session started from is accepted.
  A refusal is one neutral message with exit 4 and a code (`not_separate_volume`, `root_covered`,
  `storage_unjudged`) that names no storage tool or device, and `--no-preflight` does not skip it.
  `--allow-decoy-storage` (`init`, `activate`, `check`) turns a refusal of decoy storage into a
  warning for storage the operator knows the decoy does not use; `status` shows the choice. Run as
  root, the gate reads `/etc/fstab` and `/etc/crypttab` without updating their access time.
- New pre-flight checks: `systemd-version`, `soft-reboot-units` (prints the module an older nixpkgs
  needs), `decoy-root` (refuses a tmpfs, ZFS or overlay decoy root), `session-state`,
  `fstab-policy`, `mount-namespace` (activation must share PID 1's mount namespace),
  `upper-fs-capability` (the hidden filesystem can host an overlay upper), `host-tools` (names any
  missing tool and its package), `backend-entries` (refuses a decoy crypttab or fstab line that
  opens or mounts the hidden volume), `decoy-persistence` (refuses a persistent journal or an active
  rsyslog, syslog-ng or auditd unless `accept_persistent_decoy` or `--accept-persistent-decoy` is
  set; warns about atime, crash-dump channels, sudo's own log files and the NixOS auto-upgrade
  timer, and passes systemd-coredump only when it has both `Storage=none` and `ProcessSizeMax=0`),
  and the warn-only `backend-detect` (discard, file container timestamps, copy-on-write hosts),
  `binary-location`, `inherited-autostart`, `incremental-history-flush`, `sleep-policy` (a lid or
  idle setting that would suspend the session, or a closed lid set to `ignore`, which leaves the
  session running and unlocked) and `residue-catalog`, and the informational `memory-wipe`
  (`init_on_free=1`). Failures end with one ordered list of fixes, and checks that depend on a
  failed one are skipped with a reason.
- Disks during the session (`[session_mounts]`): the session watcher raises a neutral desktop alert
  for every read-write mount of a disk outside the hidden volume and for a disk mounted over the
  hidden root or one of its parents, which `status` also names (`hidden_root_covered_by`); nothing
  NAILS writes reaches such a cover. Opt-in `read_only` makes every disk the session does not use
  read-only at the block layer until the way back. The alerts go to the account logged in on the
  machine's own screen and run as that account, since a desktop session bus admits no other (the
  child drops root's groups and ids before it starts), through `notify-send` or, where it is
  missing, `busctl`. Each alert runs in a session of its own with `no_new_privs` set, waits at most
  10 s for the notification daemon, and is sent from a thread of its own, so a daemon that never
  answers holds up no probe, no other alert and no emergency.
- The backend watcher (`[backend_watch]`) alerts when the hidden backend fails mid-session and,
  only when opted in, runs the emergency after a debounce.
- `[sleep_policy]` (`warn` by default, `block` or `teardown`): `block` holds sleep and idle block
  inhibitors, and the lid switch's when a closed lid would sleep; `teardown` powers off through the
  emergency before the machine sleeps.
- Persona options (`[persona]`): `mode = "fresh-home"` gives the operator an empty home in the upper
  instead of the decoy home, and `mask_inherited` lists inherited decoy autostart entries and user
  units to hide from the hidden session (`["*"]` hides all; empty by default), also one the
  inventory does not list: a name with a unit suffix as a user unit, any other as an autostart
  entry. The masks are written as the hidden root resolves their paths, so an absolute link on the
  way (a `/home` linked elsewhere, a `~/.config` linked to a dotfiles directory) never takes them
  onto the decoy disk. An optional NixOS module and NetworkManager drop-in give the hidden session
  its own MAC addresses and hostname; the way back can leave the random MAC address on the decoy's
  device, and the hostname on a decoy without `/etc/hostname`, so end a session that used them with
  `deactivate --poweroff` (or `emergency --poweroff`).
- Inherited decoy state: `nails check` and the `inherited-autostart` check report what the hidden
  session would inherit and needs review: autostart entries and user units in the decoy home,
  system-wide ones that are not part of the desktop or the distribution, lingering, display-manager
  autologin, and every entry on a documented list of known trace writers (sync, backup, messaging,
  mail and account clients, phone links). The desktop's and the distribution's own components are
  counted, not reported, and an entry `mask_inherited` names counts as handled. Autologin has a
  remedy of its own: turn it off for the hidden session only; it stays listed while the decoy keeps
  it. On NixOS the autostart directories of the system and user profiles are read too. `nails check`
  names a `mask_inherited` name that matches nothing, says on a line of its own when the hidden
  session starts in the decoy home (`shared-home`), and in JSON gives every entry its origin and
  status.
- `nails rehearse`: `plant` puts a random canary into a hidden session, and after the way back
  `scan` searches the raw decoy devices (or disk images with `--offline`) for it; `status` and
  `reset` follow the rehearsal. A scan is refused only inside the session the canary was planted
  in, which `plant` records by the session's entry time, so it runs on the decoy after a plain
  `nails deactivate` on every systemd version. The result lists the channels the canary could not
  be planted in (the notification, when no desktop session could show it) as not tested. The scan
  exits 0 when the canary is not found, 11 when it is and 9 when a device could not be read in
  full.
- `nails verify --offline --root <mount>` scans a mounted decoy image, and `--examiner` reports the
  setup traces an examiner looks for (encryption headers, containers, crypttab lines of every
  TrueCrypt and VeraCrypt kind, LVM archives, tooling and history), grouped by what they suggest;
  `--disk <device>` adds partition-level checks. A residue catalog names every class of trace a
  session or its setup can leave, with its mitigation; `verify` and the `residue-catalog` check run
  its probes, and the residue tables in the docs are generated from it.
- `nails activate` writes a read-only decoy residue report under `<hidden-root>/reports/` before
  the switch and prints a one-line summary: no known residue, or how many warnings and critical
  findings the report holds.
- `nails config path|show|validate`: `show` prints every effective value and its source
  (default, file, cli, derived), `--example` prints every key, and `validate` checks a file
  strictly.
- `nails reset-upper <PATH>` deletes a path's hidden copy from the upper, so the decoy's own files
  show through again (for example after a decoy update); it is refused in the hidden session.
- `nails completions <shell>`, a man page (`nails.1`), a Markdown CLI reference (`docs/cli.md`),
  JSON schemas under `docs/schemas/`, and EXAMPLES and an exit-code table in `--help`. The release
  archive ships the man page, the CLI reference, the operator guide and the threat model.
- `nails status` reports the live session from the mount table and the session plan (posture
  `decoy`, `active`, `transitioning`, `degraded` or `unknown`), the policy for every decoy
  filesystem, whether the decoy keeps a persistent log store, the persona mode and how long the last
  activation took, as `activate` printed it. It shows times in local time with their UTC offset;
  the JSON keeps UTC. An interrupted entry exits 7 and points at `nails recover`; a record that
  still says active after a power loss is named as such, and `nails recover` resets it.
- Ctrl+C (SIGINT) or SIGTERM cancels an activation at its next step up to the soft-reboot, during
  the residue baseline, the pre-flight checks and the hidden system's store copy too, and removes
  everything it built (exit 130); at the confirmation prompt it ends the prompt at once. A cancel
  reads "Activation cancelled; nothing was changed.", as an answer of n does (exit 1), and
  `activate --json` gives it the status `cancelled`. An answer of n at the `deactivate` and
  `reset-upper` prompts prints the same kind of notice ("Deactivation cancelled; nothing was
  changed.", "Reset cancelled; nothing was removed.") and exits 1; their JSON is the error envelope
  with the code `cancelled`. The hidden system's activation runs in a process group of its own,
  which a Ctrl+C on the terminal does not reach, and finishes first. SIGHUP no longer aborts a
  running command, and NAILS lowers its own OOM score.
- NAILS disables its own core dumps before parsing its arguments, so a crash cannot write its
  memory to the decoy.
- Documentation: an operator guide organised by where each step runs, with a recovery runbook,
  `docs/threat-model.md`, `docs/configuration.md`, `docs/backends.md`,
  `docs/decoy-requirements.md`, `docs/architecture.md`, `docs/distribution.md` and
  `docs/verify-release.md`.

### Changed

- Configuration is strict TOML: unknown keys are rejected with a did-you-mean hint, most keys of the
  old live-overlay design say they were removed, configured paths are validated when the file is
  loaded (relative, `..`, symlinked or out-of-root paths are rejected), and a missing or invalid
  `--config` file exits 3. So does a configuration the command cannot read: `init` writes it
  readable by root only, and a run without root then names the full `sudo` line to use, every
  argument included, in the text and as the hint of the JSON error. Without a config file,
  `activate` says before its confirmation that it uses the built-in defaults, under `-q` too.
- One stable machine interface: a typed JSON envelope (`schema_version`, `command`, `ok`, and `data`
  or `error`; `activate --json` prints a progress line and then its result, one JSON object per
  line, and every log line goes to stderr) and one exit-code table for every command (pre-flight
  refusals 4, not run as root 5, untrusted state 6, degraded or interrupted 7, unsupported host 8,
  completed with warnings 9, `verify` warnings and critical findings 10 and 11, cancelled 130).
  `activate --json` lists the boot-loader units in `masked_units`, as `status --json` does.
- Output flags (`-c`, `-v`/`-q`, `--color`, `--ascii`, `--json`, `--no-log-file`) are global. Colour
  is never used on piped output and honours `NO_COLOR` and `CLICOLOR_FORCE`; console lines no longer
  carry a timestamp. At the default verbosity the console is compact: a log event prints its
  message, a warning or error its mark, message and details, and routine events (each passed check,
  the store and staging steps) go to the log file only; `-v` and `-vv` show the full records. Counts
  on the console take the singular for one and the plural otherwise (`1 residue channel is live`,
  `4 catalog probes`).
- `activate`, `deactivate`, `emergency` and `recover` refuse to run without root before writing
  anything, with exit 5 and the full `sudo` line to use, every argument included.
- `nails init` checks the target, the attach gate first, before writing anything, supports `--json`,
  `--hardware-config` and `--no-hardware-config`, reports each item as created or already present,
  and ends with numbered next steps that keep editing off the decoy (prepare `nails.toml` on another
  machine, or as `nails.toml.new` in a hidden session), then `check` and `activate`. On Debian and
  Ubuntu the root overlay's upper is made by the first activation, with the decoy root's mode and
  owner; `storage-readiness` counts that as part of its pass.
- The swap check classifies each device: RAM-only zram passes, swap on dm-crypt with a random key
  warns, and disk or file swap, fixed-key encrypted swap and hibernation are refused. A hidden
  NixOS hardware configuration that NAILS seeds has the decoy's `swapDevices` and `resumeDevice`
  commented out.
- The disk-space check is one floor (`minimum_space_mb`, 500 MB); `rebuild_space_mb` (4096 MB) is
  checked before a hidden NixOS build.
- `nails verify` names the checks it ran and the areas it did not, reports session leftovers, and
  counts only warnings and critical findings in its header. Inside the hidden session it tells the
  session's own files from traces on the decoy: its runtime files, the mounted hidden volume and its
  state make one note, and a NAILS path that the hidden layer holds (on NixOS, the module link
  `nails init` stages) is a note that points to `verify --offline --root` instead of advice to
  delete it. On the decoy, the runtime directory of an interrupted activation is reported once, as
  critical, with `nails recover` as its fix; a read-only disk rule that an unfinished way back left
  says to power off or to remove it as root, and the fixed `/run` paths of an earlier release say to
  power off. The memory note no longer suggests a cold boot: it says to power off (in the hidden
  session, `nails deactivate --poweroff`) and to leave the machine off for a few minutes. `--deep`
  also searches the journal for the tool, the configuration file, `cryptsetup` and the hidden volume
  path, and names sudo's records of your own commands as such: notes while the journal is in RAM,
  warnings when it keeps files on disk. Artifact paths are probed without following links, so a
  leaked link is found even where its target does not resolve.
- On NixOS the hidden `hardware-configuration.nix` wraps the original (kept as
  `hardware-configuration.base.nix`) instead of patching it, a `nix-instantiate --parse` check
  rejects an unparseable configuration, and the hidden NixOS module forces
  `system.autoUpgrade.enable = false`. The base-configuration check (`suspicious-nails-reference`)
  reads every `.nix` file under `/etc/nixos`, following strings, `with` and `let … in` and reading
  comments as code, and refuses a line that names the hidden environment: the hidden volume's mount
  point or device as a whole path (`/mnt/data2` is not `/mnt/data`) and the units systemd names
  after them, in both spellings of an escaped name; what the volume is stored on, unless the decoy's
  own volumes sit on it too: the partition or disk and an image file behind a loop device by their
  paths, every link udev made for them or for the volume's own device (`/dev/disk/by-id`, `by-path`,
  `by-partlabel`, `by-uuid`, `by-label` and the LVM path `/dev/<vg>/<lv>` among them), the
  partition, LUKS and filesystem uuids, and the labels as `LABEL=`, `PARTLABEL=` or a `fileSystems`
  or `swapDevices` entry's `label`; its mapping name where a line opens the volume: a
  `boot.initrd.luks.devices` or `clevis.devices` entry, in nested blocks and in a block commented
  out line by line whose lines are indented at least as deep as its first, the `name` of such an
  entry, `encrypted.label`, crypttab text, `systemd-cryptsetup@<name>.service`, or a word after
  `cryptsetup` and a verb that opens, closes or asks about a mapping (`open`, `create`, `close`,
  `status` and the like), up to the end of the command, continued lines, comments and prose
  included; or NAILS itself. Ordinary configuration passes: the mapping name as an ordinary word
  (`description = "Back up user data"` with the mapping `data`, `cryptsetup` next to it in a package
  list or in prose that puts none of those verbs between `cryptsetup` and the name, or the comment
  `nixos-generate-config` writes above `system.stateVersion`), the decoy's own mapping whose name
  merely ends like the hidden one, and the word `hidden` and options such as `services.plausible`,
  which 0.2 refused. The check does not follow a mapping defined through a `let` binding,
  `lib.listToAttrs` or an interpolated name, and does not know the storage's kernel name without
  `/dev/` (as a udev rule writes it), `/dev/dm-<n>`, `/dev/block/<major>:<minor>` or a path written
  with a doubled slash. A refusal names the file, the line and the text, why it counts and what to
  do; with no `.nix` file under `/etc/nixos`, the check says it inspected nothing. Only `.nix` files
  are read: keep the other files in `/etc/nixos`, and its history where it is a git repository, free
  of the hidden volume too.
- Unsupported hosts are refused before any write, with exit 8: Debian before 13, Ubuntu before
  24.04, non-merged-`/usr` Debian-family layouts, ostree or image-based systems, systems without
  systemd, and distributions not yet validated (Fedora, Arch). Hosts with systemd older than 254
  fail the `systemd-version` check (exit 4). Derivatives whose `ID_LIKE` names debian or ubuntu are
  accepted provisionally.
- A corrupt or unreadable state file is reported as an unknown state: `status` shows it and
  `activate` refuses, instead of treating it as inactive.
- `nails --help` now describes the tool as "Run a hidden session on a decoy Linux system". Sources
  carry SPDX headers, and `REUSE.toml`, `NOTICE` and DCO sign-off guidance are added.
- Vulnerabilities are reported through GitHub private vulnerability reporting first, with
  `security@nails.run` as the fallback; conduct reports go to `contact@nails.run`.
- Releases come from one tag-triggered workflow that checks the tag against the version,
  `Cargo.lock` and this changelog, builds from source, rebuilds on a fresh runner, runs the full
  E2E suite, attests the assets and an SBOM, and drafts the release with this section as its
  notes. `docs/verify-release.md` explains how to verify the assets.
- Development: the library is split into crates along the session's boundaries, unsafe
  code is denied outside scoped, commented sites, the toolchain is pinned in
  `rust-toolchain.toml` (1.93.0), the flake pins nixos-unstable of 2026-10-11, and a `justfile` is
  the single source of local and CI commands. The VM tests cover the session on NixOS, Debian 13
  and Ubuntu 24.04, with host-side checks of the decoy disk image.
- CI: one required `gate` check per pull request, E2E VM tests on GitHub-hosted runners (affected
  tests per pull request, the full suite on `main` and nightly), scheduled advisory, stress,
  mutation and benchmark jobs, and dependency checks through cargo-deny only.

### Removed

- The per-directory live overlays (`/etc`, `/home`, `/var`, … on the running decoy) and everything
  that served them: process detection, restart and kill, the display-manager restart, the
  overlay pivot, the shell-history cleaner, the shell prompt marker and terminal colour scheme, and
  the desktop notifications after activation with their XDG autostart entry.
- The `notify-dispatch` command; the `activate` flags `--no-clear-history`, `--kill-session`,
  `--no-kill-session`, `--accept-pivot-risks`, `--no-pivot` and `--interactive`;
  `deactivate --no-clear-history`; `emergency --no-countdown` (emergency now acts at once); and the
  per-command `--plain` and `--no-color` flags and the global `--no-logs`.
- The configuration keys `overlays`, `overlay_mode`, `overlay_exclusions`,
  `overlay_exclusions_remove`, `extended_overlays` and the ephemeral overlays, `clear_history`,
  `color_scheme`, `preflight_checks`, `default_verbosity`, `color_output`, `verify_on_deactivate`,
  `milestone_tips`, `max_log_size_mb` and `retention_days`.
- The XOR string obfuscation: the binary is identifiable, and the documentation says so.
- `docs/USER-SECURITY-GUIDE.md` and `docs/vulnerability-handling.md`, replaced by the operator
  guide, the threat model and `SECURITY.md`.

### Fixed

- On NixOS, `activate`, `deactivate` and `emergency` work when a systemd unit starts them (a panic
  key, `systemd-run`): the Nix tools are found in the root-owned system directories when the
  caller's `PATH` lacks them, and a legacy build without `NIX_PATH` takes `nixpkgs` from root's
  `nixos` channel.
- Pre-flight results are reported once and honour `--quiet` and `--json`.
- Updated dependencies to clear the RUSTSEC advisories that affect the shipped binary (anyhow,
  crossbeam-epoch) and restored the Nix release build
  ([#54](https://github.com/WitteShadovv/nails/pull/54)).

### Security

- Nothing NAILS writes reaches the decoy: the state file, its lock, logs, reports and staged
  configuration are written only onto an attached hidden root, through `openat2` beneath it, so a
  planted symlink or `..` cannot redirect them; log files are created mode 0600, and a panic goes
  to the hidden-root log, not stderr.
- Commands NAILS starts run from a cleared environment with a fixed, root-owned `PATH`, so a
  caller's `PATH` or `NIX_*` cannot steer which binaries a root child runs.
- The release binary carries no test hook: test-only code compiles only under a non-default
  `test-hooks` feature.
- The release binary links the musl of the pinned nixpkgs (1.2.6, with nixpkgs' patches for
  CVE-2026-6042 and CVE-2026-40200) instead of the musl 1.2.5 that ships with the Rust toolchain,
  so the musl the release SBOM names is the one in the binary. The build fails if its linker map
  shows `libc.a` or one of musl's crt files from anywhere else.
- The release binary no longer refers to the Rust toolchain that built it, so installing the
  `nails` package through Nix no longer keeps the toolchain (about 2.6 GB) alive.
- The release SBOM records the CVEs that nixpkgs patches musl against as backported fixes in the
  musl component's `pedigree` and gives musl its CPE. A new attested release asset,
  `musl.openvex.json`, marks those CVEs as fixed; scan with
  `grype sbom:sbom.cdx.json --vex musl.openvex.json`.
- The way back keeps the network state the hidden session set up: its links, addresses, routes and
  VPN tunnels stay up in the decoy until power-off, the decoy's NetworkManager records a link it
  adopts, with the time, in `/var/lib/NetworkManager/timestamps` as soon as the decoy starts, the
  random MAC address of the network-identity snippet can stay on the decoy's device, and so can the
  hidden hostname on a decoy without `/etc/hostname`. Take down the connections and tunnels you
  brought up and delete the links you created before deactivating, or end with
  `deactivate --poweroff`; end a session that used the network-identity snippet with
  `deactivate --poweroff` (or `emergency --poweroff`).

## [0.2.0] - 2026-05-08

### Changed

- Bumped the Rust workspace version to `0.2.0`.
- Hardened release publication around immutable tag-based workflows: exact stable tags are
  verification-only, stable publication is deliberate/manual, and prerelease publication is tied to
  suffixed prerelease tags.
- Refined release workflow permissions and repository targeting so GitHub release automation works
  reliably under repository rulesets.

### Fixed

- Created `state.json` during `nails init` and preflight when needed, preventing init/preflight
  flows from missing expected state metadata.
- Fixed release workflow regressions after the immutable-release restructuring.

## [0.1.0] - 2026-04-27

### Added

- Established the Rust workspace split between `nails-cli` and `nails-core`, including shared
  workspace metadata, custom error types, a filesystem abstraction for testing, and the initial
  quality-gate infrastructure.
- Implemented the core lifecycle model: typed state transitions, state-file serialization,
  checksummed state metadata, RAII state guards, and the `NailsManager` orchestration layer.
- Added the preflight validation system with checks for hidden storage readiness, swap exposure,
  available space, overlay directories, current state, NixOS configuration, symlink support, and
  selected flake build targets.
- Implemented activation support for OverlayFS-based hidden sessions, NixOS configuration overlays,
  deterministic mount ordering, reverse-order rollback, process/session handling, display-manager
  restart behavior, and NixOS build/switch integration.
- Added support for flake-based activation via `--flake`, config-fingerprint fast paths,
  missing-only build paths, automatic overlay strategy selection, `/var` overlays, optional `/boot`
  pivoting, and bind-mounted fallbacks for overlay-incompatible targets.
- Implemented deactivation and emergency cleanup flows, including standard reboot-based cleanup,
  emergency no-reboot cleanup, force-unmount fallback behavior, cleanup reporting, and post-cleanup
  verification hooks.
- Added user-facing commands and output for status reporting, verification scans, emergency
  deactivation, progress indicators, verbosity controls, no-color handling, desktop notifications,
  and notification dispatch.
- Added shell integration and forensic-safety support, including prompt/alias management,
  in-memory and on-disk history cleanup, automatic terminal color-scheme switching, structured
  logging, sanitized log paths, and timestamp-based log rotation.
- Added Nix-based end-to-end validation infrastructure covering the basic workflow, emergency
  deactivation, forensic cleanliness, snapshot diffs, and performance scenarios.
- Added reproducible Nix release packaging for the canonical Linux artifact, checksum generation,
  SBOM/supply-chain checks, dependency auditing, coverage gates, and release-path verification.
- Added public project documentation and governance files, including release reproducibility
  guidance, CI documentation, support and security policies, issue templates, code of conduct,
  roadmap updates, and public README guidance.

### Changed

- Migrated the project surface from early prototype planning into a Rust-first implementation with a
  focused CLI crate and domain-oriented core library.
- Refactored the CLI and core library into focused modules for activation, deactivation, cleanup,
  config, filesystem access, logging, manager orchestration, NixOS integration, overlays,
  preflight checks, shell integration, state, status, and verification.
- Reworked CI from the initial pipeline into consolidated, cached workflows using `cargo-llvm-cov`,
  pinned tooling, reusable release/reproducibility jobs, and trusted full E2E validation.
- Replaced deprecated `serde_yaml` usage with `serde-saphyr` and refreshed Rust/GitHub Actions
  dependencies, including `thiserror`, `colored`, `signal-hook`, and Node.js 24-compatible actions.
- Aligned public documentation with the current alpha threat model, release process, support scope,
  NAILS OS separation, artifact format, and AI-assisted development disclosure.

### Removed

- Removed the legacy Python implementation after the Rust migration became the maintained code path.

### Fixed

- Hardened activation and deactivation around partial overlays, same-device submounts, overlay
  permission mismatches, display-manager restart timing, NixOS generation switching, fast-path
  activation, and deactivation base-configuration checks.
- Hardened hidden configuration and hardware-configuration handling to fail earlier and avoid unsafe
  or ambiguous activation states.
- Improved forensic cleanup by addressing shell-history persistence, alias stdout leakage,
  cleanup/log formatting, temporary-file cleanup, and post-deactivation artifact checks.
- Stabilized E2E and unit coverage by serializing fragile switch-to-configuration tests, moving real
  filesystem tests into test-only paths, expanding activation/deactivation guard coverage, and
  bringing measured coverage above the documented threshold.
- Fixed release and CI regressions around workflow permissions, reproducibility comparisons,
  GitHub CLI repository targeting, artifact naming, release tag handling, cargo-sbom output format,
  Dependabot configuration, and pre-commit coverage parity.

### Security

- Added comprehensive shell-history protection and cleanup verification for forensic-safety goals.
- Added SBOM generation, dependency/security audit workflows, cargo-geiger integration, and public
  vulnerability-handling documentation.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for public contribution guidance.

[Unreleased]: https://github.com/WitteShadovv/nails/compare/v0.4.0-rc.1...HEAD
[0.4.0-rc.1]: https://github.com/WitteShadovv/nails/compare/v0.3.0-rc.3...v0.4.0-rc.1
[0.3.0-rc.3]: https://github.com/WitteShadovv/nails/compare/v0.3.0-rc.2...v0.3.0-rc.3
[0.3.0-rc.2]: https://github.com/WitteShadovv/nails/compare/v0.2.0...v0.3.0-rc.2
[0.2.0]: https://github.com/WitteShadovv/nails/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/WitteShadovv/nails/releases/tag/v0.1.0
