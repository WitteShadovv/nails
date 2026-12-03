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

### Added

- Fedora is admitted, provisionally: the Cloud edition of Fedora 44 and 45 runs the same whole-root
  session as Debian and Ubuntu, with SELinux enforcing and the targeted policy, as the admission
  gate of the distribution tests ran it; it stays provisional until a run on real hardware has
  passed. Other editions (Workstation, KDE Plasma Desktop and the rest), a Fedora host whose
  os-release names none and a release after 45 run with a warning that NAILS has not been tested on
  them, since no test runs a desktop session on Fedora; a release before 44 is refused. Nobara and
  Ultramarine run from 44 on with the untested-derivative warning, and any other host whose
  `ID_LIKE` names Fedora is still refused. A permissive SELinux, or none, makes `lsm-status` warn,
  and another policy fails it. The smoke and records suites and the oracle run on Fedora 44 and 45.
  What a Fedora decoy needs is in docs/decoy-requirements.md. A refusal of a host NAILS does not run
  on now ends with every supported release: `NAILS supports NixOS and these releases: Debian 13,
  Ubuntu 24.04 and 26.04, Fedora 44 and 45.`
- `nails check` and activation refuse an updatedb that would list the hidden volume in the decoy's
  locate database (the `locate-database` check); no flag lifts the refusal. It refuses while one
  runs or is scheduled (a timer, path unit or enabled service of the system or a user's manager, a
  transient timer, a cron or anacron job) and does not skip the volume, reading `/etc/updatedb.conf`
  and each run's options as plocate and mlocate do. It passes naming the `PRUNEPATHS`, `PRUNENAMES`
  or `PRUNEFS` rule that skips the volume, and warns where it cannot tell or only a person starts
  such an updatedb. The fix names the directory the volume is mounted in: on NixOS
  `services.locate.prunePaths = lib.mkOptionDefault [ "/mnt" ];`, elsewhere `PRUNEPATHS`, or
  stopping and masking the timer or service, or removing the cron job. Fedora enables plocate by
  default, and the default `PRUNEPATHS` of Debian 13, Ubuntu 26.04, Fedora 44 and NixOS do not skip
  `/mnt`. What the check does not read is listed in docs/decoy-requirements.md.
- `nails activate` and `nails check` refuse a decoy with a pending offline system update (a
  `/system-update` or `/etc/system-update` marker, on the decoy or in the overlay upper), which the
  hidden session would apply and then reboot the machine out from under it. A marker a session
  deleted does not count; for one in the upper the refusal names the `discard` that deletes it. The
  residue catalog lists it, and `verify` lists it among its areas not checked.
- `check` and activation refuse (`backend-partition-type`) a hidden root on a partition of a disk
  the decoy boots from whose GPT type systemd-gpt-auto-generator acts on at boot: a `/home`, `/srv`,
  `/var` or `/var/tmp` partition it can mount, or a swap partition it can use, asking first for the
  passphrase of a LUKS one. A failed mount, a failed swap or a prompt can then show the partition at
  the decoy's next boot. The no-auto flag turns the first four into a warning; a swap partition is
  refused with or without it. A root, EFI system or extended boot loader type warns, as do a damaged
  or unreadable table and one that does not list the partition. The check reads no mask (Ubuntu
  24.04 and 26.04 mask the generator by default). The refusal gives the `sgdisk --typecode` command
  for the generic Linux type, to run from a live system or where setup happens. A hidden volume on a
  disk of its own passes. See docs/backends.md.
- `nails check` and activation name the Linux Security Modules the kernel runs and judge SELinux
  (the `lsm-status` check). A host where SELinux does not run passes, Debian and Ubuntu with
  AppArmor among them, but a Fedora host warns. Where SELinux runs, the check refuses a policy other
  than `targeted`, a configuration changed after the boot or whose change cannot be told, a process
  level other than `s0`, a kernel that runs SELinux without a policy (boot it with `selinux=0`), a
  `nails` process outside `unconfined_t` and `unconfined_service_t`, a loaded policy that would not
  start the processes systemd starts from the binary's copies in `/run` in `unconfined_service_t`,
  and, with `[session_mounts] read_only` on, one that would not let udevd's domain run the disk
  guard (single `ioctl` numbers and a relabel of `/run` are not asked) or a host without
  systemd-udevd, and whatever it cannot read or ask. Where the copies take no label it refuses every
  host where SELinux runs. It warns when SELinux is permissive or runs in another mode than
  `/etc/selinux/config` sets. Where the kernel's list cannot be read, a `/sys/fs/selinux` or a
  configuration that sets a mode or names a policy is refused, since a mount over `/sys` can hide
  selinuxfs.
- `decoy-persistence` judges tuned, tuned-ppd, firewalld and ABRT by their units, read as the
  service manager loads them, and by their running processes. tuned or tuned-ppd that logs to a file
  refuses activation, which `--allow-persistent-decoy` turns into a warning for one run: tuned logs
  its stop and start around each switch to `/var/log/tuned` with `-l`, which Fedora's units pass, or
  `-d`, or to a standard error that reaches a file or a journal namespace the decoy keeps on its
  disk. tuned counts while enabled, active or started by a trigger, and while tuned-ppd is installed
  and not masked, since D-Bus starts it on demand. firewalld logging to a file (its default) or to a
  kept journal namespace, and ABRT in use (`/var/spool/abrt`), warn. What NAILS cannot read counts
  against the decoy. The residue rows `tuned-log`, `firewalld-log` and `abrt-spool` and
  docs/decoy-requirements.md give each fix and the limits. The unit reader it shares with
  `locate-database` now reads the drop-ins of aliases and instances and expands a trigger's own
  specifiers as systemd does.
- `check` and activation warn (`decoy-persistence`) while sssd is in use on the decoy: an active
  unit or daemon, something listening on `sssd-kcm.socket` (which Fedora 44 Cloud enables, so a
  decoy made from it warns), or one of nine files sssd writes under `/var/lib/sss`. NAILS is not
  tested on a decoy joined to a domain (Active Directory, FreeIPA), whose domain controller records
  the session's logins and account lookups out of NAILS's reach: the threat model now lists such
  decoys as out of scope, and `verify` lists them among its areas not checked. The advice turns sssd
  off and names the `rm` of each of the nine files it finds; docs/decoy-requirements.md says why
  that is safe, and when the socket does not count.
- `nails check` and activation warn when a decoy that is not NixOS holds what a Nix install leaves
  behind (the `decoy-nix-trace` check): a Nix on the decoy writes what it builds to the decoy disk
  under each package's name, so Nix belongs inside the hidden session. It looks for `/nix`, the
  daemon's units, `/etc/nix`, a `nix` command, the `nixbld` group and build users (also in the
  backup copies shadow-utils keeps, which name them after Nix's uninstall steps), the shell hooks
  and what Nix keeps in `/root` and each home, mounts no automount point to look, and never refuses.
  It passes on NixOS and is skipped in a hidden session.
- `nails check` and activation warn when hidden sessions cannot load the running kernel's modules
  (the `kernel-modules` check): a kernel update in a hidden session (on Arch, a `pacman -Syu` with a
  new `linux`) deletes `/usr/lib/modules/<release>` in the upper, and every later session starts
  without modules. It warns when a session deleted, replaced or made anew that tree, a directory
  above it or its index, or wrote its own index before the decoy last rebuilt its own, and when the
  decoy lacks the tree. The fix is the `discard` of the path that holds the change, or, only for a
  change at `/usr/lib/modules/<release>` itself, a kernel update on the decoy. A decoy without
  `/usr/lib/modules`, such as NixOS, passes.
- `nails check` and activation warn when hidden sessions' package database no longer follows the
  decoy's (the `package-drift` check): a session's package change copies dpkg's `status` file or
  rpm's database whole into the upper, or makes pacman list a package twice, so later updates of the
  decoy no longer reach it. It names each package the decoy changed since, with both versions,
  leaving out those a session changed itself, and the fix: the package manager's commands to run in
  a hidden session, or the `discard` that brings back a database a session replaced. Activation
  shows it before it asks to log you out (unless `-y`), lists it among its result's warnings (exit
  9) and sends a window an `advisory` event; it never refuses. It reads the decoy's database as root
  with `O_NOATIME`, or without root only on a `noatime` filesystem, and says it cannot tell where no
  answer is possible without a trace (for a dpkg run stopped half way it names `sudo dpkg
  --configure -a`).
- `check` notes when the installed cryptsetup cannot open a VeraCrypt volume whose header key is
  derived with Argon2id (added in VeraCrypt 1.26.29): no released cryptsetup opens one and nothing
  outside the header shows the algorithm, so it advises PBKDF2 for both the outer and the hidden
  volume. It reads the version from dpkg, pacman or the NixOS store path, never by running
  cryptsetup, which would stamp the binary's access time; a `check` without root, or a host whose
  cryptsetup none of these name (Fedora among them), skips the note.
- `check` and activation warn when a DMA-capable device could read RAM over the bus: no IOMMU
  remapping, identity-mapped IOMMU groups (each group counts, so the firmware's Kernel DMA
  Protection alone still warns for internal devices), or a Thunderbolt or USB4 controller without
  DMA protection. The warning names the identity-mapped devices, and says how to change the firmware
  setting, which NAILS cannot, and to power off before the machine leaves your control.
- `check` and activation warn (`backend-encryption`) when the hidden root's storage has no
  encryption of its own: every way down to a disk has to pass a mapping that is not the decoy's: a
  cryptsetup one (TCRYPT, LUKS1, LUKS2, PLAIN, LOOPAES, BITLK, FVAULT2 or SUBDEV) or one the
  VeraCrypt application made. It also warns where only the decoy's encryption protects it (a plain
  image file on the decoy's encrypted `/home`), for a tmpfs or ramfs root, and where it cannot tell
  (an unknown device-mapper kind, a loop it cannot follow, ZFS, nbd, ublk, zram). It reads no
  mapping's table and never fails a run. See docs/backends.md.
- `check` and activation warn (`outer-volume`) when another VeraCrypt or TrueCrypt mapping of the
  storage the hidden root's volume is opened from, its outer volume most of all, is open read-write:
  cryptsetup has no hidden-volume protection, so a write to it can overwrite the hidden root. A
  read-only mapping (`cryptsetup open --readonly`, or VeraCrypt 1.26.30 and later mounting
  read-only) passes; one VeraCrypt 1.26.29 or earlier made warns even for a read-only mount. It
  warns where sysfs does not list the devices, and never fails. See docs/backends.md.
- `nails activate` and `nails check` take `--allow-discards`, a per-run expert flag that turns the
  refusal of discards over the hidden volume into a warning for one activation. `--help` lists it,
  `-h` does not; it is never stored in `nails.toml` and changes nothing about the encryption
  mapping. It is not cryptsetup's open-time `--allow-discards`, and the safe fix is still to re-open
  the volume with discards off. See docs/backends.md.
- `nails discard` takes `--allow-decoy-storage`, as `init`, `activate` and `check` do. Without it,
  discard refused a hidden root on this computer's own storage even where activation had accepted
  it.
- A refused check in `check --json` names the flag that accepts it for one run as its `allowable`:
  `persistent_decoy`, `decoy_storage` or `discards`; a refusal no flag covers names none. An error
  of `activate`, `check`, `init` or `discard` that refuses a hidden root on this computer's own
  storage names `decoy_storage` too. This changes the JSON contract: those four schemas allow
  `allowable`, as `decoy_storage` only, in their otherwise strict error object.
- `status` reports why and when the last session switch was refused, as the `switch_refused`
  attention under `--json` (`reason` and a `switch_refusal` object with `reason` and `at`). A
  refused switch into the hidden session keeps its reason on the hidden volume, never on the decoy
  disk (so a root accepted with `--allow-decoy-storage` keeps none); a refused way back keeps it in
  RAM. The next `activate` or `deactivate` clears it.
- `check` and `rehearse` probe more of the residue a session can leave on a persistent decoy:
  chrony's drift and real-time-clock files, NetworkManager connection records, the Plymouth boot
  log, snapper timeline snapshots, copy-on-write and compressed storage history, and the GRUB
  boot-success counter on Fedora, each listed in docs/decoy-requirements.md with how to avoid it.
  The chrony, Plymouth and snapper probes run on every decoy, NixOS included.
- `check` and the `inherited-autostart` warning list the autologin of Plasma Login Manager, KDE's
  display manager (`User=` under `[Autologin]` or `[Autologin][seat0]` in `/etc/plasmalogin.conf`
  and its drop-ins), whatever `Relogin` says. On systemd 256 and later, Plasma Login Manager 6.7 and
  later log in after a soft-reboot only with `Relogin=true` (docs/operator-guide.md).
- docs/backends.md weighs VeraCrypt's rule that on Linux a hidden volume be mounted only from a live
  system writing to a RAM disk, which a NAILS setup does not meet, and passes on VeraCrypt's warning
  for hidden volumes in file containers made with 1.26.6 through 1.26.28, which upgrading does not
  repair: if you rely on deniability, recreate the container and its hidden volume with 1.26.29 or
  later, away from the decoy, then securely erase the old container.
- `nails config set <key> <value>...` and `nails config unset <key>...` change `nails.toml` in
  place: only the keys named change, comments and order stay, and the result is checked as `config
  validate` checks a file before it replaces the old one at once. They write only on the volume the
  running binary lies on, which must pass the attach gate: a `--config` file elsewhere, the decoy's
  included, a link, a file with a second name or a mount inside the volume is refused (exit 4), with
  nothing read or written. While a hidden session runs, is being entered or an interrupted entry is
  left behind, the hidden volume root and the state file can point only where the session recorded
  them. A bad key or value exits 2, an invalid result 3, an interrupt 130. Both take `--json`.
  `init`'s next steps and the README name `config set` inside a hidden session instead of moving a
  `.new` file into place. See docs/cli.md.
- `window.emergency` in `nails.toml` chooses in advance how the window's Emergency control ends a
  hidden session: `return` (the default) as a plain `nails emergency`, which powers off where the
  way back cannot undo the session's network changes, or `poweroff` or `reboot` as `--poweroff` and
  `--reboot`. Only the window reads it; `nails emergency` still acts before any configuration is
  read. Where the window cannot be sure the session ends so, as when it cannot reach NAILS or read
  the setting, the control powers off and the page says why. See docs/configuration.md.
- The engine side of the coming window, built only with the `gui` cargo feature, so the released
  binary refuses both commands (a flake check proves it): `nails helper --stdio`, a root helper the
  window drives one JSON line at a time, and `nails gui`, its launcher. The helper answers only
  after a hello that names the same release and protocol, serves `status`, `check`, `config`,
  `activate`, `deactivate`, `emergency`, `recover`, `verify`, `rehearse`, `discard` and `init` with
  the CLI's envelopes and exit codes, runs what the CLI confirms as a plan with a single-use token
  and an apply that must be the next request (a settings change whose file changed since is refused
  as `plan_stale`), and ends the session on a malformed request. A window that hangs up before an
  activation's point of no return cancels it. `sudo <hidden-root>/nails gui` starts the helper as
  root and the window as the operator; on the decoy it first refuses a decoy that keeps a persistent
  record and every desktop whose disk, journal and D-Bus trace test has not passed, which today is
  every desktop. The window gets no supplementary groups, `no_new_privs`, no inherited descriptor
  beyond its pipe and `/dev/null`, and an allowlisted environment with its home in a private
  directory in RAM.
- A build with the `gui` cargo feature whose window program lies at `<hidden-root>/gui/bin/session`
  writes at every activation a menu entry "Session" and a polkit action for the helper, which asks
  for an administrator's password every time. Both go into the hidden root's upper, never onto the
  decoy, a path into the Nix store is refused, and a file that cannot be written is named while the
  activation goes on. Started by pkexec, the helper refuses any argument but `--stdio` (exit 2).
- The window itself, `gui/nails-gui`, a Cargo workspace on Slint's software renderer, not part of
  the release yet. From the menu entry it opens only where `/` is a hidden session's overlay on that
  engine's volume, so pkexec never runs on the decoy. It turns off its core dumps, makes itself not
  dumpable, sets `no_new_privs`, runs pkexec only by its set-user-ID path, and its toolkit starts no
  program (a patched winit backend that `just vet gui` holds to the published crate plus its patch).
  Its pages run the decoy's check, activation, recovery, deactivation, Verify, the rehearsal,
  discard, `init` and the settings; a per-run risk override acts only once "allow" is typed and is
  never stored, and a result never reads better than the engine's verdict. A hidden session's window
  keeps an Emergency control on every page: held for about a second, or pressed twice from the
  keyboard, it sends the engine's emergency as `window.emergency` chose, and asks logind for a
  power-off itself where there is no helper or the window still runs 3 seconds later. Its title, app
  id and process name are `session`; a process list still shows `nails helper --stdio`.
- The NixOS VM tests and the distribution smoke, records, apt-shutdown and Nix tests count every
  write to the decoy disk from the host, through QEMU dirty bitmaps the guest cannot reach, from the
  switch into the hidden root until the way back or a power-off, and report each with its sectors
  and, on ext4, the file or metadata area it holds. The switch phase must write nothing a plain
  soft-reboot of the decoy does not, and the session phase nothing at all. Both verdicts only report
  and fail no test, and some scenarios do not run them (see [The block-write
  oracle](nix/e2e-tests/README.md#the-block-write-oracle)).
- The forensic oracle scans btrfs images, the default root of Fedora and Arch decoys, without a
  timeline (plaso cannot read btrfs), so their verdict is `partial` (exit 3), never `clean`, and
  names `compressed_extents` among what it cannot see. On a whole-disk image it now compares every
  byte outside the root filesystem too, and stops on a layout it cannot cover. A carved login record
  also found in the control image's login files no longer counts, and two kinds of bulk_extractor
  line no longer stop a scan. The real-image nightly also images stock Fedora 44, Fedora 45 and
  arch-boxes btrfs decoys; Arch's image comes from a test-only build that is never released
  (ci/oracle/README.md).
- Development: the `gui/` workspace has its own cargo-deny policy (`gui/deny.toml`), cargo-vet in
  the CI gate and an 85% line-coverage floor; the file size and orphan module checks now cover it
  and `setup/`.
- Development: Kani proves every week that the table of activation phases lists each phase once, in
  order, with step numbers from 1 and none skipped (docs/testing-strategy.md); that an activation
  reports each phase once and in order is not proven.
- Development: new fuzz targets `config_edit`, `helper_request` and `udev_partition_entry`;
  `disk_layout` checks the GPT flags and names the parser now reads.

### Changed

- The `--json` output moves to contract version 2 (`schema_version` `2`), a breaking change for
  scripts. Every command but `completions` prints exactly one envelope on stdout, errors and Ctrl+C
  included, and `activate` no longer streams progress lines. `ok` is `true` only for exit `0` or
  `9`, so a `rehearse scan` that could not check every device (exit `9`) reads `ok: true`: its exit
  code says it is not clean. `status` reports `place` and `attention` in place of `posture`,
  `session`, `state` and `state_source`. An error carries a stable `code`, a `message` and a typed
  `next` step in place of `hint`. A cancel is the error `cancelled` with exit `130`, now also for a
  "no" at any prompt (it exited `1` at the `activate` and `deactivate` questions); a teardown that
  has begun runs to its end. An internal error is `internal_error`, exit `1`. Codes 2 to 9 keep
  their meaning. Update scripts that read the old fields, take a declined prompt for exit 1 or read
  `activate --json` as a stream. Schemas ship under `docs/schemas/`.
- `--no-preflight` is removed: every activation runs the full pre-flight registry, the
  `backend-entries`, `nixos-build-target` and `backend-detect` refusals included. Drop it from
  scripts.
- `--accept-persistent-decoy` is renamed `--allow-persistent-decoy` (`activate`, `check`) and is a
  per-run flag only: the `accept_persistent_decoy` key is removed from `nails.toml`, and a file that
  still sets it is refused (see the upgrade notes).
- `reset-upper` is renamed `discard` and hidden from the command list; it still lists what it would
  delete and asks first, and its `--json` envelope names `discard`. The `doctor` alias is removed:
  run `check`.
- `config show --json` names the source of each key of a table in `data.sources` too, as `table.key`
  (`persona.mode`), whose value lies in its table. A table the file holds, even empty, no longer
  makes its keys look set by the file.
- A decoy whose fstab mounts anything at or below the hidden root (a disk, an automount, a tmpfs,
  the hidden volume itself, a `noauto` line) is refused: `check` fails `fstab-policy` (exit 4) and
  activation refuses (see the upgrade notes), where the hidden systemd mounted it read-write over or
  inside the hidden volume. So is such an entry of a hidden NixOS build's fstab, before the build is
  kept or activated, and a mount or automount unit a boot target links there. A mount unit that only
  another unit pulls in is not decided (the session watcher alerts on a disk it mounts read-write),
  and a line that leads below the root only through a link in the hidden root is kept unmounted, or
  left to the hidden systemd for a RAM or kernel filesystem.
- An activation without a build (`activate --overlay-only`, and every activation outside NixOS) now
  also decides the fstab the hidden session runs with, not only the decoy's, so the hidden systemd
  no longer mounts read-write what a hidden fstab adds. A line there at or below the hidden root is
  kept off with a warning rather than refused, so the session entered to remove it still starts; a
  plain `mount` still mounts it. A hidden fstab that is not a regular file or cannot be read
  refuses, and so does a line the hidden systemd may read otherwise than NAILS (not UTF-8, unusual
  whitespace or escapes, over 4095 bytes), unless the file is the decoy's own byte for byte. See
  docs/configuration.md. `check` still reads only the decoy's fstab.
- Discards (TRIM) reaching the hidden volume now refuse every activation instead of warning: they
  leave a readable map of used blocks, and on an outer volume can destroy a hidden volume inside it.
  LUKS2 runtime or stored discards count; only a stack that rests on RAM-only zram devices alone is
  excepted, not one the check could not read to its end.
- No check of `nails check` and activation makes a lookup that would mount an automount point
  nothing is mounted on yet. It says it cannot tell, names the path and the point, and says to mount
  the point (`ls /usr/local`) and run `check` again. Warn-only checks warn; `fstab-policy`,
  `unattended-upgrade-run` and, for the journal, a log daemon, kdump or unattended-upgrades' install
  at shutdown, `decoy-persistence` refuse (`--allow-persistent-decoy` lifts the latter); so does
  `upper-fs-capability` where the overlay module is not loaded and modprobe's or udevd's settings
  lie behind one, and on NixOS `suspicious-nails-reference`, `nixos-config` and the build target's
  discovery. A hidden root or state file behind one makes `check` exit 1 (`check_error`).
  `check --json` lists what it could not look up as `inherited.not_read`, and `status` counts such a
  decoy as one that may keep a record. See docs/decoy-requirements.md.
- Where the kernel may run SELinux, activation gives the root of each overlay's upper and the
  directories on the way to the operator's home the label of the decoy directory each stands for,
  read without touching the decoy; the hidden `/` was `unlabeled_t` to confined services. Other
  directories NAILS makes on the hidden volume stay `unlabeled_t` unless the volume is relabelled.
  Where a required label cannot be copied, the activation is refused and undone;
  `upper-fs-capability` tests only the decoy `/`'s label. See docs/decoy-requirements.md.
- Where the kernel may run SELinux, each copy of the binary in `/run` that PID 1 starts NAILS's
  steps from gets the label `system_u:object_r:bin_t:s0`, so it runs in `unconfined_service_t`, not
  `init_t`, where the way back's last step could not take the kernel log's cursor and the decoy's
  journal would take in the hidden kernel log. Activation is refused where the policy would not
  start such a program so, cannot be asked, or a copy does not keep its label, or
  `systemd-soft-reboot.service` sets `SELinuxContext=`; `deactivate` then refuses a return and names
  `deactivate --poweroff`, and the emergency powers off. A step that still runs in another domain
  after one relabel powers off (watcher, sleep guard) or refuses its switch. Nothing is installed
  into the decoy's policy; stock Debian, Ubuntu and NixOS see no change. Only Fedora's staged
  admission gate checks the domains. See docs/decoy-requirements.md.
- `--nixos-flake` and `nixos_flake` refuse the decoy's `/etc/nixos` and every directory below it in
  many more spellings (local-file URLs, percent-encoding, `dir=`, `.git`, `..`, a link or bind
  mount), and so for `<hidden-root>/nixos`. `nixos-build-target` passes only a path or `path:`
  reference, a local-file URL with no authority and a plain remote reference (`github:owner/repo`);
  anything else fails it, a registry alias included. An error looking at either `flake.nix`, other
  than its absence, refuses. A git directory of its own that holds the decoy's flake and
  `git+ssh://localhost/etc/nixos` are not recognised: name the flake by its absolute path or a plain
  URL. See docs/configuration.md.
- On NixOS, for a hidden root that is a folder or btrfs subvolume of a filesystem the decoy uses,
  `suspicious-nails-reference` also refuses a line of `/etc/nixos` that names the root's own place
  (path, name, `subvolid=`, an empty or interpolated `subvol=` or `X-mount.subdir=`), with or
  without `--allow-decoy-storage`. It still refuses, flag or not, while `/etc/nixos` names a device
  that filesystem lies on, as `hardware-configuration.nix` usually does. A `.` right after the
  leading slash (`/./mnt/data`) still passes. See docs/decoy-requirements.md.
- A derivative whose `ID_LIKE` names `debian` or `ubuntu` (Linux Mint) now runs with an untested
  warning. Arch and its derivatives, Enterprise Linux rebuilds (RHEL, CentOS, AlmaLinux, Rocky,
  Oracle) and SteamOS are refused by name, and so is a host whose `ID_LIKE` also names `fedora`,
  `rhel`, `centos` or `arch`, which 0.3.0-rc.3 took as a Debian derivative.
- Fedora is gated on its edition (`VARIANT_ID`) too: Cloud is tested, any other edition or none runs
  with a warning. Nobara and Ultramarine are refused below release 44 or without one, and from 44
  run with the untested-derivative warning.
- A host that boots from a sealed composefs image is refused also without `/run/ostree-booted`.
- `check` and activation warn on Ubuntu 26.04: in the hidden session AppArmor blocks chrony and CUPS
  (no clock sync, printing times out), and after the way back the decoy lists chrony as failed until
  a full reboot, a hint that a soft-reboot happened. The fault is upstream; reboot fully after a
  session. 26.04 joins the automated distribution tests, which expect this failure.
- `decoy-persistence` warns of a `kernel.core_pattern` (in force or set by `sysctl.d`) that hands
  core dumps to a handler other than systemd-coredump, and of a unit systemd-coredump starts per
  crash (DrKonqi, `apport-coredump-hook@.service`). Stock Ubuntu warns until apport is disabled
  (`systemctl disable --now apport.service`); it logs each crashing program's command line. A pipe
  to `/bin/false` or `/bin/true` passes. See docs/decoy-requirements.md.
- `check` and activation warn (`hidden-volume`) about any label on the hidden volume's filesystem,
  even a neutral one such as `data`: it shows in `/dev/disk/by-label` and `lsblk`. Remove it where
  setup happens, not on the decoy (on ext4, `e2label <device> ''`). A root accepted with
  `--allow-decoy-storage` does not warn.
- `backend-detect` reads the device below a LUKS mapping read-only (LUKS1 too) and names detached
  headers, VeraCrypt mappings, cascade layers, dm-integrity, dm-verity and LUKS2 sub-devices. A
  header of another volume or a LUKS2 secondary header left at the start warns, as does a loop
  device over a block device attached without autoclear. A VeraCrypt mapping that forwards discards
  is refused like a cryptsetup one. See docs/backends.md.
- When systemd is too old for a soft-reboot, the hint names the upgrade the host's distribution
  documents, where it named Debian, Ubuntu and NixOS on every host.
- The host-tools check requires only what NAILS spawns (`systemctl`, `loginctl`, `dmsetup` for
  device-mapper, `nix` on NixOS), with an install hint for `apt`, `dnf` or `pacman`; no longer
  `systemd-run`, `cp`, `chown`, `sync`, `swapoff`, `kill`, `ip`, `nft` or `iw`.
- `recover` on the plain decoy resets a record on the hidden volume that cannot be read or trusted,
  which left activation refusing with no command to clear it (`--json`: `record_reset`). It still
  refuses in the hidden session and during an activation, and leaves alone a record this process may
  not read at all.
- `rehearse` reports a decoy on btrfs, bcachefs, zfs or a compressing f2fs as "not checked" rather
  than "clean" for deleted traces: a plaintext scan cannot reach old extents or compressed data.
- A cancelled activation says what it left on the hidden volume or the storage you allowed, where it
  said "nothing was changed"; `--json` and the window carry the same words.
- The time code drops chrono (RUSTSEC-2026-0543, unmaintained) for code of its own and jiff. Written
  times and `status`'s local times for tz database zones are unchanged. OpenWrt's
  `/etc/config/system` is no longer read, a malformed zone file or a `TZ` with a daylight saving
  change at a year's edge may give another time, and a state file timestamp in a form NAILS never
  wrote makes the file corrupt.
- Checks skipped after a failed `hidden-volume` check give the reason
  `requires the hidden-volume check to pass`.
- `check` shows the "NixOS profile" section only on NixOS or with an explicit NixOS build target.
- The operator is resolved from `PKEXEC_UID` before `SUDO_UID` (polkit 127 and later set both).
- `rehearse plant` sends its notification canary with normal urgency: a low-urgency one may show no
  banner.
- The state file can record the host's Linux family; a file written by a 0.3.0 pre-release still
  loads, its integrity digest intact.

### Fixed

- NAILS reads the mount table byte for byte. A byte that is not valid UTF-8 anywhere in
  `/proc/self/mountinfo` failed the whole read, and most readers then took the table for empty: the
  last step before a switch did nothing in either direction (no `/run` scrub, no records put back,
  no kmsg cursor), and an entry skipped the leftover guard. A device whose path in the table is not
  valid UTF-8 is now one NAILS cannot look up: the decoy-storage checks refuse the hidden root as
  storage that cannot be judged, and a decoy unit mounted from it is masked. A btrfs decoy root
  whose subvolume name is not valid UTF-8, and an overlay layer at such a path, are refused. Where
  the table cannot be read at all, every safety path takes its fail-closed end: the last step
  refuses the switch (on the way back it powers off first), `emergency` powers off at once past PID
  1's queue (or reboots, as asked) and its JSON names the side `unknown`, `activate`, `deactivate`,
  `discard`, `recover` and `rehearse` (but an `--offline` scan) refuse, the read-only guard and the
  watcher's sweep keep writable only the devices the session plan records, `status` reports the
  place as unknown, the watcher sends one alert, and the window refuses a menu entry's start and
  offers at most a hidden session's tools. Not covered yet, and older than this release: a mount
  point or swap device in the decoy's fstab written with an escape glibc does not undo (such as
  `\377`), which systemd 258 and older read as four characters, so that the hidden systemd looks for
  another unit than the one NAILS masks or skips.
- Activation and `emergency` now find every interactive shell first and then kill them newest first,
  back to back. They killed in process-ID order, so a shell could get the SIGHUP of one killed
  before it (a console's login shell, the `sudo` of `sudo -i`, the shell it was started from) and
  write its history to the decoy disk, the shell the command was typed into among them. A shell
  counts as interactive when it reads its commands from a terminal (a `zsh 2>/dev/null` or a `fish
  -C ...` lived on before), and mksh, rbash, nu, ash, ksh93, rksh, lksh, oksh, loksh, pdksh, yash,
  csh, elvish and xonsh are killed too, also under a NixOS wrapper's name. A terminal multiplexer
  that ends a session when its last client goes (tmux's `destroy-unattached` or `exit-unattached`,
  screen's `autodetach off`, zellij's `on_force_close "quit"`) can still hang up an older shell
  itself: keep those options off on the decoy. A shell of any other name is still not killed;
  docs/bash-history-forensics.md lists the names. An emergency that leaves the decoy running kills
  no shell, as before.
- The way back keeps more of the hidden session out of the decoy journal. The last step ends the
  session's remaining processes itself before it scrubs `/run`, where PID 1 logged each one by name
  after the kmsg cursor, silences the hidden ext4 volume's unmount line, waits up to about two
  seconds for PID 1 to take down the units of the mounts the scrub removes, and empties journald's
  sockets in place, which handed the decoy's journald what the hidden root sent after its own
  journald stopped. The empty `/run/nextroot` is removed at the decoy's start. Still after the
  cursor: udevd's end where the soft-reboot leaves it running (Debian 13, Ubuntu 24.04), a unit PID
  1 has not taken down in time, a device-mapper volume's teardown and PID 1's last generic lines
  (residue catalog row `kmsg-import`). Where PID 1 closed journald's socket (systemd before 258) the
  step starts it again, its file dated from the way back, and where the kernel does not give the
  step PID 1's descriptors the sockets keep what they hold (`journal-socket-carry`). The residue
  catalog in docs/decoy-requirements.md has both rows.
- The attach gate refuses more roots whose writes would land on the decoy's disk, all of which
  attached before: a partition of a loop or device-mapper device, now judged as the whole device (so
  one whose image file lies on the decoy's disk is refused), a partition of an md array whose
  devices lie on the decoy's storage, and a root on a network block device (`nbd`) or a userspace
  block device (`ublk`) anywhere on its way down, refused as `not_separate_volume`
  (`--allow-decoy-storage` turns that into a warning for a device you know is served from storage
  the decoy does not use). A ZFS volume (`zvol`) is refused outright, with no flag to lift it. A
  disk whose driver the kernel does not name, a root on any disk where `/proc/devices` cannot be
  read, a loop device that shows no file, a partition whose disk is not found and a device whose
  devices sysfs cannot list are refused as storage that cannot be judged (`storage_unjudged`). The
  gate also weighs an XFS log or realtime device, an external ext3 or ext4 journal and the other
  devices of a bcachefs filesystem, judges an image file that holds the filesystem of the root's
  image file as deep as such files go, and follows a stack of any width (it stopped after 32
  devices). Where no fstab line mounts the root's filesystem at `/` or a system folder, the gate no
  longer says `per /etc/fstab` or to remove a line: it says the computer mounted it there, and to
  `sudo umount` that folder if it was mounted by hand. See docs/backends.md.
- `backend-entries` now fails, with `--allow-decoy-storage` or without it, fstab and crypttab lines
  that have the boot mount, open or write the hidden volume, all of which passed before: a bind line
  (also `bind=x` or `rbind=`) whose source lies in the volume; a swap, image or key file, a crypttab
  container or header, or a FUSE program stored there; a line that names the file the volume is
  stored in or the image it is in, or another device of the root's btrfs filesystem; a device or
  swap line for the volume's device that carries `_netdev`; a path or device an option names
  (`journal_path=`, `logdev=`, `rtdev=`, `device=`, `lowerdir=`, `upperdir=`, `credentials=`,
  `x-systemd.requires-mounts-for=`, `tpm2-device=` and the like, a crypttab key device or `header=`)
  in the volume or on its device; and a line that has the boot write over any device of the hidden
  volume's drive, `noauto` lines included: `x-systemd.makefs`, a crypttab line with `swap`, `tmp` or
  a `header=` or in plain mode, and the device options of ext4, XFS and btrfs, `tpm2-device=` and
  `fido2-device=`. systemd 260.5's `systemd-makefs` formatted a whole disk whose partition table it
  took for empty. `noauto` and `auto` are read as systemd reads them, so `noauto=1` counts as
  `noauto` and `noauto,auto=1` as a line the boot mounts.
- `backend-entries` reads only plain lines and fails every other one, with the flag or without it,
  naming what it could not read and saying to write the line plainly or with its real path: control
  characters, escapes or quotes NAILS does not decode as `libmount` and systemd do, a relative or
  `ID=` source, a type list or an option not on its lists (a flag with a value such as `nofail=1`,
  `X-mount.subdir=`, `loop` other than on an image or swap file's line, `keyscript=`, an
  `x-systemd.wanted-by=` or `x-systemd.required-by=` that names a unit other than
  `local-fs.target`), and a path it cannot tell without following a link: a link in any part, a
  device node outside `/dev`, a link that leads out of `/dev`, or a path across the folder of an
  fstab line whose mount is not there now or an automount point nothing is mounted on yet, so a bind
  from a `noauto` disk needs that disk mounted for `check` and activation.
  docs/decoy-requirements.md (Attaching the drive) lists the types and options it reads.
- `backend-entries` no longer tells you to remove a line the decoy's own boot needs (its root,
  another of its filesystems, its swap, or a crypttab line below one of them): it says to put the
  hidden root on storage of its own instead. With `--allow-decoy-storage`, a root that is a folder
  or a btrfs subvolume of a filesystem the decoy uses is no longer refused for the decoy's own fstab
  lines for `/` or a system folder, nor, on an encrypted decoy such as Debian's or Ubuntu's LUKS
  root or Fedora's btrfs on LUKS, for the LUKS crypttab line the boot opens for that filesystem. A
  line that mounts the volume itself, a `noauto`, `tcrypt-hidden` or plain-mode crypttab line, and
  every line for a root that is the whole filesystem still fail.
- The check that the state file lies on the hidden volume follows every symlink and `..` as the
  kernel does and refuses what it cannot settle: a dangling symlink, a part it may not look at, a
  `..` after a directory that does not exist, a `/proc` magic link, a symlink at the file itself,
  and a hidden volume root that is not absolute, does not exist, is a symlink or is `/`. A symlink
  higher up that leads out of the volume passed before. A hidden volume root with a symlink in it is
  refused when the configuration is loaded.
- A disk mounted below the hidden root during a session (at `/mnt/data/usb` with the hidden root at
  `/mnt/data`) counted as part of the hidden volume: it raised no "Disk mounted with write access"
  alert, the read-only guard never set it read-only, `nails deactivate` left it mounted and
  `rehearse scan` did not read it. The session now tells its own storage by device: the hidden
  volume, a bind of a folder of it, a disk image on it mounted straight from its loop device (not
  through an automount point or a FUSE or network filesystem) and every mount below
  `<hidden-root>/root`. Any other mount there is a disk mounted during the session. A default
  `rehearse scan` refuses while a second filesystem is mounted over the root, as `plant` does.
- The hidden session's fstab policy reads each option by its name, alone or with a value, as
  systemd's fstab generator does. It took `noauto,auto=1`, `noauto,auto=0` and
  `noauto,x-systemd.automount=0` for lines the boot never mounts, so the hidden systemd mounted the
  disk read-write, and it left `x-systemd.makefs`, which formats a disk it finds empty, free. A
  `noauto` line of a local filesystem the decoy does not mount is now masked with its automount also
  where nothing NAILS reads pulls it in (a tmpfs unit with `Requires=` on it had the hidden systemd
  mount the disk read-write), and so is one with an option NAILS does not read, a backslash or a
  quote, which `nails check` names. A unit that requires such a mount by name, where NAILS does not
  read that requirement, does not start, and a boot target that requires that unit is not reached. A
  `noauto` line that another line or unit the boot starts needs, and a line for `/usr`, which
  systemd mounts whatever its options say, are kept off as lines the boot mounts: skipped where the
  device is there and a boot target requires them, masked otherwise, with a warning where that
  target is then not reached (for `/usr`, attach the device or remove the line). A line kept off
  that gives a systemd option whose effect NAILS does not read, or a backslash, is masked rather
  than skipped, with the warning that its target may require it. The warnings say a target "will not
  be reached" where a chain of requirements NAILS reads names the mount, and "may not be reached"
  where it needs the mount only for a path; `nails status` lists the mask only in the first case. An
  overlay line that gives `upperdir` twice or with no value is kept off. docs/configuration.md (What
  the session covers) has the rules.
- `verify --offline` refuses a `--root` that does not exist, is not a folder or holds no `etc`
  (error `nothing_to_scan`, exit 1, naming any btrfs subvolumes there), where it reported a secure
  image with exit 0. It lists as not checked each mount point of the decoy's fstab and each login
  account's home that is missing or empty under the root (a btrfs `@home` beside the system
  subvolume went unread), with a read-only command to mount it. It and `--examiner` look up the
  decoy's files inside the root (`openat2` with `RESOLVE_IN_ROOT`): an absolute `/home` link out of
  the image made `--deep` report the verifying machine's own history as a decoy trace, and on NixOS
  `/etc/fstab` and `/etc/crypttab` are now read from the image's store. The probe for the known
  NAILS paths still follows a link on the verifying machine. The guide, the `--root` help and the
  refusal no longer say `mount -o ro`, which replays journals onto the disk: they mount a device not
  mounted yet after `blockdev --setro`, with `ro,noload` (ext4), `ro,rescue=nologreplay` (btrfs) or
  `ro,norecovery` (XFS, f2fs), so on a filesystem that was not cleanly unmounted what the decoy
  wrote last may be missing from the scan. See docs/operator-guide.md (Verifying the decoy).
- `decoy-persistence` refuses an enabled auditd that does not run, as it refuses a running one,
  unless its unit is masked, gone or its `ConditionKernelCommandLine=` fails (`audit=0`), and one
  that only a running timer, path or socket unit starts. The fix, with no reboot, on Debian, Ubuntu,
  Fedora and Arch: `systemctl disable` and `systemctl mask auditd.service`, then `auditctl --signal
  stop` (`systemctl disable --now` left it running on Fedora and Arch). On NixOS:
  `security.auditd.enable = false`, `auditctl --signal stop` and a rebuild.
- `decoy-persistence` reads the links that enable a unit in every directory the service manager
  loads units from, and counts `systemd.wants=` on the kernel command line, so a kdump unit enabled
  only so counts as armed and unattended-upgrades' shutdown helper as enabled.
- The hidden session no longer runs zram-generator (the entry masks it, as it masks the GPT
  auto-generator), which set the device up again from the hidden root's copy of its configuration,
  one that can name a disk to write pages back to. The way back resets every zram device whose swap
  area no swap uses before the decoy starts, so the decoy sets its zram swap up as at a cold boot:
  on Fedora 45 it ran without one after the emergency way back. A zram swap unit other than
  zram-generator's is still left on in the hidden session while its device is RAM-only.
- On NixOS, `suspicious-nails-reference` also reads `/etc/nixos` with the escapes of its strings
  undone as Nix undoes them, so a hidden volume name written with an escape (`"/mnt/d\ata"`) and a
  crypttab line after an escaped newline are refused as the plain forms are. They passed before.
- The way back's process-number set-back keeps the decoy's getty in the power-of-two range of the
  number its boot gave it (from 128 on, within 64 of the aim): on Fedora 44, getty@tty1 and its
  `wtmp` records got 1025 after the emergency way back where the cold boot gave 990 and 991.
- The residue report of every activation and `nails verify` count the loop device and the other
  devices below the hidden volume's crypt mapping as the hidden volume's, so a LUKS or VeraCrypt
  file container opened with `cryptsetup open` no longer warns "Open loop device not backing the
  hidden volume".
- The catalog checks of `verify` no longer panic on a file modified after the year 262142, which a
  crafted btrfs image can hold.
- The `incremental-history-flush` check reads the shell the command was typed into, found by the
  process tree (the shell `sudo` runs under, or the nearest interactive shell on the command's
  terminal), and names the shell and the setting. Where it finds none, as for a window or `run0`,
  it reads every shell it knows: the operator's login shell, bash, zsh, and fish when the home has
  its configuration. It reads that shell's startup files in `/etc` and in the home of the account
  it runs as, never a history file, and as root without changing their access times (a link on the
  way, such as NixOS's `/etc/zshrc`, can still get one). It read six files in the home and none in
  `/etc` before, so it passed the `SHARE_HISTORY` that NixOS's `programs.zsh` sets in `/etc/zshrc`
  by default and the one Oh My Zsh sets, fish outside private mode, `history -w`, a
  `PROMPT_COMMAND` that bash 5.3 ran after text the check took for a comment, and zsh setups with
  which zsh 5.9 to 5.9.2 wrote each command line: an `fc` or a redirection to the history file in a
  hook, an option on zsh's command line, a hook that ends or signals the shell or starts a job that
  may, a widget that changes the line, a function or alias named like `sudo` or `nails`, a
  `ZDOTDIR` it followed otherwise than zsh, and a startup file changed after the shell started. It
  now warns at each. It still only warns: such a shell has written the decoy commands before
  activation starts.
- The `incremental-history-flush` check reads zsh's startup code as zsh 5.9 to 5.9.2 reads it and
  fails closed: each command in the startup files and in every hook, widget, alias, function and
  job zsh may run must be on a list of commands it knows to be harmless, and any other makes it
  warn that it cannot tell, as do a `compinit` the files autoload, a startup file it cannot read,
  bytes that are not UTF-8 and a shell other than bash, zsh, fish and dash. An option counts as on
  wherever a file names it, `unsetopt` too, so zsh passes only where no file names the three
  options. A `.zshrc` that turns them off, Home Manager (which names them either way), an outside
  program a hook runs (`precmd() { git status }`) and the `/etc/zshrc` NixOS generates now warn:
  type the decoy commands in a zsh started as `zsh -f`, which reads only `/etc/zshenv`. A zsh whose
  history file is in the home or its `ZDOTDIR` without `HIST_FCNTL_LOCK` warns too: turn the option
  on or keep the file in a directory of its own. The rules, and the forms the readers of bash and
  zsh still get wrong, are in docs/operator-guide.md (Shell history) and under Known issues.
- Activation and `deactivate` soft-reboot through logind, as `systemctl soft-reboot` does, so
  programs that wait for its signal end as at a shutdown: on Debian 13 the unattended-upgrades
  shutdown helper logged a line to the decoy disk at every activation. A shutdown block inhibitor,
  or a logind that does not answer, makes them refuse before the switch, and a soft-reboot logind
  refuses, drops (`shutdown -c`) or holds past its delay fails the command (on systemd 256 and older
  a held one is enqueued with PID 1 directly). `recover` refuses while an interrupted activation's
  soft-reboot may still come, and `emergency` on the decoy drops it or powers off at once.
- `emergency` spares only itself until the switch: `nails` and the rest of the shell job it was
  typed into (with `sudo` under `use_pty`, that `sudo` too). It spared its whole session and process
  group, so a desktop shell that starts apps in its own, as GNOME Shell and niri do, could survive
  with its apps, on screen and in RAM. A wrapper that keeps `nails` in its process group is killed
  with the rest (under `timeout -k` the emergency dies when the grace runs out), and so is a reader
  the report was piped to, such as `less`. Still spared: a terminal emulator started to run it
  (`xterm -e`) and a window manager that runs it in a process group but not a session of its own.
- The session decides the decoy's `.mount`, `.swap` and `.automount` units outside the fstab as it
  decides fstab lines. The hidden systemd mounted such a unit that a boot target links (NixOS's
  `systemd.mounts`, an enabled `.mount` unit, `systemd.mount-extra=`) read-write, or swapped onto
  it. A filesystem the decoy has mounted is now bound read-only or overlaid, one not mounted is
  skipped or masked, and disk swap and a zram swap with a backing device are kept off. A unit that
  cannot be read or names its source by a specifier is masked, and a directory of unit links that
  cannot be listed refuses the activation. Masks also go into `/run/systemd/system.control`, which a
  unit in `/etc/systemd/system` (all of NixOS's) no longer overrides.
- An fstab entry with both `noauto` and `auto` is read by the last of the two, and a `noauto` entry
  with `x-systemd.wanted-by=` or `x-systemd.required-by=` as one the boot mounts, as systemd's fstab
  generator reads them: the hidden systemd mounted such an entry read-write and the attach gate
  missed its device. `comment=systemd.automount` counts as an automount.
- The whole-root session overlay pins `index=off`, `metacopy=off` and `redirect_dir=nofollow` on
  every host, as the capability probe does. On a kernel that turns them on by default, such as
  Arch's, data could stay in the lower layer after a rollback.
- A decoy mount point that is a symlink (`/home` to `var/home`, as on ostree-based systems) is
  decided, mounted and masked at its real path (`var-home.mount`), and also where the hidden
  session's own links lead. Fresh-home creates the home at the real path, and the hidden session no
  longer starts in emergency mode over the automount of such an entry. A link that leads into the
  hidden volume is masked.
- A hidden session reaches `local-fs.target`, `remote-fs.target` and `swap.target` when it keeps off
  a unit the target requires: with that unit masked, systemd dropped the target silently. Such a
  unit and the fsck, makefs, mkswap and related units it pulls in are now skipped by a start
  condition that never holds, or masked where NAILS cannot follow what it pulls in or a drop-in of
  the decoy's would undo the skip. An entry whose device is missing at activation stays masked, and
  `check` and `activate` warn that the session will not reach its target: attach the device or give
  the entry `nofail`. `status` lists each such unit with why (`required_units`). See Writes that
  bypass the overlays in docs/decoy-requirements.md.
- The way back removes the session's runtime masks by name. When the snapshot of `/run` taken at
  entry was gone, the decoy came back with its swap, unmounted disks and boot-loader units masked
  until its next boot.
- Units that fail in the hidden root and have no job there are masked in the hidden session only:
  `systemd-remount-fs.service` and `systemd-growfs-root.service` on Debian 13, and
  `grub2-common.service` on Ubuntu 26.04 with `/boot` mounted, as `grub-common.service` already was.
- `nails activate` and `nails check` (`host-tools`) refuse a host without `dmsetup` when the hidden
  volume is on device-mapper (dm-crypt, LUKS, a VeraCrypt mapping), its backend cannot be read, or
  it is mounted from `/dev/dm-N` or `/dev/mapper`: the way back skipped it without a word and left
  the hidden mapping and its key open on the decoy. The refusal names the package (`device-mapper`
  on Fedora and Arch), on NixOS for the decoy's `environment.systemPackages`.
- `nails activate` and `nails init` refuse a host NAILS does not support with exit 8 before they
  write anything. Activation first wrote a state lock and a log line to the hidden volume, and
  `init` with `--no-hardware-config` or `--hardware-config` skipped the check and wrote the layout.
  `init` warns about an untested release with either flag too, and probes the target only after
  every precondition it can read.
- `nails activate` refuses a state file it is not allowed to read or look up (a permission denied on
  the file or a directory above it, as an SELinux or AppArmor policy can cause) as an unknown state,
  with exit 6, where it took it for a state it could trust, or for none, and went on. Every command
  treats a denied lookup of the state file as a denied read.
- `nails deactivate` in a hidden root whose session plan in `/run` is missing or unreadable refuses
  before it asks, with exit 6 and `emergency --poweroff` as the next step, where it asked first and
  then failed. One that cannot take its lock or write the state record before the switch names
  `emergency` (`next.command` under `--json`) unless another `nails` operation holds the lock, with
  the error `invalid_state` where it was `deactivation_failed`.
- The checks of `nails check` and activation no longer take a place they cannot look up, list, read
  or resolve (no permission, an I/O error, a loop of links) for an empty or missing one: an
  unreadable `/var/log/journal` let `Storage=auto` count as volatile, and an updatedb in
  `/usr/local/bin` could go unseen. Such a check now says it cannot tell, names the place and
  refuses or warns as for what it looks for. It refuses in `decoy-persistence`
  (`--allow-persistent-decoy` lifts it), `backend-detect` (as for discards, `--allow-discards`
  lifts it), the attach gate (`not_separate_volume`, exit 4), `unattended-upgrade-run`,
  `session-state`, `fstab-policy` and `decoy-root` (without the mount table), `swap`,
  `suspicious-nails-reference`, `backend-entries`, `host-tools` (`dmsetup` for a root on
  `/dev/dm-N` or `/dev/mapper`, or whose stack it cannot read) and the platform check (a lookup it
  decides by, such as `/run/ostree-booted`); activation refuses where it cannot read the stack the
  way back is to close. It warns in `locate-database`, `binary-location`, `dma-protection`,
  `hidden-volume`, `backend-encryption`, `backend-partition-type`, `outer-volume`,
  `inherited-autostart` and `memory-wipe`, and a check run without root warns that it cannot read
  `/etc/sudoers` and `/sys/fs/pstore`. A swap file name, command line, sudoers file or `.nix` file
  that is not UTF-8 is read; such a swap name hid every swap from `swap`. `init`, `config set`,
  `config unset`, `discard` and the staging of the hidden NixOS configuration write or delete
  nothing at a path they cannot look up, a log directory that cannot be looked up turns file logging
  off with a line that says so, and `verify` reports such a path as unknown, never as absent
  (offline, a history or recency file that does not resolve inside the root is listed as not
  checked). Some readers still take an unreadable place for an empty one: `soft-reboot-units` in the
  decoy's root, activation in the operator's home, and `verify` in the log directory and temporary
  folders.
- `decoy-persistence` and `sleep-policy` read the journald, logind and systemd-coredump
  configuration as the running systemd does. Without a `Storage=`, the built-in default decides:
  `persistent` from systemd 259 (Ubuntu 26.04), so such a decoy is now refused. From 256 the
  `journal.storage` credential counts, which only root can read: run `check` and `status` with
  `sudo`. A systemd whose version cannot be read counts as persistent. Lines are read as systemd
  reads them (invalid UTF-8, an empty `Storage=`, the main file from `/etc` alone up to 255). A main
  file or drop-in that is not a regular file, or that NAILS cannot read where root can, leaves the
  configuration unread: `decoy-persistence` refuses for journald and warns for coredump,
  `sleep-policy` warns, and the sleep guard's `block` mode takes the lid switch. Mask a vendor
  drop-in with an empty file.
- `decoy-persistence` catches a syslog or audit daemon (rsyslog, syslog-ng, the `syslogd` of
  sysklogd, inetutils or busybox, metalog, socklog, auditd) however it runs (a service, a template
  instance, the unit `syslog.service` names, a bare process), and Ubuntu's default kdump (refused,
  see Security). It reads systemd 262's coredump socket pattern as such, and no longer warns about
  `sudo` log settings that sudo-rs, Ubuntu's sudo since 25.10, ignores.
- `memory-wipe` reads `CONFIG_INIT_ON_FREE_DEFAULT_ON` when the command line is silent, warns when
  the decoy kernel does not zero freed memory, and counts `init_on_free` as off under
  `page_poison=1`. If you followed the 0.3.0 pre-releases' advice `init_on_free=1 page_poison=1`,
  remove `page_poison=1`: on a kernel built with page poisoning, NixOS's among them, it turns
  `init_on_free` off.
- A btrfs decoy root is accepted only when the mounted root is a real subvolume. A bind mount of a
  plain folder on btrfs is refused before activation, naming the folder, where it failed the way
  back's mount, and a subvolume whose path holds a comma is refused, since the way back could not
  mount it again.
- `nails discard` refuses a path below a symlink in the hidden session's copy and names the link to
  discard instead: followed on the decoy, the link led the deletion onto the decoy's own files. A
  symlink at the path is deleted itself, also when it points to nothing, as a staged update's
  `/system-update` does.
- `nails rehearse scan` reports more storage as "not checked" (exit 9) where it reported a clean
  pass (exit 0): an encrypted container (LUKS, BitLocker; scan its unlocked mapping), an LVM
  physical volume, storage it identifies no filesystem on, NTFS (`ntfs`, `ntfs3`, `fuseblk` or an
  image), an ext4 or f2fs with fscrypt, a device that holds a mounted eCryptfs folder, a zfs dataset
  of the live decoy, and an image cut short. An empty image or device is not scanned (exit 9), and a
  scan that left a device unread no longer prints the green "not found" headline. See `nails
  rehearse scan` in docs/cli.md.
- `nails rehearse plant --user <name>` plants the canary for that account, where under pkexec it
  took the account pkexec named, and refuses a name no account has (exit 2, `no_such_user`).
- The way back, after `deactivate` or a plain `emergency`, puts back most of the network state the
  session changed: it deletes the links and Wi-Fi interfaces the session added, sets MAC addresses
  (taking a device down where its driver needs it) and the hostname back, deletes the routing rules
  and nftables tables it added, and restores the global network settings and NetworkManager's and
  systemd-resolved's state under `/run`, so the decoy's NetworkManager no longer records a session
  link on disk. The rest stays until power-off (What a soft-reboot leaves in
  docs/operator-guide.md): take VPNs down, end monitor mode and stop containers and VMs before you
  deactivate, or use `--poweroff`.
- `nails deactivate` says before it asks, and `nails emergency` in its report, when the way back is
  bound to power off instead of returning, as over a link the kernel keeps (`tunl0` once a session
  loads `ipip`), and where they cannot tell, that it powers off if a link, MAC address, rule or
  table it sets out to undo is still the session's afterwards. Under `--json` `deactivate` carries
  the reason first in `warnings`.
- `nails deactivate` and `nails emergency` name each hidden backend device they could not mark for
  deferred removal: it stays open after the switch, its key in RAM, until power-off. Under `--json`
  both list it as `backend_left_open`, `deactivate` also in `warnings`, and `emergency --quiet`
  reports it too.
- The pieces the way back leaves in `/run` for a Debian or Ubuntu decoy's first start (a copy of the
  binary, a one-shot unit, the wtmpdb writer's drop-in) are removed again when writing them fails
  part-way, and `nails verify` reports them when their step never ran. The threat model lists what
  they show until power-off.
- A sleep guard (`sleep_policy.mode` `block` or `teardown`) that cannot read its copy of the
  settings in `/run` no longer falls back to `warn` and exits: it holds `block`'s inhibitors and
  powers off if a sleep starts anyway, as `teardown` does.
- The session watcher that cannot read its copy of the settings or the session plan in `/run` takes
  another copy (its configuration file, then the hidden volume's), where it took the defaults or
  exited without an alert. Without a plan the automatic emergency (`backend_watch.auto_emergency`)
  powers off instead of returning, also when the plan is gone as it fires, and one alert says so.
  Without settings it stays alert-only, and without either one alert says volumes are not watched.
- `activate --json` and `deactivate --json` print one envelope, once the soft-reboot or power-off is
  enqueued, where a success envelope could be followed by a failure. In the `activate --json` schema
  a failed activation is never `ok`, and one that is not `ok` carries its error.
- A console log line that stderr no longer takes is dropped: an `emergency --verbose` whose kill
  took its terminal or pipe reader exited 1 at its first log line, without recording the session as
  ended.
- `check`, the `inherited-autostart` warning and activation read only autostart entries that are
  regular files, as systemd's generator does: a FIFO named `*.desktop` blocked them and a link to
  `/dev/zero` was read without end.
- `verify --offline` no longer reports the live session's state file in a report about a decoy image
  (`state_file_status` is `not_checked`).
- At the question of `activate`, `deactivate` and `discard`, Ctrl+D cancels as a "no" does, its
  notice on a line of its own.
- The optional NixOS module `nix/modules/hidden-network-identity.nix` builds as shipped: NixOS
  refused its placeholder hostname `localhost` in `/etc/hosts`.

### Security

- `check` and activation refuse a hidden volume whose filesystem is also mounted at another place in
  the decoy's mount table (`hidden-volume`; no flag lifts it), such as a desktop's automatic mount
  (GNOME, KDE Plasma, udiskie) under `/media/<user>` or `/run/media/<user>`, where the decoy's
  desktop reaches the hidden files (Debian and Ubuntu make that directory on the decoy's root
  filesystem). A bind of a folder of the volume, another btrfs subvolume of it and a mount through
  another loop device over its container file count too; a bind of the volume at the root passes,
  and a directory of a disk bound at the root needs the disk's own mount gone. With
  `--allow-decoy-storage`, the decoy's own mounts of a filesystem it uses (`/` and plain fstab
  lines) do not count, but mounts by hand, propagated copies and mounts no fstab line makes do, and
  on NixOS `suspicious-nails-reference` still refuses such a root while `/etc/nixos` names its
  device. The refusal names each mount and how to unmount it; turn the automatic mounting of
  removable media off long before the next use (Attaching the drive in docs/decoy-requirements.md,
  not verified for every release).
- On a decoy root mounted `relatime`, `nails check`, activation and the way back no longer leave
  their time in the access times of the decoy's programs, libraries, data and unit files. NAILS asks
  the kernel over netlink for the network state instead of starting `ip`, `nft` and `iw`, and run as
  root keeps disk mounts `noatime` for the programs it starts and, from the entry's first service
  manager reload to its last, every local disk mount that keeps access times. FUSE, network and
  unknown mounts and everything below them stay out of that window, so a hung FUSE daemon cannot
  stall it (activation still looks up the operator's home through them), and binds left below the
  next root, the hidden volume's among them, stay `noatime` in the session. Activation refuses where
  it cannot make a mount it must change `noatime`; `nails recover`, a rollback and the decoy-side
  emergency restore the modes after a killed activation. The decoy needs no `ip`, `nft` or `iw`:
  `host-tools` no longer requires `ip`, and the `network-tools` and missing-tool warnings are gone.
  NAILS no longer asks nscd, so the operator's account must be in `/etc/passwd`. Links NAILS
  follows, the overlay module's first load, what `sudo`, `doas` or `pkexec` reads and an
  unprivileged `check` still update access times (What `check` touches in docs/operator-guide.md).
- A switch into or out of a hidden session that hangs until `soft-reboot.target`'s job timeout (30
  minutes) now powers the machine off, through a runtime drop-in with
  `JobTimeoutAction=poweroff-force`. systemd forced such a switch through, skipping NAILS's last
  step: the session could start without the masks that keep its systemd off the decoy disks, or the
  decoy with the session's files in `/run`. Until removed the drop-in covers every soft-reboot, one
  started by hand in the session included. Activation refuses when the timeout would not power off:
  another action from a later decoy drop-in, `JobTimeoutSec=infinity`, or service watchdogs off,
  which after its reload only `systemd.service_watchdogs=` on the kernel command line or (systemd
  257 and older) in the `SystemdOptions` EFI variable does. `deactivate` checks the same in the
  session, where `systemctl service-watchdogs no` counts, and that the `blk-availability.service`
  stop guard holds; otherwise it refuses with exit 4 and names `deactivate --poweroff` and
  `emergency`, and first `systemctl service-watchdogs yes` where the session turned them off.
  `verify` reports a drop-in left on the decoy (details in docs/operator-guide.md).
- Activation refuses a Debian or Ubuntu decoy whose unattended-upgrades installs pending updates at
  shutdown: with `Unattended-Upgrade::InstallOnShutdown` on, its shutdown helper took the switch for
  a shutdown and installed and logged on the decoy disk, and the session's copy did the same into
  the overlay at the way back. `decoy-persistence` refuses while the decoy's helper runs with the
  setting on, or where it cannot tell: a file it cannot read as apt does, an `#include`, a `Dir` or
  `RootDir` setting, bytes beyond ASCII, or, with no file setting it, apt's files changed since the
  helper started or behind a symbolic link, until the setting is `false` or the decoy reboots;
  `--allow-persistent-decoy` makes it a warning for one run, and `check` needs root to read the
  helper's settings. A file apt refuses is refused too, naming the file and line. It warns where
  only the session would install, or the decoy's helper is enabled without python3-gi, which logs
  two lines on the decoy disk at every way back (`apt install python3-gi`). `status` names the cause
  (`--json`: `decoy_installs_at_shutdown`). Set the setting to `false` rather than delete it
  (Unattended upgrades in docs/decoy-requirements.md). Activation also refuses, with no flag, while
  a daily run is in progress or it cannot tell (`unattended-upgrade-run`), as the helper then logged
  `Unattended-upgrade in progress during shutdown` to the decoy disk whatever the setting said: try
  again in a few minutes.
- An armed kdump on the decoy now refuses activation instead of only warning: after a panic in a
  hidden session, its crash kernel writes a dump of the session's memory, which can hold the hidden
  volume's key, to `/var/crash` on the decoy disk. Armed means `/sys/kernel/kexec_crash_loaded`
  cannot be read or reads anything but `0`, or `kdump-tools.service` or `kdump.service` is enabled
  or active; Ubuntu arms kdump-tools by default from 24.10. `--allow-persistent-decoy` accepts it
  for one run, with a warning. `status` shows it (`--json`: `decoy_kdump_armed`).
- The way back powers off instead of returning to the decoy when network state it undoes is still
  the session's afterwards (a MAC address, a link or Wi-Fi interface, a policy-routing rule or
  nftables table the session added, where activation listed the decoy's own) or cannot be read back.
  A power-off erases that kernel state, which a return would hand to the decoy, and a changed MAC
  address can reach a DHCP lease on its disk. `deactivate` and a plain `emergency` behave alike, and
  nothing on the screen says why. Network settings, the hostname, runtime state below `/run` and
  what the way back leaves alone do not count.
- The hidden session's PID 1 no longer names the decoy filesystems on the console as it unmounts
  them at the way back (`Unmounting /mnt/data/root/decoy/boot...`, shown without `quiet`): their
  mount units get `LogLevelMax=notice` unless an unmount fails.
- The hidden session masks systemd's GPT auto-generator, which could mount or swap onto a decoy
  partition the fstab policy did not decide on where the decoy's `/usr` is a separate read-only
  mount. A switch whose masks cannot be written is refused, and `verify` warns about a mask left on
  the decoy.
- `check` and `activate` mount the `upper-fs-capability` probe's trial overlay detached, so no mount
  table lists it. It was briefly visible at `<hidden-root>/.probe-<pid>-<time>/merged`, and a decoy
  whose journal was persistent (before it was made amnesic, or with `--allow-persistent-decoy`) may
  hold a `mnt-data-.probe….mount` line naming the hidden root's mount point and the time. Where the
  kernel cannot mount it detached, the check fails before it writes anything. The README, the help
  and `init` no longer say `check` changes nothing (What `check` touches in docs/operator-guide.md).
- Login and boot records after the way back. On Debian 13 the wtmpdb boot writer records the decoy's
  start as an ordinary `reboot` at the time of the switch; the 0.3.0-rc.3 notes wrongly said it
  already avoided `soft-reboot`. A backdated classic-`wtmp` boot record (systemd 255 and earlier, as
  on Ubuntu 24.04) is corrected to the time of the switch, before anyone can log in. The 0.3.0-rc.3
  notes and the threat model also understated the getty and login records written after the way
  back: where the decoy keeps classic `wtmp` (Ubuntu 24.04, Debian 13 and NixOS) their process
  numbers, continued from the decoy's boot, stay on the decoy disk. The way back now sets the
  kernel's process-number counter back so the decoy's getty lands near its boot's number. That is
  best effort: it drifts over sessions without a power-off, other units are not measured, and
  `deactivate` warns where it cannot set the counter or finds no getty or logind to measure by. Only
  a session ended with `--poweroff` leaves none of these records (Login and boot records in
  docs/threat-model.md).
- Ctrl+C at the `deactivate` and `discard` prompts and during `emergency --countdown` cancels at
  once, with exit 130 (under `--json` the cancel envelope), where at the prompts it only echoed `^C`
  and a "y" typed after it went on. A terminal hangup no longer aborts the countdown as root.
- A panic exits 1, where it exited 101, and prints the error `internal_error` under `--json`.
  `config path`, `config show` and `config validate --json` no longer crash on a path that is not
  valid UTF-8.
- Hints name a command by the binary's real path, quoted for the shell, where several named a bare
  `nails` that `sudo` cannot find.
- `recover` gives each refusal its fitting next step (in the hidden session `deactivate`, not
  `emergency`, which loses unsaved work; while an activation is entering, to wait for its
  soft-reboot), and a recovery that itself fails exits 1 with `recover_failed` instead of 6.
  `status` shows a state file it cannot read or trust as an unknown state, with what to do, where
  the hidden session showed the inactive default.
- The autologin that `check` and the `inherited-autostart` warning list is read as each display
  manager reads its files: groups, file order and overrides (an empty value turns a drop-in's
  autologin off), vendor drop-ins SDDM and LightDM read, and every GDM file that turns it on. Where
  the locale's collation could order two SDDM or Plasma Login Manager drop-ins either way, both
  accounts are listed. A FIFO, socket or device there no longer hangs `check` or activation.
- In the `fresh-home` persona, activation no longer follows a symbolic link in the upper when it
  makes the operator's home, which could have made the home, with its mode, owner and opaque
  attribute, on the decoy disk. A link or non-directory on the way refuses activation and is named:
  delete it from the upper on the hidden volume. A home whose mode or owner cannot be set is removed
  again, where it was left without its opaque attribute and the decoy home showed through.
- `suspicious-nails-reference` (NixOS) now also finds the hidden storage by its kernel names
  (`KERNEL=="sdb2"`, `/dev/dm-0`), its `/dev/block/<major>:<minor>` link, a path with repeated
  slashes and one behind systemd's `-` and `+` prefixes. A decoy line that names its own device as
  `/dev/dm-1` is refused while the hidden storage holds that number: name it by UUID. It still does
  not follow `let` bindings, `lib.listToAttrs`, interpolated names, `.` or `..` components, or units
  named after the storage's devices.

### Known issues

- A hidden session still writes to the decoy disk, as the block-write oracle of the VM tests
  measures it on NixOS and Arch (none of these is fixed yet; the Debian 13, Ubuntu, Fedora 44 and
  Fedora 45 scenarios measured no write after the switch, and none of the distribution scenarios
  powers off from a session): (1) on NixOS, a power-off from inside the session writes the decoy
  root's ext4 superblock and a journal block, which dates the session's end: the way back powering
  off after `deactivate` and after a plain `emergency`, the sleep guard's `teardown`, the
  switch-timeout guard, the window's emergency power-off and the backend watcher without a plan, and
  in most runs a plain `emergency` with a disk over the hidden root (8 of the last 10) and
  `emergency --poweroff` (5 of 10); (2) the first sector of the ESP, in `session-decoy-mount-table`
  (NixOS) and in Arch's smoke and records scenarios, most likely vfat's clean mark (the cause is not
  confirmed); (3) on Arch's btrfs root, blocks the oracle cannot attribute, in the smoke scenario. A
  disk the session mounts and writes itself takes those writes too. Besides, the switch itself
  writes what the decoy's own stop jobs write at a plain soft-reboot (`random-seed`, `wtmp`),
  stamped with the activation's time; dhcpcd's lease and `/etc/resolv.conf` where it binds a lease
  then; an activation with `--nixos-flake` writes the decoy's `/nix/var/nix` (`db.sqlite-shm`,
  `temproots`); and on Debian 13 and Ubuntu a switch during an apt run writes apt's stamps in
  `/var/lib/apt/periodic`, which a plain soft-reboot of that decoy does not.
- The history check (`incremental-history-flush`) does not see a security module (SELinux, AppArmor)
  that keeps zsh from opening a startup file you own and may read, nor a program named like the
  command you type that zsh finds first in `PATH` (a `sudo` script in `~/bin`). It follows zsh 5.9
  to 5.9.2 and bash 5.3 as far as its tests went, so a form it reads otherwise than those shells can
  still pass: among them some bash setups with which bash 5.3.9 runs a `history -a` from
  `PROMPT_COMMAND`, hidden behind a quote in text bash reads as a comment near a subshell's or a
  `((`'s parentheses, or behind a `case` in a `$(...)` inside quotes, a `${...}` or arithmetic. It
  warns where zsh writes nothing: at an outside program a hook runs (`precmd() { git status }`) and
  at the `/etc/zshrc` NixOS generates (type the decoy commands in a zsh started as `zsh -f`), at an
  alias used in an `eval` on the line that defines it, at any `emulate sh` beside `setopt
  bareglobqual noshglob`, and at a `PROMPT_COMMAND` assignment in a comment inside a bash `$((...)`.
  See docs/operator-guide.md.
- A switch into or out of a hidden session can stop halfway: the programs have closed, but the
  screen stays dark or still and no login screen comes. PID 1 can go to sleep with work still
  queued, a fault in systemd ([systemd issue
  #44107](https://github.com/systemd/systemd/issues/44107)). In NAILS's NixOS VM tests 7 of about
  13,000 switches stopped this way on the way in, one on the way back in a run set up to provoke it,
  and one on the way back in an ordinary run. Pressing Alt+Up with the left Alt key on the
  computer's keyboard woke PID 1 in the tests; if that does nothing, power off. Left alone, the
  machine powers itself off about 30 minutes after the switch began (see Security, also for the
  settings under which nothing would happen then, which activation and `deactivate` refuse). systemd
  fixed the issue in 259.10, 260.6, 261.4 and 262.1. On 3 November 2026 no supported decoy had the
  fix: Debian 13 had systemd 257.13, Ubuntu 24.04 255.4, Ubuntu 26.04 259.9, NixOS 26.05 260.5 and
  NixOS unstable 262. See docs/operator-guide.md.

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

[Unreleased]: https://github.com/WitteShadovv/nails/compare/v0.3.0-rc.3...HEAD
[0.3.0-rc.3]: https://github.com/WitteShadovv/nails/compare/v0.3.0-rc.2...v0.3.0-rc.3
[0.3.0-rc.2]: https://github.com/WitteShadovv/nails/compare/v0.2.0...v0.3.0-rc.2
[0.2.0]: https://github.com/WitteShadovv/nails/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/WitteShadovv/nails/releases/tag/v0.1.0
