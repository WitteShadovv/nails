# Configuration reference

nails reads one strict TOML file, `nails.toml`. This page lists every key it
accepts. What the hidden session covers is not configured: it is always the
whole decoy root, plus a fixed policy for every other decoy filesystem (see
[What the session covers](#what-the-session-covers)).

## Platform support

nails runs on NixOS (full, with a declarative hidden configuration) and, with
the same whole-root session, on the Debian family (Debian 13, Ubuntu 24.04 and
26.04; a later Debian or Ubuntu release runs with a warning that nails has not
been tested on it, and `ID_LIKE=debian` derivatives are accepted provisionally
without a release gate, unless their `ID_LIKE` also names Fedora, RHEL, CentOS
or Arch) and on the Cloud edition of Fedora 44 and 45, provisionally (a later
Fedora release and any other edition run with a warning, Nobara and
Ultramarine from release 44 on as untested derivatives). Every host needs
systemd 254 or newer for `systemctl soft-reboot`, so Debian 12 and Ubuntu
22.04 are refused. Non-merged-`/usr` layouts, other distributions,
ostree/image-based hosts and non-systemd hosts are refused with a documented
message. On the Debian family and Fedora there is no declarative layer: the
`nixos_*` keys below are inert and the hidden configuration is whatever the
upper's `/etc` holds. See the
[platform support matrix](using-nails.md#requirements) for the full table.

## Where the file lives

- By default nails reads `config/nails.toml` next to its own binary, after
  resolving symlinks. A binary at `/mnt/data/nails`, or a symlink to
  it, reads `/mnt/data/config/nails.toml`, so the configuration
  always travels with the binary on the hidden volume.
- `--config PATH` reads any TOML file instead. A file named by `--config` must
  exist; a missing file at the default location means "use the defaults", and
  `activate` says so before it asks for confirmation, since every opt-in
  protection then keeps its default.
- `nails init <root>` writes a commented starter file with every assignment
  commented out. `nails config set` changes it in place
  ([Changing settings](#changing-settings)).
- Activation copies the effective configuration, with the binary, into RAM
  under `/run/overlay-runtime`. The runtime units of the hidden session (the
  backend watcher and the sleep guard) read that copy.

## Strict parsing

Every key is optional: an empty file is a valid configuration that uses the
defaults below. Unknown keys at any level, values of the wrong type and TOML
syntax errors are rejected with a one-line message that names the file, the
line and column, and for a misspelt key the closest valid key. A typo never
falls back to a default without a word. The keys of the earlier per-directory
overlay mode, listed under "Removed" in the [changelog](../CHANGELOG.md), are
rejected the same way.

On an invalid file, `activate`, `check`, `status`, `verify`, `rehearse`,
`discard` and `nails config` exit with status 3. `deactivate` and `recover`
never refuse: they log one warning and carry on with defaults derived from the
binary location (`recover` uses the RAM copy under `/run/overlay-runtime` when
it can). `emergency` acts before it reads any configuration. It reads one
only afterwards, to record the session as inactive, from the file, the RAM
copy or the defaults, and never refuses on it.

`nails init` writes the file readable by root only. A command run without root
that cannot read it exits with status 3 too, and names the full line to run
instead (`sudo /mnt/data/nails status`), in its text and on a line of its own
in the `message` of its JSON error.

| Command | Purpose |
|---|---|
| `nails config path` | Print the resolved file and whether it exists |
| `nails config show` | Print every effective value and its source: `default`, `file`, `cli` or `derived` (with `--json`, also of each key of a table, as `persona.mode`) |
| `nails config show --example` | Print a commented example that lists every key |
| `nails config validate [PATH]` | Check a file strictly without using it |
| `nails config set KEY VALUE...` | Set one key, keeping the file's comments and every other key |
| `nails config unset KEY...` | Remove keys, so their defaults apply |

Every `config` subcommand also accepts `--json`.

### Changing settings

`nails config set` and `nails config unset` change the file in place, so no
editor touches it. Run them inside a hidden session, as root
(`sudo /mnt/data/nails config set persona.mode fresh-home`); on the decoy the
command line would land in the decoy's journal.

- A key is written as the [Keys](#keys) table names it: `persona.mode` is the
  `mode` key of `[persona]`. `set` takes one value: `true` or `false`, a whole
  number, a path or a string as it is, without TOML quotes. A list
  (`persona.mask_inherited`) takes one value per entry. A key or a value the
  key does not take is refused before the file is read (exit 2).
- Only the named keys change. The file's comments, its order and every other
  key stay as they were; a value already set as asked is not rewritten, and
  then nothing is written at all. A new key goes after the keys of its table,
  or into a new table at the end, below the comments that end the file, such
  as the template `init` writes. A removed key's comments stay in the file.
- The changed file is checked as `config validate` checks one before it is
  written: a file that would not be valid after the change is not written
  (exit 3), and a change that makes a file valid again is. A file that is not
  TOML at all is refused whatever the change.
- The file is replaced at once: the new text goes to a new file in the same
  directory, with the old file's owner and mode (a new file is root's alone),
  is flushed, and is renamed over the old one. Two changes at the same time
  do not lose one another: each waits for the other, up to ten seconds.
  Ctrl+C or a SIGTERM stops a change until the rename (exit 130), and the new
  file is removed again; after the rename the change is reported as made.
- A setting is written only on the volume the running `nails` lies on: the
  directory it runs from must pass the
  [attach gate](threat-model.md#the-attach-gate) and hold the NAILS layout,
  and the file, the configuration beside the binary or a `--config` file, must
  lie beneath that directory with no link and no other filesystem on the way,
  which the kernel checks as it opens the path. A `--config` file anywhere
  else, the decoy's included, a link at the file or on the way to it, a file
  with a second name (a hard link), and a filesystem mounted inside the volume
  are refused (exit 4), and nothing is read or written. A `nails` kept in a
  folder of its volume (as when the volume also holds the
  [kexec preview](kexec-preview.md#sharing-a-volume-with-the-engine)) is
  refused as a folder, unless the configuration beside it, read through the
  volume's mount, names that volume's mount point as `hidden_volume_root`:
  then the volume is judged and the file written, and an edit that would move
  that key elsewhere is refused (exit 2), since `config set` could no longer
  reach the file. Set the key by hand inside a hidden session the first time.
- While a hidden session runs, while an activation is entering one and
  while an interrupted entry is left behind, `hidden_volume_root` and
  `state_file_path` point only where the session recorded them when it began
  (exit 4): `deactivate`, `status` and `recover` read the session's state
  there. A change that points them back there is written, so a file changed
  by hand can be put right. Make any other such change on another machine,
  with the hidden volume mounted there. The session's backend watcher and
  sleep guard read the copy of the configuration activation made, so a
  change reaches them at the next activation. The window's Emergency control
  follows `window.emergency` from the window's next read of the settings
  ([The window's Emergency control](#the-windows-emergency-control)).

### Path rules

Every path is checked when the file is loaded, before anything is mounted.
A path that breaks a rule is rejected with one line that names the file, the
key and the rule, for example
`invalid config /mnt/data/config/nails.toml: hidden_volume_root = "/mnt/data,b": must not contain ','`.

- Every path is absolute, with no `.` or `..` segment and no newline.
- `hidden_volume_root` contains no `,` or `:`: the root overlay's upper and
  work directories are derived from it, and overlay mount options use those
  characters as separators. Spaces are fine.
- `hidden_volume_root` is not `/`.
- `state_file_path` and `log_path` lie inside `hidden_volume_root`.
- No existing directory on the way to `hidden_volume_root`, or to a path
  inside it, is a symlink: a symlink could send hidden data to the decoy disk.
  Configure the resolved path instead.

## Keys

Nested keys are written with dots: `persona.mode` is the `mode` key of the
`[persona]` table.

<!-- BEGIN config-keys -->
| Key | Type | Default | Effect |
|---|---|---|---|
| `hidden_volume_root` | path | derived from the binary location | Root of the hidden volume; the hidden root's layers (`root/upper`, `root/work`, `root/mounts`, `root/cache`), the state file and logs live under it. Unset, it is the directory holding the `nails` binary (symlinks resolved). nails writes nothing under it until a volume of its own is mounted there: not a folder, not a subvolume or bind mount of a filesystem the computer uses, and not a volume inside its storage (see [the attach gate](threat-model.md#the-attach-gate)). Leave it unset so the file keeps working when the volume is mounted somewhere else. See [Path rules](#path-rules). |
| `state_file_path` | path | `<hidden_volume_root>/state.json` | Activation state file. Must lie inside `hidden_volume_root`. |
| `log_path` | path | `<hidden_volume_root>/logs` | Directory of `nails.log`. Must lie inside `hidden_volume_root`. `--no-log-file` turns file logging off for one run. |
| `minimum_space_mb` | integer (MB) | `500` | Base free-space floor for the hidden volume. The pre-flight check fails below this value (no warn band). |
| `rebuild_space_mb` | integer (MB) | `4096` | Free-space floor for building a hidden NixOS system into the hidden root's store (NixOS). A full build writes the store delta into the upper, often several GB. The hidden system's closure is then copied onto the hidden volume (once, the whole closure at the first entry); that copy is checked against the free space separately. |
| `show_opsec_reminders` | boolean | `true` | Show reminders in `nails status` once the hidden environment has been active for 6, 12 and 24 hours. |
| `nixos_flake` | string (flake reference) | unset | Flake of the hidden NixOS system, for example `/mnt/data/nixos#my-host`; it is built into the hidden root's store before the soft-reboot. Unset, activation takes the first of: a flake in `<hidden_volume_root>/nixos`, built for this machine's hostname; the decoy's own flake in `/etc/nixos`, which it refuses, because a hidden system built from the decoy's files would lack the hidden module and the hidden hardware configuration; the legacy hidden configuration, the decoy's `/etc/nixos/configuration.nix` with the hidden hardware configuration in the upper, which imports the hidden module `<hidden_volume_root>/config/nixos/configuration.nix`. A flake includes the hidden module only if it imports it. Write and lock a hidden flake inside a hidden session, never on the decoy, and keep it self-contained: one that imports `/etc/nixos/configuration.nix` reads the decoy's files and its hardware configuration, swap included (see the [operator guide](operator-guide.md#how-it-works)). `nails check` names the choice under "NixOS profile". `activate --nixos-flake` overrides it. Naming the decoy's own flake or a directory below it here or with `--nixos-flake` (`/etc/nixos#host`, `path:/etc/nixos`, `git+file:///etc/nixos`, `git+file:///etc/nixos/.git`, `hg+file:///etc/nixos`, `path:/etc?dir=nixos`, the percent-encoded `path:/etc/%6Eixos`, a link to it or a bind mount of it) is refused the same way, and so is `<hidden_volume_root>/nixos` when it is the decoy's flake or a directory below it through a link or a bind mount. Besides a local path or URL, only a plain remote reference (`github:owner/repo`, `git+https://example.org/repo`) passes: a local URL with an authority (`git+file://../../etc/nixos`) and any other reference Nix may read as a path relative to the working directory (`a_b:x`), and a registry alias (`flake:nixos-config`, or a name alone), are refused too, whatever they name. Each reading counts as written, links and `..` resolved by the kernel (`/var/run/../etc/nixos`), and with `..` applied by the text. A git directory of its own that holds the decoy's flake (`git+file:///var/lib/cfg.git`) and `git+ssh://localhost/etc/nixos` are not recognised. |
| `persona.mask_inherited` | list of entry names, or `["*"]` | `[]` | Inherited decoy autostart entries and user units to hide from the hidden session. Each value is a name as `nails check` lists it: the `.desktop` stem for an autostart entry, or the full unit name for a user unit. `["*"]` names every maskable inherited entry. A name `nails check` does not list is masked too, as a user unit when it ends in a unit suffix and as an autostart entry otherwise; a value with a `/` is refused. Lingering and autologin are reported but not masked. See [Inherited decoy state](#inherited-decoy-state). |
| `persona.mode` | `"shared-home"` or `"fresh-home"` | `"shared-home"` | How the hidden session relates to the decoy account. `shared-home` starts it from the decoy home (the root overlay's lower), so the decoy's accounts, keys and app profiles are live. `fresh-home` gives the operator an empty home, created in the upper at the first entry. See [Persona modes](#persona-modes). |
| `backend_watch.auto_emergency` | boolean | `false` | Opt into an automatic emergency when the hidden backend fails. When `false` (the default) the watcher is alert-only, so a transient I/O stall can never end the session; when `true`, the emergency runs on its own and powers off, only after the failure outlasts `backend_watch.debounce_secs`. See [Backend watcher](#backend-watcher). |
| `backend_watch.debounce_secs` | integer (seconds) | `15` | How long a failure must persist before an opted-in automatic emergency fires. Ignored unless `backend_watch.auto_emergency` is `true`. |
| `backend_watch.enabled` | boolean | `true` | Run the backend watcher as a runtime unit of the hidden session. The watcher polls the hidden backend and alerts you when it fails. With `false` and `session_mounts.alert` and `session_mounts.read_only` both `false`, no watcher runs. See [Backend watcher](#backend-watcher). |
| `backend_watch.poll_interval_secs` | integer (seconds) | `5` | Seconds between the watcher's probes of the hidden backend. |
| `session_mounts.alert` | boolean | `true` | Alert when a disk that is not the session's own storage, one below the hidden root included, is mounted read-write during the hidden session (a USB drive udisks automounts, a manual `mount`). The session watcher raises the alert, and runs for it even with `backend_watch.enabled = false`. See [Disks mounted during the session](#disks-mounted-during-the-session). |
| `session_mounts.read_only` | boolean | `false` | Opt-in: make every disk the hidden session does not use read-only at the block layer for the session, the disks present at entry and every disk attached during it, so a mount comes up read-only and writes fail. The power-off at the session's end lifts it. See [Disks mounted during the session](#disks-mounted-during-the-session). |
| `sleep_policy.mode` | `"warn"`, `"block"` or `"teardown"` | `"warn"` | What to do about system sleep (suspend/hibernate) during a session. Suspending keeps the whole session — the overlay, the open dm-crypt mapper and the master key — resident in RAM. `warn` only surfaces a pre-flight warning when the host would suspend an active session. `block` holds sleep and idle block inhibitors for the life of the session so the host cannot suspend, and takes the lid switch from logind when a closed lid would sleep. `teardown` holds a sleep *delay* inhibitor and powers the machine off when it is about to sleep, within logind's `InhibitDelayMaxSec` window. Also set the decoy's logind lid switch to `lock`. See [Sleep policy](#sleep-policy). |
| `window.emergency` | `"poweroff"` or `"reboot"` | `"poweroff"` | How the window's Emergency control ends a hidden session, chosen in advance since its gesture asks nothing: `poweroff` powers off as `nails emergency` does, and `reboot` reboots fully through the firmware. An older file's `return` reads as `poweroff`: a hidden session never goes back to the decoy. Only the window reads it: the hot path of `nails emergency` acts before any configuration is read. Where the window cannot be sure the session ends so, as while Verify runs or where it cannot read the setting or reach NAILS, the control powers off. See [The window's Emergency control](#the-windows-emergency-control). |
<!-- END config-keys -->

The Key and Default columns are generated from the code, and
`nails-core/tests/config_reference.rs` fails when this page and the code
disagree. After adding or changing a key, regenerate them with
`NAILS_REGEN_CONFIG_DOCS=1 cargo test -p nails-core --test config_reference`
and describe any new row.

## What the session covers

There is nothing to choose here. Activation builds one overlay over the whole
decoy root, with the upper at `<hidden_volume_root>/root/upper` and the work
directory at `<hidden_volume_root>/root/work`, and soft-reboots into it. Every
directory on the root filesystem is covered, including `/usr`, `/var`, `/nix`
and `/tmp` when they are part of it; there are no exclusions.

Every other filesystem the hidden systemd would mount from the decoy's fstab
gets a fixed decision before the switch:

| Decoy fstab entry | In the hidden session |
|---|---|
| `/` | the root overlay itself |
| `/boot`, `/boot/efi`, `/efi` (the ESP and boot partitions) | bound read-only |
| a local filesystem mounted read-only in the decoy | bound read-only |
| any other local filesystem mounted in the decoy (a separate `/home`, `/var` or `/nix`) | an overlay with its upper at `<hidden_volume_root>/root/mounts/<systemd-escaped path>/upper` |
| swap | kept off: never activated |
| a local filesystem not mounted now but mounted at boot | kept unmounted, with its automount |
| a network filesystem | kept unmounted: the hidden session would write to the server |
| a VM host share (9p, virtiofs) or an overlay entry mounted in the decoy | an overlay with its upper on the hidden volume |
| an overlay entry not mounted now, its upper on a disk | kept unmounted |
| an overlay entry not mounted now with its upper in RAM, or a VM host share not mounted now | left to the hidden systemd |
| a `noauto` entry of a local filesystem not mounted now (a disk, a bind, a source NAILS ties to no device), without an automount, and without `x-systemd.wanted-by=` or `x-systemd.required-by=`, which take `noauto` back, not for `/usr`, with only options NAILS reads (see below), and that no other entry of the fstab pulls in (see the next rows) | masked, with its automount, whatever pulls it in: a unit outside the fstab that pulls in its mount (a mount unit with `Requires=` on it that a boot target wants, say, or a service with `RequiresMountsFor=` on it) would have the hidden systemd mount the disk read-write. Masked, the disk is mounted for none of them: a unit that requires the mount by name (`Requires=`) cannot start in the hidden session, and systemd 260.5 started one that requires it by a path (`RequiresMountsFor=`, a mount point below it) without the mount. Where NAILS reads that a boot target requires the mount through a unit the boot starts, an entry of the fstab that needs it (see the next rows) or a mount unit linked in a target's `.requires` directory that requires it (see below), the entry is kept off as one the boot mounts: skipped where its device is there, so that the target is reached, and masked with a warning where it is not. Its automount stays masked, as the line's own mask has it, except where it is skipped: where a second fstab entry for the mount point gives `x-systemd.automount`, where a unit a boot target links requires the automount, and where an automount unit file of its name that a target links is decided as a skip (see below). An entry that the entries of the fstab only want, such as a tmpfs below it with `nofail`, is masked as the next rows say, and NAILS does not weigh the mask of its mount against the units outside the fstab, only that of its automount: a mount unit linked in a target's `.requires` directory that requires the mount by name does not start, and its target is not reached. Nothing warns of that where the session leaves that unit to the hidden systemd. A unit of a decoy disk that the session skips gets the warning that it is skipped but requires a unit the session masks. Where NAILS does not read the pull, a unit that requires the mount by name does not start, and a target that requires that unit is not reached, with no warning. A unit file of the entry's name that systemd reads before the fstab generator's, and a unit a boot target links for the entry itself, are decided as units of their own where a target links them (see below). The `noauto` entries of the fstab a hidden NixOS generation brings, or that a hidden session wrote, are masked the same way, as NAILS cannot tell their disks from the decoy's. A plain `mount` in the session still mounts the entry, as one of the [disks mounted during the session](#disks-mounted-during-the-session) |
| a `noauto` entry with an option NAILS does not read, one it reads in another form (`noauto,x-systemd.after=…`, `noauto,X-mount.subdir=…`, `noauto,nofail=1`), or an option with a backslash or a quote | masked, with its automount: the option may have the boot mount it. `nails check` names the option. Where it is an option with a backslash, or one of systemd's own whose effect NAILS does not read (see below), it may also have a boot target require the entry, and activation and `nails check` warn that such a target is then not reached. They warn too where another entry the boot starts needs its mount (see the next row) and a boot target requires that entry, or may |
| a `noauto` entry with only options NAILS reads, masked as above or kept off for another reason (at or below the hidden root in the fstab the hidden session runs with, a network filesystem), whose mount another entry needs, one the boot starts (not `noauto` itself) and that is left to the hidden systemd (a tmpfs, an overlay with its upper in RAM, a host share) or put in place: a mount point below it (a tmpfs on a directory of it), a source, a path `x-systemd.requires-mounts-for=` or `x-systemd.wants-mounts-for=` names, or its mount or mount point named by `x-systemd.requires=` or `x-systemd.wants=` | kept unmounted as an entry the boot mounts: systemd has that entry's unit require or want the `noauto` mount, so the boot mounts it. Only the mount is kept off this way: the automount of a line masked as above stays masked, as the first `noauto` row, two rows up, has it, so that no autofs goes over the mount point, and is skipped only where that row says. Where NAILS cannot read what such an entry names (an option with a backslash, or `x-systemd.requires=` or `x-systemd.wants=` with no value), it is kept unmounted too. Every entry that needs it counts: where a boot target requires, or may require, one of them or an entry that requires one of them in turn, it is skipped if the device is there and masked with a warning if not, and it is masked where entries only want it or targets only want them. The warning says that the target will not be reached where an entry on the way names the mount (`x-systemd.requires=`), and `nails status` lists the mask. Where the entries require it only as the mount for a path (a mount point below it, a source, `x-systemd.requires-mounts-for=`), the warning says that the target may not be reached, and `nails status` does not list the mask: systemd 260.5 started a tmpfs below a masked mount, and one that names it with `x-systemd.requires-mounts-for=`, without the mount, and reached `local-fs.target`. The warning names the entries the target requires on the way, which `nofail` lets it be reached without (`x-systemd.wanted-by=` in place of an `x-systemd.required-by=`, which `nofail` does not change). An entry on the way that may pull it in only through an option NAILS cannot read counts as one a target may require, never as one it surely requires, and so does a target's own step to an entry that has a backslash anywhere in its options (see below): an entry that surely requires such an entry still requires it, and such an entry requires what it names before its first option with a backslash. Where only such steps lead to a target, the warning says that the target may require it, and that it may then not be reached where the entries on the way need the mount only for a path, and `nails status` does not list the mask among the units a target requires. Where a mount, swap or automount unit linked in a target's `.requires` directory names the mount, or the entry's own unit is linked there, the warning says that the target will not be reached whatever the entries say (see below) |
| RAM and kernel filesystems | left to the hidden systemd (nothing reaches a disk) |
| any entry whose mount point is the hidden volume root or lies below it: the hidden volume itself, a disk, a `noauto` or automount entry, a tmpfs | refused, and the activation with it |

Each option of an entry is read by its name, alone or with a value, as
systemd's fstab generator reads it: of `noauto` and `auto` the last one given
wins whatever its value, so `noauto,auto=1` and `noauto,auto=0` are mounted at
boot, `x-systemd.automount=0` sets up an automount, `nofail` with any value
(`nofail=1`, `nofail=0`) is `nofail`, `_netdev=1` makes a network filesystem,
and `x-systemd.makefs=1` has the mount pull in a makefs. A line for `/usr` is
mounted whatever `noauto`, `nofail` and `x-systemd.automount` say, and its
target (`local-fs.target` for a local disk) requires it whatever
`x-systemd.wanted-by=` and `x-systemd.required-by=` say: kept off, it is
skipped where its device is there, and masked with a warning where it is not,
which says to attach the device or remove the entry, as no option has the
target only want it. An entry counts as one the boot never mounts only where
NAILS also reads every option it
gives, each in the form it gives it, by the lists the `backend-entries` check
reads a plain line by (see
[decoy-requirements.md](decoy-requirements.md#attaching-the-drive)): any other
option may change whether the boot mounts it. systemd splits the options at
every comma, as NAILS does, quotes or not. Only a backslash, after which
systemd keeps a comma in the option, or a `\054`, which it reads as a comma,
makes it split them otherwise: it mounted `noauto,auto=x\,noauto` and
`noauto,comment=x\054auto` at boot. An option with a quote stays unread all
the same, as `libmount`, which `mount` reads the fstab with, keeps a comma
between quotes in one option.

An entry the policy keeps off anyway, swap too, is masked rather than skipped
where it gives an option of systemd's own (`x-systemd.` or `x-initrd.`) whose
effect on what its units pull in the session does not read, or an option with
a backslash: what such an option pulls in, NAILS cannot tell, and a skip would
leave it free to start. A quote alone keeps the skip, as systemd reads the
options of such an entry as NAILS does. A boot target that requires such an
entry is then not reached, and activation warns of that, naming the option.
A backslash anywhere in an entry's options means NAILS cannot read them as
systemd does, which keeps a comma after a backslash in an option and reads
`\054` as one: the `noauto`, `nofail` or `x-systemd.wanted-by=` NAILS reads
there may be none to systemd, and one NAILS does not read may hide in another
option. So such an entry the policy keeps off, other than one for `/usr`, is
masked with the warning that its target may require it, whatever of these
NAILS reads on it, never without a warning, and `nails status` does not list
the mask among the units a target requires. An entry for `/usr`, which systemd
mounts whatever its options say, gets a plain warning that its target is not
reached, and only its mount is masked, as systemd makes no automount for
`/usr`.
The session reads the units and paths `x-systemd.requires=`,
`x-systemd.wants=`, `x-systemd.requires-mounts-for=`,
`x-systemd.wants-mounts-for=`, `x-systemd.wanted-by=` and
`x-systemd.required-by=` name, the units `x-systemd.automount`,
`x-systemd.makefs`, `x-systemd.growfs`, `x-systemd.pcrfs` and
`x-systemd.validatefs` pull in, and that `x-systemd.before=`,
`x-systemd.after=`, the timeouts, `x-systemd.rw-only`,
`x-systemd.device-bound`, `x-systemd.graceful-option=` and `x-initrd.mount`
pull in nothing. systemd reads no other option for what a unit pulls in,
other than flags the session reads by their names too (`noauto`, `nofail`,
`_netdev`, `bg`, `loop`, the quota options), so an entry with `X-mount.subdir=`
or `jqfmt=`, or an NFS or CIFS share with `hard`, `vers=` or `credentials=`,
keeps its skip. An overlay entry that gives `upperdir` more than once, or with
no value, is kept unmounted.

The hidden volume is bound at its own path in the hidden session, so the hidden
systemd would mount a filesystem the decoy's fstab names at or below
`hidden_volume_root` over the hidden volume or inside it: a decoy disk
read-write among the hidden files. A `noauto` line is no exception, as any unit
that pulls it in, or a plain `mount` of its mount point, mounts it; nor is a
tmpfs, which would hide what lies below it. `nails check` fails `fstab-policy`
for such an entry of the decoy's fstab, and activation refuses it there and in
the fstab a hidden NixOS build brings. A mount or automount unit that a boot
target links outside the fstab (see below) at such a path is refused the same
way. Mount the hidden volume where the decoy mounts nothing, or move that mount
out from below it. With `hidden_volume_root = "/mnt"`, a decoy whose fstab
mounts a disk at `/mnt/backup` is refused. Activation decides the fstab of a
hidden NixOS build right after the build, before it keeps the build's closure
or activates it, so a build refused for it never writes its `/etc` into the
hidden root's upper, which a session entered without a build runs with. For
an entry of that fstab, the refusal says to change the hidden configuration, in
a session entered with `nails activate --overlay-only`.

An activation without a build, which `--overlay-only` always is and every
activation on a host other than NixOS, also decides the fstab the hidden session
runs with: on NixOS that of the hidden `/etc` the last activation of a hidden
system wrote into the upper, whose `/etc/fstab` leads into that system's store
unless a hidden session wrote a file in its place, and elsewhere one a hidden
session wrote there over the decoy's. Each of its lines that the decoy's fstab
does not hold gets the decision in the table above, with one difference: a line
at or below `hidden_volume_root`, whatever it mounts, the hidden volume's own
line included, is kept off (masked, or skipped where a boot target requires it),
so the hidden systemd does not mount it, and the activation goes on: the session
entered to remove such a line still starts. Only its units are kept off: the
line stays in the file, and a plain `mount` of its mount point in the session
still mounts it. `nails activate` warns of each such line, in its output and in
`warnings` under `--json`, with the line, the root and what to do in that
session: where the file leads into the hidden NixOS system's store, remove the
mount from the hidden NixOS configuration and rebuild, and else remove the line
from `/etc/fstab`. A line the decoy's fstab holds too is decided once, as the
decoy's. NAILS reads the file as the hidden session will, following its links
inside the session's root and never out of it. A missing file holds no line, and
one that is the decoy's own, byte for byte, nothing new. One that is not a
regular file (a FIFO would hold the activation in its read) or cannot be read
refuses the activation. So does a line that the hidden systemd may read
otherwise than NAILS in the device, mount point, type and options a decision
follows, whether it reads the file with glibc's `getmntent()`, as systemd does
up to 258, or with libmount, as it does from 259 on:

- a line longer than the 4095 bytes glibc reads of it;
- one of these fields that is not UTF-8 text, or that holds a NUL or
  whitespace other than the spaces and tabs between fields: a no-break space,
  a vertical tab, or the carriage return that ends a line of four fields or
  fewer;
- an escape there that glibc and libmount undo differently: an octal one other
  than `\040`, `\011`, `\012` and `\134`, or `\\`;
- in the options a `\134` or a backslash before a comma, as systemd does not
  split the options at a comma after a backslash, and in the type any
  backslash;
- a line that begins as one of a mount table or of `/proc/swaps` does, which
  makes libmount read a file that begins with it as that table.

NixOS escapes a space as `\040` and a tab as `\011`, which glibc, libmount and
NAILS read alike. The refusal names the line, why, and where the hidden root
keeps its own `/etc/fstab`, `<hidden_volume_root>/root/upper/etc/fstab`.
`nails check` reads the decoy's fstab only. The decoy's fstab, and the one a
hidden build brings, are not held to these rules. The hidden system's own mount
and automount units are not lines of the fstab: one that a boot target links at
or below `hidden_volume_root` (a NixOS `systemd.mounts` unit) is refused as the
decoy's are, in an activation without a build too.

A unit kept off is masked in `/run`, or skipped where a boot target requires it:
`local-fs.target` requires the mount of an entry without `nofail` (or its
automount), `remote-fs.target` that of a network filesystem, and `swap.target` a
swap line without `nofail` or `noauto` (from systemd 261, `remote-fs.target` a
`_netdev` one). A masked unit there would leave the target unreached, silently:
systemd drops the start of a target that requires a masked unit, and with it
every unit only that target pulls in, such as another mount the target only
wants. A skipped unit gets a runtime drop-in with a start condition that never
holds (`ConditionPathExists=!/`): the hidden systemd starts it, finds the
condition unmet, and reaches the target. The units it pulls in that act on its
disk, named by its fstab line, by its unit files or in their `.wants` and
`.requires` directories, are skipped with it: its fsck and its makefs or mkswap
would start before its condition is tested, and its growfs, pcrfs and validatefs
and its quota units, which systemd binds to the mount and starts after it, are
skipped for caution. Every other unit it pulls in still starts, as at the
decoy's boot: a unit its fstab line names with `x-systemd.requires=`, a
`Requires=`, `Wants=` or `BindsTo=` you gave it in a drop-in, the network a
network filesystem waits for. Where NAILS cannot tell which units it pulls in
(its unit files cannot be read, name a unit by a specifier such as `%i`, or a
directory of them cannot be listed), the unit is masked instead. So is a unit
whose skip a drop-in of the decoy's would undo, for it or for a unit it pulls
in: one named like the skip's drop-in (`zz-overlay-runtime.conf`) that systemd
reads in its place, or one whose name sorts after it and resets the start
conditions with an empty `Condition…=` assignment. So is a unit whose skip would
pull in a mount, swap or automount that the session neither keeps off nor puts
in place, and that mounts neither the root nor a RAM or kernel filesystem nor a
host share: the hidden systemd would mount it read-write from the decoy's disk
before the skip's condition is tested. PID 1 starts what a skipped unit pulls
in, active or not, and what that pulls in in turn, and NAILS follows it unit by
unit: the units each one's files name in `Requires=`, `BindsTo=`, `Wants=`,
`Upholds=`, `OnFailure=` or `OnSuccess=` or link in its `.requires`, `.wants` or
`.upholds` directory; the mounts for the paths in its `RequiresMountsFor=` and
`WantsMountsFor=`, for each parent directory of a mount or automount (a `noauto`
line's unit among them), for the source of a mount that is no network filesystem
and of every bind or loop mount, for a swap's file, for the working directory
(one that may be missing too, the user's home `~` aside), root directory or
image, the directories (`StateDirectory=` and the like) and private `/tmp` of a
service, socket, mount or swap, and for the paths a socket listens on or a path
unit watches; the device a mount or swap waits for, the `network-online.target`
a network filesystem's mount wants, a unit's slice, the sockets a service takes
(`Sockets=`, the D-Bus socket, those of its log namespace), the unit a socket,
path unit, timer or automount starts, the names a unit shares through alias
links, and what an fstab line names with `x-systemd.requires=`,
`x-systemd.wants=`, `x-systemd.requires-mounts-for=` or
`x-systemd.wants-mounts-for=`. It stops only at the targets the boot starts
anyway (`default.target` and the targets it pulls in) and at scopes. Where it
cannot follow a unit on the way (its unit files or a link of its name cannot be
read, it does not load, which a generator of the hidden session could change, it
names a unit or path by a specifier NAILS does not resolve, such as `%H`, or an
fstab line puts a specifier in one of those options), or the chain runs more
than 8 units deep or past 256 units, the skip is masked as well. A skipped unit
that requires a unit the session masks by name (`Requires=`,
`x-systemd.requires=`) does not start, so its target is not reached either, and
`nails check` and `nails activate` warn of that too, naming a chain that names
the masked unit wherever the walk finds one, also after one for a path or a
want. Where it requires the masked unit only as the mount for a path, such as
the mount of an unmounted parent directory with `nofail`, they warn that its
target may not be reached: systemd 260.5 started such a unit without the
mount. `nails status` lists such a unit as skipped either way, and does not say
that its target is not reached. A skipped mount or swap
still waits for its device, so an entry whose device is not there at activation
(NAILS also asks systemd whether the device's unit is active, at `nails check`
as at activation) is masked instead as well; attach the device, or give the
entry `nofail` (for a unit file of the decoy's own, install it with `WantedBy=`
rather than `RequiredBy=`; for a unit a generator makes and requires, such as a
`systemd.mount-extra=` of the kernel command line, give that line `nofail`, or
run `systemctl daemon-reload` if the line is gone). For either mask
`nails check` and `nails activate` warn that the hidden session will not reach
the unit's target, or that it may not where NAILS reads only that the target may
require the unit or that what the target requires needs it only as the mount for
a path (a `noauto` entry that a tmpfs below it needs, say), and `nails status`
then does not list the mask. Where a mount, swap or automount unit linked in a
target's `.requires` directory names such a unit's mount (`Requires=`,
`BindsTo=`, or a link in the `.requires` directory of a unit on the way),
itself or as the last step of a chain of requirements NAILS reads (through a
service, say), or the unit itself is linked there, systemd refuses
that unit or the target's own requirement while the mount is masked: the
warning says that the target will not be reached, `nails status` lists the
mask, and where the policy masks it already (its device is not there, say),
the warning names that unit. In two rare cases the warning says will not, and
`nails status` lists the mask, where systemd ignores the step and reaches the
target, and no disk is mounted in either: a chain with a step for a path (a
mount point below, a source, `RequiresMountsFor=` or
`x-systemd.requires-mounts-for=`) into a unit the session masks only later, as
a skip it masks after all, and a link in a `.requires` directory on the way,
the target's or that of a unit on the chain, that points to `/dev/null`. A
device that is gone by the switch has its
units masked then. An entry with `nofail` is masked: its target only wants it. In the session
`nails status` lists each unit a target requires that is kept off, skipped or
masked, with why (`required_units` in `status --json`): its device was not there
at activation or at the switch, NAILS could not tell what it is or pulls in, or
the fstab lines or unit files the hidden systemd may read for it disagree, which
`nails check` and `nails activate` warn of as well. A unit masked for lines that
disagree, where NAILS reads only that a target may require it, is warned of but
not listed. Status reads them from the session plan in `/run`, which is RAM.

The hidden systemd also starts the mount, swap and automount units a target
pulls in outside the fstab: a mount unit installed for a target (NixOS's
`systemd.mounts`, a unit linked in `/etc/systemd/system/local-fs.target.wants`),
a mount the kernel command line names (`systemd.mount-extra=`), a swap unit
linked in `swap.target.wants`, the GPT auto-generator's ESP automount. Activation reads every `.mount`,
`.swap` and `.automount` unit linked in a target's `.wants`, `.requires` or
`.upholds` directory (the initrd's targets aside), including the directories
systemd reads for every target (`target.wants`) and for the targets whose names
begin with a prefix (`local-.target.wants`), of the hidden root's unit
directories and of `/run`, except those the fstab generator made from a line
whose decision keeps them off or puts their mount point in place, with its
drop-ins (those of its name's prefixes, such as `srv-.mount.d`, and of its type,
`mount.d`, included), and gives each the decision an fstab line with its source,
type and options would get: a filesystem the decoy has mounted now is bound
read-only or overlaid, one not mounted now is kept unmounted, skipped where it
is linked in a target's `.requires` directory, and RAM and kernel filesystems
elsewhere (such as `tmp.mount`) are left to the hidden systemd, while a unit
whose mount point lies at or below the hidden root is refused, a RAM one
included (see above). The automount of a filesystem put in place is kept off. A
unit the decoy masks is left alone, and one whose unit files cannot be read, or
that names its source by a specifier, is masked; where a target requires it,
`nails check` and `nails activate` warn that the target will not be reached. A
copy of a generated unit outside the generator's directory, such as the one
`systemctl edit --full` writes to `/etc/systemd/system`, is decided as a unit
of its own, and so is a generated
unit of a line the policy leaves as it is (a drop-in can make a tmpfs line's
unit mount a disk), of a `noauto` line it masks as one nothing NAILS reads pulls
in (a link pulls in its unit, and a skip of that unit that waits for the line's
device keeps it off in place of the mask) or of a line the fstab no longer has.
A unit file of a masked `noauto` line's name in a directory systemd reads before
the fstab generator's (`/etc/systemd/system`, `/run/systemd/system`) is what
that name loads, so where a target links it, it is decided in place of the
mask. Where another fstab line or unit file of that name is left to the hidden
systemd, such as a tmpfs line for the same mount point in the fstab of a hidden
generation, NAILS cannot tell which of them the hidden systemd reads: the unit
stays masked, activation warns of it, and the mask is recorded for
`nails status` where a boot target requires that line or unit file.
`nails check` reads the decoy's own fstab and units only, so it warns of such a
case where both are there, such as a `noauto` line and a tmpfs line for one
mount point in the decoy's fstab, and not of a line in a hidden generation's
fstab.
A directory of unit links that NAILS cannot list refuses the activation. The
GPT auto-generator does not run in the hidden
session, but the ESP it mounted in the decoy (at `/efi` on Arch Linux) is bound
read-only into the hidden root, as an fstab line for `/efi` would be.

zram-generator does not run in the hidden session: the entry masks it there,
as it masks the GPT auto-generator, so the hidden session runs without
zram-generator's swap, whatever the hidden root's copy of its configuration
names. The decoy's own units turn its zram swap off as the switch stops them.
NAILS does not check that the swap went off. The session ends in a power-off,
so the decoy sets its zram swap up again at its next cold boot. Any other zram
swap unit the hidden systemd would start is
left to it as RAM-only swap while its zram device keeps its pages in RAM: the
device is there and `/sys/block/zramN/backing_dev` reads `none`, or the
kernel gives zram no backing device at all. A zram device with a backing
device, or one that is not there at activation, gets the decision of disk
swap: kept off. A zram swap that a service turns on itself, not through a
swap unit, is not decided. The `swap` check refuses a zram swap with a
backing device only while it is active.

NAILS lists the decoy's unit directories and reads its unit files with
`O_NOATIME`, which the kernel grants to root, and activation always runs as
root. A `nails check` or `nails activate --dry-run` run without root falls back
to plain reads, which update their access times on a decoy root mounted without
`noatime`, and a lookup that follows a symbolic link (a mask, or NixOS's
`/etc/systemd/system`) updates the link's access time either way, as does
reading a link to tell whether it makes a unit's alias.

No other unit outside the fstab is decided. A mount unit that only another
unit pulls in, by `Requires=` or `Wants=` (a target's own unit file among
them), from a service's `.wants` directory (a NixOS `systemd.mounts` unit
whose `wantedBy` is a service) or for a `RequiresMountsFor=` path, is mounted
by the hidden systemd as the decoy's would mount it, read-write: it is one of
the [disks mounted during the session](#disks-mounted-during-the-session). The
unit of a `noauto` fstab line the policy masks (see above) is the exception: no
unit mounts its disk, a unit that requires it by name (`Requires=`) does not
start, and systemd 260.5 started one that requires it by a path
(`RequiresMountsFor=`) without the mount. Where that unit is a mount, swap or
automount unit linked in a boot target's `.requires` directory and requires the
`noauto` mount through requirements NAILS reads (a `Requires=` or a
`RequiresMountsFor=` among them), the `noauto` line is
kept off as one the boot mounts: skipped where its device is there, so that the
unit and the target start, and masked where it is not, with a warning that names
the unit and the target. The warning says that the target will not be reached,
and `nails status` lists the mask, where the last requirement on the way names
the mount (`Requires=`); where it requires the mount only as the mount for a
path (`RequiresMountsFor=`, a mount point below it), the warning says that the
target may not be reached, and nothing is listed.
`nails check` decides the units of the decoy root; activation decides those of
the hidden root, which a hidden NixOS generation or an earlier hidden session
can add to, and lists its decisions and warnings. The filesystems of these
units are put in place after those of the fstab: one that is the parent of an
fstab entry's mount point, both mounted in the decoy, hides that entry's
filesystem in the hidden session, which shows the parent's directory there
instead. The hidden volume is bound again over such a parent, so it stays at
its own path.

An entry behind an automount (`x-systemd.automount`, often the ESP) that is
bound read-only or overlaid keeps its automount off as well: the hidden
systemd would find the mount point taken and fail the automount, and with it
`local-fs.target`, which would start the hidden session in emergency mode. The
automount is skipped where `local-fs.target` requires it and masked where the
entry has `nofail`, both read from the options as NAILS splits them, which for
an option with a backslash may not be how systemd reads them. Masks and skips are runtime files in `/run`, gone with the
session; a mask is written in `/run/systemd/system` and in
`/run/systemd/system.control`, which ranks above `/etc/systemd/system`, so it
also masks a unit installed there. systemd's GPT auto-generator, which would mount partitions the fstab
does not list, and zram-generator are masked the same way. `nails check` prints the decision for
every entry and every unit outside the fstab it reads (the `fstab-policy`
check). A decoy partition you mount by hand inside the hidden session is
outside this policy and is written directly.

A mount point the fstab names through a symlink (a `/home` that links to
`var/home`) is decided, mounted and masked at its real path, the way systemd
resolves it: `var-home.mount` and `var-home.automount`, not `home.mount`.
`nails check` resolves each entry in the decoy root. Activation also resolves
it in the hidden session's root, where a symlink a session changed can lead
elsewhere, and decides the entry at that path too, which is `home.mount` once a
session replaced the link with a directory. The hidden systemd finds the entry
kept off or in place there as well. A path that a link leads into the hidden
volume is kept unmounted rather than refused: the entry still names a decoy
filesystem, which the hidden systemd would otherwise mount inside the hidden
volume. A RAM or kernel filesystem a link leads there is left to the hidden
systemd, as one elsewhere is.

The hidden volume must be storage of its own, because everything nails writes
there would otherwise land on the decoy disk. The attach gate refuses a plain
directory, a btrfs subvolume or bind mount of a filesystem the decoy uses, a
volume stacked on the decoy's storage, an image file on a decoy filesystem, a
network or userspace block device (`nbd`, `ublk`), a filesystem that shows no
disk it stores its data on (an overlay, FUSE, a network filesystem or a ZFS
dataset) or that lies on a ZFS volume, and a root with a second filesystem
mounted over it; it runs before `init`, `activate` and `check` write or probe
anything. `--allow-decoy-storage` turns the refusal of the decoy's storage, and
of an `nbd` or `ublk` device, into a warning; a folder is always refused (see
[the attach gate](threat-model.md#the-attach-gate)), and activation refuses a
btrfs subvolume or a bind mount of a filesystem the decoy has mounted, and an
image file on one, with the flag or without it, for the
[write fence](threat-model.md#the-write-fence). The decoy root must be a disk
filesystem on a block device (the `decoy-root` check refuses a tmpfs, ZFS or
overlay root).

## Persona modes

The hidden root's lower is the decoy root, so by default the hidden session
starts as the decoy user, with the decoy home: every account, credential store
and application profile set up in the decoy home is visible and usable in the
hidden session. Changes go to the upper, so the decoy home on disk is not
modified. `persona.mode` names how the hidden session relates to that decoy
account:

- `shared-home` (default): the hidden session works with the decoy home, so
  logging in there gives it the decoy's browser profiles, SSH and GPG keys,
  password-manager state and shell history. This is a deliberate trade-off — it
  keeps a single, consistent login. `nails check` says so on a line of its own
  under "Inherited decoy state", `nails status --json` reports the mode, and the
  `inherited-autostart` pre-flight warning lists the autostart entries and user
  services of the decoy home that need review (see
  [Inherited decoy state](#inherited-decoy-state)).
- `fresh-home`: at the first entry, activation creates the operator's home in
  the upper as an opaque directory, so nothing of the decoy home shows through.
  It stays the hidden home at every later entry. The operator is the account
  that ran `sudo`, so activation must run through `sudo`. Activation makes the
  home, and each directory missing on the way to it, only through directories
  of that upper and never follows a symbolic link there. A hidden session may
  have replaced `/home`, or a directory below it on the way to the home, with
  a link (to `/var/home`, say), and the link could lead the new home onto the
  decoy disk: activation is then refused, makes nothing, and names the link.
  Delete it from the upper on the hidden volume and activate again.

Test the mode you choose on your own machine before trusting it.

A third model, `separate-user` — a fixed-UID hidden account distinct from the
decoy user — is planned for a later release. It is not an accepted value yet;
`persona.mode` accepts only `shared-home` and `fresh-home`.

## Inherited decoy state

The hidden session inherits whatever the decoy starts: enabled system services,
autostart entries, enabled systemd user services and timers, lingering, and
display-manager autologin. Sync, cloud, messaging and account clients configured
in the decoy therefore run under the decoy identity in the hidden session and
can reach remote servers and your other devices.

NAILS reads the autostart entries a desktop session starts: those in
`~/.config/autostart` and `/etc/xdg/autostart`, and on NixOS also the
`etc/xdg/autostart` of each profile NixOS adds to the search path
(`~/.nix-profile`, `~/.local/state/nix/profile`,
`/etc/profiles/per-user/<user>`, `/nix/var/nix/profiles/default` and
`/run/current-system/sw`, where the desktop's own entries live). When several
directories hold a file of the same name, the first one in that order decides,
as it does for the desktop, and a `Hidden=true` there hides the entry. Only
regular files count, once their links are followed, as for systemd's autostart
generator: a directory, FIFO, socket or device there is skipped unread, and so
is a link to nothing, so a file of the same name in a later directory decides.
User services and timers are those enabled in `~/.config/systemd/user` and
`/etc/systemd/user`. What lives in the home carries over only in `shared-home`;
the rest carries over in both modes. On NixOS with a hidden configuration, the
system-wide entries come from that configuration, which normally imports the
decoy's.

Autologin is read from each display manager's own files, in the order the
display manager reads them and with its own parser, so a later file that names
another account or empties the setting counts as it does there:

- GDM: `AutomaticLoginEnable` and `AutomaticLogin` in the `[daemon]` group of
  `/etc/gdm/custom.conf`, `/etc/gdm3/custom.conf` (Ubuntu) or
  `/etc/gdm3/daemon.conf` (Debian).
- SDDM: `User=` under `[Autologin]` in the files of
  `/usr/lib/sddm/sddm.conf.d`, then of `/etc/sddm.conf.d`, then
  `/etc/sddm.conf`.
- Plasma Login Manager: `User=` under `[Autologin]`, or under the first seat's
  `[Autologin][seat0]`, in the files of
  `/usr/lib/plasmalogin/plasmalogin.conf.d`, then of `/etc/plasmalogin.conf.d`,
  then `/etc/plasmalogin.conf`.
- LightDM: `autologin-user=` in `[Seat:*]` (`[SeatDefaults]` in older files)
  and in the `[Seat:…]` groups that match the first seat, in the `*.conf` files
  of `lightdm/lightdm.conf.d` below `/usr/share`, `/usr/local/share`,
  `/etc/xdg` and `/etc`, then in `/etc/lightdm/lightdm.conf`.

Only regular files are read: a FIFO, socket or device in one of these places
is skipped, so reading it can neither block nor go on without end.

Where the files leave the account in doubt, it is listed:

- SDDM and Plasma Login Manager sort the files of a directory by the
  collation of the locale they run in, which the files do not tell: with ICU
  `kde_settings.conf` comes before `kde-autologin.conf`, in the C locale after
  it. The files are read in each order a collation may give, and the account
  any of them ends with is listed. Names that first differ in a digit, such as
  `10-a.conf` and `20-b.conf`, sort the same everywhere.
- A line the display manager may read two ways: SDDM on Qt 5 reads a line
  only up to a NUL, on Qt 6 to its end; and GLib judges a key's language tag
  beyond ASCII by Unicode tables of its own, so GDM and LightDM may read on
  past such a line or stop there.
- A Plasma Login Manager setting translated for a language, which the
  language it runs in decides, or expanded from the environment.
- The KDE Frameworks release Plasma Login Manager 6.7 runs on, 6.26 or
  later: before 6.29 KConfig keeps the settings of drop-ins differently, so
  that a later drop-in's `User=` wins over a deletion marked immutable
  (`User[$id]`). The files are read both ways.
- GDM turned on without naming an account, which is listed as you.

In these cases the list may name an autologin that does not happen, rather
than leave out one that does. Some it can leave out: only the first seat,
`seat0`, is judged; a file that is not valid UTF-8 is skipped, although the
display managers read it; GDM's timed login (`TimedLoginEnable`, `TimedLogin`
and `TimedLoginDelay` in `[daemon]`), with which the login screen logs the
account in once the delay has passed, at every switch as well, is not read;
GDM's runtime configuration in `/run` (`/run/gdm/custom.conf` upstream), which
GDM reads before its own file, is not read; and no display manager but these
four is read.

`nails check` lists the inherited entries that need review, and the
`inherited-autostart` pre-flight check warns about them; activation shows the
same warning. They are:

- everything in the home, and every system-wide entry that is not a known
  component of the desktop or the distribution: those were added by you or by
  third-party software, such as a Dropbox or Syncthing client or your own
  scripts;
- lingering and autologin;
- every entry on a short list of known trace writers, whoever installed it:
  clients that carry data, or the fact that the machine is running, off the
  machine. They are sync and cloud storage clients (Dropbox, Nextcloud,
  ownCloud, Syncthing, MEGA, Insync, OneDrive, rclone), backup tools (Déjà Dup,
  Pika Backup, Vorta, Back In Time), messaging and meeting clients (Telegram,
  Signal, Slack, Discord, Element, Keybase, Zoom, Teams), mail, calendar and
  account clients (Thunderbird, Evolution, Geary, GNOME Online Accounts, KDE
  Accounts) and phone links (KDE Connect, GSConnect, Valent). `nails check`
  tags them remote-linked.

The components the desktop or the distribution ships itself are not reported:
the settings daemons and session services of GNOME, KDE Plasma, Xfce, MATE,
Cinnamon, LXQt and Budgie, the keyring, PipeWire, D-Bus, the GnuPG and SSH
agents, input methods, the screen reader's speech service, NixOS's own user
units and update notifiers. Masking them would break or degrade the hidden
desktop. `nails check` counts them, and `nails check --json` lists
every entry with its `origin` (`desktop` or `added`) and its `status`
(`ignored`, `masked` or `review`). Both lists match names only: they make no
claim about what an entry does or whether a client is signed in.

A place NAILS could not look up can hold an inherited entry too, so
`nails check` lists it instead of leaving it out: one whose lookup failed for
another reason than that it is not there, such as a home or a `~/.config` it
cannot search, and one it did not look up because the lookup would mount an
automount point that nothing is mounted on yet, such as a home that is
mounted on first use. A directory it can look up but not list, and a file it
cannot read, it still leaves out. Each place it lists gets a warning line,
`not read: <path> (<reason>)`, and one line says to mount the automount
points they name and run `check` again. While one is listed, `nails check`
never says that nothing is inherited, and `inherited-autostart` warns that
NAILS cannot tell what the hidden session would inherit there.
`nails check --json` lists them as `inherited.not_read`, each with its `path`,
the `reason` and the `automount_point` the lookup would have mounted, `null`
for a lookup that failed:

```json
"not_read": [
  {
    "path": "/home/carol/.config/autostart",
    "reason": "NAILS does not look up /home/carol/.config/autostart, since the lookup would mount the automount point /home/carol",
    "automount_point": "/home/carol"
  }
]
```

Where NAILS cannot read the mount table, which shows where a lookup would
mount an automount point, it looks up nothing, and the one place listed is
`/proc/self/mountinfo`. For its masks, activation reads the inherited entries
again, only where `persona.mask_inherited` is set. There an autostart entry
NAILS could not look up is masked only where `persona.mask_inherited` names it
or holds `"*"`, and activation warns once, naming what it could not look up.
Below the home, which it reads then through the root it is about to enter, a
place it cannot look up is still taken for an empty one.

`persona.mask_inherited` lists entries to hide from the hidden session, or the
single value `"*"` for every maskable entry:

```toml
[persona]
mask_inherited = ["dropbox", "syncthing.service"]
```

At each entry, activation writes a `Hidden=true` override (an autostart entry)
or a `/dev/null` mask (a user unit) for every named entry into the operator's
home in the next root, so the mask lands in the upper only. A masked entry
counts as handled: `nails check` shows it as masked and it no longer warns. A
name that matches no inherited entry `nails check` lists, such as an entry in a
directory NAILS does not read, is masked as well: as a user unit when it ends in
a unit suffix such as `.service` or `.timer`, and as an autostart entry
otherwise. `nails check` names those names, so a typo does not go unnoticed. You
can also disable an entry from inside the hidden session (`systemctl --user
mask <unit>`, or remove or override the autostart file): the change lands in the
upper, so it affects the hidden session only. Lingering is a decoy setting —
disable it on the decoy itself if it matters. A display manager set to log an
account in automatically logs it in again at every switch, as at boot (Plasma
Login Manager 6.7 and later, on systemd 256 and later, only with
`Relogin=true`); the operator guide says how to
[turn that off for the hidden session only](operator-guide.md#inherited-autostart-services-and-autologin).

Masking hides what *runs*; it does not roll back remote or account state. Shared
accounts, tokens and sync history remain shared and are never undone. Correlation
through shared network identifiers (machine-id, hostname, MAC, NetworkManager
profiles) is out of scope for the overlay; see the
[threat model](threat-model.md#what-the-hidden-environment-shares-with-the-decoy)
and the [operator guide](operator-guide.md#shared-network-identifiers) for the
optional hidden network-identity snippet.

## Backend watcher

The binary and the configuration live on the hidden volume, and in the hidden
session so does the whole root's upper. If that volume fails or is pulled
mid-session, the session starts failing in confusing ways and the binary on it
may no longer run — exactly when it is needed most. Activation guards against
this in two ways.

First, it copies the running binary and the effective configuration into RAM, in
a private directory on `/run` (`/run/overlay-runtime`), next to the session plan.
`/run` is carried into the hidden session, so if the hidden volume is gone you
can still run `sudo /run/overlay-runtime/control emergency`; emergency needs
nothing from the hidden volume.

Second, when `backend_watch.enabled` is `true` (the default), the watcher runs
from that copy as a runtime unit of the hidden session, under a neutral name. It
probes the hidden backend every `backend_watch.poll_interval_secs` seconds and
raises a desktop alert the moment a probe fails, so an unresponsive volume is
explained instead of showing up only as unrelated application errors.

The watcher's alerts go to the account logged in on the machine's own screen
(the active session of its first seat), and they run as that account, because a
desktop session bus admits no other: through `notify-send`, or `busctl` where
`notify-send` is not installed. While nobody is logged in there, no alert can be
shown.

The watcher is **alert-only by default**: a transient I/O stall must never be able
to end a live session on its own. The automatic emergency is strictly opt-in —
set `backend_watch.auto_emergency = true` — and even then it fires only after the
failure has persisted for `backend_watch.debounce_secs`, so a brief hiccup that
recovers is reported but never acted on. The automatic emergency powers the
machine off like `nails emergency`.

The watcher reads what to watch from the session plan and its settings from
their copies in `/run`. Where it cannot read the copy of the settings, it takes
the configuration file it was started with or finds beside its binary, then
the hidden volume's own `config/nails.toml` at the hidden root the plan names.
Where it cannot read the plan, it watches the hidden root the settings name.
The read-only guard of `session_mounts.read_only` needs the plan too, both
its udev rule and the watcher's sweep, so a disk that appears then stays
writable, while the disks set read-only before stay so. Without the plan the
automatic emergency the settings ask for still powers off after the same
debounce, and one alert tells you so ("Storage monitor in power-off mode").
Where it can read no settings at all, it watches
alert-only, whatever `backend_watch.auto_emergency` says, and tells you so in
one alert; where it can read neither the plan nor the settings, one alert says
that mounted volumes are not watched, and it watches nothing.

## Disks mounted during the session

The fstab policy at entry covers the decoy's fstab, the fstab the hidden
session runs with and the mount units the boot targets link (see
[What the session covers](#what-the-session-covers)). A disk
the hidden session mounts itself is not covered: a USB drive udisks
automounts, a decoy partition the policy masked and you mount by hand, a
Windows partition, a mount unit of the decoy's that only another unit pulls
in. It is a real disk, and a read-write mount of it takes the hidden session's
writes.

A disk the decoy mounts at entry is not among them: the
[write fence](threat-model.md#the-write-fence) keeps it and each of its
partitions read-only and closed for the whole session: no process can open it,
and none of its filesystems can be mounted read-write. What follows covers the
other disks.

- **Alert** (`session_mounts.alert`, on by default). The session watcher checks
  the mount table every `backend_watch.poll_interval_secs` seconds and raises a
  desktop alert ("Disk mounted with write access") once for every read-write
  mount of a block device that is not the session's own storage, one mounted
  below the hidden root (at `<hidden_volume_root>/usb`, say) included. The
  session's own mounts never alert: the root and the decoy filesystems are
  overlays, the ESP is a read-only bind, and below the hidden root the session
  owns the hidden volume, told by its device (the volume, a bind of a folder of
  it, and a disk image on it mounted straight from its loop device, but not a
  partition of such a loop device or a mapping over one, nor an image while the
  path the loop driver shows for it runs through an automount point or a FUSE
  or network filesystem, which NAILS does not ask, and on btrfs, where a file
  shows its subvolume's own device number, only while that path leads to the
  image), and every mount below
  `<hidden_volume_root>/root`, told by its path: there NAILS keeps its layers
  and the decoy filesystems it carries. A mount outside
  the hidden root alerts even when it shows the hidden volume. A mount made
  inside another mount namespace (a service with private mounts) is not in the
  watcher's table. A disk mounted over the hidden root itself, or over one of
  its parents, always raises its own alert ("Disk mounted over a folder in
  use") instead, whatever this setting, while the watcher runs.
- **Read-only** (`session_mounts.read_only`, opt-in). Every disk the session
  does not use is made read-only at the block layer for the session. The kernel
  then refuses a read-write mount: `mount` falls back to read-only with a
  warning, udisks mounts it read-only, `mount -o rw` fails, and a write through
  the device node fails. Nothing a mount itself writes (a journal replay, a
  mount count) reaches the disk either. A udev rule that only the hidden
  session's udevd loads applies this to every disk and partition the moment it
  appears, before udisks hears of it. The disks present at entry are made
  read-only by the session watcher, which checks all disks when it starts in
  the hidden boot and on every poll after, as the fallback for the rule too: a
  soft-reboot replays no device events, so the rule sees such a disk only when
  it changes. Until the watcher starts with the hidden boot's default units, a
  disk present at entry is writable. The decoy root's disk, the hidden backend
  and everything it sits on, the ESP and the decoy filesystems the session
  carries stay writable, as do virtual devices (loop, device mapper, zram); a
  disk mounted below the hidden root does not, unless it lies below
  `<hidden_volume_root>/root` (see the limits below). The flag lives in the
  running kernel, so it ends with the power-off that ends the session.
- **At the end.** The power-off that ends the session unmounts every disk
  mounted during it, as any shutdown does. A disk mounted over the hidden root
  itself makes `deactivate` refuse, so unmount it first.

**Limits.** A root user in the hidden session can always mount a disk: setting
it writable again (`blockdev --setrw`) and mounting it is a deliberate act, and
the alert still fires for the read-write mount. The block-layer flag does not
stop writes through a filesystem already mounted read-write before the flag was
set (the watcher's fallback can be a poll late); the udev rule is not, which is
why it is the first line. A disk that is part of the session (the one the hidden
volume or the decoy root lives on) stays writable as a whole device. Below
`<hidden_volume_root>/root`, where NAILS keeps its layers, every mount counts as
the session's own, told by its path: a disk mounted there by hand raises no
alert, and the watcher does not set it read-only again once it is mounted
there. Mount nothing there.

## Sleep policy

Suspending or hibernating during a session leaves the whole hidden environment —
the overlay, the open dm-crypt mapper and the master key — resident in RAM, and
on resume the session is still live. logind's defaults make this the normal
case: `HandleLidSwitch` defaults to `suspend`, and desktops add idle
auto-suspend.

The `sleep-policy` pre-flight check resolves `logind.conf` the way systemd
does (the main file from `/etc`, `/run`, `/usr/local/lib` or `/usr/lib` on
systemd 256 and later and from `/etc` alone before, then every
`logind.conf.d/*.conf` drop-in by file name, `/etc` shadowing the others)
and **warns** (never blocks) when the effective lid-switch or idle settings
would suspend an active session, and when a closed lid is set to `ignore` (on
battery, or on external power), which keeps the session running and unlocked
behind the lid. Fix the host first: set the decoy's logind lid switch to `lock`
and disable desktop auto-suspend (see
[decoy-requirements.md](decoy-requirements.md)). The hidden session starts from
the decoy's `/etc`, so it inherits the fix unless the hidden configuration
changes it.

`sleep_policy.mode` adds a runtime backstop: a sleep guard that runs from the RAM
copy as a runtime unit of the hidden session (the same mechanism as the backend
watcher) and holds logind inhibitors for the life of the session:

- `warn` (default) — pre-flight warning only; nothing runs at runtime, and a
  closed lid or an idle timeout suspends the session as logind is configured to.
- `block` — hold a `sleep:idle` **block** inhibitor, so logind refuses a
  suspend that is asked for (a sleep key, a desktop's or a user's suspend) or
  that an idle timeout would start. logind ignores that inhibitor for the lid
  switch by default (`LidSwitchIgnoreInhibited=yes`), so when the session's
  logind would sleep on a closed lid, the guard also takes a
  `handle-lid-switch` **block** inhibitor, which logind always honours: a
  closed lid then does nothing at all, neither suspend nor lock the screen. A
  lid switch set to `lock`, `ignore` or `poweroff` is left to logind and keeps
  working, unless NAILS cannot read logind's configuration the way logind does
  (a drop-in that is no regular file, or a file it cannot read): the guard then
  takes the lid switch too. A laptop kept running with the lid shut can
  overheat, so still set the lid switch to `lock`. Both inhibitors are released
  together when the session ends.
- `teardown` — hold a sleep **delay** inhibitor and, on the host's
  `PrepareForSleep` signal, power the machine off within logind's
  `InhibitDelayMaxSec` window (default 5s) instead of letting it sleep with the
  session in RAM. logind honours delay inhibitors for every sleep, so this
  covers a closed lid too.

When the guard cannot read its copy of the settings in `/run` (an I/O error,
a copy that does not parse, or one that is missing), it cannot tell whether
you chose `block` or `teardown`, so it does what both do: it holds `block`'s
inhibitors, and powers the machine off if a sleep starts anyway, such as one
forced past them with `systemctl suspend -i`.

The guard may not stop unseen. Its unit starts it again whenever it ends (a
crash, a kill, or logind's or the bus's restart that ends its wait), two
seconds later, and a watchdog kills and restarts a guard that stops
answering for 30 seconds. Each restart raises a neutral desktop alert
("Sleep protection restarted") and is counted: `nails status` in the hidden
session warns how many times the guard stopped, since a sleep in that gap
would have kept the session in RAM. A guard that cannot be restored, which
starts more than five times within a minute (logind refuses its inhibitors
or cannot be reached), fails closed and powers the machine off, in either
mode. So does a guard that cannot read or write its count of starts in `/run`
(a full `/run`, say), and one that does not hold its inhibitors within a
minute of starting (a bus or a logind that never answers).

The `session-sleep-guard` VM test closes a virtual lid in a hidden session in
each mode, and kills the guard to see it come back. The inhibitors appear in `systemd-inhibit --list` under neutral,
non-product names, and nothing is written to the decoy disk.

## The window's Emergency control

The window's Emergency control ends a hidden session with one gesture (a
hold, or Enter twice) and asks nothing at that moment, so how it ends is
chosen in advance with `window.emergency`, on the window's Settings page or
with `nails config set window.emergency poweroff`:

- `poweroff` (default): power off, as a plain `nails emergency` does. RAM
  decays, the strongest answer to a seizure, though a machine that goes dark
  is seen.
- `reboot`: a full reboot through the firmware. The decoy boots afresh, but a warm reboot does not clear RAM (see
  [Cold-boot and running-memory attacks](operator-guide.md#cold-boot-and-running-memory-attacks)).

A hidden session never goes back to the decoy, so there is no return to
choose. A file that still says `return`, the default of older releases, loads
as `poweroff` and is written back so.

The window reads the setting with `config show` once the first status of a
hidden session came in, and again with every read of its Settings page, so a
change saved there holds from the read that follows the save. A change made
elsewhere, such as with `nails config set` in a terminal, reaches a window
that is open the next time it reads the settings: when it opens again, or
when its Settings page opens. The hidden session's page names what the
control does ("What Emergency does"), and the control's description, which a
screen reader reads, says it on every page.

The control powers off instead of restarting where the window cannot be sure
the restart happens, and the page then names that and why:

- once the window cannot reach NAILS;
- while Verify or Rehearsal waits for NAILS (a step, or the read of where
  the rehearsal stands): NAILS reads the emergency only after that, and the
  window does not wait that long (below);
- until the window has read the setting, and where the settings cannot be
  read or hold a value the window does not know;
- while a deactivation powers the computer off: the emergency never turns
  that into a weaker ending.

The window's own way out is a power-off too: where there is no helper, the
request cannot be written within 3 seconds, or the window still runs 3
seconds after it, it asks logind for the power-off itself (`systemctl
poweroff`). The engine's emergency ends the window with the session's other
programs, so the window still runs then only where NAILS did not act on the
request in time: it was busy with another request, or the steps of a restart
had not ended the session yet. Holding the power button always powers off.

`nails emergency` does not read this setting: its hot path acts before any
configuration is read, so neither a failed hidden volume nor a file it
cannot read can hold it up. Its flags choose how each run ends, and a panic
unit or a key binding fixes them in advance
([Panic switch](operator-guide.md#panic-switch)).

## Closing the backend

There is nothing to configure. Every session ends in a power-off. Its shutdown
unmounts every filesystem and removes the device-mapper devices, the hidden
backend's among them, and the power-off ends the kernel that held the master
key. RAM keeps data for a while after that: leave the machine off for a few
minutes before you hand it over.

## The kexec preview's settings

The [kexec preview](kexec-preview.md) (`nails-kexec`, design A, unreleased) does
not read `nails.toml`. It reads one file on the volume, `etc/nails/kexec.conf`
below the volume's top (for example `/mnt/data/etc/nails/kexec.conf`). With no
such file, every setting keeps its default.

The file holds one setting per line. Blank lines and lines that start with `#`
are skipped. Any other line stops `nails-kexec` with `settings-line`, so an
older version never skips a setting it does not know. A file that cannot be
read stops it with `settings-unreadable`.

| Line | Effect |
|---|---|
| `accept-drive-log <serial>` | The NVMe drive with that serial number may keep its persistent event log. Without it, such a drive stops the entry (`drive-log`). One line per drive. |
| `accept-visible-header` | Enter a volume whose partition or disk starts with a LUKS or BitLocker header, which shows anyone who reads the disk that an encrypted volume is there. Without it, such a volume stops the entry (`visible-header`). |
| `identity own` | The volume's system keeps a host name, machine-id and addresses of its own. A router's log then shows a second computer on the decoy's network card, with the time of every session. On a NixOS system, run `init` again after you add or remove the line, and give it a machine-id of its own in a session (`systemd-id128 new > /etc/machine-id`). Without the line, every `activate` hands over the decoy's: read [The network identity](kexec-preview.md#the-network-identity). |
| `network tor` | The volume's system sends every connection through a local Tor, behind its packet filter. `nails-kexec init` builds the system with it, so run `init` again after you add it; `activate` stops a system built without it (`network-mode`). Only a NixOS system that `init` builds has the mode: with a copied system (`init --clone`), `activate` stops on the line. Read [The Tor mode](kexec-preview.md#the-tor-mode) first: the mode has its own risks. |

A NixOS configuration that `init` installs has one more option of the preview's
own, `desktop.colour`: the colour of the [session marker](gui.md#the-session-marker)
(`teal`, the default, `green`, `blue`, `purple`, `red` or `slate`). Set it only
in a configuration kept on the volume.
