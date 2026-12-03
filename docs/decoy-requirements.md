# Decoy requirements: making the base system amnesic

NAILS hides a session behind a decoy system by running it inside one overlay of
the whole decoy root, entered and left with `systemctl soft-reboot`, so the
hidden session's writes land on the hidden volume instead of the decoy disk.
That guarantee only holds if the decoy itself keeps **no durable record** of the
hidden session. The decoy runs before the soft-reboot into the hidden session
and again after the way back: a decoy that writes logs, audit records, crash
dumps or swap to its own disk records the activation command, its own shutdown
and start under one boot ID, and anything it imports from the kernel ring
buffer.

The decoy also has to be one the session can enter and leave:

- **systemd 254 or newer** with `soft-reboot.target` and
  `systemd-soft-reboot.service` installed (`systemd-version`,
  `soft-reboot-units`). Debian 13, Ubuntu 24.04, Ubuntu 26.04, Fedora 44 and
  45 and current NixOS qualify; Debian 12 and Ubuntu 22.04 are refused. On an
  older systemd `nails check` names how to upgrade the host the way its
  distribution documents it: Debian by its release notes, Ubuntu with
  `do-release-upgrade`, Fedora with `dnf system-upgrade`, Arch, EndeavourOS,
  CachyOS and Manjaro with a full `pacman -Syu`, and NixOS by moving the
  decoy's nixpkgs to a current release. Nobara, Ultramarine and a Debian
  derivative NAILS runs on are pointed at a release built on a tested one,
  upgraded as each documents.
  Any other host is shown the platforms NAILS supports.
  A later Debian, Ubuntu or Fedora release runs with a warning that NAILS has
  not been tested on it (`platform`). A NixOS decoy on a nixpkgs that does not
  install the two units needs the module `nails check` prints (and so does a
  hidden NixOS configuration, or the session could not leave).
- **Linux 6.1 or newer** (`kernel-version`). NAILS starts the programs it runs
  as root with every mount `noatime`, and makes the decoy's local disk mounts
  `noatime` while the service manager reads them, through `mount_setattr`
  (Linux 5.12).
  The default kernel of each
  release above is new enough; a NixOS decoy that boots an older long-term
  kernel is refused, and so is a kernel whose release `check` cannot read or
  tell the version of. The check names the running release and the floor.
- **A decoy root on a block device** (`decoy-root`): ext4, xfs, btrfs (including
  a subvolume) or f2fs. The way back mounts it again by device, so a tmpfs root
  (impermanence), an overlay root (overlayroot, bilibop-lockfs) and ZFS are
  refused.
- **The tools NAILS runs** (`host-tools`): `systemctl` and `loginctl`
  (systemd), `dmsetup` when the hidden volume is on device-mapper (dm-crypt,
  LUKS or a VeraCrypt mapping) or its backend cannot be read, and on NixOS
  `nix`. The way back closes the hidden volume's mapping with `dmsetup`.
  Without it, it would leave the mapping behind, so activation is refused while
  one is missing; `nails check` names it and the package that provides it. The
  network state the way back puts back (the links, MAC addresses,
  policy-routing rules and nftables tables a session added) it asks of the
  kernel itself, so it needs no `ip`, `nft` or `iw` on the decoy.
- **SELinux labels on the hidden volume**, where the host may run SELinux:
  where the mount table (`/proc/self/mounts`) lists a selinuxfs, where it
  cannot be read while `/sys/fs/selinux` exists or `/etc/selinux/config` sets
  `SELINUX=` or `SELINUXTYPE=`, and where NAILS cannot detect the host. A policy sees a directory without a
  label as `unlabeled_t`, which confined services may not even look up. So at
  every activation NAILS copies onto these directories on the hidden volume
  the SELinux label of the decoy directory each stands for: the root of each
  upper, which becomes the hidden `/` or the root of a decoy filesystem the
  session overlays (a separate `/home`, say), and each directory the upper
  holds below it on the way to your home, the whole way in the `fresh-home`
  persona, which makes your home there. It reads the decoy's labels without
  changing anything on the decoy, not even an access time, and writes each one
  before the overlay over that upper is mounted. It copies no label onto any
  other directory it makes on the hidden volume (see the
  [threat model](threat-model.md#what-the-hidden-environment-shares-with-the-decoy)).
  A label it cannot copy refuses the activation, which is undone. So on such a
  host:
  - the hidden volume's filesystem must store `security.selinux` attributes,
    as ext4, xfs and btrfs do, and the policy must let NAILS write them there.
    A `context=` mount option lets NAILS write none, since it gives every file
    of the mount one label, so mount the hidden volume without that option;
  - the decoy's `/` and the root of each decoy filesystem the session
    overlays must carry labels;
  - whatever the upper holds on the way to your home must be a directory,
    not a link or a file, and its counterpart on the decoy must exist and
    carry a label. In the `fresh-home` persona your account therefore needs a
    home on the decoy. In the `shared-home` persona the same holds for a home
    of yours that the upper holds and the decoy lacks, such as one a refused
    `fresh-home` activation leaves behind or a hidden session makes: every
    activation you run is refused until the decoy has that home or it is
    removed from the upper (the refusal names its path there).

  Elsewhere a label is copied only where the decoy has one, so a decoy
  without labels gets the hidden root it got before. That includes a host
  whose mount table lists no selinuxfs while it keeps an empty
  `/sys/fs/selinux`, or an `/etc/selinux/config` that sets `SELINUX=` or
  `SELINUXTYPE=` as SELinux packages installed once leave it: no selinuxfs
  shows a policy there. Of these hosts, the `lsm-status` check lets only one
  whose kernel does not run SELinux go on, such as one that keeps the
  configuration of packages installed once, and there the activation says in
  one line that SELinux is configured but selinuxfs is not mounted. A kernel
  makes `/sys/fs/selinux` only where it started SELinux at boot, so where an
  empty one is left SELinux runs in the kernel, and `lsm-status` refuses the
  host (see [Fail closed](#fail-closed-activation-is-refused)). Such a
  kernel lists SELinux among its security modules, so the RAM copies of
  NAILS's own program take their label there too (next item).
  `nails check` tests part of this with the same rule
  (`upper-fs-capability`): it copies the label of the decoy's `/` onto the
  upper of its trial overlay on the hidden volume and, where the labels are
  required, reads it back, so a hidden filesystem that cannot store the
  label, a policy that denies the relabel and a decoy `/` without a label
  fail the check as they refuse the activation. The roots of the other decoy
  filesystems the session overlays and the way to your home are not tested
  before activation.
- **The SELinux label of NAILS's own program in RAM**, where the kernel may
  run SELinux: where the labels above must be copied, where the kernel lists
  SELinux among its security modules (`/sys/kernel/security/lsm`) though no
  selinuxfs is mounted, and where the host facts report SELinux while that
  list cannot be read. PID 1 starts NAILS's own steps from a copy of its
  binary in `/run`: the last step before each switch
  (`systemd-soft-reboot.service`), the hidden session's watcher and sleep
  guard, and after the way back the one-shot unit and the wtmpdb writer's
  drop-in that make the decoy's login and boot records read as a power cycle.
  Under SELinux a program PID 1 starts runs in the domain the loaded policy
  gives the label of its file, and a file NAILS writes in `/run` carries the
  label of the files there, which a targeted policy gives no domain of its
  own: those steps would run in PID 1's domain, `init_t`, which such a policy
  confines, and the way back's last step could not take the kernel log's
  cursor, so the decoy's journal would take in the hidden session's kernel
  log. So NAILS gives every such copy the label of the system's programs,
  `system_u:object_r:bin_t:s0`, right after it writes it, reads it back, and
  gives the session's copy that label again right before each switch. A
  targeted policy starts a program of that label from PID 1 in
  `unconfined_service_t`. The unit files and drop-ins name the copy as they do
  on any other host, and NAILS installs nothing into the decoy's policy. The
  udev rule of `[session_mounts] read_only` runs the copy too, but udevd
  starts it, and a targeted policy gives udevd's start of a program of this
  label no domain of its own: it runs in udevd's domain, `udev_t`, which such
  a policy confines. So on such a host:
  - the loaded policy must let PID 1 start a program labelled `bin_t`, give
    that start the domain `unconfined_service_t` and let PID 1 change into it,
    also from a `nosuid` mount, as `/run` is, and under `NoNewPrivileges=`
    (the policy capability `nnp_nosuid_transition` on, `nnp_transition` and
    `nosuid_transition` allowed), and NAILS must be able to ask it: selinuxfs
    mounted, and `nails` run as root from an unconfined domain. Otherwise
    `lsm-status` fails `check` and the activation, and the activation is also
    refused before it writes anything to `/run`;
  - where `[session_mounts] read_only` is on, the loaded policy must grant
    udevd's domain every operation the disk guard makes, or `lsm-status`
    fails `check` and the activation (see
    [Fail closed](#fail-closed-activation-is-refused)). The check does not
    ask the policy's rules for single `ioctl` numbers, which selinuxfs does
    not answer, nor the labels a relabel of `/run` gives the guard's files,
    so it does not fail for a denial that comes only from those;
  - `systemd-soft-reboot.service` must not set `SELinuxContext=`, or PID 1
    starts the step in that context: the activation is refused, and so is
    `deactivate`, whose refusal names `deactivate --poweroff` and
    `emergency --poweroff`. A plain emergency does not ask; its step checks
    its own domain (last item);
  - a copy that does not read its label back refuses the activation, which is
    undone. On the way back `deactivate` refuses a return where the copy does
    not read its label back or the policy would not start the step as above,
    and names `deactivate --poweroff`; the emergency powers off instead of
    returning in the same cases; and the copy for the decoy's first start is
    left out with the units that would start it, so the decoy's records read
    as they would without that fix, and `/run` is `noexec` again at once where
    the activation had cleared it;
  - a switch can take the label off again. Where PID 1 loads the policy anew
    at a switch, as on a host that runs SELinux permissive or whose policy
    lets PID 1 map its policy file (the boolean `domain_can_mmap_files` on),
    it gives every file in `/run` the label of the files there before it
    starts the units of the root it switched to, and a `restorecon` over
    `/run` does the same at any time. So the watcher, the sleep guard, the
    one-shot unit and the wtmpdb writer's drop-in check the domain they run
    in when they start: one that runs outside `unconfined_service_t` gives
    its copy the label again and starts itself again from it, once, which
    from `init_t` gives it the domain a start by PID 1 gets. One that then
    still runs outside it does not do its work there: the watcher and the
    sleep guard power the machine off, the one-shot only removes NAILS's
    pieces from `/run`, and makes it `noexec` again where the activation had
    cleared it, leaving the records as they would be without that fix, and
    the drop-in starts the wtmpdb writer as the decoy runs it;
  - the last step of each switch checks its domain as well, once the switch
    is armed: a relabel after the arm, or an `SELinuxContext=` of
    `systemd-soft-reboot.service` that the emergency does not ask about,
    would start it elsewhere. It starts itself again from its copy in the
    same way, and the kernel applies the context an `SELinuxContext=` asks
    for to the step's own start only. Where it still runs outside
    `unconfined_service_t` it does nothing of the switch and refuses it, as
    for an init that does not resolve; on the way back it first powers the
    machine off, and only where neither PID 1 nor the kernel takes the
    power-off does the hidden session go on.

  Elsewhere, as on a stock Debian, Ubuntu or NixOS host, no copy gets a label
  and no policy is asked anything: the units started from a copy only find
  that no policy is loaded. The tests check this against stand-ins of the
  kernel's SELinux and on a kernel without SELinux. Of the tests in this
  repository only Fedora's [admission
  gate](../nix/e2e-tests/README.md#the-admission-gate-of-fedora) runs these
  steps under an enforcing policy and checks their domains (only a dispatch of
  the staged distribution tests runs it). The smoke and records scenarios of
  the distribution tests and the Fedora 44 and 45 images of the
  [oracle](../ci/oracle/README.md) run hidden sessions and the way back under
  the enforcing policy too, without checking the domains. Fedora runs SELinux
  enforcing as it installs it, so there all of this applies; on the other
  families NAILS admits it applies only where a host was set up to run
  SELinux.

This document lists what an amnesic decoy must look like, what NAILS enforces at
pre-flight, and how to satisfy each requirement on the supported platforms. The
[residue catalog](#residue-catalog) at the end lists every class of trace in one
place, with the check that warns about it, the check that detects it and the VM
test that asserts it.

## What NAILS enforces

The `decoy-persistence` pre-flight check inspects the decoy before any state is
written. It performs **no writes** — it never rotates or vacuums the decoy's own
logs, because destroying the decoy's log history is itself a deniability tell.

### Fail closed (activation is refused)

<!-- residue-catalog:begin fail-closed -->
| Finding | Why it matters |
|---|---|
| [Persistent systemd journal](#fail-closed-activation-is-refused) | The decoy journal records the sudo command line (including the hidden-root binary path) before the soft-reboot, and the decoy's own shutdown and start around each transition. |
| [Classic syslog daemon](#fail-closed-activation-is-refused) | A syslog daemon (rsyslog, syslog-ng, a syslogd, metalog or socklog) writes every logged line to /var/log on the decoy disk, outside the journal. |
| [Audit daemon log](#fail-closed-activation-is-refused) | auditd records executed commands and file access in /var/log/audit, independent of journald. An enabled auditd that does not run starts again when the decoy starts after the way back, unless its unit is masked or the kernel command line keeps it from starting (audit=0). |
| [Armed kdump](#fail-closed-activation-is-refused) | If the kernel crashes during a hidden session, kdump's crash kernel mounts the decoy root by its device, outside the session's overlay, and writes a dump of kernel memory (which can hold the hidden volume's key) and the session's kernel log to /var/crash on the decoy disk. |
| [unattended-upgrades set to install at shutdown](#unattended-upgrades) | With Unattended-Upgrade::InstallOnShutdown on, unattended-upgrades' shutdown helper takes a switch through logind for a shutdown: at activation it installs the pending updates on the decoy disk and logs that run there, so the decoy keeps the record of a shutdown at the time of the switch, and its packages change. At the way back with nails deactivate the hidden session's own copy installs them into the session's overlay. |
| [tuned's log file](#tuned-firewalld-and-abrt) | tuned started with its log option, -l, which Fedora's tuned.service passes, or with -d, writes its log to /var/log/tuned on the decoy disk: it logs when it stops for the switch and when it starts again after the way back, each line with the time, so the decoy keeps both times, as a syslog daemon's log would. tuned-ppd with -l, which Fedora's tuned-ppd.service passes, logs there the power profiles it sets and the holds it releases, around a switch too. Without them both log to their standard error, which a unit or a hand start can send to a file as well, and a unit to a journal namespace that the decoy keeps on its disk. |
<!-- residue-catalog:end fail-closed -->

Override these per run with `--allow-persistent-decoy` on `activate`/`check`,
only if you understand and
accept that what the decoy logs around each soft-reboot may survive on the
decoy disk, that tuned logs its stop and start around each switch there, that
a kernel crash during the session can leave a dump of its memory there, and
that unattended-upgrades set to install at shutdown installs the pending
updates on the decoy disk at activation and logs that run there (see
[tuned, firewalld and ABRT](#tuned-firewalld-and-abrt) and
[Unattended upgrades](#unattended-upgrades)).

auditd counts while it runs, as a unit or a process, and also while its unit
is enabled although it does not run, since the service manager starts it again
when the decoy starts after the way back, and while a timer, path or socket
unit that is enabled or active starts it, which can start it then too: the
refusal names that unit. Such an auditd does not count
where the manager cannot start it: where its unit is masked in any unit
directory (`systemctl mask --runtime` masks it in `/run`, which the way back
keeps), where no unit file is left, or where a `ConditionKernelCommandLine=`
of its unit fails on the kernel's command line, which a soft-reboot keeps:
every audit package NAILS knows ships `!audit=0` and `!audit=off` there, so a
kernel booted with `audit=0` starts no auditd. Its unit refuses a plain
`systemctl stop` on Fedora and Arch (`RefuseManualStop=yes`, as upstream ships
it, which the Fedora 44 and Arch probes record), so there `systemctl stop` and
`systemctl disable --now` leave it running. Turn it off for good, without a
reboot, the same way on Debian, Ubuntu, Fedora and Arch:

```bash
sudo systemctl disable auditd.service
sudo systemctl mask auditd.service
sudo auditctl --signal stop
```

`auditctl --signal stop` asks the daemon itself to stop (audit 3.1.1 and newer,
which every supported release ships). On NixOS set `security.auditd.enable =
false` in the decoy configuration, run `sudo auditctl --signal stop` while
`auditctl` is still installed, and rebuild.

The `unattended-upgrade-run` check refuses too, and no flag lifts its refusal:
while a daily unattended-upgrade run is in progress, the switch would make
unattended-upgrades' shutdown helper stop it and write
`Unattended-upgrade in progress during shutdown` to its log on the decoy disk,
and while `apt-daily.service` runs before its download takes the lock, the
helper does the same if the download run takes the lock between NAILS's last
look and the helper's first. Try again in a few minutes, once the run has
ended (see [Unattended upgrades](#unattended-upgrades)).

The `locate-database` check refuses as well, and no flag lifts its refusal:
an updatedb that runs now, or that a timer, a path unit, an enabled service or
a cron job it reads starts, and that does not skip the hidden volume would
write the name of every file on the volume into the decoy's locate database
(see [The locate database](#the-locate-database), which also names what it
does not read).

The `hidden-volume` check refuses too, and no flag lifts that refusal either,
while the hidden volume's filesystem is mounted at another place in the
decoy's mount table as well, as a desktop that mounts drives by itself can
mount it once the volume is unlocked (see
[Attaching the drive](#attaching-the-drive), which also says what the check
leaves out).

The `lsm-status` check names the Linux Security Modules the kernel runs, from
`/sys/kernel/security/lsm`, and judges SELinux where it runs; no flag lifts its
refusals. A host where SELinux does not run passes: AppArmor, Landlock and
Yama change nothing it judges. A host whose os-release names Fedora, as its
`ID` or in its `ID_LIKE`, warns instead where SELinux does not run, since
NAILS is tested on Fedora only with SELinux enforcing the targeted policy. Where SELinux runs, the check reads the mode
from `/sys/fs/selinux/enforce`, `SELINUX=` and `SELINUXTYPE=` from
`/etc/selinux/config` the way libselinux reads them, when that file last
changed, and the SELinux context of the `nails` process from
`/proc/self/attr/current`, and it refuses:

- an `/etc/selinux/config` that names a policy other than `targeted`, as
  untested. The name is compared in its case, since it names the directory
  the policy is loaded from. The kernel does not know that name, so a file
  that names `targeted` but changed after the boot (its change time, to the
  second, is not before the boot time in `/proc/stat`) is refused too, as is
  one that is a symbolic link or whose change time or the boot time cannot
  be read: SELinux may run another policy than the one it names. A reboot
  loads the one it names;
- a context without a level, or whose level has a sensitivity other than
  `s0`, whatever the file names: every context of Fedora's targeted policy
  has a level, and `s0` is its one sensitivity. A multi-level (MLS) policy
  gives others;
- a host whose kernel runs SELinux without a policy: the `nails` process is
  labelled `kernel`, as every process is until a policy is loaded.
  `SELINUX=disabled` leaves such a host where the kernel started SELinux at
  boot, since a running kernel cannot turn SELinux off (Linux 6.4 and later):
  no policy is loaded, selinuxfs is unmounted and an empty `/sys/fs/selinux`
  is left. NAILS is untested there. The check says to start the kernel with
  `selinux=0` on its command line;
- a `nails` process in a domain other than `unconfined_t`, which a login
  whose SELinux user is `unconfined_u` runs in and `sudo` keeps, or
  `unconfined_service_t`;
- a fact among these that cannot be read;
- where the copies of NAILS's program in RAM take the label of the system's
  programs (the item on that label at the top of this document), a loaded
  policy that does not start such a copy from PID 1 in `unconfined_service_t`
  with every permission the change of domain needs, or that cannot be asked
  through selinuxfs: then nothing shows that the processes systemd starts from
  it (the transition step at each switch, the watcher and the sleep guard of
  the hidden session, and the boot-record steps after the way back) run
  unconfined. Where the copies take no label, NAILS chooses no domain for
  those processes, and the check refuses every host where SELinux runs;
- where `[session_mounts] read_only` is on, a disk guard that could not do its
  work. udevd starts it from the same copy, in udevd's own domain, `udev_t`
  under a targeted policy, which that policy confines. The check asks the
  loaded policy, through selinuxfs, whether it grants that domain every
  operation the guard makes: udevd's reading of the rule NAILS installs in
  `/run/udev/rules.d` to start it, starting from the copy without a change of
  domain, reaching `/run` and the runtime directory, reading the session plan,
  adding to or creating its record of the disks it sets read-only, opening the
  node of a disk under each label a targeted policy gives one
  (`fixed_disk_device_t`, `removable_device_t`, `device_t`) and setting it
  read-only, with the capability `sys_admin`, and reading sysfs, the links in
  `/dev` and its own mount table. It asks with the labels the policy gives
  what NAILS writes in `/run`, from the label of `/run` and the domains that
  write there. It refuses a policy that denies one of them, a start of the
  copy from udevd that enters another domain than udevd's own, a host where no
  systemd-udevd runs, and a policy it cannot ask. It does not ask the policy's
  rules for single `ioctl` numbers, which selinuxfs does not answer, nor the
  labels a relabel of `/run` would give those files. Where the guard is off,
  nothing about it is asked. The check judges the guard apart from the
  processes systemd starts: what NAILS sets on systemd's side does not reach
  what udev runs.

Where it refuses nothing, it warns when SELinux is permissive, or runs in
another mode than `/etc/selinux/config` sets. Where the kernel's list of
active modules cannot be read, a mounted selinuxfs or an SELinux context of
the `nails` process means SELinux runs. Without either, `/sys/fs/selinux` or
an `/etc/selinux/config` that sets a mode or names a policy is refused
without deciding: a kernel makes `/sys/fs/selinux` only where it started
SELinux at boot, but a mount over `/sys` can hide it too, so the check does
not rule SELinux out because it is missing.

kdump counts as armed when `/sys/kernel/kexec_crash_loaded` reads `1` (a crash
kernel is loaded), or when `kdump-tools.service` (Ubuntu, Debian) or
`kdump.service` (Fedora) is enabled or active. The soft-reboot into the hidden
session starts the decoy's enabled units, so an enabled unit that was stopped
before activation, with no crash kernel loaded, starts again there and loads
it. An active unit counts too, because the check cannot tell whether it is
still loading the crash kernel. A unit is enabled when a link to it sits in a
`.wants`, `.requires` or `.upholds` directory of any directory the service
manager loads units from (`/etc/systemd/system.control`,
`/run/systemd/system.control`, `/run/systemd/transient`, the generator
directories, `/etc/systemd/system`, `/run/systemd/system`, their `.attached`
siblings, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system` and
`/lib/systemd/system`), or when a `systemd.wants=` on the kernel command line
names it, for which systemd-debug-generator links it again each time the
service manager starts, unless a link to `/dev/null` in `/etc/systemd/system`
masks it. If the
kernel crashes during a hidden session, the crash kernel mounts the decoy root
by its device, outside the session's overlay, and writes a dump of kernel
memory, which can hold the hidden volume's encryption key and the names of the
files the session used, and the session's kernel log to `/var/crash` on the
decoy disk. Ubuntu arms kdump-tools by default from 24.10, so 26.04 among them.
Disarm it on the decoy with `sudo systemctl disable --now kdump-tools`
(Fedora: `sudo systemctl disable --now kdump`). When `kexec_crash_loaded`
cannot be looked up or read, or holds anything but `0` or `1`, NAILS cannot
tell and refuses as if kdump were armed, and so it does when it cannot tell
whether one of the units is enabled or active, because a lookup that would
show it fails or would mount an automount point that nothing is mounted on
yet, or the mount table, which shows where such a point is, cannot be read.
A kernel without that file has no crash kernel support, so nothing can
be loaded. `nails status` shows an armed kdump on the decoy, and one NAILS
cannot tell about with the reason (`decoy_kdump_armed` in `--json` is true
for both).

NAILS reads journald's `Storage=` the way journald does. The main
`journald.conf` and every `journald.conf.d/*.conf` drop-in come first. From
systemd 256 the main file is the first one in `/etc`, `/run`, `/usr/local/lib`
or `/usr/lib/systemd`, while earlier releases read `/etc/systemd/journald.conf`
alone, and NAILS looks where the running release looks; when it cannot read
the release, a main file outside `/etc` that changes the result counts as
persistent. systemd stops reading these files at the first line that is not
valid UTF-8, unless
it is a comment, so a setting below that line or in a later drop-in counts for
nothing. Keep these files in UTF-8. When no file sets `Storage=`, the
`journal.storage` credential decides, from systemd 256 on. journald accepts
only the exact bytes, so write it with `printf volatile`, not `echo volatile`,
which adds a newline. Failing both, the built-in default applies: `auto` below
systemd 259, which persists when `/var/log/journal` exists on disk, and from
259 `persistent`, or the default the distribution's own
`/usr/lib/systemd/journald.conf` documents. A systemd whose version cannot be
read counts as persistent. Where `auto` decides and NAILS cannot look up
`/var/log/journal` for another reason than that it is not there (no
permission, an I/O error, an automount point on the way that nothing is
mounted on yet), the journal counts as persistent too.

Keep every main file and drop-in a regular file. systemd lists a drop-in by
its name alone, so a directory or a link to `/dev/null` with a drop-in's name
shadows the drop-in of that name below it, and the systemd releases do not read
such an entry alike: from systemd 260 a directory or a device there leaves the
whole configuration unread, the main file included. NAILS counts such a
configuration, one with a file it cannot read or look up, and one with a
drop-in directory it may not list or that lies behind an automount point that
nothing is mounted on yet, as persistent whatever release runs, and names the
entry: journald reads these files when it starts,
and an update can bring 260 before it next does, at the latest when the decoy
starts again after the way back. To mask a vendor
drop-in, put an empty file of its name in `/etc/systemd/journald.conf.d/`. The
same goes for logind's and systemd-coredump's configuration: `sleep-policy`
then warns that the host may suspend an active session, and
`decoy-persistence` that core dumps may reach the disk.

NAILS reads the credential from the copy journald received, in
`/run/credentials/systemd-journald.service/`, which only root can read. An
unprivileged `nails check` or `nails status` cannot read it, so there the
built-in default decides, and a journal that only the credential makes
volatile can count as persistent. Run them with sudo.

### Warn (surfaced, never blocking)

- **atime policy** — a root mounted without `noatime`/`relatime` records read
  access, leaving an atime trail on the decoy.
- **Crash-dump channels** — a disk `kernel.core_pattern`, one that hands core
  dumps to a handler other than systemd-coredump (by a pipe, `|program`, or
  the kernel's coredump socket, `@socket`), systemd-coredump with
  any setting other than `Storage=none` together with `ProcessSizeMax=0`, or
  registered pstore records. Each can persist process or
  kernel memory (which may contain hidden-session data) to the decoy disk or
  firmware-backed storage. NAILS does not judge what another handler keeps:
  Ubuntu's apport, which Ubuntu's images run, logs the path and the command
  line of each crashing program to `/var/log/apport.log`. Only the kernel
  default, `core`, which writes into the crashing program's working directory
  as far as its core limit lets it, an empty pattern and a pipe to a program
  that only discards the dumps, `/bin/false` or `/bin/true` (or the same in
  `/usr/bin`), pass without a warning; stopping apport
  (`sudo systemctl disable --now apport.service`) sets the pattern back to
  `core`. `kernel.core_pattern=|/bin/false`, which Kicksecure sets, keeps no
  core and no record of the crash: it keeps core dumps off the decoy disk
  without systemd-coredump. systemd-coredump writes every core it
  processes to `/var/lib/systemd/coredump` first, so `Storage=none` alone
  still puts each one on the decoy disk for as long as it takes;
  `ProcessSizeMax=0` stops the processing, and with both set it only logs that
  a program crashed. Keep systemd-coredump running with those two settings
  rather than turning it off: without it, and without a pattern that discards
  the dumps, the kernel writes a `core` file into the crashing program's
  working directory. A unit that systemd-coredump
  starts for each crash warns too, whatever those settings say: it can read
  the crash from the journal. That is one `systemd-coredump@.service` names
  in `OnSuccess=` or `OnFailure=`, a service it names in `Wants=`,
  `Requires=`, `BindsTo=` or `Upholds=`, or one linked into its `.wants`,
  `.requires` or `.upholds` directories, as KDE's DrKonqi links its
  `drkonqi-coredump-processor@.service`. Ubuntu's apport package adds one,
  `apport-coredump-hook@.service`, which runs where systemd-coredump takes the
  crashes: it logs the path and the command line of each crashing program to
  `/var/log/apport.log`, with the time, and, for a program a package
  installed, writes a report of the crash to `/var/crash`, whether
  `apport.service` runs or not; mask it
  (`sudo systemctl mask apport-coredump-hook@.service`). An `apport.service`
  that is stopped but still enabled warns as well, while the pattern does not
  name apport: it sets the pattern to its pipe again when the decoy starts
  after the way back. So does a pattern that a `sysctl.d` file sets, which
  systemd-sysctl applies again then, where it differs from the pattern in
  force now. An armed kdump, which reaches past the session entirely, is
  refused (see above).
- **Maintenance timers** (NixOS) — `nixos-upgrade.timer`, which rebuilds the
  decoy on its own schedule (and can touch EFI NVRAM). The generated hidden
  module force-disables `system.autoUpgrade`, but with `--overlay-only`, or
  with a hidden flake that does not import that module, the decoy's own timer
  runs in the hidden session.
- **sudo's own logs** — `Defaults logfile=` in `/etc/sudoers` or
  `/etc/sudoers.d/*` writes every sudo command line to a file, and I/O logging
  (`log_input`, `log_output`, the `log_stdin`/`log_ttyout`/... flags, or the
  `LOG_INPUT:`/`LOG_OUTPUT:` command tags, stored under `iolog_dir`) records
  whole terminal sessions, keystrokes and output included. Both write to the
  decoy disk, outside the journal. A sudoers file behind an automount point
  that nothing is mounted on yet is not read, and the check names the point.
  One that is there but cannot be read, or an include directory that cannot
  be listed, warns that NAILS cannot tell, and names it.
- **sssd** — sssd in use on the decoy: one of its units or daemons running,
  its Kerberos ticket cache listening on its socket, or one of nine state
  files it writes under `/var/lib/sss`. Where NAILS cannot look up a place
  that would show it, it warns that it cannot tell whether sssd is in use,
  and names the place. NAILS is not tested on a decoy joined
  to a domain, whose domain controller records the hidden session's logins;
  see [Decoys joined to a domain](#decoys-joined-to-a-domain).
- **unattended-upgrades in a hidden session** — the hidden session's own copy
  of unattended-upgrades' shutdown helper set to install at shutdown: the
  decoy's helper is stopped while the decoy or the session's overlay enables
  it and nothing masks it as the session sees it, so the session starts it,
  or the session's overlay turns the setting on. At the way back it installs
  the pending updates into the session's overlay on the hidden volume. It
  warns too where NAILS cannot tell what the session reads, as for a link
  among apt's files; see [Unattended upgrades](#unattended-upgrades).
- **unattended-upgrades without python3-gi** — the decoy's shutdown helper
  enabled while python3-gi is missing: each time it starts it writes two
  WARNING lines to its log on the decoy disk, so every way back adds a pair
  dated at the switch (`apt install python3-gi`); see
  [Unattended upgrades](#unattended-upgrades).
- **firewalld logging to a file** — firewalld's default log target appends its
  warnings and errors to `/var/log/firewalld`, so what it logs when it stops
  or starts around a switch stays on the decoy disk with the time; see
  [tuned, firewalld and ABRT](#tuned-firewalld-and-abrt).
- **ABRT** — ABRT in use on the decoy keeps crash reports in
  `/var/spool/abrt`; see [tuned, firewalld and ABRT](#tuned-firewalld-and-abrt).

The `residue-catalog` pre-flight check adds the channels the catalog probes by
path: a populated LVM metadata archive, udisks2 state, and the session-time
stamps described below. It warns or notes them and never blocks. A probe path
it cannot look up for another reason than that it is not there, one behind an
automount point that nothing is mounted on yet among them, is one it cannot
tell about: it warns for it, also where it would only note what it finds
there.

The `decoy-nix-trace` check warns when a decoy that is not NixOS holds what a
Nix install leaves behind, and never blocks either (see
[Nix on the decoy](#nix-on-the-decoy)).

### tuned, firewalld and ABRT

These daemons write to the decoy disk as their own settings say, so
`decoy-persistence` reads how each starts: its unit file with every drop-in,
as the service manager loads them, those of the unit's aliases included (the
links `systemctl enable` makes from `Alias=`, as
`dbus-org.fedoraproject.FirewallD1.service` for firewalld), and the commands
of its `ExecStart=`, split as systemd splits them, with the variables the unit
sets itself (`Environment=`, and the files `EnvironmentFile=` names, read as
systemd reads them). It reads the program's own options as the program does.
Where a daemon logs to its standard output or standard error, the unit's
`StandardOutput=` and `StandardError=` say where that goes, as systemd reads
them: `journal`, `syslog` and `kmsg`, alone or with `+console`, send the
stream to the journal, and `tty` to the terminal `TTYPath=` names,
`/dev/console` unless it names one. A standard output left to `inherit` or
not set takes the service manager's default, which NAILS takes for the
journal, systemd's own default, wherever `StandardInput=` is not a terminal,
`socket` or a named descriptor (`fd:`); after a terminal input it goes to
that terminal. Where it is the journal, or the daemon logs to syslog, the journal
namespace its unit sets with `LogNamespace=` decides, or, for a running
daemon, the one its mount table shows: that namespace's journald instance
reads `journald@<namespace>.conf` and its drop-ins, never `journald.conf`,
and keeps the journal on the decoy disk, in
`/var/log/journal/<machine-id>.<namespace>`, unless they set another
`Storage=`, so a namespace that persists counts as a log file, however
volatile the decoy's own journal is. A program can also connect a running
daemon's stream to a namespace's socket itself, as `systemd-cat
--namespace=` does, with no mount that shows it, so a socket on that stream
counts as NAILS cannot tell while PID 1's socket table lists a socket of a
namespace that persists (see below). To keep a namespace's journal off the
disk, set `Storage=volatile` in the `[Journal]` section of
`/etc/systemd/journald@<namespace>.conf`, then run
`sudo systemctl restart systemd-journald@<namespace>.service`, or drop the
unit's `LogNamespace=`, then run `sudo systemctl daemon-reload` and restart
the unit. On NixOS set the file through
`environment.etc."systemd/journald@<namespace>.conf".text`, or drop
`LogNamespace` from the unit's `serviceConfig`, in the decoy configuration,
then run `sudo nixos-rebuild switch` and
`sudo systemctl restart systemd-journald@<namespace>.service`. What the
namespace kept before stays in `/var/log/journal/<machine-id>.<namespace>`.
Where NAILS cannot tell whether a namespace keeps its journal on the disk,
the refusal and the warning give that namespace's fix as well, and where a
unit names its namespace with a specifier, which NAILS does not expand, they
say to name it without one or drop it. NAILS does not judge the namespaces
of other units for what those units log. A unit counts when the service manager
can start it: it is enabled (a link in a `.wants`, `.requires` or `.upholds`
directory of any directory the service manager loads units from, or a
`systemd.wants=` on the kernel command line, as for kdump above) or active, or
a timer, path or socket unit that is enabled or active starts it, and it is not
masked. A timer or a path starts the first `Unit=` systemd takes, a socket its
last `Service=`, and either, without one, the service of its own name. In those
values NAILS expands the specifiers systemd takes from the trigger's own name,
`%n`, `%N`, `%p`, `%i` and `%j`, and `%%`, with the name of the trigger's unit
file, as systemd expands them for a trigger it loads by that name, so Arch's
`gpg-agent-ssh@etc-pacman.d-gnupg.socket` starts
`gpg-agent@etc-pacman.d-gnupg.service`. systemd expands a unit file's own
values with the name it first loads the trigger under, so for a trigger enabled
through a link named after one of its aliases, `%n`, `%N`, `%p` and `%j` come
from that alias, which NAILS does not follow; no stock unit is enabled that
way. systemd ignores a value with `%P`, `%I`, `%J`, `%f` or another letter it
does not expand there, and so does NAILS. A value with a specifier systemd
fills in from the host, such as `%H` or `%m`, counts as a trigger that may
start each daemon whose unit name the rest of the value fits, and what it would
start without that value, which NAILS cannot tell about. A process counts as it
runs, by its name (`comm`), or, run through its interpreter as in
`python3 /usr/sbin/tuned`, by the script Python runs, its options read from its
command line, so a daemon started by hand, or one still running with the
options its unit had before a change, is seen as well. NixOS's wrapper runs
tuned as `.tuned-wrapped`, which counts as tuned. Fedora 44 enables all three
by preset wherever their packages are installed; the Cloud image the Fedora 44
probe boots has none of them.

- **tuned** refuses activation, as a syslog daemon does, and
  `--allow-persistent-decoy` turns that into a warning for one run. tuned
  started with its log option, `-l` (`--log`), or with `-d`, writes its log to
  `/var/log/tuned/tuned.log`, or to the file the option names: it logs when it
  stops for the switch and when it starts again after the way back, each line
  with the time, so the decoy disk keeps both times. Fedora's `tuned.service`
  runs `/usr/sbin/tuned -l -P`. tuned-ppd, which serves the power profiles of
  desktops through tuned, writes its log with `-l` to
  `/var/log/tuned/tuned-ppd.log`, and Fedora's `tuned-ppd.service` passes it:
  not a line at each stop and start, but the power profiles it sets and the
  holds it adds or releases, around a switch too, each with the time.
  Without `-l` and `-d` both log every line to their standard error, which
  counts as a log file where it leads to one: where the unit's
  `StandardError=` names a file (`file:`, `append:`, `truncate:`), or, left
  to systemd's default, `inherit`, where `StandardOutput=` does, for one
  unit or, through `service.d`, for every service; or where a running
  process has a file as its standard error, as one started by hand with
  `2>file` or `nohup` has. Only root may follow another user's descriptors,
  so an unprivileged `nails check` cannot tell where a running tuned's
  standard error goes and refuses: run it with sudo. tuned also counts when
  it is neither enabled nor active but tuned-ppd is installed and not masked:
  D-Bus starts tuned-ppd whenever a program asks for power profiles, and its
  unit needs tuned's. So `systemctl disable` is not enough while tuned-ppd is
  installed. Make tuned log to the journal with a drop-in for each unit, then
  restart them:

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

  ```bash
  sudo systemctl daemon-reload
  sudo systemctl restart tuned.service tuned-ppd.service
  ```

  Or mask both (`sudo systemctl mask --now tuned.service tuned-ppd.service`),
  which takes the power profiles from the desktop. Any log file counts, one in
  a RAM filesystem included. The log stops growing, but what tuned logged
  before stays in `/var/log/tuned`. tuned also rewrites its state files in
  `/etc/tuned` each time it starts, as other daemons rewrite theirs, which
  these settings do not change. On NixOS disable `services.tuned`, or clear
  `systemd.services.tuned`'s `ExecStart=` (and `tuned-ppd`'s) in the decoy
  configuration and set it again without `-l`, with `StandardError=` set to
  `journal`.
- **firewalld** warns. With its default log target, `mixed`, it appends its
  warnings and errors to `/var/log/firewalld`, and every message it logs with
  `--debug`; the target `file` appends every message it logs there,
  `--log-file` names another file, `syslog` sends them to the journal, and
  `console` writes them to its standard output, which Fedora's and Debian's
  units send to `/dev/null`. Fedora's unit runs
  `/usr/bin/firewalld --nofork --nopid $FIREWALLD_ARGS` and reads
  `FIREWALLD_ARGS` from `/etc/sysconfig/firewalld`. Make it log to the journal
  there:

  ```bash
  # /etc/sysconfig/firewalld
  FIREWALLD_ARGS=--log-target=syslog
  ```

  then `sudo systemctl restart firewalld.service`. Debian's unit runs
  `/usr/sbin/firewalld --nofork --nopid` and reads no such variable: clear
  `ExecStart=` in a drop-in and set it again with `--log-target=syslog`, then
  restart it.
  On NixOS set `services.firewalld.extraArgs = [ "--log-target=syslog" ];`,
  from which the configuration writes `/etc/sysconfig/firewalld`, rebuild, then
  restart it. NAILS takes `mixed`, the default of firewalld's upstream build
  and of Fedora's, unless the command line says otherwise, and cannot tell, so
  it warns, where the unit names a variable it does not set itself.
- **ABRT** warns while it is in use: `abrtd.service`, which every other ABRT
  unit needs, is enabled or active and runs `abrtd`, or an `abrtd` process
  runs. ABRT keeps crash reports in its dump location, `/var/spool/abrt`
  unless `DumpLocation` in `/etc/abrt/abrt.conf` names another, made from the
  core dumps systemd-coredump keeps of the programs packages install (it drops
  those of other programs, NAILS's own among them, unless `ProcessUnpackaged`
  is on), from the kernel oops messages in the journal and, each time it
  starts, from the crash records pstore holds, a kernel crash of the hidden
  session among them. So a crash on the decoy around a switch, dated then, or
  such a crash record lands there. Turn it off with
  `sudo systemctl disable --now abrtd.service`.

What NAILS cannot read of these, a unit file or drop-in directory it cannot
read, a command or option it does not follow, a program that runs the daemon in
turn (as `logsave` or `script` does, which can copy what it logs into a file of
their own), a variable the unit does not set, a standard stream it cannot
follow (a pipe, a pseudo-terminal, or a descriptor a socket unit passes, among
them), a journal namespace whose configuration it cannot read, a drop-in name
that two aliases of a unit hold in files that give the unit's section
differently, where the name of its unit file holds no drop-in of that name
(systemd reads the drop-ins of the unit file's name first, so one of those
shadows one of an alias, but takes the aliases in an order of its own), counts
against the decoy: tuned is refused as if it logged to a file, and firewalld
and ABRT warn. A timer, path or socket unit counts for a daemon only where what
it starts is the daemon's own unit name: one whose `Unit=` or `Service=` names
the daemon by an alias, as firewalld's
`dbus-org.fedoraproject.FirewallD1.service` or an `Alias=` link of auditd or
tuned, is not counted. A log to a device that keeps nothing it is given, as
`/dev/null`, the console, a virtual console (`/dev/tty<n>`) or a serial line
(`/dev/ttyS<n>`), is no file. A pseudo-terminal (`/dev/pts/<n>`), or the
controlling terminal (`/dev/tty`), which may be one, counts as a pipe does: the
program that holds its other side may copy all it shows into a file, as
`script` does into its typescript, `screen -L` into its log or `tmux pipe-pane`
into a command. Another device NAILS does not judge counts so too. Whether a
unit is enabled or active NAILS reads from the links and markers systemd
leaves, without following them, and from the kernel command line. Of the
`SystemdOptions` EFI variable it reads only the copy the service manager made
under `/run/systemd/efivars` when it last started, so a `systemd.wants=` that
`bootctl systemd-efi-options` adds to the variable later is missed, though on
systemd 255 to 257, booted by UEFI without Secure Boot, the way back reads the
variable again and starts that unit. A unit whose link or marker NAILS cannot
look up, as an unprivileged `nails check` cannot in a directory only root may
look into, counts as one that starts, wherever its commands would make the
daemon log to a file or NAILS cannot tell whether they would. A socket on a
running daemon's standard output or standard error counts as one to the decoy's
own journal, which the journal's own check judges, where PID 1's socket table,
`/proc/1/net/unix`, lists it as a connected local stream socket bound to no
path, as the service manager connects one to the journal, and lists no socket
of a journal namespace that persists, or whose configuration NAILS cannot read.
While it lists one, the socket counts as NAILS cannot tell, and the fix is that
namespace's. A namespace's journald reads its configuration only when it
starts, so where `journald@<namespace>.conf` or a drop-in was changed to keep
the journal off the disk without the restart the fix names, NAILS counts the
namespace as one that does not persist while its journald still writes to
`/var/log/journal/<machine-id>.<namespace>`. A socket the table lists
otherwise, or not at all, as one of another network namespace or a network
socket, counts as NAILS cannot tell, and so does a table NAILS cannot read. The
table does not show what holds the other end of a socket, so one of that kind
whose other end a program other than journald holds, as the other end of a
socket pair, counts as one to the journal, though that program may copy what it
reads into a file. A unit that another unit pulls in with `Wants=` or
`Requires=` in its own file is not followed, tuned-ppd's need of tuned aside,
and a unit of another name that runs one of these programs is seen only by its
process, while it runs. Where `/proc` is mounted with `hidepid=1`, a process an
unprivileged `nails check` cannot read counts against the decoy wherever the
daemon's unit is installed; with `hidepid=2` it does not see other users'
processes at all. Activation, which runs as root, sees them all.

## Package updates

Update the system on the decoy. Hidden sessions run the decoy's programs and
see its updates until a hidden session installs, updates or removes a package
itself: from then on hidden sessions keep a record of their own of what is
installed, which a later update of the decoy does not reach (dpkg's and rpm's
whole record, pacman's entries of the packages they changed). The
`package-drift` check warns, and never refuses, when that record no longer
follows the decoy's, and activation shows the warning before it asks to log
you out. [Package changes in hidden
sessions](operator-guide.md#package-changes-in-hidden-sessions) says what
drifts for dpkg, pacman and rpm, and how to bring hidden sessions back in line.

## Suspend and the lid switch

Suspend and hibernate are not a filesystem concern, so they sit outside the
overlay model, but they are a direct hazard: suspending while a session is active
leaves the whole hidden environment — the root overlay, the open dm-crypt
mapper and the master key — resident in RAM behind the hidden session's lock
screen. The decoy is not running at all, and whoever unlocks that screen is in
the live hidden session. logind's defaults make this the normal
case: `HandleLidSwitch` defaults to `suspend`, `HandleLidSwitchExternalPower`
takes `HandleLidSwitch`'s value unless it is set, and desktops add their own
idle auto-suspend.

The `sleep-policy` pre-flight check parses `/etc/systemd/logind.conf` and its
`logind.conf.d/*.conf` drop-ins and warns (never blocks) when the effective lid
or idle settings would suspend an active session, and when a closed lid is set
to `ignore` (on battery, or on external power), which leaves the session running
and unlocked behind the lid.

Set the decoy's lid switch so a closed lid does not suspend. Use `lock` (lock the
screen, stay running): `ignore` also keeps the host awake but leaves the screen
unlocked behind a closed lid. Add a drop-in rather than editing the main file:

```ini
# /etc/systemd/logind.conf.d/10-lid.conf
[Login]
HandleLidSwitch=lock
HandleLidSwitchExternalPower=lock
HandleLidSwitchDocked=ignore
IdleAction=ignore
```

On NixOS, set it declaratively in the **decoy** configuration (a drop-in on the
decoy, not the hidden module):

```nix
services.logind.settings.Login = {
  HandleLidSwitch = "lock";
  HandleLidSwitchExternalPower = "lock";
  HandleLidSwitchDocked = "ignore";
  IdleAction = "ignore";
};
```

Also disable any desktop-level auto-suspend (GNOME/KDE power settings), which
logind does not govern.

For defence in depth, set `sleep_policy.mode` in `nails.toml`. `block` holds
sleep and idle block inhibitors for the life of the session so the host cannot suspend while
active. logind ignores sleep inhibitors for the lid switch by default
(`LidSwitchIgnoreInhibited=yes`), so when a closed lid would sleep, `block` also
takes the lid switch from logind (a `handle-lid-switch` inhibitor): the closed lid
then does nothing, and does not lock the screen either. `teardown` holds a sleep
*delay* inhibitor, which logind honours for the lid too, and powers the machine
off when the host is about to sleep, within logind's `InhibitDelayMaxSec` window
(default 5s). Both run as runtime units of the hidden session. The inhibitors are
a runtime backstop — still set the lid switch to `lock` above, since a laptop kept
running with the lid shut can overheat and `block` leaves a lid that locks to
logind.

## Satisfying the requirements per platform

### NixOS

- **Soft-reboot units**: until nixpkgs installs `soft-reboot.target` and
  `systemd-soft-reboot.service`, declare them as `nails check` shows
  (`systemd.units`); the hidden configuration needs them too.
- **A disk-backed root**: a tmpfs root (`nixos-impermanence` on `/`) is refused.
  Keep the root on disk; a wiped-on-boot `/var` or `/home` on its own tmpfs is
  fine (the hidden session mounts a fresh tmpfs there, in RAM).
- **Volatile journald**: `services.journald.storage = "volatile";`.
- **No classic syslog / audit**: do not enable `services.rsyslogd`,
  `services.syslog-ng`, `services.syslogd` or `security.auditd` / the audit
  framework on the decoy. To turn a running auditd off, set
  `security.auditd.enable = false`, run `sudo auditctl --signal stop` and
  rebuild.
- **tuned without its log file**: leave `services.tuned` disabled, or clear
  `systemd.services.tuned`'s `ExecStart=` and set it again without `-l`, with
  `StandardError=` set to `journal` (see
  [tuned, firewalld and ABRT](#tuned-firewalld-and-abrt)).
- **firewalld logging to the journal**: with `services.firewalld` enabled, set
  `services.firewalld.extraArgs = [ "--log-target=syslog" ];`.
- **noatime**: add `"noatime"` to the root filesystem's mount options.
- **The locate database skips the hidden volume** (`locate-database`): leave
  `services.locate` disabled, or for a volume mounted below `/mnt` add
  `services.locate.prunePaths = lib.mkOptionDefault [ "/mnt" ];` (see
  [The locate database](#the-locate-database)).
- **Core dumps kept off the disk**:
  `systemd.coredump.settings.Coredump = { Storage = "none"; ProcessSizeMax = 0; };`.
- **No swap / hibernation**: leave `swapDevices` empty and do not configure
  `boot.resumeDevice` or a resume kernel parameter.
- **Nothing in `/etc/nixos` names the hidden environment**. The
  `suspicious-nails-reference` check reads every `.nix` file there and refuses
  activation with the file, the line and the text it found, in comments as in
  code, when a line holds:
  - the hidden volume's mount point as a whole path (`/mnt/data`, also
    `/mnt/data/nixos`, but not `/mnt/data2`), or the units systemd names after
    it (`mnt-data.mount`, `mnt-data.automount`);
  - its device as a whole path (`/dev/mapper/data`,
    `/dev/disk/by-id/dm-name-data`, the `/dev/disk/by-id/dm-uuid-CRYPT-…-data`
    link of a mapping called `data`), or the unit systemd names after it
    (`dev-mapper-data.device`);
  - what it is stored on, unless the decoy's own volumes sit on it too: its
    device paths, its kernel names, every link udev made for it, its uuids
    and its labels. NAILS reads the layers below the mount from the kernel
    and their names from udev: the partition or disk as a whole path
    (`/dev/sdb2`), the mapping below a logical volume, the image file behind
    a loop device; the kernel's name of each of these layers and of the
    hidden volume's own device, alone as a udev rule writes it
    (`KERNEL=="sdb2"`, but not `sdb20`) or as its device node (`/dev/dm-0`),
    and its `/dev/block/<major>:<minor>` link (`/dev/block/8:18`);
    every link udev made for one of these layers or for the hidden volume's
    own device, among them each `/dev/disk/by-id`, `by-path`, `by-partlabel`,
    `by-partuuid`, `by-diskseq`, `by-uuid` and `by-label` name and the LVM
    path `/dev/<vg>/<lv>`; their uuids (the partition's, the LUKS header's
    and the filesystem's own, as in `UUID=<uuid>` or a `luks-<uuid>` name);
    and their labels written as a tag (`LABEL=`, `PARTLABEL=`) or as the
    `label` of a `fileSystems` or `swapDevices` entry, in a `"…"` or an
    indented `''…''` string;
  - its mapping name where a line opens the volume: a
    `boot.initrd.luks.devices` or `boot.initrd.clevis.devices` entry
    (`luks.devices.data`, `luks.devices."data"`, `data = { … }` inside
    `luks.devices = { … }` or a `lib.mkForce`, `lib.mkMerge`, `with` or
    `let … in` value of it, `devices.data` inside `luks = { … }`, the same in
    fully nested blocks, or `inherit data;`), also in a block commented out
    line by line whose lines are indented at least as deep as its first; the
    `name` of such an entry or of one in the old list form
    (`luks.devices = [ { name = "data"; … } ]`);
    `fileSystems.<path>.encrypted.label` (this and a `name` in a `"…"` or an
    indented `''…''` string); `systemd-cryptsetup@data.service`;
    a crypttab line, at the start of a line or of a string or after a
    newline a string writes as an escape (`\n`), that starts with the name
    (`data UUID=… none luks`, `data /var/lib/vault.img none luks`);
    or a word after `cryptsetup` (or `systemd-cryptsetup`) and one of the
    verbs that open, close or ask about a mapping: `open`, `create`, `close`,
    `remove`, `status`, `resize`, `refresh`, `luksSuspend`, `luksResume`, the
    `luks`, `plain`, `tcrypt`, `loopaes`, `bitlk` and `fvault2` forms of
    `Open` and `Close` (`luksOpen`, `plainClose`, …), and
    `systemd-cryptsetup`'s `attach` and `detach`. Every word after such a
    verb that is not part of a path counts, up to the end of the command: a
    `;`, `|`, `&` or `#`, or the end of a line that is not continued with
    `\`. A comment or prose counts the same as a script:
    `cryptsetup open /dev/sdb2 data` and
    `# use cryptsetup open for the data volume` are both refused;
  - text NAILS writes during a session, or the word `nails`.

  A unit name with a character systemd escapes counts in both spellings: with
  one backslash, as a comment or an indented `''…''` string holds it
  (`mnt-my\x2ddata.mount` for `/mnt/my-data`), and with two, as a
  double-quoted string must write it (`"mnt-my\\x2ddata.mount"`). A path
  counts however many slashes separate its parts and with `.` parts between
  them, and with `.` and `..` parts right after its leading slash, which
  name the root there: `/mnt//data`, `/mnt/./data`, `/./mnt/data`,
  `/../mnt/data` and `/dev/mapper//data` are refused as `/mnt/data` and
  `/dev/mapper/data` are, while `/srv//mnt/data`, which is `/srv/mnt/data`,
  passes. A path counts
  behind the prefixes systemd allows before one too, where they start the
  value (`EnvironmentFile=-/mnt/data/app.env`, `ExecStart=+/mnt/data/bin/app`),
  but not where such a prefix is part of another path (`/srv/-/mnt/data`).

  The check reads each line as the file writes it and again with the escapes
  of its strings and quoted attribute names read as Nix reads them (an
  `inherit "d\ata";` in a `luks.devices` block among them), in code and in
  comments alike. In a
  `"…"` string `\n`, `\r` and `\t` are a newline, a carriage return and a
  tab, and a backslash before any other character is that character; in a
  `''…''` string `'''` is `''`, `''$` is `$` and `''\` escapes the
  character after it the same way. So `"/mnt/d\ata"` and `''/mnt/d''\ata''`
  are refused as `/mnt/data` is, while `"/mnt/d\\ata"`, which Nix reads as
  `/mnt/d\ata`, passes.

  NixOS writes a `fileSystems` entry's device, mount point and options into
  `/etc/fstab` as Nix reads them, and libmount decodes fstab's octal escapes
  there, a backslash and three octal digits (`\141` is `a`). A line that
  names nothing otherwise counts with these decoded too, as the file writes
  it and as Nix reads it: `"/dev/mapper/d\\141ta"` and `''/mnt/d\141ta''`
  are refused as `/dev/mapper/data` and `/mnt/data` are, and so is
  `"/mnt/d\141ta"`, which Nix reads as `/mnt/d141ta`. `"/mnt/d\\\\141ta"`,
  which libmount reads as `/mnt/d\ata`, passes.

  The check ends a comment where Nix's lexer ends it: a block comment at
  its first `*/`, whatever quotes it holds (`/* a 5" disk */`), also one
  that starts right after a word (`true/* … */`), and a `#` comment at a
  carriage return as well as at the end of the line, so what follows the
  carriage return is code, where Nix reads a carriage return as a blank.
  `''` in a name or a URI (`a''`, also right after an operator as in
  `2 +a''`, or after a number Nix reads as an integer and a `.`, as in
  `0.e5''`, or right after a block comment as in `/* x */a''`, and
  `http://example.org/a''`) starts no string, as in Nix, while right after
  a path it does, also after the rest of one that follows an interpolation
  in it (`./a''`, `./a${x}b''`), one that starts with an interpolation
  (`/${x}b''`) and one with slashes in a row next to an interpolation
  (`./a${x}//b''`, `./a//${x}b''`), and a token starts where the rest of
  such a path ends (`./a${x}b~/${x}c''` holds a second path, and the `''`
  after it opens a string). So a `luks.devices` block after such a
  place names its mapping as it does anywhere else. What a reading by
  quotes alone finds there counts as well, as before: one that takes such a
  quote for the start of a string and reads the escapes of that string.

  A kernel name counts as the kernel gives it while the check runs. The
  numbers of `dm-<n>` and `loop<n>` are handed out as the devices appear, so
  a line that names a device of the decoy that way (`/dev/dm-1`) is refused
  while the hidden volume's storage holds that number. Name the decoy's own
  devices by their uuid or label instead.

  Ordinary configuration passes. The mapping name as an ordinary word passes
  (`description = "Back up user data"`, `cryptsetup` next to it in a package
  list, or in prose that puts none of those verbs between `cryptsetup` and
  the name, such as `# cryptsetup keeps the data safe`, or the comment
  `nixos-generate-config` writes above `system.stateVersion`), and so do a
  directory such as `/var/lib/postgresql/data`, the decoy's own mapping whose
  name merely ends like the hidden one (`user-data` beside `data`), another
  device's kernel name (`sdb20` beside `sdb2`, `/dev/dm-1` beside
  `/dev/dm-0`), the word `hidden` and options such as `services.plausible`.

  The check reads text; it does not evaluate Nix. It does not follow a
  mapping defined through a `let` binding, `lib.listToAttrs` or an
  interpolated name (`luks.devices.${"data"}`), nor a name Nix builds from
  parts (`"/mnt/da" + "ta"`, a label `"sec" + "rets"`, `lib.concatStrings`)
  or with an interpolation (a label `"${"secrets"}"`). It reads a label,
  `encrypted.label` or a mapping's `name` only as a string that opens right
  after its `=` on the same line (an indented string's text may start on
  the next line, `label = ''` above `secrets'';`): not behind a function
  such as `lib.mkForce "data"`, in parentheses (`("secrets")`), after a
  comment between the `=` and the string (`label = /* x */ "secrets"`), on
  the line after the `=`, inherited (`inherit label;`) or merged in from
  another set (`base // { fsType = "ext4"; }`). Nor does it follow an
  attribute path whose option names are written with an escape
  (`luks."dev\ices".data`, `"lu\ks".devices`, `"la\bel" = "secrets"`):
  it knows `luks`, `devices`, `label` and the other option names only
  spelled out. It reads a `luks.devices` entry only
  where its attribute path and its `=` stand on one line with no comment
  inside or after the path, not where a part of the path or the `=` begins
  the next line (`luks.devices` above `.data.device = …;`, `data` above
  `= { … };`), nor `luks.devices./* x */data` or `data # x` above its `=`;
  and only where the set that holds it is the value itself: not after
  `assert …;` (`luks.devices = assert true; { data = … }`) or as a set
  selected from another (`{ a = { data = … }; }.a`). It reads `let`, `in`,
  `with` and `inherit` in any case, as a comment may write them, so a name
  such as `LET` or `WITH`, which Nix reads as a plain name, throws its
  reading of the block around it off. Nor does it follow a path written with a
  `..` component after one of its names or relative to the file
  (`/mnt/x/../data`, `../../mnt/data`); a `.` part or a doubled slash it
  reads as the kernel does, and so a `..` part right after the leading slash
  (`/mnt/./data`, `/mnt//data`, `/./mnt/data`, `/../mnt/data`). It does not
  know these names of the storage: the
  units systemd names after its device nodes and links (`dev-sdb2.device`,
  `dev-dm\x2d0.device`), and its `<major>:<minor>` outside `/dev/block/`
  (`8:18` in a device-mapper table). Keep such lines out of `/etc/nixos`
  yourself; an entry defined in one of these ways still counts by its device
  when that is written in one of the forms above. Run
  `nixos-generate-config` only while the hidden volume is closed: it writes
  an entry for every mounted filesystem. The check reads each file in time
  linear in its size, however deeply its sets and lists nest.

  The check reads `.nix` files only. Keep the other files in `/etc/nixos`
  (notes, scripts, a README) free of these names too, and, where
  `/etc/nixos` is a git repository, as a flake often is, its history: a line
  removed from a file stays in the commit that added it.

  For a hidden root that is a folder or a btrfs subvolume of a filesystem the
  decoy uses, which only `--allow-decoy-storage` accepts (see
  [Attaching the drive](#attaching-the-drive)), the names of the devices that
  filesystem lies on count as for any other root, also in the decoy's own
  `fileSystems` and `boot.initrd.luks.devices` entries, where
  `hardware-configuration.nix` writes them for `/` and `/home`. So on NixOS
  the flag's cases still fail this check while `/etc/nixos` names the
  decoy's own device, and the check's fix says so. The check reads text,
  and NixOS applies to the decoy's own entry definitions from anywhere in
  its modules (a set bound by `let` and imported, `lib.mkMerge`), so the
  check cannot tell that such a name stands only where Nix uses it for the
  decoy's own mounts. A later release may tell these apart by evaluating
  the configuration. Until then, keep the hidden root of a NixOS decoy on
  storage of its own.

  For such a root the check also refuses, with the flag or without it:

  - the folder the root is, as another mount of that filesystem shows it
    (`/home/alice/vault` for a bind of that folder of `/`), also with `.`
    components or doubled slashes;
  - the root's own name inside the filesystem, the last part of its path
    there (`@vault` for the subvolume `@vault`, `vault` for the folder
    `home/alice/vault`), wherever it stands between characters that cannot
    be part of a file name, in code, strings, comments and prose alike
    (`subvol=./@vault`, `subvol=@home/../@vault`, `/btr_pool/@vault`,
    btrbk's `subvolume."@vault"`), or as an attribute name the file defines
    (`subvolume.vault = { };`), also written with escapes
    (`"subvol=@v\ault"`);
  - on btrfs, `subvolid=` with the subvolume's id in any form the kernel
    reads it (`258`, `0x102`, `0402`, `+258`), and a `subvolid=` value that
    is no number;
  - a `subvol=` (on btrfs) or `X-mount.subdir=` value that is empty or holds
    an interpolation, wherever it stands.

  Since the root's own name counts wherever it stands as a word of its own,
  a root named like something else in `/etc/nixos` fails too (`vault` beside
  `/var/lib/vault` or in a comment): give the folder or subvolume a name that
  appears nowhere there.

### Ubuntu

- **Ubuntu 24.04 or 26.04** (systemd 255+). A later release runs with a
  warning that NAILS has not been tested on it. `overlayroot` is not supported:
  an overlay root cannot be mounted again for the way back.
- **Ubuntu 26.04: reboot fully after a session.** In the hidden session chrony
  (time sync) and CUPS (printing) fail: AppArmor blocks their messages to
  systemd and to the journal, whose sockets were set up before the switch, so
  the clock is not synchronized and printing times out. After the way back the
  decoy lists chrony as failed until its next full reboot, which hints that a
  soft-reboot happened. A plain `systemctl soft-reboot` into another root,
  without NAILS, breaks chrony the same way. The distribution tests boot Ubuntu
  26.04 and expect chrony to fail in the hidden session and after the way back,
  so they show when a newer image fixes it. Their image has no CUPS, so the
  printing half rests on a check by hand. They also require the warning that
  `nails check` gives on 26.04 to name chrony and CUPS until each is shown
  fixed.
- **Volatile journald**: set `Storage=volatile` under `[Journal]` in
  `/etc/systemd/journald.conf`, or in a drop-in such as
  `/etc/systemd/journald.conf.d/50-volatile.conf`. NAILS resolves the main
  file and every `journald.conf.d/*.conf` drop-in the way systemd does, so a
  drop-in that sets `Storage=persistent` is caught too.
- Remove or disable `rsyslog` and any other syslog daemon if installed, and
  turn `auditd` off for good if installed (`systemctl disable` and
  `systemctl mask auditd.service`, then `auditctl --signal stop`; see
  [Fail closed](#fail-closed-activation-is-refused)).
- Leave unattended-upgrades' `Unattended-Upgrade::InstallOnShutdown` off, or
  set it to `false`. With it on, the decoy's shutdown helper installs the
  pending updates on the decoy disk at every activation, as at every shutdown,
  and `decoy-persistence` refuses it (see
  [Unattended upgrades](#unattended-upgrades)). Where the helper is enabled,
  install python3-gi (`apt install python3-gi`), without which it writes two
  lines to its log on the decoy disk at every way back.
- Turn apport off (`sudo systemctl disable --now apport.service`), which sets
  `kernel.core_pattern` back to `core`: Ubuntu's images run it, and it logs the
  path and the command line of each crashing program to `/var/log/apport.log`
  on the decoy disk, which `decoy-persistence` warns of.
- If `systemd-coredump` is installed, set `Storage=none` and `ProcessSizeMax=0`
  under `[Coredump]` in a drop-in such as
  `/etc/systemd/coredump.conf.d/50-discard.conf`, and mask the hook apport
  adds to it (`sudo systemctl mask apport-coredump-hook@.service`), which
  reads each crash from the journal whatever those settings say.
- Mount the root with `noatime`; disable swap and hibernation.
- With plocate installed, add the directory the hidden volume is mounted in to
  `PRUNEPATHS` in `/etc/updatedb.conf`, or mask and stop
  `plocate-updatedb.timer` (`sudo systemctl mask --now`)
  (`locate-database`; see [The locate database](#the-locate-database)).
- Install Nix inside a hidden session, not on the decoy (`decoy-nix-trace`;
  see [Nix on the decoy](#nix-on-the-decoy)).

### Debian

- **Debian 13** (systemd 257+). A later release runs with a warning that NAILS
  has not been tested on it. `bilibop-lockfs` and other RAM-overlay roots are
  not supported: the way back mounts the decoy root by device.
- **Volatile journald**: `Storage=volatile` in `journald.conf` or a
  `journald.conf.d/*.conf` drop-in.
- Remove or disable the syslog daemon (`rsyslog`, `syslog-ng`,
  `inetutils-syslogd`, `busybox-syslogd`, `sysklogd`), and turn `auditd` off
  for good (`systemctl disable` and `systemctl mask auditd.service`, then
  `auditctl --signal stop`).
- Leave unattended-upgrades' `Unattended-Upgrade::InstallOnShutdown` off, or
  set it to `false`. With it on, the decoy's shutdown helper installs the
  pending updates on the decoy disk at every activation, as at every shutdown,
  and `decoy-persistence` refuses it (see
  [Unattended upgrades](#unattended-upgrades)). Where the helper is enabled,
  install python3-gi (`apt install python3-gi`), without which it writes two
  lines to its log on the decoy disk at every way back.
- With `systemd-coredump` installed, `Storage=none` and `ProcessSizeMax=0` in a
  `coredump.conf.d/*.conf` drop-in.
- `noatime`; no swap; no hibernation.
- With plocate installed, the directory the hidden volume is mounted in in
  `PRUNEPATHS` of `/etc/updatedb.conf`, or `plocate-updatedb.timer` masked and
  stopped (`locate-database`; see
  [The locate database](#the-locate-database)).
- Nix, if you use it, installed inside a hidden session, not on the decoy
  (`decoy-nix-trace`; see [Nix on the decoy](#nix-on-the-decoy)).

### Fedora

- **Fedora 44 or 45, Cloud edition** (systemd 259 and 262). A later release
  runs with a warning that NAILS has not been tested on it, and a release
  before 44 is refused, as are Fedora's ostree and composefs systems
  (Silverblue, Kinoite, CoreOS, bootc images): NAILS cannot overlay an
  immutable system. The Workstation and KDE Plasma Desktop editions, any
  other edition and a host whose os-release names none run with a warning
  that NAILS has not been tested on them: no test of this repository runs a
  desktop session on Fedora. The distribution tests run
  [Fedora's admission gate](../nix/e2e-tests/README.md#the-admission-gate-of-fedora)
  on the Cloud images of Fedora 44 and 45. Fedora's support is provisional
  until a run on real hardware has passed.
- **SELinux enforcing, with the targeted policy**, as Fedora installs it:
  the distribution tests boot the images so, but for one probe of each, which
  records what a permissive boot shows. A permissive SELinux, or a host
  where SELinux does not run, makes `lsm-status` warn, and another policy
  fails it (see
  [Fail closed](#fail-closed-activation-is-refused)). In the gate's runs the
  kernel, which the gate has record every program run from below `/run` with
  its domain, shows the programs NAILS runs from its copies there in
  `unconfined_service_t` (the watcher, the sleep guard where one is set, the
  last step of each switch and the reconcile step after the way back), and the
  disk guard, which udev runs, in `udev_t`. None of them
  runs from a copy labelled as runtime data. Neither root logs a denial or an
  SELinux error of a NAILS process or path, those the policy's dontaudit rules
  keep out of the log included, which a run of the gate with those rules off
  counts. Do not update `selinux-policy`, load a policy module, set a boolean
  or create `/.autorelabel` in a hidden session (see
  [The SELinux policy and the kernel log](threat-model.md#what-the-hidden-environment-shares-with-the-decoy)).
- **Volatile journald.** Fedora's journald keeps a persistent journal, which
  `decoy-persistence` refuses: set `Storage=volatile` under `[Journal]` in
  `/etc/systemd/journald.conf` or in a drop-in such as
  `/etc/systemd/journald.conf.d/50-volatile.conf`.
- **auditd off for good.** Fedora runs auditd, which `decoy-persistence`
  refuses, and its unit refuses `systemctl stop`. Turn it off without a
  reboot:

  ```bash
  sudo systemctl disable auditd.service
  sudo systemctl mask auditd.service
  sudo auditctl --signal stop
  ```

- **tuned, firewalld and ABRT**, which the Cloud images do not install.
  `decoy-persistence` refuses tuned while it writes its own log file, as
  Fedora's `tuned.service` starts it (`tuned -l -P`), and warns of firewalld's
  log file and of ABRT. The gate installs all three and shows that these
  fixes end each: a drop-in that starts tuned without `-l`, in
  `/etc/systemd/system/tuned.service.d/50-journal.conf`,

  ```ini
  [Service]
  ExecStart=
  ExecStart=/usr/sbin/tuned -P
  ```

  then `sudo systemctl daemon-reload` and `sudo systemctl restart
  tuned.service`; `FIREWALLD_ARGS=--log-target=syslog` in
  `/etc/sysconfig/firewalld`, then `sudo systemctl restart firewalld.service`;
  and `sudo systemctl disable --now abrtd.service` (see
  [tuned, firewalld and ABRT](#tuned-firewalld-and-abrt)).
- **sssd off.** Fedora enables `sssd-kcm.socket`, so a decoy made from it warns
  of sssd even when it is not joined to a domain: disable it and delete its
  state files (see [Decoys joined to a domain](#decoys-joined-to-a-domain)).
- `Storage=none` and `ProcessSizeMax=0` in a `coredump.conf.d/*.conf` drop-in,
  since the Cloud images run systemd-coredump; `init_on_free=1` on the kernel
  command line (`sudo grubby --update-kernel=ALL --args=init_on_free=1`, then
  a reboot); the lid switch set to `lock` (see
  [Suspend and the lid switch](#suspend-and-the-lid-switch)).
- `noatime`; no swap on a disk (the swap of the Cloud images, on zram, is in
  RAM, and no check warns of it; see
  [Writes that bypass the overlays](#writes-that-bypass-the-overlays)); no
  hibernation.
- With plocate installed (the Cloud images have none), the directory the
  hidden volume is mounted in in `PRUNEPATHS` of `/etc/updatedb.conf`, or
  `plocate-updatedb.timer` masked and stopped (`locate-database`; see
  [The locate database](#the-locate-database)).
- **btrfs.** Fedora keeps its root on btrfs mounted `compress=zstd:1`, and a
  raw scan of the disk cannot read what a compressed file holds: on both Cloud
  images the gate's btrfs controls find a compressed file's contents through
  the kernel and not on the raw disk, and the gate's rehearsal, after a clean
  session, reports the root as not checked rather than clean (see
  [Residue catalog](#residue-catalog), copy-on-write and compressed storage
  history). A file deleted on the decoy can still be read back: btrfs's
  copy-on-write leaves older roots of its tree on the disk, and the controls
  restore a deleted compressed file from them, its path and its contents,
  from an image of the disk taken right after the deletion.
- **Packages.** Update and install on the decoy with `dnf`, as for every
  family (see [Package updates](#package-updates)). Where hidden sessions keep
  their own copy of the rpm database and the decoy changed a package since,
  `package-drift` warns and names the `dnf` command that brings the copy up to
  date.
- **VeraCrypt and cryptsetup.** VeraCrypt's RPM, installed on the decoy, stays
  in its rpm database, and so does the key that checked it, imported with
  `rpm --import`, as a `gpg-pubkey` package named after the key, so whoever
  lists the decoy's packages sees both. cryptsetup opens VeraCrypt volumes as
  well (see [backends](backends.md)), but the Cloud images do not install it,
  and no test opens a VeraCrypt or LUKS volume on Fedora. The Cloud images run
  with FIPS mode off (`/proc/sys/crypto/fips_enabled` is `0`); no test runs a
  session with FIPS mode on.

## The sudo-log exposure and its mitigation

Running `sudo nails …` is itself a sensitive event: sudo logs the invoking user,
the target command and its full path through its configured log channel
(journald, syslog, or `/var/log/sudo.log`). On a persistent decoy that record
names the hidden-root binary path; `nails activate` runs on the decoy, before
the soft-reboot into the overlay.

**Mitigation**: run NAILS on an amnesic decoy (volatile journald, no syslog,
no sudo `logfile` or I/O logging in sudoers) so the sudo record is never durably
written, and keep the binary at a neutral path
on the hidden volume. NAILS cannot suppress sudo's own logging without tampering
with the decoy, which would itself be a tell.

### What the decoy journal keeps

The decoy journal logs the window around each soft-reboot: the sudo line of the
activation, the hidden build's progress and the decoy's own shutdown before the
switch, and its start after the way back, all under one boot ID. Where those
records end up depends on the journal:

- **Persistent** (allowed with `--allow-persistent-decoy`): they are on the
  decoy disk and stay there, with a gap where the hidden session ran.
- **Volatile** (the amnesic setup): they are in RAM, in the runtime journal
  below `/run/log/journal`, which the hidden session's journald writes to as
  well. The way back deletes that journal whole, the decoy's own records from
  before the session included, so the decoy journal starts at the return: it
  holds neither the activation nor anything the decoy logged earlier, nor any
  of the kernel's boot messages, because the kernel-message cursor that keeps
  the hidden session's kernel records out is set past them too. `uptime` and
  `dmesg` still go back to the boot, so until the machine is powered off,
  anyone with a shell can see that the journal starts long after the boot.
  Power off after the session.

Either way the way back keeps what the hidden root sent journald's sockets
out of the decoy journal. A soft-reboot keeps those sockets open, so what the
hidden root sends journald after its own journald stopped (its last audit
records, the stops of its last units, and the lines its last units log through
`/dev/log`, their standard output or the native socket) would wait there for
the decoy's journald. The way back drops journald's store of
standard-output streams and empties journald's sockets in place: through PID
1's own descriptors of them, it reads and drops every datagram waiting in the
native and `/dev/log` sockets, every connection waiting on the stream socket
and every record waiting in the audit socket. The sockets stay the ones PID 1
carried into the session, with their labels and their units' start times, as
a plain soft-reboot keeps them. It also stops the socket of a journald
namespace the session started, and starts journald's socket or its `/dev/log`
socket again where the decoy had it listening as the session began and PID 1
has closed it since: with systemd before 258, PID 1 fails a journald socket
that receives anything once journald has stopped for a soft-reboot, which
drops what it held. A socket started again so is a new one, whose file below
`/run/systemd/journal` and whose unit's start time date from the way back,
and the decoy's start opens anew one the decoy's own shutdown had closed at
the entry, as the hidden start after the entry did. A process the soft-reboot
leaves running (a root storage daemon) loses its standard output to the
journal. Where the kernel does not give the way back PID 1's descriptors, the
sockets keep what they hold, and nothing says so.
Where systemd is 258 or newer, the tests plant a unit that logs through each
of those sockets after the hidden journald stopped, find none of its lines in
the decoy journal, and find no line of the decoy's start that opens one of
journald's sockets where the hidden start after the entry did not open it as
well: `decoy-journal-leak` on NixOS, the distribution smoke on Ubuntu 26.04
and the Fedora admission gate, which also finds journald's sockets, their
labels and their units' start times after each way back as they were at the
cold boot. With systemd before 258 (Debian 13,
Ubuntu 24.04) PID 1 itself fails journald's sockets at the first datagram after
journald stops, which drops what they hold, so there the smoke's plant does not
show the way back's emptying. The way back also
ends the session's processes that PID 1 would otherwise name as it switches,
but leaves udevd running for the events its network restore causes (where
the soft-reboot leaves udevd running, as with systemd 257 and 255 on Debian 13
and Ubuntu 24.04, PID 1 then ends udevd and its workers after the cursor with
the generic lines a plain soft-reboot logs), and writes the kernel-message
cursor; what the kernel and PID 1 still log
after the cursor, which the decoy journal takes in, is listed in the residue
catalog's `kmsg-import` row below.

## Shell history hardening

Hidden-session history never reaches the decoy: every hidden shell runs inside
the overlay and writes its history file into the upper. On the decoy,
`nails activate` SIGKILLs the decoy's interactive shells, the newest first,
right before it asks logind for the switch, keeps killing every interactive
shell opened while logind holds the switch back (within about a tenth of a
second after it starts, too soon to have anything to save), and kills them once more when
PID 1 holds the switch's job, so a shell that saves history on exit (bash on
SIGHUP) never writes the activation command, unless a terminal multiplexer
hangs it up itself (see **Terminal multiplexers** below and
[bash-history-forensics.md](bash-history-forensics.md)). NAILS does
**not** configure the decoy's own shells, and a shell that writes each command
line to its history file as it runs has written it before any kill: zsh with
`INC_APPEND_HISTORY`, `SHARE_HISTORY` or `INC_APPEND_HISTORY_TIME` or an
`fc -A`, `fc -W` or `fc -p` in a hook, bash with `history -a` or `history -w` in
`PROMPT_COMMAND`, and fish outside private mode. The `incremental-history-flush` check warns about the settings it can
see (see [Shell history](operator-guide.md#shell-history)). If you type on the decoy — and the
pre-activation unlock and mount commands must be typed there — harden the decoy's
history yourself so an interactive shell has nowhere to write:

- **Environment.** Set `HISTSIZE=0` and `HISTFILESIZE=0`, and point the history
  file at the null device, in the decoy's shell profile so a login shell keeps no
  on-disk history.
- **Shell options.** Disable history recording (`set +o history`) and append mode
  (`shopt -u histappend`) for sessions where you unlock the volume.
- **Filesystem redirection.** Symlink `~/.bash_history` and `~/.zsh_history` to
  the null device so even a shell that ignores the environment writes nowhere.
- **Boot-time enforcement.** A systemd unit that truncates any regular history
  file and re-creates the symlinks early in boot closes the gap before the first
  interactive login.
- **A shell NAILS knows.** Activation kills only the shells it knows by the
  name of their process (bash, zsh, fish, dash, the Korn and C shells, yash,
  nu, elvish and xonsh; [bash-history-forensics.md](bash-history-forensics.md#the-flush-race)
  lists every name). Type the decoy commands in one of them, started under its
  own name, and with its history off: the kill keeps a shell from writing
  what it still holds when it ends, not what it writes as each command runs,
  as ksh93, nu (by default) and elvish do and the other Korn shells and yash
  can.
- **No write after every command.** Turn off zsh's `INC_APPEND_HISTORY`,
  `SHARE_HISTORY` and `INC_APPEND_HISTORY_TIME` (NixOS's `programs.zsh` sets
  `SHARE_HISTORY` by default, through `programs.zsh.setOptions`, Home
  Manager's `programs.zsh` through `history.share`, which is on by default,
  and so does Oh My Zsh), keep `fc -A`, `fc -W` and `fc -p`, and a write to
  any file but a device, out of zsh's hooks (`$TTY` counts as any file, as
  your files may change what it holds: write to `/dev/tty` instead; and a
  write to a device too where your files define a global alias) and
  `history -a` and
  `history -w` out of bash's `PROMPT_COMMAND`, and type the decoy commands in
  fish only as `fish --private`. For zsh, the check counts any mention of the
  three options in a file zsh reads as on, an `unsetopt` too, as no reading of
  the files can show that a turn-off holds: leave them out of every startup file
  (on NixOS, out of `programs.zsh.setOptions`), or type the decoy commands in a
  zsh started as `zsh -f`, which reads no startup file but `/etc/zshenv` (and on
  NixOS `/etc/zshenv.local`). Start that zsh after your last change to its
  startup files, and on NixOS after the rebuild: zsh keeps what it read as it
  started, so the check warns for the zsh you type into when a file it reads
  or looks for, a link or a directory on the way to it changed after that zsh
  started (an edit, `rm ~/.zshrc`, a rebuild, or any program that makes or
  removes a file in your home). As zsh reads a history file that holds lines
  at its start, it makes and removes a lock file beside it unless
  `HIST_FCNTL_LOCK` is on,
  so with the history file in your home or `ZDOTDIR` turn that option on, as
  NixOS does by default, or keep the history file in a directory of its own:
  else the check warns for a zsh however new it is. The check reads zsh's
  files by a list of the commands it knows to be harmless, each read by its
  name and every word, so any other command it reads in your files where zsh
  may run it makes it warn: an outside program, in the foreground or the
  background (`stty`, `git` in `precmd`, `sh -c ...`, a script of yours), a
  key binding other than `bindkey -e` or `bindkey -v`, a widget, a terminal
  setting, and a name zsh runs as an outside program because no function of
  it is certainly defined before it runs, or no alias, as an alias counts
  only on a later line of the same file and in a file sourced after it, and
  only where nothing may turn `ALIASES` off (see the operator guide). It reads
  the files by rules that follow zsh 5.9 to 5.9.2 as far as its tests went, so
  a form they read otherwise than zsh does can still pass. On NixOS, the
  `/etc/zshrc` that `programs.zsh` generates runs the `hostname` program and
  sources `/etc/zinputrc`, which binds keys and makes widgets, so a zsh that
  reads it warns: type the decoy commands in a zsh started as `zsh -f`, which
  reads `/etc/zshenv` and the `set-environment` NixOS writes, and passes where
  you add nothing it warns about. The check knows the lines NixOS generates
  as they are written, and follows `promptinit` into zsh's own directory and
  the Nix profiles. It warns wherever your files autoload `compinit`, as
  NixOS's `/etc/zshrc` does with `programs.zsh.enableCompletion` on, the
  default, and nearly every `.zshrc` does: zsh's own completion functions run
  what programs print as code as you complete a word, and the programs and
  settings that may change what they print cannot all be listed (`tar` with a
  `LANGUAGE` that names a message catalog of yours, `bash` with a
  `BASH_ENV`). Beside a command off the list, it warns at
  an alias, a `TRAP...` function, a `trap`, `ARGV0` or a variable of the
  dynamic loader (`LD_...`) in your `.zshenv` or in
  `programs.zsh.shellInit` or `interactiveShellInit`, which run before the
  line of `/etc/zshrc` that runs `dircolors` and may change what it runs, an
  `ARGV0` or a variable of the dynamic loader (`LD_...`) in the environment you
  start the shell from, arithmetic in your files that names a parameter that
  holds no number (`(( i++ ))` before `i` is set in it), a global alias your
  files use or one named like an operator (`alias -g '>'=...`), any global alias
  where a hook writes to a device, an `alias` word an expansion, brace
  expansion or a glob may make a flag of (`alias $g`, `alias {-g,-g}`), a
  `bindkey` word with a glob or a brace outside quotes, or an expansion there
  that may make several words of it (`bindkey ^[[A up-line-or-search` written
  without quotes, `bindkey $k`), `compctl`, an alias
  named like a reserved word of the code's structure (`alias do=...`),
  a builtin's word brace expansion or a glob may make a flag or a name of
  (`setopt {-m,...}`, `functions {-c,f} preexec`), a `histchars` your files set,
  `RC_QUOTES`, `IGNORE_BRACES` or `IGNORE_CLOSE_BRACES` where a function's `}`
  follows a command's words, a `typeset -m`, which sets every parameter its
  pattern matches, an `unset -m` whose pattern may match one the check reads
  (`ZDOTDIR`, `HOME` and the like), a word of a builtin that sets or takes
  away a parameter where an expansion, brace expansion or a glob may make its
  options or the name (`private -$o x`, `typeset {a,b}=x`, `print "$x"`, which
  `print -r -- "$x"` is not), an attribute that changes what `ZDOTDIR` or
  `XDG_CONFIG_HOME` expands to or keeps a later assignment from setting it
  (`typeset -l`, `readonly`, `typeset -a XDG_CONFIG_HOME`), an
  `XDG_CONFIG_HOME` set otherwise than by an assignment or an `unset`
  (`read`, `+=`), a `ZDOTDIR` or `XDG_CONFIG_HOME` whose `~` a quote or a
  backslash keeps (`ZDOTDIR="~/.zd"`), a function or an alias named like a
  builtin that sets one (`alias export=:`, `unset() { ... }`) or a `disable`
  of one, an `autoload -X`, `ALIAS_FUNC_DEF` where an alias shares a
  function's
  name, a prompt with code where `PROMPT_SUBST` (or `PROMPT_VARS`) may be on, a
  `NULLCMD` or `READNULLCMD` of any value in the environment you start the shell
  from, a `TMOUT`, `PERIOD` or `REPORTTIME` (and the like) that is no number,
  which zsh reads as arithmetic each time it uses it, in your files or in that
  environment, or tied to another name (`typeset -T TMOUT tmout`), a `TMOUT`
  above 0 there, with which zsh ends by itself at a prompt left waiting and
  writes its history then (start the shell you type in without it,
  `env -u TMOUT zsh -f`), a hook that may end the shell, which writes its
  history as it ends (`exit`, in a `$(...)` too, `exec`, `kill -HUP $$`), a
  job your files start that may signal the shell later
  (`{ sleep 3; kill -HUP $$ } &!`, any program in the background, a process
  substitution, `nohup`, `setsid`, the code a shell is given with `-c`), a
  widget that sets the line zsh runs otherwise than to a value as written
  (`LBUFFER=...`, `BUFFER="sudo $BUFFER"`) or runs a widget of zsh's own that
  may put other text in it (`zle up-history`, as `up-line-or-beginning-search`
  does), a line typed or set as written that zsh may expand history in (`!`),
  a `.zshenv` that sets `ZDOTDIR` or `XDG_CONFIG_HOME` and is not yours, is a
  link or is one you may not read by its mode, or whose first line holds more
  than that one assignment, as the check then reads your home's startup files
  too (keep `export ZDOTDIR=...` alone on the first line of a `.zshenv` you
  own), a startup file with bytes that are no UTF-8 in it, a
  builtin's name a hook runs as an outside program (after `command` or a
  `disable` of it, or of a module zsh does not load, as `stat`), a file your
  files source by a path with a modifier on `$HOME` (`source $HOME:a/x`), a
  file your startup files write before zsh reads it (at any point, for one a
  hook or another function reads), a function
  or an alias named `sudo`, `doas`, `run0`, `pkexec`, `su` or `nails` (or the
  path you start `nails` by) that writes a file or hands a program a word an
  expansion makes (`nails() { sudo /mnt/data/nails "$@" }`; one that only runs
  its own name through `command`, as `sudo() { command sudo "$@" }`, passes),
  one named `run-help`, `which-command`, `man` or `run-help-...` that does
  so, which zsh runs with the line you type as you press Alt-h or Alt-?, or
  named like a widget a key runs them by (`.run-help`, a name `zle -A` gives
  one), and a global alias named like a word of the NAILS commands you type
  (`activate`, `--yes`) or like one of those commands.
  For any other zsh than one from the Nix store, and when the check finds no
  shell you typed into, it cannot tell where zsh finds a function your files
  autoload (`promptinit` too), a doubt. With Home Manager's `programs.zsh`,
  only `zsh -f` passes the check, as it names the options in `.zshrc` whether
  it turns them on or off. A history tool that records each command itself,
  such as atuin, writes as the command runs too. No kill takes back what such
  a shell has written.
- **Terminal multiplexers.** Leave off the options that end a session when its
  last client goes: tmux's `destroy-unattached` and `exit-unattached`,
  screen's `autodetach off` and zellij's `on_force_close "quit"`. Activation
  kills the shells the newest first, so no hangup the kernel sends as one dies
  reaches a shell still alive, but such a multiplexer hangs up the shells in
  its panes itself, older ones among them, as the shell that ran its last
  client dies, and one of them can write its history first.

If the decoy's home is on a wiped-on-boot tmpfs, the history file is discarded
at power-off anyway, so these steps are defence in depth. In the decoy shell you
unlock from, do **not** re-enable history recording or run
`history -a`/`history -w` (in zsh `fc -A`/`fc -W`): each of those writes the
commands you typed to the decoy disk. (Inside the hidden session, history lands in the upper.)

## Writes that bypass the overlays

The root overlay covers only the root filesystem. The hidden systemd reads the
decoy's fstab (or the one the hidden `/etc` holds in its place, such as a hidden
NixOS generation's) and would mount every other decoy filesystem **directly and
read-write**, and activate decoy swap. Before the switch the `fstab-policy`
decides each entry, and activation puts the decision in place inside the next
root:

| Entry | In the hidden session |
| --- | --- |
| `/boot`, `/boot/efi`, `/efi` (ESP, boot partitions), and filesystems mounted read-only | read-only bind |
| other mounted local filesystems (a separate `/home`, `/var`, `/srv`), mounted VM host shares and overlays | overlay, upper at `<hidden>/root/mounts/<unit name>/upper` |
| swap | kept off: never activated |
| local filesystems not mounted now but mounted at boot, network filesystems, overlay entries not mounted now with an upper on a disk | kept unmounted: not available in the hidden session |
| `noauto` entries of a local filesystem not mounted now | kept off whatever pulls them in: masked, so that no unit that pulls one in mounts its disk (one that requires it by name, with `Requires=`, does not start in the hidden session), or skipped where NAILS reads that a boot target requires one, so that the target is still reached |
| tmpfs and kernel filesystems | left alone |
| any entry at or below the hidden root, the hidden volume's own line, a `noauto` one and a tmpfs included | refused: the hidden session could mount it over the hidden volume or inside it |

So the decoy's fstab must mount nothing at or below the hidden root: mount the
hidden volume where the decoy mounts nothing (see
[What the session covers](configuration.md#what-the-session-covers)). In the
fstab the hidden `/etc` holds in place of the decoy's, an activation without a
build keeps such a line off with a warning instead, so the session entered to
remove it still starts.

A unit kept off is masked in `/run`, or skipped where a boot target requires it
(an entry without `nofail`): a mask there would leave `local-fs.target`,
`remote-fs.target` or `swap.target` unreached in the hidden session, and with
it every unit only that target pulls in. A skipped unit, and the fsck, makefs
and other units it pulls in that act on its disk, gets a runtime drop-in whose
start condition never holds. A skipped mount still waits for its device, so an
entry whose device is not there when you activate is masked, and `check` and
`activate` warn that the target will not be reached: attach the device, or give
the entry `nofail` (see
[What the session covers](configuration.md#what-the-session-covers)).

systemd's GPT auto-generator mounts the partitions it finds by their type on
the root filesystem's disk (`/home`, `/srv`, `/var`, the ESP) and turns on a
swap partition, where the fstab does not cover them. The policy never decides
on those, so the generator is masked in the hidden session. On the root overlay
it finds no disk; the mask is a defence in depth for a decoy where it would find
one all the same: one whose separate `/usr` is mounted read-only. The policy
binds that `/usr` read-only into the hidden root, and with `/` on no disk the
generator takes the disk of `/usr`.

The decoy's own mount, swap and automount units that a boot target links in
its `.wants` or `.requires` directory outside the fstab (a NixOS
`systemd.mounts` unit wanted by `local-fs.target`, a `.mount` unit enabled for
`multi-user.target`, a mount the kernel command line names) get the decision
an fstab line with the same source, type and options would get, and the ESP
the GPT auto-generator mounted in the decoy is bound read-only into the hidden
root. zram-generator does not run in the hidden session, which runs without
its zram swap; after the way back the decoy's start sets its zram swap up
again. Any other zram swap unit is left to the hidden systemd as RAM-only swap
while its zram device has no backing device, and kept off like disk swap when
it has one (see
[What the session covers](configuration.md#what-the-session-covers)).

Any other mount outside the fstab is not carried into the hidden session: an
automounted USB drive, a disk mounted by hand, a mount unit that only another
unit pulls in (by `Requires=`, `Wants=` or `RequiresMountsFor=`, or from a
service's `.wants` directory). The hidden session can mount it again itself,
as the hidden systemd does for such a unit at its start, and then writes to it
directly. The session watcher alerts on every such read-write mount, one below
the hidden root included, and `[session_mounts] read_only` makes every disk the
session does not use read-only for the session, including disks attached during
it; `nails deactivate` unmounts them before the way back (see
[Disks mounted during the session](configuration.md#disks-mounted-during-the-session)).
None of that holds for a disk mounted below `<hidden-root>/root`, where NAILS
keeps its layers and every mount counts as the session's own: mount nothing
there.
`verify` cannot tell what a session wrote there, but
[`nails rehearse`](operator-guide.md#rehearsing-before-you-rely-on-it) scans
every mounted disk for its canary.

In the `fresh-home` persona activation itself writes into an upper, before
the overlay over it is mounted: it makes your home there at the first entry,
with the directories missing on the way to it. These writes pass through no
overlay, so activation looks up and makes each of those directories inside
the upper without following a symbolic link. A hidden session that replaced
`/home`, or a directory below it on the way to your home, with a link (to
`/var/home`, say, or a relative one) would otherwise have the new home made
wherever the link leads, which can be the decoy disk. While such a link
stands there, activation is refused and makes nothing (see
[Persona modes](configuration.md#persona-modes)).

## Pending offline updates

Desktop updaters that use PackageKit, such as GNOME Software, and
`dnf system-upgrade` can stage an update to be installed offline: they link
`/system-update` (or `/etc/system-update`) to it. At the next start of the
service manager, `systemd-system-update-generator` sees the link and starts
`system-update.target` instead of the default target, where the updater
deletes the link, installs the update and reboots.

A soft-reboot starts the service manager again, and its generators run in the
new root as at a boot. A link the hidden root shows would turn the start of the
hidden session into the update: the decoy's updater would install it into the
upper on the hidden volume and then reboot or power off the machine, so the
session ends without its way back. That run deletes the link only in the upper,
so the decoy keeps its own and installs the update itself at its next boot.

So activation is refused while a link is staged (`pending-offline-update`),
on the decoy or in the root overlay's upper. A dangling link counts; a link a
session deleted (a whiteout in the upper) does not. Install or cancel a pending
update on the decoy before you activate. A link a hidden session staged stays
in the upper: the way back is a soft-reboot into the decoy root, which does not
show the upper, so the decoy starts as usual, and the next activation is
refused until `nails discard` deletes the link, as the refusal says.

The check runs before activation prepares the hidden root, so it does not see
an update staged after it and before the service manager starts again in the
hidden root. On every family that window spans the setup of the hidden root and
the soft-reboot, which stops the decoy's services before it switches. On NixOS,
unless activation runs with `--overlay-only`, it also spans the build of the
hidden system, the copy of its closure onto the hidden volume and its
activation, which can take minutes.

## Unattended upgrades

unattended-upgrades (Debian, Ubuntu) runs a shutdown helper,
`unattended-upgrades.service`, that waits for logind's shutdown signal.
Activation sends that signal, as `systemctl soft-reboot` does, and so does the
way back with `nails deactivate`; `deactivate --poweroff` and `emergency` ask
PID 1 directly and send none. The helper does not ask what kind of shutdown
comes. At activation two things then reach the decoy disk.

**A daily run in progress.** When the signal comes while a run of
unattended-upgrade holds its lock, `/run/unattended-upgrades.lock`, the helper
sends the run SIGTERM and writes
`Unattended-upgrade in progress during shutdown` to
`/var/log/unattended-upgrades/unattended-upgrades-shutdown.log`, and the run
writes that it stops to `unattended-upgrades.log`, whatever
`Unattended-Upgrade::InstallOnShutdown` says. A run holds the lock while it
plans, downloads and between its install steps, but APT blocks shutdown only
while dpkg runs, so `shutdown-inhibitors` does not see it.
`apt-daily-upgrade.service` starts the daily run (its timer fires once a day,
in the hour after 6:00, and after a boot that missed it). `apt-daily.service`
runs `apt-get update` and then, with unattended-upgrades installed,
`unattended-upgrade --download-only`, which takes the same lock: a switch made
while it runs meets that lock if the download run takes it between NAILS's
last look and the helper's first look for it, a moment with python3-gi and up
to 3 seconds after the signal without it. The `unattended-upgrade-run` check
refuses while `apt-daily-upgrade.service` or `apt-daily.service` is active or
a process holds the lock, and activation looks again right before it asks
logind for the switch. No flag lifts it: try again in a few minutes, once the
run has ended
(`systemctl status apt-daily.service apt-daily-upgrade.service`). It asks the
kernel whether a lock is held on the lock file itself (`fcntl` `F_GETLK`): it
opens the file read-only, which changes none of its times, takes no lock and
reads nothing. The kernel's list of all locks, `/proc/locks`, would not do:
the kernel prints it a page at a time, and a lock released between two pages
makes it skip another, a held one included. unattended-upgrade makes the lock
file with mode 0640, so only root can open it: a `nails check` run without
sudo cannot tell wherever the file exists, which is after any run since the
boot, and says to run it as root; activation runs as root. When NAILS cannot
ask, it refuses as well, and so it does when the lock file is anything but a
plain file: the helper opens it without following a link, so it cannot open a
link, a directory or a socket there and takes that for a held lock, and NAILS
refuses any other kind of file there too, as one it does not judge. A lookup
of the lock file, or of a daily run's unit, that fails for another reason than
that nothing is there leaves NAILS unable to tell, and it refuses, and so does
a lookup `check` does not make because it would mount an automount point that
nothing is mounted on yet, as below a `/var` an automounter mounts: the
refusal names the point and says to mount it. Without the mount table, which
shows where such a point is, `check` looks nothing up and refuses, and says to
run it where `/proc` is mounted and readable.

**An install at shutdown.** With `Unattended-Upgrade::InstallOnShutdown` on,
the helper reads apt's configuration again on the signal and runs an install
of the pending updates its settings allow: at activation on the decoy disk,
the overlays already mounted on it, and it logs that run there. With
python3-gi installed the helper holds the switch back while the install runs;
without it the helper polls for the signal and exits right after it starts the
install, which then runs on into the switch. At the way back with
`nails deactivate` the hidden session's own copy of the helper installs them
into the session's overlay. `decoy-persistence` refuses while the decoy's
helper runs with the setting on, and where NAILS cannot tell whether it runs,
and `--allow-persistent-decoy` turns that into a warning for one run. It
reads the setting as apt reads it: first the
file the helper's `APT_CONFIG` names, if it runs with one, then each file of
`/etc/apt/apt.conf.d` that apt reads, in apt's order (a name with an
extension other than `.conf`, such as `.bak` or `.dpkg-old`, one starting with
a dot, one with other characters than letters, digits, `_`, `-`, `:` and `.`,
one ending with a dot, and what is not a file are skipped, as apt skips them),
then `/etc/apt/apt.conf`, with apt's syntax, the last setting winning. A file
or a directory of them NAILS cannot look up or read, a line NAILS does not
read the way apt does (one longer than 4000 bytes, or with a NUL byte in it),
an `#include`, and a `Dir` or `RootDir` setting, which move the files apt
reads, leave the setting unknown,
and `decoy-persistence` refuses that as if it were on. So does an
`#x-apt-configure-index`: apt loads an index of its options there, which
NAILS does not read, and stops reading the file with only a warning when it
cannot load it, so what follows in that file, a line apt would refuse
included, may never count. So do
a file name and a value of the setting with a byte beyond ASCII: apt runs in
the system's locale, which decides whether it takes such a byte for a letter
of a file name it reads (`é` in ISO-8859-1, but not in a UTF-8 locale) and
how it compares a value with its words for true and false (`İ` in ISO-8859-9
lowercases to `i`, so `WİTH` reads as `with`), so NAILS cannot tell what apt
makes of it.

A file apt refuses is refused as well, and `--allow-persistent-decoy` lifts
that with the rest, but the refusal says what happens then: at every
activation the decoy's helper reads apt's configuration again, finds that file
refused and installs nothing, but writes two ERROR lines, `Apt returned an
error thus shutdown mode is disabled` and apt's message. They go to its log on
the decoy disk, `/var/log/unattended-upgrades/unattended-upgrades-shutdown.log`,
or to the journal if the helper started with the file already refused, as it
then logs there for its whole run. The refusal names the file and the line to
fix.

The helper's unit sets no `APT_CONFIG`, but PID 1's environment, a drop-in of
the unit or `systemctl set-environment` can give it one, and apt then reads
the file it names before every other. NAILS reads that one variable from the
environment of the running helper's processes, those its unit's cgroup lists
(`/proc/<pid>/environ`, which only root can read), keeps nothing else of it,
and reads the file first as apt does. It cannot tell, and refuses, when that
environment cannot be read, when the file cannot be read, when the variable
names a relative path or one with `..`, and when the processes run with
different values. A `nails check` or `nails status` run without sudo cannot
read the environment, which the kernel refuses to all but root, or hides as if
the process were gone where `/proc` is mounted with `hidepid=invisible` or
`hidepid=ptraceable`, so check refuses on every decoy whose helper runs and
says to run it as root, and status says that NAILS cannot tell without root.
Run them with sudo. Where the decoy's helper runs, the hidden session's own
copy is read with the same file, the one the running helper's own environment
names: what the unit's files and PID 1's environment gave that helper when it
started. A drop-in of the unit, PID 1's environment or `DefaultEnvironment=`
changed since then can give the session's copy another `APT_CONFIG` or none,
which NAILS does not follow, as with a stopped helper. With the decoy's
helper stopped, no running process shows `APT_CONFIG`, so NAILS reads the
session's copy without one: a variable that a drop-in of the unit or PID 1's
environment would give it is not followed there.

Set it to `false` rather than deleting the line: the helper reads the files
when it starts and again on the signal, keeping what it read first, so a line
deleted after it started stays in effect until `unattended-upgrades.service`
restarts or the machine reboots, while an explicit `false`, or a `#clear` of
it, wins on the signal. So when no file sets the setting and apt's
configuration changed after the helper started (one of the files apt reads,
`/etc/apt`, where `apt.conf` lies, `/etc/apt/apt.conf.d`, where a deleted part
shows, or the directory that holds the file `APT_CONFIG` names, where one
swapped into place shows), `decoy-persistence` cannot tell whether the running
helper still holds a `true`, and refuses that as well,
`--allow-persistent-decoy` lifting it like the rest. It compares their change
time, which neither `touch -d` nor dpkg sets back as they set a file's
modification time, with the helper's start: the earlier of systemd's
invocation marker of `unattended-upgrades.service` and the start of each of
its processes, so that a step of the clock either way after the start leaves
one of them early enough. A change in the second the helper started counts, as
a filesystem may keep change times to the second. A symbolic link among those
files or on the way to them, whose target's change NAILS does not follow,
counts as a change, and so does a link among the files of
`/etc/apt/apt.conf.d` or at `/etc/apt/apt.conf` that leads to no file now: apt
skips it on the signal, while the helper may still hold what it read through
it at its start. A directory higher up swapped into place, such as `/etc`, or
the parent of the directory that holds the file `APT_CONFIG` names, replaces
the files below it without changing their change times or those of the
directories NAILS compares, so NAILS does not see it. This also refuses a
decoy after an update of a package that ships a file of `/etc/apt/apt.conf.d`,
until the helper restarts: set the setting to `false` once, or reboot. What
the helper read first also decides which files it reads on the signal: after a
`Dir` or `RootDir` line that moved them was removed, it still reads the files
that line named, which NAILS does not read, so where a file NAILS reads sets
the setting, the one the helper reads need not be the same. Restart the helper
or reboot after removing such a line.

Without python3-gi, which unattended-upgrades only suggests and Debian 13's
cloud image does not install, the helper cannot wait for logind's signal: each
time it starts, it writes two WARNING lines to its log on the decoy disk,
`Unable to monitor PrepareForShutdown() signal, polling instead.` and that
python3-gi would let it wait. The decoy starts its enabled helper again at
every way back, so each way back adds a pair, dated at the switch.
`decoy-persistence` warns while the decoy's helper is enabled and
`/usr/lib/python3/dist-packages/gi/__init__.py`, which python3-gi installs, is
missing: install it (`apt install python3-gi`). Where NAILS cannot tell whether
the helper is enabled, or whether that file is there, it warns that it cannot
tell.

When only the hidden session would install, `decoy-persistence` warns and does
not refuse: the decoy's helper is stopped but the session starts its own copy,
because the decoy or the session's overlay enables it and nothing masks it as
the session sees it, or the session's overlay turns the setting on. It reads
what the session sees: the decoy's files with the root overlay's upper on top.
It counts anything the overlay holds in the place of the decoy's mask but
another link to `/dev/null`, a unit file of the session's own included, as
unmasking the helper. A directory the upper holds may be one a session deleted
and made again, below which the decoy's files no longer show; NAILS does not
read that mark, so it reads such a directory both ways and warns if either
turns the setting on. A link among apt's files, or on the way to them,
resolves in the session through the overlay, which NAILS does not follow, so
it warns that it cannot tell. Where apt refuses a file the session reads, the
warning says what the session's copy does: it starts with the file refused, so
it logs to the session's journal for its whole run, and at the way back it
installs nothing while apt still refuses the file, but a session that fixes
the file has it read the setting again then. Set the setting to `false`, or
end the session with `nails deactivate --poweroff`.

As for kdump, the window's launcher stays usable with the setting on, and
`nails status` does not call the decoy persistent for it. Like kdump it has a
line of its own in `nails status` on the decoy wherever `decoy-persistence`
refuses it, which names the cause: that unattended-upgrades installs at
shutdown, that apt refuses a file of its configuration, so that the helper
installs nothing but writes its two ERROR lines, or that NAILS cannot tell
that it does not install (`decoy_installs_at_shutdown` in `--json` is true for
each). A `nails status` run without sudo cannot read the running helper's
environment either: its line says that NAILS cannot tell without root, and
names the command that can, and the `--json` flag is true there even where a
run as root finds nothing. Run it with sudo.

The distribution test `<image>-apt-shutdown` shows these on Debian 13, Ubuntu
24.04 and Ubuntu 26.04: on the stock decoy both rows pass, with the setting
off as `apt-config` reads it too, but Debian 13, which has no python3-gi,
warns of the helper's lines, which its way back then writes; a daily run held
with its lock taken makes `check` and `activate` refuse and leaves no line on
the decoy disk, while a plain `systemctl soft-reboot` during the same run
writes the helper's line there; so does `apt-daily.service` held before its
download takes the lock, where the control is a plain soft-reboot with the
helper paused (SIGSTOP) until the download run holds the lock, the order of
the race; with the setting on, as `apt-config` reads it, `check` and
`activate` refuse and `status --json` says so, and with
`--allow-persistent-decoy` the decoy's helper logs its shutdown-mode run at
the switch; with the decoy's helper stopped but enabled, `check` only warns
and the session's copy logs its shutdown-mode run into the upper at the way
back; with the line deleted after the helper started, `apt-config` reads the
setting off but `check` refuses, and with the override the helper logs its
shutdown-mode run all the same; and with a file apt refuses while the helper
holds the setting on, `check` refuses and `status --json` says so, with the
override the helper logs its two ERROR lines on the decoy disk and no
shutdown-mode run, and restarted with the file refused it logs to the journal
of its own invocation instead.

## Decoys joined to a domain

A decoy joined to a domain (Active Directory or FreeIPA, through sssd) checks
logins and account lookups with the domain controller. The controller keeps
its own records of them, with their times: the hidden session's logins reach it
as the decoy's do, and nothing NAILS does on this computer reaches those
records. sssd also keeps caches of the domain's accounts and credentials under
`/var/lib/sss` and logs under `/var/log/sssd`. In the hidden session these
writes land in the upper on the hidden volume. The decoy's own sssd, stopped
before the switch and started again after the way back, logs both under
`/var/log/sssd` on the decoy disk by default, as at any shutdown and boot.

NAILS is not tested on decoys joined to a domain, and no VM test runs a domain
controller. `nails check` and activation warn (`decoy-persistence`) while sssd
is in use on the decoy:

- one of its service units is active, or one of its daemons runs (`sssd`, or
  a responder or back end named `sssd_<name>`);
- its Kerberos ticket cache may listen: the socket file
  `/run/.heim_org.h5l.kcm-socket` (`sssd-kcm.socket`) is in place, and PID 1's
  socket table, `/proc/1/net/unix`, lists a socket listening on it in either
  of two reads, cannot be read, or does not begin with the header the kernel
  writes. That table lists the sockets of the network namespace systemd runs
  in, whichever one `nails check` runs in. It is read twice because it is no
  snapshot: the kernel writes it a page at a time, and a socket closed between
  two pages can make one read skip a line. Where `/proc` hides other users'
  processes from an unprivileged `nails check`, the table cannot be read, and
  the warning says that `nails check` run with sudo can tell. That socket is
  where every ticket cache of the KCM kind listens, Heimdal's among them, so
  it does not count either on a decoy that is not NixOS where no unit file of
  `sssd-kcm.socket` can be in `/etc/systemd/system.control`,
  `/run/systemd/system.control`, `/run/systemd/transient`,
  `/run/systemd/generator.early`, `/etc/systemd/system`,
  `/etc/systemd/system.attached`, `/run/systemd/system`,
  `/run/systemd/system.attached`, `/run/systemd/generator`,
  `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`,
  `/lib/systemd/system` or `/run/systemd/generator.late`, and a process whose
  name (`comm`) is `kcm` runs as root in PID 1's mount namespace, as Heimdal's
  KCM daemon does. A directory a link leads to, or one a lookup on the way to
  fails, can hold one, since the check follows no link: so on a merged `/usr`,
  where `/lib` is a link, and on NixOS a socket something listens on always
  counts. Any process can take that name, so root is read from the real and
  effective user on the `Uid:` line of its status, and a root process in a
  container without a user namespace of its own runs in a mount namespace
  other than PID 1's. A socket file that the table shows nothing listening on,
  which a stopped socket leaves until the next boot, does not count;
- `/var/lib/sss` holds one of nine files sssd writes when it runs: its two
  configuration databases (`db/config.ldb`, `db/config_kcm.ldb`), the four
  memory caches of its NSS responder (`mc/passwd`, `mc/group`,
  `mc/initgroups`, `mc/sid`), the database of its Kerberos ticket cache
  (`secrets/secrets.ldb`) and the sockets of its NSS and PAM responders
  (`pipes/nss`, `pipes/pam`). Only root can see some of them, so run
  `nails check` with sudo to see them all.

The probes read file metadata and `/proc`, `/run` and `/sys`, never a file or
a directory listing on the decoy disk, so no access time there changes. That is
also why the check looks for those nine files by name: sssd keeps more under
`/var/lib/sss`, such as the cache of each domain, named after the domain, and
finding those would take a listing of its directories. Fedora 44 Cloud enables
`sssd-kcm.socket` by default, so a decoy made from it warns even when it is not
joined to a domain.

Use a decoy that is not joined to a domain. Where nothing on the decoy needs
sssd, disable it, then delete the nine state files the warning looks for:

```bash
sudo systemctl disable --now sssd.service
sudo systemctl disable --now sssd-kcm.socket
sudo rm -f /var/lib/sss/db/config.ldb /var/lib/sss/db/config_kcm.ldb \
  /var/lib/sss/mc/passwd /var/lib/sss/mc/group /var/lib/sss/mc/initgroups \
  /var/lib/sss/mc/sid /var/lib/sss/secrets/secrets.ldb \
  /var/lib/sss/pipes/nss /var/lib/sss/pipes/pam
```

Skip the second command where `sssd-kcm.socket` does not exist: Debian and
Ubuntu install it only with the `sssd-kcm` package. Keep the two commands
apart: systemd before 257 refuses a `disable` that names a unit it does not
have and leaves every unit as it was. On NixOS the configuration owns the
units, so `systemctl disable` cannot change them: set `services.sssd.enable`
and `services.sssd.kcm` to `false` and run `nixos-rebuild switch` in place of
the two `systemctl` commands.

Stopping sssd leaves those of the nine it wrote in place until they are deleted,
and each of them keeps the warning, so the warning names the ones it finds and
the `rm` that deletes them. The socket file stays in `/run` until the next boot,
but once `sssd-kcm.socket` is stopped, PID 1's socket table shows nothing
listening on it and it no longer counts, so nothing here deletes it. Where that
table cannot be read, the socket file counts until the next boot. Another daemon
listening on that socket, such as Heimdal's `kcm`, keeps it counting unless the
check rules sssd's unit out as above. The rest of sssd's state under
`/var/lib/sss`, such as the cache of each domain, neither keeps the warning nor
goes with that `rm`: the warning can clear while it is still on the decoy disk.
Deleting the nine files once sssd is stopped is safe: sssd builds its
configuration databases again from `sssd.conf` at every start, and makes its
memory caches, its sockets and an empty ticket database anew. What is lost is
the Kerberos tickets its ticket cache kept, which nothing reaches while
`sssd-kcm` is off. On Fedora, turning `sssd-kcm` off also turns off the ticket
cache that `kinit` uses by default.

## The locate database

updatedb, the indexer behind `locate` (plocate, mlocate, and NixOS's
`services.locate`), walks the whole tree and writes the name of every file it
finds into the locate database on the decoy disk:
`/var/lib/plocate/plocate.db`, `/var/lib/mlocate/mlocate.db`, or
`/var/cache/locatedb` on NixOS. A run while the hidden volume is mounted on the
decoy, before activation or after the way back, writes every name on the
volume there, where `locate` lists it. plocate's and NixOS's timers run daily
with `Persistent=true`, which catches a missed run up right after boot, when
the volume is unlocked for a session. Fedora installs and enables plocate by
default. The default `PRUNEPATHS` of Debian 13, Ubuntu 26.04, Fedora 44 and
NixOS do not skip `/mnt`; Arch Linux's does.

The `locate-database` check refuses activation while an updatedb that runs now,
or that a timer, a path unit, an enabled service or a cron job it reads (below)
starts, does not skip the hidden volume, whatever flags the run is given. It
warns instead, and does not refuse, where it cannot tell: an
`/etc/updatedb.conf` it cannot read, or one that updatedb refuses and stops
on; a command or option it does not follow; findutils' updatedb, whose prune
options it does not read; an updatedb it cannot tell is findutils' or not,
because it cannot resolve the link of its program (no permission, an I/O
error, a dead network or FUSE mount, an automount point it does not mount),
where the lists plocate and mlocate read skip the volume (where they do not,
it refuses, as for plocate's); a unit directory, crontab, cron script,
`/etc/passwd` or process it cannot read, or a `/proc` that hides processes
from it; a timer it cannot ask the system manager about, or one whose `Unit=`
has a specifier the host fills in (below). An unprivileged
`nails check` cannot read root's crontab or a cron directory only root may
list, so run it with sudo. It also warns when updatedb is installed but only a person starts it
and does not skip the volume. When every run skips it, the check passes and
names the rule that does.

What it reads:

- **Services.** A service runs updatedb when a command of its `[Service]`
  section (`ExecStart=`, `ExecStartPre=`, `ExecStartPost=`, `ExecCondition=`,
  `ExecReload=`, `ExecStop=`, `ExecStopPost=`) runs a program named `updatedb`
  or `updatedb.*`, or passes such a word to the program it runs (`nice`,
  `flock`, `sh -c updatedb`). Only a plain path counts as such a word: the
  whole script of `sh -c '…'`, or any word with a blank, a quote, `;`, `|`,
  `&` or `$` in it, is a script NAILS cannot tell about, however it ends. It
  runs now when the system manager shows it active. It is scheduled when a
  timer or path unit starts it (its first `Unit=` systemd takes, or the service
  of its own name, with the specifiers of the timer's own name expanded from
  the name of its unit file, see
  [tuned, firewalld and ABRT](#tuned-firewalld-and-abrt); one whose `Unit=` has
  a specifier the host fills in, such as `%H`, is a timer NAILS cannot tell
  about where the name of a unit on the disk fits the rest of the value) that
  is enabled, or that the system manager runs as `systemctl list-units` shows
  it: one started with `systemctl start`, an instance of a template, a
  transient one as `systemd-run --on-calendar` makes it in
  `/run/systemd/transient`, and one masked, or whose file is gone, since it
  started (systemd leaves no file that says a timer runs, and the file of a
  transient one may stay a while after it stops); and when it is enabled
  itself: an entry for it in a `.wants`, `.requires` or `.upholds` directory,
  as `systemctl enable` and `systemctl add-wants` make. Such a service runs
  again at the soft-reboot back to the decoy. Where NAILS cannot ask the system
  manager, a transient trigger whose file is there counts, and one that is not
  enabled may run all the same, which warns. Units are read from every
  directory systemd loads them from (`/etc/systemd/system.control`,
  `/run/systemd/system.control`, `/run/systemd/transient`, the generator
  directories, `/etc/systemd/system`, `/run/systemd/system`, their `.attached`
  siblings, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system` and
  `/lib/systemd/system`), with the drop-ins of the unit, of its template, of
  its name's prefixes and of its aliases, read as for
  [tuned, firewalld and ABRT](#tuned-firewalld-and-abrt), and an instance is
  read from its template. Users' managers count too: the units in each home
  `/etc/passwd` names, in the other directories of `/home` and in the other
  numbers of `/run/user` (`~/.config/systemd/user`,
  `~/.local/share/systemd/user`, `/run/user/<uid>/systemd/…`), and those every
  user shares (`/etc/systemd/user`, `/usr/lib/systemd/user` and the others). Of
  a user's timers only an enabled or a transient one counts: NAILS asks no
  user's manager what it runs. `plocate-updatedb.service`,
  `mlocate-updatedb.service` and `update-locatedb.service` with nothing
  starting them are ones a person starts. A unit file that is empty or a link
  to `/dev/null` masks its unit.
- **Cron.** `/etc/crontab`, the files of `/etc/cron.d`, root's and the users'
  crontabs (`/var/spool/cron/crontabs`, `/var/spool/cron`), `/etc/anacrontab`,
  and the scripts of `/etc/cron.hourly`, `daily`, `weekly` and `monthly`. A
  crontab line is a job when it starts with its schedule, after the `-` with
  which cronie (Fedora, Arch) runs a job it does not log; its command ends at
  the first `%` no backslash escapes, and cron feeds the rest to it as input,
  each further `%` a newline, which a shell reads as a script: that is read as
  one too. anacron hands its command to the shell as it is. Comments and
  settings are no jobs. A
  command or script is read as the shell splits it: quotes and backslashes,
  commands split at `;`, `&`, `|`, `&&`, `||` and parentheses, comments,
  redirections, and the first `updatedb` word of a command as the program,
  whatever runs it. A command whose updatedb gets a word the shell expands (a
  variable, a backquoted command, a glob), or that names updatedb in a
  variable or in the script of `sh -c '…'`, is one NAILS cannot tell about: it
  does not follow variables. Debian's and Ubuntu's `/etc/cron.daily/plocate`
  ends at once where systemd runs, so it does not count while that test is its
  first command (after `set -e` and plain assignments).
- **Processes.** A process whose name or program is an updatedb runs now, one
  started by hand among them, and is judged by its own command line. One whose
  name is `updatedb` but whose program is a shell runs a script, such as
  findutils' updatedb, which NAILS does not read. A `/proc` NAILS cannot list,
  one that hides process 1 from it (mounted with `hidepid`), and processes it
  cannot read may hide an updatedb, which warns.
- **Programs.** An updatedb in `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`,
  `/usr/local` or NixOS's system profile is one a person starts.
- **What a run skips.** `/etc/updatedb.conf`, or the file `--config-file`
  names (plocate 1.1.24 and later, as Fedora 44, Arch and NixOS ship; a file it
  names that does not exist stops updatedb), read as plocate and mlocate read
  it (`PRUNEPATHS`, `PRUNENAMES`, `PRUNEFS`), with the options of the run's
  command line on top, read as updatedb's `getopt_long()` reads them (a unique
  prefix such as `--data`, a cluster such as `-vU/mnt/data`):
  `--prunepaths`, `--prunefs` and `--prunenames` replace the file's list,
  `--add-prunepaths` (`-e`), `--add-single-prunepath`, `--add-prunefs` and
  `--add-prunenames` add to it, and `--database-root` (`-U`) starts the scan
  in another directory. A relative path resolves from where updatedb runs: for
  a service without `WorkingDirectory=`, `/` under the system manager and the
  user's home under a user's, and a process's own working directory. A
  relative path in a cron job, in a unit every user's manager runs, or in a
  service that sets `WorkingDirectory=`, is one NAILS cannot tell about. An
  `ExecStart=` is read as systemd reads it, an escape systemd does not know
  keeping its backslash.
- **The volume.** The hidden root where its links lead, and every other mount
  of the filesystem mounted there. updatedb skips it when a `PRUNEPATHS` entry
  is exactly one of the directories from the scan root down to it (`/mnt` or
  `/mnt/data` skip `/mnt/data`, `/mnt/` skips nothing), when a `PRUNENAMES`
  entry is the name of one of them below the scan root, when a `PRUNEFS` entry
  is, in any ASCII case, the type of a filesystem mounted on the way below the
  scan root where the device changes, or when the scan starts elsewhere.
  `PRUNE_BIND_MOUNTS` does not count: a volume mounted from its device is no
  bind mount.

It does not see:

- a script that a service or a cron job runs by its name and that runs
  updatedb itself;
- a service another unit pulls in with `Wants=` or `Requires=` in its own
  file, or that a socket, a udev rule or a target starts;
- `at` and `batch` jobs, which it does not read;
- a user's timer started with `systemctl --user start` and not enabled, as no
  user's manager is asked what it runs, and a user's updatedb running now
  other than by its process.

The check writes nothing. It opens each file it reads with `O_NOATIME`, so run
as root it changes none of their access times (an unprivileged `nails check`
cannot ask for that, and the links a lookup follows still get theirs), and it
reads no file that a link leads onto the hidden volume. It runs `systemctl
list-units`. Run as root, every program NAILS starts runs in a mount namespace
of its own whose every mount is `noatime`, so neither `systemctl` nor what it
loads gets a new access time; started by an unprivileged `nails check`, it
can update the access time of `systemctl` and the libraries it loads, at most
once a day under the default `relatime`.

Make updatedb skip the directory the volume is mounted in long before you use
the volume again, since a change made just before a session dates it, and keep
the volume locked until then:

- On NixOS, leave `services.locate` disabled, or add the directory:

  ```nix
  services.locate.prunePaths = lib.mkOptionDefault [ "/mnt" ];
  ```

  `lib.mkOptionDefault` adds to the default list, and only while no other
  definition sets the option; a plain list replaces the default, and `/tmp`,
  `/nix/store` and the rest of it are then indexed. Where the configuration
  sets `services.locate.prunePaths` itself, the check sees a list other than
  the default and says to add `/mnt` to that list. Another definition joins it
  only at the same priority: a plain list joins a plain list, replaces one set
  with `lib.mkDefault` or `lib.mkOptionDefault`, and is dropped beside one set
  with `lib.mkForce`. A configuration that sets exactly the default list looks
  like none to the check, whose `lib.mkOptionDefault` line then does nothing:
  add `/mnt` to that list. The line names
  `/mnt`, not the mount point `/mnt/data`, so the `suspicious-nails-reference`
  check does not refuse it; a mount of the volume below its root is pruned
  with it. For a volume mounted right below `/`, leave `services.locate`
  disabled: an entry that skips it would name its mount point.
- On Debian, Ubuntu and Fedora, add the directory to `PRUNEPATHS` in
  `/etc/updatedb.conf`, or stop what starts updatedb: mask and stop the timer
  with `sudo systemctl mask --now plocate-updatedb.timer` (a mask alone leaves
  a running timer running), mask a service that is enabled itself, stop a
  transient timer, remove the cron job. The check names each one it finds.
  With the timer masked and `PRUNEPATHS` as it was, the check still warns,
  since a run by hand indexes the volume. A run that reads another file with
  `--config-file`, or replaces the list with its own options, needs the
  directory there.

The check cannot see a run that already happened. A database written while the
volume was mounted lists the volume's files until updatedb runs again with the
volume locked.

## Nix on the decoy

On every distribution but NixOS, install Nix inside a hidden session, never on
the decoy. Inside a session everything the installer and Nix write lands on the
hidden volume: the store under `/nix`, the installer's files in `/etc`, the
build users in the session's copy of `/etc/passwd`. A Nix installed on the
decoy writes to the decoy disk instead, and so does everything it installs or
builds there: each store path is named after its package and recorded in the
store's database, and the installer adds a daemon, build users and shell hooks
to the decoy's own files. On NixOS, Nix is the system's package manager, and
none of this applies.

The `decoy-nix-trace` check warns when a decoy that is not NixOS holds what a
Nix install leaves behind. It looks for:

- `/nix`, whatever it is: a directory, even an empty one, a file, or a link,
  even one to nothing;
- `nix-daemon.service` and `nix-daemon.socket` in `/etc/systemd/system`,
  `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system` and
  `/lib/systemd/system`, a link to one in a `.wants`, `.requires` or
  `.upholds` directory of `/etc/systemd/system`, a drop-in directory for one
  there, and `/etc/tmpfiles.d/nix-daemon.conf`;
- `/etc/nix`, and a `nix` command in `/usr/bin`, where a distribution's
  package puts it, or in `/usr/local/bin`;
- the `nixbld` group in `/etc/group` and `/etc/gshadow`, and the build users
  in `/etc/passwd` and `/etc/shadow`: `nixbld` or `_nixbld` followed by a
  number, and in `/etc/passwd` any user whose group is `nixbld`. It looks in
  `/etc/group-`, `/etc/gshadow-`, `/etc/passwd-` and `/etc/shadow-` as well,
  the copy of each file that shadow-utils keeps as it was before its last
  change: after `userdel` and `groupdel` remove the build users and the group,
  these copies still name the group and the last user removed;
- the shell hooks: `/etc/profile.d/nix.sh` and `nix-daemon.sh`,
  `conf.d/nix.fish` in `/etc/fish`, `/usr/local/etc/fish`,
  `/opt/homebrew/etc/fish` and `/opt/local/etc/fish`, a line naming
  `/nix/var/nix/profiles/` or `.nix-profile/etc/profile.d/` in `/etc/bashrc`,
  `/etc/bash.bashrc`, `/etc/profile`, `/etc/zshrc` or `/etc/zsh/zshrc`, and the
  copy the installer keeps of each of these files but `/etc/profile`, and of
  `/etc/profile.d/nix.sh`, with `.backup-before-nix` added to its name;
- in `/root` and in each home `/etc/passwd` names: `.nix-profile`,
  `.nix-defexpr`, `.nix-channels`, `.local/state/nix`, `.local/share/nix`,
  `.cache/nix`, `.config/nix` and `.config/fish/conf.d/nix.fish`, and such a
  line in `.bash_profile`, `.bash_login`, `.profile`, `.bashrc`, `.zshenv` or
  `.zshrc`, where the single-user installer adds its hook.

It names each one it finds and never refuses, since the decoy may need Nix for
itself. Where it cannot look up a path or read a file, the warning says so, so
a decoy it could not see never passes: run `check` with sudo, which the shadow
files and their copies need in any case. On NixOS it passes. Inside a hidden
session it is skipped, because `/` shows the session's own files there, its own
Nix among them.

It does not look into a home that lies on the hidden volume, as `/etc/passwd`
names it or where its links lead.

The check writes nothing, and mounts nothing but in the one case below. It
opens each file it reads with `O_NOATIME`, so run as root it changes none of
their access times (an unprivileged `nails check` cannot ask for that, and the
links a lookup follows still get theirs), and it reads no file that a link
leads onto the hidden volume. As the other checks that look into the homes and `/usr/local` do, it
makes no lookup that would mount an automount point that nothing is mounted on
yet ([What `check` touches](operator-guide.md#what-check-touches)): the
warning names the path, or the home, and the automount point instead, and
once something is mounted there, the check looks it up. A name of an indirect
map, such as a home, whose mount expires while the check runs can be mounted
again by its own reading of the way there. Where it cannot read the mount table, it looks up
nothing and says so.

When it warns, use the decoy's Nix only for what the decoy itself needs, and
install the hidden session's software inside a hidden session. If the decoy
does not need Nix, remove it and the traces the check lists long before the
next session, as the uninstall steps of the installer you used describe. Nix's
own steps remove the build users and the group with `userdel` and `groupdel`,
which leave them in the copies `/etc/passwd-`, `/etc/shadow-`, `/etc/group-`
and `/etc/gshadow-`: the check names each copy until a later change to its file
replaces it, or you copy the file over it. What Nix wrote to the decoy disk
while it was there can stay readable after it is removed, in the filesystem's
journal and in unallocated blocks, as any deleted file can.

The check reads neither the store's database nor what the store holds, and it
does not look for a Nix installed anywhere else, such as a store at another
path or a `nix` binary in a user's own directories.

The distribution test `debian-13-nix-trace` shows both sides on Debian 13. It
installs Nix in a hidden session with Nix's multi-user installer, from the
contents of a release tarball that it builds as Nix builds its own, and uses it
to write to the store, through a build as a build user among other ways. After
the way back the check reports what it reported before the session, and an
image of the decoy's disk shows none of the marks the test looks for: the
session's store writes, the installer's files, the names of the store paths it
copies and three of the lines it writes. Installed the same way on the decoy,
Nix is named by the check, each path it looks for that the install left
included, and the image shows the store and those three lines
([details](../nix/e2e-tests/README.md#the-nix-scenario)).

## Session-time records

Some records do not hold what the session did, only that the machine was
running. An examiner compares them with the decoy's own logs, and unexplained
uptime points to use the decoy does not account for.

- **The timesyncd clock stamp.** `systemd-timesyncd` touches
  `/var/lib/systemd/timesync/clock` at each sync and at shutdown. The session's
  touches go to the upper, but the decoy's own shutdown before the session and
  its start after it stamp the decoy copy.
- **chrony's drift and clock files.** A decoy that runs chrony instead (the
  default on Fedora, and on Ubuntu installed since 25.10, 26.04 among them)
  rewrites its measured drift and real-time-clock offset under
  `/var/lib/chrony` periodically and at shutdown, which dates the decoy's runs
  the same way. A NixOS decoy runs it when `services.chrony` is enabled.
- **Persistent timer stamps.** Timers with `Persistent=true` record their last
  run under `/var/lib/systemd/timers`. Runs during the session land in the
  upper. A timer that came due during the session catches up right after the
  way back, when the decoy's PID 1 starts again, so its stamp and what its unit
  writes on the decoy disk carry the time of the way back.
- **SMART power-on hours.** The drive counts the hours it is powered, in
  firmware. No software can change or hide this; a decoy that is used normally
  keeps its logged uptime plausible.

If `/var` is on a wiped-on-boot tmpfs, the first three are wiped at every boot
anyway. `verify` reports their timestamps as notes, so you can see what an
examiner would see.

## Attaching the drive

The routine is to attach the drive that holds the hidden volume, unlock the
volume from a terminal with `cryptsetup open`, mount it at the hidden root and
activate. A desktop that mounts drives by itself can mount the unlocked
filesystem a second time: gnome-shell through gvfs and udisks2, KDE Plasma's
Device Auto-Mount once it is turned on, and udiskie mount a new filesystem under
`/media/<user>/` on Debian and Ubuntu, and under `/run/media/<user>/` on most
other distributions, in a directory named after the filesystem's label or UUID.
While it is mounted there, the decoy's desktop reaches the hidden files. On
Debian and Ubuntu that directory is made on the decoy's root filesystem, and
its name can stay there after the directory is gone, in the filesystem's
journal or in the blocks of `/media/<user>`.

Whether a desktop mounts a mapping that `cryptsetup` opened, rather than one it
unlocked itself, depends on the desktop and its release, and is not verified
for GNOME or KDE Plasma. udiskie does: in the `routine-automount` VM test,
where it runs as a root service, it mounted the mapping that `cryptsetup`
opened on a USB stick at `/run/media/root/<UUID>` less than two seconds after
the mapping appeared, sooner than a person types the mount line. The test
records what udiskie does in each run.

NAILS cannot keep a desktop from doing this, and it changes no setting of the
decoy. Instead `check` and activation refuse, with no flag to lift it, while the
volume's filesystem is also mounted at another place in the decoy's mount table,
the one `findmnt` lists (`hidden-volume`, exit 4). Every mount there that the
table shows with the device number of the mount at the hidden root counts, a
bind of a folder of it and another btrfs subvolume of it included, and so does a
mount of it through another loop device over the container file the volume is
opened from or over the image it is in, as a disk image mounter can set up when
that file is opened from a file manager, which the mount table shows with
another device number. A second loop device over that file that nothing is
mounted from is not refused: close what is open on it and detach it (`sudo
cryptsetup close`, `sudo losetup -d`), and open the volume's file only from a
terminal. Neither is a second mapping of the volume made by hand through
device-mapper over a device it is stored on, which shows its filesystem under
yet another device number. A mount made in another mount namespace, such as a
container's, is not in that table and is not seen. The refusal names each other
mount point and how to unmount it, such as `sudo umount /media/alice/data`, and
for a mount that a later mount hides, the mount over it, which has to go first.
A bind of the volume at the hidden root itself is no second mount, and neither
is one below a next root mounted at `/run/nextroot`, where an activation binds
the volume (`session-state` refuses while one is mounted).

A hidden root on a filesystem the decoy uses, accepted with
`--allow-decoy-storage`, is judged as well, with two kinds of mounts left out.
One is the decoy's own mounts of that filesystem: the one at `/`, and one that a
line of `/etc/fstab` makes. That is a line for that mount point, no FUSE line,
whose program makes a mount of its own, that names the mount's device (for a ZFS
dataset, the dataset) and mounts what the mount shows: the filesystem's top, or
the btrfs subvolume its `subvol=` or `subvolid=` names (with both, the one both
name), as the mount table shows that subvolume's path and id, but never a folder
bound there by hand. Or it is a bind line, whatever type it gives, whose source,
read as it is written, lies on another of the decoy's own mounts of that
filesystem, and the mount shows that source's folder; a source NAILS cannot
tell, such as one with a symbolic link in it (see below), makes none, and
neither does a line that is not plain (see below). `_netdev` makes no
difference. A line whose `subvolid=` is no number makes no mount of the decoy's,
and neither does a line with `subvolid=` for a mount whose id the mount table
does not show, nor one that gives `subvol=` or `subvolid=` twice or a `subvol=`
path with `..` in it. The other is a mount that shows none of the root's folder,
such as NixOS's read-only bind of `/nix/store` beside a bind of a folder of `/`,
or another btrfs subvolume. So the `hidden-volume` check passes a bind of a
folder of `/`, or a subvolume of a filesystem the fstab mounts, with the flag's
warning, while a separate drive also mounted at `/srv` by hand, where no line of
the fstab mounts it, is refused with `sudo umount /srv`. One that a line of the
fstab mounts at `/srv` passes it with the flag's warning.

For a root that is a folder or a btrfs subvolume of such a filesystem, the
`backend-entries` check lets be the decoy's own fstab lines that its boot
mounted at `/` or at a system folder for another part of that filesystem: lines
the boot mounts (no `noauto`, read as systemd reads it, and only options NAILS
reads, see below) for `/`, `/usr`, `/var`, `/home`, `/srv`, `/boot`, `/efi`,
`/boot/efi`, `/nix` and `/opt`, for a folder below `/var`, such as the
`/var/log` and `/var/cache/pacman/pkg` of archinstall's default btrfs layout,
and for `/.snapshots`, unless the hidden root is that folder or lies above it,
that name a device of the filesystem and mount its top or, on btrfs, a subvolume
above or beside the root's, as their `subvol=` names it or as the mount table
shows the subvolume their `subvolid=` names. The mount of such a line has to be
there: the mount the mount table shows at its folder is of that filesystem and
shows what the line names. NAILS reads what that mount shows, so a mount made
there by hand that shows the same counts as the line's own, and it reads a btrfs
line with neither `subvol=` nor `subvolid=` as one for the filesystem's top.
While the decoy mounts another part of that filesystem at `/`, by its mount
there, or by such a line, the check also lets be the crypttab lines its boot
opens for the device the filesystem lies on: a line whose mapping the filesystem
lies on, one named as such a mapping, or one that opens a device below the one
the filesystem is mounted from, as the line that unlocks an encrypted decoy's
root does, where the line opens that device as the mapping it makes is open now:
that mapping is a LUKS one, `systemd-cryptsetup` opens the line as LUKS, and the
line gives neither `swap` nor `tmp`. So `backend-entries` passes a bind of a
folder of `/`, or a subvolume beside the fstab's `/home`, as well, on an
encrypted decoy too, such as Debian's or Ubuntu's LUKS root, with LVM or
without, or Fedora's btrfs on LUKS. A `noauto` crypttab line, which
`cryptsetup.target` does not pull in, still fails the check, and so do one with
`tcrypt-hidden`, one for any other device, such as one that would open a volume
on the device the filesystem is mounted from, and one that opens the device
otherwise than its mapping is open: in plain mode, as a TrueCrypt or BitLocker
volume, or with `swap`, `tmp` or `tmp=`, for which systemd's crypttab generator
has `systemd-makefs` make swap or a filesystem on the mapping wherever it finds
none (see below). So does the decoy's own crypttab line where its key file or
header lies in the root's folder, or where the device the boot mounts for one of
them is one that filesystem lies on (see below). On NixOS,
`suspicious-nails-reference` still refuses such a root while the decoy's
`/etc/nixos` names the device of its filesystem, as the
`hardware-configuration.nix` of most installs does for every filesystem it
lists, and it refuses a line there that names the root's own folder or
subvolume (see [NixOS](#nixos)).

Every other line for that filesystem still fails `backend-entries`: a line for
any other folder, such as `/pool` or `/home/u`, since it may name the hidden
drive's disk; a line that mounts the volume itself, as any line does for a root
that is the whole filesystem (the separate drive that the fstab mounts at
`/srv`, say) and as one for the root's own subvolume or a subvolume inside it
does; a line whose mount is not there, since nothing then shows that the decoy
uses that filesystem, such as the line for `/srv` of a separate drive that is
mounted nowhere but at a folder bound at the root, as after it was plugged in,
or a line whose automount nothing has reached yet; and a btrfs line whose
subvolume cannot be told, such as one that gives `subvol=` or `subvolid=` twice
(btrfs takes the last) or a `subvol=` path with `..` in it. A line whose mount
shows something else than the line names, such as one whose `subvol=` is a link,
is no line whose mount is there, and neither is a btrfs line with neither option
whose mount shows another subvolume than the top, as for a filesystem whose
default subvolume is not its top. An fstab bind line whose source, as it is
written, lies in the volume, at the root's folder or inside it as the mount that
holds the source shows it, mounts the volume as well, and fails too, whatever
type it gives, and so does a swap or image line whose file lies there. So does
every crypttab line for a root that is the whole filesystem, and one for a
filesystem that the decoy mounts neither at `/` nor at a system folder, such as
an encrypted drive whose fstab line is for `/backup` or whose line for `/srv` is
not mounted. A line that names another device of a btrfs filesystem of several
devices counts as one for that filesystem. The check says to keep a line the
boot mounts (no `noauto`) for `/` or a system folder, which the decoy's own boot
needs, a line for another folder that mounts the filesystem a folder or
subvolume root is part of, and a crypttab line, whatever its options, that opens
the device such a line mounts or that one of the decoy's own filesystems lies
on, and to put the hidden root on storage of its own instead. For a `noauto`
fstab line, and for an fstab line for another folder that mounts the volume
itself, it says to remove the line.

NAILS reads only plain lines of the decoy's fstab, whose fields it splits and
decodes as `libmount` and systemd do. Like `libmount`, it skips only spaces and
tabs before a `#`, so a line that starts with other white space before a `#`,
such as a vertical tab or a no-break space, is no comment. A line is not plain
that holds a control character other than a tab, or white space other than a
space or a tab; whose first field or mount point holds a backslash that begins
none of the escapes `\040`, `\011`, `\012` and `\134` (a space, a tab, a newline
and a backslash), such as `/data/\170`; whose type or options hold a backslash,
such as `bin\144`, which `libmount` reads as `bind`; whose type is a list that
NAILS does not read, such as `ext4,nfs`; or whose first field is neither an absolute path nor a `UUID=`,
`LABEL=`, `PARTUUID=` or `PARTLABEL=` tag, such as `dev/mapper/data`, which
`mount` looks up from the folder it runs in, or an `ID=` tag, which `libmount`
looks up in `/dev/disk/by-id` and NAILS does not. Such a first field is plain
only for a line of a RAM, kernel, host-share, network, overlay or ZFS
filesystem that is no bind line, such as `tmpfs`, `server:/export` or
`rpool/data`. Nor is a line plain, other than a bind line or a line of such a
filesystem, whose first field leads into `/dev` as it is written but does not
start with `/dev/` or holds a `..`, such as `//dev/sdb` or `/dev/../dev/sdb`:
`mount` opens `/dev/sdb` for both, and NAILS reads a device only by its own
path in `/dev` or by a tag. A bind line is one with a `bind` or `rbind` option,
with a value too: `libmount` reads `bind=x` as `bind`, whatever the type.

`mount` tries each type of a list in turn, on the same source with the same
options, so NAILS reads a list where each of these mounts is one it reads: every
type in it is `btrfs`, `exfat`, `ext2`, `ext3`, `ext4`, `f2fs`, `iso9660`,
`msdos`, `ntfs3`, `udf`, `vfat` or `xfs`, and the line is no bind line and names
a device by its path in `/dev` or by a `UUID=`, `LABEL=`, `PARTUUID=` or
`PARTLABEL=` tag. It judges such a line by the device it names, as it judges a
line of one of those types, and of its options reads only those of every type,
such as `noauto`, `user` or `nofail`. Debian's installer writes
`/dev/sr0 /media/cdrom0 udf,iso9660 user,noauto 0 0` for the optical drive of a
system installed from a CD, a DVD or an ISO, which passes. A list is not plain
with another type, such as `ext4,nfs`, with an empty type, on a bind line or on
a line for a file, and neither is a list line with an option of one of its
filesystems, such as `uid=1000`.

NAILS reads only the options it lists, each in the forms it lists, and of every
line of local storage every option has to be on its lists: a bind line of any
type, a swap line, and a line of any other type but a RAM, kernel, host-share,
network or overlay filesystem's and that of a FUSE program that takes a remote
source. An option is named by the part before its first `=`, as systemd's fstab
generator and `libmount` name it. The lists live in
`nails-base/src/hidden_root/separation/known.rs`, which says why each entry is
harmless: it names no device, no path and no other part of the filesystem, and
does not change whether the boot mounts the line. They hold the generic flags
(`defaults`, `ro`, `rw`, `exec`, `noexec`, `suid`, `nosuid`, `dev`, `nodev`,
`sync`, `async`, `dirsync`), the atime family (`atime`, `noatime`, `diratime`,
`nodiratime`, `relatime`, `norelatime`, `strictatime`, `nostrictatime`,
`lazytime`, `nolazytime`), `nofail`, `_netdev`, `user`, `users`, `owner`,
`group` and their `no` forms, `comment=` and `x-gvfs-*`,
`x-systemd.device-timeout=`, `x-systemd.mount-timeout=` and
`x-systemd.idle-timeout=`, `x-systemd.automount`, `x-systemd.makefs`,
`x-systemd.growfs`, `x-initrd.mount` and `X-mount.mkdir`, and the options of
btrfs, ext2 to ext4, XFS, F2FS, FAT, exFAT, NTFS, swap, FUSE and ZFS lines that
stock lines carry, such as `subvol=`, `subvolid=`, `compress=`, `space_cache=`,
`ssd`, `discard`, `errors=`, `commit=`, `uid=`, `umask=` and `shortname=`, each
only on a line of its own filesystem: `errors=` on a btrfs line, which btrfs
refuses, is none NAILS reads. NAILS reads a flag only alone: one given with a
value, such as `nofail=1`, is not plain. It reads `noauto` and `auto`,
`x-systemd.automount` and its older spelling `comment=systemd.automount`, and
`bind` and `rbind` by their names, given alone or with a value, as systemd's
fstab generator reads them: systemd 260.5 reads `noauto=1` and `auto,noauto=` as
`noauto`, takes the last of `noauto` and `auto`, so that `noauto,auto=0` is
mounted at boot, and makes an automount for `x-systemd.automount=0`. It mounts a
line for `/` or `/usr` whatever `noauto` says, and NAILS reads such a line as
one the boot mounts. NAILS reads `x-systemd.wanted-by=` and
`x-systemd.required-by=` only with `local-fs.target`, which pulls the line in as
without them, and alone, which systemd ignores: one that names another unit has
systemd link the line into that unit in place of `local-fs.target`, so the boot
mounts the line only if that unit starts, and one that names none links it to a
unit named by nothing. Each of these is not plain, and so is `X-mount.subdir=`,
which has `libmount` mount a folder of the filesystem in place of what the line
names, and `subvol` or `subvolid` with no value, which btrfs does not mount as
NAILS would read it. `loop` has `libmount` 2.42.4 set up a loop device for the
line's source whatever that source is, so on a line for a device it mounts that
device's filesystem a second time, through a new loop device, as another
instance of it. NAILS reads `loop` only alone, on a line whose first field is
the path of an image or a swap file, which it reads as that line's source (see
below), and no bind or FUSE line: on any other line, such as the decoy's own
line for `/home` with `loop`, it is not plain.

Of every line, an option whose value names a path or a device is read as a
line's source is read, where NAILS knows the option: ext4's `journal_path=` and
`journal_dev=`, a device by its number as the kernel decodes it, XFS's `logdev=`
and `rtdev=` and btrfs's `device=`, which the filesystem opens and writes to,
`x-systemd.requires-mounts-for=` and `x-systemd.wants-mounts-for=`, whose mounts
systemd makes first, cifs's `credentials=`, a file `mount.cifs` reads, and an
overlay's `lowerdir=`, `upperdir=` and `workdir=`, the folders it is made of.
NAILS reads a device's path in `/dev` there as it reads a line's first field,
through its links only while they stay in `/dev`: ext4 opened the
`journal_path=` device through a symbolic link, through `/dev/./` and through a
doubled `/` (util-linux 2.42.4, kernel 6.8), so a udev link such as
`/dev/disk/by-id/…`, a link in `/dev/block`, a volume group's link such as
`/dev/vg0/data` and such a path name the device they lead to. A path
`/dev/block/<major>:<minor>` that leads to no block device now, as before udev
has made that link, names the device with that number, as it does at boot, in
any field of a line. A device the volume is stored on makes the line fail, with
the flag too, unless it is one of the filesystem the line mounts itself, as
`device=` names one of a btrfs filesystem of several devices, and so does a path
that lies in the volume, at the root's folder or inside it, or whose place NAILS
cannot tell (see below). The options that have the boot open the device they
name for writing, `journal_path=`, `journal_dev=`, `logdev=`, `rtdev=` and
`device=`, and a crypttab line's `tpm2-device=` and `fido2-device=` (see below),
fail the line on any other device of the hidden drive as well: its whole disk, a
partition of it beside the volume's, or a device stacked on one of these, such
as a mapping or an image file there, since the boot would write to that drive.
Such a value has to be an absolute path, each of `lowerdir=`'s paths apart by
`:` too, and that of `journal_dev=` a number: any other form is not plain. An
option NAILS does not know whose value may name a path or a device, one that is
absolute, a tag, or that holds a `/` or a `:` as a `driver:param` form such as
`cmd:/bin/prog` does, makes a line of any type not plain, such as sshfs's
`IdentityFile=/root/.ssh/id`. A line that is not plain in any of these ways
fails `backend-entries` with the flag or without it, the check names the options
NAILS does not read as the line gives them, and the claims count the line as one
the boot mounts. Options in quotes, inside which `libmount` keeps a comma in one
option's value, are not plain either.

A line with `x-systemd.makefs`, a mount or a swap line, fails the same way on
any device of the hidden drive it names itself: systemd's fstab generator has
`systemd-makefs` format the line's own device wherever it finds no filesystem
there, and it probes for filesystems only, so a whole disk with a partition
table and nothing at its own start looks empty to it (systemd 262's
`systemd-makefs ext4` formatted such a disk, and its partition table and the
files of its partition were gone). That holds for the whole disk by any of its
names, a partition of it, the one beside the volume's too, and a device stacked
on one of these, such as a loop device over it, and for a `noauto` line too,
which a unit can pull in. A line with it for a device the volume is stored on
fails as one that mounts that device, and so the decoy's own line for the
filesystem a root accepted with `--allow-decoy-storage` lies in stays its own
with `x-systemd.makefs` too, as NixOS writes it for `autoFormat`, since that
device holds the filesystem. So does a device a filesystem is mounted from while
the check runs, which `systemd-makefs` finds there and leaves as it is, so a
line with it for such a device passes, such as the decoy's own line for the
filesystem a container file the root is opened from lies in.

A FUSE line that is no bind line is read as `mount.fuse` reads it. Of the type
`fuse`, its first field names a program and, after the first `#`, the source
that program gets, such as `sshfs#user@host:/` or `fuse2fs#/dev/sdb1`; of a type
`fuse.<program>`, such as `fuse.bindfs`, its whole first field is that source.
NAILS judges the source as it judges any line's first field: a device by its
path or one of those tags, and a path, such as the folder `bindfs` mounts or
the image file `fuse2fs` reads, as it is written. A source that is neither an
absolute path nor such a tag, or a `fuse` line with no `#`, whose program gets
no source, is not plain, unless the program is one that takes a remote source
by it: `sshfs`, `s3fs`, `goofys`, `gcsfuse`, `ceph` and `vmhgfs-fuse`, and
`rclone` for a remote's name, `remote:path`, as it reads `srv/x` and
`:local:/srv/x` as folders of this computer. A `#` in the first field of a line
of any other type that begins with `fuse` is not plain either: `mount.fuse3`
splits a `fuse3` line's first field as it splits a `fuse` line's, and the
program of a `fuse.<program>` line gets the `#` with the rest.

`mount.fuse` runs the program through `/bin/sh`, from wherever its path leads:
the part of a `fuse` line's first field before the `#`, such as
`/srv/x/prog#/tmp/y`, or the `<program>` of a `fuse.<program>` type, such as
`fuse./srv/x/prog`, and of a `fuseblk.<program>` type, which `mount.fuse` reads
the same way. NAILS reads a program named by an absolute path as it reads a
bind line's source, with no link followed (see below): one that lies in the
volume, at the root's folder or inside it, makes the line fail, and so does one
whose path NAILS cannot tell. A program named by a path that is not absolute,
which `/bin/sh` runs from the folder `mount` runs in, is not plain, and neither
is a type such as `fuse3./srv/x/prog`, which `mount.fuse3` runs as a path from
that folder, as it is written. A program named alone, such as `sshfs` or
`bindfs`, is the one `PATH` finds, as for every other program the boot runs. A
line of the type `fuse3` or `fuseblk` names its program by its whole first
field, which NAILS reads as any line's first field.

Each fstab line that is not plain fails `backend-entries`, with the flag or
without it, as one that may mount the volume: the check names what it could not
read, and the options it does not read as the line gives them, and says to write
the line plainly.

NAILS reads only plain lines of the decoy's crypttab as well. systemd's crypttab
generator keeps the quotes and the backslashes of a field and writes the field
into the command that opens the volume, which reads them as quotes and escapes,
so that it opens `/dev/sdb` for the source `'/dev/sdb'`. It also ends a line at
a lone carriage return or a NUL, and the command opens a relative source from
`/`. So a crypttab line is not plain that holds a control character other than a
tab, or white space other than a space or a tab, or a quote or a backslash in
one of the four fields systemd reads, or whose source is neither an absolute
path nor a `UUID=`, `LABEL=`, `PARTUUID=` or `PARTLABEL=` tag, or leads into
`/dev` as it is written but does not start with `/dev/` or holds a `..`, such as
`//dev/sdb`, or that gives an option NAILS does not list, or lists in another
form. The crypttab list, also in `known.rs`, holds the options the decoy's own
root lines carry on stock installs and their like: the formats (`luks`, `plain`,
`bitlk` and the TrueCrypt ones), `discard`, `swap`, `tmp`, `nofail`, `_netdev`,
`noauto`, `auto`, `x-initrd.attach`, Debian's `initramfs`, `readonly`, the
cipher, sizes and offsets in the source, the key slot, key file size and offset
and `keyfile-erase`, the crypt workers, and how often, how long and how the boot
asks for the passphrase or token (`tries=`, `timeout=`, `keyfile-timeout=`,
`password-echo=`, `headless`, `token-timeout=`, `try-empty-password`,
`tpm2-pcrs=`), besides the options that name a file or a device (see below).
Each such line fails `backend-entries`, with the flag or without it, as one that
may open the volume, the line that unlocks the decoy's own root too, and the
check says to write it plainly.

Of a plain crypttab line, NAILS reads the name, the source, the key file and the
`header=` options with what the boot mounts for them, the `tcrypt-keyfile=`
options (see below), `noauto` and `auto` by their names as in the fstab, the
TrueCrypt options, and how `systemd-cryptsetup` opens the line, as it reads the
options in their order: the last option that sets a type wins, so that systemd
260.5 read `luks,discard,swap` as plain dm-crypt and `swap,luks` as LUKS.
`luks`, `key-slot=` and `keyslot=` set LUKS, `header=` sets it unless the type
is TrueCrypt, `plain`, `swap`, `tmp` and `tmp=` set plain dm-crypt, `bitlk`
BitLocker, and `tcrypt`, its other forms and `tcrypt-keyfile=` TrueCrypt, and a
line that sets none is opened as LUKS. For `swap`, `tmp` and `tmp=`, whatever
their order, systemd's crypttab generator also has `systemd-makefs` make swap or
a filesystem on the mapping wherever it finds none. Such a line, one opened in
plain mode, which checks no header, so that whatever the boot writes to its
mapping lands on its source at the offset the line gives, as `systemd-makefs`
does for an fstab line with `x-systemd.makefs` for that mapping, and one with a
`header=`, of any type, which loads its header from elsewhere and so checks
nothing on its source either, each fail on any device of the hidden drive, as a
write option does (see above): its whole disk by any of its names, a partition
of it, the one beside the volume's too, and a device stacked on one of these,
such as a loop device over it, a `noauto` line too, with the flag or without it.
For a root on the decoy's own disk, one that the flag accepted or one in a
container or image file on a filesystem the decoy uses, that disk is the hidden
drive, so a random-key swap line for another partition of it fails as well. With
the flag, the decoy's own line is let be only where its mapping is a LUKS one,
which it opens as LUKS with neither `swap` nor `tmp` (see above). It reads a
source that is a tag, or a path that starts with `/dev/` and holds no `..`, as
the name of a device. `systemd-cryptsetup` opens any other source through the
links in it, and a regular file, a container, through a loop device, so NAILS
reads that source as the path of a file, as it reads the path of an image file
in the fstab (see below): a container that lies in the volume, at the root's
folder or inside it, makes the line fail, and so does a source whose path NAILS
cannot tell, such as a link to the volume's drive or a device node outside
`/dev`, with the flag or without it. So does the file the volume itself is
stored in, which a loop device of the root's stack reads, the container file it
is opened from or the image it is in: systemd 260.5's crypttab generator makes a
unit for `vault2 /home/op/vault.img`, and with the root opened from that file
the `systemd-cryptsetup` of systemd 262 attached it through a second loop
device, with a second mapping that showed the hidden files. NAILS knows that
file by the path the loop driver shows for it and by its device and inode as the
driver recorded them, which one `stat` of the line's path, read with no link
followed, gives, so a path written with `..`, a hard link and a path through
another mount of the same folder of its filesystem, a bind say, name it too. A
path through a FUSE view of its folder, such as one `bindfs` makes, or through
an overlay over it, shows the device and inode of that view's own filesystem,
and NAILS does not match it (see below). Where the driver's record cannot
be read, which takes root, whether a file that is there is that one cannot be
told, and the line fails as one whose path cannot be told. Another loop device
over that file, named by its path in `/dev`, is a device the volume is stored
on. NAILS follows a device's path in `/dev` that no block device answers to,
written as that path or as a tag whose link udev makes in `/dev/disk`, through
its links only while they stay in `/dev`: a link that leads out of it, as one
that a `tmpfiles.d` line makes at boot can, is not followed, so NAILS looks up
nothing past `/dev`, and the line's path cannot be told, in the fstab as well.
One that leads nowhere, as for a drive that is not plugged in, names nothing
here.

`systemd-cryptsetup` reads a line's key file, its `header=` and its
`tcrypt-keyfile=` files where their paths lead, a device's path in `/dev` as
that device, opens its `tpm2-device=` and `fido2-device=` and writes TPM2 or
FIDO2 commands to them (systemd 260.5 wrote TPM commands to the first bytes of a
file named so), and reads its `tpm2-signature=` and `tpm2-pcrlock=` files.
systemd's crypttab generator splits the key field and a `header=` at the last
`:` when what follows is an absolute path or one of those tags, such as
`/key:/dev/sdb` or `none:UUID=…`: it mounts that device before it opens the
line, read-only for a key file and read-write for a header, and reads the file
at the path before the `:` on it. NAILS reads each of these devices and files,
where it is an absolute path or a tag, as it reads a line's source: a device the
volume is stored on, or a file that lies in the volume, at the root's folder or
inside it, makes the line fail, the decoy's own line with the flag too, and so
does one whose path NAILS cannot tell. The device of a header, which the
generator mounts read-write ("LUKS2 recovery requires rw header access"), fails
the line on any device of the hidden drive as well, as a write option does, and
so does a device a `header=` names itself, such as `header=/dev/sdb2`, from
which `cryptsetup` loads the header and which it writes to where it repairs a
damaged copy of a LUKS2 header. NAILS reads a `tpm2-device=`, a `fido2-device=`,
a `tpm2-signature=` and a `tpm2-pcrlock=` so too, each of which has to be an
absolute path, and a `tpm2-device=` or a `fido2-device=`, which the boot opens
for writing, fails the line on any device of the hidden drive as well: on the
whole disk the volume's partition lies on, where `systemd-cryptsetup` would
write TPM commands into the disk's first bytes, on another partition of it, and
on a device stacked on one of these. `tpm2-device=auto` and `fido2-device=auto`,
which have `systemd-cryptsetup` find the TPM or FIDO2 device itself, and the
TPM's own node, such as `/dev/tpmrm0`, name no device of the drive, and any
other value, such as a `driver:param` form of `tpm2-device=` that loads a TPM
driver and can run a program (`cmd:…`), is not plain. A key file that is neither
an absolute path nor a tag, which systemd ignores, names nothing, and neither
does a `header=` that is neither an absolute path nor a tag, which
`systemd-cryptsetup` refuses. A line is not plain whose key file or header on a
device the boot mounts holds a `..`, which can lead out of that mount into this
computer's folders, whose key file or header leads into `/dev` as written but
does not start with `/dev/` or holds a `..`, or that gives `keyscript=`, a
program that Debian's initramfs hands the key field to and that reads it in its
own way. A key file elsewhere, `none`, `/dev/urandom` and a device of another
filesystem pass.

Some lines name the volume in a way `backend-entries` does not read, and it lets
them pass: a path to the container file or image the volume is stored in through
a FUSE view of its folder, such as one `bindfs` makes, or through an overlay
over that folder, which `systemd-cryptsetup` or `mount` would open through the
view, a FUSE program that takes its sources as a list of folders, as
mergerfs does, a network or remote source that this computer serves itself or
that a program's own configuration leads to one of its folders, a program named
alone, which `PATH` finds, an option NAILS does not know of a line of no local
storage whose value names a path without a `/` or a `:`, such as a file name,
which a program looks up from the folder it runs in, a key file that
`systemd-cryptsetup` finds by itself for a line whose key field is `none`, in
`/etc/cryptsetup-keys.d` or `/run/cryptsetup-keys.d`, and what the `luks.*` and
`rd.luks.*` options on the kernel command line open, or the keys and options
they give a line, an option that names a character device of the hidden drive,
such as a `tpm2-device=` for the drive's SCSI generic node (`/dev/sg1`), which
NAILS does not read as the drive, since it judges block devices only, and a
kernel name, such as `/dev/sdb`, which NAILS judges as the device that has that
name while the check runs, though the hidden drive can get it at another boot.
Keep such lines away from the hidden root, and name devices by their uuid or
label.

Every bind line is judged by its source, whatever type it gives, since `mount`
binds whatever the type says, `bind=x` too, and `_netdev`, which only has
systemd mount a line after the network, lets no line go: a device or swap line
for the volume's own mapping with `_netdev` fails as it does without it. Only a
line of a RAM, kernel, host-share, network or overlay filesystem that is no bind
line names no storage of this computer's. A swap file or an image file whose
path, as it is written, lies at the root's folder or inside it, as the mount
that holds it shows it, lies in the volume, and its line fails as a bind line
from there does. A line that names the file the volume is stored in, as its swap
or image file, what a FUSE program reads or a bind line's source, fails as one
that opens the volume (see the crypttab above): `mount` mounts such an image
line a second time, and the boot swaps on the file of a swap line, or formats
it for `x-systemd.makefs`.

NAILS does not follow symbolic links in the paths of the decoy's fstab and
crypttab: a bind line's source, the path of a swap file, an image file, what a
FUSE program reads or that program itself, and a crypttab source that is no tag
and no device's path in `/dev`, a crypttab line's key file, its header or a file
its boot mounts for one of these, and a path an option of a line names. It looks
at each part of such a path on its own, as the path is written, in the way
`lstat` does, so it reads no link, mounts nothing and changes no access time.
`mount`, `swapon`, `mount.fuse` and `systemd-cryptsetup` follow a link at boot,
so a line whose path has a link in any part has to name its real path instead.
So does a line whose path is a device node, outside `/dev` too, which a swap or
image line or a crypttab line uses as the device it is, a path with a part that
cannot be looked up, and one that crosses an automount point that nothing is
mounted on yet, which NAILS does not look past. A path that crosses the folder
of an fstab line while the mount that line makes is not there now cannot be told
either, since what lies there once systemd mounts it cannot be read: mount that
filesystem and run the check again. That holds for a `noauto` line too, which
systemd mounts once a bind line's source, a swap file or an image file below its
folder needs it, so a bind from a `noauto` disk needs that disk mounted for
`check` and activation. Each such line fails `backend-entries`, with the flag or
without it, as one that may mount the volume: the check says why, naming the
link, the device node or the folder where there is one, and says to write the
line with its real path. A path with no link in it, below mounts that are there,
is judged as it is written. A bind line whose source as written lies in the
volume fails whatever lies there, a link included, and for the second-mount rule
above a bind line whose path cannot be told, or that is not plain, makes no
mount of the decoy's own.

A root is refused as well when a mount that no fstab line makes shows its
folder, such as a bind of a folder of a `/home` or `/srv` partition that
systemd-gpt-auto-generator mounts, of ostree's `/sysroot`, or of a ZFS dataset
that ZFS mounts by its mountpoint property. The refusal then first says not to
unmount a mount this computer makes by itself but to use a volume of its own
instead, and only then how to unmount one made by hand. Do not unmount such a
mount: once a `/home` or `/srv` partition that no fstab line names is no
longer mounted, nothing shows the check that a root on it lies on this
computer's storage.

Choose a hidden root that lies neither at nor below either place of a bind of
a folder. systemd makes the mounts shared, so a bind that it mounts from
fstab, or that a person makes later, can pass a mount made at or below one of
its two places on to the other: with `/persist/mnt` bound at `/mnt`, the
volume mounted at `/mnt/data` is also mounted at `/persist/mnt/data`, and with
`/persist/home` bound at `/home`, a volume mounted at `/persist/home` is also
mounted at `/home`. That copy is a second mount, and unmounting it unmounts the
root as well.

Turn the automatic mounting of removable media off long before the next use,
so that the change is not dated next to a session, and unlock the drive from a
terminal, not from the desktop's prompt or file manager, which leave udisks2
state behind (see [udisks2 state](#udisks2-state)). The settings, which are not
verified for every release:

- **GNOME:** `gsettings set org.gnome.desktop.media-handling automount false`,
  run as the desktop user.
- **KDE Plasma:** System Settings, Device Auto-Mount: leave the automatic
  mounting of removable media off (Plasma's own default), for all devices and
  for each device it lists, on login and on attach. The device notifier then
  only offers to mount the drive. Do not take the offer.
- **udiskie:** start it with `--no-automount`, or not at all.

## Setup traces an examiner looks for

An examiner looks for traces of the setup as well as of a session: the backend's
headers and tooling, configuration that opens encrypted storage, and history
that names a container. `nails verify --offline --root <image> --examiner`
reports these on a decoy image mounted so that nothing writes to its disk (see
[Verifying the decoy](operator-guide.md#verifying-the-decoy)), grouped by what
an examiner would conclude from them. It reports only and changes nothing.

### LVM metadata archives

LVM writes a copy of a volume group's metadata to `/etc/lvm/archive` before
every change and to `/etc/lvm/backup` after it, with the command line, host name
and time. Running `pvcreate`, `vgcreate` or `lvchange` on the hidden backend from
the decoy records a volume group the decoy does not use. Do not run LVM tools on
the hidden backend from the decoy, or set `archive = 0` and `backup = 0` in the
decoy's `/etc/lvm/lvm.conf` before you ever do.

### udisks2 state

Unlocking or mounting the backend through udisks (a file manager, GNOME Disks,
`udisksctl`) leaves per-drive state under `/var/lib/udisks2` and asks the
keyring to remember passphrases. Unlock and mount the backend with `cryptsetup`
and `mount` from a shell instead.

### crypttab and fstab

An entry in `/etc/crypttab` or `/etc/fstab` for the hidden backend (a tcrypt or
VeraCrypt mapping, a loop-mounted container, an unexplained mapper name) tells an
examiner where to look. The decoy's own full-disk encryption legitimately has an
entry; the hidden backend never should. Open it by hand each time.

The `backend-entries` pre-flight check enforces this for the mounted hidden
volume: `nails check` and activation fail while a crypttab line opens it, a
device it is stored on or a container file in it, reads its key file or header
from one of these or mounts one for it, while a crypttab line with
`tcrypt-hidden` opens a device on the hidden volume's drive or one that cannot
be found, or while an fstab line mounts it, a folder of it or a device below it,
`noauto` lines and bind lines of any type included, or swaps on a file in it,
mounts an image file in it or names a FUSE program in it by its path, or while
an option of an fstab or crypttab line opens a device below it or names a path
in it, as ext4's `journal_path=`, an overlay's `upperdir=` or a crypttab line's
`tpm2-device=` can, or has the boot write to any device of the hidden drive, its
whole disk, a partition of it or a device stacked on one of these, as
`journal_path=` and `tpm2-device=` do, the header device of a
`header=<path>:<device>`, which the boot mounts read-write, and a device a
`header=` names itself, or as a line's own `x-systemd.makefs`, `swap`, `tmp`,
plain mode or `header=` does over the device the line names, or while a line
names the container file or image the volume is stored in, by its path or by
any path to the same file (a hard link, a bind of its folder), or while an fstab
or crypttab line names a path that NAILS cannot tell, which may lead to it, or
is not plain: NAILS reads only plain
lines, with only the options it lists, and follows no symbolic link in the path
of a bind line's source, a swap file, an image file, the file a FUSE program
reads or that program, a crypttab source that is no tag and no device's path in
`/dev`, a crypttab line's key file or header, or a path an option names, so such
a line has to be written plainly and name its real path (see [Attaching the
drive](#attaching-the-drive)). Where the hidden volume is a btrfs filesystem of
several devices, a line that names any of them, or a device below one, counts as
such a line. A TrueCrypt or VeraCrypt line that opens only another volume on the
same drive (an outer volume on another partition) warns, unless it has the boot
write over that drive as above. Remove such a line long before the next use,
since the decoy's configuration history can keep it. A line the decoy's own boot
needs (one that mounts its root or another of its filesystems or its swap, or
opens a device below one of them) cannot go: the hidden root then lies on the
decoy's own storage, and the check says to put it on storage of its own instead.
The lines only the hidden volume needs still go, and where both kinds are
flagged the check says both. If the check cannot read `/etc/crypttab` (some
distributions make it readable by root only), or cannot resolve a device link a
line names (a `UUID=` or a `/dev/disk` path), it fails and asks you to run the
command with sudo. `--allow-decoy-storage` covers only the decoy's own fstab
lines that its boot mounted at `/` or at a system folder for another part of the
filesystem that a hidden root it accepted is a folder or a subvolume of, while
the mount there shows it, and the crypttab lines without `tcrypt-hidden` that
its boot opens for the device that filesystem lies on while the decoy mounts
another part of it at `/` or by such a line (see [Attaching the
drive](#attaching-the-drive)).

### Encryption headers, high-entropy space and containers

The audit reads the raw disk when given `--disk` and reports:

- LUKS1 and LUKS2 headers at partition starts, in gaps and in the LUKS2
  secondary-header slots;
- gaps between partitions and space after the last one, sampled for entropy:
  random-looking bytes where a fresh disk holds zeros suggest a headerless
  encrypted volume;
- partitions with no known filesystem signature and high entropy;
- files larger than the threshold whose size is a multiple of 512, with no known
  header and high entropy: the TCHunt heuristic for TrueCrypt and VeraCrypt
  containers.

A VeraCrypt hidden volume inside an outer volume is indistinguishable from the
outer volume's free space; what stands out is the outer volume itself. Fill free
disk space with random data when the disk is set up so the encrypted region does
not stand out, and prefer a partition or whole device over a container file on
the decoy.

### Partition types systemd acts on

Unless the decoy masks it, systemd-gpt-auto-generator acts on the partitions
of one disk by their GPT type alone, at every boot: the disk it finds below
the decoy's root file system, one layer of devices down before systemd 259.1,
as from a LUKS volume to its partition, and every layer down from 259.1 on, as
through LVM on LUKS. There it mounts the first `/home`, `/srv`, `/var` or
`/var/tmp` partition without the no-auto flag at that folder when no fstab
line mounts the folder and the folder is empty (`/var` only with the uuid the
machine ID gives it), uses the first swap partition without that flag as swap
when no fstab line names a swap, and asks for the passphrase first when such a
partition is a LUKS volume. Ubuntu 24.04 and 26.04 mask it by default; Debian
13 and NixOS do not. Where it runs, a hidden volume on such a partition of
that disk can show itself at the decoy's next boot, and on any decoy and any
disk an examiner who reads the partition table sees a partition typed for a
use the decoy does not have. The `backend-partition-type` pre-flight check,
which reads no mask, refuses a partition of these types on a disk the decoy
boots from, whether or not the generator reads that disk, says whether it
does (or that it cannot tell, where sysfs does not list the devices below the
root file system), and gives the command that changes the type to the generic
Linux type, to run from a live system or where setup happens. With the no-auto
flag, a `/home`, `/srv`, `/var` or `/var/tmp` partition only warns, and a swap
partition is refused all the same (see [Partition type in
preflight](backends.md#partition-type-in-preflight)). A hidden volume on a
disk of its own, such as an external drive, is not affected.

### Backend tooling and history

VeraCrypt installed on a decoy, or a `cryptsetup` binary whose access time is
recent, says encrypted volumes were opened. VeraCrypt's `History.xml` and
`Favorite Volumes.xml`, a `recently-used.xbel` entry and a shell history line
running `cryptsetup` or `veracrypt` name the container and when it was used.
Disable VeraCrypt's history, harden the decoy shell history (see
[Shell history hardening](#shell-history-hardening)) and mount the decoy root
`noatime`.

## Residue catalog

Generated from the rows under `nails-forensics/src/residue_catalog/rows/`; do
not edit the tables by hand. A unit test fails when they drift; regenerate them with
`REGENERATE_CATALOG_DOCS=1 cargo test -p nails-forensics residue_catalog`.

A row with "none" in the pre-flight or verify column says why nothing at that
point checks the class; verify lists those classes among the areas it did not
check. A row with "none" in the VM-test column says why no VM test asserts it.

### Session residue

<!-- residue-catalog:begin session -->
| Class | Where | Platforms | Pre-flight | Verify | Mitigation | VM test |
|---|---|---|---|---|---|---|
| [Persistent systemd journal](#fail-closed-activation-is-refused) (`persistent-journal`) | `/var/log/journal` | all | `decoy-persistence` (refuses) | `journal-scan` | Set Storage=volatile under [Journal] in journald.conf or a journald.conf.d drop-in. | `decoy-persistence-preflight` |
| [Journal window around each soft-reboot](#what-the-decoy-journal-keeps) (`pre-entry-journal-window`) | journald records of `sudo nails activate`, the decoy shutdown before the soft-reboot and the decoy start after the way back | all | `decoy-persistence` (refuses) | `journal-scan` | Run on a volatile journal, so the window never reaches the decoy disk; keep the binary at a neutral path. | `decoy-journal-leak` |
| [Decoy journal reset by the way back](#what-the-decoy-journal-keeps) (`runtime-journal-reset`) | the runtime journal below /run/log/journal, which the decoy and the hidden journald write alike and the way back deletes | all | none: the scrub causes it, as the last step before the switch back | none: RAM only, gone at power-off | Power off after the session. | `session-lifecycle` |
| [Classic syslog daemon](#fail-closed-activation-is-refused) (`classic-syslog`) | `/var/log/syslog`, `/var/log/messages`, `/var/log/auth.log` | all | `decoy-persistence` (refuses) | `deep-scan-files` | Remove or disable the syslog daemon on the decoy. | `decoy-persistence-preflight` |
| [Audit daemon log](#fail-closed-activation-is-refused) (`auditd`) | `/var/log/audit` | all | `decoy-persistence` (refuses) | path probe (warn) | Turn auditd off for good, without a reboot: systemctl disable auditd.service and systemctl mask auditd.service, then auditctl --signal stop, which has the daemon stop itself (on Fedora and Arch its unit refuses a plain systemctl stop); on NixOS set security.auditd.enable = false, stop the daemon with auditctl --signal stop, then run nixos-rebuild switch. | `decoy-persistence-preflight` |
| [sudo log file](#the-sudo-log-exposure-and-its-mitigation) (`sudo-logfile`) | `/var/log/sudo.log` | all | `decoy-persistence` | path probe (warn) | Remove `Defaults logfile=` from sudoers and sudoers.d. | `examiner-audit` |
| [sudo I/O logging](#the-sudo-log-exposure-and-its-mitigation) (`sudo-io-log`) | `/var/log/sudo-io` | all | `decoy-persistence` | path probe (warn) | Remove every I/O logging option and tag from sudoers and sudoers.d. | `examiner-audit` |
| [Swap and hibernation](threat-model.md#assumptions) (`swap-hibernation`) | swap partitions and files, the hibernation image | all | `swap` (refuses) | `memory-swap` | No disk or file swap and no resume device; RAM-only zram is fine. zram-generator does not run in the hidden session: the entry masks it in the hidden root. The way back resets a zram device left set up with a swap area no swap uses, and the kernel logs that reset before the way back takes the kernel log's cursor. | `preflight-swap` |
| [Crash dumps](#warn-surfaced-never-blocking) (`crash-dumps`) | `/var/lib/systemd/coredump`, `/var/crash` | all | `decoy-persistence` | path probe (warn) | Set systemd-coredump to Storage=none and ProcessSizeMax=0, and send other core dumps nowhere persistent: stop and disable a handler other than systemd-coredump, such as apport (systemctl disable --now apport.service), or discard the dumps with a kernel.core_pattern that pipes them to /bin/false, and mask a unit systemd-coredump starts for each crash, such as apport-coredump-hook@.service. | `examiner-audit` |
| [Armed kdump](#fail-closed-activation-is-refused) (`kdump`) | `/var/crash` | all | `decoy-persistence` (refuses) | none: the crash-dumps row probes /var/crash, where kdump writes its dumps | Disable kdump on the decoy (Ubuntu: kdump-tools, Fedora: kdump). | none: a VM test would have to reserve crash kernel memory and panic the guest kernel; the refusal is unit tested |
| [Locate database](#the-locate-database) (`locate-database`) | `/var/lib/plocate/plocate.db`, `/var/lib/mlocate/mlocate.db`, `/var/cache/locatedb` | all | `locate-database` (refuses) | path probe (info) | Make updatedb skip the directory the volume is mounted in (PRUNEPATHS in /etc/updatedb.conf, services.locate.prunePaths on NixOS), or stop what schedules it, long before the volume is next used. Activation refuses while an updatedb that runs now, or that a timer, path unit, enabled service or cron job the check reads starts, does not skip it; the docs name what the check does not read. | `locate-database` |
| [Shell history](#shell-history-hardening) (`shell-history`) | `~/.bash_history`, `~/.zsh_history` | all | `incremental-history-flush` | `deep-scan-history` | Harden the decoy shells' history and do not flush history during a session. | `session-emergency` |
| [Desktop recent-files lists](threat-model.md#what-the-hidden-environment-shares-with-the-decoy) (`desktop-recent-files`) | `~/.local/share/recently-used.xbel` | all | none: written by desktop applications during the session, into the upper on the hidden volume | `deep-scan-recent-files` | Hidden sessions write recent-file lists into the upper; never open hidden files from a decoy session. | `rehearse-canary` |
| [NAILS's own files and markers](threat-model.md#invariant) (`nails-artifacts`) | the paths and content markers listed in the artifact registry (nails-base/src/artifacts.rs) | all | `suspicious-nails-reference` (refuses) | `artifact-files` | Deactivate normally; `nails recover` finishes an interrupted teardown. | `verify-seeded-artifacts` |
| [NixOS account bookkeeping](threat-model.md#known-residual-changes) (`var-lib-nixos`) | `/var/lib/nixos` | NixOS | none: the decoy rewrites these files on every boot; only a control run tells noise from a leak | `platform-scanners` | Overlay /var; the drift test compares against a plain-reboot control. | `session-nixos-hidden-system` |
| [Decoy filesystems the hidden systemd would mount](#writes-that-bypass-the-overlays) (`decoy-filesystems`) | fstab entries of the hidden root, and the mount, swap and automount units its boot targets link outside the fstab: a separate /home or /var, the ESP, decoy swap, a second disk | all | `fstab-policy` (refuses) | none: verify cannot tell what a session wrote to another filesystem | NAILS binds the ESP and boot filesystems read-only, overlays other mounted decoy filesystems with an upper on the hidden volume, keeps swap and unmounted disks off, a noauto line's disk whatever pulls it in (masked, or skipped where NAILS reads that a boot target requires it, so that the target is still reached), refuses the activation for an entry at or below the hidden root, which the hidden systemd would mount over the hidden volume or inside it (in the fstab the hidden /etc holds in place of the decoy's, an activation without a build keeps such an entry off with a warning instead, so the session entered to remove it starts), decides the units the boot targets link outside the fstab the same way (a zram swap without a backing device stays on), and masks systemd's GPT auto-generator (which would mount partitions the fstab does not list) and zram-generator before the switch. | `soft-reboot-mechanics` |
| [Disks mounted during the hidden session](configuration.md#disks-mounted-during-the-session) (`session-disk-mounts`) | a USB drive udisks automounts, a decoy partition the policy masked mounted by hand, a Windows partition, a decoy mount unit that only another unit pulls in | all | none: the disk is mounted after activation | none: verify cannot tell what a session wrote to another disk | The session watcher alerts on every read-write disk mount that is not the session's own storage, which it tells by device (and by path below `<root>/root`, where NAILS keeps its layers), so a disk mounted elsewhere below the hidden root alerts too; `[session_mounts] read_only` makes every disk the session does not use read-only at the block layer for the session; deactivate unmounts them and the way back makes them writable again. | `session-disk-mounts` |
| [The hidden session's /run carried into the decoy](threat-model.md#residual-channels) (`run-carry-over`) | a soft-reboot carries /run: logind state, utmp, the runtime journal, utab lines, name-server records, stray files | all | none: the scrub runs as the last step before the switch back | `session-leftovers` | The transition step deletes the runtime journal and logind's session state whole, and whatever else the hidden session added two levels below /run (three below /run/systemd), judged against what the decoy left when it stopped for the entry; it puts the decoy's name-server records below /run/resolvconf back, gives the decoy's utab lines back to the mounts it restores, under their new mount IDs, and never touches sockets or /run/udev. | `session-lifecycle`, `session-emergency`, `session-dns-records` |
| [An interrupted entry's runtime files in /run](threat-model.md#residual-channels) (`interrupted-entry`) | an activation killed before the soft-reboot leaves /run/nextroot, the session plan and the transition drop-in | all | `session-state` (refuses) | `session-leftovers` | The transition drop-in is installed before the next root is populated, so an unarmed entry is disarmed by any soft-reboot; `nails recover` removes the leftovers. | `session-interrupted-entry` |
| [Hidden kernel records imported by the decoy journal](threat-model.md#residual-channels) (`kmsg-import`) | journald reads /dev/kmsg from its stored sequence number after every soft-reboot | all | `decoy-persistence` | `journal-scan` | The transition step reads the mount table byte for byte, and where it cannot read it at all the way back powers off instead of returning. It writes the decoy journald's kmsg cursor past every record logged before it, and first ends every process of the hidden session that PID 1 would still kill at the switch, whose final `Sending SIGKILL to PID N (<name>)` lines would name them, but udevd's, which handles the events of the way back's network restore, sets an ext4 hidden volume's message limit to zero, so the kernel drops the line with the volume's UUID that it logs when the switch unmounts the volume, and waits, bounded, until PID 1 has taken down the units of the mounts the way back's /run scrub detached (such as the tmpfs NixOS's shutdown mounts at /run/initramfs), whose end PID 1 logs, asking PID 1 for each unit by the name PID 1 gives it, also for a mount point that is not valid UTF-8 or one whose unit name PID 1 shortens with a hash. What still follows the cursor stays in RAM on a volatile decoy until power-off: PID 1's kill line of a process of the session that stays in uninterruptible sleep (on a hung network or FUSE mount, say) past the step's bounded wait; the `Deactivated successfully.` line of such a detached mount's unit where PID 1 has not taken the unit down when that wait ends: after about two seconds, at once when systemctl gives no answer, and with no wait at all where there is no systemctl; the hidden service manager's last lines, which it logs after the step has ended and a plain soft-reboot logs too (the soft-reboot service's end, `Soft-rebooting.`, its final kill of the helpers it starts after the step to close a descriptor, `Sending SIGKILL to PID N ((sd-close))`, and, where the soft-reboot leaves udevd running (as on Debian 13 and Ubuntu 24.04, with systemd 257 and 255), of udevd and its workers, `(systemd-udevd)` and `((udev-worker))`, and, where the kernel's audit is on, the audit records of that service's start and stop, which name the hidden root's systemd binary, and of the BPF programs it unloads, and the kernel's count of the audit records it held back from its log just before, `kauditd_printk_skb: N callbacks suppressed`, which names nothing); whatever line a hidden volume that is not ext4 logs as it is unmounted; and, for a hidden volume on device-mapper, the kernel's lines of its teardown, which come only once PID 1 has left the hidden root: on a kernel that audits device-mapper changes (Fedora's does) the dm-crypt target's audit record, and `device-mapper: ioctl: remove_all left N open device(s)` where another device-mapper device exists, such as a decoy on LUKS or LVM. | `soft-reboot-mechanics`, `decoy-journal-leak` |
| [Hidden records journald's sockets carry into the decoy journal](#what-the-decoy-journal-keeps) (`journal-socket-carry`) | journald's sockets, which a soft-reboot keeps open, so that the decoy's journald reads at its start what waits in them | all | none: the hidden root sends them during its shutdown, after activation | none: they name the hidden root's units and processes, which no check tells from the decoy's own | The way back's last step, once every process of the hidden session that PID 1 would kill at the switch but udevd's has ended, drops journald's store of standard-output streams and empties journald's sockets in place: through PID 1's own descriptors of them (pidfd_getfd), it reads and drops every datagram waiting in the native and /dev/log sockets, every connection waiting on the stream socket and every record waiting in the audit socket, so the sockets stay the ones PID 1 carried into the session, with their labels and their units' start times, as a plain soft-reboot keeps them. It also stops the socket of a journald namespace the session started, and starts journald's socket or its /dev/log socket again where the decoy had it listening as the session began and PID 1 has closed it since (systemd before 258 fails a journald socket that receives anything once journald has stopped for a soft-reboot, which drops what it held). What stays until power-off: a socket started again so is a new one, whose file below /run/systemd/journal and whose unit's start time (`systemctl show -p ActiveEnterTimestamp`) date from the way back; the decoy's start opens anew a journald socket the decoy's own shutdown had closed at the entry, as the hidden start after the entry did; a process the soft-reboot leaves running (a root storage daemon, a unit with SurviveFinalKillSignal=yes) loses its standard output and error to the journal, as the entry drops the stored streams too; and where the kernel does not give the step PID 1's descriptors, the sockets keep what they hold, and nothing says so. Where systemd is 258 or newer, a unit that stops after the hidden journald and logs through each socket leaves no line in the decoy journal, and the decoy's start opens none of journald's sockets anew unless the decoy's own shutdown had closed it at the entry, in decoy-journal-leak on NixOS, the distribution smoke on Ubuntu 26.04 and the Fedora admission gate, which also finds journald's sockets, their labels and their units' start times after each way back as they were at the cold boot, on Fedora 44 and 45. With systemd before 258 (Debian 13, Ubuntu 24.04) PID 1 itself fails journald's sockets at the first datagram after journald stops, which drops what they hold, so such a unit does not show the emptying there. | `decoy-journal-leak` |
| [Network state the hidden session created or changed](operator-guide.md#how-it-works) (`network-state`) | a soft-reboot keeps the kernel's network state across the switch, so the links, addresses, routes, policy-routing rules, firewall tables and network settings the hidden session set up, and any MAC address or hostname it changed, are still live when the way back begins | all | none: the hidden session creates them after activation | none: a link the decoy adopted looks like one the decoy made itself | A deactivate or a plain emergency puts most of it back on its own. Stop VPN apps, containers and virtual machines in the session before you deactivate (wg-quick down, nmcli connection down, the app's own disconnect), and end the session with `--poweroff` when none of its network state may reach the decoy. | `session-dns-records`, `session-nixos-hidden-system`, `session-mac-restore`, `session-wayback-poweroff` |
| [Access times of the decoy's links NAILS follows](operator-guide.md#what-check-touches) (`decoy-link-access-times`) | the access times of the symbolic links on the decoy root that check and activation follow or read, on a root mounted relatime or strictatime | all | none: check makes these reads itself | none: an access time a session left looks like one any other read left | Mount the decoy root noatime, which leaves the links' access times alone too, run check as root, start NAILS from a shell that is root already, and run nails recover after an interrupted activation. | none: asserted by the access-time scenario under nix/distro-tests (a Debian 13 decoy mounted relatime, and Fedora 44 and 45 ones with SELinux enforcing), run on a KVM host outside the NixOS e2e suite: it lists these links and fails on any other read of the decoy disk by check, activation and the way back, for an operator account named as sudo names it, that a plain soft-reboot does not make, though it may not see a read of /etc/selinux/config, which it does not age |
| [Soft-reboot counter and boot ID](threat-model.md#residual-channels) (`soft-reboot-counter`) | SoftRebootsCount (systemd 256 and newer) and the unchanged boot ID and uptime, readable with systemctl and journalctl | all | none: kernel and PID 1 state, not a file | none: RAM only, gone at power-off | Power off after the session; keep the decoy journal volatile. | `soft-reboot-mechanics` |
| [Login and boot records around a switch](threat-model.md#residual-channels) (`login-boot-records`) | the decoy's own writers record the way back in the login and boot records (classic wtmp, wtmpdb, and the getty and login records) | all | none: the records are written by the decoy's own units after the switch, not before it | none: the records are the decoy's own; verify reports the pieces the way back leaves in /run when their step never ran | The way back dates the decoy's start with the time of the switch, without masking either writer, so no row goes missing: the wtmpdb boot writer starts in a time namespace whose boot clock starts at the switch and itself writes the ordinary reboot row, and a backdated classic-wtmp boot record is corrected to that time, so the login and boot records read as one clean power cycle. Until the next power-off, anyone with a shell on the decoy sees the one-shot that did this in the journal and both units loaded from files that are gone in systemctl status. As its last step before the decoy starts, the way back also sets the kernel's process-number counter back: the entry records the number the decoy's boot gave its getty (else logind), the hidden session's own start shows how many numbers a start uses up to its copy of it, and the counter goes that many below that number, or, where it is the getty's and sits less than 64 from an edge of its power-of-two range, below the number 64 inside that edge (the middle of a range of 128 numbers or fewer). Where the getty is what it measures by, the decoy's getty then lands near the number its own boot gave it: off the aim by how many more or fewer numbers the decoy's start passes up to its getty than the hidden start did, kernel threads and numbers the kernel skips as still in use included, and, from 128 on, in the same power-of-two range as long as it lands less than 64 numbers off the number the way back aims at. A getty or logind started more than a minute after the oldest process of its start that still runs, such as a getty started again after a logout, is passed over. When the getty is passed over, the measure goes by logind, or, without logind either, the counter goes to just below the lowest number the decoy's own userspace held at entry, and no test checks where the getty lands then. The decoy's other units are not measured, and can land in another power-of-two range. In the Fedora 45 runs of the admission gate, where the way back measures by logind, systemd-journald did so after every way back, and polkitd landed below 1024 after every way back, so it changed range wherever the cold boot had given it 1024 or more. A persistent decoy journal keeps journald's number in the _PID of the lines it logs itself. That step is best effort: where it cannot write the counter, deactivate warns before the switch and the numbers continue from the decoy's boot, and where it has neither a getty nor logind to measure by, deactivate warns as well; only ending the session with --poweroff, which has no way back, leaves none of them then. | none: asserted against a power cycle past five minutes of uptime by the cross-distro login- and boot-record test under nix/distro-tests (Debian 13, Ubuntu 24.04, Fedora 44 and Fedora 45), run on a KVM host outside the NixOS e2e suite; the process numbers of the getty and its records after the way back, in a first session and in a second one beside a unit every soft-reboot leaves running, are asserted against two fresh boots by the NixOS test session-fresh-pids |
| [The decoy's mounts made again by the way back](operator-guide.md#how-it-works) (`decoy-mount-table`) | the mount table after the way back: the decoy's mounts made again with new mount IDs and peer groups, its root and its initrd's mounts (the store bind) included; /run/credentials a mount of its own; the boot's mounts below /run gone | all | none: the mount table is kernel state; activation warns about a decoy mount the way back cannot make again at a place the session carries, and about one a plain soft-reboot keeps | none: RAM only, gone at power-off | The way back makes every decoy mount it can take from the decoy root or a filesystem the session carried again as the decoy had it when the entry began (its filesystem, the directory of it the mount shows, its place in a stack, its options), NixOS's read-only store bind included, and gives the decoy its utab lines back with them. Power off after the session. | `session-decoy-mount-table`, `session-emergency` |
| [EFI NVRAM, RTC and firmware pstore](threat-model.md#invariant) (`firmware-state`) | EFI variables, the real-time clock, firmware-backed pstore | all | none: not filesystem state, so nothing on the decoy root shows it | none: EFI variables and firmware storage are not part of a disk image | NAILS never writes NVRAM; avoid firmware tools inside the session. | `uefi-esp-nvram-invariant` |
| [Memory remanence](operator-guide.md#cold-boot-and-running-memory-attacks) (`ram-remanence`) | DRAM contents until power-off | all | `memory-wipe` | `memory-swap` | Power off (`--poweroff`) before handing the machine over; boot the decoy with init_on_free=1. | none: memory forensics is out of scope; no VM test images RAM |
| [timesyncd clock stamp](#session-time-records) (`timesync-clock`) | `/var/lib/systemd/timesync/clock` | all | path probe (info; a path it cannot look up warns) | path probe (info) | Session touches land in the upper; on a persistent decoy, use the decoy normally after a session so its own activity follows the stamp. | `examiner-audit` |
| [Persistent timer stamps](#session-time-records) (`timer-stamps`) | `/var/lib/systemd/timers` | all | path probe (info; a path it cannot look up warns) | path probe (info) | Session stamps land in the upper; expect the timers that came due during the session to catch up right after the way back. | `examiner-audit` |
| [SMART power-on hours](#session-time-records) (`smart-power-on-hours`) | the drive's own power-on-hours and power-cycle counters | all | none: not filesystem state, so nothing on the decoy root shows it | none: a disk image does not carry SMART counters | None in software; use the decoy normally so its logged uptime is plausible. | none: virtual disks have no SMART log |
| [SSD flash-translation-layer remnants](operator-guide.md#ssd-wear-levelling) (`ssd-ftl-remnants`) | remapped and over-provisioned flash blocks | all | none: not filesystem state, so nothing on the decoy root shows it | none: no host-side read reaches remapped flash cells, so `nails rehearse` cannot see them either | Full-disk encryption on the decoy, so remnants are ciphertext; no TRIM on a volume that holds a hidden volume. | none: virtual disks have no flash translation layer |
| [chrony clock drift and RTC records](#session-time-records) (`chrony-drift`) | `/var/lib/chrony` | all | path probe (info; a path it cannot look up warns) | path probe (info) | Session writes land in the upper; on a persistent decoy, use the decoy normally after a session so its own clock activity follows the stamp. | none: no test asserts it on its own; the Fedora admission gate holds what the way back changes on the decoy disk, /var/lib/chrony among it, against what a plain soft-reboot changes |
| [NetworkManager connection records](operator-guide.md#how-it-works) (`networkmanager-connection-records`) | NetworkManager's per-connection timestamps and seen-BSSID lists under /var/lib/NetworkManager, and the saved profiles under /etc/NetworkManager/system-connections | all | none: the hidden session brings the connection up after activation, and the decoy records it only after the way back | none: a connection record the decoy wrote after adopting a session's link looks like one the decoy made itself | A deactivate or a plain emergency handles this with the network-state class above, deleting the session's links and in-memory profiles before the decoy's NetworkManager starts. Take down what that class leaves before you deactivate, or end the session with --poweroff. | none: session-dns-records asserts that the session's link and in-memory profile are gone after the way back; the raw-disk assertion of the connection record waits on a cross-distro control run |
| [Plymouth boot log](#session-time-records) (`plymouth-boot-log`) | `/var/log/boot.log` | all | none: the decoy writes it during the boot the way back performs, not before | path probe (info) | Keep /var/log out of the decoy's persistent storage, or expect boot.log to date the way back; power off after the session. | none: no test asserts it on the Fedora or Arch decoys yet |
| [Snapper timeline snapshots](#session-time-records) (`snapper-timeline`) | `/.snapshots`, `/var/lib/snapper` | all | path probe (info; a path it cannot look up warns) | path probe (info) | Keep the overlay upper on the hidden volume, which NAILS enforces, so a decoy snapshot never captures a session's writes; disable the snapper timeline timer on the decoy if you want no snapshot dating the machine's activity. | none: asserted on a btrfs decoy with snapper by the cross-distro forensic probe once those images boot |
| [Copy-on-write and compressed storage history](threat-model.md#residual-channels) (`btrfs-cow-history`) | old extents a copy-on-write filesystem keeps after data is overwritten or deleted, and compressed extents on btrfs, bcachefs, zfs or an f2fs mount with compression | all | none: a copy-on-write or compressed decoy is a property of the decoy's own storage, not a session write | none: a raw scan reads old copy-on-write extents but cannot read compressed ones, so `nails rehearse` reports a compressed or copy-on-write decoy as not checked rather than clean: a mounted one (a zfs dataset included) by its mount, an image or an unmounted device by its superblock, and a whole disk partition by partition, where an encrypted partition, or one on which no filesystem is identified, is not checked either | Full-disk encryption on the decoy keeps old extents as ciphertext; power off after the session. A rehearsal on a compressed or copy-on-write decoy is inconclusive by design, and `nails rehearse` says so rather than reporting it clean. | none: the compressed-storage verdict is unit-tested, and the rehearsal of the Fedora admission gate under nix/distro-tests, a suite run by hand, gives it after a clean session on the compressing btrfs roots of Fedora 44 and 45; a live rehearsal on an f2fs decoy is a follow-up on hardware with that filesystem |
| [Fedora GRUB boot-success state](#session-time-records) (`grubenv-boot-success`) | `/boot/grub2/grubenv`, `/boot/efi/EFI/fedora/grubenv` | Fedora | none: Fedora's boot-success flag is written by the decoy's own boot after the switch; NAILS binds /boot and the ESP read-only during a session, so the session never writes it | path probe (info) | Power off after the session so the decoy's next boot is a plain one; the block is the decoy's own, written on the way back as on any boot. | none: no test asserts it on the Fedora decoy yet |
| [unattended-upgrades set to install at shutdown](#unattended-upgrades) (`unattended-upgrades-install-on-shutdown`) | `/var/log/unattended-upgrades`, `/var/log/apt`, `/var/log/dpkg.log` | Debian | `decoy-persistence` (refuses) | none: the logs and the packages are the decoy's own, as after any shutdown that installs updates | Activation refuses while the decoy's helper runs with the setting on, or with an apt configuration NAILS cannot read or follow, one apt refuses, or one that changed since the helper started while no file sets the setting, and --allow-persistent-decoy turns that into a warning for one run; it only warns when the hidden session alone would install. Leave the setting off, or set it to false. | none: asserted on Debian 13, Ubuntu 24.04 and Ubuntu 26.04 by the cross-distro unattended-upgrades scenario under nix/distro-tests, whose positive control is an activation with the override |
| [A daily unattended-upgrade run at the switch](#unattended-upgrades) (`unattended-upgrades-run-at-the-switch`) | `/var/log/unattended-upgrades` | Debian | `unattended-upgrade-run` (refuses) | none: the lines are the decoy's own logs, as after a shutdown during a daily run | Activation refuses while apt-daily-upgrade.service or apt-daily.service is active or a process holds /run/unattended-upgrades.lock, and looks again right before the switch; no flag lifts it. Try again in a few minutes, once the run has ended. | none: asserted on Debian 13, Ubuntu 24.04 and Ubuntu 26.04 by the cross-distro unattended-upgrades scenario under nix/distro-tests, whose positive control is a plain soft-reboot during the run |
| [unattended-upgrades' shutdown helper without python3-gi](#unattended-upgrades) (`unattended-upgrades-polling-without-python3-gi`) | `/var/log/unattended-upgrades/unattended-upgrades-shutdown.log` | Debian | `decoy-persistence` | none: the lines are the decoy's own log, as after any start of the helper | decoy-persistence warns while the decoy's helper is enabled and python3-gi is not installed. Install it: apt install python3-gi. | none: asserted on Debian 13 by the cross-distro unattended-upgrades scenario under nix/distro-tests, whose stock decoy warns of it and whose helper adds a pair at the way back |
| [tuned's log file](#tuned-firewalld-and-abrt) (`tuned-log`) | `/var/log/tuned` | all | `decoy-persistence` (refuses) | path probe (warn) | Activation refuses while tuned or tuned-ppd can start with a log file (enabled, active, started by a timer, path or socket that runs, or tuned-ppd installed, which D-Bus starts and which needs tuned) or runs with one, its standard error sent to a file or to a journal namespace the decoy keeps included, and --allow-persistent-decoy turns that into a warning for one run. Drop -l and -d from their ExecStart= in a drop-in that also sets StandardError=journal, then restart them, or mask them. Where they log to a journal namespace the decoy keeps, set Storage=volatile in its `journald@<namespace>.conf` and restart that namespace's journald, or drop the unit's LogNamespace=. | none: asserted by Fedora's admission gate under nix/distro-tests on Fedora 44 and 45, run on a KVM host outside the NixOS e2e suite: it installs tuned on the Cloud image, which has none, and check refuses it while its unit passes -l and names it no more once a drop-in starts it without -l; the refusal is also unit tested on Fedora 44's own unit files |
| [firewalld's log file](#tuned-firewalld-and-abrt) (`firewalld-log`) | `/var/log/firewalld` | all | `decoy-persistence` | path probe (info) | decoy-persistence warns while firewalld is enabled, active or started by a timer, path or socket that runs, or runs, with a log file, a journal namespace the decoy keeps included. Make it log to the journal: add --log-target=syslog to FIREWALLD_ARGS where its unit reads that variable (/etc/sysconfig/firewalld on Fedora), to its ExecStart= in a drop-in where it does not (Debian), or to services.firewalld.extraArgs on NixOS, then restart it. Where it logs to a journal namespace the decoy keeps, set Storage=volatile in its `journald@<namespace>.conf` and restart that namespace's journald, or drop the unit's LogNamespace=. | none: asserted by Fedora's admission gate under nix/distro-tests on Fedora 44 and 45, run on a KVM host outside the NixOS e2e suite: it installs firewalld on the Cloud image, which has none, and check warns of it with its default log target and names it no more once FIREWALLD_ARGS sets --log-target=syslog; the warning is also unit tested on Fedora 44's own unit and sysconfig file |
| [ABRT's crash reports](#tuned-firewalld-and-abrt) (`abrt-spool`) | `/var/spool/abrt` | all | `decoy-persistence` | path probe (warn) | decoy-persistence warns while ABRT is in use on the decoy. Turn it off: systemctl disable --now abrtd.service, which the other ABRT units need. | none: asserted by Fedora's admission gate under nix/distro-tests on Fedora 44 and 45, run on a KVM host outside the NixOS e2e suite: it installs ABRT on the Cloud image, which has none, and check warns of it and names it no more once abrtd.service is disabled and stopped; the warning is also unit tested on Fedora 44's own unit |
| [Pending offline update](#pending-offline-updates) (`pending-offline-update`) | systemd's offline updates: a /system-update or /etc/system-update link to a staged update makes the next start of the service manager, a soft-reboot's included, start system-update.target instead of the default target | all | `pending-offline-update` (refuses) | none: a link staged on the decoy is on the decoy disk, where a scan sees it, but it is the decoy's own state, not a trace of a session; a link a session staged sits in the upper on the hidden volume, where the next activation finds it and refuses | Activation refuses while a link is staged on the decoy or in the upper: install or cancel the decoy's pending update before activating, and delete a link a session staged with `nails discard`. | `preflight-checks` |
| [sssd and the domain controller's records](#decoys-joined-to-a-domain) (`sssd-domain-records`) | the domain controller's own records of the logins and account lookups sssd makes on a decoy joined to a domain, and sssd's caches under /var/lib/sss and logs under /var/log/sssd | all | `decoy-persistence` | none: the domain controller keeps its records on the controller, out of reach of any scan of this computer; what a scan of the decoy disk sees of sssd is the decoy's own, its caches under /var/lib/sss and the lines it logs under /var/log/sssd when it stops before the switch and starts after the way back, as at any shutdown and boot | NAILS is not tested on decoys joined to a domain; check and activation warn while sssd is in use on the decoy. Use a decoy that is not joined to a domain, and where nothing on it needs sssd, disable it. | none: no VM test runs a domain controller; the warning is unit-tested |
<!-- residue-catalog:end session -->

### Setup traces

<!-- residue-catalog:begin setup -->
| Class | Where | Platforms | Pre-flight | Verify | Mitigation | VM test |
|---|---|---|---|---|---|---|
| [LVM metadata archive and backup](#lvm-metadata-archives) (`lvm-metadata-archive`) | `/etc/lvm/archive`, `/etc/lvm/backup` | all | path probe (warn) | `examiner-lvm` | Never run LVM tools on the hidden backend from the decoy, or disable archive and backup in the decoy's lvm.conf first. | `examiner-audit` |
| [udisks2 state](#udisks2-state) (`udisks2-state`) | `/var/lib/udisks2` | all | path probe (warn) | path probe (warn) | Unlock and mount the backend with cryptsetup and mount from a shell, not through the desktop. | `examiner-audit` |
| [crypttab and fstab entries](#crypttab-and-fstab) (`crypttab-fstab`) | `/etc/crypttab`, `/etc/fstab` | all | `backend-entries` (refuses) | `examiner-config` | Never add the hidden backend to the decoy's crypttab or fstab; open it by hand each time. Activation refuses an entry that opens or mounts the hidden volume; the decoy's own entries are reviewed with verify --examiner. | `preflight-decoy-filesystem` |
| [LUKS headers on partitions](#encryption-headers-high-entropy-space-and-containers) (`luks-headers`) | LUKS1/LUKS2 signatures at partition starts, in gaps and in LUKS2 secondary-header slots | all | `backend-detect` | `examiner-disk` | Prefer a deniable backend (a VeraCrypt hidden volume) over a bare LUKS volume next to the decoy. | `examiner-audit` |
| [Partition types systemd acts on](#partition-types-systemd-acts-on) (`auto-discovered-partition-type`) | the GPT type of the hidden volume's partition on a disk the decoy boots from | all | `backend-partition-type` (refuses) | none: verify judges no partition type, and its examiner audit of a raw disk shows one only beside a trace it finds in that partition; the pre-flight check reads the table of the disk the hidden volume is on | Give the hidden volume's partition the generic Linux type from a live system or where setup happens, or keep the hidden volume on a disk of its own. | none: the check is unit tested on GPT images; no VM test boots a decoy from a disk with such a partition yet |
| [High-entropy unpartitioned space](#encryption-headers-high-entropy-space-and-containers) (`high-entropy-space`) | partition gaps, space after the last partition, partitions with no known signature | all | none: needs the raw disk, which verify --offline --examiner --disk reads | `examiner-disk` | Fill free space with random data when the disk is set up, so the hidden region does not stand out; explain it as wiped space. | `examiner-audit` |
| [Encrypted container candidates](#encryption-headers-high-entropy-space-and-containers) (`container-candidates`) | large files whose size is a multiple of 512, with no known header and high entropy | all | `backend-detect` | `examiner-containers` | Put the hidden volume on a whole device or partition rather than in a file on the decoy. | `examiner-audit` |
| [Encryption tooling and its access times](#backend-tooling-and-history) (`backend-tooling`) | `/usr/bin/veracrypt`, `/usr/sbin/cryptsetup`, `/sbin/cryptsetup` | all | none: the tools are part of the decoy install; their access times are what an examiner reads | `examiner-tooling` | Mount the decoy root noatime; run the backend tools from the separate machine or a live medium when you can. | `examiner-audit` |
| [History naming a container or unlock](#backend-tooling-and-history) (`container-history`) | `~/.local/share/recently-used.xbel`, `~/.config/VeraCrypt/History.xml`, `~/.config/VeraCrypt/Favorite Volumes.xml`, `~/.bash_history`, `~/.zsh_history` | all | `incremental-history-flush` | `examiner-history` | Disable VeraCrypt's history, harden the decoy shell history, and unlock from a shell that records nothing. | `examiner-audit` |
<!-- residue-catalog:end setup -->

## Out of scope

These sit outside the overlay model and NAILS does not attempt to manage them:

- **EFI / firmware variables** and **RTC** — writes here are not filesystem
  writes and are not overlaid.
- **Firmware-backed pstore** that survives a disk wipe (surfaced as a warning
  only).

See also [threat-model.md](threat-model.md) for the overall model and
[operator-guide.md](operator-guide.md) for operational guidance.
