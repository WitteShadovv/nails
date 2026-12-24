# Threat model of design A

> **For the switch.** This page describes design A, the entry by kexec
> (`nails-kexec`), as it is to stand once the switch commit makes it the
> default. Until that commit lands, design A is an unreleased preview that
> makes no safety claim, and the [threat model](../threat-model.md) of the
> soft-reboot entry is the one that holds. The pages of this folder land
> together with the switch and replace the current pages there; nothing here
> describes a release.

The other pages for the switch: the [residue catalog](residue-catalog.md),
the [decoy requirements](decoy-requirements.md), the
[migration guide](migration.md) and the [operator guide](operator-guide.md).

Every sentence below that says the code refuses, enforces or keeps something
has a row in [docs/claims.toml](../claims.toml) that names the test, VM cell
or CI job that keeps it, or says that it is a limit. The open findings of the
last review are listed as open in [Open findings](#open-findings).

## How design A differs

The soft-reboot entry keeps the decoy's kernel and puts a whole-root overlay
over the decoy's disks. Design A does not run the session on the decoy at all:

1. On the decoy, `nails-kexec activate` checks the machine and the decoy,
   asks once, closes the volume and loads the kernel of the volume's own
   system, with the volume's keys in its RAM disk.
2. The decoy shuts down in order, and its systemd restarts into that kernel
   by kexec.
3. `nails-init`, the first program of the new kernel, puts up the write fence,
   opens the volume and starts the volume's own system as the session.
4. Every end of the session is a power-off. The next power-on starts the
   decoy.

The decoy's disks are never mounted in a session, so there is no overlay and
no copy-up, and the session's files are only ever written to the volume.

## Adversary

The adversary is the one of the [threat model](../threat-model.md#adversary):
full offline access to the disks and the firmware after the fact, and
possibly the decoy's credentials, disclosed once. Design A adds nothing to
what it defends against and takes nothing away.

## Assumptions

The claims below hold only when all of these are true:

- **Outer encryption and a deniable backend**, as in the
  [threat model](../threat-model.md#assumptions). The volume is dm-crypt over
  a partition or a whole disk, with ext4 in it and nothing else between
  ([decoy requirements](decoy-requirements.md#the-volume)).
- **An amnesic decoy up to the entry.** Between `activate` and the kexec the
  decoy still runs: its shell, its shutdown and every daemon that logs it.
  What it may keep is in [decoy requirements](decoy-requirements.md).
- **A working IOMMU**, on in the firmware and on the decoy's kernel command
  line, so that no device can write the new kernel's memory with an address
  from the decoy.
- **Hardware the entry can restart warm**: graphics that come back without a
  power cycle, no hardware watchdog left running, no firmware event log in
  flash.
- **A trusted volume.** The two programs on the volume are root's, from one
  build, and the volume's system (its NixOS configuration, or the clone) is
  the operator's. Neither checks itself at run time.
- **A power-off at the end, and a few minutes off** before the machine is
  handed over, so that RAM loses what the session held.
- **systemd 254 or newer on the decoy**, whose logind restarts into a loaded
  kernel on request (`RebootWithFlags`).

## What is enforced

### Before the entry: the refusals

`activate` refuses, while the decoy still runs and the volume is still open,
everything it can know would leave a record on the decoy or stop the restart.
Every refusal prints its identifier and changes nothing, so the decoy keeps
running. The list of identifiers, with what to do for each, is in
[kexec-refusals.md](../kexec-refusals.md), and a test pins the identifiers
the program can print.

The checks fall into four groups:

- **The decoy's own records in the window to the kexec**, kept from the
  soft-reboot entry where the fact still matters: a journal, syslog or audit
  log on a disk, an armed crash kernel, a crash reporter, a shell that writes
  each command as it starts it, a locate database run, an upgrade set to run
  at the shutdown, a swap on a disk, a smartd attribute log, a fapolicyd, a
  watch on the volume's files and a saved disk passphrase.
- **What would stop the restart**: a program that blocks the shutdown, a
  masked `kexec.target`, a container, a unit that stops when the shell ends,
  a kernel load that is not allowed or already done.
- **The hardware**: no IOMMU or one in passthrough, removable media, a
  volume's disk behind Thunderbolt or USB4, graphics that cannot start again
  warm, a firmware event log, a hardware watchdog, other NVMe drives that
  cannot be kept unbound.
- **The volume**: its crypt stack, a key in the kernel keyring, a LUKS header
  at its start (unless accepted), a drive that keeps a persistent event log
  (unless accepted), and the kernel and modules of the volume's system.

`activate` refuses before the keys are formed what would stop the restart
and can be known before. It judges the attached storage, the graphics and
the firmware before its question and again after the answer.

### The write fence

The fence keeps the session's writes off the decoy's disks, but for a disk
the operator opens with `unfence` (see [Open findings](#open-findings) for a
decoy disk found late). It is put up by `nails-init`, before it opens the
volume, and lasts until the power-off. `nails-init` keeps one invariant above all: only `nails-root`, the
volume's own mapping, writes a physical disk, and its lowest layer lies
inside the volume's partition. These keep it:

- A device program on the root cgroup denies every block device but the
  volume's mapping, and the character devices that reach the same hardware
  (SCSI generic, NVMe controllers and their generic nodes), to every process
  of the session.
- Every decoy disk is set read-only at the block layer, and the
  device-mapper control node is denied once the volume is attached, so no new
  mapping can reach a disk.
- Any device-mapper, md or loop device of non-zero size that `nails-init`
  did not make stops the entry with a power-off.
- The kernel command line is a constant that `nails-init` checks word by
  word: `luks=no`, `fstab=no` and `systemd.gpt_auto=0`, among others, keep
  the volume's systemd from opening or mounting a decoy disk.
- Other NVMe drives get no driver: `activate` lists them, and `nails-init`
  writes `none` to each one's driver override before any module loads.

The fence lane runs each of these under a strict oracle that watches every
drive from the first instruction of the new kernel (cells F1 to F8, V1 and
V2, and the stops W1 to W12 in
[nix/kexec-tests](../../nix/kexec-tests/README.md)). Its cells try writes
through every node and device number of the decoy's disks, `SG_IO` and NVMe
passthrough included, and must see none reach a disk.

The fence stands against programs that write where they should not, not
against root in the session setting out to undo it: root can detach the
device program and clear the read-only flags, as the fence cells' breach rows
do on purpose. The tripwire (below) sees a write that then reaches the
volume's own disk outside its mapping; nothing sees one that reaches another
disk.

The tripwire, a service of the session, reads the volume disk's write
counters every second and detects a write that did not come through the
volume's mapping. It powers off at the first alarm. It does not prevent such
a write: the fence does.

The decoy's own shutdown into the session writes no more to the decoy's disk
than a stock `systemctl kexec` does, and nothing outside the volume from the
decoy's last userspace instant on (the flow cells `kexec-flow-f1`;
`kexec-flow-m1` with a second decoy disk; `kexec-flow-u1` and `kexec-flow-u2`
with the volume on USB; `kexec-flow-a1` on SATA; `kexec-flow-n1` and
`kexec-flow-n2` with other NVMe drives).

Disks plugged in during the session stay fenced until root opens one with
`nails-kexec unfence`; [the operator guide](operator-guide.md#removable-media)
has the steps. See [Open findings](#open-findings) for the late-found disk.

### The power-off ending

Every end of a session is a power-off:

- Every systemd ending (`poweroff`, `reboot`, `halt`, `kexec`,
  `ctrl-alt-del.target`, `soft-reboot`, and their forced forms) powers the
  machine off. The power-off hook that `nails-init` installs powers off for
  every verb but exactly `poweroff`, which powers off anyway (cells E1 to
  E9).
- `nails-kexec deactivate` and `emergency` power off (cells E11 to E13);
  `emergency` does not wait for a sync that hangs.
- The listener powers off at the chord (Ctrl+Alt+Backspace twice within two
  seconds) and at a lid that closes (cells E15 and E16, on a NixOS system).
  Any end of its unit powers off too (cells E17 and E18). On a cloned system
  no listener runs yet ([Open findings](#open-findings)).
- The tripwire powers off when no user's process arrives in a login within
  ten minutes, and on any error of its own.
- From the final kernel load on, every failure of the entry powers off:
  there is no way back to the decoy once the keys may be in the running
  kernel's memory.
- `nails-init` reads the hardware clock before it opens a disk, and powers
  off when the kernel image is more than 15 minutes old by that clock, more
  than a minute in its future, or when the clock does not read (stops W10 to W12, and the expiry cell X1, which
  restarts into a kernel an entry left loaded).

A reboot that root forces past systemd (`systemctl reboot -ff`, the
`reboot` system call), SysRq+B and a reset button are not stopped. Each
restarts the machine without a power cycle.

### The session's kernel

- No kexec in the session: `kexec_load_disabled` is set on the command line.
- No EFI runtime and no crash store: `efi=noruntime`, `erst_disable` and
  `pstore.backend=none`, so no crash of the session writes an EFI variable.
- A cloned system boots locked down (`lockdown=integrity`), and `nails-init`
  stops unless the kernel runs the lockdown module. A NixOS system built by
  `init` does not boot locked down.
- `timers.target` and the cron daemons are masked at every entry, and on
  NixOS `init` turns off every timer, cron, fcron and at job of the
  configuration (cell E10 plants such jobs, and none may run).
- `firmware_attributes_class` and `gsmi` are kept from loading, and a kernel
  that builds either in is refused.

## The event logs

Design A writes one log of its own, and refuses or names the logs of others
that would date a session.

### The entry journal

Each entry leaves lines in `var/lib/entry/journal` on the volume, never on
the decoy: `attempted` from `activate`, `arrived` from the session once a
user has logged in, or `no-arrival` before the tripwire's power-off. The
next `activate` reads it to tell a kernel that arrived from one that did
not, and `status` shows the last entry. The journal is on the volume, so
whoever opens the volume sees when it was entered. A volume mounted
read-only cannot take the line, and `activate` refuses there. No line
records a clean end.

### The drive's own event log

An NVMe drive that keeps a persistent event log (Identify Controller, LPA bit
4) records its own resets and power cycles, out of reach of any host. That holds
for every NVMe drive in the computer, since the session's power cycles reach
them all. `activate` refuses a computer with such a drive unless the settings
file accepts each by its serial (`accept-drive-log`). Once accepted, the drive's
log is a residual ([residue catalog](residue-catalog.md)).

### Firmware logs

`activate` refuses a machine whose firmware keeps an event log in flash that
the kernel writes to (coreboot's log, Google's GSMI). On Chrome EC, Dell, HP
and Lenovo machines it prints a note: their firmware keeps records of its own
that no interface shows, and they may date a session.

A server's management controller (IPMI) runs while the computer is off and
keeps a dated log of its power. `activate` refuses a computer with one unless
the settings file accepts it by the computer's UUID (`accept-controller-log`).

## RAM

- **The keys on the way.** `activate` runs from a sealed copy of itself in
  RAM, with its memory locked and no core dump, and puts the volume's keys
  into the RAM disk of the kernel it loads. The running kernel copies that RAM
  disk into memory of its own and frees it as it is, which nothing in
  `activate` can wipe. That is why every failure from the final load on
  powers off.
- **The decoy's memory.** The kexec does not clear the decoy's memory: the
  new kernel takes over RAM as it finds it. What the decoy held (its volatile
  journal, its page cache) stays in RAM until it is overwritten or the power
  goes.
- **The session's memory.** The session's kernel runs with `init_on_free=1`
  and `nohibernate`. `init` gives a NixOS system no swap, and a clone's swap
  on a disk is refused on the decoy before the copy. zram swap stays in RAM.
- **The end.** The power-off ends both. RAM keeps data for a while after it,
  so leave the machine off for a few minutes before you hand it over. A warm
  reset (above) keeps RAM.

## Residuals

What design A cannot keep off the decoy, or off other records, is in the
[residue catalog](residue-catalog.md), each row with what bounds it and
whether anything detects it. The largest classes:

- what the decoy logs before the entry, on a decoy that is not amnesic;
- the decoy's ordinary shutdown at the entry, and its next cold boot, which
  look like any shutdown and boot but leave the session's hours unaccounted
  for (SMART power-on hours, timer catch-ups);
- the drive's and the firmware's own records;
- what other machines saw of the session on the network;
- RAM, until the power has been off for a while.

## Open findings

The last review of design A (2026-12-23) left these open. Each has a fix in
review or in work, and each must be closed or stay listed here before the
switch lands.

| Severity | Finding | State |
|---|---|---|
| High | `unfence` can open a decoy disk that the session's kernel found only after the fence (a slow USB disk, for one): such a disk counts as new, and a write to it was shown in a VM | fix in review (#440) |
| Medium | On a cloned system no listener runs, so the chord ends nothing there; and the lid ends nothing while the desktop holds the lid lock (KDE Plasma) | fix in review (#436) |
| Medium | Tor mode: the desktop user can reach the network past the packet filter through NetworkManager, without root (found by reading) | fix in review (#432) |
| Medium | A process whose leader thread ended was not judged by the check of the window before the entry | fix in review (#435) |
| Medium-low | A media change in a card reader opened with `unfence` revokes nothing | fix in review (#440) |
| Low-medium | `init --clone` replaces whatever is at `<volume>/nails`, the engine included | fix in review (#438) |
| Low | The quick endings (the chord, the lid, `emergency`) leave a wake alarm the session set armed | fix in review (#436) |
| Low | On x86 the entry itself disarms a wake alarm the decoy had set (found by reading) | open |
| Low | The listener's fail-closed rule covers fewer errors than the preview's text says: a keyboard it cannot read is dropped, not a reason to power off | fix in review (#436) |
| Low | The clone sets the mode of the directories it installs into, not their owner, and its busy check follows Fedora's linked rpm directory, which stamps that link's access time | fix in review (#438) |
| Low | `Top` is opened again by path instead of from the descriptor `init` holds (found by reading) | fix in review (#435) |

Tests that do not yet prove what the sources say: no cell runs the Tor mode
through `init` and `activate`; the removable-media cells E19 and E20 use one
virtio disk only; no cell judges the clone's access times on a real kernel
(one run measured none); the test that `init` writes never leave the
volume's mount is in review (#435).

## What has not been validated

- No real computer has run a session yet. Every cell runs under QEMU, and
  the hardware rules (graphics, IOMMU groups, watchdogs, firmware logs) are
  from documentation and unit tests.
- Whether a laptop's unbound NVIDIA GPU stays quiet through a session has not
  been measured.
- The desktop images of each distribution have not run the entry yet: the
  distribution cells use cloud images.
