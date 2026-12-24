# Threat model

This page says what NAILS defends against, what it enforces, and where it
stops. It is the only place the threat model is written down; the other
documents link here. It describes the code on `next`, which 0.4.0 is planned
to ship. No release has this design yet.

Each sentence of this page that says the code refuses, enforces, detects or
prevents something has a row in [docs/claims.toml](claims.toml). The row names
the test, VM cell or CI job that proves it, or says that nothing proves it yet
or that it states a limit. Everything known to be broken or unproven is under
[Open findings](#open-findings) and
[What has not been validated](#what-has-not-been-validated).

**Contents:** [How a session runs](#how-a-session-runs) ·
[Adversary](#adversary) · [Assumptions](#assumptions) ·
[Out of scope](#out-of-scope) ·
[Compelled disclosure](#compelled-disclosure-of-the-decoy) ·
[Before the entry](#before-the-entry) · [The write fence](#the-write-fence) ·
[How a session ends](#how-a-session-ends) ·
[Residual channels](#residual-channels) · [Open findings](#open-findings)

## How a session runs

You keep an ordinary Linux system, the *decoy*, and an encrypted volume that
holds a second, complete system.

1. On the decoy, `nails activate` checks the computer and the decoy, asks
   once, closes the volume and loads the kernel for the session, with the
   volume's keys in that kernel's RAM disk.
2. The decoy shuts down in order, and its systemd restarts into the loaded
   kernel by kexec, without going through the firmware.
3. `nails-init`, the first program of the new kernel, puts up the write fence,
   opens the volume and starts the volume's own system. That is the hidden
   session.
4. Every end of the session is a power-off. The next power-on starts the
   decoy.

The session mounts none of the decoy's disks.

## Adversary

The adversary gains full, **offline** access to the computer's disks and
firmware after the fact, typically by taking a powered-off computer. They can
image every disk, read every unencrypted block, file system journal and log,
look at the EFI system partition and the EFI variables, and compare the decoy
with what a plain installation would hold. They want to show that a hidden
system was used. A single trace of its use is enough for that, even when its
contents stay encrypted.

They may also make you unlock the decoy once, by legal order or by demand, and
then examine the unlocked decoy offline
([below](#compelled-disclosure-of-the-decoy)).

## Assumptions

The claims below hold only when all of these are true:

- **Full-disk encryption of the decoy**, whose credentials open the decoy and
  nothing else.
- **A volume whose encryption gives the deniability you need.** NAILS encrypts
  nothing and hides no volume. The volume is dm-crypt over a partition or a
  whole disk, with ext4 in it ([backends.md](backends.md)). It was made on
  another computer, not on the decoy.
- **An amnesic decoy up to the entry.** Between `activate` and the kexec the
  decoy still runs: its shell, its shutdown and every daemon that logs it.
  [Decoy requirements](decoy-requirements.md) says what it must not keep.
- **No swap on a disk and no hibernation.**
- **A working IOMMU**, on in the firmware and on the decoy's kernel command
  line, so that no device can write the new kernel's memory with an address
  from the decoy.
- **Hardware the entry can restart warm**: graphics that come back without a
  power cycle, no hardware watchdog left running, no firmware event log in
  flash.
- **A trusted volume and a trusted root on the decoy.** The programs on the
  volume are root's and come from one build, and the volume's system is yours.
  NAILS runs as root and does not check itself at run time.
- **A power-off at the end, and a few minutes off** before anyone else gets
  the computer, so that RAM loses what the session held.
- **systemd 254 or newer on the decoy**, whose logind restarts into a loaded
  kernel on request.

## Out of scope

NAILS does not defend against:

- anyone with access to the running computer, during a session or on the
  decoy;
- memory forensics during or shortly after use, cold-boot attacks included;
- firmware or hardware tampering, keyloggers, and physical surveillance;
- side channels such as timing, power or electromagnetic analysis;
- being made to disclose the volume's credentials, physical coercion, and
  coercion that goes on after the decoy is unlocked;
- an adversary who images the disk more than once and compares the images;
- network observers and remote services. They see the session's traffic, and
  what it sends to a server stays there. The optional
  [Tor mode](kexec-preview.md#the-tor-mode) hides where you connect, not that
  you use Tor;
- records that a domain controller, an employer's device management or another
  computer keeps about the decoy;
- a program in the session that has root and sets out to undo the write fence.

## Compelled disclosure of the decoy

**In scope:** you are made to unlock the decoy once, and it is then examined
offline without your help. This is the adversary above with the outer
encryption gone. For that case:

- The session leaves nothing on the decoy's disk but the
  [residual channels](#residual-channels), if the assumptions hold.
- Nothing on the decoy starts the hidden system or names it
  ([Invariant](#invariant)).
- The *setup* does leave traces: encryption tools, a volume header, shell
  history. NAILS does not hide them. `nails verify --offline --examiner` lists
  the ones it knows on an image of the decoy, so that you can remove or
  explain them ([setup traces](residue-catalog.md#setup-traces)).

**Not in scope:** whether the volume can be told apart from random data. That
depends on the encryption tool. A LUKS header shows that an encrypted volume
is there. VeraCrypt says its
[hidden volume](https://veracrypt.jp/en/Hidden%20Volume.html) should be
impossible to prove only if
[its requirements](https://veracrypt.jp/en/Security%20Requirements%20for%20Hidden%20Volumes.html)
are followed, and using such a volume from an installed Linux system, as NAILS
does, is not one of the ways that page allows.

## Invariant

**Nothing that enables the hidden system stays on the decoy**: no boot entry,
initrd hook, unit, configuration file, EFI variable or program. Everything
needed to enter lives on the volume, and the loaded kernel is in RAM only. A
boot entry that knew about the hidden system would be evidence by itself.

The session cannot add one either: the decoy's EFI system partition is behind
the write fence, and its kernel runs without EFI runtime services
([The session's kernel](#the-sessions-kernel)).

## Before the entry

`activate` refuses, while the decoy still runs and the volume is still open,
what its checks find that would leave a record on the decoy or stop the
restart. There is no override. A refusal prints its identifier, and
[kexec-refusals.md](kexec-refusals.md) says what to do for each.

- **The decoy's own records up to the kexec**: a journal, syslog or audit log
  on a disk, an armed crash kernel, a crash reporter, a crash store that
  cannot be muted, a locate database run, an upgrade set to run at the
  shutdown, swap on a disk, smartd's logs of the drive's counters, fapolicyd,
  a program that watches the volume's files, a saved disk passphrase, and a line
  of the decoy's fstab, crypttab or NixOS configuration that names the volume. For
  a shell that writes each command to its history as it runs, for sudo's own
  logs and for core dumps kept on a disk it only warns.
- **What would stop the restart**: a program that blocks the shutdown, a
  masked `kexec.target`, a container, a unit that stops when the shell ends, a
  kernel load that is not allowed or already done.
- **The hardware**: no IOMMU or one in passthrough, attached removable media, a
  volume's disk behind Thunderbolt or USB4, graphics that cannot start again
  warm, a firmware event log, a running hardware watchdog, another NVMe drive
  that cannot be kept without a driver.
- **The volume**: its crypt layers, a key in the kernel keyring, a visible
  header or a drive with a persistent event log that you did not accept, and
  the kernel and modules of the volume's system.

The IOMMU rule is about stale DMA: a device that the decoy's kernel set up and
that still writes to memory after the restart. NAILS reads the state from the
decoy's own kernel, so the rule is no defence against a decoy kernel that lies.

`activate` refuses before the keys are formed what would stop the restart and
can be known before. It judges the attached storage before its question and
again after the answer. A check sees only what it looks for: the
[residue catalog](residue-catalog.md) lists what none of them sees.

From the final kernel load on there is no way back to the decoy. The keys may
then be in the running kernel's memory, so every failure that
NAILS sees from there powers the computer off at once. A kernel that crashes or
hangs is not among them ([below](#how-a-session-ends)).

## The write fence

The fence keeps the session's writes off every disk but the volume's own
mapping and a removable disk you open yourself. `nails-init` puts it up before
it opens the volume, and it stays until the power-off.

- A device program on the root control group denies every process of the
  session every block device but the volume's mapping, loop devices and zram, and
  the character devices that reach the same hardware (SCSI generic, NVMe
  controllers). It does not deny the control devices of hardware RAID
  controllers (megaraid, mpt), through which root can reach a disk behind one.
- The disks found by then are also set read-only at the block layer, and
  device-mapper's control node is denied once the volume is open.
- A device-mapper, md or loop device that `nails-init` did not make ends the
  entry in a power-off.
- The kernel command line is a constant that `nails-init` checks word by word.
  `luks=no`, `fstab=no` and `systemd.gpt_auto=0` are among its words, so the
  volume's systemd opens and mounts no decoy disk by itself.
- Another NVMe drive gets no driver.

VM cells attack the fence with writes through every node and device number of
the decoy's disks, and with SCSI and NVMe passthrough, while the host watches
every drive from the first instruction of the new kernel
([nix/kexec-tests](../nix/kexec-tests/README.md)).

**What the fence is not.** It stands against programs that write where they
should not. Root in the session can take it down on purpose.

**The tripwire.** A service of the session reads the write counters of the
volume's disk every second. It detects a write to that disk that did not come
through the volume's mapping, and powers off. It does not prevent the write,
and it does not watch other disks.

**Removable disks.** A USB disk or an SD card that shows up during the session
stays closed until root opens it with `nails unfence`. No other disk can be
opened. NAILS cannot tell a USB disk you plugged in during the session from
one that was attached before but that the decoy did not show with a medium, so
open only a disk you plugged in yourself
([details](kexec-preview.md#removable-media-in-a-session)).

## How a session ends

Every end of a session is meant to be a power-off:

- `nails deactivate` shuts the session down in order. `nails emergency` powers
  off at once and waits at most a second for a sync.
- Every systemd ending (`poweroff`, `reboot`, `halt`, `kexec`, `soft-reboot`,
  Ctrl+Alt+Del, and the forced forms) powers off, through a hook that
  `nails-init` installs.
- On a NixOS volume system, Ctrl+Alt+Backspace pressed twice within two
  seconds and a lid that closes power off at once. On a cloned system they do
  nothing yet ([open finding](#open-findings)).
- The tripwire powers off when no normal user has logged in within ten minutes.
  A login as root does not count, so root alone is powered off as well.
- `nails-init` powers off when the loaded kernel is more than 15 minutes old by
  the hardware clock, so that a kernel left loaded is not entered later.

**Not stopped:** a reboot that root forces past systemd, SysRq+B and a reset
button. Each restarts the computer without cutting its power, and RAM keeps
its contents. A kernel that crashes or hangs, the session's or the one being
started, leaves the computer on, with the keys in memory, until you hold the
power button.

However a session ended, the next power-on starts the decoy.

## The session's kernel

- `kexec_load_disabled` is set, so the session loads no other kernel.
- `efi=noruntime`, `erst_disable` and `pstore.backend=none`: no EFI runtime
  services and no crash store, so a crash of the session writes no EFI
  variable.
- `firmware_attributes_class` and `gsmi` are kept from loading, and a kernel
  that builds either in is refused.
- Freed memory is wiped (`init_on_free=1`), and hibernation is off.
- `init` gives a NixOS system no swap, and a clone's swap on a disk is refused
  by `init --clone`. zram stays in RAM.
- A cloned system runs with kernel lockdown (`lockdown=integrity`); a NixOS
  system that `init` built does not.
- Timers and cron jobs are masked, so that no inherited backup or sync job
  runs. Other services of the volume's system do run: before its question
  `activate` names those it knows may reach other computers.

## What the hidden environment shares with the decoy

The session has its own kernel, userland, accounts and files. It shares:

- **the hardware**, with its MAC addresses, serial numbers and firmware;
- **the network**: the same line and the same network card. How the session
  names itself there differs. A clone uses the decoy's host name, machine-id,
  network settings and SSH host keys as they were on the day it was copied. A
  NixOS system that `init` built uses its own, so the local network can see a
  second computer on the same card ([open finding](#open-findings));
- **the hardware clock**;
- **what you copy or log in to.** An account or a sync client used on both
  sides links them, and can bring a hidden file back to the decoy.

## Residual channels

What NAILS cannot keep off the decoy, or off other records, is listed row by
row in the [residue catalog](residue-catalog.md), with what bounds each and
whether anything can see it. The largest:

- what the decoy logs before the entry, on a decoy that is not amnesic;
- the decoy's shutdown at the entry and its next cold boot. They look like any
  shutdown and boot, but the hours between them are missing from the decoy's
  records while the drive's own counters went on;
- the drive's and the firmware's own records;
- the battery's charge. UPower on the decoy writes it to `/var/lib/upower` with
  the time, so a session on battery leaves a charge that fell while the computer
  seems to have been off. Stay on the charger
  ([how](operator-guide.md#the-first-entry));
- what other computers saw of the session on the network;
- RAM, until the power has been off for a while. The kexec does not clear the
  decoy's memory either.

**The entry journal.** NAILS writes one log of its own,
`var/lib/entry/journal` on the volume: a line for each attempt and one for its
arrival. Whoever opens the volume sees when it was entered.

**Drive and firmware logs.** An NVMe drive with a persistent event log records
its power cycles where no host can remove them. `activate` refuses such a
drive for the volume unless the settings file accepts it by its serial
(`accept-drive-log`). It does not ask the computer's other drives, the decoy's
own among them: one of those that keeps such a log records the entry's restart
and the power-off, and nothing tells you. `activate` refuses a machine whose firmware keeps an
event log in flash that the kernel writes to (coreboot's log, Google's GSMI).
On Chrome EC, Dell, HP and Lenovo machines it only prints a note: their
firmware may keep records that no interface shows.

## Open findings

Known and not fixed on `next` when this page was last changed. "In review"
means that a fix is a pull request, not that it is in the code.

| Severity | Finding | State |
|---|---|---|
| High | A NixOS system that `init` built shows the local network its own host name, DHCP identity and IPv6 address, on the same network card as the decoy, so a session looks like a second computer (found by reading the code). A clone shows the decoy's as of the day it was copied, which can be out of date. | in work |
| Not rated | AMD graphics are not kept from the session's memory: the session's kernel does not ask the IOMMU to translate them, and from Linux 7.4 on the kernel leaves them out whatever the command line says, on the decoy too. `activate` refuses a decoy that runs such a kernel (`iommu-off`), so it needs an older one, such as 6.18 or 6.12. With a session kernel that leaves the graphics out, a stale graphics access is not stopped, and a flaw in the graphics driver or firmware reaches all memory, the volume's keys included (found by reading the kernel's source; not run on an AMD computer). | in review (#463) and in work |
| Medium | On a cloned system (Debian, Ubuntu, Fedora, Arch) no listener runs, so the chord and the lid end nothing. On KDE Plasma the lid ends nothing while the desktop holds it. | in review (#436) |
| Medium | The check for crash stores misses some that would record a crash of the decoy during the entry: a second ERST table, an IPMI controller's event log, `mtdoops`, and Hyper-V's crash report to its host. | in review (#451) |
| Medium | Process accounting (`acct`, `psacct`, `atop`'s accounting) is not looked for. On a decoy that keeps it, the programs `activate` starts, such as `cryptsetup`, `busctl` and `systemctl`, get dated records on the disk. Turn it off. | in work |
| Medium | With sudo's I/O logging on (`log_output` and its relatives), sudo stores everything NAILS prints on the decoy's disk. `activate` only warns. | in work |
| Medium | A management controller (BMC) of a server or workstation keeps an event log of its own. `activate` neither refuses nor mentions one. | in work |
| Medium | The decoy's `console=` words are carried into the session's kernel. With a serial console that something records, or serial-over-LAN, that record gets the session's boot messages, with the name `nails-init` in them. | in work |
| Low to medium | `check` and `activate` read some settings files of the decoy (systemd's, modprobe's, sysctl's, `/etc/default/kexec`) in a way that can update their access times: a group of files read at one moment, shortly before the shutdown. A decoy root mounted `noatime` records none. | in work |
| Low to medium | `init --clone` replaces whatever is at `<volume>/nails`. | in review (#438) |
| Low | The quick endings (the chord, the lid, `emergency`) leave a wake alarm the session set armed, which can start the computer later. | in review (#436) |
| Low | On x86 the entry disarms a wake alarm the decoy had set (found by reading the code). | open |
| Low | The listener drops a keyboard it cannot read instead of powering off. | in review (#436) |
| Low | The clone sets the mode, not the owner, of the directories it installs its programs into, and its check for a running package manager can change one link's access time on Fedora. | in review (#438) |

## What has not been validated

- **Real hardware.** The automated tests run in virtual machines, and there is
  no published record of runs on real computers. What this page says about
  graphics, lids, Wi-Fi, docks and firmware logs rests on documentation and unit
  tests.
- **Desktops.** The distribution cells use cloud images without a desktop.
- **An unbound NVIDIA GPU** may not stay quiet through a session. Nobody has
  measured it.
- **A forensic scan of the decoy's disk image** after a kexec session is not
  part of the nightly tests yet. The cells compare which blocks are written,
  not what an examiner's tools find.
- **The Tor mode** has no cell that goes through `init` and `activate`.
- **A stock Ubuntu install** has no cell that shows each refusal.
