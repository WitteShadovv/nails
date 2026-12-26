# Threat model

This page says what NAILS defends against, what it enforces, and where it stops. It
describes the code on `next`, which becomes 0.4.0.

Each sentence of this page that says the code refuses, enforces, detects or prevents
something has a row in [docs/claims.toml](claims.toml). The row names the test or CI job
that proves it. Otherwise it says that nothing proves it yet or that it states a limit.
Known problems are under [Open findings](#open-findings), and
[Where the evidence ends](#where-the-evidence-ends) lists what the tests do not cover.

**Contents:** [How a session runs](#how-a-session-runs) ·
[Adversary](#adversary) · [Assumptions](#assumptions) ·
[Out of scope](#out-of-scope) ·
[Compelled disclosure](#compelled-disclosure-of-the-decoy) ·
[Before the entry](#before-the-entry) ·
[The window on the decoy](#the-window-on-the-decoy) ·
[The write fence](#the-write-fence) ·
[How a session ends](#how-a-session-ends) ·
[Residual channels](#residual-channels) · [Open findings](#open-findings) ·
[What is proven](#what-is-proven) ·
[Where the evidence ends](#where-the-evidence-ends)

## How a session runs

You keep an ordinary Linux system, the *decoy*, and an encrypted volume that holds a
second, complete system.

1. On the decoy, `nails activate` checks the computer and the decoy and asks once. It then
   closes the volume and loads the kernel for the session. The volume's keys are in that
   kernel's RAM disk.
2. The decoy shuts down in order. Its systemd restarts into the loaded kernel by kexec
   without going through the firmware.
3. `nails-init` is the first program of the new kernel. It puts up the write fence, opens
   the volume and starts the volume's own system. That is the hidden session.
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
- **A decoy that keeps no logs up to the entry.** Between `activate` and the kexec the
  decoy still runs, with its shell, its shutdown and every daemon that logs it.
  [Decoy requirements](decoy-requirements.md) says what it must not keep.
- **No swap on a disk and no hibernation.**
- **A working IOMMU** that is on in the firmware and on the decoy's kernel command line. It
  keeps a device from writing the new kernel's memory with an address from the decoy.
- **Hardware the entry can restart warm.** The graphics come back without a power cycle. No
  hardware watchdog is left running, and there is no firmware event log in flash.
- **A trusted volume and a trusted root on the decoy.** The programs on the
  volume are root's and come from one build, and the volume's system is yours.
  NAILS runs as root and does not check itself at run time.
- **A power-off at the end, and a few minutes off** before anyone else gets
  the computer, so that RAM loses what the session held.
- **systemd 254 or newer on the decoy**, whose logind restarts into a loaded
  kernel on request.

## Out of scope

NAILS does not defend against:

- anyone with access to the running computer, during a session or on the decoy
- memory forensics during or shortly after use, cold-boot attacks included
- firmware or hardware tampering, keyloggers and physical surveillance
- side channels such as timing, power or electromagnetic analysis
- being made to disclose the volume's credentials, physical coercion, and coercion that
  goes on after the decoy is unlocked
- an adversary who images the disk more than once and compares the images
- network observers and remote services. They see the session's traffic, and what it sends
  to a server stays there. The optional [Tor mode](kexec-preview.md#the-tor-mode) hides
  where you connect but not that you use Tor.
- records that a domain controller, an employer's device management or another computer
  keeps about the decoy
- a program in the session that has root and sets out to undo the write fence

## Compelled disclosure of the decoy

**In scope:** you are made to unlock the decoy once, and it is then examined offline
without your help. This is the adversary above with the outer encryption gone. In that
case:

- The session leaves nothing on the decoy's disk but the
  [residual channels](#residual-channels), if the assumptions hold.
- Nothing on the decoy starts the hidden system or names it
  ([Invariant](#invariant)).
- The *setup* does leave traces such as encryption tools, a volume header or shell
  history. NAILS does not hide them. `nails verify --offline --examiner` lists the ones it
  knows on an image of the decoy, so that you can remove or explain them ([setup traces](residue-catalog.md#setup-traces)).

**Not in scope:** whether the volume can be told apart from random data. That
depends on the encryption tool. A LUKS header shows that an encrypted volume
is there. VeraCrypt says its
[hidden volume](https://veracrypt.jp/en/Hidden%20Volume.html) should be
impossible to prove only if
[its requirements](https://veracrypt.jp/en/Security%20Requirements%20for%20Hidden%20Volumes.html)
are followed. NAILS uses such a volume from an installed Linux system, and that is not one
of the ways that page allows.

## Invariant

**Nothing that enables the hidden system stays on the decoy.** There is no boot entry,
initrd hook, unit, configuration file, EFI variable or program. Everything needed to enter
lives on the volume, and the loaded kernel is in RAM only. A boot entry that knew about the
hidden system would be evidence by itself.

The session cannot add one either. The decoy's EFI system partition is behind the write
fence, and the session's kernel runs without EFI runtime services
([The session's kernel](#the-sessions-kernel)).

## Before the entry

`activate` refuses, while the decoy still runs and the volume is still open,
what its checks find that would leave a record on the decoy or stop the
restart. There is no override. A refusal prints its identifier, and
[kexec-refusals.md](kexec-refusals.md) says what to do for each.

**The decoy's own records up to the kexec.** These are refused:

- a journal, syslog or audit log on a disk, or process accounting
- a program that saves the disks' counters with the time, such as sysstat
- a program that records the terminal
- an armed crash kernel, a crash reporter or a crash store that cannot be muted
- a locate database run
- an upgrade set to run at the shutdown
- swap on a disk
- smartd's logs of the drive's counters
- fapolicyd, or a program that watches the volume's files
- a saved disk passphrase
- a line of the decoy's fstab, crypttab or NixOS configuration that names the volume

It only warns for a shell that writes each command to its history as it runs, for sudo's own
log file and for core dumps kept on a disk.

**What would stop the restart.** These are refused:

- a program that blocks the shutdown
- a masked `poweroff.target`
- a container
- a unit that stops when the shell ends
- a kernel load that is not allowed or already done

**The hardware.** These are refused:

- no IOMMU, or one in passthrough
- attached removable media
- a volume's disk behind Thunderbolt or USB4
- graphics that cannot start again warm
- a firmware event log
- a management controller, or an NVMe drive with a persistent event log, that you did not
  accept
- a running hardware watchdog
- another NVMe drive that cannot be kept without a driver

**The volume.** These are refused:

- crypt layers the entry does not take
- a key in the kernel keyring
- a visible header that you did not accept
- a kernel or modules of the volume's system that the entry cannot use

The IOMMU rule is about stale DMA: a device that the decoy's kernel set up and
that still writes to memory after the restart. NAILS reads the state from the
decoy's own kernel, so the rule does not help against a decoy kernel that lies.
The session can run another kernel, so `nails-init` holds that one to the same rule.
If it leaves a device out of the IOMMU, the computer turns off at the start of the session.
Drivers built into that kernel have run by then, and a device that is added later is not
judged ([more](kexec-preview.md#how-the-entry-ends)).

`activate` refuses before the keys are formed what would stop the restart and
can be known before. It judges the attached storage before its question and
again after the answer. A check sees only what it looks for. The
[residue catalog](residue-catalog.md) lists what none of them sees.

From the final kernel load on there is no way back to the decoy. The keys may
then be in the running kernel's memory, so every failure that
NAILS sees from there powers the computer off at once. A kernel that crashes or
hangs is not among them ([below](#how-a-session-ends)). Only when the next start cannot
load a driver or find the volume does it wait for ten seconds. By then it has wiped the keys
([the numbers](kexec-preview.md#the-stop-numbers)).

Before that load NAILS has the kernel send Ctrl+Alt+Del to a process of its own
that ignores it. So the keys do not turn the decoy's shutdown into a plain
restart, which would leave the session's keys in RAM. One gap stays with systemd
257 or newer. In the last seconds of the shutdown it gives the keys back to the
kernel, and one press then restarts the computer into the decoy without a power
cut.

## The window on the decoy

`nails gui` opens a [window](gui.md). On the decoy the desktop, its shell
extensions and its logout can write down that a program ran. So the launcher
opens the window there only on a desktop that passed the
[trace test](gui.md#the-trace-test). It takes the desktop's name from
[your session](gui.md#on-the-decoy). On those desktops these limits remain:

- **What it may leave.** The trace test covers a default installation of one
  release. A program you added that records windows, commands or the clipboard
  can keep more. Plasma saves the names of the programs with an open window at a
  logout, and the window goes by Konsole's name there. Fedora ships with this
  turned off.
- **Plasma's access times.** Plasma reads two files of Konsole's when the window
  opens, and Konsole's icon where its cache does not hold it. The decoy's access
  times can then show that a Konsole window was opened. A real Konsole would
  have dated many more files. A decoy mounted `noatime` records none of it. The
  task bar can also change Plasma's own cache, as it does for a real Konsole.
  [More on this](gui.md#on-the-decoy).
- **Other programs of your account can operate the window**, and its helper is
  root. The kernel keeps them from attaching to a window that `sudo` started,
  unless one gets into the window's group and the kernel lacks the fix for
  CVE-2026-46333. They can still press its buttons through the accessibility
  bus. They can put files into the window's folder before it reads them. They can
  also put a Wayland socket of their own where the window looks for the
  desktop's, and so see and operate it. Such a program could trick you out of
  your `sudo` password as well. Do not open the window on a decoy whose programs
  you do not trust.
- **A stick or another disk that was mounted when the window started** stays in
  use until the window closes. Close the window before you unplug the stick.

## The write fence

The fence keeps the session's writes off every disk but the volume's own
mapping and a removable disk you open yourself. `nails-init` puts it up before
it opens the volume, and it stays until the power-off.

- A device program on the root control group denies every process of the
  session every block device but the volume's mapping, loop devices and zram. It also
  denies the character devices that reach the same hardware (SCSI generic, NVMe
  controllers). It does not deny the control devices of hardware RAID
  controllers (MegaRAID, Adaptec, 3ware), through which root can reach a disk behind one.
- The disks found by then are also set read-only at the block layer. Device-mapper's
  control node is denied once the volume is open.
- A device-mapper, md or loop device that `nails-init` did not make ends the
  entry in a power-off.
- The kernel command line is a constant that `nails-init` checks word by word.
  `luks=no`, `fstab=no` and `systemd.gpt_auto=0` are among its words, so the
  volume's systemd opens and mounts no decoy disk by itself.
- Another NVMe drive gets no driver.

VM tests attack the fence with writes through every node and device number of the decoy's
disks. They also use SCSI and NVMe passthrough. Meanwhile the host watches every drive from
the first instruction of the new kernel ([nix/kexec-tests](../nix/kexec-tests/README.md)).

The fence stops programs that write where they should not. Root in the session can take it
down on purpose.

**The tripwire.** A service of the session reads the write counters of the
volume's disk every second. It detects a write to that disk that did not come
through the volume's mapping, and powers off. It does not prevent the write,
and it does not watch other disks.

**Removable disks.** A USB disk or an SD card that shows up during the session
stays closed until root opens it with `nails unfence`. No other disk can be
opened. NAILS cannot tell a USB disk you plugged in during the session from one
that was attached before without the decoy showing a medium in it. So open only a disk you
plugged in yourself
([details](kexec-preview.md#removable-media-in-a-session)).

## How a session ends

Every way to end a session ends in a power-off:

- `nails deactivate` shuts the session down in order. `nails emergency` powers
  off at once and waits at most a second for a sync.
- Every systemd ending (`poweroff`, `reboot`, `halt`, `kexec`, `soft-reboot`,
  Ctrl+Alt+Del and the forced forms) powers off through a hook that `nails-init`
  installs. Ctrl+Alt+Del held down powers off from systemd itself without the hook.
- Ctrl+Alt+Backspace pressed twice within two seconds and a lid that closes power
  off at once, on NixOS and on a cloned system alike. That also holds while the desktop
  handles the lid itself
  ([details](kexec-preview.md#ending-the-session-at-once)).
- The tripwire powers off when no normal user has logged in within ten minutes.
  A user of a domain or of systemd-homed counts too. A login as root does not
  count, so root alone is powered off as well.
- A start that installs a waiting offline update, where nobody can log in, ends after two
  hours at the latest, finished or not. So does one that relabels the system for SELinux.
  Until then the volume is open with nobody logged in.
- `nails-init` powers off when the loaded kernel is more than 15 minutes old by
  the hardware clock, so that a kernel left loaded is not entered later.

A power-off can hang in the kernel, for example in the driver of a graphics card or a USB
device. `nails emergency`, Ctrl+Alt+Backspace, the tripwire and `nails-init` then restart
the computer into the decoy about 30 seconds after they began to power off. `nails-init`
cannot do that before it has mounted `/proc` and in the moment when `/proc` moves into the
hidden system.

An orderly shutdown has the same limit in its last step, the hook. When the lid closes, an
orderly shutdown usually runs beside the power-off. It can kill the program that holds the
limit, mostly on systemd before 257, and then the hook's limit counts. A restart through the
hook can take up to two minutes.

A restart ends the session, but RAM keeps its contents until the power is off. So turn the
computer off when you find it in the decoy. A computer that needs more than 30 seconds to
power off restarts as well.

These power-offs have no limit. If one hangs, hold the power button:

- `nails emergency` when another shutdown, for example from the power button, starts before
  its 30 seconds are over and ends the login session it runs in. This happens on systemd
  257 and later
- `systemctl poweroff -ff`
- SysRq+O
- the one systemd makes when it crashes itself
- Ctrl+Alt+Del held down
- the firmware's part of any power-off, which comes after the kernel has stopped

NAILS does not stop a reboot that root forces past systemd, SysRq+B or a reset button. It
also does not stop Ctrl+Alt+Del in about one second late in a shutdown. By then systemd's
last program has given the keys back to the kernel, and the tripwire has not yet taken them
away again. Each of these restarts the computer without cutting its power, and RAM keeps
its contents. A kernel that crashes or hangs leaves the computer on with the keys in memory
until you hold the power button. That goes for the session's kernel and for the one being
started.

However a session ended, the next power-on starts the decoy.

## The session's kernel

- `kexec_load_disabled` is set, so the session loads no other kernel.
- Ctrl+Alt+Del is left to systemd from the kernel's start
  (`sysctl.kernel.ctrl-alt-del=0`), so the keys restart nothing while
  `nails-init` runs.
- `efi=noruntime`, `erst_disable` and `pstore.backend=none` turn off the EFI runtime services
  and the crash stores, so a crash of the session writes no EFI variable.
- `firmware_attributes_class` and `gsmi` are kept from loading, and a kernel
  that builds either in is refused.
- Freed memory is wiped (`init_on_free=1`), and hibernation is off.
- `init` gives a NixOS system no swap, and a clone's swap on a disk is refused
  by `init --clone`. zram stays in RAM.
- A cloned system runs with kernel lockdown (`lockdown=integrity`). A NixOS system that `init`
  built does not.
- Timers and cron jobs are masked, so that no inherited backup or sync job runs. Other
  services of the volume's system do run. Before its question `activate` names those it knows
  may reach other computers.

## What the hidden environment shares with the decoy

The session has its own kernel, userland, accounts and files. It shares:

- the hardware with its MAC addresses, serial numbers and firmware
- the line and the network card. At every entry NAILS hands the session the decoy's current
  host name, machine-id, network profiles and MAC address policy. The DHCP client id, the
  DUID and the stable IPv6 addresses come from the machine-id. So the local network should
  see the same computer ([what can still differ](#the-session-on-the-local-network)).
- the hardware clock
- what you copy or log in to. An account or a sync client used on both sides links them and can
  bring a hidden file back to the decoy.

### The session on the local network

The network always sees when the computer restarted. It can still tell a session apart by:

- other network programs, program versions or another kernel than the decoy's. They show in
  the DHCP options and the vendor class.
- a NixOS system's own SSH host keys
- the traffic itself

With `identity own` in the volume's settings the session shows a second computer on the same
card, with the date of every session. [The network identity](kexec-preview.md#the-network-identity)
lists the rest and what no test covers.

## Residual channels

The [residue catalog](residue-catalog.md) lists what NAILS cannot keep off the decoy or off
other records. It says what bounds each trace and whether anything can see it. The largest
ones are:

- what the decoy logs before the entry, on a decoy that keeps logs
- the decoy's shutdown at the entry and its next cold boot. They look like any shutdown and
  boot, but the hours between them are missing from the decoy's records while the drive's own
  counters went on.
- the drive's and the firmware's own records
- the battery's charge. UPower on the decoy writes it to `/var/lib/upower` with the time. A
  session on battery leaves a charge that fell while the computer seems to have been off. Stay
  on the charger ([how](operator-guide.md#the-first-entry)).
- what other computers saw of the session on the network
- RAM, until the power has been off for a while. The kexec does not clear the decoy's memory
  either.

**The entry journal.** NAILS writes one log of its own, `var/lib/entry/journal` on the volume.
It has a line for each attempt and one for its arrival. Whoever opens the volume sees when it
was entered.

**Drive and firmware logs.** An NVMe drive with a persistent event log records
its power cycles where no host can remove them. That goes for every NVMe drive in the
computer, the decoy's own included. `activate` refuses a computer with
such a drive unless the settings file accepts each by its serial
(`accept-drive-log`). A server's management controller (IPMI) runs while the
computer is off and keeps a dated log of its power. `activate` refuses a
computer with one unless the settings file accepts it by the computer's UUID
(`accept-controller-log`). `activate` refuses a machine whose firmware keeps an
event log in flash that the kernel writes to (coreboot's log, Google's GSMI).
On Chrome EC, Dell, HP and Lenovo machines it only prints a note, because their firmware may
keep records that no interface shows.

**Firmware variables.** Some firmware keeps variables of its own that change with
how the computer was started or switched off. NAILS doesn't control them. No
published test compares them after a session and after an ordinary shutdown.

## Open findings

Known and not fixed on `next` when this page was last changed. "In review"
means that a fix is a pull request, not that it is in the code.

| Severity | Finding | State |
|---|---|---|
| Low | On x86 the entry disarms a wake alarm the decoy had set (found by reading the code). | open |

## What is proven

Nobody can prove that a whole computer leaves no trace. Some decisions of NAILS are small
enough to prove, and [Kani](https://model-checking.github.io/kani/) does that once a week:

- **The rules of the write fence.** They open the volume's mapping, loop devices, zram and
  what you opened with `nails unfence`. They deny every other block device and the character
  devices of their list, whatever numbers the kernel gave them. This is proven for up to
  three opened devices and for every driver of the list.
- **The program made from these rules.** The kernel runs it at every open. For three typical
  sessions it is proven to answer as the rules do. For other sessions, tests compare the two
  with random rules and with the device lists of real kernels.
- **The tripwire's count.** While the volume is idle, a single sector that its disk counts as
  written past the mapping is an alarm at the next reading.
- **The place of the volume.** The range that NAILS maps lies inside the volume's partition,
  or inside the disk if the disk has no partitions.

The start-up is tested with one fault at a time. Each call to the kernel fails once. Each file
it finds is missing, empty and broken once. Each file it makes finds its place taken once. The
computer then powers off, or the session starts with the same protection as without the
fault. This test starts one kind of volume, a partition with one layer of encryption.

The proofs take Linux at its word. They assume that it asks the device program at every open
and that its counters count. The VM tests check that on real kernels. Drives and firmware
keep records that no proof about NAILS reaches ([Residual channels](#residual-channels)).

## Where the evidence ends

The automated tests run in virtual machines. NAILS has also run on real
computers, but only a few have been tried. Graphics cards, firmware and IOMMU setups differ.
Run `nails check` and a practice session to find out about yours.

These gaps are left:

- What this page says about graphics, lids, Wi-Fi, docks and firmware logs rests on
  documentation and unit tests. No automated test covers it on hardware.
- One distribution test runs a desktop, Fedora KDE Plasma, to test the lid. The others use
  cloud images without one.
- From Linux 7.4 on the kernel leaves AMD graphics out of the IOMMU, so `activate` refuses such
  a kernel there, on the decoy and on the volume. This was read in the kernel's source.
- The stop for a device that the session's kernel leaves out of the IOMMU was tested in a
  virtual machine without an IOMMU. Only unit tests cover a kernel that leaves out one device.
- Nobody has measured whether an unbound NVIDIA GPU stays quiet through a session.
- The nightly tests search the decoy's disk image with forensic tools after a session on two
  test decoys, a Debian 13 and a Fedora 44 cloud image. On Fedora's btrfs no timeline of the
  file system is made. No other distribution is scanned.
- No test takes the Tor mode through `init` and `activate`.
- No test shows each refusal on a stock Ubuntu install.
