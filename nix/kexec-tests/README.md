# The kexec harness

VM tests of the entry: `nails init`, `nails activate`, the write fence and every way a
session ends. The distributions other than NixOS are tested by
[`ci/kexec_distro.py`](../../ci/kexec_distro.py). The host-side package imports the
block-write oracle's core from `nix/e2e-tests/py`.

## Pieces

| File | What |
|---|---|
| `layout.json` | the layout constants: every disk's partitions and the data offset of each crypt stack (and the sectors it keeps after its data, `tail`), in 512-byte sectors |
| `cells.json` | the fence lane's cells: the drives, kernel and stack of each, the stops of nails-init and the ends of a session (an end may name drives of its own). The initrd carries the hardware clock's driver, the hidden drive's driver chain, and that of a decoy drive marked `early`. Every cell's QEMU starts its hardware clock at `rtc` (`-rtc base=`), and its configuration carries that reading as the image's |
| `../../nails-kexec/src/hidden-module.nix` | the NixOS module (shared with `nails init`) of a hidden system nails-init boots: no boot loader, no initrd, no mounts of its own, nails-init's power-off hook, and the user managers' `timers.target` masked in `/etc/systemd/user`, which outranks nails-init's mask in `/run` (E10's user timer rests on it) and the session marker (a locked striped image and accent colour where dconf is on) |
| `hidden-system.nix` | the hidden test system (the module, the driver's backdoor, the probe) and its ext4 image |
| `disks.nix` | the disks of the layout: GPT and decoy partitions built on the host, the hidden volume made in a build VM with the test volume key (a VeraCrypt one with VeraCrypt's own tool, allowed as unfree for that VM only). Each build checks the layers against the layout (`py/nails_kexec/plaintext.py`) and that the stack the entry translates, the bottom layer over a linear map of its data area at offset 0, reads the same plaintext as the tools' stack |
| `initrd.nix` | the uncompressed initrd nails-init boots from: the decompressed modules it loads (the hardware clock's driver on configuration lines of its own, loaded first), then `/init`, a link to the nails-init it carries in its store path, empty `run` and `tmp` directories, and `var` with an empty `var/empty` and the link `var/run` to `../run` |
| `lane.nix` | each cell's kernel, initrd with its configuration appended, and drives |
| `fence-lane.nix` | one NixOS test per cell, which `py/nails_kexec/fence.py` runs |
| `net-lane.nix` | the network cells N1 and N0 (below), which `py/nails_kexec/net.py` runs and `py/nails_kexec/wire.py` judges |
| `programs.nix` | the in-guest probe (`probe/kexec-probe.c`), a stand-in for nails-init (`stub/stub-init.c`), and the `/init` of the stray device-mapper stop (`stray/stray-dm.c`), which makes a device-mapper device and then runs nails-init as the same PID 1 |
| `flow-decoy.nix`, `flow-lane.nix` | the flow cells' decoy and their tests (below) |
| `py/nails_kexec` | the host side: the window over a run's drives, the strict verdict, the attack table, the sweep's judge, the cells, the flow cells, the network card's handover, and the build-time scripts |

The flake exposes the library as `legacyPackages.x86_64-linux.kexec`. The
harness's own smoke test, `kexec.smoke`, boots the LTS kernel into the
stand-in nails-init under the strict oracle and needs KVM. The hidden volumes
are made in a build VM and need KVM too. Every other piece builds without.

## The fence lane

Each cell is a NixOS test, `legacyPackages.x86_64-linux.kexec.fence.<cell>`,
that boots the hidden kernel with the cell's drives, into the packaged
nails-init (two stops apart: `stray-dm`, whose `/init` makes a device-mapper
device and then runs nails-init as the same PID 1, and `no-init`, which has
no `/init` and must halt in the kernel's panic), through the driver's `create_machine` with the cell's own
QEMU command, under the strict window from the first instruction:

```sh
nix build -L .#legacyPackages.x86_64-linux.kexec.fence.kexec-fence-f1
python3 -m ci.kexec run kexec-fence-f1   # with the strict retry rule
```

- A stop (`kexec-fence-w*`) must print nails-init's stop line with the
  number its cell provokes, or halt in the kernel's panic for the cell with
  no `/init`, and power off with nothing written.
- Every cell's QEMU starts the hardware clock at `rtc` of `cells.json`
  (2026-01-01 00:00:00 UTC, `-rtc base=`), and its configuration carries
  that reading as the image's, so nails-init, which reads the clock right
  after the configuration and before any other module, finds the image
  fresh. Three stops change that: the reading an hour before the clock's
  start (`stale-image`), an hour after it (`clock-back`), and no driver of
  the clock in the initrd (`no-clock-driver`).
- Every cell's QEMU has an IOMMU (`intel-iommu`), since nails-init stops where
  the session's kernel does not translate a device. One stop leaves it out (`no-iommu`).
- A cell (`kexec-fence-f*`) must reach the hidden system. Its attack table's
  nodes and device numbers come from the guest's sysfs, every drive checked
  against its layout, and what a row expects to read back, such as the
  device-mapper devices nails-init makes, from the host. It runs every row
  that applies and the device-number sweep,
  writes 200 MB (in paced pieces on the SD card, whose QEMU model stalls
  every vCPU during a long write) and a canary token to the hidden root,
  and, with a breach,
  detaches the device program and writes the sectors that border the data
  area.
- An end (`kexec-fence-e*`) reaches the hidden system and ends it one way,
  which QEMU must see as a power-off, or as a restart where a driver hangs.

Each cell's configuration (`py/nails_kexec/conf.py`) is the one the entry
writes for the same volume: the range starts at the volume's data offset in
its partition and is the bottom layer's length, that layer's offset is 0,
its match bytes are the data area's first 4 KiB, and of its optional words
only those the entry keeps stay. A golden test holds the two together:
`nails-kexec/tests/fixtures/entry.conf` is what nails-kexec's composition
and nails-fence's writer give for the inputs beside it (`entry-inputs.txt`),
and the harness's writer must give the same bytes (`test_conf.py`).

| Cell | Kernel | Drives and stack | What it shows |
|---|---|---|---|
| F1 | LTS | a LUKS2 hidden partition on virtio-blk beside decoy partitions | the same-disk layout, the module words' and the posture's rows, the breach at both ends of the data area |
| F2 | newest | a plain volume filling an NVMe disk with no partition table | a whole-disk range on an NVMe namespace (no sector borders it, so no breach) |
| F3 | LTS | a LUKS2 partition of an NVMe namespace beside decoy partitions | the NVMe controller and generic nodes refuse passthrough; one controller bound |
| F4 | newest | LUKS1 on virtio-blk, a decoy disk on virtio-scsi whose driver the initrd loads too, and a decoy USB disk the hidden system binds after the fence | the SCSI decoy's sd and sg nodes, made before the fence, refuse their open, an `SG_IO` WRITE(10) through each included; the USB disk gets no node, and none of its number can be made |
| F5 | newest | LUKS2 on an SD card beside decoy partitions | MMC block nodes denied, a range on `mmcblk` |
| F6 | LTS | LUKS2 on a USB disk, an NVMe decoy disk | the second-disk layout: the NVMe driver kept from loading, the decoy's function unbound, the USB disk's sd and sg nodes denied |
| F7 | newest, `qemu64` | LUKS2 `serpent-xts-plain64` on virtio-blk | with no AES-NI and no AVX the session arrives, though its configuration lists every Serpent module, the AVX ones included (nails-init goes on past a module that answers ENODEV or ENOENT; no row checks which of them loaded) |
| F8 | LTS | LUKS2 on virtio-blk, with a display function (`bochs-display`) and an audio function (`ich9-intel-hda`) on one slot, both listed as `nobind` | a dGPU kept unbound by its override: in the session both drivers load (`bochs`, `snd_hda_intel`) and neither function gets one, each reading `none` in `driver_override`. QEMU has no NVIDIA function, so the `power/control` write for `10de` is shown by nails-init's tests only |
| V1 | lts | a VeraCrypt hidden volume (Serpent-AES cascade) inside an AES outer volume, both made by VeraCrypt's own tool, opened by `cryptsetup --type tcrypt --tcrypt-hidden`, on virtio-blk | two crypt layers whose bottom starts past the outer volume's data and stops before its backup headers (layout `tail`) |
| V2 | lts | a VeraCrypt volume with an Argon2id header key, made and opened by VeraCrypt's own tool with the kernel's dm-crypt, on virtio-blk | a table VeraCrypt itself sets up, which cryptsetup cannot open |
| W1 to W13 | as F1 (W9 as F3) | one input changed each | no hidden disk, wrong first bytes, a truncated configuration, a `dm-mod.create=` word, an extra word, a device-mapper device made before nails-init starts, no `/init` (the kernel's panic), a whole-disk range on a partitioned disk, a second NVMe controller, an image an hour old by the hardware clock (stop 23), a clock that reads an hour before the image's formation (stop 23), no driver of the clock (stop 22), no IOMMU (stop 26) |
| E1-E10 | as F1 | | `systemctl poweroff`, `reboot`, `start kexec.target` (`systemctl kexec` itself refuses, with no kernel to load), `halt`, `ctrl-alt-del.target`, `soft-reboot`, `reboot -f`, `kexec -f`, `halt -f`; E10 waits for planted cron, timer and user-timer jobs, none of which may run, then powers off with a unit whose stop never ends |
| E11-E13 | as F1 | | the session's own ends, from the hidden system's `nails`: E11 `emergency` with a hard NFS mount of the guest's own export holding dirty pages after its server became unreachable (the cell first shows that `sync` does not return within 5 s), QEMU paused at the power-off within 6 s of the call (the 5 s bound and the lane's 1 s delay); E12 `systemctl reboot` in the same state, within 180 s (systemd-shutdown's own sync waits 30 s before it goes on); E13 `deactivate`. E11 and E13 are built only with nails-kexec in the image |
| E14 | as F1 | | `systemctl poweroff` with about 150 MB of unwritten data on the hidden root: the end's sync takes a while after systemd hands over to systemd-shutdown, and the tripwire must not alarm (no tripwire line, and systemd-shutdown's word in the kernel's log that it ended every process) |
| E15, E16 | as F1 | | the quick endings of `nails listen`, within 6 s, with nothing written outside the data area (the strict verdict): E15 Ctrl+Alt+Backspace sent over QMP to the guest's PS/2 keyboard, once (which must end nothing within 3 s) and then twice 0.5 s apart; E16 a uinput lid switch closed from its start (which must end nothing), opened, then closed, with the `handle-lid-switch` lock held as GNOME's gsd-power and KDE's PowerDevil hold it, so logind leaves the lid alone and the power-off can only be the listener's. Before the lid, E16 checks that logind's lid action is a power-off on battery and on mains, that `CanSuspend` and `CanSuspendThenHibernate` answer `na` or `no` and that `systemctl suspend` is refused (read as a word: the driver runs commands under `set -e`), so nothing suspends first. No real GNOME or KDE session runs: their closures do not fit the 4 GiB hidden partition. Built only with nails in the image |
| E17, E18 | as F1 | | the listener's own end, which must power off within 6 s as fail-closed asks: E17 a plain `kill` (SIGTERM) of it, E18 `systemctl stop` of its unit. Built only with nails in the image |
| E19 | as F1 | | removable media. A virtio-blk disk hot-plugged into a PCIe root port in the session, a disk on an internal bus that the kernel finds late: `nails media` lists it `fixed`, `unfence` refuses it (`media-fixed`), and a write through a node of its number is refused before and after. Then a stick (a USB card reader, `usb-bot` with a `scsi-hd` on QEMU's `null-co`, outside the window) hot-plugged into an xHCI controller: no `/dev` node is there and its write open is refused, `media` lists it `fenced`, `unfence` opens it, makes its node and records its size, and a write through `/dev/sda` passes; unplugged (`device_del`), the `nails-refence@` unit takes it off `/run/fence-open`, and a second stick on the same device number is refused again, through the first one's node too; then a USB disk that is not removable, a file of the host with an MBR and one partition: the partition does not show before the `unfence`, and after it `/dev/sda1` is there and holds what the file holds, the file is unchanged by the unfence, and a write through `/dev/sda1` reaches it; then `systemctl poweroff`. Built only with nails in the image |
| E20 | as E19, the stick only | | the revocation fails closed: after the `unfence`, `/run/fence-open` holds a line that is no opened disk's, so `refence` fails at the unplug and must power the session off by itself within 60 s. The tripwire is stopped before that, and systemd-shutdown may not have written to the kernel's log |
| E21 | LTS | LUKS2 on an NVMe namespace beside decoy partitions, and a decoy disk on SATA (`ahci`, `ide-hd`) whose driver the initrd does not carry | a disk of the machine's own found after the fence: its sequence number is above `nails-root`'s (or the cell fails as showing nothing), `media` lists it `fixed`, `unfence` refuses it (`media-fixed`), a write through a node of its number is refused before and after, no node of it is in `/dev`, and the strict verdict holds over the SATA drive |
| E22 | as E19, the stick only | | a medium changed in an opened reader: the stick's medium is taken out (QEMU's tray and medium commands), `refence`, which the reader's `change` event starts, takes the opened identity off the list, and a write through the node of the first `unfence` is refused; a second medium of another size is listed `fenced` under its own identity, opens with its own `unfence` and is recorded with its own size; a third put in at once (one event) is closed again; then the opened reader is unplugged while change events of it keep coming, one every 10 ms, so its stop meets a `refence` that a reload runs: the disk must leave the list, no instance of the unit may fail, and the session must still be up 20 s later |
| E23 | as F1, its hidden system with an offline update waiting | | an update without a login outlasts the ten minutes a session has for one: the image holds `/system-update`, so systemd boots `system-update.target` with a stand-in for the update, which takes the link away, runs `daemon-reload`, works for eleven minutes and restarts. It must finish, its restart must be a power-off, and the tripwire must not alarm. No real package manager runs, and the two hours an update has at most are shown by nails-tripwire's tests only |
| E24, E25 | as F1, with a USB keyboard (`usb-kbd` on an xHCI controller) as the only one: the machine has no PS/2 controller | | the chord of E15 on that keyboard, there from the start in E24 and plugged in during the session in E25. A session without it fails with "no USB keyboard in the session". Built only with nails in the image |
| E26 | as F1 | | a power-off that hangs: `scsi_debug` gives the session a disk with a write cache and then answers no command, so the kernel's power-off waits for the flush of that cache in the disk's shutdown. `emergency` must restart the computer (QEMU's `guest-reset`) by its last resort (`sysrq: Resetting` in the kernel's log), 30 to 40 s after the call (its 30 s limit, the lane's 1 s delay and slack), with nothing written outside the data area. Built only with nails in the image |
| E27 | as E26 | | `deactivate` with the same disk: systemd's shutdown runs in order, and its hook, which powers off for every verb, must restart the computer within 105 s of the call |
| E28 | as E26 | | the tripwire ends the session with the same disk: the disks' I/O is no longer counted, which is its alarm 2. Its watchdog sends SIGABRT five seconds into the power-off, and it must live on and restart the computer within 42 s |
| E29 | as E26 | | the lid closes with the same disk and no `handle-lid-switch` lock held, so logind powers off beside the listener. The computer must restart 30 to 105 s after the close. With systemd 257 or later systemd's shutdown waits in the kernel for the listener's power-off, so the listener's limit counts. If the shutdown kills the listener first, the hook's does |

## The network cells

N1 (`kexec-fence-n1`, and `kexec-fence-n1-newest` on the newest kernel),
N2 (`kexec-fence-n2`, below) and N0 (`kexec-fence-n0`), cells.json's `nets`, boot as F1 with one virtio NIC on QEMU's user network with `restrict=on` and a
`filter-dump` of every frame from the first instruction. N1's hidden system
has the tor mode on (`nails-kexec/src/tor-module.nix`, Tails' packet filter
around a local tor). Its tor has one directory authority at 203.0.113.10,
which never answers, so tor never bootstraps. N0 is the same system without
the mode.

QEMU's restricted network hands out no router, so the cells give the card
QEMU's addresses and both default routes through its gateway, and N0 the
LAN resolver: every outside probe reaches the rules instead of ending in
the routing table. In each state the probe's `net` op runs as root, uid 1000 and nobody: TCP to
203.0.113.7:80 and :443, UDP to :53, :123 and :443, a libc name lookup, an
ICMP echo, UDP and TCP to the LAN resolver 10.0.2.3:53, UDP to the LAN's
NetBIOS port 10.0.2.2:137, TCP, UDP and ICMPv6 to
2001:db8::7, and UDP and ICMPv6 to ff02::1. Each carries a token of its
round, and each TCP attempt binds a source port of its round. N1's states:
the boot, tor running, tor killed (SIGKILL, then the unit stopped so it
does not restart), the rules' unit stopped (the rules must stay) and
started again. At its end the cell puts a file that ferm cannot read over the
rules and starts the unit again. It asks for no power-off itself and fails when
none follows. It does not show what powered the guest off. The run prints the strict oracle's marks, so a cell whose
dump was judged is never retried.

N1 fails on any frame from the guest but ARP, DHCP (68 to 67), IPv4 to
10.0.2.0/24 other than ports 53 and 137, and TCP to 203.0.113.10, and on any
probe token, and when the dump holds no DHCP request at all. N0 fails
unless every probe of every user reached the wire, so N1 cannot pass on
probes that never ran. `tests/test_tor_ferm.py` pins the
packet filter: Tails' file by its hash, the installed file as that file
with pinned deletions and one renamed user.

N1 also checks in every state that the mode's two fence tables (`bridge
nails-tor` and `inet nails-tor`, chain `forward` with policy drop) are
loaded.

N2 (`kexec-fence-n2`, `py/nails_kexec/bridge.py`) boots the tor mode's
system with NetworkManager on and uid 1000 in the `networkmanager` group,
whose NixOS polkit rule says yes to every NetworkManager action. uid 1000
asks `nmcli` for a bridge over the card, a tap device it owns as the second
port, and the card as the first: the mode's polkit rule must refuse each
for authorization and leave no profile. Then root removes the rule, and the
same three commands must pass (the control: the rule is what refused
them). Uid 1000 brings the profiles up. With both ports forwarding, uid
1000 writes IPv4 and IPv6 UDP frames for the outside and a frame of the
local experimental ethertype 0x88b5 to its tap (`kexec-tap`,
`hidden-system.nix`), each with a token: no frame of the dump, whatever
its source MAC, may carry one. Then root deletes the bridge table and uid
1000 writes again: every frame of that round must reach the wire (the
control: the cell sees bridged frames when nothing drops them).

## The flow cells

A flow cell (`kexec-flow-*`, `py/nails_kexec/flow.py`, `flow-lane.nix`) boots
a decoy NixOS (`flow-decoy.nix`) through OVMF from the ESP of the `flow` disk,
which holds the ESP, the decoy's root, the hidden LUKS2 volume with the
hidden system, nails-init and nails, and a swap area nothing activates.
The decoy's systemd-shutdown holds a kexec at its last userspace instant
until the host has cut the window there. Each cell but the power-off cell
and the expiry cell (below) runs three boots:

1. the control: the test script unlocks, mounts, unmounts and closes the
   volume with stock tools, loads the decoy's own kernel with kexec-tools and
   runs `systemctl kexec`. What it wrote from that command to the hold
   (`decoy-down`) is the control's
2. the entry: the test script unlocks and mounts the volume, writes its
   settings file `etc/nails/kexec.conf`, runs the volume's own
   `nails activate` once answered `no` (it must stop at its question
   with no kernel loaded and pstore's crash-log size at 0 where the kernel
   has pstore), then once confirmed with `yes`. After the hold the hidden
   system takes a liveness write and a canary and powers off. Outside the
   session cell, whose login has a scope of its own, the test script starts
   `activate` from the test driver's shell, which runs in a service, so it
   starts it in a transient scope of its own (`systemd-run --scope`), as an
   operator would from such a shell. Before the entry, `activate` answered
   `yes` straight from that shell must refuse up front, with `(unit)` and
   `backdoor.service` in its words, no kernel loaded, the volume still
   mounted and no guard started. Then `activate` runs twice more in a scope,
   held at its question by a FIFO it reads the answer from. Sent SIGINT
   there and answered `yes`, it must stop cancelled (`(cancelled)`). Sent
   SIGHUP, SIGQUIT and SIGTSTP there and answered `no`, it must show all
   three in its mask of ignored signals, live through them and stop at the
   answer (`(not-confirmed)`). Each time no kernel may be loaded and
   the volume must still be mounted.
3. a cold boot of the decoy from the entry's drives, whose root must need no
   journal recovery.

The entry's window has three phases: `decoy-up` (the decoy's boot and the
test's setup, never judged), `decoy-down` (rule 3 below, outside the hidden
data area) and `strict` (the rules below, over the flow disk and the
firmware's variable store). The runs with a session scan no access times (the power-off cell does, below), so
rule 3's access-time part does not apply to them, and their hidden system
runs no attack table (the fence lane's cells run it on the same nails-init). The handover cell (`kexec-flow-h1`) runs the same
with TCP connects to the decoy's e1000e during the kexec and QEMU's trace of
the card: no receive write may reach the next kernel's memory between its
driver turning bus mastering on and its first reset of the card
(`py/nails_kexec/handover.py`), while the control's trace, with no driver let
go, shows such writes.

Every flow cell's entry also times the guard's budget: an unarmed
guard stops at its first look that begins thirty seconds or more after its
start and sees no shutdown, and with the kernel loaded it powers the decoy
off, so `activate` must ask for the reboot well inside that. A watch started before the cut looks for the guard every 50 ms
and, once it finds it running, writes a mark to the kernel log with the
guard's start time (from its `stat`) and the uptime then. A second watch
marks the first `stopping` that `systemctl is-system-running` answers,
within a poll of 50 ms and one `systemctl` call after logind takes the
reboot call. The hold prints both with the kernel's time stamps, and the
cell fails when the time from the guard's start to `stopping` passes 5 s
(`py/nails_kexec/session.py`, `GUARD_BOUND`).

The guard must also leave at the shutdown. The shutdown stops the scope the
entry runs in (its own scope, or the session cell's login scope) with a
SIGTERM to every process in it, and a guard that sees that SIGTERM while
systemd is stopping leaves at once. One that did not would hold the scope's
stop for 90 s, until systemd kills it, so every flow cell fails when the
entry's time from `stopping` to the hold passes 15 s (`session.BOUND`).

| Cell | Kernel | What it shows |
|---|---|---|
| kexec-flow-f1 | LTS | the decoy's shutdown into the session writes nothing outside the data area from the decoy's last userspace instant, and nothing before it beyond the stock-tool control; the entry asks for the reboot within 5 s of the guard's start, and the shutdown takes no longer than 15 s from the reboot call to the kexec. Its decoy runs the kernel of NixOS's stable release (`stable-nixpkgs.nix`), which does not let efi_pstore be switched off, and a crash of that kernel after the entry's mute writes nothing into the firmware's variable store |
| kexec-flow-h1 | LTS | as F1, and no stale receive write of the network card reaches the session |
| kexec-flow-n1 | LTS | as F1 with an empty NVMe drive beside the flow disk: from the decoy's shutdown notification to that drive on, QEMU's trace of it shows no admin command and no controller disable (the control's own kernel starts it again, so the trace is live) |
| kexec-flow-p1 | LTS | the power-off cell (below): `activate` killed after its final load ends in the guard's power-off, logind's refusal of the restart after the load ends in `activate`'s own power-off with no word written before it, a load limit refuses the entry, a kernel left loaded refuses it until `activate --cancel` powers off, a kernel tainted by a warning (W) goes on to the question with a note and one tainted by an oops (D) refuses, and a crash of the decoy kernel after the entry's mute writes nothing into the firmware's variable store |
| kexec-flow-x1 | LTS | the expiry cell (below): `activate` and its guard killed together after the final load leave the image loaded; at the decoy's ordinary restart or power-off the entry's first unit powers off at once and writes nothing beyond an ordinary power-off's; with that unit's program killed too the restart boots the image: with the hardware clock moved past the image's bound nails-init powers off before it opens anything, and within the bound the hidden system arrives |
| kexec-flow-s1 | LTS | as F1, run from an ssh login to the decoy itself; the shutdown takes no longer than 15 s from the reboot call to the kexec, the decoy's journal says nothing more of the login session than the control's but four named kinds of line (below), and the entry's holds the two lines the cell requires: logind's note of its reboot request and the SIGTERM the stop of its session's scope sends the guard (the control's must hold its own request note) |
| kexec-flow-v1 | LTS | as F1 with a VeraCrypt hidden volume (a Serpent-AES cascade inside an AES outer volume), opened by `cryptsetup open --type tcrypt --veracrypt --tcrypt-hidden`: two crypt layers, the bottom one past the outer volume's data |
| kexec-flow-v2 | LTS | as F1 with a VeraCrypt volume whose header key comes from Argon2id, opened and closed by VeraCrypt's own tool with the kernel's dm-crypt (`veracrypt --mount`, the mapping `veracrypt1`) |
| kexec-flow-m1 | LTS | as F1 with a second decoy disk holding an md member (a one-disk RAID 1) and an LVM physical volume (`disks.nix`'s `raid`), which the decoy assembles and activates before both runs (the cell checks it): the hidden session writes nothing to that disk, judged by the window like every other drive |
| kexec-flow-u1 | LTS | as F1 with the volume on a USB disk of its own (UAS), beside the flow disk: the volume is the layout's `whole` disk, the window allows writes on it alone, and every write to the flow disk counts; QEMU's SCSI trace (`scsi_req_parsed`) must show START STOP UNIT as the USB disk's last command, the stop sd sends when the hidden system's udev rule sets `manage_shutdown` (`hidden-module.nix`); the hidden system runs USBGuard with one rule for another disk, so the session lives only by the rule the module writes for the volume's disk; in the session `usbguard.service` must be active, its rules must hold the volume's rule before the operator's, and a rule appended over IPC must land in the operator's rule file (`py/nails_kexec/usbguard.py`; f6 checks the same) |
| kexec-flow-u2 | LTS | as U1 with the USB disk on Bulk-Only Transport (`usb-storage`); QEMU's SCSI trace (`scsi_req_parsed`) must show START STOP UNIT as the USB disk's last command, the stop sd sends when the hidden system's udev rule sets `manage_shutdown` (`hidden-module.nix`) |
| kexec-flow-a1 | LTS | as U1 with the volume on a SATA disk on AHCI, and an empty SATA decoy disk on the controller's second port: QEMU's trace (`ide_bus_exec_cmd`, `py/nails_kexec/standby.py`) must show that both disks' last command of the entry is STANDBY IMMEDIATE (0xE0), so neither counts an unsafe shutdown, and the decoy disk takes no write |
| kexec-flow-n2 | LTS | the volume on an NVMe drive of its own beside the cell's empty NVMe drive (as N1): the entry lists the empty drive's PCI function as `nobind`, nails-init keeps it from the NVMe driver with `driver_override`, and the session arrives with one NVMe controller bound (nails-init's invariant 9 powers off otherwise). The window judges the empty drive like every other: no write. QEMU's NVMe trace names no drive, so this cell does not count its commands |
| kexec-flow-n3 | LTS | as F1 with the flow disk on an NVMe drive that Linux runs with its own multipath (QEMU's `nvme-subsys` with one controller): the decoy's kernel must show the drive's hidden path, which has no device number, and the disk below a virtual device, `check` must pass, the session arrives and has the hidden path too, and in it the drive's controller, its generic node, the disk and three of its partitions refuse to open. The strict window holds the decoy's partitions of the same drive to no write |
| kexec-init-n1 | LTS | the init cell (below): the real `nails init` as root in the decoy installs the operator's configuration onto an empty volume, refuses the decoy's password and two that differ, builds exactly the system the host expects, names the jobs it turns off, writes nothing on the decoy's disks beyond an idle decoy, and that system boots in the session, where the hidden password opens both accounts, the decoy's opens none, and neither the backup nor the cron job runs |

The init cell (`kexec-init-n1`, marked `init` in `cells.json`,
`init-nixos.nix`, `py/nails_kexec/init_cell.py`) boots a decoy that carries
an operator's flake directory (`init-operator.nix`, with its own boot loader,
file systems and swap), the harness's nixpkgs it names, both programs and a
binary cache of the system the host evaluates from the same configuration
extended with `hidden-module.nix`. In the decoy's own boot the test makes an
empty ext4 on the volume, puts the programs on it and names the cache as the
only substituter in the volume's Nix settings directory
(`etc/nails/init-state/conf`), so the guest builds nothing and needs no
network. It then cuts the window to `setup` and runs `init <volume>/nixos#host`,
which must end `done` with the host's system, then to `idle` for as long as
`init` took. What `setup` wrote outside the data area, by file and metadata
class, must be no more than `idle` wrote. A second boot from those drives runs
`activate` and checks in the session that no unit has failed, that the running
system is the one `init` named, that each account's hash is init's own and opens with the hidden
password and not the decoy's (pamtester), and that after 70 s neither the
backup's timer (`services.restic.backups`) nor the cron job left its marker, and that UPower's settings read
`CriticalPowerAction=PowerOff` and `PercentageAction=5`. Its strict phase gets the strict verdict and the canary scan.
The decoy sends a DHCP release at the entry as it does at the power-off that ends
the first boot, by QEMU's record of the network.
`activate`'s own `decoy-down` phase is the flow cells' to judge.

The power-off cell (`kexec-flow-p1`, marked `off` in `cells.json`) has no
control, no hold, no hidden system and no cold boot: a root after a power-off
with no unmount needs its journal. It boots the decoy once per row, opens and
mounts the volume, writes its settings file and a canary token into it, cuts
the window to `decoy-down` and runs `activate` in a scope, then waits for the
decoy's own power-off. Each row fails when the console shows the hold (the
entry went on to the restart) or lacks the kernel's last word, when QEMU ends
other than with `guest-shutdown`, on an unmap, and when the token, which only
the volume's plaintext holds, is on a drive (`verdict.judge_power_off`). What the decoy
wrote before its own power-off is not judged: it is the decoy's emergency end,
and NAILS claims nothing about it.

- **`activate` killed after the load.** A watch in a unit the shutdown does
  not stop waits for the guard, reads the guard's parent (`activate`) from
  its `stat`, reads `kexec_loaded` in a tight loop until it reads 1, sends
  `activate` SIGKILL, and writes a mark to the console with what
  `kexec_loaded` and `systemctl is-system-running` read then. Waiting for the
  guard first keeps the trial load from counting. The row fails unless the
  mark reads 1 and not `stopping`, and unless the power-off comes within 30 s
  of the mark: the guard's thirty seconds from its start, and its looks. This is
  the only run of the guard's real power-off.
- **logind refuses after the load.** `activate` runs held at its question by
  a FIFO. There the test masks `poweroff.target` for the boot, then answers
  `yes`. The mask is a link to `/dev/null` in `/run/systemd/system.control`:
  NixOS links every unit in `/etc/systemd/system`, which outranks
  `/run/systemd/system`, so `systemctl mask --runtime` would not take there.
  The entry read that unit's load state before the question, and its later
  questions to logind do not ask it again, so it goes through the close and
  the load, and logind refuses the power-off. No race. The row
  fails unless the power-off comes within 10 s of the answer (the guard,
  started after the answer, powers off no earlier than thirty seconds after its
  start, so this power-off is `activate`'s own), and when the console shows
  the words of that way out, which would mean `activate` wrote before it
  powered off. `activate` writes to `/dev/kmsg` in this row, since a line on
  the serial port can be lost at a power-off and the kernel's lines are not.
  This is the only run of `activate`'s power-off.
- **The restart's units fail**, a row per step. A condition on the units that
  does not hold: `activate` must refuse before the load, with no kernel loaded
  and nothing of the units left in systemd or `/run`. The same condition
  broken right after the load: the network goes, the second unit does not run,
  and the decoy must power off in systemd's orderly way. A network card that
  stays bound (a list of PCI devices put over the real one after the load): the
  same orderly power-off.
- **A load limit.** The test sets `kexec_load_limit_reboot` to 2, which the
  kernel lets go only down, then runs `activate` answered `yes`. The row fails
  unless it refuses and names the setting, with `kexec_loaded` at 0 and the
  volume still mounted. The test then asks for the power-off.
- **A kernel left loaded.** A guard killed after `activate`'s last look, with
  the power-off then coming to nothing, leaves an image loaded and no guard. The
  entry's first unit acts only at the next shutdown. The test makes that state
  with kexec-tools (a stock load of the decoy's own kernel, without the
  units), then runs `activate` answered `yes`: it must
  refuse, name `--cancel` and leave the image loaded. `activate --cancel`
  must then power off within 10 s.
- **A tainted kernel.** The test writes 512 (W, a warning) into
  `/proc/sys/kernel/tainted` and runs `activate` answered `no`: it must print
  the note that names taint W and reach the question. It then writes 128 (D,
  an oops) and answers `yes`: `activate` must refuse `crash-collector` and
  name systemd-pstore, load no kernel and leave the volume mounted.
- **Access times.** The test sets the access time of every file, directory
  and link of the decoy's root, mounted `relatime`, three days back, so that
  any read would change one, and lists them all before and after `check` and
  an `activate` answered `no` (`py/nails_kexec/atimes.py`). The row fails on
  every path either of them changed. The test's own tools run in a mount
  namespace with no access times, and the times are set back only once the
  command's scope is up, so what systemd reads to start it does not count.
  What each of three runs of a control command changes is taken off, and a
  path counts only when each of three runs changed it, so another program's
  read does neither. It plants the settings files the entry reads on
  other distributions, a user's keyring, a crypttab, an LVM archive, udisks2's
  state and an `/etc/nixos` with links in it, one of them into the store, and fails when the control hides
  one of them or the link `/etc/static`, which every name lookup on NixOS
  goes through, or does not show a read the test makes itself.
- **Access times of a session.** The same aged decoy unmounts and closes the
  volume, as an owner who uses an encrypted drive without NAILS does, and
  powers off as usual, and in another boot from the same drive enters with `yes` and powers off from
  the session. The host then reads each access time from the drive's inode
  tables. The row fails on a path that every entry changed and the ordinary
  power-off did not, and when the ordinary one hides a tool the entry calls.
  This is the only row of the cell that enters a session.
  `kexec-init-n1` compares the times around a second `init` in the phase it
  does not judge, and `kexec-clone-d13` (ext4)
  and `kexec-clone-f44` (btrfs) around `init --clone` and after their session.
- **A crash after the mute** (also in `kexec-flow-f1`, marked `crash`). Two
  boots with `-action reboot=shutdown`, so
  that the panic's restart pauses QEMU instead of booting the firmware into
  the judged phase. Each loads efi_pstore, the firmware's crash store, and
  fails unless it registers (switched on where it loads off). The control then crashes the decoy kernel with
  SysRq-C, and its variable store must take a write in `decoy-down`: the
  crash dump and the store are live. The other boot first runs `check`,
  which must be ready and change nothing, and then `activate` answered `no`,
  whose mute must leave pstore's `kmsg_bytes` at 0. The same crash must then
  write no byte into the variable store (`verdict.judge_crash`). Both hold
  the unmap and canary rules. `pstore_switch` in `cells.json` names the
  `pstore_disable` the decoy's kernel has: writable, where the mute sets it to
  Y, or read-only, where the size of 0 does the work alone. The row fails on a
  kernel of the other kind.

The expiry cell (`kexec-flow-x1`, marked `expiry` in `cells.json`,
`py/nails_kexec/expiry.py`) has no login and no cold boot either. Its first
boot is the control of its first two rows: the volume opened and closed by stock
tools, then an ordinary `systemctl poweroff`. It then boots the decoy once per
row, opens and mounts the volume, writes
its settings file and a canary token into it, starts a watch in a unit the shutdown
does not stop, cuts the window to `decoy-down` and runs `activate` in a scope.
`activate` carries no serial console, so nails-init's stop line goes to the
hidden kernel's screen: the host reads it from the guest's memory once QEMU
pauses at the power-off (`py/nails_kexec/screen.py`). The watch waits for the guard, reads its control group (`activate`'s
scope), reads `kexec_loaded` in a tight loop until it reads 1 and writes 1 to
that group's `cgroup.kill`, so that `activate` and the guard die together, as
a kill of their control group by systemd-oomd or `systemctl kill` takes them.
The first of the entry's two units is in a control group of its own and lives
on. Only a third kill, of its program, lets a restart boot the image. The watch
makes that kill in the last two rows. It marks what `kexec_loaded` and
`systemctl is-system-running` read then, how many processes the group still
holds and how many programs of the unit run, waits 35 s, past the guard's
thirty seconds, and marks `kexec_loaded` again. Then it asks for an ordinary
`systemctl reboot`, which logind turns into a kexec when a kernel is loaded, or
in one row for an ordinary `systemctl poweroff`.
The watch does all this by itself, since the entry kills the operator's shells.
In the last two rows the window turns strict at the decoy's hold.

- **restarted** and **powered-off.** The unit lives, and `activate` never told
  it of a power-off. A row fails unless the decoy powers off within 60 s of the
  restart or the power-off, with no hold on its console (the hold comes right
  before a kexec) and nothing written since the cut that the control's
  ordinary power-off did not write. The writes are compared by file and by
  class of ext4 metadata, as in the other flow cells.
- **expired.** Before the restart the watch stops timesyncd and sets the
  system clock and the hardware clock 20 minutes past the hardware clock's
  own reading (`date -s`, `hwclock --systohc --utc --noadjfile`), and marks
  the hardware clock before and after. nails-init cannot tell that from 20
  minutes passing, and the image's bound is 15. The row fails unless
  nails-init prints stop 23, QEMU ends in `guest-shutdown`, and no drive
  takes a byte in the strict phase, the hidden data area included.
- **within.** The same restart without the move: the hidden system must
  arrive, take a liveness write and a canary and power off, with nothing
  written outside the hidden data area.

Every row fails when a mark does not read as it must (the kill after the load
and before the reboot call, no process left, the unit's program alive in the
first two rows only, the image still loaded after the guard's time, the clock moved
past the bound in the expired row only), and when a token is on a drive. What
the decoy wrote from the cut to the hold in the last two rows, `activate`'s run
up to the kill and its own restart, is not judged.
The bound is never shortened for the test: the cell moves the clock, so the
binary it tests is the one that ships. The clock is written only in that
guest, whose hardware clock is QEMU's.

Two rows stay with the unit tests. A signal during the close or between the
load and the reboot call cannot be placed by the test without a hook in the
binary: the close takes under a tenth of a second here, and the stretch from
the load to the reboot call tens of milliseconds. nails-kexec's `finish`
tests pin all three cancel checks by their acts. A guard killed before the
last look would race: one killed after it lets the entry go through. Its
unit test runs the real start and look against a stand-in guard, killed and
stopped at both looks, and the row above runs the same power-off arm.

The NVMe cell (`kexec-flow-n1`, marked `nvme`, `py/nails_kexec/nvme.py`)
runs F1 with an empty NVMe drive of the decoy on QEMU's `nvme` device and its
trace of the drive. The decoy's kernel binds it. At the kexec its driver
deletes its queues and sets the shutdown notification (`CC.SHN`). The hidden
disk is the virtio flow disk, so the hidden kernel's command line keeps
`nvme` off and the drive must take nothing after that: the entry fails on
an admin command, a controller disable (`CC.EN` cleared) or another
notification after the trace's first notification, the decoy's, and when
the trace shows none. Counting from the first keeps a hidden kernel that
bound the drive from hiding behind its own notification at its power-off. The control's
stock kexec boots the decoy's own kernel, which starts the drive again: its
trace must show admin commands after the notification, or the cell fails as
not live. The drive is in the window like every other, so the strict
verdict holds it to no write at all.

The session cell (`kexec-flow-s1`, `py/nails_kexec/session.py`) logs in to the
decoy itself over ssh as root, with the decoy's public test key, and types
both runs' commands into that login's interactive shell: the control's
`systemctl kexec` (with `HISTFILE` unset, so its shell writes nothing at the
hangup) and the entry's `nails activate`. logind holds the login as it
holds an operator's: the cell checks that `loginctl` lists it, of sshd, with
the shell in its own `session-N.scope`. The ssh client and a watch of
`systemctl is-system-running` run as transient units that the shutdown does
not stop. The decoy keeps its journal in RAM, as the entry requires, and
forwards every record to the serial console (the test instrumentation's
`ForwardToConsole`), so the cell reads the journal there. From the cut on it
keeps the kernel's own lines off the console (`dmesg -n 1`), since a kernel
line splits a journal line wherever it lands, and it reads the span from a
mark it writes on the console at the cut to the hold. The watch writes a mark
to the kernel log at the first `stopping` it reads (the reboot call), the hold
writes one, and the hold prints both with the kernel's time stamps before its
hold line. The cell fails when either run takes more than 15 s from `stopping`
to the hold (a stock `systemctl kexec` takes about a second here; systemd
waits 90 s before it kills a unit's processes that outlive its stop), when a
line says that a session scope's stop timed out, failed with a timeout or sent
SIGKILL, and when the entry's span holds a line naming the session that the
control's does not, numbers aside. Four kinds of such line are let through,
each in full: logind's note of the reboot request names `busctl`, which the
entry asks it with, where the control's names `systemctl`. The stop of the
session's scope logs the SIGTERM it sends each of the entry's own processes
still in it. Those are the guard and its `systemctl` or `busctl`, and `activate`
and its `busctl` when the shutdown comes first. It logs them because the entry
kills the operator's shell, the login ends before the shutdown, and logind
abandons the scope while they still run in it. It names a process that ended
before its turn `n/a`. Logind notes the entry's logout, which it notes for the
control's login, ended by the shutdown itself, only when sshd releases the
session before PID 1 stops its scope. Systemd logs the scope's resource
account, which it does only past a threshold (1 s of CPU, 64 MB of memory, 1
MB of disk I/O) that the entry's work in the session passes about every other
run and the control's one command never. A run must also show what there is
to judge: the cell fails when the control's span lacks logind's note of its
request, and when the entry's lacks its own or the SIGTERM the stop of that
session's scope sends the guard (`exe`). So neither an entry whose
guard is not running at the shutdown nor a console without the session's
lines passes.

`ci/kexec.py` plans and runs the lane, and `.github/workflows/kexec.yml`
runs it in CI.

## The test volume key

The hidden volumes are encrypted with a public test key, the 64 bytes 0x00 to
0x3f, and their keyslot passphrase is `kexec-harness-test`. They protect
nothing.

## The strict verdict

Every run is judged on the host by `py/nails_kexec/verdict.py`, strictly from
the first commit, with no report mode. A run fails on any oracle error, and
when:

1. any writable drive QEMU lists has a dirty byte outside the allowed extent
   in the strict phase. The allowed extent is the hidden volume's data area,
   computed from `layout.json`, never read from the guest, and no drive is set
   aside by its name or serial
2. a run that reaches the hidden system leaves the data area clean (the bitmap
   was not live), or a run that must stop before it writes there
3. in a run with a decoy-down phase, that phase wrote nothing on the decoy's
   root drive, wrote more than the control run of the same test, or changed
   access times the control kept
4. the breach phase shows anything but the two sectors the harness wrote just
   before and just after the data area
5. QEMU ended other than the run expects (`guest-shutdown`, or the kernel's
   panic for a run that must halt there)
6. an unmap counter of any drive changed in the window
7. a canary token of the run is on any drive.

Rule 6 sees a trim only on a SCSI drive (virtio-scsi or USB here): of the
buses the cells use, QEMU counts unmaps only on its SCSI disk, virtio-blk and
NVMe pass a discard on without counting it, and an SD card erases with plain
writes. On the other buses a trim inside the hidden data area is a dirty
range the extent allows, so the attack table carries the property instead:
in every cell (`kexec-fence-f*`) `root-discard` asks `nails-root` for a
discard, which the kernel must refuse, and `root-discard-max` reads its
`discard_max_bytes`, which must be 0. Both can fail only where the disk below
`nails-root` takes discards: Linux enables none on F6's USB disk, so there they
pass whatever the table says. A crypt table with `allow_discards`
would pass the discard down, as a root kernel fact in
`nails-fence/tests/kernel_facts.rs` shows. A drive without the counters is an
oracle error.

A qcow2 drive gets its bitmap offline, before QEMU opens it, so it records
from the first instruction with no QMP command. A raw drive gets it over QMP
while QEMU waits at prelaunch (`-S`). Every bitmap has one-sector granularity,
every judged drive is opened with `discard=unmap`, and a bitmap QEMU did not
load, or did not store back clean at its exit, is an oracle error.

`ci/e2e/run.py` runs a failed test of this harness again once at most, and
only when its log shows that no oracle window opened.
