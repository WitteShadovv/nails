# The kexec harness

VM tests of the kexec entry under development, apart from the soft-reboot
suites in `nix/e2e-tests` and `nix/distro-tests`. Nothing here changes a test
of those suites: the host-side package imports the block-write oracle's core
from `nix/e2e-tests/py` and never edits it. This is test infrastructure for
unreleased code and states no property of a release.

## Pieces

| File | What |
|---|---|
| `layout.json` | the layout constants: every disk's partitions and the data offset of each crypt stack, in 512-byte sectors |
| `cells.json` | the fence lane's cells: the drives, kernel and stack of each, the stops of nails-init and the ends of a session |
| `hidden-module.nix` | the NixOS module of a hidden system nails-init boots: no boot loader, no initrd, no mounts of its own, nails-init's power-off hook |
| `hidden-system.nix` | the hidden test system (the module, the driver's backdoor, the probe) and its ext4 image |
| `disks.nix` | the disks of the layout: GPT and decoy partitions built on the host, the hidden volume made in a build VM with the test volume key |
| `initrd.nix` | the uncompressed initrd nails-init boots from: `/init` and the decompressed modules it loads |
| `lane.nix` | each cell's kernel, initrd with its configuration appended, and drives |
| `programs.nix` | the in-guest probe (`probe/kexec-probe.c`) and a stand-in for nails-init (`stub/stub-init.c`) |
| `py/nails_kexec` | the host side: the window over a run's drives, the strict verdict, the attack table, the sweep's judge, the cells, and the build-time scripts |

The flake exposes the library as `legacyPackages.x86_64-linux.kexec`. The
harness's own smoke test, `kexec.smoke`, boots the LTS kernel into the
stand-in nails-init under the strict oracle and needs KVM. The hidden volumes
are made in a build VM and need KVM too. Every other piece builds without.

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
   aside by its name or serial;
2. a run that reaches the hidden system leaves the data area clean (the bitmap
   was not live), or a run that must stop before it writes there;
3. in a run with a decoy-down phase, that phase wrote nothing on the decoy's
   root drive, wrote more than the control run of the same test, or changed
   access times the control kept;
4. the breach phase shows anything but the two sectors the harness wrote just
   before and just after the data area;
5. QEMU ended other than the run expects (`guest-shutdown`, or the kernel's
   panic for a run that must halt there);
6. an unmap counter of any drive changed in the window;
7. a canary token of the run is on any drive.

A qcow2 drive gets its bitmap offline, before QEMU opens it, so it records
from the first instruction with no QMP command; a raw drive gets it over QMP
while QEMU waits at prelaunch (`-S`). Every bitmap has one-sector granularity,
every judged drive is opened with `discard=unmap`, and a bitmap QEMU did not
load, or did not store back clean at its exit, is an oracle error.

`ci/e2e/run.py` runs a failed test of this harness again once at most, and
only when its log shows that no oracle window opened.
