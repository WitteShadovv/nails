# The kexec preview

`nails-kexec` is an unreleased preview of an entry by kexec, built from the
crates `nails-kexec`, `nails-enter`, `nails-fence` and `nails-init`. No release
contains it, and it makes no safety claim: what NAILS claims is in the
[threat model](threat-model.md), which describes the released tool only.

It is built with `nix build .#nails-kexec` (and `.#nails-init`, the program it
boots). [docs/architecture.md](architecture.md) shows where the crates sit.

## Setting up a volume

`nails-kexec init <flake directory>#<configuration>` installs the system of a
NixOS configuration onto the volume, once, before the first `activate`. Unlock
the empty volume with `cryptsetup open --disable-keyring` (a LUKS2 key kept in
the kernel keyring, the default, is refused, as by `activate`), mount it, copy `nails-kexec` and `nails-init` onto it, and run
`<mount>/nails-kexec init /etc/nixos#<name>` as root. The configuration must be
a flake's `nixosConfigurations.<name>`.

The volume must be dm-crypt over a partition or a whole disk, as for
`activate`. `init` adds a module that turns off every boot loader, the initrd,
the etc overlay and nixos-init, and replaces the configuration's file systems
and swap with the volume's root at the highest priority. After the evaluation
it refuses unless every boot loader, the initrd, the etc overlay and
nixos-init are off, the file systems are the volume's root alone, there is no
swap and no specialisation, the boot loader program is NixOS's default, and the
power-off hook and the user timers' mask are in place.

The check does not read everything else in the configuration that names a
disk. Mount units and automounts (`systemd.mounts`, `systemd.automounts`),
`/etc/crypttab` entries, smartd, the fstrim timer and zram with a writeback
device pass the check and are built into the volume's system as they are. In
the session only the device fence and the kernel's `luks=no` stand between
them and the decoy's disks, and network mounts in mount units are not stopped
at all: remove them from the configuration. `boot.initrd.luks.devices` has no
effect, since the system has no initrd. The configuration's `nix.settings` and
`nix.buildMachines` do not affect `init`, but they become the volume system's
`/etc/nix/nix.conf` and build machines, so in the session its Nix uses the
decoy's hooks and build machines. A flake's `nixConfig` is ignored.

`init` then builds the
system into the volume's own Nix store, sets the system profile there, and
installs both programs at `/usr/local/sbin` with a link `/nails` to
`nails-kexec`.

Nix runs with the volume as its working directory and with its store,
evaluation store, state directory, caches and temporary files on the volume,
and reading the configuration changes no access time. It reads its settings
from an empty directory on the volume, so the decoy's `nix.conf` does not
apply: its substituters, trusted keys, build machines and hooks are not used,
and Nix's own defaults are (the official binary cache). Its builds run as user ids
from Nix's own range (`auto-allocate-uids`), locked on the volume, so they never
share a build user with a build of the decoy's Nix daemon running at the same
time. A decoy whose daemon also allocates ids from that range should build
nothing while `init` runs.

What `init` cannot keep off the decoy: started through `sudo`, the command line,
with the mount path and the configuration's name, goes into the decoy's journal,
and into the shell's history. A flake input fetched over `git+ssh` runs ssh,
which uses root's home from the password database whatever `HOME` says, and may
add to `/root/.ssh/known_hosts`. When Nix crashes, systemd-coredump writes
"Process N (nix) of user 0 terminated abnormally" into the decoy's journal;
`init` turns core files off for itself and Nix, but a crash handler that
ignores that limit still stores the core on the decoy's disk. Each run adds a profile generation, and Nix's
caches and the wrapper flake stay in the volume.

Not yet covered by `init`: a separate login password, the drive check that
`activate` makes, the rule for timers and cron jobs, and UPower's critical
battery action. The setup has no test cell yet.

## Cloning a Debian or Ubuntu system

`nails-kexec init --clone [--with /opt] [--with /usr/local] [--with /var/lib/sss]`
copies the running system, one that is not NixOS, onto the volume as its
hidden system. Prepare the volume as above, with an empty ext4 file system, and
run `<mount>/nails-kexec init --clone` as root.

It refuses without changing anything when the volume is not dm-crypt or not
empty, when a lock of dpkg or rpm (at `/var/lib/rpm` or `/usr/lib/sysimage/rpm`) is
held or pacman's `db.lck` exists (a package manager at work; the kernel is asked
for the locks, so it works on btrfs too) or snapd runs (it holds its state for as
long as it runs: stop it with `systemctl stop snapd.socket snapd.service` for the
copy), when an offline update is pending
(`/system-update` or `/etc/system-update`, a dangling link included), when any directory the copy would read is
an automount point, idle or not (mount it first, or remove it), and when the
system has no systemd at `/usr/lib/systemd/systemd` or no image and module index
of its running kernel.

`init` first walks every entry the copy will read, directories opened
without changing their access time, entering no automount point and no other
file system, and the system's own GNU tar (`/usr/bin/tar`) then reads exactly
that list, without recursion of its own. tar runs on both sides in a mount
namespace whose mounts keep no access time, with a clean environment, with extended attributes, ACLs, file capabilities,
sparse files and numeric owners (no SELinux labels). Copied: `/usr` without
`/usr/local`, `/etc` without `fstab` and `crypttab`, `/boot` without `grub` and
`efi`, the merged-usr links, and these state directories of `/var/lib`: the
package databases (`dpkg`, `apt`, `ucf`), NetworkManager, Bluetooth,
AccountsService, the display managers (`gdm3`, `lightdm`, `sddm`), flatpak,
snapd, polkit, colord, cloud-init's (so it does not run again as on a new
machine, with new SSH host keys), and systemd's without its random seed, coredumps and
pstore. `/opt`, `/usr/local` and `/var/lib/sss` are copied only with `--with`,
since agents of an employer's device management often live there. Every other
directory of `/`, `/var` and `/var/lib` is created empty with its owner and mode,
and the homes of root and the normal accounts are empty but for `/etc/skel`.

Every password hash of the copy's `shadow` and `gshadow` and of their backups
(`shadow-`, `gshadow-`) is removed and `security/opasswd` emptied, so no password
of the system opens the copy. One new password, asked twice without echo
(Ctrl+C cancels), is set for root and every normal account with `chpasswd -c
YESCRYPT --root`, which hashes it itself: no PAM runs, so even with the kernel's
audit on no record of a password change reaches the system. The password is held
in one fixed buffer of this program's locked memory and wiped after use. Root
gets it even where the system's root account is locked; an account whose home is
not under `/home` gets it and no home. It is asked after the copy, so a typo means
a new file system and a new copy. A new password that equals the system's is not
refused yet. `nails-init` goes to `/usr/local/sbin` and, as the
power-off hook, to `/usr/lib/systemd/system-shutdown`, the directory
systemd-shutdown runs on these systems (NixOS's runs `/etc/systemd/system-shutdown`).
The directories `init` makes there are mode 0755 whatever the umask. The clock
mode and the time zone are the ones `/etc` held at the copy. Last,
`init` makes the check `activate` makes: a kernel with its module index, systemd,
and the hook.

What the clone cannot keep off the system: started through `sudo`, the command
line goes into the journal and the shell's history. A file that changes while
tar reads it is copied as tar found it.

## How the entry ends

`activate` asks once, closes the volume and puts the volume's keys into the RAM
disk of the kernel it loads. From there it ends in one of three ways.

- **A refusal, up to the final load.** `activate` overwrites the RAM disk and
  stops. The running system keeps running, with the volume closed. (Should a
  kernel be loaded then that does not unload, it powers off instead.)
- **The restart into the loaded kernel.**
- **A power-off, from the final load on.** While it loads, the running kernel
  copies the RAM disk into memory of its own, and it frees that memory as it
  is: when the load fails, and when the kernel is unloaded. Nothing `activate`
  can do wipes it. So once the final load has begun there is no way back to the
  running system. A failed load, a signal, a network card that does not let go,
  a guard that is gone, a restart that logind refuses: each powers the computer
  off at once, after a sync of at most a second, with no orderly shutdown and
  with nothing printed first. Only when that power-off fails does `activate`
  unload the kernel and say why, and that the computer must be switched off by
  hand.

The power-off has a price. Unsaved work in the running system is lost, and its
file systems replay their journals at its next start, which dates an abrupt
stop. Nothing records why the computer went off: no trace may go to the running
system's disk, and the volume is closed. That is why everything that can be
known refuses before the question or right after it. And on a computer where a
network card needs more than the guard's ten seconds to let go, every attempt
ends in a power-off.

A second process, the guard, watches the restart. It stops watching when the
shutdown that boots the kernel does not come within ten seconds of its start,
for one because `activate` was killed, when a SIGTERM reaches it before that
shutdown, and when the shutdown is cancelled after logind took it. Then, with
the kernel loaded or when it cannot tell, the guard powers the computer off.
With no kernel loaded it ends. It unloads a kernel only when its power-off
failed. `activate --cancel` unloads a kernel that is still loaded and powers off
too: it may be one an entry left behind. With no kernel loaded it does nothing.
When it cannot tell whether a kernel is loaded (`/sys/kernel/kexec_loaded` does
not read 0 or 1), it unloads nothing and does not power off: it refuses, and
says to power off with `emergency` if an entry stopped halfway.

What would stop the restart and can be known before, `activate` refuses before
the keys are formed. Before its question it refuses a program that blocks a
shutdown, a masked or missing `kexec.target` or `systemd-kexec.service`, a
container or another process namespace, and a systemd unit that stops when the
shell ends. Right after the answer, while the volume is still open, and once
more after the close, before the keys are formed, it asks logind again for a
program that blocks a shutdown and for a shutdown or a sleep that is under way.

`activate` also refuses a decoy that runs without a working IOMMU (`iommu-off`):
when `/sys/class/iommu` lists no unit, or when the IOMMU group of any PCI
function that can master the bus (every class but a bridge and the IOMMU
itself: graphics, USB, Thunderbolt, FireWire, every NVMe and SATA controller,
network, sound and the rest) or of the controller of the volume's disk is not
translated (its `/sys/kernel/iommu_groups/*/type` is not `DMA` or `DMA-FQ`),
or when any of this cannot be read. A device that still holds a page address
from the decoy could otherwise write the new system's memory once its driver
turns it back on.

The case most machines hit: the firmware turns VT-d on (Kernel DMA
Protection), `dmesg` even says "Default domain type: Translated", and yet
every group is `identity`. A kernel whose IOMMU is off by default (NixOS's is)
then puts every trusted device in passthrough. The fix is to add
`intel_iommu=on` to the decoy's kernel command line; on AMD, add
`amd_iommu=force_isolation`, since an AMD IOMMU gives a PASID-capable device
(a Radeon iGPU) passthrough by default. Also turn on VT-d (on AMD, the IOMMU)
in the firmware's settings, and do not use `iommu=pt` or
`iommu.passthrough=1`.

Start `activate` from a login on a console or over ssh, or from a terminal
window that runs in a scope of its own. `activate` refuses to run in a systemd
service, which stops when its terminal closes or its shell ends: under
`systemd-run -t`, for one, and under `run0` where `run0` opens no login session
(no `pam_systemd` in its PAM stack, or `--slice` or `--slice-inherit`, which
skip the session). A terminal that runs inside a compositor's service is
refused too, though it would have worked.
`systemd-run --scope <program> activate` runs it in a scope of its own from
anywhere. In a login session (a console, ssh, `machinectl shell`, `run0` with
`pam_systemd` and without `--slice`) the login rule applies: where logind is
set to end a login's programs when the login ends (`KillUserProcesses`,
`KillOnlyUsers`, `KillExcludeUsers`), `activate` refuses in such a login.

The interrupt key (`Ctrl-C`) stops `activate` at its next step: before the
final load as a refusal, from it on as a power-off. The quit key (`Ctrl-\`)
does nothing.

### What this does not cover

- `activate` killed (SIGKILL, the out-of-memory killer) between the close and
  the end of the final load. The keys are then in memory the kernel frees as it
  is, and the guard sees no loaded kernel. Only a running kernel that clears
  freed memory (`init_on_free=1` on its command line) wipes them, and not a
  compressed copy in a zram swap.
- One kill that takes `activate` and the guard together after the load, as a
  kill of their control group does (systemd-oomd, `systemctl kill`). The kernel
  stays loaded, and the next restart would boot it. `activate --cancel` or
  `emergency` powers off. A later `activate` refuses and says so.
- The guard killed after `activate`'s last look at it, and a restart that then
  comes to nothing. The kernel stays loaded, as above.
- A restart into the loaded kernel that fails at its last step. systemd then
  restarts the computer plainly, and a restart does not clear memory.
- A shutdown that somebody else starts in the last moment before the restart is
  asked for. The guard takes it for the entry's own.
- A power-off that does not happen. `activate` then unloads the kernel and says
  to switch the computer off by hand. A power-off that hangs in the kernel
  needs the power button.
- A trial kernel left loaded by a kill during the trial load. It holds no key.

## Its tests

- The unit tests of the four crates: `cargo test -p nails-kexec -p nails-enter
  -p nails-fence -p nails-init`.
- `nails-core/tests/core_crate_rules.rs`: the rules of the core crates (their
  dependencies, their `unsafe` code, their code-line budgets, the shapes their
  code may not use, the one NVMe command they send), the pinned refusal
  identifiers of `nails-kexec` and `nails-enter`, and a check of their texts
  against a list of denied words. That text check covers the string literals of
  `nails-enter` and `nails-kexec`. The kept checks print the texts of
  `nails-core`, which go to the operator's terminal only on a refusal or a
  warning. `nails-core/tests/crate_graph.rs`: the
  crates' place in the dependency graph.
- `nails-fence/tests/kernel_facts.rs`: kernel facts that need root, run by
  CI's `fence-kernel` job.
- The kexec harness in [`nix/kexec-tests`](../nix/kexec-tests/README.md): the
  fence lane's cells, which boot the hidden kernel into `nails-init`, and the
  flow cells, which run `nails-kexec activate` on a decoy NixOS, each under a
  strict oracle on the host. `python3 -m ci.kexec run <cell>` runs one, and
  `.github/workflows/kexec.yml` runs the lane in CI. Every flow cell with an
  entry first runs `activate` straight from a service, where it must refuse up
  front, and with signals at its question, where the interrupt key must cancel
  and the quit key and the terminal's hangup and stop keys must do nothing; and
  its guard must leave within 15 s of the reboot call, at the shutdown's
  SIGTERM. The cell `kexec-flow-p1` ends two boots in the decoy's own
  power-off: `activate` killed right after the final load, where the guard
  powers off, and logind's refusal after the load, where `activate` powers off
  within ten seconds with nothing printed first.
- The distribution cell `kexec-clone-d13` (`ci/kexec_distro.py`, in the same
  lane): a Debian 13 cloud image as the decoy on the runner under QEMU, cloned
  with `init --clone` onto a LUKS2 second disk and entered with `activate`. A
  probe unit in the copy only checks that the system is `running` with no failed
  unit, its root on device-mapper, the decoy's password failing and the new one
  working, `/opt` empty and the hook executable at its path, then powers off.
  It has no strict oracle on the decoy disk yet.
- The Ubuntu cells in the same file: `kexec-clone-u2404` and
  `kexec-clone-u2604` as the Debian one, plus a clone refused while snapd runs,
  AppArmor on, the network netplan configures up and the decoy's SSH host key
  kept in the copy; `kexec-clone-u2604-sb` with Secure Boot on (OVMF with
  Microsoft's keys), where the decoy runs in lockdown and the copy runs on the
  decoy's own kernel; `kexec-clone-u2404-upgrade`, where the decoy restarts
  into a newer kernel after the clone and `activate` refuses (`kernel-modules`);
  and `kexec-clone-u2604-load-kexec`, where `LOAD_KEXEC=true` in
  `/etc/default/kexec` is refused (`load-kexec`). kexec-tools on Debian 13 and
  Ubuntu 24.04 and 26.04 has no LOAD_KEXEC any more (its postinst deletes the
  line) and ships no unit, so it loads nothing at shutdown; the refusal stays
  for older packages.
- `nails-kexec/tests/boot_mounts.rs`: how `activate` reads the decoy's `/boot`
  under lockdown on real mounts (kernel lane), and an idle autofs that must not
  fire (real root, CI's `privileged-mounts` job).
- Two endings stay with the unit tests of `nails-kexec`, since the harness
  cannot place them without a hook in the binary or a race: a signal during the
  close or between the load and the reboot call (the close takes under a tenth
  of a second, that stretch tens of milliseconds; the tests of `finish` pin all
  three of its cancel checks), and the guard killed before `activate`'s last
  look at it (one killed after that look lets the entry go through; the tests
  run the real start and look against a stand-in guard, killed and stopped).
