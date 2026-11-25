# The portable smoke scenario, generated once per distribution.
#
# nix/distro-tests/default.nix maps this function over the image table, so every
# distribution runs the same lifecycle on the NixOS test driver through
# nix-vm-test. The scenario proves the whole-root session end to end on a
# non-NixOS host (systemd >= 254): activation soft-reboots the stock cloud image
# into an overlay of its own root, every hidden write (including /usr) lands on
# the hidden root, every mounted boot filesystem stays read-only, and
# deactivation and emergency soft-reboot back to the plain decoy without a trace
# on the decoy disk. Before the first entry, the decoy's PID 1 names the mount
# units of mount points whose names are not valid UTF-8 or long enough to be
# shortened with a hash as the way back's wait names them
# (nails_e2e.unit_names). Then check refuses a noauto line of the
# decoy's fstab below the hidden root (fstab-policy, exit 4), and its
# lsm-status row passes, naming the security modules the kernel runs: SELinux
# does not run on these images but Fedora's, which boot enforcing with the
# targeted policy (`enforcing` in images.json), and there the row passes for
# SELinux that enforces. The decoy runs blk-availability.service as
# Debian's and Ubuntu's lvm2 ships it (the image's own unit where lvm2 is
# installed, a copy where only dmsetup is), and the second session, entered
# without /boot or the ESP mounted, keeps its hidden volume through that unit's
# stop. local-fs.target requires those boot filesystems, so the second session
# skips their units rather than masking them: the target is reached, and their
# fsck never runs on the decoy disk. A decoy service that keeps a PID
# file in /run starts again after an emergency killed its hidden copy, and a
# Ctrl+C during the pre-flight checks cancels an activation, whose notice says
# it wrote nothing to the decoy disk. The second
# session is also a rehearsal, run the way `nails rehearse` guides it: plant in
# the session (a scan there is refused), a plain deactivate, then on the decoy,
# in the same boot, the hidden root opened again and a scan of the raw decoy
# devices that runs and finds nothing. On systemd 255 (Ubuntu 24.04), which
# reports no soft-reboot count, only the session's entry time tells the two
# apart. The scenario lists the failed units on the decoy before the first
# switch and right after each switch, and in each hidden session again just
# before its way back, which resets the units that failed in the session.
# Where the image table lists what the image is known to fail
# (`knownFailedUnits`), each listing must hold exactly the units listed for
# its phase (none before the first switch), each failed with its known line,
# and the `platform` row of `check` must warn about every unit listed; without
# a list they are only printed. A listing sees only what is failed at that
# moment: a unit that failed while a switch stopped the old system and that
# the new system started again is not in it, nor is one that fails and
# starts again between two listings, nor one that fails after the last. After
# the second session, which pushes the kernel's process numbers far on, each
# console's unit the decoy starts again (a getty, or kmscon on Fedora 45)
# carries a number in the power-of-two range the
# decoy's fresh boot gave it, and logind a number below the one the session
# pushed the counter to. Each switch goes through logind: a program that
# blocks shutdown makes the activation refuse, a program that holds the
# shutdown back (a delay inhibitor) keeps the first entry waiting, with status
# showing it activating and recover leaving it alone, and one in the second
# session holds the way back and leaves the proof of logind's signal on the
# hidden volume. Each entry ends the decoy's unattended-upgrades shutdown
# helper on logind's signal, as an ordinary shutdown does: the unit does not
# fail at the switch, and neither its log on the decoy disk nor the session's
# copy gains a stop line. In each session the hidden PID 1 has the session's
# timeout guard for soft-reboot.target (a switch that hangs until its job
# timeout powers off), and after each way back the decoy's PID 1 has its
# own unit again.
#
# The decoy's disk swap is turned off before the first hidden root exists, as
# the swap check asks: the hidden root lives in RAM, where a disk swap could
# take it onto the decoy disk. It is off in both sessions, before each entry,
# before the rehearsal's scan and before the clean image; the baseline and
# positive-control images are taken in boots of the pristine image, which turn
# it on, with no hidden root there. With its fstab line kept, as most users keep it, the decoy
# turns the swap on again at every boot, the way back's included: the first
# session sees that line's unit skipped and swap.target reached, and after its
# way back the scenario asserts the swap came on and turns it off at once,
# while the first session's file container is still in RAM (encrypted where
# the image has cryptsetup). The second session runs with the line made
# noauto, which no boot turns on: it sees the unit masked, and the swap stays
# off through its way back. Every unit NAILS masks in the hidden root is masked
# at runtime only (masked-runtime), never as a file of the root. The residue
# report each activation writes before the switch holds no warning: the loop
# device under the hidden root's LUKS mapping counts as the hidden volume's,
# and the first session's loop device is detached before the second entry. An
# ESP that systemd's GPT auto-generator mounts on demand at /efi, as on
# arch-boxes, is bound read-only at /efi in each hidden session, with its
# automount masked there at runtime, and the decoy's automount is back after
# each way back. The first entry finds the ESP mounted, the second idle, with
# only its automount at /efi, as two minutes after the last access. The
# rehearsal's scan exits 9 with a blind spot on a btrfs root's device and 0 on
# any other image. Each session writes canaries of its own, and the leak check
# looks for those of both sessions, for the canary files' names and for the
# token the rehearsal planted in the second, which its files carry in their
# names. Before each image it also reads the decoy root's files through the
# decoy's own kernel, from a read-only bind of / that moves no access time:
# none of these may be in them, and the positive control's token must be. On a
# btrfs root it also decompresses every zstd frame on the root's partition
# (py/btrfs_scan.py): btrfs writes each compressed extent as one, so with the
# raw scan this reads what each extent of the partition holds, plain or
# compressed with zstd, of a file live or deleted, whatever tree still points
# at it. The scenario fails on a root mounted to compress with another
# algorithm, whose extents the carve does not read. No frame may hold a canary
# or the token, nor a registry token the baseline's frames and raw bytes did
# not hold. And it reads the older roots of the image's tree that
# btrfs-find-root lists, the way btrfs-progs does, at the canary paths and the
# rehearsal's files: none may keep a file at a canary's path or one of the
# rehearsal's files named after its token, nor a canary or the token, and a
# restore that could not read a file or a folder it was asked for fails the
# check. Three planted controls show what each read sees there: a file kept
# plain, which the raw scan finds; a compressed one, which the raw scan misses
# and the read through the kernel and the carve find; and a compressed one
# written and deleted, which the raw scan and the read through the kernel miss
# and the carve and an older root find. btrfs restore reads the older roots
# only: it cannot read about 11,000 inline zstd extents of the arch-boxes
# image, which the kernel and the carve read. The positive control of the raw
# scan carries its token in the file's contents only.
#
# The host-side disk-image forensic scanners are shared verbatim with the NixOS
# suite (nix/e2e-tests/lib/disk_forensics.py): they run on the NixOS test driver,
# not in the guest, so they are distribution-agnostic.
#
# nix-vm-test specifics the script is built around (see lib/distro-vm.nix):
#
#   - The machine is `vm`.
#   - The disk is the store image under QEMU `-snapshot`: guest writes vanish
#     when QEMU exits. The lifecycle runs in one QEMU process (a soft-reboot
#     keeps the kernel and QEMU), and each forensic image is taken by first
#     mirroring the live disk into `<state_dir>/vm.qcow2` -- where
#     `disk_forensics.root_image` looks -- and then letting
#     `disk_forensics.snapshot` shut down and convert it as usual.
#   - The 9p share with the binary is mounted only once before the script runs.
#     A soft-reboot carries /run (the config file survives) but not the mounts
#     below it, so after every switch `prepare_boot()` mounts the share again.
{
  self,
  pkgs,
  nix-vm-test,
  # The binary the scenario runs: the canonical static musl binary, the exact
  # artifact a user installs, or, for an image whose family is not admitted
  # yet, a test-only build of it that admits the family (lib/admitted.nix).
  nails ? self.packages.x86_64-linux.nails,
}:
let
  distroVm = import ../lib/distro-vm.nix { inherit pkgs nix-vm-test; };
  hiddenRoot = import ../lib/hidden-root.nix;
  diskForensics = import ../../e2e-tests/lib/disk-forensics.nix { inherit pkgs; };

  # The binary is shared read-only over 9p onto the /run tmpfs, so neither the
  # binary nor its mount point ever lands on the decoy disk the forensic check
  # images, and it is never one of the trees the overlay or the read-only guard
  # touches -- the /usr write assertion stays about the decoy system. The tag
  # and the path are neutral: both are visible in the guest mount table.
  binShare = {
    tag = "tools";
    target = "/run/tools";
  };
in
# `name` and `entry` are one name and value of images.nix.
name: entry:
let
  # What the image is known to fail, or null, as a file the driver reads: a
  # line in it passes through neither Nix nor a shell.
  knownFailedUnits = pkgs.writeText "known-failed-units.json" (
    builtins.toJSON (entry.knownFailedUnits or null)
  );
in
distroVm.buildVmTest {
  inherit entry;

  sharedDirs.${binShare.tag} = {
    source = "${nails}/bin";
    inherit (binShare) target;
  };

  # Headroom for the RAM-backed hidden root next to a full cloud-image boot.
  # The value lives on the entry (images.nix); the enabled entries carry 2048.
  memorySize = entry.memory;

  testScript = ''
    import json
    import os
    import shlex
    import sys

    # The NixOS suite's in-VM helper package, for following a soft-reboot.
    sys.path.insert(0, "${../../e2e-tests/py}")
    from nails_e2e import journal_tail, session, unit_names  # noqa: E402

    # The block-write oracle: QEMU counts the writes to the decoy disk from
    # the trigger of a switch into the hidden root until the session ends
    # (nails_e2e.blockwrites); the end of the script reports them with its
    # verdicts (report mode: it fails no test).
    from nails_e2e import blockwrites  # noqa: E402

    blockwrites.install(
        vm,
        {
            "qemu_img": "${pkgs.qemu_test}/bin/qemu-img",
            "debugfs": "${pkgs.e2fsprogs}/bin/debugfs",
            "sfdisk": "${pkgs.util-linux}/bin/sfdisk",
            "mark_setup": """${hiddenRoot.installMark}""",
        },
    )

    # The distribution-generic smoke helpers (nix/distro-tests/py), locked by
    # the `distro-checks` flake check: where a hidden write lands, which boot
    # filesystems to check, the overlay feature-option read-back, and the
    # logical scan of a btrfs decoy.
    sys.path.insert(0, "${../py}")
    import btrfs_scan  # noqa: E402
    import distro_checks  # noqa: E402
    import shutil
    import subprocess
    import tempfile
    import time
    from typing import Any

    # The decoy's /etc/os-release ID, from the image-table entry. The scenario
    # is otherwise distribution-agnostic; this names the decoy in the log.
    os_id = "${entry.osId}"
    # The root filesystem the image table says the image ships.
    rootfs = "${entry.rootfs}"
    # Whether the image boots with SELinux enforcing (Fedora's), or runs no
    # SELinux at all (every other image).
    selinux_enforcing = ${if entry.osId == "fedora" && entry.enforcing then "True" else "False"}

    # btrfs-progs and sfdisk on the driver, for the logical scan of a btrfs
    # decoy's image.
    BTRFS = "${pkgs.btrfs-progs}/bin/btrfs"
    BTRFS_FIND_ROOT = "${pkgs.btrfs-progs}/bin/btrfs-find-root"
    SFDISK = "${pkgs.util-linux}/bin/sfdisk"

    # The entry's name in images.json, and the units its image is known to
    # fail there (knownFailedUnits), or None to only print the failed units.
    image_name = "${name}"
    with open("${knownFailedUnits}") as handle:
        known_failed = json.load(handle)
    # Known failures that no longer happen, collected over the run and
    # asserted at its end, so one run names every phase where one is gone.
    gone_failures: list[str] = []

    ${diskForensics.pythonSetup}

    nails = "${binShare.target}/nails"
    # On the /run tmpfs: never on the decoy disk; carried across soft-reboots.
    config = "/run/nails-smoke.toml"
    nails_cmd = f"{nails} --config {shlex.quote(config)}"
    # The RAM copy of the binary the session keeps in /run: the 9p share is
    # not mounted in the hidden root until prepare_boot() mounts it again.
    ram_nails_cmd = f"/run/overlay-runtime/control --config {shlex.quote(config)}"

    # Trees a hidden write goes to. /usr is included: the whole root is
    # overlaid, so a hidden write there lands on the hidden root as well.
    canary_trees = ("home", "etc", "srv", "opt", "var", "usr", "root")

    # blk-availability.service as Debian's and Ubuntu's lvm2 package ships it,
    # enabled, with its stop as its only command. That stop, which every
    # soft-reboot runs, unmounts each filesystem on a device-mapper device
    # outside a few system paths (blkdeactivate -u): in the switch, the hidden
    # volume below /run/nextroot.
    blk_availability_unit = "\n".join(
        (
            "[Unit]",
            "Description=Availability of block devices",
            "Before=shutdown.target",
            "After=lvm2-activation.service iscsi-shutdown.service iscsi.service iscsid.service fcoe.service rbdmap.service",
            "DefaultDependencies=no",
            "Conflicts=shutdown.target",
            "",
            "[Service]",
            "Type=oneshot",
            "ExecStop=/usr/sbin/blkdeactivate -u -l wholevg -m disablequeueing -r wait",
            "RemainAfterExit=yes",
            "",
            "[Install]",
            "WantedBy=sysinit.target",
            "",
        )
    )
    # The unit's stop as systemd shows it. Fedora's lvm2 ships the unit with
    # /usr/bin/blkdeactivate.
    blkdeactivate_args = "/blkdeactivate -u -l wholevg -m disablequeueing -r wait"


    def runs_blkdeactivate(stop):
        return any(f"argv[]=/usr/{d}{blkdeactivate_args}" in stop for d in ("sbin", "bin"))

    # A decoy service that keeps a PID file in /run the way avahi-daemon does:
    # it removes the file when it stops, and refuses to start while one is
    # left. A copy killed by an emergency in the hidden session leaves its file
    # behind, which the way back must remove. The stop signal goes to the
    # shell alone (KillMode=mixed), as a daemon removes its file itself: sent
    # to every process, it can also reach the rm the trap starts.
    pidfile_probe_script = "\n".join(
        (
            "#!/bin/sh",
            "set -C",
            "mkdir -p /run/pidfile-probe",
            "if ! echo $$ > /run/pidfile-probe/pid; then",
            "  echo \"pid file left by $(cat /run/pidfile-probe/pid)\"",
            "  exit 1",
            "fi",
            "echo \"started as $$\"",
            "trap 'echo stopping; rm -f /run/pidfile-probe/pid; exit 0' TERM",
            "while :; do sleep 1 & wait $!; done",
            "",
        )
    )
    pidfile_probe_unit = "\n".join(
        (
            "[Unit]",
            "Description=PID file probe",
            "",
            "[Service]",
            "ExecStart=/usr/local/sbin/pidfile-probe",
            "KillMode=mixed",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        )
    )

    # Units whose job the hidden root does not need and which fail there or
    # do nothing (writes to the read-only boot filesystems, a remount or resize
    # of the root overlay), masked there where the decoy has them, as
    # session::hidden_masks::UNITS lists them.
    hidden_masked_units = (
        "systemd-boot-random-seed.service",
        "grub-common.service",
        "grub2-common.service",
        "grub-initrd-fallback.service",
        "systemd-remount-fs.service",
        "systemd-growfs-root.service",
    )
    # The generator every hidden root masks, so it never mounts a decoy
    # partition the fstab does not list.
    gpt_auto_mask = "/run/systemd/system-generators/systemd-gpt-auto-generator"


    def write_config():
        vm.succeed(
            """cat > %s <<'EOF'
    hidden_volume_root = "/mnt/data"
    minimum_space_mb = 100
    EOF"""
            % shlex.quote(config)
        )


    def prepare_boot():
        # Everything a fresh boot loses: the 9p share (nix-vm-test mounts it
        # only once, before this script) and the /run config. The apt timers
        # are stopped, so that no daily run refuses an activation.
        vm.wait_for_unit("multi-user.target")
        vm.succeed(
            "mkdir -p ${binShare.target} && "
            + "{ mountpoint -q ${binShare.target} || "
            + "mount -t 9p -o defaults,trans=virtio,version=9p2000.L,cache=loose,msize=268435456 "
            + "${binShare.tag} ${binShare.target}; }"
        )
        vm.succeed(f"test -x {nails}")
        write_config()
        vm.succeed("""${hiddenRoot.stopAptTimers}""")
        vm.wait_until_succeeds("""${hiddenRoot.aptRunsEnded}""", timeout=900)


    def disk_swaps():
        # The swaps on now that are on a disk: every one but zram.
        return distro_checks.disk_swaps(vm.succeed("cat /proc/swaps"))


    def assert_no_disk_swap(where):
        swaps = disk_swaps()
        assert not swaps, f"{where}: a disk swap is on: {swaps}"


    def quiesce_disk_swap(where):
        # Turn every disk swap off, as the swap check advises; zram, which
        # keeps what it swaps in RAM, stays on. Returns the swaps that were on.
        swaps = disk_swaps()
        for name in swaps:
            vm.succeed(f"swapoff {shlex.quote(name)}")
        print(f"disk swaps on {where}: {swaps or 'none'}; now none")
        assert_no_disk_swap(where)
        return swaps


    def unit_file_state(unit):
        return vm.succeed(f"systemctl show -P UnitFileState {shlex.quote(unit)}").strip()


    def generated_boot_automounts():
        # The automounts systemd's GPT auto-generator made for a boot
        # filesystem the fstab does not list (an ESP at /efi), each with its
        # mount point and the device and type its first access mounts there.
        found = {}
        _, listing = vm.execute("ls /run/systemd/generator.late 2>/dev/null")
        for unit in listing.split():
            if not unit.endswith(".automount"):
                continue
            point = vm.succeed(f"systemctl show -P Where {shlex.quote(unit)}").strip()
            if point not in distro_checks.BOOT_FILESYSTEMS:
                continue
            found[unit] = (point, *mount_on_access(point, unit))
        print(f"boot filesystems mounted on demand: {found or 'none'}")
        return found


    def mount_on_access(point, unit):
        # Access the automount point and read what it mounted there.
        vm.succeed(f"ls {shlex.quote(point)} > /dev/null")
        listing = f"findmnt -rn -o SOURCE,FSTYPE -M {shlex.quote(point)}"
        vm.wait_until_succeeds(f"{listing} | grep -v ' autofs$'", timeout=60)
        mounted = distro_checks.mounted_at(vm.succeed(listing))
        assert mounted is not None, f"{unit} mounted nothing at {point}"
        return mounted


    def assert_generated_boot_mounts_read_only(where):
        # A boot filesystem the GPT auto-generator mounts on demand on the
        # decoy is bound read-only at its point in the hidden root: the
        # decoy's automount is masked there at runtime (the hidden root masks
        # the generator too), the filesystem is at its point, and every mount
        # of its device is read-only and refuses a write.
        for unit, (point, device, fstype) in boot_automounts.items():
            props = unit_props(unit, "LoadState", "ActiveState", "UnitFileState")
            assert props["LoadState"] == "masked", f"{where}: {unit}: {props}"
            assert props["UnitFileState"] == "masked-runtime", f"{where}: {unit}: {props}"
            assert props["ActiveState"] == "inactive", f"{where}: {unit}: {props}"
            _, at_point = vm.execute(f"findmnt -rn -o SOURCE,FSTYPE -M {shlex.quote(point)}")
            mounted = distro_checks.mounted_at(at_point)
            assert mounted == (device, fstype), (
                f"{where}: {point} holds {mounted}, not {device} ({fstype})"
            )
            _, out = vm.execute(f"findmnt -rn -o TARGET,OPTIONS -S {shlex.quote(device)}")
            mounts = distro_checks.parse_findmnt_pairs(out)
            print(f"{where}: {unit} {props}; {device} mounted at {mounts}")
            assert mounts, f"{where}: {device} is mounted nowhere: {out!r}"
            for target, options in mounts:
                assert "ro" in options.split(","), f"{where}: {device} at {target}: {options}"
                err = vm.fail(f"touch {shlex.quote(target)}/nails-should-fail 2>&1")
                assert "read-only" in err.lower(), f"{target} took a hidden write: {err}"


    def assert_generated_boot_mounts_back(where):
        # After a way back the decoy's GPT auto-generator made each automount
        # again, and an access mounts the same device there.
        for unit, (point, device, fstype) in boot_automounts.items():
            state = unit_props(unit, "LoadState", "ActiveState", "FragmentPath")
            assert state["LoadState"] == "loaded" and state["ActiveState"] == "active", (
                f"{where}: {unit}: {state}"
            )
            assert state["FragmentPath"].startswith("/run/systemd/generator.late/"), (
                f"{where}: {unit}: {state}"
            )
            mounted = mount_on_access(point, unit)
            assert mounted == (device, fstype), f"{where}: {point} mounts {mounted}"
        print(f"{where}: the boot automounts are back ({sorted(boot_automounts)})")


    # Whether the image's auditd ran at its boot, until the decoy was made
    # amnesic (Fedora's does): its log in /var/log/audit is the decoy's own
    # record from before any session, which the residue report names.
    audit_log_kept = False
    AUDIT_LOG_FINDING = "Warn catalog: Audit daemon log present: /var/log/audit, "


    def assert_clean_baseline(where):
        # The residue report the activation wrote on the hidden volume before
        # the switch holds no warning and no critical finding, but the
        # warning of the audit log an image whose auditd ran keeps.
        names = vm.succeed("ls /mnt/data/reports").split()
        reports = [name for name in names if name.startswith("activation-residue-")]
        assert len(reports) == 1, f"{where}: residue reports {reports}"
        report = vm.succeed(f"cat /mnt/data/reports/{shlex.quote(reports[0])}")
        print(f"=== the residue baseline of {where} ===\n{report}")
        residue = [
            finding
            for finding in distro_checks.baseline_residue(report)
            if not (audit_log_kept and finding.startswith(AUDIT_LOG_FINDING))
        ]
        assert not residue, f"{where}: the residue baseline holds residue:\n" + "\n".join(
            residue
        )


    def assert_swaps_kept_off(where, entered_after, masked):
        # No disk swap in a hidden session. The unit of each swap line of the
        # decoy's fstab is masked at runtime where the line is noauto (nothing
        # requires it), and skipped where it is kept (swap.target requires it):
        # loaded, its condition tested in this session and unmet. swap.target
        # is reached either way.
        assert_no_disk_swap(where)
        for spec, _ in decoy_swaps:
            unit = distro_checks.swap_unit(spec)
            props = unit_props(
                unit,
                "LoadState",
                "ActiveState",
                "UnitFileState",
                "ConditionResult",
                "ConditionTimestampMonotonic",
            )
            print(f"{where}: {unit}: {props}")
            if masked:
                assert props["LoadState"] == "masked", f"{where}: {unit}: {props}"
                assert props["UnitFileState"] == "masked-runtime", f"{where}: {unit}: {props}"
            else:
                assert props["LoadState"] == "loaded", f"{where}: {unit}: {props}"
                assert props["ActiveState"] == "inactive", f"{where}: {unit}: {props}"
                assert props["ConditionResult"] == "no", f"{where}: {unit}: {props}"
                tested = int(props.get("ConditionTimestampMonotonic") or 0)
                assert tested > entered_after, f"{where}: {unit}: {props}"
        if decoy_swaps:
            state = vm.succeed("systemctl is-active swap.target || true").strip()
            assert state == "active", f"{where}: swap.target is {state}"


    def assert_runtime_masks(where, units):
        # A unit NAILS keeps off in the hidden root is masked at runtime, in
        # /run: never as a file of the root, which would land in the upper.
        for unit in units:
            state = unit_file_state(unit)
            assert state == "masked-runtime", f"{where}: {unit} is {state}"
        print(
            vm.succeed(
                "systemctl list-unit-files --state=masked,masked-runtime "
                + "--no-legend --no-pager"
            )
        )


    def live_tokens(tokens):
        # Which of `tokens` the files of the decoy root hold, read through the
        # decoy's own kernel, which decompresses every extent the decoy reads,
        # from read-only binds in /run of each mount of the root's
        # filesystem: / and each btrfs subvolume the decoy mounts apart, as
        # Fedora mounts /home and /var. A read through a read-only mount moves
        # no access time, and each bind holds that mount's filesystem alone,
        # with the btrfs subvolumes below it. A file grep cannot read fails
        # the read, except one the running decoy deleted since grep listed it.
        # Lines end at NUL bytes (-z), so a file of zeros, such as a swap file,
        # is not held whole as one line.
        view = "/run/live-view"
        errors = "/run/live-view.err"
        targets = vm.succeed(
            "findmnt -rn -o TARGET,UUID | "
            + "awk -v u=\"$(findmnt -rno UUID /)\" '$2 == u { print $1 }'"
        ).split()
        assert "/" in targets, f"the root's own mount is not among {targets}"
        views = [f"{view}/{n}" for n in range(len(targets))]
        for target, bound in zip(targets, views):
            vm.succeed(
                f"mkdir -p {bound} && mount --bind {shlex.quote(target)} {bound} "
                + f"&& mount -o remount,bind,ro {bound}"
            )
        patterns = " ".join(f"-e {shlex.quote(token)}" for token in tokens)
        rc, out = vm.execute(
            "bash -c "
            + shlex.quote(
                f"set -o pipefail; grep -rhoazF -D skip {patterns} {' '.join(views)} "
                + f"2>{errors} | tr '\\0' '\\n' | sort -u"
            )
        )
        failed = vm.succeed(
            f"cat {errors}; rm {errors}; "
            + "".join(f"umount {bound} && rmdir {bound} && " for bound in views)
            + f"rmdir {view}"
        )
        unread = [
            line
            for line in failed.splitlines()
            if line.strip() and "No such file or directory" not in line
        ]
        assert rc in (0, 1) or (rc == 2 and not unread), (
            f"grep could not read every file of the root ({rc}): {unread or failed}"
        )
        return {line for line in out.splitlines() if line in tokens}


    # The reads of a btrfs decoy's image (py/btrfs_scan.py), on the driver,
    # from a sparse copy of the root's partition in a whole-disk image.
    btrfs_work = None


    def btrfs_root_copy(image, label, device=None):
        global btrfs_work
        if btrfs_work is None:
            btrfs_work = tempfile.mkdtemp(prefix="nails-btrfs-")
        table = subprocess.run(
            [SFDISK, "--json", str(image)], check=True, capture_output=True, text=True
        ).stdout
        number = btrfs_scan.partition_number(device or decoy_root_device)
        start, size = btrfs_scan.partition_extent(table, number)
        part = os.path.join(btrfs_work, f"{label}.btrfs")
        btrfs_scan.extract_partition(image, start, size, part)
        print(
            f"{label}: partition {number}, {size} bytes from byte {start}, "
            + f"generation {btrfs_scan.read_generation(part)}"
        )
        return part


    def carve(part, label, tokens, compressed):
        # Which of `tokens` the zstd frames on the root's partition hold once
        # decompressed, each with where the first frame that holds it lies:
        # what a compressed extent holds, of a live file or of one deleted
        # whose blocks were not reused. A root that compresses with zstd keeps
        # frames of its own: a carve that decoded none read nothing.
        started = time.monotonic()
        found, frames = btrfs_scan.frame_tokens(part, tokens)
        print(
            f"{label}: {frames} zstd frames decompressed in "
            + f"{time.monotonic() - started:.1f} s, found {found or 'nothing'}"
        )
        assert frames or not compressed, f"{label}: the carve decoded no zstd frame"
        return found


    def history(part, label, tokens, regex, paths=()):
        # What each older root of the tree btrfs-find-root lists, newest
        # first, keeps at the paths `regex` takes: copy-on-write keeps a file
        # since deleted or overwritten while its blocks are not reused.
        # Returns the tokens in the files btrfs restore writes out, which of
        # `paths` it writes (it writes a file it then cannot read as well),
        # and each root whose restore exited with an error or could not read
        # a file or a folder in that scope, with what it printed: btrfs
        # restore -i goes on and exits 0 after such a file. A root whose own
        # tree the disk no longer holds (btrfs_scan.root_gone), as a busy
        # decoy writes over the blocks of older ones, is shown and passed
        # over: nothing of it is left to read.
        roots = btrfs_scan.find_roots(BTRFS_FIND_ROOT, part)
        print(f"{label}: {len(roots)} roots, generations {[r.generation for r in roots]}")
        found, present, unread = set(), set(), []
        for root in roots:
            dest = tempfile.mkdtemp(prefix=f"{label}-{root.generation}-", dir=btrfs_work)
            done = btrfs_scan.restore(BTRFS, part, dest, root=root.bytenr, regex=regex)
            here = btrfs_scan.tokens_in_tree(dest, tokens)
            there = btrfs_scan.paths_in_tree(dest, paths)
            shutil.rmtree(dest)
            errors = btrfs_scan.restore_errors(done.stderr + "\n" + done.stdout)
            print(
                f"{label}-gen-{root.generation}: btrfs restore exited {done.returncode}, "
                + f"found {sorted(here) or 'nothing'}, paths {sorted(there) or 'none'}, "
                + f"errors {errors or 'none'}"
            )
            if errors and btrfs_scan.root_gone(errors) and not here and not there:
                print(f"{label}-gen-{root.generation}: the disk no longer holds this root")
            elif done.returncode != 0 or errors:
                unread.append((root.generation, done.returncode, errors or done.stderr[-2000:]))
            found |= here
            present |= set(there)
        return found, present, unread


    def fs_path_on_root(path):
        # Where `path` lies in the decoy root's filesystem, as btrfs restore
        # writes it out, or None when it lies on another filesystem. The
        # filesystem is that of the nearest folder of the path the decoy has:
        # a file a session planted can name folders the decoy lacks.
        directory = os.path.dirname(path)
        while vm.execute(f"test -d {shlex.quote(directory)}")[0] != 0:
            directory = os.path.dirname(directory)
        fields = vm.succeed(
            f"findmnt -rn -o TARGET,SOURCE,OPTIONS -T {shlex.quote(directory)}"
        ).split()
        target, source, options = fields[0], fields[1], fields[2]
        if source.split("[", 1)[0] != decoy_root_device:
            return None
        subvol = next(
            (o.split("=", 1)[1] for o in options.split(",") if o.startswith("subvol=")),
            "/",
        )
        return btrfs_scan.filesystem_path(subvol, target, path)


    def qmp(command: str, arguments: dict[str, Any] | None = None) -> Any:
        client = vm.qmp_client
        assert client is not None, "the QMP socket is not connected"
        reply: Any = client.send(command, arguments or {})
        return reply["return"]


    def persist_root_disk():
        # Mirror the running root disk -- the store image plus the -snapshot
        # layer holding every guest write -- into a standalone qcow2 at the path
        # disk_forensics.root_image() reads, and pivot QEMU onto it. Shutting the
        # machine down afterwards (disk_forensics.snapshot) then flushes the
        # guest into that file instead of discarding its writes.
        #
        # The target is created here and attached with blockdev-add rather than
        # left to drive-mirror: drive-mirror opens its target with the source's
        # flags, which under -snapshot include the temporary-file flag, so QEMU
        # would delete the mirror again when it exits.
        target = os.path.join(str(vm.state_dir), f"{vm.name}.qcow2")
        if os.path.exists(target):
            os.remove(target)
        blocks = qmp("query-block")
        roots = [
            block
            for block in blocks
            if block.get("inserted") and not block.get("removable", False)
        ]
        assert len(roots) == 1, f"cannot identify the root drive: {blocks}"
        device = roots[0]["device"]
        size = roots[0]["inserted"]["image"]["virtual-size"]
        subprocess.run(
            [disk_forensics.QEMU_IMG, "create", "-q", "-f", "qcow2", target, str(size)],
            check=True,
        )
        # Unique per call: a node name stays taken for the life of the QEMU process.
        job = f"persist-root-{time.monotonic_ns()}"
        qmp(
            "blockdev-add",
            {
                "driver": "qcow2",
                "node-name": job,
                "file": {"driver": "file", "filename": target},
            },
        )
        qmp("blockdev-mirror", {"job-id": job, "device": device, "target": job, "sync": "full"})
        deadline = time.monotonic() + 900
        while True:
            jobs = [entry for entry in qmp("query-block-jobs") if entry["device"] == job]
            assert jobs, f"the mirror of {device} ended before it was ready"
            if jobs[0].get("ready"):
                break
            assert time.monotonic() < deadline, f"the mirror of {device} never became ready"
            time.sleep(1)
        qmp("block-job-complete", {"device": job})
        while any(entry["device"] == job for entry in qmp("query-block-jobs")):
            assert time.monotonic() < deadline, f"the mirror of {device} never completed"
            time.sleep(1)
        active = [block for block in qmp("query-block") if block["device"] == device]
        assert active and active[0]["inserted"]["file"] == target, (
            f"QEMU did not pivot {device} onto {target}: {active}"
        )


    def image_decoy(label):
        persist_root_disk()
        return disk_forensics.snapshot(vm, label, restart=False)


    def image_paused(label):
        # The decoy's disk whole, as a sparse raw image, copied with the guest
        # paused, so that nothing the decoy writes afterwards, such as what a
        # busy decoy writes at its shutdown, takes the blocks of a file it
        # deleted right before. The guest goes on after the copy.
        roots = [
            block
            for block in qmp("query-block")
            if block.get("inserted") and not block.get("removable", False)
        ]
        assert len(roots) == 1, f"cannot identify the root drive: {roots}"
        device = roots[0]["device"]
        size = roots[0]["inserted"]["image"]["virtual-size"]
        out_dir = tempfile.mkdtemp(prefix="nails-forensic-")
        full = os.path.join(out_dir, f"{label}.full")
        with open(full, "wb") as handle:
            handle.truncate(size)
        node = f"paused-{time.monotonic_ns()}"
        qmp("stop")
        try:
            qmp(
                "blockdev-add",
                {"driver": "raw", "node-name": node, "file": {"driver": "file", "filename": full}},
            )
            qmp(
                "blockdev-backup",
                {
                    "job-id": node,
                    "device": device,
                    "target": node,
                    "sync": "full",
                    "auto-dismiss": False,
                },
            )
            deadline = time.monotonic() + 900
            while True:
                jobs = [job for job in qmp("query-jobs") if job["id"] == node]
                assert jobs, "the backup job is gone"
                if jobs[0]["status"] == "concluded":
                    break
                assert time.monotonic() < deadline, "the backup did not finish"
                time.sleep(1)
            assert "error" not in jobs[0], f"the backup failed: {jobs[0]}"
            qmp("job-dismiss", {"id": node})
            qmp("blockdev-del", {"node-name": node})
        finally:
            qmp("cont")
        raw = os.path.join(out_dir, f"{label}.raw")
        subprocess.run(["${pkgs.coreutils}/bin/cp", "--sparse=always", full, raw], check=True)
        os.remove(full)
        return raw


    def follow(trigger, label):
        timings = session.follow_soft_reboot(vm, trigger, label)
        print(f"{label}: {timings}")
        prepare_boot()


    # The decoy units whose process numbers the scenario reads at the fresh boot
    # and after the way back. The consoles' units, the gettys and Fedora 45's
    # kmscon in their place, write theirs into /var/log/wtmp, and the way back
    # measures by the getty, so theirs must fall in the range a fresh boot
    # gives them. logind is not measured where a getty runs, and a soft-reboot
    # starts it in another order, so its number only has to come from the
    # counter the way back set. A unit the image has no unit file for is
    # passed over.
    CONSOLE_UNITS = ["getty@tty1.service", "serial-getty@ttyS0.service", "kmsconvt@tty1.service"]
    NUMBERED_UNITS = ["systemd-logind.service", *CONSOLE_UNITS]
    RANGED_UNITS = CONSOLE_UNITS


    def pid_range(pid):
        # The power-of-two range the forensic oracle keys a process number by.
        low = 1 << (pid.bit_length() - 1)
        return (low, 2 * low - 1)


    def unit_numbers(label):
        # The main process numbers of the numbered units that run now.
        numbers = {}
        for unit in NUMBERED_UNITS:
            if vm.execute(f"systemctl cat {unit} >/dev/null 2>&1")[0] != 0:
                continue
            if vm.execute(f"timeout 60 bash -c 'until systemctl is-active -q {unit}; do sleep 1; done'")[0] != 0:
                continue
            pid = int(vm.succeed(f"systemctl show -P MainPID {unit}").strip() or "0")
            if pid > 0:
                numbers[unit] = pid
        print(f"{label}: process numbers {numbers}")
        return numbers


    def blk_availability_stop():
        return vm.succeed("systemctl show -P ExecStop blk-availability.service").strip()


    def unit_state(unit):
        out = vm.succeed(f"systemctl show --property=LoadState --property=ActiveState {unit}")
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


    def assert_guarded_blk_availability(where):
        # Loaded and active, its stop cleared until the way back has switched:
        # a guard that left the unit without a command would make systemd
        # refuse to load it ("bad-setting").
        state = unit_state("blk-availability.service")
        assert state == {"LoadState": "loaded", "ActiveState": "active"}, f"{where}: {state}"
        stop = blk_availability_stop()
        assert stop == "", f"{where}: blk-availability.service still stops with {stop}"


    def load_states(units):
        return {unit: unit_state(unit)["LoadState"] for unit in units}


    def assert_nothing_requires(units):
        # A masked unit gets no start job, and neither does a unit that
        # requires it: such a unit would silently not start in the hidden root.
        for unit in units:
            out = vm.succeed(
                f"systemctl show --property=RequiredBy,RequisiteOf,BoundBy {unit}"
            )
            needed = {
                key: value
                for key, value in (
                    line.split("=", 1) for line in out.splitlines() if "=" in line
                )
                if value
            }
            assert not needed, f"{unit} is masked in the hidden root, but {needed} need it"


    def unit_props(unit, *props):
        out = vm.succeed(
            "systemctl show "
            + " ".join(f"--property={p}" for p in props)
            + " "
            + shlex.quote(unit)
        )
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


    def assert_local_fs_reached(where):
        # A masked unit that local-fs.target requires keeps the target from
        # being reached, and nothing fails: assert it.
        state = vm.succeed("systemctl is-active local-fs.target || true").strip()
        assert state == "active", f"{where}: local-fs.target is {state}"


    def monotonic_us():
        # The clock of systemd's *Monotonic timestamps, in microseconds. The
        # boot clock /proc/uptime reads runs with it in a machine that never
        # suspends, as this one.
        return int(float(vm.succeed("cut -d' ' -f1 /proc/uptime").strip()) * 1_000_000)


    def assert_skipped_off_the_disk(where, targets, entered_after):
        # The boot filesystems the decoy did not mount at the entry: their
        # units are skipped, not masked, the filesystems stay unmounted, and
        # the units they pull in that act on the disk never ran in the hidden
        # session. systemd 255 keeps a unit's timestamps, and the userspace
        # start time, across a soft-reboot, so both are held to the clock read
        # on the decoy just before the entry (`entered_after`): the condition
        # was tested after it, and the last run, if any, came before it.
        for target in targets:
            unit = distro_checks.escape_path(target) + ".mount"
            state = unit_props(unit, "LoadState", "ActiveState", "ConditionResult")
            assert state == {
                "LoadState": "loaded",
                "ActiveState": "inactive",
                "ConditionResult": "no",
            }, f"{where}: {unit}: {state}"
            vm.fail(f"mountpoint -q {shlex.quote(target)}")
            deps = vm.succeed(
                f"systemctl show -P Requires {shlex.quote(unit)}; "
                + f"systemctl show -P Wants {shlex.quote(unit)}"
            )
            checkers = distro_checks.device_units(deps)
            print(f"{where}: {unit} pulls in {checkers}")
            for checker in checkers:
                # Pulled in, its condition tested and unmet in this root, and
                # never run.
                props = unit_props(
                    checker,
                    "ConditionResult",
                    "ConditionTimestampMonotonic",
                    "ExecMainStartTimestampMonotonic",
                    "ActiveState",
                )
                assert props.get("ConditionResult") == "no", f"{where}: {checker}: {props}"
                tested = int(props.get("ConditionTimestampMonotonic") or 0)
                assert tested > entered_after, f"{where}: {checker}: {props}"
                started = int(props.get("ExecMainStartTimestampMonotonic") or 0)
                assert started < entered_after, (
                    f"{where}: {checker} ran on the decoy disk: {props}"
                )
                assert props.get("ActiveState") != "failed", f"{where}: {checker}: {props}"


    def assert_timeout_guard(where, loaded):
        # In a session PID 1 has the session's timeout guard loaded: a switch
        # that hangs until soft-reboot.target's job timeout powers off. On the
        # decoy it is gone, and the decoy's own unit forces such a switch
        # through. The activation itself refuses unless the decoy's PID 1
        # reports the guard's action once it is loaded.
        guard = "/run/systemd/system/soft-reboot.target.d/zz-overlay-runtime.conf"
        action = vm.succeed(
            "systemctl show -P JobTimeoutAction soft-reboot.target"
        ).strip()
        dropins = vm.succeed("systemctl show -P DropInPaths soft-reboot.target").split()
        if loaded:
            assert action == "poweroff-force", f"{where}: {action}"
            assert guard in dropins, f"{where}: {dropins}"
        else:
            assert action == "soft-reboot-force", f"{where}: {action}"
            assert guard not in dropins, f"{where}: {dropins}"
            vm.fail(f"test -e {guard}")


    def assert_gpt_auto_masked(where, masked):
        # Masked in every hidden root; gone with the session's /run on the way
        # back.
        rc, target = vm.execute(f"readlink {gpt_auto_mask}")
        if masked:
            assert rc == 0 and target.strip() == "/dev/null", (
                f"{where}: {gpt_auto_mask} -> {target!r}"
            )
        else:
            assert rc != 0, f"{where}: {gpt_auto_mask} is left: {target!r}"


    def check_failed_units(where, phase=None):
        # The units failed now. With a list, exactly the ones it names for
        # `phase` (none before the first switch), each failed with its known
        # line; a listed one that no longer fails is collected for the end.
        # Without one, they are only printed.
        failed = distro_checks.parse_failed_units(
            vm.succeed(
                "timeout 30 systemctl list-units --state=failed --all --plain "
                + "--no-legend --no-pager"
            )
        )
        print(f"=== failed units {where}: {', '.join(sorted(failed)) or 'none'} ===")
        if known_failed is None:
            return
        expected = known_failed[phase] if phase else {}
        unexpected, missing = distro_checks.failed_unit_mismatch(failed, expected)
        for unit in unexpected:
            _, out = vm.execute(
                f"timeout 30 systemctl status --no-pager -l -n 30 {shlex.quote(unit)}",
                check_return=False,
            )
            print(out.rstrip())
        assert not unexpected, distro_checks.unexpected_failures(
            where, image_name, unexpected
        )
        for unit in missing:
            gone = distro_checks.known_failure_gone(
                unit, where, image_name, phase, known_failed["notInImage"]
            )
            print(gone)
            gone_failures.append(gone)
        for unit in sorted(failed.intersection(expected)):
            # What the unit logged since its latest start: the failed start
            # must have logged the known line, so that another failure of the
            # same unit does not pass for the known one.
            quoted = shlex.quote(unit)
            since = int(
                vm.succeed(f"systemctl show -P InactiveExitTimestampMonotonic {quoted}")
            )
            assert since > 0, f"{unit} failed {where} without a start time"
            messages = distro_checks.messages_since(
                vm.succeed(f"timeout 30 journalctl -q -b -u {quoted} -o json --no-pager"),
                since,
            )
            print(f"--- {unit} since its start {where}:\n" + "\n".join(messages))
            problem = distro_checks.failure_not_known(
                unit, where, image_name, expected[unit], messages
            )
            assert problem is None, problem


    # unattended-upgrades' shutdown helper (Debian, Ubuntu) ends on logind's
    # shutdown signal, which a switch sends as `systemctl soft-reboot` does.
    # Stopped without it, the decoy's copy fails when the bus stops under it,
    # or writes a stop line to its log on the decoy disk that an ordinary
    # shutdown never writes.
    uu_log = "/var/log/unattended-upgrades/unattended-upgrades-shutdown.log"
    uu_stop_line = "SIGTERM or SIGHUP received"


    def uu_stop_lines():
        # The helper's stop lines in its log on the decoy disk; 0 without a log.
        _, out = vm.execute(
            f"grep -c -F {shlex.quote(uu_stop_line)} {uu_log} 2>/dev/null || true"
        )
        return int(out.strip() or "0")


    def assert_uu_ended_on_logind(where):
        # Right after an entry: the decoy's copy of the unit did not fail when
        # the switch stopped it (the runtime journal still holds that stop).
        out = vm.succeed(
            "timeout 30 journalctl -b -u unattended-upgrades.service --no-pager -o cat"
        )
        assert "Failed with result" not in out, (
            f"{where}: unattended-upgrades.service failed at the switch:\n{out}"
        )


    # A program that holds a shutdown delay inhibitor, as an updater or
    # unattended-upgrades' helper does: once logind's shutdown signal comes, it
    # writes the time to `seen` (the proof that the switch went through
    # logind) and holds the switch back for `hold` seconds more.
    delay_probe_script = "\n".join(
        (
            "#!/bin/sh",
            "until busctl get-property org.freedesktop.login1 /org/freedesktop/login1 "
            + "org.freedesktop.login1.Manager PreparingForShutdown | grep -q true; do",
            "  sleep 0.2",
            "done",
            "cat /proc/uptime > \"$1\"",
            "sleep \"$2\"",
            "",
        )
    )


    def hold_shutdown(unit, mode, command):
        # `command` under a shutdown inhibitor of `mode`, as the unit `unit`.
        vm.succeed(
            f"systemd-run --unit={unit} --collect systemd-inhibit --what=shutdown "
            + f"--mode={mode} --who={unit} --why=smoke {command}"
        )
        vm.wait_until_succeeds(
            f"systemd-inhibit --list --no-pager | grep -q {unit}", timeout=30
        )


    def hold_shutdown_back(unit, seen, hold):
        vm.succeed(
            "printf %s "
            + shlex.quote(delay_probe_script)
            + " > /run/delay-probe"
        )
        vm.succeed(f"rm -f {seen}")
        # Run by sh: /run is noexec on Debian and Ubuntu.
        hold_shutdown(unit, "delay", f"sh /run/delay-probe {seen} {hold}")


    def assert_quiet_kernel_log(where):
        # Neither PID 1's warning that a session drop-in is not readable by
        # all (which names the file), nor a failed unmount of the hidden
        # volume at a switch, is in the kernel log.
        for command in (
            "dmesg | grep -F world-inaccessible | grep -F overlay-runtime",
            "dmesg | grep -F 'Failed unmounting mnt-data.mount'",
        ):
            rc, out = vm.execute(command)
            assert rc != 0, f"{where}: {command}:\n{out}"


    def plant_tail(label):
        # Right before a way back: what would reach the decoy's journal past
        # the kmsg cursor or through journald's sockets (journal_tail), a
        # network link the session leaves up, which the way back deletes,
        # the in-session kernel marker, the hidden filesystem's UUID and
        # whether the hidden volume is a device-mapper device.
        mark = f"NAILSLATE{label}"
        linger = f"lngr{label}"
        link = f"nlnk{label}"
        journal_tail.plant(vm, mark, linger)
        journal_tail.plant_link(vm, link)
        uuid = vm.succeed("findmnt -rno UUID /mnt/data || true").strip() or None
        fstype = vm.succeed("findmnt -rno FSTYPE /mnt/data || true").strip()
        # The name check needs the UUID wherever the kernel would log it.
        assert uuid or fstype != "ext4", f"no UUID for the hidden ext4 volume ({fstype})"
        dm = vm.execute("test -e /dev/mapper/data")[0] == 0
        marker = f"NAILSIN{label}"
        sockets = journald_sockets()
        journal_tail.write_marker(vm, marker)
        return {
            "marker": marker,
            "mark": mark,
            "linger": linger,
            "link": link,
            "uuid": uuid,
            "dm": dm,
            "sockets": sockets,
        }


    def journald_sockets():
        # Which journald sockets the decoy has, as it shows them: the socket
        # files' inodes and change times and the units' starts. Printed, not
        # judged: before systemd 258 PID 1 itself closes one that receives
        # anything once journald has stopped for a soft-reboot, and the
        # Fedora gate judges them against the cold boot's.
        return vm.succeed(
            "stat -c 'socket file %n %i %z' /run/systemd/journal/socket "
            "/run/systemd/journal/dev-log /run/systemd/journal/stdout || true; "
            "systemctl show -p Id -p ActiveState -p ActiveEnterTimestamp "
            "systemd-journald.socket systemd-journald-dev-log.socket "
            "systemd-journald-audit.socket || true"
        ).strip()


    def assert_quiet_tail(where, planted, ended_by_step=True):
        # After the way back: the decoy's journal holds no record of the
        # hidden session past the kmsg cursor, nor anything the hidden root
        # sent journald's sockets after its journald stopped; the decoy's
        # start opened none of journald's sockets anew, nor udevd's sockets; the plants ran, and what the lingering
        # unit's stop wrote to /run and udevd's record of the session's link
        # are gone. The kernel's
        # lines of a device-mapper volume's teardown are the residue the
        # catalog names (kmsg-import). A line logged now reaches it.
        verdict = journal_tail.judge(
            vm,
            planted["marker"],
            planted["mark"],
            planted["linger"],
            planted["uuid"],
            ended_by_step,
            planted["link"],
        )
        print(f"=== {where}: the kernel log from the step's start to the decoy's first line ===")
        print("\n".join(verdict.tail))
        assert verdict.judged, f"{where}: {verdict.findings}"
        findings = list(verdict.findings)
        if verdict.dm_teardown and not planted["dm"]:
            findings.extend(verdict.dm_teardown)
        assert not findings, f"{where}: the decoy's journal holds the hidden session's records: {findings}"
        if verdict.dm_teardown:
            print(f"{where}: the device-mapper teardown's lines (kmsg-import): {verdict.dm_teardown}")
        print(f"{where}: journald's sockets before: {planted['sockets']!r}, after: {journald_sockets()!r}")
        if verdict.closed:
            print(f"{where}: PID 1 had closed these sockets before the late writer: {verdict.closed}")
        post = f"NAILSPOST{planted['mark']}"
        vm.succeed(f"logger -t post {post}")
        vm.wait_until_succeeds(f"journalctl --no-pager -o cat | grep -qF {post}", timeout=30)
        # The empty folder the switch left goes at the decoy's start, and the
        # line that removed it with it.
        vm.wait_until_succeeds(
            "! test -e /run/nextroot && ! test -e /run/tmpfiles.d/overlay-runtime-boot.conf",
            timeout=60,
        )
        assert journal_tail.nextroot_left(vm) == "absent"


    def rehearse(args):
        # Captured under /run (tmpfs): nothing the test reads back may land
        # on the decoy disk the scan reads.
        command = f"{nails_cmd} --json rehearse {args}"
        vm.succeed(
            "bash -c "
            + shlex.quote(
                f"set +e; {command} > /run/rehearse.out 2> /run/rehearse.err;"
                " printf '%s' $? > /run/rehearse.rc"
            )
        )
        rc = int(vm.succeed("cat /run/rehearse.rc"))
        out = vm.succeed("cat /run/rehearse.out")
        err = vm.succeed("cat /run/rehearse.err")
        vm.succeed("rm -f /run/rehearse.out /run/rehearse.err /run/rehearse.rc")
        return rc, out, err


    # Each probe is bounded on its own, so a wedged PID 1 or journald still lets
    # the next one (and the test's own failure) run.
    pid1_probes = (
        ("PID 1 round trip", "time -p timeout 30 systemctl show -p Version"),
        ("system state", "timeout 30 systemctl is-system-running"),
        ("queued jobs", "timeout 30 systemctl list-jobs --no-pager"),
        ("failed units", "timeout 30 systemctl --failed --no-pager"),
        ("soft-reboots", "timeout 30 systemctl show -p SoftRebootsCount"),
        ("PID 1 sockets", "ls -l /run/systemd/private /run/systemd/notify"),
        ("root and /usr mounts", "grep -E ' / (/|/usr|/run) ' /proc/self/mountinfo"),
        (
            "PID 1 messages",
            "timeout 30 journalctl -b _PID=1 -n 150 --no-pager -o short-monotonic",
        ),
        (
            "warnings",
            "timeout 30 journalctl -b -p warning -n 200 --no-pager -o short-monotonic",
        ),
        ("kernel tail", "dmesg | tail -n 40"),
    )


    def probe_report(where):
        # Where the PID-file probe stands, for the log. Never fails.
        _, out = vm.execute(
            "{ systemctl show --property=ActiveState --property=MainPID pidfile-probe.service; "
            + "ls -la /run/pidfile-probe; cat /run/pidfile-probe/pid; "
            + "journalctl -b -u pidfile-probe.service --no-pager -o short-monotonic | tail -n 20; } 2>&1",
            check_return=False,
        )
        print(f"=== PID-file probe: {where} ===\n{out.rstrip()}")


    def pid1_health(label):
        # A self-explaining log: what PID 1, its job queue and the journal looked
        # like at this point, and which units it started or stopped. Never fails.
        report = [f"=== PID 1 health: {label} ==="]
        for title, command in pid1_probes:
            _, out = vm.execute(f"{{ {command}; }} 2>&1", check_return=False, timeout=120)
            report.append(f"--- {title}: {command}\n{out.rstrip()}")
        print("\n".join(report))


    vm.wait_for_unit("multi-user.target")
    vm.succeed(f"test -x {nails}")

    with subtest("platform detection selects the overlay-only FHS backend"):
        # `nails init` reports the detected host. A supported FHS host has no
        # NixOS config layer, so init prints the overlay-only skip note naming
        # the host id -- proof the overlay-only backend was chosen and not NixOS
        # or the unsupported refusal path.
        print(f"decoy os-release id: {os_id}")
        # init refuses a target that is not a volume of its own, and anything
        # it writes must stay off the decoy disk that the forensic check below
        # images, so it gets a throwaway tmpfs of its own below /run.
        vm.succeed(
            "mkdir -p /run/nails-init-probe && "
            "mount -t tmpfs -o size=16m,mode=0700 probe /run/nails-init-probe"
        )
        init_out = vm.succeed(f"{nails} init /run/nails-init-probe 2>&1")
        vm.succeed("umount /run/nails-init-probe && rmdir /run/nails-init-probe")
        assert "overlay-only" in init_out, (
            f"expected the overlay-only backend to be selected, got: {init_out}"
        )

    with subtest("PID 1 names the units of odd mount points as the way back does"):
        # The way back's wait asks PID 1 for each detached mount's unit by the
        # name it computes; on this image's systemd, a tmpfs at each folder of
        # unit_names.CASES (bytes that are not UTF-8, names PID 1 shortens with
        # a hash) gets that unit, active while mounted and inactive after.
        print(vm.succeed("systemctl --version | head -n 1").strip())
        unit_names.check(vm)

    with subtest("capture the decoy baseline image"):
        # The decoy as booted, before NAILS or any test preparation touched it.
        # A stock image legitimately contains some registry tokens (generic words
        # such as "reports"), so the leak check below diffs against this set,
        # exactly as the NixOS forensic tests do. Imaging ends this QEMU process;
        # the lifecycle restarts in a fresh one, which boots the pristine image
        # again: the same decoy. A soft-reboot never restarts QEMU. On a btrfs
        # root the zstd frames of the root's partition are read for them as
        # well: what the decoy as booted already holds compressed.
        registry_tokens = load_registry_tokens()
        baseline_root, _, baseline_options = distro_checks.root_mount(
            vm.succeed("findmnt -rn -o SOURCE,FSTYPE,OPTIONS /")
        )
        baseline = image_decoy("baseline")
        baseline_registry_hits = disk_forensics.run_strings_scan(baseline, registry_tokens)
        baseline_frame_hits: set[str] = set()
        if rootfs == "btrfs":
            part = btrfs_root_copy(baseline, "baseline", baseline_root)
            baseline_frame_hits = set(
                carve(
                    part,
                    "baseline",
                    registry_tokens,
                    btrfs_scan.compression(baseline_options) is not None,
                )
            )
            os.remove(part)
        os.remove(baseline)
        vm.start()
        prepare_boot()
        fresh_numbers = unit_numbers("fresh boot")
        assert "systemd-logind.service" in fresh_numbers, fresh_numbers
        assert any(unit in fresh_numbers for unit in RANGED_UNITS), fresh_numbers

    with subtest("the decoy's root, disk swap and boot automounts before any hidden root"):
        decoy_root_device, decoy_root_fstype, decoy_root_options = distro_checks.root_mount(
            vm.succeed("findmnt -rn -o SOURCE,FSTYPE,OPTIONS /")
        )
        print(f"the decoy root: {decoy_root_device} {decoy_root_fstype} {decoy_root_options}")
        assert decoy_root_fstype == rootfs, (
            f"the image table says the root is {rootfs}; it is {decoy_root_fstype}"
        )
        # What a btrfs root compresses with: the carve of the leak check reads
        # zstd frames, and no other algorithm's.
        decoy_compression = (
            btrfs_scan.compression(decoy_root_options) if rootfs == "btrfs" else None
        )
        assert decoy_compression in (None, "zstd"), (
            f"the decoy root compresses with {decoy_compression}, which the leak "
            + "check's carve of zstd frames does not read"
        )
        # The hidden root is backed by a file in RAM, which a disk swap could
        # take onto the decoy disk: the swap is off before it exists, and is
        # turned off again after each way back that turns it on (below).
        decoy_swaps = distro_checks.fstab_swaps(vm.succeed("cat /etc/fstab"))
        print(f"swap lines of the decoy's fstab: {decoy_swaps or 'none'}")
        quiesce_disk_swap("the decoy before the first hidden root")
        boot_automounts = generated_boot_automounts()

    with subtest("decoy-persistence preflight refuses a persistent journal"):
        # Prepare everything else first, so the only finding left is the decoy
        # posture: the check gates on a mounted hidden root and reads the config.
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        # The stock images keep a persistent journal (Storage=auto with an
        # on-disk /var/log/journal); create the directory in case an image ever
        # stops shipping it, so the refusal path is always exercised.
        vm.succeed("mkdir -p /var/log/journal")
        # check stages nothing, so its refusal is a non-zero exit with the
        # reason and leaves nothing to undo.
        refusal = vm.fail(f"{nails_cmd} check --overlay-only 2>&1")
        assert "journal" in refusal.lower() or "persist" in refusal.lower(), (
            f"expected a decoy-persistence refusal, got: {refusal}"
        )
        # Accepting the risk explicitly, or making the decoy amnesic, both make
        # the check pass; the suite exercises the real fix.
        audit_log_kept = vm.execute("pgrep -x auditd")[0] == 0
        vm.succeed("""${hiddenRoot.makeDecoyAmnesic}""")
        vm.succeed(f"{nails_cmd} check --overlay-only")

    with subtest("check refuses a decoy fstab entry below the hidden root"):
        # A noauto line below the hidden root: the hidden volume is bound at
        # its own path in the hidden session, where any unit or a plain mount
        # could mount that disk inside it. fstab-policy refuses the line, and
        # check with it (exit 4), naming the root in what to do. The decoy's
        # fstab is put back as it was.
        vm.succeed("cp /etc/fstab /run/fstab.orig")
        vm.succeed("echo 'LABEL=archive /mnt/data/archive ext4 noauto 0 0' >> /etc/fstab")
        rc, out = vm.execute(f"{nails_cmd} check --overlay-only --json")
        print(out)
        assert rc == 4, f"check exited {rc}, not 4"
        rows = json.loads(out)["data"]["checks"]
        row = next((r for r in rows if r["name"] == "fstab-policy"), None)
        assert row is not None and row["status"] == "fail", row
        assert "/mnt/data/archive: refused" in row["message"], row
        assert "out from below /mnt/data" in row["remediation"], row
        failed = [r["name"] for r in rows if r["status"] == "fail"]
        assert failed == ["fstab-policy"], failed
        # The row names the kernel's security modules in their order.
        lsms = [m for m in vm.succeed("cat /sys/kernel/security/lsm").strip().split(",") if m]
        row = next((r for r in rows if r["name"] == "lsm-status"), None)
        print(f"active LSMs: {lsms}; lsm-status row: {row}")
        assert row is not None and row["status"] == "pass", row
        if selinux_enforcing:
            assert row["message"].startswith("SELinux enforces"), row
        else:
            assert row["message"].startswith("SELinux does not run"), row
        assert row["message"].endswith(f"Active LSMs: {', '.join(lsms)}."), (lsms, row)
        vm.succeed("cp /run/fstab.orig /etc/fstab && rm /run/fstab.orig")
        vm.succeed(f"{nails_cmd} check --overlay-only")

    with subtest("the platform row warns about every unit the image is known to fail"):
        # One way only: while the list names a unit, the row warns and names
        # it. The row never has to pass, so a warning broader than the list,
        # or one given for another reason, is fine.
        report = json.loads(vm.succeed(f"{nails_cmd} check --overlay-only --json"))
        row = next((r for r in report["data"]["checks"] if r["name"] == "platform"), None)
        print(f"platform row on {image_name}: {row}")
        if known_failed is not None:
            problem = distro_checks.platform_row_problem(row, known_failed, image_name)
            assert problem is None, problem

    with subtest("blk-availability.service runs on the decoy as lvm2 ships it"):
        # The image's own unit where lvm2 is installed (Ubuntu). Debian's
        # generic cloud image has dmsetup without lvm2: it gets the unit as
        # Debian's lvm2 package ships it. The choice goes by the unit file.
        ships_unit = vm.execute("systemctl cat blk-availability.service")[0] == 0
        blk_availability = ships_unit or vm.execute("test -x /usr/sbin/blkdeactivate")[0] == 0
        if blk_availability:
            if not ships_unit:
                vm.succeed(
                    "printf %s "
                    + shlex.quote(blk_availability_unit)
                    + " > /etc/systemd/system/blk-availability.service"
                )
            print(vm.succeed("systemctl cat blk-availability.service"))
            vm.succeed("systemctl daemon-reload && systemctl enable --now blk-availability.service")
            state = unit_state("blk-availability.service")
            assert state == {"LoadState": "loaded", "ActiveState": "active"}, state
            stop = blk_availability_stop()
            assert runs_blkdeactivate(stop), stop
        else:
            print("this image has neither lvm2 nor dmsetup: no blk-availability.service")

    with subtest("a decoy service keeps a PID file in /run"):
        vm.succeed(
            "mkdir -p /usr/local/sbin && printf %s "
            + shlex.quote(pidfile_probe_script)
            + " > /usr/local/sbin/pidfile-probe && chmod 0755 /usr/local/sbin/pidfile-probe"
        )
        vm.succeed(
            "printf %s "
            + shlex.quote(pidfile_probe_unit)
            + " > /etc/systemd/system/pidfile-probe.service"
        )
        vm.succeed("systemctl daemon-reload && systemctl enable --now pidfile-probe.service")
        vm.wait_until_succeeds("test -s /run/pidfile-probe/pid", timeout=30)
        probe_report("the decoy")
        decoy_masked_units = load_states(hidden_masked_units)
        print(f"units the hidden root masks, on the decoy: {decoy_masked_units}")
        assert_nothing_requires(
            [unit for unit, state in decoy_masked_units.items() if state != "not-found"]
        )
        assert_gpt_auto_masked("the decoy", masked=False)

    with subtest("the decoy's failed units before the first switch"):
        # None where the image table lists what the image is known to fail.
        # Read before the Ctrl+C below, whose cancelled activation fails a
        # unit of its own.
        check_failed_units("on the decoy before the first switch")
        # The units the release's warning names that the image does not
        # install are still not in it, so the warning still covers what this
        # run cannot see.
        for unit in (known_failed or {}).get("notInImage", []):
            state = vm.succeed(f"systemctl show -P LoadState {shlex.quote(unit)}").strip()
            print(f"{unit} on the decoy: {state}")
            assert state == "not-found", distro_checks.now_in_image(unit, image_name)

    with subtest("Ctrl+C during the pre-flight checks cancels the activation"):
        # A CPU quota stretches the activation, so the interrupt reaches it
        # while it runs its checks; no child process of it dies with the
        # signal there, so only the activation's own checkpoints can stop it.
        # The unit starts it through the decoy's shell, which then becomes it:
        # on an enforcing Fedora PID 1 did not start the binary shared in over
        # 9p itself (exit status 203).
        log = "/run/cancelled-activation.log"
        vm.succeed(
            "systemd-run --unit=cancelled-activation --remain-after-exit "
            + "--property=CPUQuota=5% "
            + f"--property=StandardOutput=file:{log} --property=StandardError=file:{log} "
            + "sh -c "
            + shlex.quote(f"exec {nails_cmd} activate -y")
        )
        # The residue baseline, the last step before the checks, is written,
        # or the activation ended before it. Either way what it printed by
        # then is shown when the baseline is not there.
        written = "ls /mnt/data/reports/activation-residue-*.json"
        printed = f"cat {log}; systemctl show -p ExecMainStatus cancelled-activation.service"
        try:
            vm.wait_until_succeeds(
                f"{written} || test \"$(systemctl show "
                + "-P ExecMainExitTimestampMonotonic cancelled-activation.service)\" != 0",
                timeout=600,
            )
        except Exception:
            print(vm.execute(printed)[1])
            raise
        if vm.execute(written)[0] != 0:
            raise AssertionError(
                "the activation ended before its residue baseline:\n" + vm.execute(printed)[1]
            )
        vm.succeed("systemctl kill --signal=SIGINT cancelled-activation.service")
        vm.wait_until_succeeds(
            "test \"$(systemctl show -P ExecMainExitTimestampMonotonic "
            + "cancelled-activation.service)\" != 0",
            timeout=600,
        )
        cancel_log = vm.succeed(f"cat {log}")
        print(cancel_log)
        status = vm.succeed("systemctl show -P ExecMainStatus cancelled-activation.service").strip()
        assert status == "130", f"the cancelled activation exited {status}"
        # It builds no hidden NixOS system, so its notice says only that it
        # wrote nothing to the decoy disk.
        assert (
            "Activation cancelled. It wrote nothing to this computer's disk." in cancel_log
        ), cancel_log
        assert "Anything already built" not in cancel_log, cancel_log
        assert "nothing was changed" not in cancel_log, cancel_log
        vm.fail("mountpoint -q /run/nextroot")
        vm.fail("test -e /run/overlay-runtime")
        vm.fail("test -e /run/systemd/system/systemd-soft-reboot.service.d")
        session.assert_decoy_root(vm)
        place = json.loads(vm.succeed(f"{nails_cmd} status --json"))["data"]["place"]
        assert place == "decoy", f"after the cancel: {place}"
        vm.succeed("systemctl reset-failed cancelled-activation.service || true")
        vm.succeed("rm -f /mnt/data/reports/activation-residue-*.json")

    with subtest("a program that blocks shutdown makes activation refuse"):
        # A shutdown block inhibitor means a program is in the middle of
        # something it must not lose (a package or firmware update): the
        # activation refuses, names it, and leaves nothing behind.
        hold_shutdown("block-probe", "block", "sleep infinity")
        rc, out = vm.execute(f"{nails_cmd} activate -y 2>&1")
        print(out)
        assert rc != 0 and "block-probe blocks shutdown" in out, (rc, out)
        vm.fail("mountpoint -q /run/nextroot")
        vm.fail("test -e /run/overlay-runtime")
        vm.fail("test -e /run/systemd/system/systemd-soft-reboot.service.d")
        session.assert_decoy_root(vm)
        place = json.loads(vm.succeed(f"{nails_cmd} status --json"))["data"]["place"]
        assert place == "decoy", f"after the refusal: {place}"
        vm.succeed("systemctl stop block-probe.service")
        vm.succeed("rm -f /mnt/data/reports/activation-residue-*.json")

    with subtest("activation soft-reboots into the whole-root overlay"):
        decoy_uu_stops = uu_stop_lines()
        # A program holds the shutdown back for a while, as an updater does.
        # The activation waits for it through logind and stays the entry's
        # owner meanwhile: status shows it activating, and recover leaves it.
        seen = "/run/delay-probe.seen"
        hold_shutdown_back("delay-probe", seen, 8)
        # The activation kills every interactive shell, the driver's own among
        # them, so a unit looks while the switch waits and keeps what it saw
        # in /run, which the switch carries.
        look = (
            f"until [ -s {seen} ]; do sleep 0.1; done; "
            + f"{nails_cmd} status --json > /run/waiting-status.json 2>&1; "
            + f"{nails_cmd} recover > /run/waiting-recover.out 2>&1; "
            + "echo $? > /run/waiting-recover.rc; "
            + "if mountpoint -q /run/nextroot && test -e /run/overlay-runtime; "
            + "then echo kept; else echo gone; fi > /run/waiting-entry"
        )
        vm.succeed(f"systemd-run --unit=switch-look --collect sh -c {shlex.quote(look)}")
        entered_first = monotonic_us()
        follow(f"{nails_cmd} activate -y > /mnt/data/activate.log 2>&1", "activate")
        print(vm.succeed("cat /run/waiting-status.json /run/waiting-recover.out"))
        waiting = json.loads(vm.succeed("cat /run/waiting-status.json"))["data"]["place"]
        assert waiting == "activating", f"while logind held the switch back: {waiting}"
        recover_rc = vm.succeed("cat /run/waiting-recover.rc").strip()
        assert recover_rc == "6", f"recover while the switch waited: {recover_rc}"
        assert vm.succeed("cat /run/waiting-entry").strip() == "kept", (
            "recover took the waiting entry down"
        )
        print(vm.succeed("cat /mnt/data/activate.log || true"))
        pid1_health("after the first activation")
        session.assert_hidden_root(vm)
        check_failed_units("in the first hidden session", "hiddenSession")
        assert_uu_ended_on_logind("the first entry")
        if blk_availability:
            assert_guarded_blk_availability("the first session")
        assert_quiet_kernel_log("the first session")
        assert_local_fs_reached("the first session")
        # The units the hidden root does not need are masked there where the
        # decoy has them, at runtime, and so is the GPT auto-generator.
        masked_here = []
        for unit, state in load_states(hidden_masked_units).items():
            if decoy_masked_units[unit] != "not-found":
                assert state == "masked", f"{unit} in the hidden root: {state}"
            # A unit the decoy runs is masked by NAILS, at runtime; one the
            # decoy masks itself stays masked as the decoy has it.
            if decoy_masked_units[unit] == "loaded":
                masked_here.append(unit)
        assert_runtime_masks("the first session", masked_here)
        assert_gpt_auto_masked("the first session", masked=True)
        assert_generated_boot_mounts_read_only("the first session")
        assert_swaps_kept_off("the first session", entered_first, masked=False)
        assert_clean_baseline("the first activation")
        assert_timeout_guard("the first session", loaded=True)
        vm.wait_until_succeeds("test -s /run/pidfile-probe/pid", timeout=30)
        probe_report("the first hidden session")
        # The hidden volume is still at its path, with the binary's log and
        # the upper on it.
        vm.succeed("mountpoint -q /mnt/data")
        status = json.loads(vm.succeed(f"{nails_cmd} status --json"))["data"]
        assert status["place"] == "hidden", f"expected the hidden session, got {status}"
        # Every hidden write, /usr included, lands on the hidden root. Where it
        # lands depends on the decoy's own shape: a tree that is a filesystem of
        # its own (a btrfs subvolume on Fedora or Arch) is overlaid separately,
        # so its upper is named after the mount unit rather than sitting under
        # the root upper. The mount-aware helper resolves that from the live
        # mount table, so on a single-root image (Debian, Ubuntu) it yields the
        # root upper exactly as before.
        hidden_mounts = distro_checks.parse_mount_targets(
            vm.succeed("findmnt -rn -o TARGET")
        )
        for tree in canary_trees:
            name = distro_checks.canary_name(tree)
            vm.succeed(f"echo NAILS_CANARY_{tree} > /{tree}/{name}")
            upper = distro_checks.canary_upper("/mnt/data", tree, hidden_mounts)
            vm.succeed(f"test -s {shlex.quote(upper)}")
        vm.succeed("sync")

    with subtest("the boot filesystems are read-only in the hidden root"):
        # Every mounted boot filesystem -- /boot, the ESP at /boot/efi and a
        # unified /efi -- must be read-only to the hidden session, so a hidden
        # write can never reach the decoy's boot partition. Which of them a
        # distribution mounts differs; the helper picks out the mounted ones.
        boot_mounts = distro_checks.boot_mounts(
            distro_checks.parse_mount_targets(vm.succeed("findmnt -rn -o TARGET"))
        )
        # Every image of the table has one, from its fstab or mounted on
        # demand (bound here all the same): without one, nothing here would
        # test that the hidden session cannot write to a boot filesystem.
        assert boot_mounts, "the hidden root mounts no boot filesystem"
        for target in boot_mounts:
            probe = f"{target}/nails-should-fail"
            err = vm.fail(f"touch {shlex.quote(probe)} 2>&1")
            assert "read-only" in err.lower(), (
                f"{target} took a hidden write: {err}"
            )
        print(f"boot filesystems read-only in the hidden root: {boot_mounts}")

    with subtest("the hidden overlays pin the forensic feature options"):
        # NAILS pins index=off,metacopy=off,redirect_dir=nofollow on every
        # overlay it mounts, so an overlay can never diverge from a plain
        # copy-up. The kernel echoes a feature option only when it differs from
        # its own compiled default, and no kernel of the image table defaults
        # redirect_dir to nofollow (Debian's and Ubuntu's default to follow,
        # Arch's to on): every overlay NAILS mounted, told apart by its upper
        # on the hidden volume, must show redirect_dir=nofollow, and none may
        # show a dangerous state (distro_checks.overlay_option_violations).
        # The kernel-tier twin is live_overlay_pins_the_feature_options_off.
        overlays = distro_checks.nails_overlays(
            distro_checks.parse_findmnt_pairs(
                vm.succeed("findmnt -rn -t overlay -o TARGET,OPTIONS")
            ),
            "/mnt/data",
        )
        # The root overlay was found and its options read back (not an empty
        # field), so the check below tests real option strings.
        assert "/" in dict(overlays), f"the root overlay is not NAILS's: {overlays}"
        violations = distro_checks.overlay_targets_with_violations(overlays)
        assert not violations, (
            f"overlays without the feature-option pins: {violations}"
        )
        print(f"overlay feature options pinned on: {[t for t, _ in overlays]}")

    with subtest("emergency soft-reboots back to the plain decoy"):
        # The session's failed units once more, just before the way back: a
        # unit that failed while the session ran is reset by the way back, so
        # no listing on the decoy would see it.
        check_failed_units("in the first hidden session before the emergency", "hiddenSession")
        planted = plant_tail("1")
        follow(f"{ram_nails_cmd} emergency --json > /dev/null", "emergency")
        # The way back starts the decoy's own units, so it turns the swap of
        # each kept fstab line on again, while the first session's file is
        # still in RAM: off with it at once.
        back_on = quiesce_disk_swap("the decoy after the emergency")
        kept = [spec for spec, options in decoy_swaps if "noauto" not in options]
        assert sorted(back_on) == sorted(kept), (
            f"the way back turned on {back_on}; the fstab keeps {kept}"
        )
        pid1_health("after emergency")
        session.assert_decoy_root(vm)
        # The emergency kills every unit of the session itself, the
        # lingering one among them, before the way back's last step.
        assert_quiet_tail("the emergency's way back", planted, ended_by_step=False)
        check_failed_units("on the decoy after the emergency", "afterReturn")
        vm.fail("mountpoint -q /mnt/data")
        for tree in canary_trees:
            vm.fail(f"test -e /{tree}/nails-canary-{tree}")
        vm.succeed("touch /usr/rw-probe && rm -f /usr/rw-probe")
        # The emergency killed the hidden copy of the PID-file service, which
        # left its file; the way back removed it, so the decoy's copy starts.
        probe_report("after the emergency")
        vm.wait_for_unit("pidfile-probe.service")
        assert load_states(hidden_masked_units) == decoy_masked_units, (
            "the decoy's own units again"
        )
        assert_gpt_auto_masked("after the emergency", masked=False)
        assert_generated_boot_mounts_back("after the emergency")
        assert_timeout_guard("after the emergency", loaded=False)
        assert_quiet_kernel_log("after the emergency")
        assert uu_stop_lines() == decoy_uu_stops, (
            f"the first entry wrote a stop line to {uu_log} on the decoy disk"
        )
        # The first session's loop device outlives its mapping, as the hidden
        # root's setup attaches it without autoclear: detach it, so no file of
        # a finished session stays in RAM, and the second activation's residue
        # baseline sees only the volume it activates.
        vm.wait_until_succeeds("test ! -e /dev/mapper/data", timeout=60)
        first_loop = vm.succeed("cat /run/blk.dev").strip()
        vm.succeed(f"losetup -d {shlex.quote(first_loop)}")
        vm.wait_until_fails(f"losetup {shlex.quote(first_loop)}", timeout=60)

    with subtest("a second session ends with deactivate"):
        # The second session runs with every swap line of the decoy's fstab
        # made noauto, which no boot turns on: NAILS masks its unit in the
        # hidden root, and the way back leaves the swap off.
        if decoy_swaps:
            noauto = distro_checks.with_swaps_noauto(vm.succeed("cat /etc/fstab"))
            vm.succeed(f"printf %s {shlex.quote(noauto)} > /etc/fstab && systemctl daemon-reload")
            print(f"the decoy's fstab for the second session:\n{noauto}")
        assert_no_disk_swap("the decoy before the second hidden root")
        vm.succeed("""${hiddenRoot.setupHiddenRootMarked}""")
        boot_mounts: list[str] = []
        if blk_availability:
            # The first session carried /boot and the ESP below the hidden
            # volume, and those binds kept blkdeactivate from unmounting it.
            # With neither mounted, as on a BIOS server without a separate
            # /boot (where the stop did unmount it), the session carries
            # nothing there. The decoy mounts both again from its fstab on the
            # way back.
            # The fstab's boot filesystems: one systemd mounts on demand is
            # not carried below the hidden volume.
            on_demand = {point for point, _, _ in boot_automounts.values()}
            boot_mounts = distro_checks.unique(
                target
                for target in vm.succeed("findmnt -rn -o TARGET").split()
                if target in ("/boot", "/boot/efi", "/efi") and target not in on_demand
            )
            for target in reversed(boot_mounts):
                vm.succeed(f"umount {target}")
        # A boot filesystem systemd mounts on demand is idle at the second
        # entry, as it is once its automount's idle time has passed since the
        # last access: its mount stopped, the automount behind it still set
        # up, and only that at the mount point. The first entry found it
        # mounted.
        for unit, (point, _, _) in boot_automounts.items():
            mount_unit = unit.removesuffix(".automount") + ".mount"
            vm.succeed(f"systemctl stop {shlex.quote(mount_unit)}")
            vm.wait_until_succeeds(
                f"test \"$(findmnt -rn -o FSTYPE -M {shlex.quote(point)})\" = autofs",
                timeout=60,
            )
            state = unit_props(unit, "ActiveState")["ActiveState"]
            assert state == "active", f"{unit} is {state} before the second entry"
            print(f"{point} is idle before the second entry: only {unit} is there")
        entered_after = monotonic_us()
        follow(f"{nails_cmd} activate -y > /mnt/data/activate-2.log 2>&1", "activate-2")
        session.assert_hidden_root(vm)
        check_failed_units("in the second hidden session", "hiddenSession")
        assert_uu_ended_on_logind("the second entry")
        vm.succeed("mountpoint -q /mnt/data && test -s /mnt/data/activate-2.log")
        assert_clean_baseline("the second activation")
        assert_swaps_kept_off("the second session", entered_after, masked=True)
        assert_generated_boot_mounts_read_only("the second session")
        assert_runtime_masks(
            "the second session",
            masked_here + [distro_checks.swap_unit(spec) for spec, _ in decoy_swaps],
        )
        if blk_availability:
            # The unit runs in the hidden session too; its stop stays cleared
            # until the way back has switched.
            assert_guarded_blk_availability("the second session")
        probe_report("the second hidden session")
        assert_gpt_auto_masked("the second session", masked=True)
        assert_timeout_guard("the second session", loaded=True)
        assert_local_fs_reached("the second session")
        assert_skipped_off_the_disk("the second session", boot_mounts, entered_after)
        # Canaries of their own in the session that ends with deactivate, as
        # the first session has for the emergency: the leak check reads both.
        second_mounts = distro_checks.parse_mount_targets(
            vm.succeed("findmnt -rn -o TARGET")
        )
        for tree in canary_trees:
            name = distro_checks.canary_name(tree)
            vm.succeed(f"echo NAILS_CANARY2_{tree} > /{tree}/{name}")
            upper = distro_checks.canary_upper("/mnt/data", tree, second_mounts)
            vm.succeed(f"test -s {shlex.quote(upper)}")
        vm.succeed("sync")
        # The rehearsal's first step, and the refusal of a scan in the
        # planting session.
        rc, out, err = rehearse("plant --user root")
        assert rc == 0, (rc, out, err)
        planted = json.loads(out)["data"]
        assert planted["next_step"].startswith("Step 2 of 3"), planted
        assert any(
            c["kind"] == "overlay-file" and "skipped" not in c for c in planted["channels"]
        ), planted["channels"]
        rc, out, err = rehearse("scan")
        assert rc == 6, (rc, out, err)
        assert json.loads(out)["error"]["code"] == "same_boot", out
        # Push the kernel's process numbers far past a fresh boot's, so the
        # numbers after the way back mean something.
        vm.succeed("for i in $(seq 8000); do /bin/sh -c :; done")
        reached = int(vm.succeed("sh -c 'echo $$'").strip())
        assert reached > 4 * max(fresh_numbers.values()), (reached, fresh_numbers)
        # The session's failed units once more, just before the way back,
        # which resets those that failed in the session.
        check_failed_units("in the second hidden session before deactivate", "hiddenSession")
        # The way back goes through logind as well: a program in the session
        # holds it back and leaves its proof on the hidden volume.
        hold_shutdown_back("delay-probe-hidden", "/mnt/data/delay-probe.seen", 3)
        planted = plant_tail("2")
        follow(f"{nails_cmd} deactivate -y", "deactivate")
        session.assert_decoy_root(vm)
        assert_quiet_tail("deactivate's way back", planted)
        # The noauto lines kept the swap off through the way back.
        assert_no_disk_swap("the decoy after deactivate")
        check_failed_units("on the decoy after deactivate", "afterReturn")
        assert uu_stop_lines() == decoy_uu_stops, (
            f"the second entry wrote a stop line to {uu_log} on the decoy disk"
        )
        vm.fail("mountpoint -q /mnt/data")
        for tree in canary_trees:
            vm.fail(f"test -e /{tree}/nails-canary-{tree}")
        vm.fail("test -e /run/overlay-runtime")
        # A LUKS-backed hidden root's mapping closed itself (a loop-backed one
        # has none).
        vm.wait_until_succeeds("test ! -e /dev/mapper/data", timeout=60)
        if blk_availability:
            # The decoy's own shutdown deactivates its block devices again.
            vm.fail("test -e /run/systemd/system/blk-availability.service.d")
            state = unit_state("blk-availability.service")
            assert state == {"LoadState": "loaded", "ActiveState": "active"}, state
            stop = blk_availability_stop()
            assert runs_blkdeactivate(stop), stop
            for target in boot_mounts:
                vm.succeed(f"mountpoint -q {target}")
                unit = distro_checks.escape_path(target) + ".mount"
                vm.fail(f"test -e /run/systemd/system/{shlex.quote(unit)}.d")
        probe_report("after deactivate")
        assert_gpt_auto_masked("after deactivate", masked=False)
        assert_generated_boot_mounts_back("after deactivate")
        assert_timeout_guard("after deactivate", loaded=False)
        vm.wait_for_unit("pidfile-probe.service")
        assert_quiet_kernel_log("after deactivate")

    with subtest("the decoy's gettys after the way back are numbered like a fresh boot's"):
        back_numbers = unit_numbers("after deactivate")
        for unit, fresh in fresh_numbers.items():
            back = back_numbers.get(unit)
            assert back is not None, f"{unit} ran at the fresh boot and not after the way back"
            assert back < reached, f"{unit} is {back} after the way back; the session reached {reached}"
            if unit in RANGED_UNITS:
                assert pid_range(back) == pid_range(fresh), (
                    f"{unit} is {back} after the way back, in {pid_range(back)}; the fresh boot "
                    f"gave it {fresh}, in {pid_range(fresh)}"
                )

    with subtest("the rehearsal's scan runs on the decoy in the planting boot"):
        # As the operator would: unlock and mount the hidden volume again,
        # with the disk swap still off.
        assert_no_disk_swap("the decoy before the rehearsal's scan")
        vm.succeed("""${hiddenRoot.reopenHiddenRoot}""")
        # The program in the session saw logind's shutdown signal at the way
        # back, and its copy of unattended-upgrades' helper wrote no stop line
        # into the upper.
        vm.succeed("test -s /mnt/data/delay-probe.seen")
        _, out = vm.execute(
            f"grep -c -F {shlex.quote(uu_stop_line)} /mnt/data/root/upper{uu_log} "
            + "2>/dev/null || true"
        )
        assert int(out.strip() or "0") == decoy_uu_stops, (
            f"the way back stopped the session's unattended-upgrades helper without "
            f"logind's signal: {out.strip()} stop lines in its log in the upper"
        )
        token = json.loads(vm.succeed("cat /mnt/data/rehearse/state.json"))["token"]
        print(vm.succeed("cat /proc/sys/kernel/random/boot_id; systemctl --version | head -1"))
        rc, out, err = rehearse("status")
        assert rc == 0, (rc, out, err)
        next_step = json.loads(out)["data"]["next_step"]
        assert next_step.startswith("Step 3 of 3"), next_step
        rc, out, err = rehearse("scan")
        assert token not in out + err, "scan printed the token"
        print(f"the rehearsal's scan exited {rc}: {out}")
        # It finds nothing, and names the blind spot this image has: on a
        # btrfs root a raw scan cannot prove the canary absent, so it exits 9
        # with the reason on the root's device; elsewhere it exits 0.
        result = json.loads(out)["data"]["scan"]
        problems = distro_checks.rehearse_scan_problems(
            rc, result, decoy_root_device, rootfs, decoy_root_options
        )
        assert not problems, "\n".join(problems)
        # The files the plant wrote in the session, for the leak check: the
        # ones named after the token, and the recent-files list, which holds
        # it in its contents only. The scan shows each with the token hidden.
        rehearsal_files = {
            channel["kind"]: channel["location"].replace("<canary>", token)
            for channel in json.loads(out)["data"]["channels"]
            if channel["kind"] in ("overlay-file", "home-file", "recent-files")
            and "skipped" not in channel
        }
        assert set(rehearsal_files) == {"overlay-file", "home-file", "recent-files"}, (
            f"the rehearsal planted no file of some kind: {sorted(rehearsal_files)}"
        )
        print(f"clean rehearsal scan of {[d['device'] for d in result['devices']]}")
        # No `rehearse reset`: the root's image file sits on a tmpfs the
        # soft-reboot detached, so the attach gate cannot tell where it lives
        # and refuses writes there. The scan writes nothing to need it, and the
        # rehearsal state goes with the RAM-backed volume.
        vm.succeed("""${hiddenRoot.closeHiddenRoot}""")

    with subtest("decoy disk-image leak check: no hidden canaries, positive control caught"):
        # The canaries of the session that ended with the emergency and of the
        # one that ended with deactivate, and the token the rehearsal planted
        # in the second. A raw scan finds a file's name wherever the
        # filesystem's metadata keeps it, of a file live or deleted, while its
        # block is not reused. The canary files' names are only ever in a
        # hidden root, and the rehearsal's files carry the token in theirs.
        canary_tokens = [f"NAILS_CANARY_{tree}" for tree in canary_trees] + [
            f"NAILS_CANARY2_{tree}" for tree in canary_trees
        ] + [token]
        canary_names = [distro_checks.canary_name(tree) for tree in canary_trees]
        # Where each canary file, and each file of the rehearsal named after
        # its token, would lie on the decoy root's filesystem, for the read of
        # the older roots of a btrfs root's tree: none may be there. The
        # rehearsal's recent-files list is read there for the token alone,
        # since the decoy may keep a list of its own.
        canary_paths = [
            fs_path_on_root(f"/{tree}/{distro_checks.canary_name(tree)}")
            for tree in canary_trees
        ] + [
            fs_path_on_root(rehearsal_files[kind])
            for kind in ("overlay-file", "home-file")
        ]
        read_paths = canary_paths + [fs_path_on_root(rehearsal_files["recent-files"])]

        # The files of the decoy root, read through its kernel, hold no canary.
        live = live_tokens(canary_tokens)
        assert not live, f"the decoy's files hold hidden canaries: {sorted(live)}"

        # Null control: image the decoy root after the whole lifecycle and prove
        # no canary leaked onto it, nor a canary file's name, and no registry
        # token appeared that the baseline did not already carry.
        assert_no_disk_swap("the decoy before its last image")
        clean = image_decoy("clean")
        # One pass over the multi-GB image for every token set.
        clean_hits = disk_forensics.run_strings_scan(
            clean, canary_tokens + canary_names + registry_tokens
        )
        leaked = clean_hits & set(canary_tokens + canary_names)
        assert not leaked, f"decoy disk leaked hidden canaries: {sorted(leaked)}"
        new_registry = (clean_hits & set(registry_tokens)) - baseline_registry_hits
        assert not new_registry, (
            f"the lifecycle introduced registry tokens onto the decoy image: "
            f"{sorted(new_registry)}"
        )
        if rootfs == "btrfs":
            # The raw scan cannot see what a compressed extent holds, and the
            # read of the live tree no file deleted since. The zstd frames on
            # the root's partition hold no canary and no registry token the
            # baseline did not carry: with the raw scan, this reads what each
            # extent of the partition holds, plain or compressed with zstd,
            # whatever tree still points at it. No
            # older root of the tree btrfs-find-root lists keeps a file at a
            # canary's path, nor a canary there, and each of them restores
            # every file and folder of that scope it was asked for.
            part = btrfs_root_copy(clean, "clean")
            os.remove(clean)
            carved = carve(
                part, "clean", canary_tokens + registry_tokens, decoy_compression is not None
            )
            leaked = {t: carved[t] for t in sorted(set(carved) & set(canary_tokens))}
            assert not leaked, f"the zstd frames on the decoy root hold hidden canaries: {leaked}"
            new_registry = {
                t: carved[t]
                for t in sorted(set(carved) & set(registry_tokens))
                if t not in baseline_frame_hits and t not in baseline_registry_hits
            }
            assert not new_registry, (
                "the lifecycle introduced registry tokens into zstd frames on the decoy "
                + f"root: {new_registry}"
            )
            on_root = [path for path in canary_paths if path is not None]
            read_on_root = [path for path in read_paths if path is not None]
            older, kept, unread = history(
                part, "clean", canary_tokens, btrfs_scan.path_filter(read_on_root), on_root
            )
            assert not unread, (
                "btrfs restore did not read every file and folder of an older root it "
                + f"was asked for: {unread}"
            )
            assert not kept, f"an older root keeps files at canary paths: {sorted(kept)}"
            assert not older, f"an older root keeps hidden canaries: {sorted(older)}"
            os.remove(part)
        else:
            os.remove(clean)

        # Positive control: a token written straight onto the decoy root (no
        # overlay) must be found, so a scanner that silently finds nothing fails.
        # The token is in the file's contents only, never in its name. This
        # boot starts from the pristine image, so /var/tmp is a plain
        # decoy-disk directory.
        vm.start()
        vm.wait_for_unit("multi-user.target")
        poison = "NAILS_POSCTL_distro"
        controls = "/var/tmp/scan-controls"
        vm.succeed(f"mkdir -p {controls}/plain {controls}/compressed")
        if rootfs == "btrfs":
            # Files the plain directory gets are stored uncompressed, files
            # the compressed one gets compressed: the btrfs compression
            # property, or the file attribute, where the image has the tool
            # to set one. The contents do the same on a root mounted to
            # compress without them: random bytes do not compress, so btrfs
            # stores a file that is mostly random plain, and a run of one
            # short unit compresses well. The raw and logical reads below
            # show which happened.
            vm.execute(
                f"btrfs property set {controls}/plain compression none "
                + f"|| chattr +m {controls}/plain"
            )
            vm.execute(
                f"btrfs property set {controls}/compressed compression zstd "
                + f"|| chattr +c {controls}/compressed"
            )


        def write_plain(path, token):
            # The token on a line of its own, then 64 KiB of random bytes.
            vm.succeed(
                f"{{ printf '%s\\n' {token}; head -c 65536 /dev/urandom; }} > {path}"
            )


        write_plain(f"{controls}/plain/positive", poison)
        if rootfs == "btrfs":
            # The three controls of the logical scan. Each poison is a unit of
            # 15 bytes repeated, and its token is four units in a row: btrfs's
            # zstd stores a run of the unit as one copy and a back-reference,
            # so the token is on the disk in plain bytes only where the file
            # is stored plain.
            def poison_unit(name):
                return f"NAILS-POISON-{name}-"

            def poison_token(name):
                return poison_unit(name) * 4

            def write_poison(name, path):
                # 17476 units, 262140 bytes: two compressed extents of
                # 128 KiB.
                vm.succeed(
                    f"printf '{poison_unit(name)}%.0s' $(seq 17476) > {path}"
                )

            # (a) plain: on the disk as written.
            write_plain(f"{controls}/plain/a", poison_token("A"))
            # (b) compressed, kept.
            write_poison("B", f"{controls}/compressed/b")
            # (c) compressed, kept through a few commits, then deleted.
            write_poison("C", f"{controls}/compressed/c")
            for tick in range(3):
                vm.succeed(f"echo {tick} > {controls}/tick && sync")
            vm.succeed(f"rm {controls}/compressed/c && sync")
            print(vm.succeed(f"ls -la {controls}/plain {controls}/compressed"))
        vm.succeed("sync")
        controls_path = fs_path_on_root(f"{controls}/plain") if rootfs == "btrfs" else None
        # The read through the decoy's kernel finds what the live tree's files
        # hold, decompressed, and nothing of a file deleted.
        wanted = [poison]
        if rootfs == "btrfs":
            wanted += [poison_token("A"), poison_token("B"), poison_token("C")]
        live = live_tokens(wanted)
        print(f"the read through the kernel finds {sorted(live) or 'nothing'}")
        assert poison in live, "the read through the kernel misses the positive control"
        if rootfs == "btrfs":
            assert {poison_token("A"), poison_token("B")} <= live, (
                f"the read through the kernel misses controls: it found {sorted(live)}"
            )
            assert poison_token("C") not in live, "control (c): the deleted file is live"
        # Imaged with the guest paused right after the deletion of control
        # (c), as the admission gate's btrfs controls are.
        positive = image_paused("positive")
        found = disk_forensics.run_strings_scan(positive, [poison])
        assert found == {poison}, (
            f"positive control failed: the scanner did not see the planted token ({found})"
        )
        if rootfs == "btrfs":
            a, b, c = poison_token("A"), poison_token("B"), poison_token("C")
            raw = disk_forensics.run_strings_scan(positive, [a, b, c])
            print(f"the raw scan finds {sorted(raw) or 'nothing'} of the btrfs controls")
            assert a in raw, "control (a): the raw scan does not see a file btrfs keeps plain"
            assert b not in raw, (
                "control (b): the raw scan sees the compressed file, so btrfs stored "
                + "it plain and the control proves nothing"
            )
            assert c not in raw, (
                "control (c): the raw scan sees the deleted compressed file, so btrfs "
                + "stored it plain and the control proves nothing"
            )
            part = btrfs_root_copy(positive, "positive")
            os.remove(positive)
            # The carve of zstd frames finds both compressed files, the one
            # deleted as well.
            carved = carve(part, "positive", [a, b, c], decoy_compression is not None)
            assert b in carved, "control (b): the carve of zstd frames misses the compressed file"
            assert c in carved, (
                "control (c): the carve of zstd frames misses the deleted compressed file"
            )
            assert controls_path is not None, "the controls are not on the decoy root"
            # The older roots are read as the clean image's are: at the
            # deleted file's own path, nothing below or beside it.
            deleted = os.path.join(os.path.dirname(controls_path), "compressed", "c")
            older, kept, _ = history(
                part, "positive", [c], btrfs_scan.path_filter([deleted]), [deleted]
            )
            assert c in older and deleted in kept, (
                "control (c): no older root of the tree keeps the deleted file"
            )
            os.remove(part)
            shutil.rmtree(btrfs_work)

    with subtest("every failure the image is known to show still happens"):
        assert not gone_failures, "\n\n".join(gone_failures)

    blockwrites.finish([vm])
  '';
}
