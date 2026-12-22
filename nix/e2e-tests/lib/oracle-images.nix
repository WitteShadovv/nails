# The forensic-oracle real-image slice: retain before/control/after.raw.
#
# Shared by two specs, one per hidden backend:
#   forensic/13-oracle-images.nix            (backend "luks", test oracle-images)
#   forensic/14-oracle-images-veracrypt.nix  (backend "veracrypt", test
#                                             oracle-images-veracrypt)
# The VeraCrypt spec images the configuration docs/threat-model.md's
# "Evaluation scope" names, on a decoy NAILS supports: a disk-backed NixOS
# root (ext4), no swap, volatile journald, and a VeraCrypt hidden volume with
# ext4 inside, opened with `cryptsetup open --type tcrypt --veracrypt
# --tcrypt-hidden`. The one manual evaluation of that configuration ran on a
# tmpfs-root decoy, which the whole-root session refuses; this spec repeats it
# on a disk-backed root, every night, through the dead-disk oracle.
#
# Each spec does not assert on the images itself; its job is to PRODUCE the
# three real decoy disk images the forensic oracle scans. It drives the
# canonical activate/populate/deactivate workflow on one decoy-root lineage
# (the same shape as forensic/06) and, at each of the three forensic stages,
# retains a sparse copy of the powered-off decoy root into the test's
# out_dir/forensics as before.raw / control.raw / after.raw (the mapping
# disk_forensics.oracle_image_name encodes: baseline->before, control->control,
# post->after). ci/oracle/run-scan.sh ORACLE_IMAGES_DIR mode then scans those
# raws and renders the nails-oracle verdict; this spec never runs the scan (it
# needs root + docker and is run in a coordinated job later).
#
# Coverage canary (planted BEFORE the baseline snapshot, so it is present
# identically on before/control/after and the oracle's after - before - control
# set difference subtracts it away): a file at /var/lib/nails-oracle/canary
# carrying the reserved address canary@oracle.example. bulk_extractor carves the
# address from the raw image bytes, so the oracle emits it at (bulk_extractor,
# email, canary@oracle.example) -- the key ci/oracle/controls-real.json pins.
# Finding it in `after` proves the scan actually read the image.
#
# The positive-control SENTINEL addresses are NOT planted here. run-scan.sh
# writes them into zero-filled free blocks of a throwaway working copy of
# after.raw only -- before.raw, control.raw and the retained after.raw are
# never modified.
#
# Session data a free-space carve recognises: inside the hidden session the
# workflow writes a reserved address and URL (session.oracle.example) into a
# file, syncs it to disk and deletes it, then checks the bytes are still on the
# hidden volume's block device, so the check is not vacuous: those bytes reach
# a disk and outlive the file. They must never reach the decoy disk. If a
# regression put the session's writes there, bulk_extractor would carve the
# address and URL from after.raw's free space, and the oracle would fail the
# run on them as unexplained residue.

{
  self,
  pkgs,
  # "luks" (oracle-images) or "veracrypt" (oracle-images-veracrypt).
  backend,
  ...
}:
let
  hiddenVolume = import ./hidden-volume.nix;
  testHelpers = import ./test-helpers.nix;
  diskForensics = import ./disk-forensics.nix { inherit pkgs; };
  veracryptBackend = backend == "veracrypt";
  # VeraCrypt ships under an unfree licence; allow exactly this one package
  # through a private nixpkgs instance, as backends/tcrypt-veracrypt-hidden.nix
  # does, instead of opening the whole suite to unfree software.
  unfreePkgs = import pkgs.path {
    inherit (pkgs.stdenv.hostPlatform) system;
    config.allowUnfreePredicate = pkg: pkgs.lib.getName pkg == "veracrypt";
  };
  # Throwaway container passphrases, weak, hard-coded test fixtures: the outer
  # volume carries a small FAT filesystem, the hidden volume is what NAILS uses.
  outerPass = "outer-decoy-passphrase";
  hiddenPass = "hidden-root-passphrase";
  # The hidden volume as the README documents it for VeraCrypt: an outer
  # volume, a hidden volume in its tail, opened by cryptsetup under the neutral
  # mapper name, ext4 inside with no label. cryptsetup cannot create a tcrypt
  # volume, so the veracrypt console tool creates both, well above the 500 MB
  # activation space floor on the 2 GB data disk. The container is created
  # BEFORE the baseline image: whatever the veracrypt tool leaves on the decoy
  # root (a configuration file in root's home, say) is then on before, control
  # and after alike, and the oracle's set difference does not read it as the
  # session's. Only cryptsetup, mkfs.ext4 and mount run between the control
  # image and the session, as for LUKS.
  createVeracryptContainer = ''
    set -euo pipefail
    veracrypt --text --create /dev/disk/by-id/virtio-data \
      --volume-type=normal --encryption=AES --hash=sha-512 --filesystem=FAT \
      --password=${outerPass} --pim=0 --keyfiles= --random-source=/dev/urandom \
      --non-interactive --quick
    veracrypt --text --create /dev/disk/by-id/virtio-data \
      --volume-type=hidden --size=1200M --encryption=AES --hash=sha-512 \
      --filesystem=none --password=${hiddenPass} --pim=0 --keyfiles= \
      --random-source=/dev/urandom --non-interactive --quick
  '';
  setupVeracryptVolume = ''
    set -euo pipefail
    printf '%s' ${hiddenPass} | cryptsetup open --type tcrypt --veracrypt \
      --tcrypt-hidden --key-file=- /dev/disk/by-id/virtio-data data
    mkfs.ext4 -F /dev/mapper/data
    mkdir -p /mnt/data
    mount /dev/mapper/data /mnt/data
    mkdir -p /mnt/data/root/work /mnt/data/config/nixos
  '';
  setupVolume = if veracryptBackend then setupVeracryptVolume else hiddenVolume.setupHiddenVolume;
in
{
  # name and globalTimeout are set by each spec, where ci/tests reads them.
  meta.tags = [ "forensic" ];

  nodes = {
    machine =
      { lib, ... }:
      {
        imports = [ ./forensic-vm-config.nix ];
        environment.systemPackages = [
          self.packages.x86_64-linux.nails
        ]
        ++ lib.optionals veracryptBackend [
          unfreePkgs.veracrypt
          pkgs.dosfstools # mkfs.vfat for the outer volume's filesystem
        ];

        # Image the decoy configuration NAILS actually guarantees: a VOLATILE
        # decoy. NAILS refuses to activate on a persistent-journald decoy by
        # default (docs/decoy-requirements.md, --allow-persistent-decoy), because
        # what the decoy logs while it shuts down for the soft-reboot and starts
        # again -- the /mnt/data mount/unmount, the dm-crypt filesystem, the
        # soft-reboot markers -- would survive on its disk. The forensic profile
        # forces persistent journald to image log residue for OTHER tests; here
        # we override it back to the volatile default (journald writes to tmpfs,
        # wiped at power-off) so the imaged decoy disk reflects the supported,
        # guaranteed posture. The on-disk Nix store (useNixStoreImage) stays, so
        # store and file residue are still imaged and scanned adversarially.
        services.journald.settings.Journal.Storage = lib.mkForce "volatile";
      };
  };

  testScript = _: ''
    ${testHelpers.writeHeadlessConfigFn}
    ${testHelpers.readStatusJsonFn}
    ${testHelpers.canonicalActivateFn}
    ${testHelpers.canonicalDeactivateFn}
    ${diskForensics.pythonSetup}

    from nails_e2e import session

    UPPER = "/mnt/data/root/upper"

    # The reserved coverage-canary address. Kept in step with the committed
    # default in ci/oracle/controls-real.json (and run-scan.sh's canary_default).
    CANARY = "canary@oracle.example"

    # Session data the oracle's bulk_extractor channel recognises (an e-mail
    # address, a domain and a URL), written in the hidden session only.
    SESSION_ADDRESS = "hidden-session@session.oracle.example"
    SESSION_URL = "https://session.oracle.example/hidden-session"

    def plant_oracle_canary():
        # Planted on the decoy root BEFORE the baseline snapshot, so present on
        # before/control/after: the only @oracle address on the pure baseline,
        # so it subtracts from the residue yet is still detected in `after` by
        # the canary check.
        machine.succeed("mkdir -p /var/lib/nails-oracle")
        machine.succeed(
            "printf '# NAILS forensic-oracle coverage canary (synthetic)\\n"
            "canary address: " + CANARY + "\\n' > /var/lib/nails-oracle/canary"
        )
        machine.succeed("sync")

    def wait_for_settled_lease():
        # dhcpcd.wait = "background" (vm-config.nix) lets multi-user.target
        # come up before dhcpcd has leased eth0, and every boot leases it anew
        # several seconds in: dhcpcd writes /var/lib/dhcpcd/eth0.lease, with a
        # new random transaction id each time, and its hook then puts the
        # lease's name server into /etc/resolv.conf, which the boot first
        # writes without one. Two images taken on either side of that hold a
        # different resolv.conf, or a lease only one boot wrote, and read as
        # residue. So a boot is imaged only once the dhcpcd it runs has
        # written its lease and resolv.conf names the server: every image then
        # holds the same resolv.conf, and the lease, which every boot rewrites,
        # is noise the control run shows. The QEMU user-mode network hands out
        # the same 10.0.2.15 and 10.0.2.3 every boot, so the addresses
        # bulk_extractor carves match across images too.
        machine.wait_until_succeeds(
            "started=$(systemctl show --timestamp=unix -P ActiveEnterTimestamp"
            " dhcpcd.service | tr -d @)"
            " && [ \"$(stat -c %Y /var/lib/dhcpcd/eth0.lease)\" -ge \"$started\" ]"
            " && grep -q '^nameserver ' /etc/resolv.conf"
        )

    def write_and_delete_session_token():
        # Inside the hidden session: write the token to a file in the upper,
        # sync it to disk and delete the file. Its bytes stay in the hidden
        # volume's free space, where a carve of that disk finds them, which is
        # what makes their absence from after.raw mean something.
        note = "/home/testuser/work/note.txt"
        machine.succeed(
            "su - testuser -c 'printf \"%s\\n%s\\n\" "
            + SESSION_ADDRESS
            + " "
            + SESSION_URL
            + " > ~/work/note.txt' && sync"
        )
        machine.succeed(f"grep -qxF {SESSION_ADDRESS} {UPPER}{note}")
        machine.succeed("su - testuser -c 'rm ~/work/note.txt' && sync")
        machine.fail(f"test -e {UPPER}{note}")
        machine.succeed("echo 3 > /proc/sys/vm/drop_caches")
        machine.succeed(f"grep -qaF {SESSION_ADDRESS} /dev/mapper/data")

    machine.start()
    machine.wait_for_unit("multi-user.target")
    headless_config = "/tmp/nails-headless.toml"
    write_headless_config(headless_config)

    with subtest("plant the canary, then image the decoy baseline"):
        # The hidden-volume mount point is a legitimate, permanent part of the
        # decoy; create it before the baseline so it is on every image, exactly
        # as forensic/06 does.
        machine.succeed("mkdir -p /mnt/data")
        ${pkgs.lib.optionalString veracryptBackend ''machine.succeed("""${createVeracryptContainer}""")''}
        plant_oracle_canary()
        wait_for_settled_lease()
        before_raw = disk_forensics.snapshot(machine, "baseline", retain=True)
        print(f"retained before.raw from {before_raw}")

    with subtest("control run: a plain reboot with no hidden session"):
        # The workflow below spans the boot after the control snapshot, the
        # decoy's shutdown for the soft-reboot in and, after the session's
        # power-off, one cold boot, so the control is one plain reboot;
        # whatever it changes is boot noise the oracle subtracts. The lease file
        # an earlier boot left is already there, so wait for this boot's own.
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("multi-user.target")
        wait_for_settled_lease()
        control_raw = disk_forensics.snapshot(machine, "control", retain=True)
        print(f"retained control.raw from {control_raw}")

    with subtest("run a full activate/populate/deactivate workflow"):
        # The hidden volume is set up here, right before activate (not before
        # the baseline): the control reboot above closes the backend, so the
        # volume must be freshly set up immediately before the session, as in
        # forensic/06. The data disk is never imaged, so where its container
        # is created does not change the raws.
        machine.succeed("""${setupVolume}""")
        # No --allow-persistent-decoy: the decoy is volatile (journald override
        # above), so NAILS's persistent-decoy preflight passes and activation
        # runs the default, supported path.
        canonical_activate(headless_config, "--overlay-only", "activate")
        machine.succeed("su - testuser -c 'id -un | grep -qx testuser'")
        machine.succeed("su - testuser -c 'mkdir -p ~/work/project'")
        machine.succeed(
            "su - testuser -c 'for i in $(seq 1 50); do echo content > ~/work/project/file_$i.txt; done'"
        )
        machine.succeed(
            "su - testuser -c 'printf \"#!/bin/bash\\necho test\\n\" > ~/work/script.sh && chmod +x ~/work/script.sh'"
        )
        machine.succeed("sync")
        # The work is in the hidden root's upper on the hidden volume.
        machine.succeed(f"test -f {UPPER}/home/testuser/work/project/file_50.txt")
        machine.succeed(f"test -x {UPPER}/home/testuser/work/script.sh")
        write_and_delete_session_token()
        canonical_deactivate(headless_config, "deactivate")
        status = read_status_json(config_path=headless_config)
        assert status["place"] == "decoy", f"expected the plain decoy, got {status}"
        machine.fail("test -e /home/testuser/work")

    with subtest("no overlay, next root or hidden-volume mount remains"):
        session.assert_decoy_root(machine)
        machine.fail("grep -E ' /mnt/data|/dev/mapper/data' /proc/mounts")
        machine.fail("test -e /dev/mapper/data")

    with subtest("image the powered-off decoy as the oracle's after image"):
        # The cold boot after the session's power-off starts the decoy's
        # dhcpcd, which leases eth0 anew; image the decoy once it has, as
        # before and control.
        wait_for_settled_lease()
        after_raw = disk_forensics.snapshot(machine, "post", restart=False, retain=True)
        print(f"retained after.raw from {after_raw}")

    # The three raws are now under out_dir/forensics as before.raw / control.raw /
    # after.raw for ci/oracle/run-scan.sh ORACLE_IMAGES_DIR mode. This spec runs
    # no scan.
  '';
}
