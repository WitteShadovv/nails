# The kexec harness: the hidden NixOS system and its image, the disks of the
# layout constants, the initrd nails-init boots from, the fence lane's cells,
# the host-side Python package with the strict oracle, and the harness's own
# smoke test. It sits apart from nix/e2e-tests, whose oracle core it imports
# read-only, so nothing here changes a soft-reboot test.
#
# `init` is the nails-init package the cells boot (the flake passes the
# packaged one). Without it the library is built with a stand-in
# (stub/stub-init.c) that powers off at once; the smoke test always boots the
# stand-in, since it tests the harness and not nails-init. `kexec` is the
# nails package the hidden images carry beside it, which the flow cells
# run from the volume; without it there are no flow cells.
{
  pkgs,
  nixpkgs,
  init ? null,
  kexec ? null,
  # The release archive (`archive`, a path) and the name of the directory it
  # holds (`name`): the init and update cells set their volume up from it.
  release ? null,
  # A later version of both programs and minisign, for the update cells.
  update-test ? null,
  # A desktop for the hidden system (hidden-system.nix), and how many sectors
  # the disk "whole" then has: a desktop does not fit into the layout's 4 GiB.
  desktop ? null,
  wholeSectors ? null,
}:
let
  inherit (pkgs) lib;
  layout = lib.recursiveUpdate (lib.importJSON ./layout.json) (
    lib.optionalAttrs (wholeSectors != null) { disks.whole.sectors = wholeSectors; }
  );
  lane = lib.importJSON ./cells.json;
  programs = import ./programs.nix { inherit pkgs; };
  initPackage = if init == null then programs.stub else init;

  hiddenSystem =
    kernel: network:
    {
      networkmanager ? false,
      update ? false,
    }:
    import ./hidden-system.nix {
      inherit
        pkgs
        nixpkgs
        kernel
        kexec
        network
        networkmanager
        update
        desktop
        ;
      init = initPackage;
      inherit (programs) probe;
    };
  # By kernel, each kernel's system with the tor mode on for the network
  # cell N1, and the LTS one with NetworkManager too for N2 (lane.nix), and
  # the LTS one with an offline update waiting for E23.
  hidden = lib.genAttrs [ "lts" "newest" ] (kernel: hiddenSystem kernel "none" { }) // {
    lts-tor = hiddenSystem "lts" "tor" { };
    newest-tor = hiddenSystem "newest" "tor" { };
    lts-tor-nm = hiddenSystem "lts" "tor" { networkmanager = true; };
    lts-update = hiddenSystem "lts" "none" { update = true; };
  };
  flowDecoy = import ./flow-decoy.nix { inherit pkgs nixpkgs layout; };
  disksOf =
    flow:
    import ./disks.nix {
      inherit
        pkgs
        layout
        hidden
        flow
        ;
    };
  disks = disksOf flowDecoy;
  # The decoys of the flow cells by the name a flow's `decoy` gives, each
  # with its disks: the LTS kernel, or the one of NixOS's stable release.
  decoys = {
    lts = {
      inherit disks;
      decoy = flowDecoy;
    };
    stable = rec {
      disks = disksOf decoy;
      decoy = import ./flow-decoy.nix {
        inherit pkgs nixpkgs layout;
        inherit
          (import (import ./stable-nixpkgs.nix) {
            inherit (pkgs.stdenv.hostPlatform) system;
            config = { };
            overlays = [ ];
          })
          linuxPackages
          ;
      };
    };
  };
  cells = import ./lane.nix {
    inherit
      pkgs
      layout
      lane
      hidden
      disks
      ;
    init = initPackage;
    inherit (programs) stray;
    withKexec = kexec != null;
  };
  # The fence lane's tests, one per built cell, and the network cells.
  fence =
    import ./fence-lane.nix {
      inherit pkgs cells python;
      init = initPackage;
    }
    // import ./net-lane.nix { inherit pkgs cells python; }
    // lib.optionalAttrs (kexec != null) (
      import ./flow-lane.nix {
        inherit
          pkgs
          lane
          decoys
          python
          release
          update-test
          ;
      }
      # The init cells: the real `init`, then a session of what it installed.
      // lib.optionalAttrs (release != null) (
        lib.mapAttrs (
          name: flow:
          import ./init-nixos.nix {
            inherit
              pkgs
              nixpkgs
              layout
              name
              flow
              python
              release
              hidden
              ;
          }
        ) (lib.filterAttrs (_: flow: flow.init or false) (lane.flows or { }))
      )
    );

  # The oracle core, built from nix/e2e-tests/py as that suite builds it, and
  # this harness's own package beside it.
  python = ps: [
    (ps.buildPythonPackage {
      pname = "nails-e2e";
      version = "0";
      src = ../e2e-tests/py;
      pyproject = true;
      build-system = [ ps.setuptools ];
      doCheck = false;
    })
    (ps.buildPythonPackage {
      pname = "nails-kexec";
      version = "0";
      src = ./py;
      pyproject = true;
      build-system = [ ps.setuptools ];
      doCheck = false;
    })
  ];

  qemuImg = "${pkgs.qemu-utils}/bin/qemu-img";

  # The harness's own test: the LTS kernel boots the stand-in nails-init
  # from an initrd built as a cell's is, with a decoy disk under the strict
  # oracle from the first instruction. The stand-in powers off at once, so
  # the run must end in guest-shutdown with no byte written anywhere.
  smoke =
    let
      stub = import ./initrd.nix {
        inherit pkgs;
        hidden = hidden.lts;
        init = programs.stub;
        rtc = lib.concatStringsSep "|" lane.modules.rtc;
        roots = [ "zram" ];
      };
      decoy = disks.disk { name = "decoy"; };
    in
    pkgs.testers.runNixOSTest {
      name = "kexec-harness-smoke";
      nodes = { };
      globalTimeout = 600;
      extraPythonPackages = python;
      testScript = ''
        import os
        import subprocess
        from pathlib import Path

        from nails_kexec import bitmaps, cells, layout, verdict

        LAYOUT = layout.load(Path("${./layout.json}"))
        LANE = cells.load(LAYOUT, Path("${./cells.json}"))
        # A cell with no hidden drive: the decoy disk on virtio-blk.
        CELL = LANE.cells["kexec-fence-w1"]
        QEMU_IMG = "${qemuImg}"
        work = Path(os.environ.get("TMPDIR", "/tmp")) / "kexec-smoke"
        work.mkdir()
        images = {}
        for drive in CELL.drives:
            path = work / f"{drive.id}.qcow2"
            subprocess.run(
                [QEMU_IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2",
                 "-b", "${decoy}/disk.qcow2", str(path)],
                check=True,
            )
            images[drive.id] = path

        window = bitmaps.Window(QEMU_IMG, print)
        window.prepare([bitmaps.Image(i, p, "qcow2") for i, p in images.items()])
        machine = create_machine(
            cells.start_command(
                LANE,
                CELL,
                "${pkgs.qemu_test}/bin/qemu-system-x86_64",
                "${hidden.lts.kernel}",
                "${stub.initrd}/initrd",
                {i: str(p) for i, p in images.items()},
                paused=True,
            ),
            name="smoke",
        )
        machine.start()
        qmp = bitmaps.DriverQmp(machine)
        window.start(qmp)
        window.wait_for_power_off(qmp, timeout=300)
        reads = window.finish(qmp)
        try:
            machine.send_monitor_command("quit")
        except Exception:
            if machine.process is not None:
                machine.process.terminate()
        machine.wait_for_shutdown()
        window.closed()

        tokens = (LANE.session,)
        hits = []
        for drive_id, path in images.items():
            raw = work / f"{drive_id}.raw"
            subprocess.run(
                [QEMU_IMG, "convert", "-q", "-O", "raw", str(path), str(raw)],
                check=True,
            )
            hits += [(drive_id, t) for t in verdict.scan(raw, tokens)]
            raw.unlink()
        scanned = frozenset(images)
        canaries = verdict.Canaries(tokens, scanned, scanned, tuple(hits))
        found = verdict.judge(reads, cells.expect(CELL, LAYOUT), canaries=canaries)
        verdict.raise_on_kexec_findings(found, machine.log)
      '';
    };
in
{
  inherit
    layout
    lane
    programs
    hidden
    disks
    cells
    python
    fence
    smoke
    update-test
    ;
}
