# The window's trace test, one cell per desktop and distribution: what
# `sudo <engine> gui` leaves on a decoy's disk, in its journal and on its
# buses. The launcher opens the window on a decoy only on a desktop whose cell
# has passed (ADMITTED_DESKTOPS, nails-cli/src/cli/gui/gate.rs), so each entry
# there names one of these cells and the runs of one commit that it and the
# desktop's -attach and -konsole cells passed in.
#
# Every cell is a host driver, `bin/test-driver`: the job builds it and runs
# it outside the build sandbox (kexec.yml, group window), so its report,
# window-trace.json in NAILS_GATE_OUT, is kept when the test fails, and no run
# is a cached one. window_trace.py runs the phases and judges them.
#
#   window-trace-nixos-<release>-<desktop>
#                                  nixos.nix, a VM of that stable NixOS
#                                  release (the flake's nixpkgs-stable; an
#                                  unstable snapshot is no release, and none
#                                  is admitted): its libraries and
#                                  fonts lie in the store, which is no part of
#                                  the decoy disk there; its decoy disk image is
#                                  also scanned for the launcher's text;
#   window-trace-<image>           distro.nix, a desktop test image
#                                  (nix/distro-tests/desktop), where every
#                                  library, font and configuration file a
#                                  program could read lies on the decoy disk.
#   <a cell>-attach                the same desktop, and the programs that try
#                                  to take the window over, then its crashes;
#   <a cell>-konsole               on Plasma, where the window has Konsole's
#                                  name, the window against a real Konsole;
#                                  steps.nix says what each of the three runs,
#                                  in cells of their own to run side by side;
#   <a cell>-restart               the same desktop, and Enter by Restart
#                                  clicked in its window until the hidden system
#                                  runs (window_restart.py).
#   <a cell>-session               that, with the same desktop in the hidden
#                                  system, whose window then ends the session;
#   <a cell>-emergency             the same, ended by Emergency while the
#                                  window's helper is stopped.
#
# cells.json names each cell's desktop as XDG_CURRENT_DESKTOP does, its
# os-release ID and whole VERSION_ID, which the test checks in the guest, and
# in `admitted` whether ADMITTED_DESKTOPS names all three: the test then goes
# through the gate, with no hook. ci/tests/test_window_trace.py holds the two
# files together.
{
  pkgs,
  # The current stable NixOS release, which the NixOS cells run.
  pkgsStable,
  nix-vm-test,
  # The engine with the window's launcher, and the window as the release
  # ships it (nix/gui-bundle).
  nails,
  bundle,
  nails-init,
}:
let
  inherit (pkgs) lib;
  cells = lib.importJSON ./cells.json;

  parts = {
    # The release binary with the test hooks, whose waiver of the gate the
    # window phase uses until the desktop is admitted. Without
    # NAILS_TEST_ADMIT_WINDOW it gates as a release does.
    engine = nails.overrideAttrs (old: {
      pname = "nails-window-trace";
      cargoBuildFlags = (old.cargoBuildFlags or [ ]) ++ [
        "--features"
        "gui,test-hooks"
      ];
    });
    inherit bundle;
    # Runs a command with every mount noatime, so the harness's own reads
    # change no access time.
    noatimeRun = pkgs.pkgsCross.musl64.runCommandCC "noatime-run" { } ''
      mkdir -p $out/bin
      $CC -static -O2 -Wall -Werror -o $out/bin/noatime-run ${./noatime-run.c}
    '';
    # A program of the operator's own account that tries to attach to the
    # window as it starts.
    attach = pkgs.pkgsCross.musl64.runCommandCC "attach" { } ''
      mkdir -p $out/bin
      $CC -static -O2 -Wall -Werror -o $out/bin/attach ${./attach.c}
    '';
    # A program of the operator's that tries to take the window's input as the
    # window ends, on a kernel that lets it.
    exitRace = pkgs.pkgsCross.musl64.runCommandCC "exit-race" { } ''
      mkdir -p $out/bin
      $CC -static -O2 -Wall -Werror -o $out/bin/exit-race ${./exit_race.c}
    '';
    # A command that uses as much CPU time and memory as the window.
    load = pkgs.pkgsCross.musl64.runCommandCC "load" { } ''
      mkdir -p $out/bin
      $CC -static -O2 -Wall -Werror -o $out/bin/load ${./load.c}
    '';
    # What wrote what on btrfs, where fatrace sees nothing.
    writes = pkgs.pkgsCross.musl64.runCommandCC "writes" { } ''
      mkdir -p $out/bin
      $CC -static -O2 -Wall -Werror -o $out/bin/writes ${./writes.c}
    '';
    # Stands in for the window in the hidden system, which has no desktop.
    hold = pkgs.pkgsCross.musl64.runCommandCC "hold" { } ''
      mkdir -p $out/bin
      $CC -static -O2 -Wall -Werror -o $out/bin/hold ${./hold.c}
    '';
    walk = "${pkgs.python3}/bin/python3 -I ${./window_trace_walk.py}";
    # An ordinary Wayland window, the operator's terminal in every phase.
    neutral = "${pkgs.weston}/bin/weston-presentation-shm";
    # What window_screen.py runs, for the driver's PATH.
    screen = lib.makeBinPath [
      pkgs.imagemagick
      pkgs.tesseract4
    ];
    module = pkgs.runCommand "window-tests-py" { } ''
      mkdir $out
      cp ${./window_trace.py} $out/window_trace.py
      cp ${./window_restart.py} $out/window_restart.py
      cp ${./window_screen.py} $out/window_screen.py
    '';
  };

  # The hidden system of the entry's harness on a disk of its own, with the
  # cells' engine as the program `init` installs.
  # `desktop`, a NixOS module or null, logs the operator in to a desktop
  # there, from the same release as the decoy's.
  volume =
    desktop:
    let
      system = if desktop == null then pkgs else pkgsStable;
    in
    (import ../kexec-tests {
      pkgs = system;
      nixpkgs = system.path;
      init = nails-init;
      kexec = parts.engine;
      inherit desktop;
      # 16 GiB for a desktop.
      wholeSectors = if desktop == null then null else 33554432;
    }).disks.disk
      { name = "whole"; };

  # A cell of cells.json by its driver's name, `admitted` as Python writes it.
  cellOf =
    name:
    let
      cell = cells."window-trace-${name}";
    in
    {
      xdg = cell.desktop;
      inherit (cell) distribution release;
      admitted = if cell.admitted then "True" else "False";
    };
  prefixed = lib.mapAttrs' (name: lib.nameValuePair "window-trace-${name}");
  # The drivers of `desktops`, by name: each one's own cell and the parts that
  # cells.json gives it, made by `driver` from a desktop's name, the desktop
  # and the part.
  dealt =
    desktops: driver:
    lib.concatMapAttrs (
      name: desktop:
      {
        ${name} = driver name desktop "trace";
      }
      // lib.mapAttrs' (cell: { part, ... }: {
        name = lib.removePrefix "window-trace-" cell;
        value = driver name desktop part;
      }) (lib.filterAttrs (_: cell: cell ? part && cell.of == "window-trace-${name}") cells)
    ) desktops;
  drivers =
    prefixed (
      import ./nixos.nix {
        pkgs = pkgsStable;
        inherit
          parts
          cellOf
          dealt
          volume
          ;
      }
    )
    // prefixed (
      import ./distro.nix {
        inherit
          pkgs
          nix-vm-test
          parts
          cellOf
          dealt
          ;
      }
    );
in
assert lib.assertMsg (
  builtins.attrNames cells == builtins.attrNames drivers
) "nix/window-tests/cells.json does not name the drivers of nixos.nix and distro.nix";
drivers
