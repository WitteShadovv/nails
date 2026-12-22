# The fence lane: one NixOS test per cell of cells.json that is built
# (lane.nix), the network cells apart (net-lane.nix), named as the cell
# (kexec-fence-f1, ...). Each test boots the cell's hidden kernel into
# nails-init (stray-dm and no-init apart, see lane.nix) through the driver's
# create_machine, with the cell's own QEMU command and a fresh overlay of each
# of its drives, under the strict window from the first instruction, and
# judges the run strictly: py/nails_kexec/fence.py runs it.
{
  pkgs,
  # lane.nix: each cell's kernel, initrd and drive images.
  cells,
  # The harness's Python packages (default.nix).
  python,
  # A package with bin/nails-init: the one the cells' initrds hold.
  init,
}:
let
  inherit (pkgs) lib;

  test =
    name: cell:
    let
      inputs = pkgs.writeText "kexec-inputs-${name}.json" (
        builtins.toJSON {
          cell = name;
          qemu = "${pkgs.qemu_test}/bin/qemu-system-x86_64";
          qemu_img = "${pkgs.qemu-utils}/bin/qemu-img";
          inherit (cell) kernel images;
          initrd = "${cell.initrd}/initrd";
          init = "${init}/bin/nails-init";
          layout = "${./layout.json}";
          cells = "${./cells.json}";
        }
      );
    in
    pkgs.testers.runNixOSTest {
      inherit name;
      nodes = { };
      # A boot, the attack table and the sweep, 200 MB, the power-off, the
      # read of every bitmap and a scan of every drive: a few minutes.
      globalTimeout = 1200;
      extraPythonPackages = python;
      testScript = ''
        from pathlib import Path

        from nails_kexec import fence

        fence.run(create_machine, fence.Inputs.load(Path("${inputs}")))
      '';
    };
in
lib.mapAttrs test (lib.filterAttrs (_: cell: cell.kind != "net") cells)
