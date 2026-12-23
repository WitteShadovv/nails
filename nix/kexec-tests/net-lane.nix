# The network cells (cells.json's `nets`): one NixOS test each, named as the
# cell. Each boots the cell's hidden kernel into nails-init and the hidden
# system, as the cell it is like, with one virtio NIC on QEMU's restricted
# user network and a dump of every frame from the first instruction.
# py/nails_kexec/net.py runs it and py/nails_kexec/wire.py judges the dump:
# N1 (the tor mode) must send nothing off the allowlist, N0 (the same
# system without the mode) must send every probe.
{
  pkgs,
  # lane.nix: each cell's kernel, initrd and drive images.
  cells,
  # The harness's Python packages (default.nix).
  python,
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
          inherit (cell)
            kernel
            images
            network
            networkmanager
            ;
          initrd = "${cell.initrd}/initrd";
          layout = "${./layout.json}";
          cells = "${./cells.json}";
        }
      );
    in
    pkgs.testers.runNixOSTest {
      inherit name;
      nodes = { };
      # A boot, the network's wait, up to five rounds of probes as three
      # users and the power-off.
      globalTimeout = 1500;
      extraPythonPackages = python;
      testScript = ''
        from pathlib import Path

        from nails_kexec import net

        net.run(create_machine, net.Inputs.load(Path("${inputs}")))
      '';
    };
in
lib.mapAttrs test (lib.filterAttrs (_: cell: cell.kind == "net") cells)
