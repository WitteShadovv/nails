# The flow cells: one NixOS test per entry of cells.json's `flows`, which
# `py/nails_kexec/flow.py` runs. Each boots the decoy (flow-decoy.nix)
# through OVMF from the flow disk, a control run and an entry run with the
# volume's own program, then a cold boot of the decoy. A cell marked
# `session` types both runs' commands into an ssh login to the decoy itself,
# with the decoy's test key. A cell marked `init` is init-nixos.nix's. A cell
# marked `off` instead boots the decoy once per row, each ending in the decoy's
# own power-off, and a cell marked `expiry` once per row, each restarting the
# decoy or powering it off as usual with an image loaded that the entry left,
# after a boot that powers off as usual with none. A cell marked `crash`
# crashes the decoy twice more at its end, as an `off` cell does. Both name in
# `pstore_switch` whether their decoy's kernel lets efi_pstore be switched off.
# A cell marked `update` updates the volume's programs and goes back
# (`update_cell.py`), with two versions signed by a key of its own.
# `decoy` names the decoy (default.nix's `decoys`), the LTS one without it.
{
  pkgs,
  lane,
  decoys,
  python,
  release,
  update-test,
}:
let
  inherit (pkgs) lib;
  test =
    name: flow:
    let
      inherit (decoys.${flow.decoy or "lts"}) disks decoy;
      disk = disks.disk {
        name = "flow";
        inherit (flow) stack kernel;
      };
      inputs = pkgs.writeText "kexec-inputs-${name}.json" (
        builtins.toJSON {
          cell = name;
          qemu = "${pkgs.qemu_test}/bin/qemu-system-x86_64";
          qemu_img = "${pkgs.qemu-utils}/bin/qemu-img";
          ovmf_code = "${pkgs.OVMF.fd}/FV/OVMF_CODE.fd";
          ovmf_vars = "${pkgs.OVMF.fd}/FV/OVMF_VARS.fd";
          disk = "${disk}/disk.qcow2";
          layout = "${./layout.json}";
          inherit (flow) stack traffic;
          session = flow.session or false;
          off = flow.off or false;
          expiry = flow.expiry or false;
          crash = flow.crash or false;
          pstore_switch = flow.pstore_switch or "";
          nvme = flow.nvme or false;
          raid = if flow.raid or false then "${disks.raid}/raid.qcow2" else "";
          hidden_bus = flow.hidden_bus or "";
          standby = flow.standby or false;
          hidden_disk =
            if flow ? hidden_bus then
              "${
                disks.disk {
                  name = "whole";
                  inherit (flow) stack kernel;
                }
              }/disk.qcow2"
            else
              "";
          ssh_key = "${decoy.sshKey}";
          tools = {
            debugfs = "${pkgs.e2fsprogs}/bin/debugfs";
            sfdisk = "${pkgs.util-linux}/bin/sfdisk";
          };
        }
      );
    in
    pkgs.testers.runNixOSTest {
      inherit name;
      nodes = { };
      globalTimeout = 2400;
      extraPythonPackages = python;
      # The driver's build refuses an import that a script does not use.
      testScript =
        if flow.update or false then
          ''
            from pathlib import Path
            from nails_kexec import flow, update_cell
            inputs = flow.Inputs.load(Path("${inputs}"))
            update_cell.run(create_machine, inputs, Path("${release.archive}"), Path("${update-test}"))
          ''
        else
          ''
            from pathlib import Path
            from nails_kexec import flow
            flow.run(create_machine, flow.Inputs.load(Path("${inputs}")))
          '';
    };
in
lib.mapAttrs test (lib.filterAttrs (_: flow: !(flow.init or false)) (lane.flows or { }))
