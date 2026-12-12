# The init cell: the real `nails-kexec init` as root in the decoy, on an
# empty volume, from an operator's flake directory (init-operator.nix), then
# one session of the system it installed.
#
# The decoy carries the operator's flake, the harness's nixpkgs it names,
# nails-kexec, nails-init and a binary cache of the system the host expects
# init to build: the configuration extended with hidden-module.nix, which is
# what init's wrapper flake evaluates. The cell gives Nix that cache as its
# only substituter through the volume's own Nix settings directory, so the
# guest builds nothing and needs no network, and init must name exactly the
# host's system. py/nails_kexec/init_cell.py runs it.
{
  pkgs,
  nixpkgs,
  layout,
  hidden,
  # The cell's entry of cells.json's `flows`, and its name.
  name,
  flow,
  python,
  # Packages with bin/nails-kexec and bin/nails-init.
  kexec,
  init,
}:
let
  operator = pkgs.runCommand "kexec-init-operator" { } ''
    mkdir $out
    cp ${./init-operator.nix} $out/configuration.nix
    cat > $out/flake.nix <<'END'
    {
      inputs.nixpkgs = {
        url = "path:${nixpkgs}";
        flake = false;
      };
      outputs =
        { nixpkgs, ... }:
        {
          nixosConfigurations.host = import (nixpkgs + "/nixos/lib/eval-config.nix") {
            system = null;
            modules = [ ./configuration.nix ];
          };
        };
    }
    END
  '';
  expected =
    (import (nixpkgs + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        ./init-operator.nix
        ../../nails-kexec/src/hidden-module.nix
      ];
    }).config.system.build.toplevel;
  cache = pkgs.mkBinaryCache { rootPaths = [ expected ]; };
  decoy = import ./flow-decoy.nix {
    inherit pkgs nixpkgs layout;
    extra = {
      environment.systemPackages = [
        pkgs.nix
        pkgs.e2fsprogs
      ];
      system.extraDependencies = [
        operator
        cache
        kexec
        init
      ];
    };
  };
  disks = import ./disks.nix {
    inherit pkgs layout hidden;
    flow = decoy;
  };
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
      memory = 4096;
      tools = {
        debugfs = "${pkgs.e2fsprogs}/bin/debugfs";
        sfdisk = "${pkgs.util-linux}/bin/sfdisk";
      };
      init = {
        operator = "${operator}";
        cache = "${cache}";
        kexec = "${kexec}/bin/nails-kexec";
        nails_init = "${init}/bin/nails-init";
        expected = "${expected}";
      };
    }
  );
in
pkgs.testers.runNixOSTest {
  inherit name;
  nodes = { };
  globalTimeout = 3600;
  extraPythonPackages = python;
  testScript = ''
    from pathlib import Path
    from nails_kexec import init_cell
    init_cell.run(create_machine, Path("${inputs}"))
  '';
}
