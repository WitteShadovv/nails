# The init cell: the real `nails init` as root in the decoy, on a
# volume whose store holds the expected system, from an operator's flake
# directory (init-operator.nix), then one session of the system it installed.
#
# The decoy carries the operator's flake, the harness's nixpkgs it names,
# the release archive and a binary cache of the system the host expects
# init to build: the configuration extended with hidden-module.nix, which is
# what init's wrapper flake evaluates. The cell copies that system from the
# cache into the volume's store before init runs, so the guest builds nothing
# and needs no network, and init must name exactly
# the host's system. py/nails_kexec/init_cell.py runs it.
{
  pkgs,
  nixpkgs,
  layout,
  hidden,
  # The cell's entry of cells.json's `flows`, and its name.
  name,
  flow,
  python,
  # The release archive and the name of its one directory (flake.nix).
  release,
}:
let
  # mkpasswd -m yescrypt of the decoy's password.
  decoyPassword = "decoy-pass";
  decoyHash = "$y$j9T$RUKAk59GJzIqv3KCLQGQa/$NaaU0pT01waSJjxRwLsJ92UyR0G.fDFm/xTnOPMSNM1";
  operator = pkgs.runCommand "kexec-init-operator" { } ''
    mkdir $out
    # Without the file's header, which names NAILS: the entry refuses a decoy
    # whose /etc/nixos does.
    sed '/^#/d' ${./init-operator.nix} > $out/configuration.nix
    ! grep -iw nails $out/configuration.nix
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
  # The operator's configuration, and init's extension of it: the module,
  # the two accounts' passwords and the jobs its own evaluation lists.
  own = import (nixpkgs + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [ ./init-operator.nix ];
  };
  expected =
    (own.extendModules {
      modules = [
        ../../nails-kexec/src/hidden-module.nix
        (import ../../nails-kexec/src/init-passwords.nix [
          "operator"
          "root"
        ])
        # The settings init writes with the network mode off.
        (import ../../nails-kexec/src/init-jobs.nix
          (import ../../nails-kexec/src/init-check.nix own {
            network = "none";
            identity = "shared";
          }).jobsList
        )
        # As init-flake.nix: the network mode's module, with the mode off.
        ../../nails-kexec/src/tor-module.nix
        {
          nails = {
            network = "none";
            identity = "shared";
          };
        }
      ];
    }).config.system.build.toplevel;
  cache = pkgs.mkBinaryCache { rootPaths = [ expected ]; };
  decoy = import ./flow-decoy.nix {
    inherit pkgs nixpkgs layout;
    extra = {
      # The decoy's root password, "${decoyPassword}", which init must refuse.
      users.users.root = {
        hashedPassword = pkgs.lib.mkForce decoyHash;
        hashedPasswordFile = pkgs.lib.mkForce null;
      };
      # A link-local address made from the machine-id, so the session's rows
      # see the decoy's network settings and its machine-id at once.
      systemd.network.networks."10-wired".networkConfig.IPv6LinkLocalAddressGenerationMode =
        "stable-privacy";
      environment.systemPackages = [
        pkgs.nix
        pkgs.e2fsprogs
      ];
      system.extraDependencies = [
        operator
        cache
        release.archive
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
        inherit (release) archive;
        archive_dir = release.name;
        expected = "${expected}";
        decoy_password = decoyPassword;
        decoy_hash = decoyHash;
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
