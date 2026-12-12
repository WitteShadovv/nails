# The check `nails-kexec init` runs (nails-kexec/src/init-check.nix), on
# real configurations extended with the module the way init extends them:
# a plain configuration passes, and one that undoes each setting at every
# priority a configuration can use is named row by row. Evaluation only.
{ pkgs }:
let
  inherit (pkgs) lib;
  check = import ../../nails-kexec/src/init-check.nix;
  module = ../../nails-kexec/src/hidden-module.nix;
  eval =
    extra:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        {
          nixpkgs.pkgs = pkgs;
          system.stateVersion = "26.05";
          boot.loader.systemd-boot.enable = true;
          fileSystems."/" = {
            device = "/dev/sda2";
            fsType = "ext4";
          };
          fileSystems."/boot" = {
            device = "/dev/sda1";
            fsType = "vfat";
          };
          swapDevices = [ { device = "/dev/sda3"; } ];
          documentation.enable = false;
        }
        extra
      ];
    }).extendModules
      { modules = [ module ]; };
  cases = {
    # mkForce and mkVMOverride lose to the module.
    plain = {
      config = {
        fileSystems = lib.mkVMOverride { "/data".device = "/dev/sdb"; };
        swapDevices = lib.mkForce [ { device = "/dev/sda3"; } ];
      };
      expected = "end\n";
    };
    undone = {
      config = {
        boot.loader.grub.enable = lib.mkOverride 10 true;
        boot.initrd.enable = lib.mkOverride 10 true;
        fileSystems = lib.mkOverride 0 {
          "/nas" = {
            device = "host:/x";
            fsType = "nfs";
          };
          "/".options = [ "discard" ];
        };
        swapDevices = lib.mkOverride 0 [ { device = "/dev/sda3"; } ];
        specialisation.other.configuration = { };
        system.build.installBootLoader = lib.mkForce "/bin/sh";
        systemd.shutdown.other = "/bin/true";
        systemd.user.units."timers.target".enable = lib.mkOverride 0 true;
      };
      expected = lib.concatMapStrings (row: row + "\n") [
        "boot.initrd.enable"
        "boot.loader.grub.enable"
        "fileSystems"
        "specialisation"
        "swapDevices"
        "system.build.installBootLoader"
        "systemd.shutdown"
        "systemd.user.units.timers.target"
        "end"
      ];
    };
    root-options = {
      config.fileSystems = lib.mkOverride 0 { "/".autoResize = true; };
      expected = "fileSystems\nend\n";
    };
  };
  wrong = lib.filterAttrs (_: case: check (eval case.config) != case.expected) cases;
in
pkgs.runCommandLocal "kexec-init-check" { } ''
  wrong='${lib.concatStringsSep " " (builtins.attrNames wrong)}'
  if [ -n "$wrong" ]; then
    echo "init's check answers wrongly for: $wrong" >&2
    exit 1
  fi
  touch "$out"
''
