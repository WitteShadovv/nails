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
    # Each part of the root's row alone.
    extra-mount = {
      config.fileSystems = lib.mkOverride 0 {
        "/nas" = {
          device = "host:/x";
          fsType = "nfs";
        };
      };
      expected = "fileSystems\nend\n";
    };
    root-device = {
      config.fileSystems = lib.mkOverride 0 { "/".device = lib.mkForce "/dev/sda2"; };
      expected = "fileSystems\nend\n";
    };
    root-type = {
      config.fileSystems = lib.mkOverride 0 { "/".fsType = lib.mkForce "xfs"; };
      expected = "fileSystems\nend\n";
    };
    root-options = {
      config.fileSystems = lib.mkOverride 0 { "/".options = [ "discard" ]; };
      expected = "fileSystems\nend\n";
    };
    root-resize = {
      config.fileSystems = lib.mkOverride 0 { "/".autoResize = true; };
      expected = "fileSystems\nend\n";
    };
    endings-off = {
      config.systemd.services.nails-endings.enable = lib.mkOverride 0 false;
      expected = "systemd.services.nails-endings\nend\n";
    };
    endings-command = {
      config.systemd.services.nails-endings.serviceConfig.ExecStart = lib.mkOverride 0 "/bin/true";
      expected = "systemd.services.nails-endings\nend\n";
    };
    endings-stop = {
      config.systemd.services.nails-endings.unitConfig.SuccessAction = lib.mkOverride 0 "none";
      expected = "systemd.services.nails-endings\nend\n";
    };
    endings-dependencies = {
      config.systemd.services.nails-endings.unitConfig.DefaultDependencies = lib.mkOverride 0 true;
      expected = "systemd.services.nails-endings\nend\n";
    };
    hook-target = {
      config.systemd.shutdown.nails-power-off = lib.mkOverride 0 "/bin/true";
      expected = "systemd.shutdown\nend\n";
    };
    # A loader whose switch cannot be read counts as on.
    unreadable-loader = {
      config = {
        options.boot.loader.broken.enable = lib.mkOption { default = throw "unreadable"; };
      };
      expected = "boot.loader.broken.enable\nend\n";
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
