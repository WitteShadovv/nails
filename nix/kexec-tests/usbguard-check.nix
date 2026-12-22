# The hidden module's USBGuard settings, on real configurations (evaluation
# and two file reads): without USBGuard the module adds no unit; with it,
# the daemon's settings the module writes match NixOS's own but for the two
# rule sources, so a setting a newer NixOS adds fails here, not in a
# session; and the operator's rule file and rule folder (where this NixOS
# has the option) are the ones the module's script links.
{ pkgs }:
let
  inherit (pkgs) lib;
  module = ../../nails-kexec/src/hidden-module.nix;
  eval =
    withModule: extra:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        {
          nixpkgs.pkgs = pkgs;
          system.stateVersion = "26.05";
          documentation.enable = false;
          boot.loader.grub.enable = false;
          fileSystems."/" = {
            device = "/dev/sda2";
            fsType = "ext4";
          };
        }
        extra
      ]
      ++ lib.optional withModule module;
    }).config;
  off = eval true { };
  rules = {
    services.usbguard = {
      enable = true;
      rules = ''allow id 1234:5678 serial "check"'';
    };
  };
  on = eval true rules;
  plain = eval false rules;
  confOf = cfg: lib.last (lib.splitString " " cfg.systemd.services.usbguard.serviceConfig.ExecStart);
  script = lib.removePrefix "+" (
    lib.findFirst (lib.hasPrefix "+") "" (
      lib.toList on.systemd.services.usbguard.serviceConfig.ExecStartPre
    )
  );
  ruleFile = pkgs.writeText "usbguard-rules" on.services.usbguard.rules;
  folder = toString (on.services.usbguard.ruleFolder or "");
in
assert !(off.systemd.units ? "usbguard.service");
assert script != "";
pkgs.runCommandLocal "kexec-usbguard-check" { } ''
  strip() { grep -v -e '^#' -e '^RuleFile=' -e '^RuleFolder=' "$1"; }
  if ! diff <(strip ${confOf plain}) <(strip ${confOf on}); then
    echo "the hidden module's USBGuard settings differ from NixOS's own" >&2
    exit 1
  fi
  grep -qx 'RuleFile=/var/lib/usbguard/nails-volume.conf' ${confOf on}
  grep -qx 'RuleFolder=/run/nails-usbguard/rules.d/' ${confOf on}
  grep -qxF ${lib.escapeShellArg "file=${lib.escapeShellArg (toString ruleFile)}"} ${script}
  grep -qxF ${lib.escapeShellArg "folder=${lib.escapeShellArg folder}"} ${script}
  touch "$out"
''
