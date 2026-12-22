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
  # The operator's rules as a text, and as a file given by a Nix path, which
  # NixOS copies to the store: the module's script must name the same file.
  cases = {
    text.services.usbguard = {
      enable = true;
      rules = ''allow id 1234:5678 serial "check"'';
    };
    path.services.usbguard = {
      enable = true;
      ruleFile = ./usbguard-check.rules;
    };
  };
  confOf = cfg: lib.last (lib.splitString " " cfg.systemd.services.usbguard.serviceConfig.ExecStart);
  scriptOf =
    cfg:
    lib.removePrefix "+" (
      lib.findFirst (lib.hasPrefix "+") (throw "no pre-start script") (
        lib.toList cfg.systemd.services.usbguard.serviceConfig.ExecStartPre
      )
    );
  rows = lib.mapAttrsToList (
    name: config:
    let
      on = eval true config;
      plain = eval false config;
    in
    "check ${name} ${confOf plain} ${confOf on} ${scriptOf on}"
  ) cases;
in
assert !(off.systemd.units ? "usbguard.service");
pkgs.runCommandLocal "kexec-usbguard-check" { } ''
  strip() { grep -v -e '^#' -e '^RuleFile=' -e '^RuleFolder=' "$1"; }
  value() { grep "^$1=" "$2" | cut -d= -f2- | tr -d "'"; }
  check() {
    name=$1 plain=$2 on=$3 script=$4
    if ! diff <(strip "$plain") <(strip "$on"); then
      echo "$name: the hidden module's USBGuard settings differ from NixOS's own" >&2
      exit 1
    fi
    grep -qx 'RuleFile=/var/lib/usbguard/nails-volume.conf' "$on"
    grep -qx 'RuleFolder=/run/nails-usbguard/rules.d/' "$on"
    if [ "$(value file "$script")" != "$(value RuleFile "$plain")" ] ||
      [ "$(value folder "$script")" != "$(value RuleFolder "$plain")" ]; then
      echo "$name: the module's script links other rule sources than NixOS names" >&2
      exit 1
    fi
  }
  ${lib.concatStringsSep "\n" rows}
  touch "$out"
''
