# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# module beside this file, and the list of the settings that are on or
# differ from the module's.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      configuration = operator.nixosConfigurations."@NAME@".extendModules {
        modules = [ ./module.nix ];
      };
      inherit (configuration) config options;
      inherit (configuration.pkgs) lib;
      # Every boot loader the configuration knows, a new one too. A removed
      # loader's option throws when read, and no configuration can turn it
      # on; an `enable` that cannot be read counts as on.
      tried = value: builtins.tryEval value;
      isLoader =
        _: value:
        let
          t = tried (builtins.isAttrs value && value ? enable);
        in
        t.success && t.value;
      isOn =
        value:
        let
          t = tried (value.enable == true);
        in
        !t.success || t.value;
      loaders = lib.filterAttrs isLoader config.boot.loader;
      mustBeOff =
        lib.mapAttrs' (name: value: lib.nameValuePair "boot.loader.${name}.enable" (isOn value)) loaders
        // {
          "boot.initrd.enable" = config.boot.initrd.enable;
          "system.etc.overlay.enable" = config.system.etc.overlay.enable;
          "system.nixos-init.enable" = config.system.nixos-init.enable;
          # The evaluated result, whatever priority set it: the volume's root
          # alone, no swap, no second system, no boot loader program, the
          # power-off hook and the user timers' mask in place.
          "fileSystems" =
            builtins.attrNames config.fileSystems != [ "/" ]
            || config.fileSystems."/".device != "/dev/mapper/nails-root"
            || config.fileSystems."/".fsType != "ext4";
          "swapDevices" = config.swapDevices != [ ];
          "specialisation" = config.specialisation != { };
          "system.build.installBootLoader" =
            "${config.system.build.installBootLoader}"
            != "${(options.system.build.type.getSubOptions [ ]).installBootLoader.default}";
          "systemd.shutdown" =
            builtins.attrNames config.systemd.shutdown != [ "nails-power-off" ]
            || "${config.systemd.shutdown.nails-power-off}" != "/usr/local/sbin/nails-init";
          "systemd.user.units.timers.target" = config.systemd.user.units."timers.target".enable;
        };
    in
    {
      nixosConfigurations.volume = configuration;
      # One line per setting that is on or differs, then a last line `end`.
      optionsOn =
        lib.concatMapStrings (name: name + "\n") (
          builtins.attrNames (lib.filterAttrs (_: on: on) mustBeOff)
        )
        + "end\n";
    };
}
