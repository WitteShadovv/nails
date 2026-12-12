# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# module beside this file, and the list of the settings that must be off.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      configuration = operator.nixosConfigurations."@NAME@".extendModules {
        modules = [ ./module.nix ];
      };
      inherit (configuration) config;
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
        };
    in
    {
      nixosConfigurations.volume = configuration;
      # One line per setting that is on, then a last line `end`.
      optionsOn =
        lib.concatMapStrings (name: name + "\n") (
          builtins.attrNames (lib.filterAttrs (_: on: on) mustBeOff)
        )
        + "end\n";
    };
}
