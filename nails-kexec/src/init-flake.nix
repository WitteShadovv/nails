# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# module beside this file, and the check beside it.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      configuration = operator.nixosConfigurations."@NAME@".extendModules {
        modules = [ ./module.nix ];
      };
    in
    {
      nixosConfigurations.volume = configuration;
      optionsOn = import ./check.nix configuration;
    };
}
