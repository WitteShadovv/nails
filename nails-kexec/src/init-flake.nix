# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# modules beside this file (the network mode's always, set to what the
# volume's settings ask for in settings.nix), and the check beside it.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      settings = import ./settings.nix;
      configuration = operator.nixosConfigurations."@NAME@".extendModules {
        modules = [
          ./module.nix
          ./tor-module.nix
          { nails.network = settings.network; }
        ];
      };
    in
    {
      nixosConfigurations.volume = configuration;
      optionsOn = import ./check.nix configuration settings;
    };
}
