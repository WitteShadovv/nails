# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# module and the accounts' passwords beside this file, and the check beside it.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      configuration = operator.nixosConfigurations."@NAME@".extendModules {
        modules = [
          ./module.nix
          (import ./passwords.nix (import ./accounts.nix))
        ];
      };
      check = import ./check.nix configuration;
    in
    {
      nixosConfigurations.volume = configuration;
      optionsOn = check.optionsOn;
      accounts = check.accounts;
    };
}
