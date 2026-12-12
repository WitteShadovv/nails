# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# module, the accounts' passwords and the jobs turned off beside this file,
# and the check beside it. `jobs` reads the operator's own configuration.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      own = operator.nixosConfigurations."@NAME@";
      configuration = own.extendModules {
        modules = [
          ./module.nix
          (import ./passwords.nix (import ./accounts.nix))
          (import ./jobs.nix (import ./jobs-list.nix))
        ];
      };
      check = import ./check.nix configuration;
    in
    {
      nixosConfigurations.volume = configuration;
      optionsOn = check.optionsOn;
      accounts = check.accounts;
      jobs = (import ./check.nix own).jobs;
    };
}
