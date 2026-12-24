# Written by `init`: the configuration @NAME@ of the flake in @DIR@, with the
# module, the accounts' passwords, the jobs turned off, the network mode and
# whose identity the network sees (both set to what the volume's settings ask
# for in settings.nix) beside this file, and the check beside it. `jobs` reads
# the operator's own configuration.
{
  inputs.operator.url = "path:@DIR@";
  outputs =
    { operator, ... }:
    let
      settings = import ./settings.nix;
      own = operator.nixosConfigurations."@NAME@";
      configuration = own.extendModules {
        modules = [
          ./module.nix
          (import ./passwords.nix (import ./accounts.nix))
          (import ./jobs.nix (import ./jobs-list.nix))
          ./tor-module.nix
          { nails.network = settings.network; }
          { nails.identity = settings.identity; }
        ];
      };
      check = import ./check.nix configuration settings;
    in
    {
      nixosConfigurations.volume = configuration;
      inherit (check) optionsOn accounts;
      inherit (import ./check.nix own settings) jobs;
    };
}
