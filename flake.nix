# The tools for work on this repository:   nix develop
# Building needs only plain Nix and takes nothing from here but the pin in flake.lock.
{
  description = "NAILS: your own Linux a second time, for hidden files";
  # second-start/default.nix reads this pin by its name. Another one makes other files for the net
  inputs.nixpkgs-stable.url = "github:NixOS/nixpkgs/nixos-26.11";
  outputs =
    { nixpkgs-stable, ... }:
    let
      pkgs = nixpkgs-stable.legacyPackages.x86_64-linux;
    in
    {
      devShells.x86_64-linux.default = pkgs.mkShellNoCC {
        packages = with pkgs; [
          actionlint
          clippy
          gitleaks
          go
          just
          nixfmt
          openssh
          openssl
          php84
          pre-commit
          python3
          reuse
          ruff
          rustc
          rustfmt
          shellcheck
          zizmor
        ];
      };
    };
}
