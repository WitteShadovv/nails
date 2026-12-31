# The newest NixOS of today with the newest kernel, for the tests at night. So a change in OpenSSH,
# curl, restic or systemd shows here before people get it. The program stays the one of the pin:
#   nix-build second-start -A sessions --arg linux 'import second-start/tests/newest.nix'
import (fetchTarball "https://channels.nixos.org/nixos-unstable/nixexprs.tar.xz") {
  system = "x86_64-linux";
  overlays = [ (new: _: { linuxPackages = new.linuxPackages_latest; }) ];
}
