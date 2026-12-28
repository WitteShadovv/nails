# What stays on the disk of an ordinary NixOS when somebody becomes administrator in one of five
# ways and types the public line? With a real sudo, for bash, zsh and fish as the shell of root.
#   nix-build second-start -A shells
{ pkgs, certs }:
pkgs.testers.runNixOSTest {
  name = "second-start-shells";
  skipTypeCheck = true;
  skipLint = true;
  globalTimeout = 2 * 3600;
  nodes.laptop = { pkgs, ... }: {
    programs.zsh.enable = true;
    programs.fish.enable = true;
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      initialPassword = "normal";
    };
    networking.hosts."127.0.0.1" = [
      "pub.example"
      "l1.example"
    ];
    security.pki.certificateFiles = [ "${certs}/ca.crt" ];
    environment.systemPackages = [ pkgs.python3 ];
    virtualisation.memorySize = 1200;
    virtualisation.cores = 3;
    # on a busy server the emulator needs longer to find its own devices
    boot.kernelParams = [ "systemd.default_device_timeout_sec=1800" ];
  };
  testScript = ''
    CERTS, INTERNET = "${certs}", "${./internet.py}"
  ''
  + builtins.readFile ./shells.py;
}
