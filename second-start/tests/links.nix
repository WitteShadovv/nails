# The link service in the PHP of an ordinary web host, on 127.0.0.1 and without root:
#   nix-build second-start -A links && ./result/bin/second-start-links [NAME...]
{ pkgs }:
pkgs.writeShellApplication {
  name = "second-start-links";
  runtimeInputs = with pkgs; [
    coreutils
    curl
    gnugrep
    gnused
    php84
    python3
    busybox # the last one, so only its sh is taken
  ];
  text = ''
    exec python3 -I ${./links.py} ${../.} "$@"
  '';
}
