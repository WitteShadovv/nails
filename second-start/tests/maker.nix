# The tools in maker/ with throwaway keys.
{ pkgs }:
pkgs.writeShellApplication {
  name = "second-start-maker";
  runtimeInputs = with pkgs; [
    bashInteractive
    coreutils
    dash
    gcc
    gnugrep
    gnused
    openssh
    python3
    util-linux
    busybox # the last one, so only its sh is taken
  ];
  text = ''
    exec unshare -rmp --fork --mount-proc --kill-child python3 -I ${./maker.py} ${../.} "$@"
  '';
}
