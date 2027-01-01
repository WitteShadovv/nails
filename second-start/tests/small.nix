# The small parts alone, with the real restic and pretended services, without an emulator:
#   nix-build second-start -A small && ./result/bin/second-start-small [NUMBER] [NAME...]
# It needs about 3 GB of memory. All of it happens in a view of its own that ends with the test.
{
  pkgs,
  files,
  certs,
}:
pkgs.writeShellApplication {
  name = "second-start-small";
  runtimeInputs = with pkgs; [
    bashInteractive
    coreutils
    curl
    dash
    findutils
    gawk
    gnugrep
    gnused
    gnutar
    gzip
    iproute2
    iptables
    openssh
    openssl
    procps
    python3
    rclone
    restic-rest-server
    util-linux
    zsh
  ];
  text = ''
    # only the real root can test the files that stay online
    [ "$(id -u)" = 0 ] && root="" || root=r
    exec unshare "-''${root}mnp" --fork --mount-proc --kill-child \
      python3 -I ${./small.py} ${files} ${certs} ${./internet.py} ${./..} "$@"
  '';
}
