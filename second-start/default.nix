# Builds the files that belong on the net and the public line that fetches them.
{
  nixpkgs ? (builtins.fromJSON (builtins.readFile ../flake.lock)).nodes.nixpkgs-stable.locked,
  pkgs ? import (fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/${nixpkgs.rev}.tar.gz";
    sha256 = nixpkgs.narHash;
  }) { system = "x86_64-linux"; },
}:
let
  static = pkgs.pkgsStatic;
  # one file without foreign parts, because it has to run before there is a system
  restic = pkgs.restic.overrideAttrs (o: {
    env = (o.env or { }) // {
      CGO_ENABLED = "0";
    };
    doCheck = false;
    doInstallCheck = false;
    nativeCheckInputs = [ ];
  });
  src = pkgs.lib.fileset.toSource {
    root = ./.;
    fileset = pkgs.lib.fileset.difference ./. (
      pkgs.lib.fileset.unions [
        ./README.md
        ./default.nix
        ./maker
        ./tests
        ./second/words.txt.license
      ]
    );
  };
  programs = static.runCommandCC "second-start-programs" { } ''
    mkdir $out
    for f in wait lock; do $CC -Os -static -o $out/$f ${src}/$f.c; done
  '';
  # The public line for the first file in $out, in four short ones. The link has the 20 signs of the
  # file as its name, a number that begins with 1. maker/number.c makes such a file. Without the ./
  # the last line opens a shell with a history of its own when there is no file
  line = ''
    . ${src}/addresses.sh
    number=$(b2sum -l80 $out/a | head -c20)
    [[ $number =~ ^1[0-9]{19}$ ]] || { echo "$number is no number that begins with 1"; exit 1; }
    printf '%s\n' HISTFILE= 'cd /run' "curl -LO ''${LINKS%% *}/$number" 'sh ./`b2sum 1* -l80`' > $out/line
  '';
  files = pkgs.runCommand "second-start" { inherit src; } ''
    second=t/run/second systemd=t/run/systemd
    mkdir -p $second
    cp ${static.busybox}/bin/busybox ${programs}/wait t/
    install -m 755 $src/power-off.sh t/shutdown
    cp t/busybox ${programs}/lock ${static.libargon2}/bin/argon2 $second/
    cp $src/second/* $src/addresses.sh $src/nixos.sh $src/version.sh $second/
    install -m 755 ${restic}/bin/.restic-wrapped $second/restic
    echo 'exec /run/second/busybox sh /run/second/setup.sh "$@"' > t/run/setup
    put() { install -D -m 644 $src/units/$1 $systemd/$2; }
    put second-start.service system/second-start.service
    put sessions.conf system/systemd-user-sessions.service.d/second-start.conf
    put logind.conf logind.conf.d/second-start.conf
    put sleep.conf sleep.conf.d/second-start.conf
    for kind in system user; do put timers.conf $kind/timer.d/second-start.conf; done
    for end in poweroff reboot; do put patience.conf system/$end.target.d/second-start.conf; done
    chmod -R u+w t
    mkdir $out
    # nothing in here depends on the day or the computer, so everybody gets the same files
    tar -C t --owner=0 --group=0 --numeric-owner --sort=name --mtime=@1 \
      -c busybox run shutdown wait | gzip -n > $out/c
    echo "FINGERPRINT=$(sha256sum < $out/c | cut -c1-64) SIZE=$(stat -c %s $out/c)" > print
    (cd $src; cat version.sh addresses.sh $NIX_BUILD_TOP/print nixos.sh start.sh) \
      > $out/program
    [ $(stat -c %s $out/program) -lt 90000 ] # the first file takes no more than 100000
    cp $src/first.sh $out/a
    ${line}
  '';
in
files
// rec {
  # the same with a maker who exists only in the tests
  signed = import ./tests/signed.nix { inherit pkgs files line; };
  evenings = import ./tests/evenings.nix {
    inherit pkgs;
    files = signed;
  };
  shells = import ./tests/shells.nix {
    inherit pkgs;
    inherit (evenings) certs;
  };
  small = import ./tests/small.nix {
    inherit pkgs;
    files = signed;
    inherit (evenings) certs;
  };
}
