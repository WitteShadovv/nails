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
    # The files that restic shows give errors after 20 to 40 seconds, their names never run out, a
    # save knows them under a new name, and it ends when one of them can not be read, see online.go.
    # If one of these does not fit any more, the building stops
    preBuild = ''
      chmod -R u+w vendor; cp ${./online.go} internal/archiver/online.go
      new() { substituteInPlace $1 --replace-fail "$2" "$3"; }
      new internal/global/global.go '15*time.Minute' gopts.StuckRequestTimeout
      new internal/backend/retry/backend_retry.go '= time.Hour' '= 20 * time.Second'
      new vendor/github.com/anacrolix/fuse/fs/serve.go '1 * time.Minute' '1000 * time.Hour'
      new internal/fuse/file.go 'blockSize - 1) / blockSize' 'blockSize - 1) / blockSize | 1'
      new internal/archiver/archiver.go 'if previous != nil && !fileChanged(fi, previous, arch.ChangeIgnoreFlags) {' \
        'if previous = arch.known(ctx, target, fi, previous); previous != nil {'
      new cmd/restic/cmd_backup.go 'errors.IsFatal(err) {' '(errors.IsFatal(err) || archiver.Lost(item, err)) {'
    '';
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
        ./online.go
        ./tests
        ./second/words.txt.license
      ]
    );
  };
  # restic shows a save with it. Without the old list of mounts (mtab) it needs no "mount" of the Nix
  # store, a laptop has another one there
  fuse = static.fuse3.overrideAttrs {
    postPatch = "sed -i '1i #define IGNORE_MTAB' lib/mount_util.c";
  };
  rust.nativeBuildInputs = [ static.buildPackages.rustc ];
  programs = static.runCommandCC "second-start-programs" rust ''
    cp ${./wait.rs} wait.rs; cp ${./lock.rs} lock.rs # short names, because they stand in the programs
    for f in wait lock; do
      rustc --edition 2024 --target x86_64-unknown-linux-musl -C linker=$CC -C opt-level=z -C lto \
        -C panic=abort -C strip=symbols --out-dir $out $f.rs
    done
  '';
  the_window = import ./window { inherit pkgs static; };
  # The public lines for the first file in $out. Its name on the net has the fingerprint of the file,
  # 24 letters that are words. maker/words.c makes such a file. "sudo -i" and "sh" come before them
  line = ''
    words=$(b2sum -l96 < $out/a | head -c24 | tr 0-9 l-u)
    printf '%s\n' 'export HISTFILE=' "cd /run&&a=$words" 'rm -f $a;curl -qsm25 https://nails.run/$a>$a' \
      'b2sum -l96<$a|tr 0-9 l-u|xargs sh' > $out/line
  '';
  files = pkgs.runCommand "second-start" { inherit src; } ''
    second=t/run/second systemd=t/run/systemd
    mkdir -p $second
    cp ${static.busybox}/bin/busybox ${programs}/wait t/
    install -m 755 $src/power-off.sh t/shutdown
    cp t/busybox ${programs}/lock ${static.libargon2}/bin/argon2 $second/
    cp $src/second/* $src/addresses.sh $src/version.sh $second/
    cp $src/linux/nixos.sh $second/linux.sh
    cp ${the_window}/* $second/ # without this line all is text, see window/default.nix
    install -m 755 ${restic}/bin/.restic-wrapped $second/restic
    install -D ${fuse}/bin/fusermount3 $second/bin/fusermount3
    echo 'exec /run/second/busybox sh /run/second/setup.sh "$@"' > t/run/setup
    put() { install -D -m 644 $src/units/$1 $systemd/$2; }
    put second-start.service system/second-start.service
    put sessions.conf system/systemd-user-sessions.service.d/second-start.conf
    put logind.conf logind.conf.d/second-start.conf
    put sleep.conf sleep.conf.d/second-start.conf
    put home.conf system/home-.mount.d/second-start.conf # it stays until the last save is done
    for kind in system user; do put timers.conf $kind/timer.d/second-start.conf; done
    put services.conf system/service.d/second-start.conf
    # the logins, the save, and what mounts a folder for everybody
    for s in user@ user-runtime-dir@ display-manager getty@ serial-getty@ kmsconvt@ udisks2 \
      second-start second-start-save; do
      install -D -m 644 /dev/null $systemd/system/$s.service.d/second-start.conf
    done
    for end in poweroff reboot; do
      put patience.conf system/$end.target.d/second-start.conf
      # a start picture (Plymouth) would lie over the screen of the last save, so it rests like a timer
      put timers.conf system/plymouth-$end.service.d/second-start.conf
    done
    chmod -R u+w t
    mkdir $out
    # nothing in here depends on the day or the computer, so everybody gets the same files
    tar -C t --owner=0 --group=0 --numeric-owner --sort=name --mtime=@1 \
      -c busybox run shutdown wait | gzip -n > $out/c
    echo "FINGERPRINT=$(sha256sum < $out/c | cut -c1-64) SIZE=$(stat -c %s $out/c)" > print
    echo "NAME=$(b2sum -l96 < $src/first.sh | head -c24 | tr 0-9 l-u) # of the first file" >> print
    (cd $src; cat version.sh addresses.sh $NIX_BUILD_TOP/print linux/nixos.sh start.sh) \
      > $out/program
    # the first file takes no more than 100000. Two signatures are 11000 of it, and 21000 when the
    # keys are of the stronger kind one day
    [ $(stat -c %s $out/program) -lt 79000 ]
    cp $src/first.sh $out/a
    ${line}
  '';
in
files
// rec {
  # the same with a maker who exists only in the tests
  signed = import ./tests/signed.nix { inherit pkgs files line; };
  sessions = import ./tests/sessions.nix {
    inherit pkgs;
    files = signed;
  };
  stories = pkgs.lib.genAttrs [ "zsh" "fish" "change" "nothing" "gone" ] (
    story:
    import ./tests/sessions.nix {
      inherit pkgs story;
      files = signed;
    }
  );
  lock = import ./tests/lock.nix { inherit pkgs programs; };
  window = import ./window/tests.nix {
    inherit pkgs;
    programs = the_window;
  };
  shells = import ./tests/shells.nix {
    inherit pkgs;
    inherit (sessions) certs;
  };
  # the tools in maker/ with throwaway keys. ./result/bin/second-start-maker [NAME...]
  maker = import ./tests/maker.nix { inherit pkgs; };
  small = import ./tests/small.nix {
    inherit pkgs;
    files = signed;
    inherit (sessions) certs;
  };
}
