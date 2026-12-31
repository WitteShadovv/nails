# Builds the files that belong on the net and the public line that fetches them.
{
  nixpkgs ? (builtins.fromJSON (builtins.readFile ../flake.lock)).nodes.nixpkgs-stable.locked,
  pkgs ? import (fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/${nixpkgs.rev}.tar.gz";
    sha256 = nixpkgs.narHash;
  }) { system = "x86_64-linux"; },
  # the Linux that the tests run on, see tests/newest.nix. The program is always built with pkgs
  linux ? pkgs,
}:
let
  static = pkgs.pkgsStatic;
  # one file without foreign parts, because it has to run before there is a system
  restic = pkgs.restic.overrideAttrs (o: {
    env = (o.env or { }) // {
      CGO_ENABLED = "0";
    };
    # It knows clouds with WebDAV too, see dav.go.
    # Without the storages that nobody can choose here, they are three quarters of the program. The
    # files that restic shows give errors after 20 to 40 seconds, their names never run out, a save
    # knows them under a new name, and it ends when one of them can not be read, see online.go. A file
    # with an unknown piece does not keep the others away. Our key is random already, so restic does not
    # work half a second for it at every start. If one of these does not fit any more, the building stops
    preBuild = ''
      chmod -R u+w vendor; cp ${./online.go} internal/archiver/online.go; cp ${./dav.go} internal/backend/rest/dav.go
      new() { substituteInPlace $1 --replace-fail "$2" "$3"; }
      sed -i -E '/azure|b2|gs|rclone|s3|sftp|swift/d' internal/backend/all/all.go
      new internal/backend/rest/rest.go 'Transport: rt}' 'Transport: either(rt, cfg.URL)}'
      new internal/global/global.go '15*time.Minute' gopts.StuckRequestTimeout
      new internal/repository/key.go '500 * time.Millisecond' time.Millisecond
      new internal/backend/retry/backend_retry.go '= time.Hour' '= 20 * time.Second'
      new vendor/github.com/anacrolix/fuse/fs/serve.go '1 * time.Minute' '1000 * time.Hour'
      new internal/restorer/filerestorer.go "// repository index is messed up, can't do anything" \
        'if r.sanitizeError(file, err) == nil { continue }'
      new internal/fuse/file.go 'blockSize - 1) / blockSize' 'blockSize - 1) / blockSize | 1'
      new internal/archiver/archiver.go 'if previous != nil && !fileChanged(fi, previous, arch.ChangeIgnoreFlags) {' \
        'if previous = arch.known(ctx, target, fi, previous); previous != nil {'
      # "No such list" (404) means an empty one only where no config is. Else one such answer in the
      # middle of the tidying deletes all. For the same reason it never tidies where it sees no save
      new internal/backend/rest/rest.go '!strings.HasPrefix(resp.Header.Get("Server"), "rclone/")' \
        '_, err := b.Stat(ctx, backend.Handle{Type: backend.ConfigFile}); b.IsNotExist(err)'
      # A cloud can be over its limit. Then deleting goes on without a lock of its own, those of others count
      new cmd/restic/lock.go '}, printer.E)' '}, printer.E)
        if err != nil && exclusive && strings.Contains(err.Error(), "(507)") {
          unlock, err = func() {}, nil
        }'
      new cmd/restic/lock.go 'import (' 'import (
        "strings"'
      # "prune" writes one new list of all pieces before it deletes, and a full place has no room for that.
      # So with "unlimited" it leaves the lists alone that name nothing of what goes. And the pieces that
      # nobody needs go first when they are bigger than all lists. If it is cut off then, "check" after
      # the next save finds that a list names pieces that are gone
      new internal/repository/prune.go 'if len(plan.ignorePacks) == 0 {' \
        'if plan.opts.MaxUnusedBytes(0) > 0 {
          index.Full = func(*index.Index) bool { return true }
          var lists uint64
          count := func(_ restic.ID, size int64) error { lists += uint64(size); return nil }
          if repo.List(ctx, restic.IndexFile, count) == nil && plan.stats.Size.Remove > lists {
            _ = deleteFiles(ctx, true, &internalRepository{repo}, plan.removePacks, restic.PackFile, printer)
            plan.ignorePacks.Merge(plan.removePacks)
            plan.removePacks = nil
          }
        }
        if len(plan.ignorePacks) == 0 {'
      new cmd/restic/cmd_prune.go 'return errors.Fatalf("failed loading snapshot: %v", err)' \
        'return errors.Fatalf("failed loading snapshot: %v", err)
        }
        if len(snapshotTrees) == 0 {
          return errors.Fatal("there is no save")'
      # one spoilt save does not hide all others. The page before the login shows the date of what opens
      new internal/data/snapshot_find.go 'return errors.Errorf("Error loading snapshot %v: %v", id.Str(), err)' \
        'if errors.Is(err, restic.ErrInvalidData) {
          return nil
        }
        return errors.Errorf("Error loading snapshot %v: %v", id.Str(), err)'
      # it writes the names of the laptop and of the person in the open, so they get others
      new internal/repository/key.go 'password, "", "", nil)' 'password, "root", "home", nil)'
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
        ./LOSSES.md
        ./NEW-WORDS.md
        ./README.md
        ./WHEN-NOTHING-COMES.md
        ./dav.go
        ./default.nix
        ./links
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
  # 24 letters that are words. maker/words.c makes such a file. The last line needs only the first word,
  # here four letters when it is none of the list. "sudo -i" and "sh" come before them
  line = ''
    words=$(b2sum -l96 < $out/a | head -c24 | tr 0-9 l-u)
    first=$(awk -v w=$words 'index(w, $0) == 1 && length > length(f) {f = $0}
      END {print f ? f : substr(w, 1, 4)}' ${./maker/public-words.txt})
    printf '%s\n' 'export HISTFILE=' "cd /run && curl -qsO https://nails.run/$words" \
      "b2sum -l96 $first* | tr 0-9 l-u | xargs -L1 sh" > $out/line
  '';
  files = pkgs.runCommand "second-start" { inherit src; } ''
    second=t/run/second systemd=t/run/systemd
    mkdir -p $second
    cp ${static.busybox}/bin/busybox ${programs}/wait t/
    install -m 755 $src/power-off.sh t/shutdown
    # systemd starts these two with the signal blocked that "wait" of the shell needs, so it never ends
    ! grep -n '^[^#]*\bwait\b' $src/power-off.sh $src/empty.sh || exit 1
    ln t/busybox $second/ # the same file twice, and it lies in there once
    cp ${programs}/lock ${static.libargon2}/bin/argon2 $second/
    cp $src/second/* $src/addresses.sh $src/version.sh $second/
    cp ${the_window}/* $second/ # without this line all is text, see window/default.nix
    install -m 755 ${restic}/bin/.restic-wrapped $second/restic
    install -D ${fuse}/bin/fusermount3 $second/bin/fusermount3
    echo 'exec /run/second/busybox sh /run/second/setup.sh "$@"' > t/run/setup
    # systemd goes on with this one after all else, just before the laptop goes off. Every Linux would
    # put its own there. In system.control the name counts more than in /etc
    install -D -m 755 $src/empty.sh t/run/initramfs/shutdown
    mkdir -p $systemd/system.control
    for s in generate-shutdown-ramfs mkinitcpio-generate-shutdown-ramfs dracut-shutdown; do
      ln -s /dev/null $systemd/system.control/$s.service; done
    put() { install -D -m 644 $src/units/$1 $systemd/$2; }
    for s in second-start second-start-last; do put $s.service system/$s.service; done
    put sessions.conf system/systemd-user-sessions.service.d/second-start.conf
    # the programs of a person that systemd starts, with "linger" also without a login
    put sessions.conf system/user@.service.d/second-start.conf
    put logind.conf logind.conf.d/second-start.conf
    put sleep.conf sleep.conf.d/second-start.conf
    put home.conf system/home-.mount.d/second-start.conf # it stays until the last save is done
    for kind in system user; do put timers.conf $kind/timer.d/second-start.conf; done
    put services.conf system/service.d/second-start.conf
    # The logins, the save, and what mounts a folder for everybody. The crash service of Linux 6.19 and
    # newer starts again without end when it can't write its setting
    for s in user-runtime-dir@ display-manager getty@ serial-getty@ kmsconvt@ udisks2 \
      systemd-coredump-register second-start second-start-save second-start-last; do
      install -D -m 644 /dev/null $systemd/system/$s.service.d/second-start.conf
    done
    for end in poweroff reboot; do
      put patience.conf system/$end.target.d/second-start.conf
      # a start picture (Plymouth) would lie over the screen of the last save, so it rests like a timer
      put timers.conf system/plymouth-$end.service.d/second-start.conf
    done
    # what the normal system wants to mount or to open at its start (fstab, crypttab) rests. It would wait
    # for disks that are closed
    mkdir $systemd/system-generators
    for g in systemd-fstab-generator systemd-cryptsetup-generator zram-generator; do
      ln -s /dev/null $systemd/system-generators/$g; done
    chmod -R u+w t
    mkdir $out
    # nothing in here depends on the day or the computer, so everybody gets the same files
    tar -C t --owner=0 --group=0 --numeric-owner --sort=name --mtime=@1 \
      -c busybox run shutdown wait | gzip -n > $out/c
    echo "FINGERPRINT=$(sha256sum < $out/c | cut -c1-64) SIZE=$(stat -c %s $out/c)" > print
    echo "NAME=$(b2sum -l96 < $src/first.sh | head -c24 | tr 0-9 l-u) # of the first file" >> print
    (cd $src; cat version.sh addresses.sh $NIX_BUILD_TOP/print start.sh) > $out/program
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
    pkgs = linux;
    files = signed;
  };
  stories = pkgs.lib.genAttrs [ "zsh" "fish" "change" "nothing" "gone" "vpn" ] (
    story:
    import ./tests/sessions.nix {
      inherit story;
      pkgs = linux;
      files = signed;
    }
  );
  # the sessions on Arch, Fedora and Debian. ./result/bin/second-start-laptop NAME
  laptop = import ./tests/laptop.nix {
    pkgs = linux;
    sessions = import ./tests/sessions.nix {
      pkgs = linux;
      files = signed;
      other = true;
    };
  };
  lock = import ./tests/lock.nix {
    inherit programs;
    pkgs = linux;
  };
  window = import ./window/tests.nix {
    pkgs = linux;
    programs = the_window;
  };
  shells = import ./tests/shells.nix {
    pkgs = linux;
    inherit (sessions) certs;
  };
  # the tools in maker/ with throwaway keys. ./result/bin/second-start-maker [NAME...]
  maker = import ./tests/maker.nix { pkgs = linux; };
  # the link service with a real PHP. ./result/bin/second-start-links [NAME...]
  links = import ./tests/links.nix { pkgs = linux; };
  small = import ./tests/small.nix {
    pkgs = linux;
    files = signed;
    inherit (sessions) certs;
  };
}
