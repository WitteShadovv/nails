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
  restic = pkgs.restic.overrideAttrs {
    # It knows clouds with WebDAV too, see dav.go.
    # Without the storages that nobody can choose here, they are three quarters of the program. The
    # files that restic shows give errors after 20 to 40 seconds, their names never run out, a save
    # knows them under a new name, and it ends when one of them can not be read, see online.go. A file
    # with an unknown piece does not keep the others away. Our key is random already, so restic does not
    # work half a second for it at every start. If one of these does not fit any more, the building stops
    preBuild = ''
      export CGO_ENABLED=0 # one file without foreign parts, because it has to run before there is a system
      chmod -R u+w vendor; cp ${./online.go} internal/archiver/online.go; cp ${./dav.go} internal/backend/rest/dav.go
      new() { substituteInPlace $1 --replace-fail "$2" "$3"; }
      sed -i -E '/azure|b2|gs|rclone|s3|sftp|swift/d' internal/backend/all/all.go
      new internal/backend/rest/rest.go 'Transport: rt}' 'Transport: either(rt, cfg.URL)}'
      new internal/global/global.go '15*time.Minute' gopts.StuckRequestTimeout
      new internal/repository/key.go '500 * time.Millisecond' '20 * time.Millisecond'
      new internal/backend/retry/backend_retry.go '= time.Hour' '= 20 * time.Second'
      new vendor/github.com/anacrolix/fuse/fs/serve.go '1 * time.Minute' '1000 * time.Hour'
      # root can show a save without the helper of the system (fusermount3), which AppArmor lets mount only in some folders
      new vendor/github.com/anacrolix/fuse/mount_linux.go 'close(ready)' 'close(ready)
        fusefd, _ = os.OpenFile("/dev/fuse", os.O_RDWR, 0)
        return fusefd, "", nil, syscall.Mount("restic", dir, "fuse", 7, fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0", fusefd.Fd()))'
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
  };
  # Only the part of Tor that asks. Without the one that carries the connections of others
  tor = static.stdenv.mkDerivation {
    inherit (pkgs.tor) pname version src;
    nativeBuildInputs = [ static.buildPackages.pkg-config ];
    buildInputs = with static; [
      libevent
      openssl
      zlib
    ];
    configureFlags = map (x: "--disable-${x}") (
      pkgs.lib.splitString " " "asciidoc lzma module-dirauth module-relay seccomp systemd unittests zstd"
    );
    enableParallelBuilding = true;
  };
  nft = static.nftables.override { withCli = false; }; # it tells Linux what has to go to Tor
  programs = static.runCommandCC "second-start-programs" { } ''
    # short names, because they stand in the programs
    cp ${./wait.rs} wait.rs; cp ${./lock.rs} lock.rs; cp ${./window/window.rs} window.rs
    export LETTERS=${import ./window { inherit pkgs; }} WORDS=${./second/words.txt}
    for f in wait lock window; do
      ${static.buildPackages.rustc}/bin/rustc --edition 2024 --target x86_64-unknown-linux-musl -C linker=$CC \
        -C opt-level=3 -C lto -C panic=abort -C strip=symbols --out-dir $out $f.rs
    done
  '';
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
  files = pkgs.runCommand "second-start" { } ''
    second=t/run/second systemd=t/run/systemd
    mkdir -p $second
    cp ${static.busybox}/bin/busybox ${programs}/wait t/
    install -m 755 ${./power-off.sh} t/shutdown
    # systemd starts these two with the signal blocked that "wait" of the shell needs, so it never ends
    ! grep -n '^[^#]*\bwait\b' ${./power-off.sh} ${./empty.sh} || exit 1
    ln t/busybox $second/ # the same file twice, and it lies in there once
    cp ${programs}/{lock,window} ${static.libargon2}/bin/argon2 $second/
    cp ${./second}/{*.sh,words.txt,torrc,tor.nft} $second/
    cp ${./addresses.sh} $second/addresses.sh; cp ${./version.sh} $second/version.sh
    cp ${./window/window.sh} $second/window.sh # without this line all is text, see window/default.nix
    install -m 755 ${restic}/bin/.restic-wrapped $second/restic
    # nothing in our files depends on the day or the computer, so everybody gets the same ones
    pack() { tar --owner=0 --group=0 --numeric-owner --sort=name --mtime=@1 -c "$@" | gzip -n; }
    mkdir $out t2; install -m 755 ${tor}/bin/tor ${nft}/bin/nft t2
    pack -C t2 tor nft > $out/t; sha256sum < $out/t > $second/t.sum # only who wants Tor fetches it
    echo 'exec /run/second/busybox sh /run/second/setup.sh "$@"' > t/run/setup
    # systemd goes on with this one after all else, just before the laptop goes off. Every Linux would
    # put its own there. In system.control the name counts more than in /etc
    install -D -m 755 ${./empty.sh} t/run/initramfs/shutdown
    mkdir -p $systemd/{system.control,system-generators} # an empty file there switches the real one off
    touch $systemd/system.control/{{,mkinitcpio-}generate-shutdown-ramfs,dracut-shutdown,finalrd}.service
    # after sleep the disks could open again
    for s in suspend hibernate hybrid-sleep suspend-then-hibernate; do touch $systemd/system.control/{$s.target,systemd-$s.service}; done
    units=${./units}
    install -D -m 644 -t $systemd/system $units/second-start*.service
    put() { for u in "''${@:2}"; do install -D -m 644 $1 $systemd/$u.d/second-start.conf; done; }
    # the second one is what systemd starts of a person, with "linger" also without a login
    put $units/sessions.conf system/{systemd-user-sessions,user@,display-manager}.service
    # by its name it comes last there, so no file of the laptop wins (Debian gives each line of the log to syslog)
    for s in system logind coredump journald; do
      install -D -m 644 $units/$s.conf $systemd/$s.conf.d/zz-second-start.conf; done
    # A folder that the normal system mounts in the home would hide the hidden files, and no save would have them. A
    # start picture (Plymouth) and the welcome of Ubuntu would lie over our screens. KDE (discover) would fetch the
    # lists of all updates into memory, and Ubuntu (apport, whoopsie) would send the memory of a crashed program away.
    # kdump could only show an error, and on Fedora it would build a start system in memory for that, see power-off.sh
    put $units/rests.conf {system,user}/timer system/{home-.{mount,automount},plymouth-{start,poweroff,reboot}.service} \
      system/{cron,crond,cronie,fcron,atd,rsyslog,auditd,unattended-upgrades,kdump,kdump-tools}.service \
      system/{apport-autoreport,whoopsie}.{path,service} \
      user/{gnome-initial-setup-first-login,app-org.kde.discover.notifier@autostart}.service
    put $units/patience.conf system/{poweroff,reboot,halt}.target
    put $units/services.conf system/service
    # The logins (on some Linuxes ly and xdm are no display-manager), the save, and what mounts a folder for
    # everybody. The crash service of Linux 6.19 and newer starts again without end when it can't write its setting
    put /dev/null system/{user-runtime-dir@,getty@,serial-getty@,kmsconvt@,ly@,ly-kmsconvt@,xdm,udisks2}.service \
      system/{systemd-coredump-register,systemd-journald,second-start{,-save,-last}}.service
    # both files count there, and the one whose name comes later wins
    for s in nix-daemon packagekit dnf5daemon-server flatpak-system-helper docker snapd; do
      install -D -m 644 $units/person.conf $systemd/system/$s.service.d/second-tor.conf; done
    # what the normal system wants to mount or to open at its start (fstab, crypttab) rests. It would wait
    # for disks that are closed
    touch $systemd/system-generators/{systemd-fstab-generator,systemd-cryptsetup-generator,zram-generator}
    pack -C t busybox run shutdown wait > $out/c
    echo "FINGERPRINT=$(sha256sum < $out/c | cut -c1-64) SIZE=$(stat -c %s $out/c)" > print
    echo "NAME=$(b2sum -l96 < ${./first.sh} | head -c24 | tr 0-9 l-u) # of the first file" >> print
    cat ${./version.sh} ${./addresses.sh} print ${./start.sh} > $out/program
    # the first file takes no more than 100000. Two signatures are 11000 of it, and 21000 when the
    # keys are of the stronger kind one day
    [ $(stat -c %s $out/program) -lt 79000 ]
    cp ${./first.sh} $out/a
    ${line}
  '';
in
files
// import ./tests {
  inherit files line programs;
  build = pkgs;
  pkgs = linux;
}
