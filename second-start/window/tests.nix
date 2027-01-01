# The window (window.rs) in two ways, both beside each other:   nix-build second-start -A window
#   trial   without a real screen. test.py plays the picture memory, the keys and the mouse
#   screen  an emulated laptop with a real Linux, seen from outside by screen.py.
#           In there test.py runs too, because there it is root
{ pkgs, programs }:
let
  inherit (pkgs.linuxPackages) kernel;
  modules = "bochs i8042 atkbd psmouse mousedev uinput vfb";
  initrd =
    pkgs.runCommand "second-start-window-initrd"
      {
        nativeBuildInputs = with pkgs; [
          kmod
          cpio
          xz
        ];
        init = ''
          #!/busybox sh
          /busybox mkdir -p /bin /proc /sys /dev /tmp; /busybox --install -s /bin; export PATH=/bin
          mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
          mkdir -p /dev/pts /dev/shm; mount -t devpts x /dev/pts; mount -t tmpfs t /dev/shm
          while read -r m; do case $m in vfb.ko|bochs.ko) ;; *) insmod /mods/$m ;; esac; done < /order
          stty -echo < /dev/ttyS0; echo READY > /dev/ttyS0; exec sh /dev/ttyS0 < /dev/null > /dev/ttyS0 2>&1
        '';
        passAsFile = [ "init" ];
      }
      ''
        mkdir -p r/mods r/nix/store
        cp ${pkgs.pkgsStatic.busybox}/bin/busybox ${programs}/window r/
        cp ${./test.py} r/window.py; cp ${./window.sh} r/window.sh; cp ${../second/before-login.sh} r/login.sh; cp ${../second/save-as-person.sh} r/last.sh; cp ${../power-off.sh} r/off.sh; install -m 755 $initPath r/init
        cp -r $(cat ${pkgs.closureInfo { rootPaths = [ pkgs.python3 ]; }}/store-paths) r/nix/store/
        modprobe -d ${kernel.modules or kernel} -S ${kernel.modDirVersion} --show-depends -a ${modules} |
          awk '$1 == "insmod" && !seen[$2]++ {print $2}' | while read -r m; do
          n=$(basename "$m" .xz); xz -dc "$m" > "r/mods/$n"; echo "$n"; done > r/order
        (cd r; find . | cpio -o -H newc --quiet) | gzip -1 > $out
      '';
  # nobody may look into the window, only who has all rights over his own processes
  python = "${pkgs.util-linux}/bin/unshare --map-current-user --keep-caps ${pkgs.python3}/bin/python3 -uI";
  parts = {
    inherit programs initrd;
    trial = pkgs.runCommand "second-start-window-trial" { } ''
      ${python} ${./test.py} ${programs}/window | tee $out
    '';
    screen =
      pkgs.runCommand "second-start-window-screen"
        {
          nativeBuildInputs = [ pkgs.qemu_test ];
          requiredSystemFeatures = [ ];
        }
        ''
          cp ${./test.py} window.py; cp ${./screen.py} screen.py; mkdir $out
          ${python} screen.py ${programs}/window ${kernel}/bzImage ${initrd} ${pkgs.python3} $out \
            > $out/said 2>&1 || :
          tail -n 40 $out/said; tail -n1 $out/said | grep '^ALL GOOD'
        '';
  };
in
pkgs.linkFarm "second-start-window" parts // parts
