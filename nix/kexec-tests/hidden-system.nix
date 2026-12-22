# The hidden NixOS system of the kexec harness: hidden-module.nix with the
# test driver's backdoor (test-instrumentation.nix, which needs no
# qemu-vm.nix: the hidden system runs from its own volume, never from the
# host's store), the probe and the tools of the breach phase. Its ext4 image
# holds the system's closure, the profile link the configuration's init line
# names, nails-init (and, given one, nails-kexec) at /usr/local/sbin, and the
# /etc links the system's first
# activation would make for the power-off hook the configuration names: an
# installed hidden root has them, and nails-init compares the hook with
# itself before the hidden system ever runs.
{
  pkgs,
  nixpkgs,
  # "lts" or "newest".
  kernel,
  # A package with bin/nails-init.
  init,
  # A package with bin/nails-kexec, installed beside nails-init as an
  # installed hidden root has it, or null.
  kexec ? null,
  probe,
  # The network mode the system is built with (tor-module.nix): "tor" for
  # the network cell N1, "none" for every other cell.
  network ? "none",
}:
let
  inherit (pkgs) lib;
  kernelPackages =
    {
      lts = pkgs.linuxPackages_6_12;
      newest = pkgs.linuxPackages_latest;
    }
    .${kernel};

  # The lid cell's switch (fence.py, end-lid): a uinput device with SW_LID,
  # closed as soon as it exists, as a docked laptop's lid is at boot;
  # SIGUSR2 opens it, SIGUSR1 closes it. Its process id goes to /run.
  lidSwitch = pkgs.writeScriptBin "kexec-lid" ''
    #!${pkgs.python3}/bin/python3
    import fcntl
    import os
    import signal
    import struct

    UI_SET_EVBIT = 0x40045564
    UI_SET_SWBIT = 0x4004556D
    UI_DEV_SETUP = 0x405C5503
    UI_DEV_CREATE = 0x5501
    EV_SYN, EV_SW, SW_LID, BUS_VIRTUAL = 0, 5, 0, 6

    os.system("modprobe uinput")
    fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
    fcntl.ioctl(fd, UI_SET_EVBIT, EV_SW)
    fcntl.ioctl(fd, UI_SET_SWBIT, SW_LID)
    fcntl.ioctl(
        fd, UI_DEV_SETUP, struct.pack("<HHHH80sI", BUS_VIRTUAL, 1, 1, 1, b"Lid Switch", 0)
    )
    fcntl.ioctl(fd, UI_DEV_CREATE)


    def emit(value):
        for kind, code, val in ((EV_SW, SW_LID, value), (EV_SYN, 0, 0)):
            os.write(fd, struct.pack("<qqHHi", 0, 0, kind, code, val))


    emit(1)
    signal.signal(signal.SIGUSR1, lambda *_: emit(1))
    signal.signal(signal.SIGUSR2, lambda *_: emit(0))
    with open("/run/kexec-lid.pid", "w") as pid:
        pid.write(f"{os.getpid()}\n")
    while True:
        signal.pause()
  '';

  system = import (nixpkgs + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [
      ../../nails-kexec/src/hidden-module.nix
      # Without nails-kexec in the image the listener could not start, and
      # its unit would power the guest off: the image without one has none.
      (pkgs.lib.mkIf (kexec == null) {
        systemd.services.nails-endings.enable = pkgs.lib.mkOverride 0 false;
      })
      ../../nails-kexec/src/tor-module.nix
      (nixpkgs + "/nixos/modules/testing/test-instrumentation.nix")
      (nixpkgs + "/nixos/modules/profiles/qemu-guest.nix")
      {
        nixpkgs.pkgs = pkgs;
        boot.kernelPackages = kernelPackages;
        system.stateVersion = "26.05";
        networking.hostName = "hidden";
        # USBGuard with one rule only, so every other device the rule set
        # judges is blocked: the USB cells' volume disk lives only by the
        # rule hidden-module.nix adds for it. The rule lets the fence cells'
        # late USB decoy disk (serial "late", kexec-fence-f4) reach the
        # kernel, so the fence is what denies it there, not USBGuard. The
        # rule file is NixOS's default, one the daemon may write, so the
        # cells can check that a rule added over IPC lands in it
        # (py/nails_kexec/usbguard.py).
        services.usbguard.enable = true;
        systemd.tmpfiles.rules = [
          ''f /var/lib/usbguard/rules.conf 0600 root root - allow id 46f4:0001 serial "late"\n''
        ];
        documentation.enable = false;
        nix.enable = false;
        nails.network = network;
        # The network cells' probe sends ICMP echoes as every user.
        boot.kernel.sysctl."net.ipv4.ping_group_range" = "0 2147483647";
        environment.systemPackages = [
          probe
          lidSwitch
          pkgs.bpftools
          pkgs.util-linux
        ];
      }
      # Jobs a hidden root may inherit, each of which would leave a marker:
      # a cron job, a system timer and a timer of a lingering user's
      # manager. The session's posture must keep every one from running.
      # And a unit whose stop never ends, which only the cell that tests a
      # hung power-off starts, and an NFS server of the guest's own, which
      # only the cells that end with a hung mount start (fence.py).
      # The tor mode's cell: one directory authority and one fallback at an
      # address QEMU's restricted network never answers, so tor never
      # bootstraps and the whole run is the state "tor is starting".
      (lib.mkIf (network == "tor") {
        services.tor.settings = {
          DirAuthority = "nailstest orport=9001 no-v2 v3ident=0123456789ABCDEF0123456789ABCDEF01234567 203.0.113.10:9030 89ABCDEF0123456789ABCDEF0123456789ABCDEF";
          FallbackDir = "203.0.113.10:9030 orport=9001 id=89ABCDEF0123456789ABCDEF0123456789ABCDEF";
        };
      })
      (
        { pkgs, lib, ... }:
        {
          services.nfs.server = {
            enable = true;
            exports = "/run/kexec-nfs-export 127.0.0.1(rw,no_root_squash,insecure,no_subtree_check,fsid=1)";
          };
          systemd.services.nfs-server.wantedBy = lib.mkForce [ ];
          environment.systemPackages = [ pkgs.nftables ];
          services.cron = {
            enable = true;
            systemCronJobs = [ "* * * * * root touch /root/kexec-marker-cron" ];
          };
          # uid 1000: the one user the tor mode sends through tor.
          users.users.kexec = {
            isNormalUser = true;
            uid = 1000;
            linger = true;
          };
          systemd = {
            timers.kexec-marker = {
              wantedBy = [ "timers.target" ];
              timerConfig = {
                OnBootSec = "5s";
                OnUnitActiveSec = "5s";
              };
            };
            services.kexec-marker = {
              serviceConfig.Type = "oneshot";
              script = "touch /root/kexec-marker-system";
            };
            user.timers.kexec-marker-user = {
              wantedBy = [ "timers.target" ];
              timerConfig = {
                OnBootSec = "5s";
                OnUnitActiveSec = "5s";
              };
            };
            user.services.kexec-marker-user = {
              serviceConfig.Type = "oneshot";
              script = "touch $HOME/kexec-marker-user";
            };
            services.kexec-stuck.serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = "${pkgs.coreutils}/bin/true";
              ExecStop = "${pkgs.coreutils}/bin/sleep infinity";
              TimeoutStopSec = "infinity";
            };
          };
        }
      )
    ];
  };
  inherit (system.config.system.build) toplevel;
  modulesDir = "${system.config.system.modulesTree}/lib/modules/${system.config.boot.kernelPackages.kernel.modDirVersion}";

  # Decompressed copies of the modules the command line keeps from loading,
  # which the probe loads in the session (its finit op): each must answer
  # EPERM. The build fails when the kernel has one of them other than as a
  # module, so no row of the attack table drops out unseen.
  blacklisted =
    pkgs.runCommand "kexec-blacklisted-${kernel}"
      {
        nativeBuildInputs = [
          pkgs.xz
          pkgs.zstd
        ];
      }
      ''
        mkdir -p $out
        for name in nouveau firmware_attributes_class gsmi nvme vmd; do
          path=$(grep -E "/$name\.ko(\.xz|\.zst)?:" ${modulesDir}/modules.dep | cut -d: -f1)
          if [ -z "$path" ]; then
            echo "the kernel has no module $name" >&2
            exit 1
          fi
          case "$path" in
            *.xz) xz -dc ${modulesDir}/$path > $out/$name.ko ;;
            *.zst) zstd -qdc ${modulesDir}/$path > $out/$name.ko ;;
            *) cp ${modulesDir}/$path $out/$name.ko ;;
          esac
        done
      '';
in
{
  inherit system toplevel blacklisted;
  kernel = "${system.config.boot.kernelPackages.kernel}/${system.config.system.boot.loader.kernelFile}";
  # The kernel's module tree, as the system's own udev loads from it.
  modules = modulesDir;
  image = pkgs.callPackage (nixpkgs + "/nixos/lib/make-ext4-fs.nix") {
    storePaths = [ toplevel ];
    volumeLabel = "nixos";
    uuid = "4b455843-0000-4000-8000-0000000000e4";
    populateImageCommands = ''
      mkdir -p ./files/nix/var/nix/profiles ./files/usr/local/sbin ./files/etc/systemd
      mkdir -p ./files/usr/local/lib
      cp -r ${blacklisted} ./files/usr/local/lib/kexec-blacklisted
      ln -s ${toplevel} ./files/nix/var/nix/profiles/system
      ln -s ${system.config.system.build.etc}/etc ./files/etc/static
      ln -s /etc/static/systemd/system-shutdown ./files/etc/systemd/system-shutdown
      cp ${init}/bin/nails-init ./files/usr/local/sbin/nails-init
      chmod 0755 ./files/usr/local/sbin/nails-init
      ${pkgs.lib.optionalString (kexec != null) ''
        cp ${kexec}/bin/nails-kexec ./files/usr/local/sbin/nails-kexec
        chmod 0755 ./files/usr/local/sbin/nails-kexec
      ''}
      touch ./files/etc/NIXOS
    '';
  };
}
