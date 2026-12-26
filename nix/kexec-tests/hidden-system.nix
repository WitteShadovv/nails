# The hidden NixOS system of the kexec harness: hidden-module.nix with the
# test driver's backdoor (test-instrumentation.nix, which needs no
# qemu-vm.nix: the hidden system runs from its own volume, never from the
# host's store), the probe and the tools of the breach phase. Its ext4 image
# holds the system's closure, the profile link the configuration's init line
# names, nails-init (and, given one, nails) at /usr/local/sbin, and the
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
  # A package with bin/nails, installed beside nails-init as an
  # installed hidden root has it, or null.
  kexec ? null,
  probe,
  # The network mode the system is built with (tor-module.nix): "tor" for
  # the network cells N1 and N2, "none" for every other cell.
  network ? "none",
  # One more module, or null: a desktop, for the window's cells
  # (nix/window-tests).
  desktop ? null,
  # NetworkManager on, uid 1000 in its group, and the tap writer: N2.
  networkmanager ? false,
  # An offline update waits on the image, so it boots system-update.target
  # with a stand-in for the update: E23.
  update ? false,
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

  # N2's writer (py/nails_kexec/bridge.py), run as uid 1000: it attaches
  # to the tap device it owns, waits until every bridge port named is
  # forwarding (state 3), and writes frames for the outside, each carrying
  # a token of the prefix: IPv4 and IPv6 UDP, and a frame of a local
  # experimental ethertype, which no iptables table could ever judge.
  tapWriter = pkgs.writeScriptBin "kexec-tap" ''
    #!${pkgs.python3}/bin/python3
    import fcntl
    import os
    import struct
    import sys
    import time

    TUNSETIFF = 0x400454CA
    IFF_TAP, IFF_NO_PI = 0x0002, 0x1000
    GATEWAY = bytes.fromhex("52550a000202")
    SOURCE = bytes.fromhex("02000000beef")


    def csum(data):
        if len(data) % 2:
            data += b"\0"
        total = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return ~total & 0xFFFF


    def udp4(token):
        udp = struct.pack("!HHHH", 40999, 443, 8 + len(token), 0) + token
        src, dst = bytes([10, 0, 2, 99]), bytes([203, 0, 113, 7])
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, src, dst)
        head = head[:10] + struct.pack("!H", csum(head)) + head[12:]
        return GATEWAY + SOURCE + b"\x08\x00" + head + udp


    def udp6(token):
        src = bytes.fromhex("fec00000000000000000000000000099")
        dst = bytes.fromhex("20010db8000000000000000000000007")
        length = 8 + len(token)
        udp = struct.pack("!HHHH", 40999, 53, length, 0) + token
        pseudo = src + dst + struct.pack("!IxxxB", length, 17)
        udp = udp[:6] + struct.pack("!H", csum(pseudo + udp) or 0xFFFF) + udp[8:]
        head = struct.pack("!IHBB", 0x60000000, length, 17, 64) + src + dst
        return GATEWAY + SOURCE + b"\x86\xdd" + head + udp


    def raw(token):
        return GATEWAY + SOURCE + b"\x88\xb5" + token


    tap, prefix, *ports = sys.argv[1:]
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", tap.encode(), IFF_TAP | IFF_NO_PI))
    deadline = time.monotonic() + 60
    while True:
        states = [open(p).read().strip() for p in ports]
        if all(state == "3" for state in states):
            break
        if time.monotonic() > deadline:
            print(f"kexec-tap: the ports never forwarded: {states}")
            sys.exit(2)
        time.sleep(0.2)
    frames = [make(f"{prefix}-{name}".encode()) for name, make in
              (("udp4", udp4), ("udp6", udp6), ("raw", raw))]
    for _ in range(3):
        for frame in frames:
            os.write(fd, frame)
        time.sleep(0.3)
    time.sleep(1)
    print(f"kexec-tap: wrote {3 * len(frames)} frames")
  '';

  system = import (nixpkgs + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [
      ../../nails-kexec/src/hidden-module.nix
      # Without nails in the image the listener could not start, and
      # its unit would power the guest off: the image without one has none.
      # nails-init's posture writes its own copy of the unit at every entry,
      # so only images that carry nails-kexec (the flake's) boot nails-init.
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
        # USBGuard with two rules only, so every other device the rule set
        # judges is blocked: the USB cells' volume disk lives only by the
        # rule hidden-module.nix adds for it. The first rule lets the fence
        # cells' late USB decoy disk (serial "late", kexec-fence-f4) reach the
        # kernel, so the fence is what denies it there, not USBGuard. The
        # second lets in QEMU's USB keyboard (E24, E25). The rule file is
        # NixOS's default, one the daemon may write, so the cells can check
        # that a rule added over IPC lands in it (py/nails_kexec/usbguard.py).
        services.usbguard.enable = true;
        systemd.tmpfiles.rules = [
          ''f /var/lib/usbguard/rules.conf 0600 root root - allow id 46f4:0001 serial "late"\nallow id 0627:0001\n''
        ];
        documentation.enable = false;
        nix.enable = false;
        nails.network = network;
        boot.kernel.sysctl = {
          # The network cells' probe sends ICMP echoes as every user.
          "net.ipv4.ping_group_range" = "0 2147483647";
          # A restart after a panic, as a cloned server may ask for. The
          # posture takes it back (the attack panic-halts).
          "kernel.panic" = 10;
        };
        environment.systemPackages = [
          probe
          lidSwitch
          pkgs.bpftools
          pkgs.util-linux
        ];
      }
      (if desktop == null then { } else desktop)
      # N2: NetworkManager manages the card, uid 1000 is in its group (whose
      # NixOS rule says yes to every NetworkManager action), and the tap
      # writer is there.
      (lib.mkIf networkmanager {
        networking.networkmanager.enable = true;
        users.users.kexec.extraGroups = [ "networkmanager" ];
        environment.systemPackages = [ tapWriter ];
      })
      # E23's update, as systemd.offline-updates(7) asks for one: it takes
      # the link away first, has systemd read its units again as packages do
      # (the generators then no longer show an update), works for eleven
      # minutes, which is longer than a session without a login may last, and
      # restarts. NixOS leaves systemd's own units for it out.
      (lib.mkIf update {
        systemd.additionalUpstreamSystemUnits = [
          "system-update.target"
          "system-update-pre.target"
          "system-update-cleanup.service"
        ];
        systemd.services.kexec-update = {
          wantedBy = [ "system-update.target" ];
          before = [ "system-update.target" ];
          requires = [ "sysinit.target" ];
          after = [
            "sysinit.target"
            "system-update-pre.target"
          ];
          unitConfig = {
            DefaultDependencies = false;
            FailureAction = "reboot";
          };
          serviceConfig = {
            Type = "oneshot";
            TimeoutStartSec = "infinity";
          };
          script = ''
            rm /system-update
            ${pkgs.systemd}/bin/systemctl daemon-reload
            echo "kexec-update: started" > /dev/console
            sleep 660
            echo done > /root/kexec-updated
            sync
            echo "kexec-update: finished" > /dev/console
            ${pkgs.systemd}/bin/systemctl --no-block reboot
          '';
        };
      })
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
        cp ${kexec}/bin/nails ./files/usr/local/sbin/nails
        chmod 0755 ./files/usr/local/sbin/nails
        # As `init` leaves it: the session's program is /nails.
        ln -s usr/local/sbin/nails ./files/nails
      ''}
      touch ./files/etc/NIXOS
      ${lib.optionalString update "ln -s /var/lib/kexec-update ./files/system-update"}
    '';
  };
}
