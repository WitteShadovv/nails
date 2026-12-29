# Two whole sessions on an ordinary NixOS that has nothing of ours in it. The laptop has two
# encrypted disks (system, swap and home) and only Wi-Fi. The second disk is an NVMe drive of the
# kind that has a second, hidden name in Linux. "house" is a pretended access point with a router. It
# has to live in the same Linux, because that is how the kernel pretends Wi-Fi cards.
# The pretended internet and two storage places run beside the emulator, see internet.py.
# With "story" it is another run of the same laptop, see stories.py.
{
  pkgs,
  files,
  story ? null,
}:
let
  inherit (pkgs) lib path;
  disk = "5a1b7c3e-1111-4222-8333-000000000002";
  swap = "5a1b7c3e-1111-4222-8333-000000000003";
  home = "5a1b7c3e-1111-4222-8333-000000000004";
  diskPassword = "disk password";

  # a name authority that exists only in this test, so that https is real
  certs = pkgs.runCommand "test-certs" { nativeBuildInputs = [ pkgs.openssl ]; } ''
    mkdir $out && cd $out
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=test-ca -keyout ca.key -out ca.crt
    openssl req -newkey rsa:2048 -nodes -subj /CN=x.example -keyout key.pem -out csr
    printf 'subjectAltName=DNS:x.example' > ext
    for name in nails.run start.nails.run raw.githubusercontent.com other.example l1.example l2.example \
      ab12cd34.repo.example ef56gh78.repo.example; do printf ',DNS:%s' $name; done >> ext
    openssl x509 -req -in csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile ext -out cert.pem
  '';

  house = {
    description = "The house around the laptop: access point, router, name service";
    wantedBy = [ "multi-user.target" ];
    before = [ "NetworkManager.service" ];
    after = [
      "systemd-modules-load.service"
      "local-fs.target"
    ];
    unitConfig.DefaultDependencies = false; # a house does not switch off with the laptop
    path = with pkgs; [
      bash
      iproute2
      iw
      hostapd
      dnsmasq
      socat
      coreutils
      gnugrep
      gnused
      curl
      procps
    ];
    serviceConfig = {
      Restart = "on-failure";
      RestartSec = 1;
    };
    # the cable of the emulator and one of the two pretended cards belong to the house
    preStart = ''
      for i in 1 2 3 4 5 6 7 8 9 10; do
        for x in /sys/class/net/*; do
          case $(readlink $x/device/driver) in */virtio_net) cable=''${x##*/} ;; esac
        done
        card=$(ls /sys/class/ieee80211 | sort -V | tail -1)
        [ -n "''${cable:-}" ] && [ "$(ls /sys/class/ieee80211 | wc -l)" = 2 ] && break
        sleep 1
      done
      ip netns del house 2> /dev/null || true
      ip netns add house
      iw phy $card set netns name house
      ip link set $cable netns house
    '';
    script = "exec ip netns exec house bash -eu ${./house.sh}";
  };

  laptop = { modulesPath, ... }: {
    imports = [
      # the test driver's own part, without the switches that turn every failure into a crash
      (builtins.toFile "test-instrumentation.nix" (
        builtins.replaceStrings
          [ ''"panic=1"'' ''"boot.panic_on_fail"'' "../../lib/qemu-common.nix" ]
          [ "" "" "${path}/nixos/lib/qemu-common.nix" ]
          (builtins.readFile (path + "/nixos/modules/testing/test-instrumentation.nix"))
      ))
      (modulesPath + "/profiles/qemu-guest.nix")
    ];
    boot = {
      loader.systemd-boot.enable = true;
      loader.efi.canTouchEfiVariables = true;
      kernelModules = [ "mac80211_hwsim" ];
      # a start picture stays to the end like our waiting program, and it covers the last screen
      plymouth.enable = true;
      kernelParams = [
        "splash"
        "plymouth.ignore-serial-consoles"
      ];
      initrd.luks.devices = {
        disk.device = "/dev/disk/by-uuid/${disk}";
        home.device = "/dev/disk/by-uuid/${home}";
        swap.device = "/dev/disk/by-uuid/${swap}";
      };
    };
    fileSystems = {
      "/" = {
        device = "/dev/mapper/disk";
        fsType = "ext4";
      };
      "/home" = {
        device = "/dev/mapper/home";
        fsType = "ext4";
      };
      "/boot" = {
        device = "/dev/disk/by-label/ESP";
        fsType = "vfat";
        options = [
          "fmask=0077"
          "dmask=0077"
        ];
      };
    };
    swapDevices = [ { device = "/dev/mapper/swap"; } ];
    networking.hostName = "laptop";
    networking.networkmanager.enable = true;
    systemd.services = { inherit house; };
    security.pki.certificateFiles = [ "${certs}/ca.crt" ];
    users.users.alice = {
      isNormalUser = true;
      extraGroups = [ "wheel" ];
      initialPassword = "normal";
    };
    system.stateVersion = "26.11";
  };
  # two more people for the stories, with other shells at the login. Root has the same one there
  people =
    { pkgs, ... }:
    let
      person = uid: shell: {
        inherit uid shell;
        isNormalUser = true;
        extraGroups = [ "wheel" ];
        initialPassword = "normal";
      };
    in
    {
      programs.zsh.enable = true;
      programs.fish.enable = true;
      users.users = {
        root.shell = { inherit (pkgs) zsh fish; }.${story} or pkgs.bashInteractive;
        alice.uid = 1000;
        zoe = person 1001 pkgs.zsh;
        finn = person 1002 pkgs.fish;
      };
    };
  # The same rules for udev, but every file under its own name and none of them empty. Only for the slow
  # emulator: systemd 262 looks every three seconds if its rules have changed, and on NixOS it always
  # thinks so, because it knows each file by two names (/etc/udev/rules.d is a link) and counts an empty
  # one only once. Then it reads all of them again. That is 13 ms on a real processor and up to 5
  # seconds in the emulator, so there it read them before every device and found none for minutes
  one_by_one =
    config:
    let
      files =
        folder:
        lib.filterAttrs (name: _: builtins.readFile "${folder}/${name}" != "") (builtins.readDir folder);
      each =
        prefix: folder:
        lib.mapAttrs' (name: _: lib.nameValuePair "${prefix}/${name}" { source = "${folder}/${name}"; }) (
          files folder
        );
      early = "/etc/udev/rules.d";
    in
    {
      boot.initrd.systemd.contents = {
        ${early}.enable = lib.mkForce false;
      }
      // each early config.boot.initrd.systemd.contents.${early}.source;
      environment.etc = {
        "udev/rules.d".enable = lib.mkForce false;
      }
      // each "udev/rules.d" config.environment.etc."udev/rules.d".source;
    };
  system =
    more:
    (import (path + "/nixos/lib/eval-config.nix") {
      system = "x86_64-linux";
      modules = [ laptop ] ++ lib.optional (story != null) people ++ more;
    }).config;
  image = import (path + "/nixos/lib/make-disk-image.nix") {
    inherit pkgs lib;
    config = system [ (one_by_one (system [ ])) ];
    partitionTableType = "efi";
    touchEFIVars = true;
    copyChannel = false;
    diskSize = "auto";
    additionalSpace = "1024M";
  };

  # the same system on encrypted disks, as an installer would leave it
  disks = pkgs.testers.runNixOSTest {
    name = "second-start-disks";
    nodes.installer = {
      virtualisation.emptyDiskImages = [
        (if story == null then 6500 else 7500)
        2200
      ];
      virtualisation.memorySize = 1500;
      boot.kernelModules = [ "loop" ];
      environment.systemPackages = [ pkgs.cryptsetup ];
    };
    testScript = ''
      import os, shutil
      installer.succeed("""set -eux
        encrypt() { # $1 part, $2 its number. The weak way to the password is only for the slow emulator
          printf '${diskPassword}' | cryptsetup luksFormat -q --type luks2 --uuid $2 \
            --sector-size 512 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file - $1
          printf '${diskPassword}' | cryptsetup open --key-file - $1 open
        }
        losetup -rP /dev/loop0 ${image}/nixos.img
        printf 'label: gpt\nsize=%s, type=uefi\ntype=linux\n' $(blockdev --getsz /dev/loop0p1) |
          sfdisk /dev/vdb
        printf 'label: gpt\nsize=1G, type=swap\nsize=1G, type=linux\n' | sfdisk /dev/vdc
        udevadm settle
        dd if=/dev/loop0p1 of=/dev/vdb1 bs=1M
        encrypt /dev/vdb2 ${disk}; dd if=/dev/loop0p2 of=/dev/mapper/open bs=4M; sync
        cryptsetup close open
        encrypt /dev/vdc1 ${swap}; mkswap /dev/mapper/open; cryptsetup close open
        encrypt /dev/vdc2 ${home}; mkfs.ext4 -q /dev/mapper/open
        mkdir -p /mnt; mount /dev/mapper/open /mnt
        install -d -m 700 -o 1000 -g 100 /mnt/alice; umount /mnt; cryptsetup close open
      """, timeout=3000)
      installer.shutdown()
      for i, name in enumerate(["disk", "two"]):
          shutil.copy(installer.state_dir / f"empty{i}.qcow2", os.environ["out"] + f"/{name}.qcow2")
      shutil.copy("${image}/efi-vars.fd", os.environ["out"] + "/vars.fd")
    '';
  };
in
pkgs.testers.runNixOSTest {
  name = "second-start-${if story == null then "sessions" else "story-${story}"}";
  skipTypeCheck = true;
  skipLint = true;
  globalTimeout = 2 * 3600;
  nodes = { };
  passthru = { inherit disks certs; };
  testScript = ''
    FILES, DISKS, CERTS, DISK_PASSWORD = "${files}", "${disks}", "${certs}", "${diskPassword}"
    QEMU_IMG = "${pkgs.qemu_test}/bin/qemu-img"
    PYTHON, INTERNET = "${pkgs.python3}/bin/python3", "${./internet.py}"
    REST_SERVER = "${pkgs.restic-rest-server}/bin/rest-server"
    RESTIC = "${pkgs.restic}/bin/restic"
    SSH_KEYGEN = "${pkgs.openssh}/bin/ssh-keygen"
    QEMU = " ".join("""
      ${pkgs.qemu_test}/bin/qemu-system-x86_64 -machine q35,accel=kvm:tcg -cpu max -smp 3 -m 3072
      -nodefaults -vga std -device virtio-rng-pci
      -smbios type=11,value=io.systemd.boot.kernel-cmdline-extra=systemd.default_device_timeout_sec=1800
      -drive if=pflash,format=raw,unit=0,readonly=on,file=${pkgs.OVMF.firmware}
      -drive if=pflash,format=raw,unit=1,file=vars.fd
      -drive if=none,id=a,format=qcow2,file=disk.qcow2 -device virtio-blk-pci,drive=a,bootindex=5
      -drive if=none,id=b,format=qcow2,file=two.qcow2 -device nvme-subsys,id=two
      -device nvme,id=c,serial=two,subsys=two -device nvme-ns,drive=b,bus=c,nsid=1,shared=on
      -netdev user,id=n,ipv6=off -device virtio-net-pci,netdev=n,id=cable
    """.split())
  ''
  + (
    if story == null then
      builtins.readFile ./sessions.py
    else
      # the hands and eyes of sessions.py, and then another story
      builtins.head (lib.splitString "# ---- the sessions\n" (builtins.readFile ./sessions.py))
      + "STORY = \"${story}\"\n"
      + builtins.readFile ./stories.py
  );
}
