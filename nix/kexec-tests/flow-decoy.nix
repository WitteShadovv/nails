# The decoy of the flow cells: an ordinary NixOS on the flow disk, booted
# by the firmware (OVMF) from the disk's ESP through systemd-boot at the
# fallback path, with its root on the disk's second partition. Beside it on
# the same disk lie the hidden LUKS2 volume and a swap area nothing
# activates (the command line keeps systemd from adopting partitions by
# their type). The journal stays in RAM, as the entry requires.
#
# Test-only additions: the test driver's backdoor, kexec-tools for the
# control run's stock kexec, and a hook in systemd-shutdown that holds the
# kexec at the decoy's last userspace instant: once everything is unmounted
# or read-only, it marks the instant in the kernel log, prints the kernel
# log's marks with their time stamps and a hold line on the console, and
# waits until the host, which has cut the window there, answers. A
# power-off or reboot is not held. A hook that waits too long is ended by
# systemd-shutdown after 90 s, and the host fails a run whose hold it never
# answered. The hook says when it took the answer, and the host fails an entry
# whose console lacks that word. For the session cell, sshd with a public test
# key for root (RFC 9500's, as NixOS's own tests use), which nothing starts at
# boot: only that cell starts it, to log in to the decoy itself.
{
  pkgs,
  nixpkgs,
  layout,
  linuxPackages ? pkgs.linuxPackages_6_12,
  # A module added to the decoy's configuration (the init cell's).
  extra ? { },
}:
let
  inherit (pkgs) lib;
  # disks.nix's partition UUIDs: the root is the flow disk's partition 2.
  rootUuid = "4b455843-0000-4000-8000-000000000002";
  keys = import (nixpkgs + "/nixos/tests/ssh-keys.nix") pkgs;
  # VeraCrypt's own tool opens the volume of the cells whose stack it made
  # (unfree: allowed for this one package, in the test decoy alone).
  inherit
    (import pkgs.path {
      inherit (pkgs.stdenv.hostPlatform) system;
      config.allowUnfreePredicate = pkg: lib.getName pkg == "veracrypt";
    })
    veracrypt
    ;
  hold = pkgs.writeShellScript "kexec-hold" ''
    [ "$1" = kexec ] || exit 0
    echo 'kexec-flow: held' > /dev/kmsg
    exec 3<>/dev/ttyS0
    while ${pkgs.coreutils}/bin/timeout --foreground 0.2 ${pkgs.coreutils}/bin/head -n 1 <&3 >/dev/null; do :; done
    ${pkgs.util-linux}/bin/dmesg | ${pkgs.gnugrep}/bin/grep -F 'kexec-flow: ' >&3 || :
    # The shell reads the answer itself, since its read keeps what came before
    # its second was over. timeout around head ends with 124 at that moment even
    # when head has just printed the answer, and the release was lost.
    said=
    until [[ $said == *kexec-flow-release* ]]; do
      echo 'kexec-flow hold' >&3
      IFS= read -r -t 1 -u 3 part || :
      said+=$part
    done
    echo 'kexec-flow released' >&3
  '';
  system = import (nixpkgs + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [
      (nixpkgs + "/nixos/modules/testing/test-instrumentation.nix")
      (nixpkgs + "/nixos/modules/profiles/qemu-guest.nix")
      {
        nixpkgs.pkgs = pkgs;
        system.stateVersion = "26.05";
        boot = {
          loader = {
            systemd-boot.enable = true;
            efi.canTouchEfiVariables = false;
            timeout = 0;
          };
          kernelPackages = linuxPackages;
          initrd.availableKernelModules = [
            "virtio_pci"
            "virtio_blk"
          ];
          kernelParams = [
            "console=ttyS0"
            "systemd.gpt_auto=0"
            # The VM's intel-iommu, which activate needs (iommu-off).
            "intel_iommu=on"
          ];
        };
        fileSystems."/" = {
          device = "/dev/disk/by-partuuid/${rootUuid}";
          fsType = "ext4";
        };
        swapDevices = lib.mkForce [ ];
        services.journald.settings.Journal.Storage = "volatile";
        networking = {
          hostName = "decoy";
          useDHCP = false;
          useNetworkd = true;
          firewall.enable = false;
        };
        systemd = {
          network.networks."10-wired" = {
            matchConfig.Type = "ether";
            networkConfig.DHCP = "ipv4";
          };
          shutdown.zz-kexec-hold = hold;
          services = {
            sshd.wantedBy = lib.mkForce [ ];
            sshd-keygen.wantedBy = lib.mkForce [ ];
          };
        };
        # A decoy with md arrays and LVM volumes assembles them at boot, as
        # the `raid` cells' second disk needs (LVM is on by default).
        boot.swraid.enable = true;
        boot.swraid.mdadmConf = "MAILADDR root";
        services.openssh.enable = true;
        users.users.root.openssh.authorizedKeys.keys = [ keys.snakeOilPublicKey ];
        # The private half, which the session cell copies to /run for ssh.
        system.extraDependencies = [ keys.snakeOilPrivateKey ];
        environment.systemPackages = [
          pkgs.cryptsetup
          pkgs.kexec-tools
          veracrypt
          pkgs.openssh
        ];
        documentation.enable = false;
        nix.enable = false;
      }
      extra
    ];
  };
  inherit (system.config.system.build) toplevel;
  sd = system.config.systemd.package;
  closure = pkgs.closureInfo { rootPaths = [ toplevel ]; };
  bytes = sectors: toString (sectors * layout.sector);
in
{
  inherit system toplevel;
  sshKey = keys.snakeOilPrivateKey;
  # The tools the two commands below need.
  tools = [
    pkgs.dosfstools
    pkgs.mtools
    pkgs.fakeroot
  ];
  # Write the ESP as the firmware reads it to part.raw: systemd-boot at the
  # fallback path and one entry for the decoy's kernel and initrd.
  esp = sectors: ''
    mkdir -p esp/EFI/BOOT esp/EFI/nixos esp/loader/entries
    cp ${sd}/lib/systemd/boot/efi/systemd-bootx64.efi esp/EFI/BOOT/BOOTX64.EFI
    cp ${toplevel}/kernel esp/EFI/nixos/kernel.efi
    cp ${toplevel}/initrd esp/EFI/nixos/initrd.efi
    printf 'timeout 0\ndefault nixos.conf\neditor no\n' > esp/loader/loader.conf
    {
      echo "title NixOS"
      echo "linux /EFI/nixos/kernel.efi"
      echo "initrd /EFI/nixos/initrd.efi"
      echo "options init=${toplevel}/init $(cat ${toplevel}/kernel-params)"
    } > esp/loader/entries/nixos.conf
    truncate -s ${bytes sectors} part.raw
    mkfs.vfat -F 32 -i 4b455843 -n ESP part.raw >/dev/null
    (cd esp && MTOOLS_SKIP_CHECK=1 mcopy -s -i ../part.raw ./EFI ./loader ::/)
    fsck.vfat -n part.raw
    rm -rf esp
  '';
  # Write the decoy's root file system to part.raw, every file root's, at
  # the partition's size.
  root = sectors: ''
    mkdir -p rootImage/nix/store rootImage/nix/var/nix/profiles rootImage/etc
    xargs -I % cp -a --reflink=auto % -t ./rootImage/nix/store/ < ${closure}/store-paths
    ln -s ${toplevel} rootImage/nix/var/nix/profiles/system-1-link
    ln -s system-1-link rootImage/nix/var/nix/profiles/system
    touch rootImage/etc/NIXOS
    truncate -s ${bytes sectors} part.raw
    # lazy_itable_init=0: mke2fs zeroes every inode table here. Otherwise
    # it leaves them for the kernel, whose ext4lazyinit thread zeroes them
    # after the decoy's first mount, at a pace of its own: inode table,
    # group descriptor and journal writes in whatever window they fall in,
    # which no command made (kexec-init-n1 failed so, 1 run in 2).
    fakeroot mkfs.ext4 -q -F -L decoy -U 4b455843-0000-4000-8000-0000000000d3 \
      -E root_owner=0:0,nodiscard,lazy_itable_init=0 -d rootImage part.raw
    chmod -R u+w rootImage && rm -rf rootImage
    fsck.ext4 -n -f part.raw
    if dumpe2fs part.raw 2>/dev/null | grep '^Group [0-9]' | grep -v ITABLE_ZEROED; then
      echo "the decoy root has inode tables the kernel would zero" >&2
      exit 1
    fi
  '';
}
