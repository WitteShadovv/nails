# The NixOS module of a hidden system that nails-init boots: nails-init maps
# the hidden volume, mounts it on /sysroot, switches root and executes the
# system's stage 2. So the system has no boot loader, no initrd of its own
# and no file system or swap it would mount by itself (the kernel command
# line also carries fstab=no and luks=no), and its systemd-shutdown runs
# nails-init's power-off hook, which powers off for every verb but poweroff.
#
# nails-init lies at /usr/local/sbin/nails-init on the hidden root, a plain
# file that nails-init compares byte for byte with its own /init before it
# switches root; the hook is a link to it. The user managers' timers.target
# is masked here, where /run cannot reach it.
#
# `nails-kexec init` adds this module to the operator's own configuration, so
# every setting that configuration may make otherwise is forced. The file
# systems are replaced as a whole: any other mount of the configuration (a
# /boot or a /home of the decoy's) would be a decoy disk, which the fence
# denies. After the evaluation, `init` reads the result (init-check.nix) and
# refuses unless every boot loader the configuration knows, the initrd, the
# etc overlay and nixos-init are off, the file systems are this root alone,
# there is no swap and no specialisation, the boot loader program is the
# default, and the hook, the timers' mask and UPower's critical action and
# levels are as set here.
{ lib, ... }:
{
  boot = {
    loader = {
      grub.enable = lib.mkForce false;
      systemd-boot.enable = lib.mkForce false;
      generic-extlinux-compatible.enable = lib.mkForce false;
    };
    initrd.enable = lib.mkForce false;
    resumeDevice = lib.mkForce "";
  };
  system = {
    etc.overlay.enable = lib.mkForce false;
    nixos-init.enable = lib.mkForce false;
  };

  # nails-init mounts it before stage 2 starts; NixOS needs to know of it.
  # The highest priority there is: a configuration's own mkForce or
  # mkVMOverride cannot replace or add to it. `init` also checks the result.
  fileSystems = lib.mkOverride 0 {
    "/" = {
      device = "/dev/mapper/nails-root";
      fsType = "ext4";
      options = [ "nodiscard" ];
    };
  };
  swapDevices = lib.mkOverride 0 [ ];

  systemd.shutdown.nails-power-off = lib.mkForce "/usr/local/sbin/nails-init";

  # No user manager runs a timer in the session. nails-init masks
  # timers.target in /run/systemd/user, but NixOS installs the user unit in
  # /etc/systemd/user, which outranks /run: the system masks it itself.
  systemd.user.units."timers.target".enable = lib.mkForce false;

  # Where the configuration runs UPower: at a critical battery the system
  # powers off, never hibernates or sleeps (which would write the session to
  # a disk or keep it in RAM), and does so at 5 %, early enough to end in
  # order. UPower takes the levels only in descending order (it falls back
  # to its own otherwise), so all three are set. Nothing here turns UPower
  # on.
  services.upower = {
    criticalPowerAction = lib.mkForce "PowerOff";
    usePercentageForPolicy = lib.mkForce true;
    percentageLow = lib.mkForce 20;
    percentageCritical = lib.mkForce 10;
    percentageAction = lib.mkForce 5;
  };
}
