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
{ lib, ... }:
{
  boot = {
    loader = {
      grub.enable = false;
      systemd-boot.enable = false;
      generic-extlinux-compatible.enable = false;
    };
    initrd.enable = false;
    resumeDevice = "";
  };
  system = {
    etc.overlay.enable = false;
    nixos-init.enable = false;
  };

  # nails-init mounts it before stage 2 starts; NixOS needs to know of it.
  fileSystems."/" = {
    device = "/dev/mapper/nails-root";
    fsType = "ext4";
    options = [ "nodiscard" ];
  };
  swapDevices = lib.mkForce [ ];

  systemd.shutdown.nails-power-off = "/usr/local/sbin/nails-init";

  # No user manager runs a timer in the session. nails-init masks
  # timers.target in /run/systemd/user, but NixOS installs the user unit in
  # /etc/systemd/user, which outranks /run: the system masks it itself.
  systemd.user.units."timers.target".enable = false;
}
