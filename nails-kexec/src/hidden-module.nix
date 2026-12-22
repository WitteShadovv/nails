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
# default, and the hook and the timers' mask are as set here.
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

  systemd = {
    shutdown.nails-power-off = lib.mkForce "/usr/local/sbin/nails-init";

    # No user manager runs a timer in the session. nails-init masks
    # timers.target in /run/systemd/user, but NixOS installs the user unit in
    # /etc/systemd/user, which outranks /run: the system masks it itself.
    user.units."timers.target".enable = lib.mkForce false;

    # The session's quick endings: `nails-kexec listen` powers off on the
    # chord (Ctrl+Alt+Backspace twice within two seconds) or a lid's close,
    # and on any error of its own. It writes nothing and prints nothing. A
    # listener that ends in any way, a failure, a start that did not happen,
    # a `kill` or a `systemctl stop` alike, powers off (FailureAction and
    # SuccessAction). It has no default dependencies, so an orderly shutdown
    # (logind's own power-off on the same lid's close among them) never stops
    # it: its power-off and the sync before it go on to the end, and the chord
    # still works while a shutdown hangs.
    services.nails-endings = {
      enable = lib.mkForce true;
      description = "Power off on the chord or a lid's close";
      wantedBy = lib.mkForce [ "multi-user.target" ];
      unitConfig = {
        DefaultDependencies = lib.mkForce false;
        FailureAction = lib.mkForce "poweroff-force";
        SuccessAction = lib.mkForce "poweroff-force";
      };
      serviceConfig = {
        ExecStart = lib.mkForce "/usr/local/sbin/nails-kexec listen";
        Restart = lib.mkForce "no";
        StandardOutput = lib.mkForce "null";
        StandardError = lib.mkForce "null";
      };
    };
  };
}
