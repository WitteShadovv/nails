# The init cell's operator configuration: what an operator's /etc/nixos
# holds, a NixOS with its own boot loader, file systems and swap, which
# `nails-kexec init` installs onto the volume with the NAILS module forcing
# all of those off. The test driver's backdoor lets the cell drive the
# installed system in the session. The cell's decoy gets it as
# /etc/nixos/configuration.nix, beside a flake whose one input is the
# harness's own nixpkgs (init-nixos.nix).
{ modulesPath, pkgs, ... }:
{
  imports = [
    (modulesPath + "/testing/test-instrumentation.nix")
    (modulesPath + "/profiles/qemu-guest.nix")
  ];
  nixpkgs.hostPlatform = "x86_64-linux";
  system.stateVersion = "26.05";
  boot = {
    kernelPackages = pkgs.linuxPackages_6_12;
    loader.systemd-boot.enable = true;
  };
  fileSystems = {
    "/" = {
      device = "/dev/disk/by-label/decoy";
      fsType = "ext4";
    };
    "/boot" = {
      device = "/dev/disk/by-label/ESP";
      fsType = "vfat";
    };
  };
  swapDevices = [ { device = "/dev/vda4"; } ];
  # A name of its own, which the session must not show; the decoy's network
  # program (networkd) with none of the decoy's settings for it.
  networking = {
    hostName = "hidden-init";
    useNetworkd = true;
  };
  # An account beside root; the cell checks both accounts' passwords with
  # pamtester.
  users.users.operator.isNormalUser = true;
  environment.systemPackages = [ pkgs.pamtester ];
  # Jobs that run on their own, each leaving a marker when it runs: a backup
  # every five seconds and a cron job every minute. init turns both off.
  services = {
    restic.backups.marker = {
      repository = "/var/lib/kexec-restic";
      passwordFile = "/etc/hostname";
      initialize = true;
      paths = [ "/etc/hostname" ];
      backupPrepareCommand = "touch /root/kexec-marker-restic";
      timerConfig = {
        OnBootSec = "5s";
        OnUnitActiveSec = "5s";
      };
    };
    # UPower as a laptop runs it, hibernating at a critical battery; init
    # makes that a power-off at 5 %.
    upower = {
      enable = true;
      criticalPowerAction = "Hibernate";
      allowRiskyCriticalPowerAction = true;
    };
    cron = {
      enable = true;
      systemCronJobs = [ "* * * * * root touch /root/kexec-marker-cron" ];
    };
  };
  documentation.enable = false;
  nix.enable = false;
}
