# The hidden NixOS system of the kexec harness: hidden-module.nix with the
# test driver's backdoor (test-instrumentation.nix, which needs no
# qemu-vm.nix: the hidden system runs from its own volume, never from the
# host's store), the probe and the tools of the breach phase. Its ext4 image
# holds the system's closure, the profile link the configuration's init line
# names, nails-init at /usr/local/sbin, and the /etc links the system's first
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
  probe,
}:
let
  kernelPackages =
    {
      lts = pkgs.linuxPackages_6_12;
      newest = pkgs.linuxPackages_latest;
    }
    .${kernel};

  system = import (nixpkgs + "/nixos/lib/eval-config.nix") {
    system = null;
    modules = [
      ./hidden-module.nix
      (nixpkgs + "/nixos/modules/testing/test-instrumentation.nix")
      (nixpkgs + "/nixos/modules/profiles/qemu-guest.nix")
      {
        nixpkgs.pkgs = pkgs;
        boot.kernelPackages = kernelPackages;
        system.stateVersion = "26.05";
        networking.hostName = "hidden";
        documentation.enable = false;
        nix.enable = false;
        environment.systemPackages = [
          probe
          pkgs.bpftools
          pkgs.util-linux
        ];
      }
    ];
  };
  inherit (system.config.system.build) toplevel;
in
{
  inherit system toplevel;
  kernel = "${system.config.boot.kernelPackages.kernel}/${system.config.system.boot.loader.kernelFile}";
  # The kernel's module tree, as the system's own udev loads from it.
  modules = "${system.config.system.modulesTree}/lib/modules/${system.config.boot.kernelPackages.kernel.modDirVersion}";
  image = pkgs.callPackage (nixpkgs + "/nixos/lib/make-ext4-fs.nix") {
    storePaths = [ toplevel ];
    volumeLabel = "nixos";
    uuid = "4b455843-0000-4000-8000-0000000000e4";
    populateImageCommands = ''
      mkdir -p ./files/nix/var/nix/profiles ./files/usr/local/sbin ./files/etc/systemd
      ln -s ${toplevel} ./files/nix/var/nix/profiles/system
      ln -s ${system.config.system.build.etc}/etc ./files/etc/static
      ln -s /etc/static/systemd/system-shutdown ./files/etc/systemd/system-shutdown
      cp ${init}/bin/nails-init ./files/usr/local/sbin/nails-init
      chmod 0755 ./files/usr/local/sbin/nails-init
      touch ./files/etc/NIXOS
    '';
  };
}
