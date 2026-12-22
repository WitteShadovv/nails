# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The power-off hook's reboot cells, keyed "<image>-hook-reboot": nails-init,
# the hidden system's systemd-shutdown hook, installed on a distribution's
# stock image, where `systemctl reboot` must end in a power-off
# (py/hook_reboot.py). They test the hook against each release's own
# systemd-shutdown, whose verb shape changed in 262.0. Host drivers, run by
# the staged suite of distro-e2e.yml, which only a dispatch selects.
{
  self,
  pkgs,
  nix-vm-test,
}:
let
  inherit (pkgs) lib;

  images = import ./images.nix { inherit pkgs; };
  distroVm = import ./lib/distro-vm.nix { inherit pkgs nix-vm-test; };

  hookPy = lib.fileset.toSource {
    root = ./py;
    fileset = lib.fileset.unions [
      ./py/hook_reboot.py
      ./py/power_off.py
    ];
  };

  # Every pinned image with systemd, the releases before 262 as controls.
  cellImages = lib.filterAttrs (
    name: entry:
    builtins.elem name [
      "debian-13"
      "ubuntu-24.04"
      "ubuntu-26.04"
      "fedora-44"
      "fedora-45"
      "arch-boxes"
    ]
    && distroVm.imageAvailable entry
  ) images;

  # One boot and one reboot that powers off.
  timeout = 1800;

  cellFor =
    name: entry:
    let
      settings = {
        image = name;
        tag = "tools";
        share = "/run/tools";
      };
    in
    distroVm.buildVmTest {
      inherit entry;
      target = "driver";
      sharedDirs.${settings.tag} = {
        source = "${self.packages.x86_64-linux.nails-init}/bin";
        target = settings.share;
      };
      memorySize = entry.memory;
      testScript = ''
        import json
        import sys

        sys.path.insert(0, "${hookPy}")
        import hook_reboot  # noqa: E402
        import power_off  # noqa: E402

        hook_reboot.run(vm, power_off, json.loads(${builtins.toJSON (builtins.toJSON settings)}))
      '';
    };

  drivers = lib.mapAttrs' (
    name: entry: lib.nameValuePair "${name}-hook-reboot" (cellFor name entry)
  ) cellImages;
in
{
  # Driver name -> its host driver.
  inherit drivers;
  # Every driver can boot: only pinned images make drivers.
  runnable = builtins.attrNames drivers;
  # Driver name -> the seconds it gets.
  timeouts = lib.mapAttrs (_: _: timeout) drivers;
}
