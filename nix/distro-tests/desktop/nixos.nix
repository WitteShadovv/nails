# The NixOS desktop test image: a GNOME desktop with the test user that GDM
# logs in at boot, as a qcow2 that boots under UEFI (systemd-boot, with the
# fallback loader that firmware without saved entries starts). The other
# families install from a cloud image (guest/install.sh); this one is built
# from the pinned nixpkgs, so it is reproducible by construction.
#
# The result is a directory: nixos.qcow2, facts.txt (what build.sh puts in the
# manifest) and packages.txt (the store paths of the system's closure).
{ pkgs, image }:
let
  inherit (pkgs) lib;
  inherit (image) user;

  module =
    { modulesPath, ... }:
    {
      imports = [ "${modulesPath}/profiles/all-hardware.nix" ];

      system.stateVersion = lib.trivial.release;
      networking.hostName = image.hostname;

      fileSystems = {
        "/" = {
          device = "/dev/disk/by-label/nixos";
          fsType = "ext4";
        };
        "/boot" = {
          device = "/dev/disk/by-label/ESP";
          fsType = "vfat";
        };
      };
      boot = {
        loader.systemd-boot.enable = true;
        loader.efi.canTouchEfiVariables = false;
        growPartition = true;
        kernelParams = [
          "console=tty0"
          "console=ttyS0,115200"
        ];
      };

      services = {
        xserver.enable = true;
        displayManager.gdm.enable = true;
        desktopManager.gnome.enable = true;
        displayManager.autoLogin = {
          enable = true;
          user = user.name;
        };
      };
      networking.networkmanager.enable = true;

      users.users.${user.name} = {
        isNormalUser = true;
        description = "Test User";
        inherit (user) password;
        extraGroups = user.groups;
      };

      # No screen lock, no blanking and no automatic suspend in a test VM.
      programs.dconf.profiles.user.databases = [
        {
          settings = {
            "org/gnome/desktop/session".idle-delay = lib.gvariant.mkUint32 0;
            "org/gnome/desktop/screensaver".lock-enabled = false;
            "org/gnome/settings-daemon/plugins/power" = {
              sleep-inactive-ac-type = "nothing";
              sleep-inactive-battery-type = "nothing";
            };
          };
        }
      ];
      # GNOME's first-login setup counts as done.
      systemd.tmpfiles.rules = [
        "d /home/${user.name}/.config 0700 ${user.name} users -"
        "f /home/${user.name}/.config/gnome-initial-setup-done 0644 ${user.name} users - yes"
      ];
    };

  system = pkgs.nixos module;
  inherit (system) config;

  disk = import "${pkgs.path}/nixos/lib/make-disk-image.nix" {
    inherit pkgs lib config;
    name = "nixos-desktop-${image.family}";
    format = "qcow2";
    partitionTableType = "efi";
    diskSize = "auto";
    additionalSpace = "4G";
    copyChannel = false;
  };

  closure = pkgs.closureInfo { rootPaths = [ config.system.build.toplevel ]; };
in
pkgs.runCommand "nixos-desktop-${image.family}" { } ''
  mkdir -p $out
  ln -s ${disk}/nixos.qcow2 $out/nixos.qcow2
  {
    echo "kernel=${config.boot.kernelPackages.kernel.modDirVersion}"
    echo "desktop-version=GNOME Shell ${pkgs.gnome-shell.version}"
    echo "default-target=graphical.target"
    echo "root-size=$(cat ${closure}/total-nar-size)"
  } > $out/facts.txt
  sed 's|^/nix/store/[a-z0-9]*-||' ${closure}/store-paths | sort > $out/packages.txt
''
