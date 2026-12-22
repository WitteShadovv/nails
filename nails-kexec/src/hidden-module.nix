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
#
# The marker: where dconf is on (GNOME), the desktop and the lock screen show
# a striped pattern in the colour `desktop.colour` names, the login screen a
# small tile of it (GNOME Shell draws the logo at its own size, above the
# login dialog), and GNOME's accent colour follows it. The images lie in this
# system's store on the volume only. The keys are locked, so a user's
# `gsettings set` is refused and a wallpaper change cannot erase the marker. A
# colour names nothing, so the marker holds no words.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  # Dark colours, each with GNOME's nearest accent colour (GNOME 47+).
  colours = {
    teal = {
      hex = "#0b4f4a";
      accent = "teal";
    };
    green = {
      hex = "#1f4d22";
      accent = "green";
    };
    blue = {
      hex = "#1b3a63";
      accent = "blue";
    };
    purple = {
      hex = "#3d2459";
      accent = "purple";
    };
    red = {
      hex = "#5c1d1d";
      accent = "red";
    };
    slate = {
      hex = "#2e3440";
      accent = "slate";
    };
  };
  colour = colours.${config.desktop.colour};
  pattern =
    name: width: height:
    pkgs.writeText name ''
      <svg xmlns="http://www.w3.org/2000/svg" width="${toString width}" height="${toString height}">
        <defs>
          <pattern id="p" width="96" height="96" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <rect width="96" height="96" fill="${colour.hex}"/>
            <rect width="48" height="96" fill="#000000" fill-opacity="0.35"/>
          </pattern>
        </defs>
        <rect width="${toString width}" height="${toString height}" fill="url(#p)"/>
      </svg>
    '';
  image = pattern "marker.svg" 1920 1080;
  logo = pattern "marker-logo.svg" 128 128;
  uri = "file://${image}";
  locked = settings: {
    inherit settings;
    locks = lib.flatten (
      lib.mapAttrsToList (dir: keys: map (key: "/${dir}/${key}") (builtins.attrNames keys)) settings
    );
  };
in
{
  options.desktop.colour = lib.mkOption {
    type = lib.types.enum (builtins.attrNames colours);
    default = "teal";
    description = "The colour of the marker the session shows on the desktop, the lock screen and the login screen.";
  };

  config = {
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

    programs.dconf.profiles = lib.mkIf config.programs.dconf.enable {
      user.databases = [
        (locked {
          "org/gnome/desktop/background" = {
            picture-uri = uri;
            picture-uri-dark = uri;
            picture-options = "zoom";
            primary-color = colour.hex;
          };
          "org/gnome/desktop/screensaver" = {
            picture-uri = uri;
            picture-options = "zoom";
            primary-color = colour.hex;
          };
          "org/gnome/desktop/interface".accent-color = colour.accent;
        })
      ];
      gdm.databases = [ (locked { "org/gnome/login-screen".logo = "${logo}"; }) ];
    };
  };
}
