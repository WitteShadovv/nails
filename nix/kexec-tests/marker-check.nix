# The session marker of hidden-module.nix (evaluation only): with dconf on,
# the user's background, lock screen and accent colour and the login screen's
# logo are set to the marker and every one of those keys is locked; the
# colour follows the option; with dconf off the module sets no profile. With
# Plasma 6 on, the system holds the Plasma files, and only then; the update
# script lies on XDG_DATA_DIRS, not in the system path.
{ pkgs }:
let
  inherit (pkgs) lib;
  module = ../../nails-kexec/src/hidden-module.nix;
  eval =
    extra:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = null;
      modules = [
        {
          nixpkgs.pkgs = pkgs;
          system.stateVersion = "26.05";
          documentation.enable = false;
        }
        module
        extra
      ];
    }).config;
  db = config: profile: builtins.head config.programs.dconf.profiles.${profile}.databases;
  on = eval {
    programs.dconf.enable = true;
    desktop.colour = "red";
  };
  hasPlasma =
    config:
    lib.any (p: (p.name or "") == "plasma-marker") config.environment.systemPackages
    && lib.any (d: lib.hasSuffix "-plasma-marker-update/share" d) (
      lib.toList config.environment.sessionVariables.XDG_DATA_DIRS or [ ]
    )
    # The update script outside the system path keeps the shell's directory
    # whole, so the screen locker loads its lock screen.
    && !(builtins.elem "/share/plasma" config.environment.pathsToLink);
  user = db on "user";
  gdm = db on "gdm";
  keys = [
    "/org/gnome/desktop/background/picture-uri"
    "/org/gnome/desktop/background/picture-uri-dark"
    "/org/gnome/desktop/background/picture-options"
    "/org/gnome/desktop/background/primary-color"
    "/org/gnome/desktop/screensaver/picture-uri"
    "/org/gnome/desktop/screensaver/picture-options"
    "/org/gnome/desktop/screensaver/primary-color"
    "/org/gnome/desktop/interface/accent-color"
  ];
  background = user.settings."org/gnome/desktop/background";
  rows = {
    every-key-locked = lib.all (key: builtins.elem key user.locks) keys;
    colour = background.primary-color == "#5c1d1d";
    accent = user.settings."org/gnome/desktop/interface".accent-color == "red";
    image-in-store = lib.hasPrefix "file:///nix/store/" background.picture-uri;
    lock-screen = user.settings."org/gnome/desktop/screensaver".picture-uri == background.picture-uri;
    logo-locked = builtins.elem "/org/gnome/login-screen/logo" gdm.locks;
    # A small tile of its own: GNOME Shell draws the logo at its own size,
    # over the login dialog.
    logo = lib.hasSuffix "-marker-logo.svg" gdm.settings."org/gnome/login-screen".logo;
    off = (eval { }).programs.dconf.profiles == { };
    plasma = hasPlasma (eval {
      services.desktopManager.plasma6.enable = true;
    });
    plasma-off = !(hasPlasma on);
  };
  wrong = builtins.attrNames (lib.filterAttrs (_: ok: !ok) rows);
in
pkgs.runCommandLocal "kexec-marker-check" { } ''
  wrong='${lib.concatStringsSep " " wrong}'
  if [ -n "$wrong" ]; then
    echo "the marker is wrong in: $wrong" >&2
    exit 1
  fi
  touch "$out"
''
