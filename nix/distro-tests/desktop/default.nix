# The builders of the desktop test images (GNOME on each family plus one
# KDE), which no upstream publishes. One
# builder per file of images/:
#
#   nix run .#desktop-image-builders."<image>" -- <out-dir> <asset-name>
#
# A cloud image ("kind": "cloud") starts from the distribution's cloud image,
# pinned by hash, and installs the desktop from the package snapshot the file
# names (guest/install.sh, run by cloud-init). The NixOS image ("kind":
# "nixos") is a derivation (nixos.nix). Each builder then boots the result
# once and checks the test user's desktop session (verify.py), and writes the
# compressed image, its SHA-256 and a manifest (build.sh). A cloud install
# needs KVM and the network, so the builders are programs, not derivations:
# the test-images workflow runs them on hosted runners and publishes the
# images to the assets repository (../mirrors.nix).
{ pkgs }:
let
  inherit (pkgs) lib;

  names = map (lib.removeSuffix ".json") (
    lib.attrNames (
      lib.filterAttrs (name: type: type == "regular" && lib.hasSuffix ".json" name) (
        builtins.readDir ./images
      )
    )
  );

  guest = lib.fileset.toSource {
    root = ./guest;
    fileset = ./guest/install.sh;
  };

  builder =
    name:
    let
      file = ./images + "/${name}.json";
      image = lib.importJSON file;
      source =
        if image.kind == "cloud" then
          {
            BASE = pkgs.fetchurl {
              inherit (image.base) url name hash;
            };
            GUEST = guest;
          }
        else if image.kind == "nixos" then
          { NIXOS = import ./nixos.nix { inherit pkgs image; }; }
        else
          throw "desktop image ${name}: unknown kind '${image.kind}'";
    in
    assert image.family == name;
    pkgs.writeShellApplication {
      name = "build-desktop-${name}";
      runtimeInputs = with pkgs; [
        coreutils
        dosfstools
        gnugrep
        gnused
        jq
        mtools
        python3
        qemu_kvm
        util-linux
      ];
      runtimeEnv = {
        IMAGE = file;
        VERIFY = ./verify.py;
        OVMF_FD = "${pkgs.OVMF.fd}/FV/OVMF.fd";
      }
      // source;
      text = builtins.readFile ./build.sh;
      passthru = { inherit image; };
    };
in
lib.genAttrs names builder
