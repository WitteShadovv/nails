# What nix-build second-start -A NAME can make beside the four files. The orders are in ../../justfile
{
  build, # what the program is built with
  pkgs, # the Linux that the tests run on, see newest.nix
  files,
  line,
  programs,
}:
rec {
  # the files with a maker who exists only in the tests
  signed = import ./signed.nix {
    inherit files line;
    pkgs = build;
  };
  # what is another one of these laptops is said in "more"
  session =
    more:
    import ./sessions.nix (
      {
        inherit pkgs;
        files = signed;
      }
      // more
    );
  sessions = session { };
  stories = pkgs.lib.genAttrs [
    "zsh"
    "fish"
    "change"
    "nothing"
    "gone"
    "vpn"
    "tor"
  ] (story: session { inherit story; });
  # the sessions on Arch, Fedora, Debian and Ubuntu. ./result/bin/second-start-laptop NAME
  laptop = pkgs.lib.genAttrs [ "sessions" "tor" "vpn" "desktop" ] (
    name:
    import ./laptop.nix {
      inherit pkgs;
      sessions = session {
        other = true;
        story = if name == "sessions" then null else name;
      };
    }
  );
  lock = import ./lock.nix { inherit pkgs programs; };
  empty = import ./empty.nix { inherit pkgs programs; };
  window = import ../window/tests.nix { inherit pkgs programs; };
  shells = import ./shells.nix {
    inherit pkgs;
    inherit (sessions) certs;
  };
  # the tools in maker/ with throwaway keys. ./result/bin/second-start-maker [NAME...]
  maker = import ./maker.nix { inherit pkgs; };
  # the link service with a real PHP. ./result/bin/second-start-links [NAME...]
  links = import ./links.nix { inherit pkgs; };
  small = import ./small.nix {
    inherit pkgs;
    inherit (sessions) certs;
    files = signed;
  };
}
