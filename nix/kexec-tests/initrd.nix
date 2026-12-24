# The initrd nails-init boots from, as the entry will build it: nails-init as
# /init (makeInitrdNG makes /init a link to nails-init in its store path,
# which it copies in, and adds empty run and tmp directories and var with an
# empty var/empty and the link var/run to ../run), the
# modules it loads as plain .ko files under /lib/modules (it carries no
# decompressor), and no compression, so the configuration can be appended as
# one more archive at run time. The modules are the hidden
# drive's driver chain, the crypt layers and ext4 (`roots`, in load order,
# each after its dependencies), and the providers of every denied character
# name the kernel has (nvme_core, sg, ...), resolved from the kernel's own
# modules.dep and modules.builtin (py/nails_kexec/initrd_modules.py), and
# the hardware clock's driver (`rtc`), which nails-init loads before them
# all, on configuration lines of its own. With
# no modprobe in the initrd, a module the kernel asks for by name at another
# module's start is a root of its own, ahead of that module: dm-crypt needs
# encrypted-keys, which allocates cbc(aes) when it starts, so cbc and the
# AES cipher come before dm_crypt.
{
  pkgs,
  # The hidden system the kernel comes from (hidden-system.nix).
  hidden,
  # A package with bin/nails-init.
  init,
  # The hardware clock's driver: a module name, or `a|b` for the first of
  # those the kernel has.
  rtc,
  roots,
}:
let
  inherit (pkgs) lib;
  modules =
    pkgs.runCommand "kexec-initrd-modules"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.cpio
        ];
      }
      ''
        mkdir -p $out root
        python3 -I ${./py/nails_kexec/initrd_modules.py} ${hidden.modules} root ${lib.escapeShellArg rtc} ${lib.escapeShellArgs roots}
        mv root/order.json $out/order.json
        (
          cd root
          find . -exec touch -h -d @1 {} +
          find . -print0 | sort -z | cpio --quiet -o -H newc -R +0:+0 --reproducible --null
        ) > $out/modules.cpio
      '';
in
{
  inherit modules;
  initrd = pkgs.makeInitrdNG {
    name = "kexec-initrd";
    compressor = "cat";
    prepend = [ "${modules}/modules.cpio" ];
    # Set here because nixpkgs also has a package of this name, which
    # callPackage would pass instead of the empty default.
    symlinks = { };
    contents = [
      {
        source = "${init}/bin/nails-init";
        target = "/init";
      }
    ];
  };
}
