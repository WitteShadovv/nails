# Everything that only works on NixOS stands in this file.
# Another Linux needs a file with the same names in it.

PROGRAMS=/run/current-system/sw/bin
KEYBOARD_NAMES=/run/current-system/systemd/share/systemd/kbd-model-map

# The folder of the running system. The boot menu hands it over as init=/nix/store/.../init
system=$(tr ' ' '\n' < /proc/cmdline | sed -n 's|^init=\(.*\)/init$|\1|p' | tail -1)

known_system() {
  [ -e /etc/NIXOS ] && [ -x "$system/prepare-root" ] && [ -d /run/systemd/system ] &&
    [ -d "$system/kernel-modules/lib/modules/$(uname -r)" ]; }

# The rest runs at the end of the power-off, without a normal system around it.

plan_of_disks() { chroot /oldroot "$system/sw/bin/cat" /etc/fstab; }

load_overlay() { # the module comes from the own system, so it fits this kernel
  mount --bind /proc /low/proc; mount --bind /sys /low/sys
  chroot /low "$system/sw/bin/modprobe" -d "$system/kernel-modules" overlay || return 1
  umount /low/proc /low/sys; }

prepare_system() { # in /new, $1 is the plan of disks. From it only / stays, the change is in memory
  plan=$(chroot /new "$system/sw/bin/readlink" -f "$system/etc/fstab")
  awk '$2 == "/" || $1 !~ "^(/dev/|UUID=|LABEL=|PART)"' "$1" > "/new$plan"
  env -i IN_NIXOS_SYSTEMD_STAGE1=true "$(which chroot)" /new "$system/prepare-root"; }
