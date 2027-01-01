# Both sessions of sessions.py on a laptop with another Linux that image.sh makes, with its packages of
# today. It needs root, KVM, the net and about 10 GB in /var/tmp, where also the pictures lie afterwards:
#   nix-build second-start -A laptop.sessions && sudo ./result/bin/second-start-laptop NAME      the names: see image.sh
# With laptop.tor or laptop.vpn it is that story of stories.py, and laptop.desktop wants arch-kde, debian-gnome,
# fedora-gnome or ubuntu-gnome.
{ pkgs, sessions }:
pkgs.writeShellApplication {
  name = "second-start-laptop";
  runtimeEnv = sessions.brings;
  runtimeInputs = with pkgs; [
    btrfs-progs
    cryptsetup
    curl
    dosfstools
    e2fsprogs
    gnutar
    iproute2
    lvm2
    qemu_test
    util-linux
    xz
    zstd
  ];
  text = ''
    export DISKS=/var/tmp/laptop-$1 XDG_RUNTIME_DIR=/var/tmp/laptop-$1
    make() { bash ${./.}/image.sh "$1" ${sessions.certs} "$DISKS"; }
    make "$1" || { sleep 60; make "$1"; } # a mirror can be in the middle of its own work
    # with a net of its own, so nothing of it can go out and two can run beside each other
    unshare -n sh -c "ip link set lo up; exec ${sessions.driver}/bin/nixos-test-driver -o $DISKS"
  '';
}
