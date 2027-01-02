# Makes the laptop of sessions.nix with another Linux on it: the same encrypted disks and the same
# person, and its own packages, start and settings. It needs a rented computer and root there:
#   bash image.sh NAME CERTS FOLDER                     CERTS is "nix-build second-start -A sessions.certs"
#   NAME is arch, fedora, debian or ubuntu, or an older one: fedora44, debian13, ubuntu2604
#   DISKS=FOLDER ./result/bin/nixos-test-driver         of "nix-build second-start -A sessions.driver"
# With VPN="KEY PEER" the house has the other end of a VPN, and with TORNET=FOLDER a small Tor network. laptop.nix
# sets both for the stories "vpn" and "tor" (see "brings" in sessions.nix).
# FOLDER keeps the packages, so a second run only makes the disks anew. arch has ext4 like the NixOS
# one, and /etc/crypttab opens its home. fedora has btrfs with subvolumes, and SELinux. ubuntu is as its
# own installer leaves it: LVM on the encrypted part, the home inside /, a swap file, its own /boot, GRUB
# and Secure Boot. Its second disk has only parts that nobody opens. The newest one also has kdump, as on most laptops: a
# second Linux waits for a crash and would write the memory to the disk.
# arch-kde, debian-gnome, fedora-gnome, fedora-kde and ubuntu-gnome have their whole desktop, for the story
# "desktop" or to look at by hand, and so do debian13-gnome and the others. sessions.py reads text screens only.
# shellcheck disable=SC2016,SC2086 # several words, and dollars that others fill in
set -eu
[ "${INSIDE:-}" ] || INSIDE=1 exec unshare -m bash "$0" "$@" # all mounts end with it
name=$1 linux=${1%%[-0-9]*} certs=$(realpath "$2") tests=$(dirname "$(realpath "$0")"); mkdir -p "$3"; cd "$3"
desktop=${1#"${1%-*}"} # "-gnome": what an ordinary installation of this Linux has
release=${1#"$linux"} release=${release%"$desktop"} # without one it is the newest
# the numbers and the password stand in sessions.nix too
disk=5a1b7c3e-1111-4222-8333-000000000002 swap=5a1b7c3e-1111-4222-8333-000000000003
home=5a1b7c3e-1111-4222-8333-000000000004 password='disk password'
root=$PWD/root new=$PWD/new

enter() { # everything that a program expects around it
  mountpoint -q "$1" || mount --bind "$1" "$1"
  mountpoint -q "$1/proc" || { mount -t proc p "$1/proc"
    mount -t sysfs s "$1/sys" # not the one of this computer, or packages load their AppArmor rules into it
    mount --rbind /dev "$1/dev"; mount -t tmpfs t "$1/run"; mount -t tmpfs t "$1/tmp"; }; }
within() { # FOLDER COMMAND... with the net of this computer
  local r=$1; shift; enter "$r"
  chroot "$r" /usr/bin/env -i HOME=/root PATH=/usr/bin:/usr/sbin:/bin:/sbin LC_ALL=C.UTF-8 "$@"; }
fetch() { curl -fsSL "$1" -o "$2.part" && mv "$2.part" "$2"; }

house="openssl fuse3 hostapd dnsmasq socat iw wireguard-tools tcpdump tor" # what every desktop has, and what the house needs
if [ ! -e packages ]; then
  rm -rf --one-file-system maker "$root"; mkdir -p maker "$root"
  case $linux in
    arch)
      # the newest one is missing for some hours on the first day of a month
      for m in latest "$(date -d "$(date +%Y-%m-01) -1 month" +%Y.%m.01)"; do
        fetch "https://geo.mirror.pkgbuild.com/iso/$m/archlinux-bootstrap-x86_64.tar.zst" m && break; done
      tar -C maker --strip-components=1 --numeric-owner -xpf m
      echo 'Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch' > maker/etc/pacman.d/mirrorlist
      cp /etc/resolv.conf maker/etc/resolv.conf
      sed -i 's/^CheckSpace/#&/' maker/etc/pacman.conf
      within "$PWD/maker" pacman-key --init; within "$PWD/maker" pacman-key --populate
      mount --bind "$root" maker/mnt
      within "$PWD/maker" pacstrap /mnt base linux mkinitcpio cryptsetup btrfs-progs networkmanager \
        sudo openssh plymouth zram-generator $house ${desktop:+plasma-meta sddm konsole dolphin kate} ;;
    fedora)
      base=https://dl.fedoraproject.org/pub/fedora/linux/releases/${release:=45}/Container/x86_64/images
      file=$(curl -fsSL $base/ | grep -o "Fedora-Container-Base-Generic-${release}[^\"]*oci.tar.xz" | head -1)
      fetch "$base/$file" m; mkdir -p blobs; tar -C blobs -xf m
      tar -C maker --numeric-owner -xpf "$(find blobs -type f -size +20M | head -1)"; rm -r blobs
      cp /etc/resolv.conf maker/etc/resolv.conf
      mkdir "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/tmp"
      enter "$root"; enter "$PWD/maker"; mount --rbind "$root" maker/mnt
      weak=0; [ -z "$desktop" ] || { weak=1; house="$house @base-graphical @${desktop#-}-desktop @firefox \
        @networkmanager-submodules uresourced plocate"; }
      case $desktop in -gnome) house="$house fedora-release-workstation" ;; -kde) house="$house fedora-release-kde" ;; esac
      within "$PWD/maker" dnf -y --installroot=/mnt --releasever=$release --use-host-config --setopt=install_weak_deps=$weak \
        install @core kernel kernel-modules-internal cryptsetup btrfs-progs NetworkManager-wifi audit \
        plymouth plymouth-system-theme zram-generator-defaults systemd-boot-unsigned systemd-oomd-defaults systemd-pam polkit \
        procps-ng psmisc glibc-langpack-en tar $house ;;
    debian | ubuntu)
      case $linux$release in # what it begins as, and what it becomes
        debian) from=debian/forky to=sid ;; debian13) from=debian/trixie to='trixie trixie-updates' ;;
        ubuntu) from=ubuntu/stonking to=tenacious ;; ubuntu2604) from=ubuntu/resolute to='resolute resolute-updates' ;;
      esac
      own='linux-image-amd64 systemd-boot' whole=task-gnome-desktop at='http://deb.debian.org/debian % main'
      [ $linux = debian ] || { whole=ubuntu-desktop-minimal at='http://archive.ubuntu.com/ubuntu % main universe'
        own="linux-image-generic snapd squashfs-tools finalrd lvm2 grub-efi-amd64-signed shim-signed"
        [ "$release" ] || own="$own kdump-tools"; }
      few=--no-install-recommends; [ -z "$desktop" ] || few='' own="$own $whole"
      base=https://images.linuxcontainers.org/images/$from/amd64/default
      fetch "$base/$(curl -fsSL $base/ | grep -oE '20[0-9]{6}_[0-9%A:]+' | tail -1)/rootfs.tar.xz" m
      tar -C "$root" --numeric-owner -xpf m; rm -rf "$root/etc/resolv.conf" "$root/etc/apt/sources.list.d/"*
      cp /etc/resolv.conf "$root/etc/"
      for t in $to; do echo "deb ${at/\%/$t}"; done > "$root/etc/apt/sources.list"
      enter "$root"; within "$root" userdel -r ubuntu || :; within "$root" apt-get -q update
      within "$root" env DEBIAN_FRONTEND=noninteractive apt-get -q -y dist-upgrade
      within "$root" env DEBIAN_FRONTEND=noninteractive apt-get -q -y $few install \
        $own dracut cryptsetup systemd-cryptsetup network-manager polkitd wpasupplicant sudo \
        openssh-client curl ca-certificates plymouth plymouth-themes console-setup kbd \
        zstd psmisc apparmor systemd-timesyncd systemd-coredump locales $house ;;
  esac
  umount -R maker/mnt "$root" 2> /dev/null || :; : > packages
fi

#=== the disks
umount_all() { umount -R "$new" 2> /dev/null || :; rm -f secure
  [ $linux != ubuntu ] || vgchange -q -An -an laptop-vg 2> /dev/null || :
  for x in disk home swap; do cryptsetup close "other-$name-$x" 2> /dev/null || :; done
  for x in disk two; do losetup -j "$PWD/$x.raw" | cut -d: -f1 | xargs -r losetup -d; done; }
umount_all; rm -rf disk.raw two.raw; mkdir -p "$new"
truncate -s "${desktop:+2}9G" disk.raw; truncate -s 2200M two.raw
main=p2 boot='' efi=/boot; [ $linux != ubuntu ] || main=p3 boot='size=2G, type=linux\n' efi=/boot/efi
printf 'label: gpt\nsize=600M, type=uefi\n%btype=linux\n' "$boot" | sfdisk -q disk.raw
printf 'label: gpt\nsize=1G, type=swap\nsize=1G, type=linux\n' | sfdisk -q two.raw
one=$(losetup -fP --show disk.raw) two=$(losetup -fP --show two.raw)
until ls "${one}p1" "$one$main" "${two}p1" "${two}p2" > /dev/null 2>&1; do sleep 1; partx -u "$one" "$two" || :; done
encrypt() { # part, number, name. The weak way to the password is only for the slow emulator
  printf %s "$password" | cryptsetup luksFormat -q --type luks2 --uuid "$2" --sector-size 512 \
    --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file - "$1"
  printf %s "$password" | cryptsetup open --key-file - "$1" "other-$name-$3"; }
mkfs.vfat -n ESP "${one}p1" > /dev/null
encrypt "$one$main" $disk disk; encrypt "${two}p1" $swap swap; encrypt "${two}p2" $home home
mkswap -q "/dev/mapper/other-$name-swap"
all=/dev/mapper/other-$name-disk
if [ $linux = fedora ]; then # / and the home are two parts of one btrfs disk
  mkfs.btrfs -q "$all"; mount "$all" "$new"
  btrfs -q subvolume create "$new/root"; btrfs -q subvolume create "$new/home"; umount "$new"
  mount -o subvol=root,compress=zstd:1 "$all" "$new"; mkdir "$new/home"; mount -o subvol=home "$all" "$new/home"
elif [ $linux = ubuntu ]; then
  # not "ubuntu-vg", so can the group of the computer be called that makes these disks
  vgcreate -q -An laptop-vg "$all"; lvcreate -q -y -An -l 100%FREE -n root laptop-vg
  all=/dev/mapper/laptop--vg-root; mkfs.ext4 -q $all; mount $all "$new"
  mkdir "$new/boot"; mkfs.ext4 -q -L boot "${one}p2"; mount "${one}p2" "$new/boot"
  fallocate -l 1G "$new/swap.img"; chmod 600 "$new/swap.img"; mkswap -q "$new/swap.img"
else
  mkfs.ext4 -q "$all"; mount "$all" "$new"
  all=/dev/mapper/other-$name-home; mkfs.ext4 -q $all; mkdir "$new/home"; mount $all "$new/home"
fi
mkdir "$new$efi"; mount "${one}p1" "$new$efi"
cp -ax "$root/." "$new/" 2>&1 | grep -v 'preserve ownership' || : # /boot has no owners

#=== the settings that an installer would write
swaps=/dev/mapper/swap; opens="home UUID=$home none luks,x-initrd.attach
swap UUID=$swap none luks"
case $linux in
  fedora) mounts="/dev/mapper/disk / btrfs subvol=root,compress=zstd:1 0 0
/dev/mapper/disk /home btrfs subvol=home,compress=zstd:1 0 0" ;;
  ubuntu) swaps=/swap.img opens="disk UUID=$disk none luks" mounts="/dev/mapper/laptop--vg-root / ext4 defaults 0 1
LABEL=boot /boot ext4 defaults 0 1" ;;
  *) mounts="/dev/mapper/disk / ext4 rw,relatime 0 1
/dev/mapper/home /home ext4 rw,relatime 0 2" ;;
esac
printf '%s\n' "$mounts" "LABEL=ESP $efi vfat rw,relatime,fmask=0077,dmask=0077 0 2" \
  "$swaps none swap defaults 0 0" > "$new/etc/fstab"
echo "$opens" > "$new/etc/crypttab"
echo laptop > "$new/etc/hostname"; language=C.UTF-8
# one of them speaks German, because we read what other programs say. The story "desktop" reads English
[ $linux$desktop != debian ] || { language=de_DE.UTF-8; within "$new" localedef -i de_DE -f UTF-8 $language; }
rm -f "$new/etc/locale.conf"; echo LANG=$language | tee "$new/etc/locale.conf" > "$new/etc/default/locale"
[ -L "$new/etc/vconsole.conf" ] || echo KEYMAP=us > "$new/etc/vconsole.conf" # on Debian it is another file
ln -sf ../usr/share/zoneinfo/UTC "$new/etc/localtime"
echo '%wheel ALL=(ALL:ALL) ALL' > "$new/etc/sudoers.d/wheel"
printf '[zram0]\nzram-size = min(ram / 2, 4096)\n' > "$new/etc/systemd/zram-generator.conf"
group=wheel; case $linux in debian | ubuntu) group=sudo
  # its own again. The one for the packages names servers that only the computer around this one reaches
  ln -sf ../run/systemd/resolve/stub-resolv.conf "$new/etc/resolv.conf" ;; esac
within "$new" useradd -m -u 1000 -G $group -s /bin/bash alice; echo alice:normal | within "$new" chpasswd
for x in etc/ca-certificates/trust-source/anchors etc/pki/ca-trust/source/anchors \
  usr/local/share/ca-certificates; do
  [ ! -d "$new/$x" ] || { cp "$certs/ca.crt" "$new/$x/test.crt"; within "$new" sh -c "update-ca-trust || update-ca-certificates"; }; done

#=== what belongs to the test and not to the laptop: the house, a shell for the test, and all on the console
cp "$tests/house.sh" "$new/usr/local/house.sh"
mkdir -p "$new/etc/modules-load.d"; echo mac80211_hwsim > "$new/etc/modules-load.d/test.conf"
echo 'kernel.printk = 7' > "$new/etc/sysctl.d/99-test.conf" # Ubuntu shows only what is grave
if [ $linux = ubuntu ]; then # like its own snaps, each of them is a mounted file
  within "$new" sh -ec 'mkdir -p /snap/hello/1 /tmp/s; echo hello > /tmp/s/hello
    mksquashfs /tmp/s /var/lib/snapd/snaps/hello_1.snap > /dev/null
    printf "[Mount]\nWhat=/var/lib/snapd/snaps/hello_1.snap\nWhere=/snap/hello/1\nType=squashfs\nOptions=nodev,ro\n[Install]\nWantedBy=multi-user.target\n" \
      > /etc/systemd/system/snap-hello-1.mount; systemctl enable snap-hello-1.mount'
fi
cat > "$new/etc/systemd/system/house.service" << 'END'
[Unit]
DefaultDependencies=no
Before=NetworkManager.service
After=systemd-modules-load.service local-fs.target
[Service]
Restart=on-failure
RestartSec=1
ExecStart=/bin/bash /usr/local/house.sh
[Install]
WantedBy=multi-user.target
END
if [ "${VPN:-}" ]; then
  cp "$tests/tunnel.sh" "$new/usr/local/tunnel.sh"; within "$new" systemctl enable tor
  sed -i "/^ExecStart/i Environment='VPN=$VPN' TUNNEL=/usr/local/tunnel.sh" "$new/etc/systemd/system/house.service"
fi
if [ "${TORNET:-}" ]; then
  cp -rH "$TORNET" "$new/usr/local/tornet"
  sed -i "/^ExecStart/i Environment=TORNET=/usr/local/tornet" "$new/etc/systemd/system/house.service"
fi
cat > "$new/etc/systemd/system/backdoor.service" << 'END'
[Unit]
Requires=dev-hvc0.device dev-ttyS0.device
After=dev-hvc0.device dev-ttyS0.device
[Service]
KillSignal=SIGHUP
Environment=USER=root HOME=/root PAGER=
WorkingDirectory=/tmp
ExecStart=/bin/bash -c 'exec < /dev/hvc0 > /dev/hvc0 2> /dev/ttyS0; stty -F /dev/hvc0 raw -echo; \
  echo "Spawning backdoor root shell..."; PS1= exec /bin/bash --norc /dev/hvc0'
[Install]
WantedBy=multi-user.target
END
# without a desktop this stands for gdm or sddm, whose second name is display-manager
[ "$desktop" ] || printf '[Service]\nExecStart=sleep infinity\n[Install]\nAlias=display-manager.service\nWantedBy=multi-user.target\n' \
  > "$new/etc/systemd/system/anydm.service"
mkdir -p "$new/etc/systemd/journald.conf.d" "$new/etc/systemd/system.conf.d"
printf '[Journal]\nForwardToConsole=yes\nTTYPath=/dev/ttyS0\nMaxLevelConsole=debug\n' \
  > "$new/etc/systemd/journald.conf.d/test.conf"
printf '[Manager]\nShowStatus=no\nDefaultTimeoutStartSec=900\nDefaultDeviceTimeoutSec=1800\n' \
  > "$new/etc/systemd/system.conf.d/test.conf"
# the test reads the text screen of Linux, and kmscon (Fedora) draws one of its own
within "$new" systemctl mask serial-getty@ttyS0 serial-getty@hvc0 kmsconvt@.service \
  dnsmasq hostapd systemd-networkd
within "$new" systemctl enable NetworkManager house backdoor
if [ "$desktop" ]; then within "$new" systemctl set-default graphical; [ $linux != arch ] || within "$new" systemctl enable sddm; else within "$new" systemctl enable anydm getty@tty1; fi

#=== how it starts
words="root=$(echo "$mounts" | head -1 | cut -d' ' -f1) rw rd.luks.name=$disk=disk quiet splash plymouth.ignore-serial-consoles"
# Linux writes its lines only to the wire, where the test reads them all. On the screen they would switch on what
# stays dark on a real laptop
words="$words console=ttyS0 clocksource=acpi_pm loglevel=7 systemd.default_device_timeout_sec=1800"
with_dracut() {
  version=$(ls "$new/usr/lib/modules")
  within "$new" dracut --force --no-hostonly --kver "$version" --add "crypt plymouth $*" \
    --install "/etc/systemd/journald.conf.d/test.conf /etc/systemd/system.conf.d/test.conf" /boot/initramfs
  [ $linux != ubuntu ] || return 0
  within "$new" bootctl install --esp-path=/boot --no-variables --random-seed=no
  mkdir -p "$new/boot/loader/entries"
  printf 'title Laptop\nlinux /linux\ninitrd /initramfs\noptions %s\n' "$words" > "$new/boot/loader/entries/laptop.conf"
}
case $linux in
  arch)
    cat > "$new/etc/mkinitcpio.conf.d/laptop.conf" << 'END'
MODULES=(virtio_pci virtio_blk nvme ext4 btrfs)
FILES=(/etc/systemd/journald.conf.d/test.conf /etc/systemd/system.conf.d/test.conf)
HOOKS=(base systemd plymouth modconf kms keyboard sd-vconsole block sd-encrypt filesystems fsck)
END
    within "$new" mkinitcpio -P
    within "$new" bootctl install --esp-path=/boot --no-variables --random-seed=no
    printf 'title Arch\nlinux /vmlinuz-linux\ninitrd /initramfs-linux.img\noptions %s\n' "$words" \
      > "$new/boot/loader/entries/arch.conf" ;;
  debian) with_dracut; cp "$new/boot/vmlinuz-$version" "$new/boot/linux" ;;
  ubuntu) # GRUB and Linux have their signatures from Ubuntu, and sessions.py looks for the file "secure"
    [ "$release" ] || words="$words crashkernel=192M" # Ubuntu takes 320 MB here, and then this laptop is too small for us
    with_dracut lvm; within "$new" grub-install --target=x86_64-efi --efi-directory=/boot/efi --no-nvram
    printf 'search --set=root --label boot\nlinux /vmlinuz-%s %s\ninitrd /initramfs\nboot\n' "$version" "$words" \
      > "$new/boot/grub/grub.cfg" ;;
  fedora)
    within "$new" authselect select local --force
    # programs of the house under a name for which SELinux has no rules
    cp "$new/usr/sbin/hostapd" "$new/usr/sbin/dnsmasq" "$new/usr/sbin/ip" "$new/usr/bin/wg" "$new/usr/sbin/tcpdump" \
      "$new/usr/bin/tor" "$new/usr/local/bin/"
    words="$words rootflags=subvol=root"; with_dracut btrfs; cp "$new/usr/lib/modules/$version/vmlinuz" "$new/boot/linux"
    # the names of SELinux. It leaves out other mounts by itself, here the home
    names=/etc/selinux/targeted/contexts/files/file_contexts
    within "$new" setfiles -F $names /; within "$new" setfiles -F -m $names /home ;;
esac
umount_all
[ $linux != ubuntu ] || : > secure
for x in disk two; do qemu-img convert -O qcow2 $x.raw $x.qcow2; rm $x.raw; done
echo "$name is ready in $PWD"
