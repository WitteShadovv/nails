"""An encrypted Debian 13 decoy as the installer of Debian's live images leaves
it, for ``ci/kexec_distro.py``'s cell marked ``calamares``.

Debian's live images install with Calamares. With "Encrypt system" and no
layout of the user's own it makes an EFI partition and one LUKS1 partition
that holds ``/`` and ``/boot``. GRUB asks for the passphrase, and the
initramfs opens the partition again with a key file in it. The steps below are
those of calamares 3.3.14-1 with calamares-settings-debian 13.0.13-1, by their
sources: ``luksbootkeyfile`` (``/crypto_keyfile.bin``, 2048 random bytes, a
second key slot), ``fstab`` (the crypttab line, :func:`crypttab_line`),
``grubcfg`` (``GRUB_ENABLE_CRYPTODISK=y``), ``initramfscfg`` (the hook
:data:`HOOK`) and ``initramfs`` (``UMASK=0077``).

What differs from an install by hand:

- The system is the Debian cloud image's, copied from its running root, not
  the live image's squashfs, and it keeps the image's packages: no desktop.
- GRUB goes to the removable path (``EFI/BOOT``) only, with no boot entry in
  the firmware's variables and without the signed image. Calamares writes both
  places; the cell's firmware has Secure Boot off.
- The cloud image names its root by the partition's UUID, which a crypt
  mapping has not: that setting is taken back to GRUB's own default.
- The cell types the passphrase at GRUB's prompt through the serial port, on
  which the firmware's console is.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ci.kexec_distro import VM

PASSPHRASE = "calamares-decoy-passphrase"
KEY_FILE = "/crypto_keyfile.bin"
TARGET = "/run/target"

#: calamares 3.3.14, src/modules/initramfscfg/encrypt_hook.
HOOK = r"""#!/bin/sh
  PREREQ=""

  prereqs()
  {
          echo "$PREREQ"
  }

  case $1 in
  # get pre-requisites
  prereqs)
          prereqs
          exit 0
          ;;
  esac

  . /usr/share/initramfs-tools/hook-functions
  if [ -f /crypto_keyfile.bin ]
  then
  cp /crypto_keyfile.bin ${DESTDIR}
  fi
  if [ -f /etc/crypttab ]
  then
  cp /etc/crypttab ${DESTDIR}/etc/
  fi
"""


def crypttab_line(uuid: str) -> str:
    """The line Calamares' fstab module writes, by its own format string and
    Debian's ``crypttabOptions``."""
    return "{:21} {:<45} {} {}".format(
        f"luks-{uuid}",
        f"UUID={uuid}",
        KEY_FILE,
        "luks,discard,keyscript=/bin/cat",
    )


def fstab(uuid: str, efi: str) -> str:
    """The fstab of the same module, with Debian's mount options."""
    line = "{:41} {:<14} {:<7} {:<10} 0 {}\n"
    return line.format(
        f"UUID={efi}", "/boot/efi", "vfat", "defaults,noatime", 2
    ) + line.format(f"/dev/mapper/luks-{uuid}", "/", "ext4", "defaults,noatime", 1)


#: The second disk, which becomes the decoy's.
DISK = "D=$(lsblk -dnpo NAME,SERIAL | awk '$2==\"DATA1\"{print $1}'); "


def install(vm: VM) -> None:
    """Install the running system onto the second disk, encrypted. The caller
    then powers off and starts from that disk."""
    vm.must(
        "export DEBIAN_FRONTEND=noninteractive; apt-get -q update && "
        "apt-get -q install -y cryptsetup cryptsetup-initramfs dosfstools "
        "grub-efi-amd64-bin",
        1800,
    )
    vm.must(
        f"set -e; {DISK}"
        "printf 'label: gpt\\nsize=300M,type=U\\ntype=L\\n' | sfdisk -q $D; "
        "udevadm settle; mkfs.vfat -F 32 ${D}1; "
        "cryptsetup -q luksFormat --type luks1 --key-size 512 --key-file - ${D}2",
        stdin=PASSPHRASE,
    )
    uuid = vm.must(f"{DISK}cryptsetup luksUUID ${{D}}2").strip()
    efi = vm.must(f"{DISK}blkid -s UUID -o value ${{D}}1").strip()
    name = f"luks-{uuid}"
    vm.must(
        f"set -e; {DISK}cryptsetup open --key-file - ${{D}}2 {name}; "
        f"mkfs.ext4 -q /dev/mapper/{name}; mkdir -p {TARGET}; "
        f"mount /dev/mapper/{name} {TARGET}; "
        "tar --one-file-system --acls --xattrs --numeric-owner -C / -cf - . | "
        f"tar --acls --xattrs --numeric-owner -C {TARGET} -xpf -; "
        f"mkdir -p {TARGET}/boot/efi; mount ${{D}}1 {TARGET}/boot/efi",
        1800,
        stdin=PASSPHRASE,
    )
    vm.must(
        f"set -e; {DISK}umask 077; head -c 2048 /dev/urandom > {TARGET}{KEY_FILE}; "
        f"cryptsetup -q luksAddKey --key-file - ${{D}}2 {TARGET}{KEY_FILE}",
        stdin=PASSPHRASE,
    )
    vm.must(f"cat > {TARGET}/etc/crypttab", stdin=crypttab_line(uuid) + "\n")
    vm.must(f"cat > {TARGET}/etc/fstab", stdin=fstab(uuid, efi))
    hooks = f"{TARGET}/usr/share/initramfs-tools/hooks"
    vm.must(f"install -m 755 /dev/stdin {hooks}/encrypt_hook", stdin=HOOK)
    vm.must(
        f"set -e; echo UMASK=0077 > "
        f"{TARGET}/etc/initramfs-tools/conf.d/calamares-safe-initramfs.conf; "
        f"echo GRUB_ENABLE_CRYPTODISK=y >> {TARGET}/etc/default/grub; "
        "printf 'GRUB_DISABLE_LINUX_UUID=false\\nGRUB_DISABLE_LINUX_PARTUUID=true\\n' "
        f"> {TARGET}/etc/default/grub.d/zz-default-root.cfg; "
        f"for d in dev proc sys run; do mount --rbind /$d {TARGET}/$d; done; "
        f"chroot {TARGET} grub-install --target=x86_64-efi "
        "--efi-directory=/boot/efi --removable --no-nvram --no-uefi-secure-boot "
        "--force; "
        f"chroot {TARGET} update-grub; "
        f"grep -q ' root=UUID=[0-9a-f]' {TARGET}/boot/grub/grub.cfg; "
        f"chroot {TARGET} update-initramfs -u -k all; "
        "sync",
        1800,
    )
    vm.must(
        f"chroot {TARGET} sh -c 'lsinitramfs $(ls /boot/initrd.img-* | tail -n 1)' "
        "| grep -x crypto_keyfile.bin"
    )


#: The installed decoy, running: its root on the LUKS1 mapping of the first
#: disk with /boot inside, the stock line, and the key file in its initramfs.
INSTALLED = (
    "set -e; . /etc/os-release; test $VERSION_ID = 13; "
    "s=$(findmnt -nro SOURCE /); u=${s#/dev/mapper/luks-}; test $u != $s; "
    'grep -qx "luks-$u  *UUID=$u  *'
    f'{KEY_FILE} luks,discard,keyscript=/bin/cat" /etc/crypttab; '
    "p=$(cryptsetup status ${s#/dev/mapper/} | awk '$1==\"device:\"{print $2}'); "
    "cryptsetup isLuks --type luks1 $p; "
    "test $(lsblk -dnro SERIAL /dev/$(lsblk -dnro PKNAME $p)) = DECOY0; "
    "! mountpoint -q /boot; "
    "lsinitramfs /boot/initrd.img-$(uname -r) | grep -qx crypto_keyfile.bin"
)
