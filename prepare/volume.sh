#!/bin/sh
# SPDX-FileCopyrightText: 2025-2026 WitteShadovv
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Makes the encrypted volume for NAILS and puts nails and nails-init on it. Run
# it from the unpacked release archive on another computer or a live system:
#
#   sudo sh prepare/volume.sh              offers the USB disks
#   sudo sh prepare/volume.sh /dev/sdX2    takes this disk or partition
#
# docs/kexec-install.md (The volume) has the same steps by hand.
set -eu
umask 022

here=$(dirname -- "$0")/..
at=; map=
end='Nothing was changed.'

die() {
  printf '%s\n' "$*" >&2
  exit 1
}

ask() {
  printf '\n%s ' "$1"
  read -r answer || die 'No answer.'
}

is_open() { [ "$at" ] && cryptsetup status "$map" >/dev/null 2>&1; }

# Runs at every end, also after an error or when the terminal closes. A desktop
# may have mounted the open volume too, so it unmounts every place and tries
# again.
finish() {
  code=${1:-$?}
  trap '' HUP INT TERM PIPE; trap - EXIT
  set +e
  for _ in 1 2 3 4 5; do
    is_open || break
    umount -A "/dev/mapper/$map" 2>/dev/null
    cryptsetup close "$map" 2>/dev/null || sleep 1
  done
  if is_open; then
    code=1
    end="$end
The volume is STILL OPEN. Unmount it and run: sudo cryptsetup close $map"
  fi
  [ -z "$at" ] || rmdir "$at" 2>/dev/null
  printf '\n%s\n' "$end"
  exit "$code"
}

# The whole disk with its partitions and what is on them.
look() { lsblk -po NAME,SIZE,TYPE,FSTYPE,LABEL,MOUNTPOINT,MODEL "$disk"; }

# Refuses a disk of which any part is in use, such as the one the system runs
# from. cryptsetup itself refuses one that only the kernel knows to be in use.
refuse_used() {
  used="$disk is in use"
  other='or take another disk. The disk this system runs from cannot be used.'
  mounts=$(lsblk -nro MOUNTPOINT "$disk")
  case $mounts in
    *[![:space:]]*) die "$used: something on it is mounted or is swap. Unmount it $other" ;;
  esac
  # lsblk shows the mount point on one disk of a btrfs only.
  names=$(lsblk -nro NAME "$disk")
  btrfs=$(ls /sys/fs/btrfs/*/devices 2>/dev/null) || :
  if printf '%s\n' "$btrfs" | grep -qxF -- "$names"; then
    die "$used: it belongs to a mounted btrfs. Unmount it $other"
  fi
  types=$(lsblk -nro TYPE "$disk")
  for type in $types; do
    case $type in
      disk | part) ;;
      *) die "$used: an open encrypted volume, LVM or RAID is on it ($type). Close that $other" ;;
    esac
  done
  systems=$(lsblk -nro FSTYPE "$disk")
  case $systems in
    *_member*) die "$disk belongs to LVM, RAID or ZFS. Take it out of there first or take another disk." ;;
  esac
}

[ "$(id -u)" = 0 ] || die "Run this as root: sudo sh $0"
for tool in lsblk cryptsetup mkfs.ext4; do
  command -v "$tool" >/dev/null || die "$tool is missing. Install it first."
done
for file in nails nails-init; do
  [ -f "$here/$file" ] || die "$file is missing. Run this script from the unpacked release archive."
done
trap finish EXIT
# A second signal must not stop finish. Ctrl-\ would skip it, so it does nothing.
trap 'trap "" HUP INT TERM; finish 1' HUP INT TERM
trap '' QUIT

ask 'Is the system that runs now the one you will use NAILS on? (yes or no)'
case $answer in
  no) ;;
  yes) die 'Making the volume here leaves traces. Use another computer, or start this one from a live system such as Tails.' ;;
  *) die 'Answer yes or no.' ;;
esac

if [ $# = 0 ]; then
  usb=$(lsblk -bdnro NAME,TYPE,SIZE,TRAN)
  usb=$(printf '%s\n' "$usb" | awk '$2 == "disk" && $3 > 0 && $4 == "usb" { print $1 }')
  [ "$usb" ] || die "There is no USB disk. Plug one in, or name another disk or a partition: sudo sh $0 /dev/sdX2"
  printf '\nThe USB disks:\n\n'
  for name in $usb; do
    lsblk -dnpo NAME,SIZE,MODEL "/dev/$name"
  done
  ask 'Which one do you want to use for the volume? Type its name:'
  printf '%s\n' "$usb" | grep -qxF -- "${answer#/dev/}" || die "$answer is none of these disks."
  dev=/dev/${answer#/dev/}
else
  dev=$(readlink -f -- "$1") || die "There is no $1."
fi
type=$(lsblk -dnro TYPE "$dev" 2>/dev/null) || type=
case $type in
  disk | part) ;;
  *) die "$dev is not a disk or a partition. Name one like /dev/sdX or /dev/sdX2." ;;
esac

# As long as the script holds the device open, the kernel gives its name to no
# other disk, even when it is unplugged. So the name means the same disk from
# here to the end.
exec 9<"$dev"
parent=$(lsblk -dnro PKNAME "$dev")
disk=${parent:+/dev/$parent}
disk=${disk:-$dev}
shown=$(look)
printf '\n%s\n' "$shown"
refuse_used

cat <<TEXT

This makes a LUKS volume on $dev and erases everything that is on it now.

Its header tells anyone who examines the disk that it holds an encrypted
volume. You need a believable reason for having one. docs/backends.md has the
volumes without such a header.
TEXT
ask "To erase $dev, type its name again:"
[ "${answer#/dev/}" = "${dev#/dev/}" ] || die "That is not $dev."
[ "$(look)" = "$shown" ] || die "$disk is not as shown above any more. Start again."

# In RAM. Its random name is the mapping's name too, so finish closes no other.
at=$(mktemp -d /run/data-XXXXXXXXXX)
map=${at##*/}
end="There is no finished volume on $dev. Run the script again to make one."
cat <<'TEXT'

cryptsetup now asks for YES, for the new passphrase twice and once more to open
the volume. docs/operator-guide.md (Passphrase strength) says how to choose one.
TEXT
cryptsetup luksFormat --type luks2 "$dev"
cryptsetup open "$dev" "$map"
mkfs.ext4 "/dev/mapper/$map"
mount "/dev/mapper/$map" "$at"
# Not install(1): on Fedora it gives the files an SELinux label that does not run.
cp -- "$here/nails" "$here/nails-init" "$at/"
chmod 755 "$at/nails" "$at/nails-init"
sync "$at/nails" "$at/nails-init"
end="The volume on $dev is ready. It holds nails and nails-init.
docs/kexec-install.md says what comes next."
