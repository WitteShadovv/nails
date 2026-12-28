# All disks and their parts, without those that are only memory.
disks() {
  for b in /sys/class/block/*; do
    case ${b##*/} in zram* | loop* | ram*) continue ;; esac
    [ ! -b "/dev/${b##*/}" ] || [ "$(cat "$b/size")" = 0 ] || echo "${b##*/}"
  done; }
open_disks() { for d in $(disks); do [ "$(cat /sys/class/block/$d/ro)" = 1 ] || echo $d; done; }
