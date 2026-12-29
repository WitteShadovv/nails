#!/busybox sh
# systemd starts this file as the last step of a power-off, in place of the usual one. The normal
# system lies in /oldroot. It is taken down, the disks are closed, memory is laid on top and the
# same Linux starts a second time. When anything does not fit, the laptop just goes off.
/busybox mkdir -p /bin /second /low /mem /new; /busybox --install -s /bin
export PATH=/bin; exec < /dev/null 2> /dev/kmsg
off() { echo "<1>second-start: $*, switching off" > /dev/kmsg; sleep 3; poweroff -f; }

# a crash of Linux would write its log into the memory of the firmware
mount -o remount,kmsg_bytes=0 /sys/fs/pstore || mount -t pstore -o kmsg_bytes=0 p /sys/fs/pstore
stty -echo < /dev/tty0 # keys pressed too early do not show
# the waiting program had only a moment, so most tools still lie with it
for p in /proc/[0-9]*/root/tools; do
  tar xzf $p -C /second && cp ${p%tools}person ${p%tools}keyboards /second/run/second/ && break
done; ours=/second/run/second
[ -s $ours/keyboards ] || off 'the tools are missing'
. $ours/linux.sh; . $ours/disks.sh
for w in /sys/class/watchdog/*; do # else it switches off in the middle of the session
  [ "$(cat $w/state)" != active ] || printf V > /dev/${w##*/}; done

#=== the normal system is taken down completely
root=$(awk '$2 == "/oldroot" {print $1}' /proc/mounts | tail -1)
plan_of_disks > /second/plan
home=$(awk '$2 == "/home" {print $1}' /second/plan)
for i in 1 2 3 4 5; do
  awk '$2 ~ /^\/oldroot/ {print $2}' /proc/mounts | tac | while read -r m; do umount "$m"; done
  grep -q ' /oldroot' /proc/mounts || break
  # A program can stay to the end like ours, with an @ in its name. Plymouth does, the start picture.
  # The last four have no disk behind them, so they may go later
  fuser -k -m $(grep '^/dev/' /proc/mounts | cut -d ' ' -f 2)
  for m in dev proc sys run; do umount -l /oldroot/$m 2> /dev/null; done; sleep 1
done
! grep -q ' /oldroot' /proc/mounts || off 'the normal system is still in use'
! grep '^/dev/' /proc/mounts || off 'a disk is still in use'
[ "$(wc -l < /proc/swaps)" = 1 ] || off 'swap is on'

#=== every disk is closed and looked at again
sync; for disk in $(disks); do blockdev --setro "/dev/$disk"; done
open=$(open_disks); [ -z "$open" ] || off "still open: $open"
echo '<5>second-start: the disks are closed' > /dev/kmsg

mount -t ext4 -o ro,noload "$root" /low || off 'the normal system can not be read'
[ -z "$home" ] || mount -t ext4 -o ro,noload "$home" /low/home || off 'no normal home'
kill -9 -1; sleep 1 # the waiting program, the disks are held by our own view now
# What the second system does not need goes away from this running Linux. First all parts
# (partitions) that are not in use, Linux itself refuses the others. Then the disks without such a
# part.
for p in /sys/class/block/*/partition; do
  disk=$(readlink -f "${p%/*}/.."); $ours/lock hide "/dev/${disk##*/}" "$(cat "$p")"; done
for b in /sys/block/*; do
  # without "dev" it is a second, hidden name of an NVMe drive that is in use
  [ -e "$b/device" ] && [ -e "$b/dev" ] &&
    [ -z "$(ls "$b/holders"; ls -d "$b"/*/partition 2> /dev/null)" ] &&
    ! grep -q " $(cat "$b/dev") " /proc/self/mountinfo || continue
  for x in "$b/device/delete" "$b/device/device/remove" "$b/device/../remove"; do
    [ ! -e "$x" ] || { echo 1 > "$x"; break; }
  done; done
echo 3 > /proc/sys/vm/drop_caches

#=== memory on top. From here on our files lie in /run/second of the second system
# / gets 35 % of the memory and the home 45 %, both less when that leaves no 1500 MB for programs.
# Full they would freeze the laptop else
room=$(awk '/^MemTotal/ {m = $2 / 1024; print int(m * .2 < 1500 ? m - 1500 : m * .8)}' /proc/meminfo)
load overlay; grep -q overlay /proc/filesystems || off 'no overlay in this Linux'
mount -t tmpfs -o mode=755,size=$((room * 35 / 80))m m /mem; mkdir -m 755 /mem/up /mem/work
mount -t overlay -o lowerdir=/low,upperdir=/mem/up,workdir=/mem/work o /new || off 'no memory'
mount -t tmpfs -o mode=755,nosuid,nodev r /new/run; cp -a /second/run/. /new/run/
ours=/new/run/second; mkdir -p $ours/low $ours/bin
for f in $(/busybox --list); do ln -s /run/second/busybox $ours/bin/$f; done
# the hidden home, still empty. The normal one is seen through a window (a bind mount) that
# can only be read
mount -t tmpfs -o mode=755,nosuid,nodev,size=$((room * 45 / 80))m h /new/home || off 'no memory for the home'
mount --rbind /low $ours/low

#=== what the first start left in Linux itself
# A program that Linux itself starts, for example after a crash, does not run under our lock. It
# loses the rights to open a disk, to look into other programs and to start another Linux (17, 19,
# 21 and 22 of the list in linux/capability.h). Nobody gets them back before the laptop is off
echo '4288020479 511' > /proc/sys/kernel/usermodehelper/bset || off 'Linux keeps its rights'
echo 1 > /proc/sys/kernel/kexec_load_disabled # another Linux would have no lock at all
# the network program would take the old addresses for foreign ones
for i in /sys/class/net/*; do [ "${i##*/}" = lo ] || ip addr flush dev "${i##*/}"; done
for k in m s q; do # shared memory without a program
  ipcs -$k | awk '$2 ~ /^[0-9]+$/ {print $2}' | while read -r i; do ipcrm -$k "$i"; done; done
find /sys/fs/cgroup -mindepth 1 -depth -type d -exec rmdir {} \; 2> /dev/null; chvt 1

#=== the second start
mount -t proc -o nosuid,noexec,nodev proc /new/proc
mount -t sysfs -o nosuid,noexec,nodev sysfs /new/sys
mount -t devtmpfs -o nosuid,mode=755 devtmpfs /new/dev
# What does not fit is pressed together inside the memory (zram), never on a disk. The one of the
# normal system goes away first. A Linux that has no zram goes on without it
rmmod zram; load zram; echo $((room * 2))M > /sys/block/zram0/disksize &&
  mkswap /dev/zram0 && chroot /new /run/second/busybox swapon /dev/zram0
# when even that is not enough, Linux ends the biggest program and does not stand still
echo 1000 > /sys/kernel/mm/lru_gen/min_ttl_ms
prepare_system /second/plan > /dev/kmsg 2>&1
for m in /low /mem /run /sys /dev /proc; do umount -l $m; done
/busybox touch /init # switch_root wants to see one
# with the plan of this session for all of it, also after a "nixos-rebuild test"
exec /busybox env -i HOME=/ TERM=linux SYSTEMD_FSTAB="$plan" /busybox switch_root \
  -c /dev/console /new /run/second/lock "$FIRST"
