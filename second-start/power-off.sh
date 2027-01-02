#!/busybox sh
# systemd starts this file as the last step of a power-off, in place of the usual one. The normal
# system lies in /oldroot. It is taken down, the disks are closed, memory is laid on top and the
# same Linux starts a second time. When anything does not fit, the laptop just goes off.
# At the end switch_root wants to see a file /init
/busybox mkdir -p /bin /second /low /mem /new; /busybox --install -s /bin; /busybox touch /init
export PATH=/bin; exec < /dev/null 2> /dev/kmsg
off() { echo "<1>second-start: $*, switching off" > /dev/kmsg; sleep 3; poweroff -f; }

# a crash of Linux would write its log into the memory of the firmware
mount -o remount,kmsg_bytes=0 /sys/fs/pstore || mount -t pstore -o kmsg_bytes=0 p /sys/fs/pstore
# SELinux (Fedora) only watches until systemd reads its rules once more, as at every start. This first
# program may not order that, but one that it starts may, with the label from wait.rs
selinux=/sys/fs/selinux/enforce; [ ! -e $selinux ] || /busybox sh -c "echo 0 > $selinux"
stty -echo < /dev/tty0 # keys pressed too early do not show
# the waiting program had only a moment, so most tools still lie with it
p=/proc/$(cat /number)/root ours=/second/run/second
tar xzf $p/tools -C /second && cp $p/person $p/keyboards $p/mounts $p/vpn $p/wifi $ours/
[ -s $ours/mounts ] || off 'the tools are missing'
. $ours/disks.sh
# NixOS keeps all of a system in one folder. The boot menu hands it over as init=/nix/store/.../init
nixos=$(tr ' ' '\n' < /proc/cmdline | sed -n 's|^init=\(/nix/.*\)/init$|\1|p' | tail -1)

#=== the normal system is taken down completely
for i in $(seq 25); do # up to five seconds
  awk '$2 ~ /^\/oldroot/ {print $2}' /proc/mounts | tac | while read -r m; do umount "$m"; done
  grep -q ' /oldroot' /proc/mounts || break
  # A program can stay to the end like ours, with an @ in its name. Plymouth does, the start picture.
  # The last four have no disk behind them, so they may go later
  fuser -k -m $(grep '^/dev/' /proc/mounts | cut -d ' ' -f 2)
  for m in dev proc sys run; do umount -l /oldroot/$m 2> /dev/null; done; sleep .2
done
! cat /proc/mounts /proc/swaps | grep -E '^/| /oldroot' || off 'the normal system is still in use' # or a disk or swap

#=== every disk is closed and looked at again
# Linux can't close a drive for discs that holds none. The hidden session gets no such drive
for b in /sys/block/sr*/device/delete; do [ ! -e "$b" ] || echo 1 > "$b"; done
sync; for disk in $(disks); do blockdev --setro "/dev/$disk"; done
open=$(open_disks); [ -z "$open" ] || off "still open: $open"
echo '<5>second-start: the disks are closed' > /dev/kmsg

while read -r where disk kind part; do # / is the first one
  case $kind in ext4) how=noload ;; *) how=subvol=$part ;; esac
  mount -t $kind -o ro,$how "$disk" "/low$where" || off "$where of the normal system can not be read"
done < $ours/mounts
kill -9 -1; sleep .5 # the waiting program, the disks are held by our own view now
# Another Linux would have no lock at all, and one that waits for a crash (kdump) would write our memory to a disk.
# start.sh took it away, but a service can have brought it back. Linux says no here as long as it is there. Else it gives
# us the memory that was kept for it, often 512 MB, and that is emptied at the end like all other
echo 1 > /proc/sys/kernel/kexec_load_disabled
f=/sys/kernel/kexec_crash_size; [ ! -e $f ] || echo 0 > $f || off 'a crash would write the memory to a disk'
# kdump also wants that each small fault of a driver stops all of Linux, and that does not go away with it
echo 0 > /proc/sys/kernel/panic_on_oops
# What the second system does not need goes away from this running Linux. First all parts
# (partitions) that are not in use, Linux itself refuses the others. Then the disks without such a
# part.
for p in /sys/class/block/*/partition; do
  disk=$(readlink -f "${p%/*}/.."); $ours/lock hide "/dev/${disk##*/}" "$(cat "$p")"; done
for b in /sys/block/*; do
  # without "dev" it is a second, hidden name of an NVMe drive that is in use
  [ -e "$b/device" ] && [ -e "$b/dev" ] &&
    [ -z "$(ls "$b/holders"; ls -d "$b"/*/partition 2> /dev/null)" ] &&
    ! grep -q "^/dev/${b##*/} " /proc/mounts || continue
  for x in "$b/device/delete" "$b/device/device/remove" "$b/device/../remove"; do
    [ ! -e "$x" ] || { echo 1 > "$x"; break; }
  done; done

#=== memory on top. From here on our files lie in /run/second of the second system
# / gets 35 % of the memory and the home 45 %, both less when that leaves no 1500 MB for programs.
# Full they would freeze the laptop else
room=$(awk '/^MemTotal/ {m = $2 / 1024; print int(m * .2 < 1500 ? m - 1500 : m * .8)}' /proc/meminfo)
load() { # a part of Linux (a module) from the own system, so it fits this kernel
  mount --bind /proc /low/proc; mount --bind /sys /low/sys
  if [ "$nixos" ]; then chroot /low "$nixos/sw/bin/modprobe" -d "$nixos/kernel-modules" "$1"
  else chroot /low /sbin/modprobe "$1"; fi
  umount /low/proc /low/sys; }
load overlay; grep -q overlay /proc/filesystems || off 'no overlay in this Linux'
mount -t tmpfs -o mode=755,size=$((room * 35 / 80))m m /mem; n=0
while read -r where _; do
  case $where in /home | /home/*) continue ;; esac
  n=$((n + 1)); mkdir -m "$(stat -c %a "/low$where")" /mem/up$n; mkdir /mem/work$n
  mount -t overlay -o "lowerdir=/low$where,upperdir=/mem/up$n,workdir=/mem/work$n" o "/new$where" ||
    off 'no memory'
done < $ours/mounts
mount -t tmpfs -o mode=755,nosuid,nodev r /new/run
# An update that waits for the next start belongs to the normal system. Here it would come in place of our page, and
# later "Power off" would be a restart into it
(cd /new && rm -rf system-update etc/system-update var/lib/PackageKit/prepared-up* usr/lib/sysimage/libdnf5/offline/*)
# memory of its own for the very last step, see empty.sh. It never goes into the zram below, which would
# live to the end then and keep old pieces of the session
mkdir /new/run/initramfs; mount -t tmpfs -o mode=700,size=100%,noswap i /new/run/initramfs || off 'no memory'
cp /busybox $ours/lock /new/run/initramfs/; cp -a /second/run/. /new/run/
ours=/new/run/second; mkdir -p $ours/low $ours/bin /new/run/udev/rules.d; mkdir -m 700 $ours/my
# udev does not know any more which disks are open. So Files and the dock of Ubuntu would show each of them with a
# lock, and a click there asks for its password in vain. By name, so a stick that comes later is shown
disks | sed 's/.*/KERNEL=="&", ENV{UDISKS_IGNORE}="1"/' > /new/run/udev/rules.d/99-second-start.rules
chroot /new /run/second/busybox --install -s /run/second/bin
# the hidden home, still empty. The normal one is seen through a window (a bind mount) that
# can only be read
mount -t tmpfs -o mode=755,nosuid,nodev,size=$((room * 45 / 80))m h /new/home || off 'no memory for the home'
mount --rbind /low $ours/low

#=== what the first start left in Linux itself
# A program that Linux itself starts, for example after a crash, does not run under our lock. It
# loses the rights to open a disk, to look into other programs and to start another Linux (17, 19,
# 21 and 22 of the list in linux/capability.h). Nobody gets them back before the laptop is off
echo '4288020479 511' > /proc/sys/kernel/usermodehelper/bset || off 'Linux keeps its rights'
# Else up to 32 packets that were read wait for the next one on each processor, and at the end none comes any more.
# Then they are still in the memory when it is filled with zeros
echo 0 > /proc/sys/net/core/skb_defer_max
# the network program would take the old addresses for foreign ones
for i in /sys/class/net/*; do [ "${i##*/}" = lo ] || ip addr flush dev "${i##*/}"; done
find /sys/fs/cgroup -mindepth 1 -depth -type d -exec rmdir {} + 2> /dev/null
# The start picture (Plymouth) was killed with the screen in its hands. Then Linux shows no other screen,
# and chvt would wait for that forever
$ours/window end < /dev/tty0; chvt 1; stty -echo < /dev/tty0

#=== the second start
mount -t proc -o nosuid,noexec,nodev proc /new/proc
mount -t sysfs -o nosuid,noexec,nodev sysfs /new/sys
mount -t devtmpfs -o nosuid,mode=755 devtmpfs /new/dev
# What does not fit is pressed together inside the memory (zram), never on a disk. The one of the
# normal system goes away first. A Linux that has no zram goes on without it. Without groups for
# memory the last step, empty.sh, could go into the swap itself, so there is none then
rmmod zram; grep -q 'cgroup_disable=[^ ]*memory' /proc/cmdline || load zram; echo $((room * 2))M > /sys/block/zram0/disksize &&
  mkswap /dev/zram0 && chroot /new /run/second/busybox swapon /dev/zram0
# when even that is not enough, Linux ends the biggest program and does not stand still
echo 1000 > /sys/kernel/mm/lru_gen/min_ttl_ms
# NixOS makes its passwords and secrets here, and the key for them can lie in the normal home
[ -z "$nixos" ] || { mount --bind /low/home /new/home
  env -i IN_NIXOS_SYSTEMD_STAGE1=true "$(which chroot)" /new "$nixos/prepare-root" > /dev/kmsg 2>&1
  umount /new/home; }
# the labels of the folders that are new. Our programs are programs like all others. The last step
# itself is not in it, because SELinux lets the first program start nothing with another label
[ ! -e $selinux ] || { mount -t selinuxfs s /new/sys/fs/selinux
  for f in /new/etc/selinux/*/contexts/files; do
    echo '/run/(second|initramfs/busybox)(/.*)? system_u:object_r:bin_t:s0' >> "$f/file_contexts.local"; done
  chroot /new /sbin/restorecon -F $(cut -d ' ' -f 1 $ours/mounts) /home
  chroot /new /sbin/restorecon -RFx /run /run/initramfs; } # with -x not in all files of the normal system
# Our root is a folder in the /run of the normal system, so that one stays in the memory below the whole second
# system. Its small files would go into the zram between the pieces of the session, and hold those to the very end
find /run -xdev ! -path '/run/initramfs/*' ! -type d -exec rm -f {} +
for m in /low /mem /run /sys /dev /proc; do umount -l $m; done
exec /busybox env -i HOME=/ TERM=linux /busybox switch_root -c /dev/console /new /run/second/lock "${nixos:-/sbin}/init"
