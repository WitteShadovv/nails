#!/busybox sh
# The small computer of empty.nix: a program leaves its marks, then the last step of the second session runs
/busybox mkdir -p /bin /proc /sys /dev /oldroot /run /t; /busybox --install -s /bin; export PATH=/bin
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev; mount -t tmpfs -o size=5G t /t
while read -r m; do insmod "/mods/$m"; done < /mods/order
mkdir /cgroup; mount -t cgroup2 c /cgroup; echo +memory > /cgroup/cgroup.subtree_control # like systemd
mkdir /cgroup/init.scope; echo 1 > /cgroup/init.scope/cgroup.procs; umount /cgroup
echo 4G > /sys/block/zram0/disksize; mkswap /dev/zram0 # the same as in power-off.sh
head -c 1024 /dev/urandom > /dev/zram0; head -c 3050 /dev/urandom | dd of=/dev/zram0 bs=1036 seek=1
swapon /dev/zram0
ulimit -n 9000
# more than the memory, so that the swap is in use, as after a long session
yes "a big file" | head -c 2500m > /t/film
awk '/zram0/ {exit $4 < 200000}' /proc/swaps || echo "the swap is nearly empty" # the fourth word is what is used
rm /t/film; for _ in 1 2 3; do /marks; rm -rf /t/*; done; umount /t; sleep 4
# a file that a program of the desktop left in its shared memory
mkdir /dev/shm; mount -t tmpfs s /dev/shm
yes "MARK-DESK barley-overfull-unplug-dork-feeble" | head -c 2m > /dev/shm/left
echo 0 > /proc/sys/net/core/skb_defer_max # like ours, see power-off.sh
# what goes out and comes back through a network card. The last packets wait in the card's own pieces
ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0; sleep 2
yes "MARK-CARD barley-overfull-unplug-dork-feeble" | head -c 2m | timeout 60 nc 10.0.2.100 7 | wc -c
echo "MARKS are left"
! grep -q without /proc/cmdline || poweroff -f
# ours lies in memory that never goes into the swap, and nothing else is left
mkdir /last; mount -t tmpfs -o noswap i /last; cp /busybox /lock /empty.sh /last
for m in proc sys dev; do mkdir /last/$m; mount --move /$m /last/$m; done
exec switch_root /last /lock /busybox sh /empty.sh poweroff
