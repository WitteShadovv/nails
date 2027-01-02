#!/busybox sh
# The small computer of empty.nix: a program leaves its marks, then the last step of the second session runs
/busybox mkdir -p /bin /proc /sys /dev /oldroot /run /t; /busybox --install -s /bin; export PATH=/bin
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev; mount -t tmpfs -o size=5G t /t
while read -r m; do insmod "/mods/$m"; done < /mods/order
mkdir /cgroup; mount -t cgroup2 c /cgroup; echo +memory > /cgroup/cgroup.subtree_control # like systemd
mkdir /cgroup/init.scope; echo 1 > /cgroup/init.scope/cgroup.procs; umount /cgroup
echo N > /sys/module/zswap/parameters/enabled # like ours, see second/before-login.sh
echo 4G > /sys/block/zram0/disksize; mkswap /dev/zram0; swapon /dev/zram0
ulimit -n 9000
# more than the memory, so that the swap is in use, as after a long session
yes "a big file" | head -c 2500m > /t/film
awk '/zram0/ {exit $4 < 200000}' /proc/swaps || echo "the swap is nearly empty" # the fourth word is what is used
# once on each processor, because each keeps copies of its own. The first one comes last, it stays on to the very end
rm /t/film; for who in 8 4 2 1; do taskset $who /marks; rm -rf /t/*; done; umount /t; sleep 4
# a file that a program of the desktop left in its shared memory
mkdir /dev/shm; mount -t tmpfs s /dev/shm
yes "MARK-DESK barley-overfull-unplug-dork-feeble" | head -c 2m > /dev/shm/left
echo 0 > /proc/sys/net/core/skb_defer_max # like ours, see power-off.sh
# what goes out and comes back through a network card. The last packets wait in the card's own pieces
ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0; sleep 2
yes "MARK-CARD barley-overfull-unplug-dork-feeble" | head -c 2m | timeout 60 nc 10.0.2.100 7 | wc -c
# the words of 200 programs that end at the very last, each with a line in a pipe that nobody read. Those of /marks ended
# long ago, and what came later can lie over them
SECRET=$(yes "MARK-ARGS barley-overfull-unplug-dork-feeble" | head -c 60000); export SECRET
for _ in $(seq 200); do echo "MARK-LINE barley-overfull-unplug-dork-feeble" | (sleep 1) & done; wait; unset SECRET
# or a mark in nearly every free page. The first processor gives them back, and it keeps some for itself. Linux has a
# list for each kind. The big file lies in the kind that every later file uses too. Long names lie in another one, and
# in the lower part of the memory, because the big file has filled the upper one
if grep -q full /proc/cmdline; then
  mkdir /full; mount -t tmpfs -o size=2G,nr_inodes=0 f /full; long=$(printf %0180d 0)
  yes "MARK-FULL barley-overfull-unplug-dork-feeble" |
    head -c "$(awk '/MemAvailable/ {print $2 - 150000}' /proc/meminfo)k" > /full/all
  for i in $(seq 30000); do : > "/full/MARK-KEPT barley-overfull-unplug-dork-feeble $long$i"; done
  ls -l /full/all; taskset 1 rm /full/all; taskset 1 umount /full; sleep 2
  awk '/^Node/ {zone = $4} $1 == "cpu:" {cpu = $2} $1 == "count:" && cpu == 0 {
    print "kept by the first processor in", zone, $2}' /proc/zoneinfo
fi
echo "MARKS are left"; awk '$1 == "cma" {n += $2} END {print "pages kept for the next Linux:", n}' /proc/zoneinfo
! grep -q without /proc/cmdline || poweroff -f
# ours lies in memory that never goes into the swap, and nothing else is left
mkdir /last; mount -t tmpfs -o noswap i /last; cp /busybox /lock /empty.sh /last
! grep -q skip /proc/cmdline || sed -i 's/all .lock close [0-9]*; //' /last/empty.sh
for m in proc sys dev; do mkdir /last/$m; mount --move /$m /last/$m; done
exec switch_root /last /lock /busybox sh /empty.sh poweroff
