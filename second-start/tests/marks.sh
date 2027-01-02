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
echo "MARKS are left"; awk '$1 == "cma" {n += $2} END {print "pages kept for the next Linux:", n}' /proc/zoneinfo
! grep -q without /proc/cmdline || poweroff -f
# ours lies in memory that never goes into the swap, and nothing else is left
mkdir /last; mount -t tmpfs -o noswap i /last; cp /busybox /lock /empty.sh /last
# Linux writes down each time that it gives back all that processors keep. Shown before each round and after the last,
# only with what the shell can do itself. There is no memory left for another program
# shellcheck disable=SC2016 # sed looks for these letters, they are no variables here
case $(cat /proc/cmdline) in
  *skip*) sed -i 's/head [^;]*zram0; //; s#echo [09]* > $large/nr_hugepages[; ]*##' /last/empty.sh ;; # as it was before
  *unread*) sed -i 's/head [^;]*zram0; //' /last/empty.sh ;;
esac
# with this a processor may keep as many free pages for itself as on a laptop with 20 GB, more than dd gives back
! grep -q large /proc/cmdline || echo 200 > /proc/sys/vm/watermark_scale_factor
mkdir /last/trace; mount -t tracefs t /last/trace; echo 256 > /last/trace/buffer_size_kb
echo 'p:lists __drain_all_pages.part.0 zone=%di:u64' > /last/trace/kprobe_events
echo 'zone == 0' > /last/trace/events/kprobes/lists/filter; echo 1 > /last/trace/events/kprobes/lists/enable
cat > /last/count.sh << 'END'
while read -r what n; do case $what in entries:) echo "<1>lists given back: $n" > /dev/kmsg ;; esac
done < /trace/per_cpu/cpu0/stats
END
sed -i 's#^for kind in .*; do #&. /count.sh; #; s#"); done$#&; . /count.sh#' /last/empty.sh
for m in proc sys dev; do mkdir /last/$m; mount --move /$m /last/$m; done
exec switch_root /last /lock /busybox sh /empty.sh poweroff
