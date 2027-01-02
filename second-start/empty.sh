#!/busybox sh
# The very last step of the second session. systemd has closed everything and leaves the rest to this,
# with "poweroff" or "reboot" as the first word. Memory keeps what was in it for some seconds without
# current, and through a restart, so zeros go over it.
/busybox mkdir -p /bin /zeros /ram /ram2 /cgroup; /busybox --install -s /bin; export PATH=/bin; exec > /dev/null 2>&1
# When something stalls here, Linux itself switches off or restarts. That needs no memory at all. A driver that
# hangs can stall the switching off too, then it restarts. When Linux gives up, it restarts after a second. The second
# file makes it drop what programs shared with each other and left behind
case $1 in reboot) key=b ;; *) key=o ;; esac; echo 1 | tee /proc/sys/kernel/panic /proc/sys/kernel/shm_rmid_forced
(echo -1000 > /proc/self/oom_score_adj; sleep 60; echo '<1>second-start: the memory is not emptied' > /dev/kmsg
  for k in $key b; do echo $k > /proc/sysrq-trigger; sleep 10; done) &
# Most network cards that are off have no packets any more, with the names of places in them. Intel's Wi-Fi keeps
# some, and they are nearly all encrypted. "&", because a driver can hang.
# What programs left in /dev/shm and /run would stay as it is
for n in /sys/class/net/*; do ip link set "${n##*/}" down & done; umount -l /oldroot /run /dev/shm; vm=/proc/sys/vm
# Nothing of this shell, of dd or rm goes into the swap (zram) any more. At the end Linux would have no room to bring it
# back, and would give up. The swap itself can't be switched off, but /lock makes it forget everything
mount -t cgroup2 z /cgroup; echo 0 > "/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.swap.max"
# Linux keeps nothing back for itself or for one part of the memory
echo 0 > /sys/kernel/mm/lru_gen/min_ttl_ms; echo 0 0 0 0 > $vm/lowmem_reserve_ratio
for x in watermark_boost_factor min_free_kbytes panic_on_oom; do echo 0 > $vm/$x; done
# What went through a socket, and the names of files, lie in small pieces that Linux shares out itself. It gives
# back those that nobody uses. Then /lock takes the key of the normal disk away, and writes zeros into the others. Its
# random pages have to reach the swap, so it goes out of our group first
give_back() { echo 3 > $vm/drop_caches; for s in /sys/kernel/slab/*/shrink; do echo 1 > "$s"; done
  (echo 0 > /cgroup/cgroup.procs; exec /lock close); }
# First all pieces of 2 MB, also those that somebody keeps for virtual machines. Linux fills them with zeros and says no
# when there is none left. Four beside each other. With "&" and "wait" it never goes on here, because systemd has
# blocked the signal for that
give_back; large=/sys/kernel/mm/hugepages; for x in "$large"/*/nr_hugepages; do echo 0 > $x; done
echo 99999999 > $large/hugepages-2048kB/nr_overcommit_hugepages; mount -t hugetlbfs -o pagesize=2M z /zeros
fill() { fallocate -l 999G /zeros/$1; }; fill 1 | fill 2 | fill 3 | fill 4
# Each processor keeps some free pieces for itself and gives them back when it is switched off. Only the first stays on.
# Its pieces of 8 to 32 KB, as the network card had them, come only to somebody who wants that much, as /lock does
for c in /sys/devices/system/cpu/cpu[1-9]*/online; do echo 0 > "$c"; done; give_back
# Then what is smaller, until nothing at all is left and Linux ends who asks for more. Only dd allows that. What was
# in pipes, also the five words, lies in what Linux takes last, and it keeps memory apart by kind. So one dd takes the
# kind that can be moved, and one the other kind. And all of it twice, each time with everything free again.
# The last processor keeps free pages in a list for each kind, each size and each part of the memory, and for some of
# them nobody would ask again. Linux gives all of them back when it is short of memory, could take a page back from
# somebody and still finds none (__alloc_pages_direct_reclaim). So before each dd it reads from the swap, which is empty
# now. What it read it may take back at any time. Page by page, because large pieces do not go through these lists. With
# "chrt" this shell and all that it starts go before everybody else, or a helper of Linux (kswapd) takes the pages back
# before dd finds none. A Linux that refuses this goes on without it. While dd runs the lists are large (an eighth of
# the memory). In small ones there is no room for what comes back. Then dd gets that, and Linux does not empty them
mount -t tmpfs -o noswap,size=100% z /ram; mount -t ramfs z /ram2; echo 0 > /sys/block/zram0/queue/read_ahead_kb
# The 8 MB that dd has for itself are free again when it ends, for rm and what comes after it. Fedora lets only rm
# touch these files and not this shell
zeros() { (echo 1000 > /proc/self/oom_score_adj; exec dd if=/dev/zero of="$1" bs=8M); }; chrt -p 1 $$
lists=$vm/percpu_pagelist_high_fraction; for f in /ram/z /ram2/z /ram/z /ram2/z; do
  rm -f /ram/z /ram2/z; head -c 99m /dev/zram0; echo 8 > $lists; zeros $f; echo 0 > $lists; done
rm /zeros/1; "$1" -f # without "exec", see the labels in power-off.sh
