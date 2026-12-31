#!/busybox sh
# The very last step of the second session. systemd has closed everything and leaves the rest to this,
# with "poweroff" or "reboot" as the first word. Memory keeps what was in it for some seconds without
# current, and through a restart, so zeros go over it.
/busybox mkdir -p /bin /zeros; /busybox --install -s /bin; export PATH=/bin; exec > /dev/null 2>&1
# When something stalls here, Linux itself switches off or restarts. That needs no memory at all. When
# Linux gives up, it restarts after a second
case $1 in reboot) key=b ;; *) key=o ;; esac; echo 1 > /proc/sys/kernel/panic
(sleep 60; echo '<1>second-start: the memory is not emptied' > /dev/kmsg; echo $key > /proc/sysrq-trigger) &
umount -l /oldroot; umount -l /run; /lock close # else the key of the normal disk stays
echo 0 > /sys/kernel/mm/lru_gen/min_ttl_ms; vm=/proc/sys/vm
# Linux keeps back as little as it can, also for each processor. With a boost it would keep more than
# the 8 MB below, and end us
echo 0 0 0 0 > $vm/lowmem_reserve_ratio; echo 1000000 > $vm/percpu_pagelist_high_fraction
echo 0 > $vm/watermark_boost_factor; echo 1024 > $vm/min_free_kbytes
# First all pieces of 2 MB. Linux fills them with zeros and says no when there is none left. Four beside
# each other. With "&" and "wait" it never goes on here, because systemd has blocked the signal for that
echo 99999999 > $vm/nr_overcommit_hugepages; mount -t hugetlbfs z /zeros; fallocate -l 128M /zeros/0
fill() { fallocate -l 999G /zeros/$1; }; fill 1 | fill 2 | fill 3 | fill 4
# Then what is smaller, but for 8 MB. Those get their turn when there is room again, because Linux
# takes the smallest pieces first
dd if=/dev/zero of=/small bs=1M count=$(awk '/^MemFree/ {print int($2 / 1024) - 8}' /proc/meminfo)
rm /zeros/0; dd if=/dev/zero of=/last bs=1M count=128
rm /zeros/1 # switching off needs some memory too
exec "$1" -f
