#!/busybox sh
# The first program of the emulated computer of lock.nix. It closes throwaway disks like
# power-off.sh, starts the lock (or not) and then tries to write to them.
if [ "${1-}" != second ]; then
  /busybox mkdir -p /bin /proc /sys /dev /tmp /mnt/ext4 /mnt/vfat; /busybox --install -s /bin
  export PATH=/bin; mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
  mount -t tmpfs t /tmp; exec > /dev/console 2>&1 < /dev/console
  while read -r m; do insmod "/mods/$m"; done < /mods/order
  for d in sda sdb sdc nvme0n1 ng0n1 mmcblk0 vda2 vdb vdc vdd sg0; do
    for _ in $(seq 100); do [ ! -e /dev/$d ] || break; sleep .2; done; done
  # with programs of a third kind (x32) every number would need a second look
  zcat /proc/config.gz | grep 'X86_X32_ABI is not set' || echo "WAY x32 WORKED"
  sleep 1
  for b in /sys/block/sd*; do n=${b##*/} # the numbers of the disks are drawn new at every start
    if [ -e "$b/${n}1" ]; then late=$n
    elif grep -q ATA "$b/device/vendor"; then sata=$n; else scsi=$n; fi
  done; export late sata scsi
  /lock hide /dev/vda 1; [ -e /sys/class/block/vda1 ] || echo "CASE a part is hidden"
  for d in $scsi $sata $late ${late}1 ${late}2 nvme0n1 mmcblk0 vda vda2 vdb vdc; do
    blockdev --setro "/dev/$d"; done
  mount -t ext4 -o ro /dev/vdb /mnt/ext4; mount -t vfat -o ro /dev/vdc /mnt/vfat
  case $(cat /proc/cmdline) in *without*) set -- ;; *) set -- /lock # and the lines that belong to it
    eval "$(grep '^echo .* > /proc/sys/kernel/' /power-off.sh)" ;; esac
  exec /tries held "$@" /busybox sh /init second
fi

one=$(pidof lock); sleep 1
# systemd tells about all devices once more at the start, this wakes up the one that listens
for u in /sys/class/scsi_generic/*/uevent; do echo add > "$u"; done; sleep 1
[ -z "$one" ] || /tries numbers
/tries ways "/dev/$scsi" "/dev/$sata" "/dev/$(ls "/sys/block/$scsi/device/scsi_generic")"

echo "CASE a program that Linux itself starts, here in place of modprobe:"
cat > /tmp/helper << 'END'
#!/busybox sh
exec > /tmp/said 2>&1; echo "ORDINARY Linux can still start a program"
/busybox blockdev --setrw /dev/nvme0n1 && echo "WAY program of Linux WORKED" ||
  echo "WAY program of Linux nothing"
END
chmod 755 /tmp/helper; echo /tmp/helper > /proc/sys/kernel/modprobe
mount -t nosuch n /mnt 2> /dev/null; sleep 1; cat /tmp/said

echo "CASE a disk that comes later:"
echo 1 > "/sys/block/$late/device/delete"; sleep 1
for h in /sys/class/scsi_host/*/scan; do echo '- - -' > "$h"; done
for _ in $(seq 100); do [ ! -e "/dev/${late}2" ] || break; sleep .2; done; sleep 2
for d in "$late" "${late}1" "${late}2"; do
  dd if=/dev/zero of="/dev/$d" bs=512 count=1 seek=4000 conv=notrunc,fsync 2> /dev/null &&
    way=WORKED || way=nothing; echo "WAY write to a later disk or part $way"; done
sg=$(ls "/sys/block/$late/device/scsi_generic")
(: <> "/dev/$sg") & sleep 2; kill $! 2> /dev/null && way=nothing || way=WORKED # it waits for ever
echo "WAY open a later sg $way"

# what has to go on working
mkdir /tmp/m; dd if=/dev/zero of=/tmp/disk bs=1M count=8 2> /dev/null; loop=$(losetup -f)
losetup "$loop" /tmp/disk && mkfs.ext2 "$loop" > /dev/null && mount -t ext4 "$loop" /tmp/m &&
  echo x > /tmp/m/x && umount /tmp/m && losetup -d "$loop" && echo "ORDINARY loop works"
mount -t tmpfs t /tmp/m && umount /tmp/m && echo "ORDINARY mount works"
umount /mnt/ext4 && mount -t ext4 -o ro "/dev/${late}1" /mnt/ext4 && cat /mnt/ext4/letter

# known and not closed: zram can lay its memory on a disk that nobody uses, even on a closed one
echo "/dev/${late}2" > /sys/block/zram0/backing_dev && echo 4M > /sys/block/zram0/disksize &&
  dd if=/tries of=/dev/zram0 bs=4096 count=16 2> /dev/null; sync
echo all > /sys/block/zram0/idle; echo idle > /sys/block/zram0/writeback
echo "KNOWN zram on a closed disk: $(cat /sys/block/zram0/bd_stat)"
cat /sys/class/zram-control/hot_add > /dev/null # makes zram1
echo /dev/vdc 2> /dev/null > /sys/block/zram1/backing_dev && in_use=taken || in_use=refused
echo "KNOWN zram on a disk in use: $in_use"

if [ -n "$one" ]; then
  for s in HUP INT USR1 TERM; do
    kill -$s "$one"; sleep .5
    echo "CASE signal $s: $(kill -0 "$one" 2> /dev/null && echo lives || echo ended)"; done
  (: <> "/dev/$sg") && echo "KNOWN once our program was ended the sg doors are open"
fi
echo "END OF CASES"; sync; poweroff -f
