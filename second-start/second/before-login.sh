# The first thing of the second start. Until it is done nobody can log in, and when it fails the
# laptop goes off. It looks once more, brings the hidden files and makes the desktop look different.
. /run/second/common.sh; . $ours/disks.sh; exec 2> /dev/kmsg
off() { echo "<1>second-start: $*, switching off" > /dev/kmsg; sleep 3; exit 1; }

open=$(open_disks); [ -z "$open" ] || off "still open: $open"
[ "$(findmnt -no FSTYPE /)" = overlay ] || off 'no memory on top'
[ "$(findmnt -no FSTYPE /home)" = tmpfs ] || off 'no memory for the home'
! sed '1d; /^\/dev\/zram0 /d' /proc/swaps | grep . || off 'swap is on' # that one is only memory
read -r person < $ours/person
home=$(getent passwd "$person" | cut -d: -f6); [ "$home" ] || off 'nobody to log in'
mkdir -p "${home%/*}" # in /home/firm/alice the first one is for everybody
(umask 77; mkdir -p "$home" $my); : > $my/key; cp $ours/vpn $my/ # only for the person
! command -v restorecon > /dev/null || restorecon "$home" # its name for SELinux
mount -o remount,ro /sys/firmware/efi/efivars || : # not every laptop has these

color=2c4f40 # of the hidden session, its text screens and its desktop, written as on a web page
set -- $(echo $color | sed 's/../0x& /g')
# the text screens have it in place of black. One line each for red, green and blue
printf '%s\n' $(($1)),170,0,170,0,170,0,170,85,255,85,255,85,255,85,255 \
  $(($2)),0,170,85,0,0,170,170,85,85,255,255,85,85,255,255 \
  $(($3)),0,0,0,170,170,170,170,85,85,85,85,255,255,255,255 > $ours/colors
setvtrgb $ours/colors
# a graphics card that is found late makes Linux set the letters and the keyboard once more
udevadm settle -t 20 || :; systemctl start systemd-vconsole-setup || :
# neither Linux nor systemd writes over our lines
setlogcons 1; kill -55 1; chvt 9; setfont -d -C /dev/tty9 || : # letters twice as big
on_screen $busybox sh $ours/screen.sh "$home" "$person" || exit 1

# Only now, because nothing of ours may stand in the way of what the person keeps in the home.
[ ! -L "$home/Normal files" ] || rm "$home/Normal files" # a link could lead our mount anywhere
mkdir -p "$home/Normal files" || :
# All of it, because on another laptop the same person can have another number. But nothing that
# a service of the normal system has mounted there from the network
find "$home" $my -xdev -exec chown -h "$person:$(id -g "$person")" {} + || :
chmod 700 "$home" $my
[ ! -d "$ours/low$home" ] || mount --rbind "$ours/low$home" "$home/Normal files" || :

# Every desktop starts what lies here. The picture is one point
mkdir -p /etc/xdg/autostart; echo "P3 1 1 255 $(($1)) $(($2)) $(($3))" > $ours/color.ppm
printf '[Desktop Entry]\nType=Application\nName=Desktop color\nExec=sh %s %s\n' \
  $ours/desktop.sh $color > /etc/xdg/autostart/second-start.desktop || :
# Tor Browser has a Tor of its own, that can't go through ours. With this word it takes ours. Some desktops get
# such words from the first file, the others from the second one
! grep -q '^tor=.*yes' $my/key || { mkdir -p /run/environment.d
  printf '\nTOR_PROVIDER=none\n' | tee -a /etc/environment > /run/environment.d/second-start.conf; } || :

# A Wi-Fi of one person only would end with the desktop, before the last save. In memory it
# belongs to everybody.
install -D -m 755 $ours/wifi-for-all.sh /etc/NetworkManager/dispatcher.d/50-second-start
$busybox sh $ours/save-as-person.sh timer
systemctl start --job-mode=ignore-dependencies second-start-last; leave_screen
