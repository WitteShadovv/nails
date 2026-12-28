# The first thing of the second start. Until it is done nobody can log in, and when it fails the
# laptop goes off. It looks once more, brings the hidden files and makes the desktop look different.
. /run/second/common.sh; . $ours/disks.sh; exec 2> /dev/kmsg
off() { echo "<1>second-start: $*, switching off" > /dev/kmsg; sleep 3; exit 1; }

open=$(open_disks); [ -z "$open" ] || off "still open: $open"
[ "$(findmnt -no FSTYPE /)" = overlay ] || off 'no memory on top'
[ "$(findmnt -no FSTYPE /home)" = tmpfs ] || off 'no memory for the home'
[ "$(wc -l < /proc/swaps)" = 1 ] || off 'swap is on'
read -r person < $ours/person
home=$(getent passwd "$person" | cut -d: -f6); [ "$home" ] || off 'nobody to log in'
mkdir -p "$home" $my; : > $my/key
mount -o remount,ro /sys/firmware/efi/efivars || : # not every laptop has these

# dark red in place of black, on the text screens too. One line each for red, green and blue
printf '%s\n' 90,170,0,170,0,170,0,170,85,255,85,255,85,255,85,255 \
  0,0,170,85,0,0,170,170,85,85,255,255,85,85,255,255 \
  0,0,0,0,170,170,170,170,85,85,85,85,255,255,255,255 > $ours/colors; setvtrgb $ours/colors
# neither Linux nor systemd writes over our lines
setlogcons 1; kill -55 1; chvt 9
$busybox setsid -c $busybox sh $ours/screen.sh "$home" "$person" < /dev/tty9 > /dev/tty9 || exit 1

# Only now, because nothing of ours may stand in the way of what the person keeps in the home.
mkdir -p "$home/Normal files" || :
# All of it, because on another laptop the same person can have another number
chown -hR "$person:$(id -g "$person")" "$home" $my || :
chmod 700 "$home" $my
[ ! -d "$ours/low$home" ] || mount --bind "$ours/low$home" "$home/Normal files" || :

# Every desktop starts what lies here
mkdir -p /etc/xdg/autostart
printf '[Desktop Entry]\nType=Application\nName=Hidden\nExec=sh %s/red.sh\n' $ours \
  > /etc/xdg/autostart/second-start.desktop || :

# A Wi-Fi of one person only would end with the desktop, before the last save. In memory it
# belongs to everybody.
install -D -m 755 $ours/wifi-for-all.sh /etc/NetworkManager/dispatcher.d/50-second-start
$busybox sh $ours/save-as-person.sh timer; chvt 1; setlogcons 0
