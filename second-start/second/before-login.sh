# The first thing of the second start. Until it is done nobody can log in, and when it fails the
# laptop goes off. It looks once more, brings the hidden files and makes the desktop look different.
. /run/second/common.sh; . $ours/disks.sh; exec 2> /dev/kmsg
off() { echo "<1>second-start: $*, switching off" > /dev/kmsg; sleep 3; exit 1; }

open=$(open_disks); [ -z "$open" ] || off "still open: $open"
[ "$(findmnt -no FSTYPE /)" = overlay ] || off 'no memory on top'
[ "$(findmnt -no FSTYPE /home)" = tmpfs ] || off 'no memory for the home'
! sed '1d; /^\/dev\/zram0 /d' /proc/swaps | grep . || off 'swap is on' # that one is only memory
read -r person < $ours/person
# An account from the server of a company is not in there, and our busybox looks nowhere else
cut -d: -f1 /etc/passwd | grep -qxF "$person" || sed 1d $ours/person >> /etc/passwd
home=$(getent passwd "$person" | cut -d: -f6); [ "$home" ] || off 'nobody to log in'
# A login shell below the normal home (Homebrew, Nix) is not here, and without one nobody gets in and no save runs
[ -x "$(getent passwd "$person" | cut -d: -f7)" ] || usermod -s /bin/sh "$person" || :
# only for the person, but in /home/firm/alice the first one is for everybody
mkdir -p "$home" $my; chmod 700 "$home" $my; cp $ours/vpn $my/
! command -v restorecon > /dev/null || restorecon "$home" # its name for SELinux
mount -o remount,ro /sys/firmware/efi/efivars || : # not every laptop has these

color=2c4f40 # of the hidden session, its text screens and its desktop, written as on a web page
set -- $(echo $color | sed 's/../0x& /g')
# the text screens have it in place of black. One line each for red, green and blue
printf '%s\n' $(($1)),170,0,170,0,170,0,170,85,255,85,255,85,255,85,255 \
  $(($2)),0,170,85,0,0,170,170,85,85,255,255,85,85,255,255 \
  $(($3)),0,0,0,170,170,170,170,85,85,85,85,255,255,255,255 > $ours/colors
setvtrgb $ours/colors; echo "P3 1 1 255 $(($1)) $(($2)) $(($3))" > $ours/color.ppm # and a picture of one point
# neither Linux nor systemd writes over our lines. One that starts with "quiet" has no text screen before its first sign,
# and a desktop that was ended with its picture leaves the screen switched off. The window switches it on
setlogcons 1; kill -55 1; chvt 9; $ours/window end < /dev/tty9 || :; echo . > /dev/tty9
# that, or a graphics card that is found late, makes Linux set the letters and the keyboard once more
udevadm settle -t 20 || :; systemctl start systemd-vconsole-setup || :; setfont -d -C /dev/tty9 || : # twice as big
# Arch presses pages together once more on their way to the swap (zswap) and keeps the last one of each processor. So that
# is off before the first secret, and only here, because NixOS can switch it on at each start
echo N > /sys/module/zswap/parameters/enabled || :
on_screen $busybox sh $ours/screen.sh "$home" "$person" || exit 1

# Only now, because nothing of ours may stand in the way of what the person keeps in the home.
[ ! -L "$home/Normal files" ] || rm "$home/Normal files" # a link could lead our mount anywhere
# A new home begins with the files that this Linux has for new people, and only a new one. NixOS has none
mkdir -p "$home/Normal files" || :; [ -e "$home/.saved" ] || cp -r --update=none /etc/skel/. "$home" 2> /dev/null || :
# All of it, because on another laptop the same person can have another number. But nothing that
# a service of the normal system has mounted there from the network
find "$home" $my -xdev -exec chown -h "$person:$(id -g "$person")" {} + || :
[ ! -d "$ours/low$home" ] || mount --rbind "$ours/low$home" "$home/Normal files" || :

# Every desktop starts what lies in "autostart". Gnome and KDE would lay a welcome over our setup. The one of Gnome comes
# only when its tour can run, on NixOS too, where nobody can delete a program. KDE now thinks that it was seen. And its
# search program takes only the names of the files, else it gets a part of each photo from the storage company at every login
! tour=$(command -v gnome-tour) || mount --bind /dev/null "$(readlink -f "$tour")" || :
mkdir -p /etc/xdg/autostart /run/environment.d
printf '[General]\nLastSeenVersion=99\nonly basic indexing=true\n' | tee /etc/xdg/plasma-welcomerc > /etc/xdg/baloofilerc || :
printf '[Desktop Entry]\nType=Application\nName=Desktop color\nExec=sh %s %s\n' \
  $ours/desktop.sh $color > /etc/xdg/autostart/second-start.desktop || :
# The search program of Gnome reads no file when it finds no rules for it. And Tor Browser has a Tor of its own, that can't
# go through ours. With this word it takes ours. Some desktops get such words from the first file, the others from the second
{ printf '\nTRACKER_EXTRACTOR_RULES_DIR=/\n'; ! grep -q '^tor=.*yes' $my/key || echo TOR_PROVIDER=none; } |
  tee -a /etc/environment > /run/environment.d/second-start.conf || :

# A Wi-Fi of one person only would end with the desktop, before the last save. In memory it
# belongs to everybody.
install -D -m 755 $ours/wifi-for-all.sh /etc/NetworkManager/dispatcher.d/50-second-start
$busybox sh $ours/save-as-person.sh timer
systemctl start --job-mode=ignore-dependencies second-start-last; leave_screen
