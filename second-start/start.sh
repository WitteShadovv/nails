# Looks if this laptop fits, fetches the tools into memory and leaves a small program waiting.
# Nothing is written to the disk.
WAIT=720   # seconds until the waiting program forgets itself. We say ten minutes, and switching off takes time too
LEAST=2600 # MB of memory
LINUXES='nixos arch fedora debian ubuntu linuxmint' # where whole sessions were tried. Relatives count as unknown until somebody tries them

export LC_ALL=C.UTF-8 # we read what other programs say, and they do not say it in every language
umask 022 # careful people have a stricter one, but the person has to read some of our files
say() { printf '%s\n' "$@" | fold -s -w 76 | sed 's/^/  /' > /dev/tty; }
no() { say "$@" 'Nothing was changed.'; exit 1; }
waiting() { pgrep -u 0 -f '^@wait' > /dev/null; }

look() {
  person=${SUDO_USER:-root}
  [ "$(id -u)" = 0 ] && [ "$person" != root ] || no 'Type  sudo -i  first, then  sh  and the public lines again.'
  # not into this shell, because it has a VERSION too
  linux=$(. /etc/os-release; echo "$ID")
  case " $LINUXES " in *" $linux "*) ;; *) no "This does not work on your Linux ($linux) yet." ;; esac
  # those of Debian 13, the oldest where whole sessions were tried. NixOS lets people choose an older Linux
  [ "$(systemctl show -P Version | cut -c1-3)" -ge 257 ] 2> /dev/null && printf '6.12\n%s\n' "$(uname -r)" | sort -CV ||
    no 'Your Linux is too old for this.'
  # it only looks, the power-off loads it. After an update of Linux it is often gone until the next start
  grep -qw overlay /proc/filesystems || grep -qx 0 /proc/sys/kernel/modules_disabled ||
    no 'Your Linux takes no new parts after its start (security.lockKernelModules). Switch that off first.'
  modprobe -nq overlay || no 'A part of Linux is missing (overlay). Restart the laptop, then type the lines again.'
  for p in findmnt lsblk dmsetup tar ip; do # without one of them the questions below would find nothing wrong
    command -v $p > /dev/null || no "Your Linux has no $p."; done
  home=$(getent passwd "$person" | cut -d: -f6)
  case $home in /home/?*) ;; *) no "Your home is $home. Only one below /home works here." ;; esac
  ! findmnt -rno TARGET,FSTYPE | grep -q "^$home " ||
    no "$home comes from the network or is a drive of its own." 'That does not work here.'
  ! findmnt -rno TARGET,FSTYPE | grep -E '^/(home|nix|var)? ' | grep -qvE ' (ext4|btrfs)$' ||
    no 'This needs ext4 or btrfs disks. Yours is another kind.'
  # A question that says yes by itself must not end an installation in the middle, or worse, new firmware. Apt, dnf,
  # PackageKit and fwupd all lock the power-off meanwhile, only pacman does not. Who just delays it does nothing now
  ! { systemd-inhibit --list; pgrep -lx pacman; } | grep -qE ' root .*shutdown.* block *$| pacman$' ||
    no 'Your Linux installs something now. Wait until that has ended.'
  # Fine are another part of the same disk, the programs of snap, and what the person mounts at each start (fstab).
  # But an encrypted one would be locked too late, see below. This comes before the RAID, because an open
  # volume of VeraCrypt is of no kind that lsblk knows
  more=$(findmnt -vrno TARGET,SOURCE -t nosquashfs | awk -v kept=" $(findmnt -srno TARGET | tr '\n' ' ')" '
    $2 !~ "^/dev/" || $1 ~ "^/(boot|boot/efi|efi)$" || $2 !~ "^/dev/(mapper|dm-|loop)" && index(kept, " " $1 " ") {next}
    $1 ~ "^/(home|nix|var)?$" {own[$2]} !($2 in own) {print $1}')
  [ -z "$more" ] || no "There is one more disk in use: $more" 'Eject it, then type the lines again.'
  # Linux itself still writes to the parts of a RAID after they are closed, so only plain disks
  [ ! -d /sys/module/zfs ] && [ -z "$(
    lsblk -rno NAME,TYPE | awk '/^bcache/ || $2 !~ /^(disk|part|crypt|lvm|rom|loop)$/'
    printf '%s\n' /sys/fs/btrfs/*-*/devices/* | awk -F/ 'had[$5]++' # one btrfs on two disks
    dmsetup table | awk 'NF > 3 && $4 !~ /^(crypt|linear|striped)$/')" ] ||
    no 'This laptop has a RAID, ZFS, a cache or thin volumes.' 'I can not close those safely.'
  # A home on an encrypted disk of its own. Linux wants to lock it before the log ends, and the log would
  # tell that it could not, because ours holds it. The one of / is in use at every power-off, also without us
  late=$(lsblk -rnso NAME,TYPE "$(findmnt -vno SOURCE /home)" 2> /dev/null | awk '$2 == "crypt" {print $1}')
  [ -z "$late" ] || lsblk -rnso NAME "$(findmnt -vno SOURCE /)" | grep -qx "$late" ||
    ! systemctl show -P Conflicts "systemd-cryptsetup@$(systemd-escape "$late").service" | grep -q umount ||
    no "The log would tell of your sessions, because of the disk $late." "In /etc/crypttab its line needs the \
word  x-initrd.attach  among the last ones, with a comma before it. Then restart."
  systemctl -q is-active NetworkManager || no 'This needs NetworkManager.'
  [ $(($(awk '/^MemTotal/ {print $2}' /proc/meminfo) / 1024)) -ge $LEAST ] || no 'This laptop has too little memory.'
  ! waiting || no 'It is ready already. Click "Power off".'
  # When Linux crashes, a second one (kdump) writes the memory to a disk. This takes it away until the next start, and no
  # log tells it. It comes last, because all before it only looks. Where Linux forbids it the person has to do it
  ! grep -qs 1 /sys/kernel/kexec_crash_loaded || kexec -p -u || no 'A crash would write the memory to a disk (kdump).' \
    'Switch that off and restart. On Ubuntu:  sudo systemctl disable kdump-tools'; }

as_person() { # with the rights of the person and out of their group, else it counts as a stranger's call
  uid=$(id -u "$person")
  sh -c 'echo $$ > "$0"; exec "$@"' "/sys/fs/cgroup/user.slice/user-$uid.slice/user@$uid.service/init.scope/cgroup.procs" \
    setpriv --reuid "$uid" --regid "$(id -g "$person")" --init-groups \
    env -i "PATH=$PATH" "XDG_RUNTIME_DIR=/run/user/$uid" "$@" 2> /dev/null; }
wifi_password() { # one that only the desktop knows is out of reach after the click. So it comes along in memory
  id=$(nmcli -t -f UUID,TYPE con show --active 2> /dev/null | sed -n 's/:802-11-wireless$//p')
  # one that wants a name too, like eduroam, has its password at another place
  word=802-1x.password; [ "$(nmcli -g $word-flags con show "${id:-none}" 2> /dev/null)" ] || word=802-11-wireless-security.psk
  kept=$(nmcli -e no -g connection.permissions,$word-flags con show "${id:-none}" 2> /dev/null)
  # what belongs to two people counts like what belongs to all
  case $(echo "$kept" | tr -d '\n') in '' | 0*) return ;; *,* | [1-9]*) right=system ;; *) right=own ;; esac
  # The network program asks the desktop then. Who may not order that would see a window, and the log tells of it
  # The keyring of Fedora (oo7) always writes into the log that it was asked
  as_person nmcli -w 30 -t -f PERMISSION,VALUE general permissions | grep -q "settings.modify.$right:yes" &&
    ! pgrep -u "$person" '^oo7-daemon$' > /dev/null || return
  secret=$(as_person timeout 30 nmcli -s -e no -g $word con show "$id")
  export wifi="${secret:+$id $word $secret}"; }

# of NixOS, and of all others
KEYBOARD_NAMES="/run/current-system/systemd/share/systemd/kbd-model-map /usr/share/systemd/kbd-model-map"
# The keyboards of the desktop as "layout+variant", the last used one first. Gnome keeps its own
# list. For any other desktop it is the one of the system.
desktop_keyboards() {
  tr '\0' '\n' 2> /dev/null < "$home/.config/dconf/user" | sed -n '/xkb$/{n;p;}'
  # the second file is the one of Debian, with lines like XKBLAYOUT="de"
  cat /etc/X11/xorg.conf.d/00-keyboard.conf /etc/default/keyboard 2> /dev/null | tr '="' ' ' |
    awk 'NF < 2 {next} {name = tolower($(NF - 1))} name == "xkblayout" {n = split($NF, l, ",")}
      name == "xkbvariant" {split($NF, v, ",")}
      END {for (i = 1; i <= n; i++) print l[i] (v[i] != "" ? "+" v[i] : "")}'; }
keyboards() { # the text screen has other names for them
  { desktop_keyboards | while IFS=+ read -r layout variant; do
    cat $KEYBOARD_NAMES 2> /dev/null | awk -v l="$layout" -v v="${variant:--}" '$2 != l {next}
      !name || $4 == v {name = $1} $4 == v {exit} END {if (name) print name}'; done
  sed -n "s/[\"'[:space:]]//g; s/^KEYMAP=//p" /etc/vconsole.conf 2> /dev/null
  echo us; } | awk 'NF && !had[$0]++' | tr '\n' ' '; }

# Runs in a view of its own (a mount namespace), nobody else sees what is mounted here. The memory
# is a ramfs, because Linux never moves that to the swap area.
fetch() {
  # Out of the group of this terminal (its cgroup). Else the log of systemd counts what we fetch, and
  # systemd would not let the waiting program live to the end
  echo $$ > /sys/fs/cgroup/cgroup.procs
  mkdir -p /run/second && mount -t ramfs -o mode=700 r /run/second && cd /run/second ||
    no 'No memory.'
  # with the line of /etc/passwd, see before-login.sh. Anything but "*" there would want one in /etc/shadow too
  printf '%s\n' "$1" "$(getent passwd "$1" | sed 's/:[^:]*/:*/')" > person
  echo "$2" > keyboards; (umask 77; printf '%s\n' "$wifi" > wifi); unset wifi
  whole() { [ "$(cat tools 2> /dev/null | sha256sum)" = "$FINGERPRINT  -" ]; }
  # P is an address that the person gave, see first.sh. The tools lie beside it. A place that sends
  # almost nothing for 20 seconds is left for the next one
  for t in ${P:+${P%/*}/c} $TOOLS; do
    timeout --foreground 600 curl -qfsS --connect-timeout 20 -y 20 -Y 1000 --max-filesize $SIZE \
      -- "$t" > tools 2> /dev/null; ! whole || break
  done; whole || no 'The tools did not come whole. Type the lines again.'
  tar xzf tools busybox wait shutdown || no 'No memory.'
  # what the second system needs of the disks: where it lies, the disk, its kind, the part of a btrfs disk.
  # A folder that is there under a second name (a bind mount) does not count
  findmnt -vrno TARGET,SOURCE,FSTYPE,FSROOT,OPTIONS | awk '$2 ~ "^/dev/" && $1 !~ "^/(boot|efi)" &&
    ($3 == "ext4" ? $4 == "/" : index($5 ",", "subvol=" $4 ",")) {print $1, $2, $3, $4}' > mounts
  # With a VPN the hidden session waits for one too. These are the ones that NetworkManager can start
  { ! tunnel || { echo on; nmcli -t -f TYPE,UUID con show --active | sed -nE 's/^(vpn|wireguard)://p'; }; } > vpn
  # these disks have to stay unlocked until the end: all that hold a part of the normal system
  disks=$(findmnt -vrno SOURCE -t nosquashfs | grep '^/dev/' | sort -u | tr '\n' ' ')
  export WAIT disks
  # The waiting program has only our memory as its root, so it never holds the normal system open.
  # systemd leaves a program of root alive until the end when its name begins with @. It waits for
  # "cat" before it looks for what we put there, and that ends when the waiting program is ready
  # shellcheck disable=SC2016 # the inner shell fills these in
  setsid unshare -m sh -ec '
    trap "" TERM; mkdir -p proc dev old; mount --bind /dev dev; mount -t proc p proc
    ./busybox pivot_root . old; cd /
    exec /busybox sh -ec "{ /busybox umount -l /old; exec -a @wait /wait $WAIT $disks & } | /busybox cat"
  ' < /dev/null > /dev/null 2>&1 &
}

desktop_asks() { # the call that a click on "Power off" makes. Gnome, Cinnamon and Mate, then KDE
  # without a desktop the question itself would start this program, and the log would tell
  pgrep -u "$person" '^dbus-' > /dev/null || return
  for call in 'gnome.SessionManager /org/gnome/SessionManager org.gnome.SessionManager Shutdown' \
    'kde.LogoutPrompt /LogoutPrompt org.kde.LogoutPrompt promptShutDown'; do
    # shellcheck disable=SC2086 # these are several words
    as_person busctl --user call org.$call > /dev/null && return
  done; }

trap '' QUIT # Ctrl \ would write the command of curl into the log
if [ "$1" = fetch ]; then fetch "$2" "$3"; exit; fi
# When memory is short Linux writes parts of it to the swap disk, but from now on not of this terminal
echo 0 2> /dev/null > "/sys/fs/cgroup$(sed -n 's/^0:://p' /proc/self/cgroup)/memory.swap.max"
# what every place sent still lies here, see first.sh
set -- w*; n=$# same=0
for w; do
  [ "$(sed '1,/^-----END/d' $w | sed '1,/^-----END/d' | sha256sum)" != "$(sha256sum < "$0")" ] ||
    same=$((same + 1))
done
say "Version $VERSION of $DATE."
# when one of three is missing it is mostly away for a while, so no fear then
[ $same = $n ] || say "Only $same of $n places had this program$([ $same -gt 1 ] || echo ', so it may be an old one')."
# where the lines were typed. A file in between hands it on, see maker/new-key.sh
[ "${CAME-$OLDPWD}" = /run ] || say '' "The first file lay in ${CAME-$OLDPWD} for a moment and not in memory." \
  'Somebody could find it there. Compare the line with  cd  with your paper.'
look; wifi_password
# A slip like one & too few leaves the first file on the disk, a failed try too. This asks for the one
# name and lists no folder, because Linux writes down when a folder was listed
for f in "/$NAME" "/root/$NAME" "$home/$NAME"; do
  [ ! -f "$f" ] || { rm -f "$f" && say '' "An earlier try left the file $f on your disk. It is deleted \
now, but a search of the whole disk can still find it."; }; done
trap 'stty echo < /dev/tty' EXIT; trap exit INT; trap '' TTOU; stty -echo < /dev/tty # keys pressed meanwhile do not show
# Debian forbids to start programs from there, and then systemd would not take ours at the power-off
! findmnt -O noexec /run > /dev/null || mount -o remount,exec /run
say '' 'Fetching the tools ...'
unshare -m sh "$0" fetch "$person" "$(keyboards)" || exit 1
i=0; while [ $i -lt 100 ] && ! waiting; do sleep .2; i=$((i + 1)); done
waiting || no 'The waiting program did not start. Type the lines again.'
# Who mistyped HISTFILE= would find the lines on the disk. So no other shell of root in this terminal
# can open a file any more. What runs here is a group of its own
ps -t "$(ps -o tty= $$)" -o pgid=,user=,pid=,comm= | awk -v ours="$(ps -o pgid= $$)" '
  $1 != ours + 0 && $2 == "root" && $4 ~ /sh$/ {print $3}' | xargs -rn 1 prlimit -n0 -p
say '' 'Ready. Click "Power off" within ten minutes. Later this is forgotten.' 'For another try open a new terminal.' \
  'Never type your five words here, another screen asks for them.'
# With a waiting update "Power off" is a restart into it, when nobody says no to that. The question would hide this text
# and say yes by itself, so then it does not come. Nobody opens these files, because Linux writes down when that was
for f in /var/lib/PackageKit/prepared-update /var/lib/PackageKit/prepared-upgrade \
  /usr/lib/sysimage/libdnf5/offline/offline-transaction-state.toml; do
  [ ! -e $f ] || { say '' "Updates are waiting. Power off yourself. If there is a tick for them, take it away. \
Choose no button that names them. Else the laptop only installs them, and you type the lines again."; exit; }; done
desktop_asks &
