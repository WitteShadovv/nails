# Looks if this laptop fits, fetches the tools into memory and leaves a small program waiting.
# Nothing is written to the disk.
WAIT=600   # seconds until the waiting program forgets itself
LEAST=2600 # MB of memory

say() { printf '  %s\n' "$@" > /dev/tty; }
no() { say "$@" 'Nothing was changed.'; exit 1; }
waiting() { pgrep -f '^@wait' > /dev/null; }

look() {
  person=${SUDO_USER:-root}
  [ "$(id -u)" = 0 ] && [ "$person" != root ] || no 'Type  sudo bash  first, then the four lines again.'
  known_system || no 'This needs NixOS 26.05 or newer.'
  ! findmnt -rno TARGET,FSTYPE | grep -E '^/(home)? ' | grep -qv ' ext4$' ||
    no 'This needs ext4 disks. Yours is another kind.'
  # Linux itself still writes to the parts of a RAID after they are closed, so only plain disks
  [ ! -d /sys/module/zfs ] && [ -z "$(
    lsblk -rno NAME,TYPE | awk '/^bcache/ || $2 !~ /^(disk|part|crypt|lvm|rom|loop)$/'
    dmsetup table | awk 'NF > 3 && $4 !~ /^(crypt|linear|striped)$/')" ] ||
    no 'This laptop has a RAID, ZFS, a cache or thin volumes. I can not close those safely.'
  more=$(findmnt -rno TARGET,SOURCE |
    awk '$2 ~ /^\/dev\// && $1 !~ /^\/(nix\/store|home|boot|boot\/efi|efi)?$/ {print $1}')
  [ -z "$more" ] || no "There is one more disk in use: $more" 'Eject it and type the lines again.'
  systemctl -q is-active NetworkManager || no 'This needs NetworkManager.'
  [ $(($(awk '/^MemTotal/ {print $2}' /proc/meminfo) / 1024)) -ge $LEAST ] ||
    no 'This laptop has too little memory.'
  ! waiting || no 'It is ready already. Click "Power off".'; }

warn_about_wifi() { # a password that only the desktop knows is out of reach after the click
  id=$(nmcli -t -f UUID,TYPE con show --active 2> /dev/null | sed -n 's/:802-11-wireless$//p')
  [ "$id" ] || return 0
  kept=$(nmcli -g connection.permissions,802-11-wireless-security.psk-flags con show "$id")
  case $(echo "$kept" | tr -d '\n') in '' | 0*) return ;; esac
  say '' 'Only your desktop knows the password of this Wi-Fi.' \
    'You will type it once after the click. Have it ready before you click.'; }

# The keyboards of the desktop as "layout+variant", the last used one first. Gnome keeps its own
# list. For any other desktop it is the one of the system.
desktop_keyboards() {
  gnome=$(getent passwd "$person" | cut -d: -f6)/.config/dconf/user
  [ ! -s "$gnome" ] || tr '\0' '\n' < "$gnome" | sed -n '/xkb$/{n;p;}'
  cat /etc/X11/xorg.conf.d/00-keyboard.conf 2> /dev/null | tr -d '"' |
    awk '$2 == "XkbLayout" {n = split($3, l, ",")} $2 == "XkbVariant" {split($3, v, ",")}
      END {for (i = 1; i <= n; i++) print l[i] (v[i] != "" ? "+" v[i] : "")}'; }
keyboards() { # the text screen has other names for them
  desktop_keyboards | while IFS=+ read -r layout variant; do
    awk -v l="$layout" -v v="${variant:--}" '$2 != l {next} !name || $4 == v {name = $1}
      $4 == v {exit} END {if (name) print name}' "$KEYBOARD_NAMES"; done
  sed -n 's/^KEYMAP="*\([^"]*\)"*$/\1/p' /etc/vconsole.conf 2> /dev/null; }

# Runs in a view of its own (a mount namespace), nobody else sees what is mounted here. The memory
# is a ramfs, because Linux never moves that to the swap area.
fetch() {
  mkdir -p /run/second && mount -t ramfs -o mode=700 r /run/second && cd /run/second ||
    no 'No memory.'
  whole() { [ "$(cat tools 2> /dev/null | sha256sum)" = "$FINGERPRINT  -" ]; }
  for t in $TOOLS; do # a place that sends almost nothing for 20 seconds is left for the next one
    curl -fsS -m 600 --connect-timeout 20 -y 20 -Y 1000 --max-filesize $SIZE -o tools "$t" 2> /dev/null; ! whole || break
  done; whole || no 'The tools did not come whole. Type the lines again.'
  tar xzf tools busybox wait shutdown || no 'No memory.'
  echo "$1" > person; echo "$2" > keyboards
  # these disks have to stay unlocked until the end: all that hold a part of the normal system
  disks=$(findmnt -vrno SOURCE | grep '^/dev/' | sort -u | tr '\n' ' ')
  export WAIT disks
  # The waiting program leaves the group of this terminal (its cgroup) and has only our memory as
  # its root.
  # So systemd lets it live to the end, and it never holds the normal system open.
  # shellcheck disable=SC2016 # the inner shell fills these in
  unshare -m sh -ec '
    mkdir -p proc dev old; mount --bind /dev dev; mount -t proc p proc
    echo $$ > /sys/fs/cgroup/cgroup.procs; pivot_root . old; cd /
    exec /busybox sh -ec "/busybox umount -l /old; exec /busybox setsid /wait $WAIT $disks"
  ' < /dev/null > /dev/null 2>&1 &
}

if [ "$1" = fetch ]; then fetch "$2" "$3"; exit; fi
look; warn_about_wifi
trap 'stty echo < /dev/tty' EXIT; stty -echo < /dev/tty # keys pressed meanwhile do not show
say '' 'Fetching the tools ...'
unshare -m sh ./b fetch "$person" "$(keyboards | awk '!seen[$0]++' | tr '\n' ' ')" || exit 1
i=0; while [ $i -lt 100 ] && ! waiting; do sleep .2; i=$((i + 1)); done
waiting || no 'The waiting program did not start. Type the lines again.'
say '' 'Ready. Click "Power off" now. After ten minutes this is forgotten.' \
  'Never type your five words here, another screen asks for them.'
