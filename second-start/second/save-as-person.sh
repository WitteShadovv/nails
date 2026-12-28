# Calls save.sh as the person.   timer   from now on every five minutes, in a program of its own
#   once   one such save. It only speaks when something is wrong
#   last   at the power-off. All programs are closed, the net is still there
. /run/second/common.sh; read -r person < $ours/person
me="$busybox sh $ours/save-as-person.sh"; save="cd; exec $busybox sh $ours/save.sh $1"
tell() { # to all text terminals, and as a message that stays on the desktop
  echo "$1" | wall
  # shellcheck disable=SC2016 # our shell fills these in, that of the person can be fish
  $busybox su -s $ours/bin/sh "$person" -c '
    export XDG_RUNTIME_DIR=/run/user/$(id -u); n=org.freedesktop.Notifications
    busctl --user call $n /org/freedesktop/Notifications $n Notify "susssasa{sv}i" \
      "Hidden files" 0 "" "Hidden files" "$0" 0 1 urgency y 2 0' "$1" > /dev/null 2>&1; }
case $1 in
  timer) systemd-run --no-block --unit second-start-save --property After=second-start.service \
    $busybox sh -c "while $busybox sleep 300; do $me once; done" ;;
  once) said=$($busybox su "$person" -c "$save" < /dev/null 2>&1) || tell "$said" ;;
  last) kill -55 1; setlogcons 1; chvt 9 # nothing of the system runs over our lines
    $busybox setsid -c $busybox su "$person" -c "$save" < /dev/tty9 > /dev/tty9 2>&1
    sleep 4 ;; # time to read the last word
esac
