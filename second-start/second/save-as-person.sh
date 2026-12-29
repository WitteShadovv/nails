# Calls save.sh as the person.   timer   from now on every five minutes, in a program of its own
#   once   one such save. Most of the time it has nothing to say
#   last   at the power-off. All programs are closed, the net is still there
. /run/second/common.sh; read -r person < $ours/person
me="$busybox sh $ours/save-as-person.sh"; save="cd; exec $busybox sh $ours/save.sh $1"
tell() { # to all text terminals, and as a message that stays on the desktop until the next one
  echo "$1" | fold -s -w 78 | wall
  # shellcheck disable=SC2016 # our shell fills these in, that of the person can be fish
  $busybox su -s $ours/bin/sh "$person" -c '
    export XDG_RUNTIME_DIR=/run/user/$(id -u); n=org.freedesktop.Notifications
    cd /run/second/my; last=$(cut -d " " -f 2 message)
    busctl --user call $n /org/freedesktop/Notifications $n Notify "susssasa{sv}i" \
      "Your files" ${last:-0} "" "Your files" "$0" 0 1 urgency y 2 0 > message
    ' "$1" 2> /dev/null; }
case $1 in
  timer) systemd-run --no-block --unit second-start-save -p After=second-start.service \
    -p OOMPolicy=continue $busybox sh -c "while $busybox sleep 300; do $me once; done" ;;
  once) said=$($busybox su "$person" -c "$save" < /dev/null 2>&1); [ -z "$said" ] || tell "$said" ;;
  last) kill -55 1; setlogcons 1; chvt 9 # nothing of the system runs over our lines
    # What programs left here only takes memory from the save. It goes, but not when it is the
    # hidden home under another name or lies on another computer, and not what services still use
    for t in /tmp/. /var/tmp/.; do
      ! stat -c %d /home "$(getent passwd "$person" | cut -d: -f6)" | grep -qx "$(stat -c %d $t)" &&
        stat -f -c %T $t | grep -qxE 'overlayfs|tmpfs' &&
        find $t -xdev -mindepth 1 ! -path '*/systemd-private-*' -delete
    done
    # what was made with sudo becomes the person's now, as at every start. Later nobody can do it
    find "$(getent passwd "$person" | cut -d: -f6)" -xdev ! -user "$person" -exec chown -h "$person" {} +
    on_screen $busybox su "$person" -c "$save" 2> /dev/tty9
    sleep 4 ;; # time to read the last word
esac
