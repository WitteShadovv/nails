# Calls save.sh as the person.   timer   from now on every five minutes, in a program of its own
#   once   one such save. Most of the time it has nothing to say
#   last   at the power-off. All programs are closed, the net is still there
. /run/second/common.sh; read -r person < $ours/person
me="$busybox sh $ours/save-as-person.sh"; save="cd; exec $busybox sh $ours/save.sh $1"
tell() { # a message that stays on the desktop until the next one. Without a desktop to all terminals
  # shellcheck disable=SC2016 # our shell fills these in, that of the person can be fish
  $busybox su -s $ours/bin/sh "$person" -c '
    export XDG_RUNTIME_DIR=/run/user/$(id -u); n=org.freedesktop.Notifications
    cd /run/second/my; last=$(cut -d " " -f 2 message)
    for text in "$0" "$(echo "$0" | tr -cd "\n -~")"; do # it takes no name of an old zip, that is no UTF-8
      busctl --user call $n /org/freedesktop/Notifications $n Notify "susssasa{sv}i" \
        "Your files" ${last:-0} "" "Your files" "$text" 0 1 urgency y 2 0 > message && break; done
    ' "$1" 2> /dev/null || echo "$1" | fold -s -w 78 | wall; }
case $1 in
  timer) systemd-run --no-block --unit second-start-save --slice second -p OOMPolicy=continue \
    $busybox sh -c "while $busybox sleep 300; do $me once; done" ;;
  once) said=$($busybox su -s $ours/bin/sh "$person" -c "$save" < /dev/null 2>&1); [ -z "$said" ] || tell "$said" ;;
  last) kill -55 1; setlogcons 1; (chvt 9 &) # nothing of the system runs over our lines
    # Somebody may be at the door, so a program that does not want to end gets half a minute, not 90 seconds
    ($busybox sleep 30; systemctl kill -s KILL 'user@*' 'session-*') 2> /dev/null &
    # An older systemd takes our picture away after "Saved", and then this stands there again
    top 'Closing your programs' 'Please leave the laptop on. It goes off or restarts by itself when all is saved.' > /dev/tty9
    # First the programs of all people end, and a save that runs in this moment. At the power-off
    # their turn is after ours. Without this mode each would wait for the other for ever. One by one,
    # because systemctl stops none and waits for none when one of them is not there
    for u in display-manager xdm $(systemctl list-units --plain --no-legend second-start-save.service \
      '*getty@*' '*kmsconvt@*' 'ly@*' 'user@*' 'session-*' | cut -d ' ' -f 1); do
      systemctl stop --job-mode=ignore-dependencies $u 2> /dev/null; done
    # a network drive in the hidden home that is gone would hold everything below for ever
    umount -a -l -t nfs,nfs4,cifs
    $ours/window end < /dev/tty0; chvt 9; $ours/window end < /dev/tty9 # a desktop that hangs has kept it until now
    # What programs left here only takes memory from the save. A laptop with 2.7 GB, one film in the home
    # and one in /tmp has less than 100 MB for the save if it does not go. It stays when it is the hidden home
    # under another name or lies on another computer, and so does what services still use
    for t in /tmp/. /var/tmp/.; do
      ! stat -c %d /home "$(getent passwd "$person" | cut -d: -f6)" | grep -qx "$(stat -c %d $t)" &&
        stat -f -c %T $t | grep -qxE 'overlayfs|tmpfs' &&
        find $t -xdev -mindepth 1 ! -path '*/systemd-private-*' -delete
    done
    # what was made with sudo becomes the person's now, as at every start. Later nobody can do it
    find "$(getent passwd "$person" | cut -d: -f6)" $my -xdev ! -user "$person" -exec chown -h "$person" {} +
    ! on_screen $busybox su -s $ours/bin/sh "$person" -c "$save" 2> /dev/tty9 || sleep 4 # to read the last word
    # What is still open now lies in memory and is forgotten, so no service has to end in order. With
    # -ff systemd would leave out its last step too, see empty.sh. Only "Restart" goes the long way
    ! systemctl list-jobs | grep -q ' poweroff.target ' || systemctl poweroff -f ;;
esac
