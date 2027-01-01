# The window over our own screen, in place of its text. common.sh reads this file when it is there,
# and these functions take the place of its own. When the window can't draw, the text goes on.
[ -z "${no_window:-}" ] || return 0
on_screen() { # hands on the picture memory, the mouse and a file for the place of the pointer too
  # the screen has 1024 x 576 steps of a mouse, see window.rs. Linux itself would take 768, for the older screens
  modprobe mousedev || :; echo 576 > /sys/module/mousedev/parameters/yres || :; mouse=/dev/input/mice; : > $ours/pointer
  # one that does not open would end all of it here, also the last save
  [ -c $mouse ] && true < $mouse || mouse=/dev/null
  # a screen that is built in on its side: Linux turns its own text there, but not our picture
  [ -c /dev/fb0 ] && true 4<> /dev/fb0 && grep -qx 0 /sys/class/graphics/fbcon/rotate || { as_text on_screen "$@"; return; }
  printf '\033[?25l' > /dev/tty9 # the cursor of the text would blink on the picture
  window=1 $busybox setsid -c "$@" < /dev/tty9 > /dev/tty9 \
    4<> /dev/fb0 5< $mouse 6<> $ours/pointer; }
leave_screen() { $ours/window end < /dev/tty9 || :; chvt 1; setlogcons 0; }
as_text() { no_window=1 window=; . $ours/common.sh; "$@"; } # from here on

[ "${window:-}" ] || return 0 # a terminal of the desktop
moves= five= page=
failed() { $ours/window end 2> /dev/null; printf '\033[?25h'; as_text top "$page"; }
draw() { # neither a page nor the words stand in a file or in the words of a command
  [ -z "$moves" ] || { kill $moves; wait $moves; moves=; } 2> /dev/null
  PAGE=$page $ours/window show 2> /dev/null || failed; }
top() { page=$(printf '%s\n' "$@"); draw; }
say() { page=$(printf '%s\n' "$page" "$@"); draw; }
choose() {
  kind=$1 asked=$2; shift 2
  answer=$(PAGE=$page WORDS=$five $ours/window "$kind" "$@" 2> /dev/null) ||
    { failed; choose "$kind" "$asked" "$@"; return; }
  case $kind$answer in words*-*-*-*-*) five=$answer ;; esac; } # there again when they opened nothing
tick() { # with a button the window stays, and it reads the page again every second
  printf '%s\n' "$page" "${1:+%$1}" "$2" > $my/page
  if [ -z "$3" ]; then $ours/window show 3< $my/page 2> /dev/null || failed
  elif [ -z "$moves" ]; then
    # behind & the keys would be gone, and the person must not open our screen anew
    { $ours/window none "$3" <&7 3< $my/page > $my/pressed 2> /dev/null & } 7<&0
    moves=$!
  elif ! kill -0 $moves 2> /dev/null; then
    if wait $moves; then answer=$(cat $my/pressed); else failed; fi; moves=
  fi; }
