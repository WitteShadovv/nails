# What the parts of the second system share.
ours=/run/second # our programs, for everybody
my=$ours/my      # keys and notes, only for the person. In memory of its own, so never full
restic=$ours/restic busybox=$ours/busybox
umask 022; export LC_ALL=C.UTF-8 # whatever the person has. We read what other programs say
# where NixOS has its programs and where all others have them. Ours come last
PATH=/run/current-system/sw/bin:/usr/bin:/usr/sbin:$PATH:$ours/bin
. $ours/addresses.sh; . $ours/version.sh

# A page: its title, a line below it, then more lines. Four blanks begin a date, ">> " something that
# has to be read, and "~" a small line at the end
harmless() { LC_ALL=C sed 's/\xc2[\x80-\x9f]/?/g; s/[\x01-\x1f\x7f]/?/g'; }
say() { printf '%s\n' "$@" | harmless | sed 's/^~//' | fold -s -w 76 | sed 's/^/  /'; } # no word breaks at the edge
top() { printf '\033[2J\033[H\n'; say "$@" ''; } # an empty screen with this at its top
ask() { # what was typed before the question does not count, and keys pressed after it do not show.
  # $2 are seconds, when it shall not wait for ever. Without -ixon Ctrl S stops us, and with us every save
  answer=; stty -ixon -icanon min 0 time 0; cat > /dev/null; stty icanon echo
  printf '%s ' "$(say "$1")"
  until IFS= read -r ${2:+-t $2} answer || [ "$2" ]; do sleep .2; done # Ctrl D is no answer
  stty -echo; }
choose() { # KIND QUESTION ANSWER:LABEL...  the same with a list of answers. KIND is "words", "text",
  # then what is typed gets a "=" before it, "none", or "n10" for ten seconds
  kind=$1 asked=$2 orders=; shift 2
  [ $kind$# = words0 ] || [ $kind != words ] || say 'Put hyphens between them. Or type one of these:' ''
  for b; do b=${b#.}; [ -z "${b%%:*}" ] || { orders="$orders ${b%%:*} "
    say "$(printf '%-9s  %s' "${b%%:*}" "${b#*:}")"; }; done; [ -z "$orders" ] || echo
  case $kind in n[0-9]*) ask "$asked" ${kind#n} ;; *) ask "$asked" ;; esac
  [ $kind != text ] || case $orders in *" $answer "*) ;; *) answer="=$answer" ;; esac; }
tick() { # PERCENT LINE [.off:LABEL]  a line that moves. Sets "answer" when something was typed
  printf '\r  %s%s\033[K' "$2${1:+, $1% is done}." "${3:+  Type  off  and Enter to stop.}"
  [ -z "$3" ] || ! read -t 0 || IFS= read -r answer; }
on_screen() { $busybox setsid -c "$@" < /dev/tty9 > /dev/tty9; } # a program alone on our own screen
leave_screen() { chvt 1; setlogcons 0; }

# One storage place. restic and curl never get its login or a link as words of a command, because
# everybody can read those. -q keeps the settings of the person (.curlrc) out.
use() { place=$1; export RESTIC_REPOSITORY="rest:$1" RESTIC_PASSWORD="$key"; }
spoilt_at() { echo "$my/spoilt$(echo "$1" | cksum | cut -d' ' -f1)"; } # a list of pieces for each place
web() { a=$1; shift; printf 'url = "%s"\n' "$a" | curl -q -sS -K - "$@" 2> /dev/null; }
name_of() { # never the address. At some companies it is the login name, and others see the desktop
  case $places in
    "$1 "*) echo 'Your first storage place' ;;
    *" $1") echo 'Your second storage place' ;;
    *) echo 'Your storage place' ;;
  esac; }
mb() { [ $1 -gt 0 ] && echo "$1 MB" || echo 'less than 1 MB'; }
# There was a VPN when the lines were typed, and now the way out has none. Then nobody is asked
bare() { [ -s $my/vpn ] && ! tunnel && [ "$out" ]; }
reach() { # does this place let us in? If not, "note" says why
  ! bare || { code='no VPN' note='Your VPN is not there.'; return 1; }
  code=$(web "$place/config" -I -m 15 -o /dev/null -w '%{http_code}')
  [ "$code" != 200 ] || return 0
  case $code in 401) note='It does not take your name and password.' ;;
    429) note='It was asked too often and wants a pause, perhaps an hour.' ;; *) note='Look at your account there.' ;; esac
  note="$(name_of "$place") says no ($code). $note"
  [ "$code" != 000 ] || note="$(name_of "$place") can't be reached."; return 1; }
restic_read() { # $1 runs every second meanwhile. What restic says goes to 3
  each=$1; shift; timeout 1800 $restic -q "$@" --stuck-request-timeout 60s --no-cache --no-lock --host home >&3 2> /dev/null &
  job=$!; attend $each; }
saves_at() { # the times of all saves at the places $1, the newest last. Each save has its as a tag
  for p in $1; do use "$p"; restic_read : snapshots --json 3>&1; done |
    grep -o '"t[0-9]*"' | tr -d 't"' | sort -nu; }
moved() { awk '!/ lo:/ && sub(/.*:/, "") {n += $1 + $9} END {printf "%d", n / 1e3}' /proc/net/dev; } # in kB
attend() { # waits for the program "job" and runs $1 every second. Three silent looks end the job. On a
  # slow line no look gets through beside the files, so it is silent only when next to nothing moved either
  silent=0 i=0 was=$(moved)
  while kill -0 $job 2> /dev/null; do
    sleep .2; i=$((i + 1))
    [ $((i % 5)) != 0 ] || { ${1:-:}; ! bare || kill $job; }
    [ $((i % 50)) = 0 ] || continue
    if reach || [ $(moved) -gt $((was + 100)) ]; then silent=0; else silent=$((silent + 1)); fi; was=$(moved)
    [ $silent -lt 3 ] || kill $job
  done; wait $job; }

[ ! -e $ours/window.sh ] || . $ours/window.sh # the window. Without it all of this is text
