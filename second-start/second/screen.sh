# Our own screen after the closing and before the login: the net, five words, the hidden files.
# before-login.sh starts it with the home and the name of the person. It ends with 0 when all is
# there. Any other end switches the laptop off.
. /run/second/common.sh; . $ours/words.sh; . $ours/wifi.sh; home=$1 salt=$2
trap '' INT TSTP QUIT HUP

title() { top 'Your hidden files' '' "$@"; }
gone() { say '' 'Switching off. Nothing was changed.'; exit 1; }
keyboard() { # the ones of the desktop, found before the click. "k" takes the next one
  set -- $(cat $ours/keyboards) us; [ "${turn:-0}" -lt $# ] || turn=0
  shift ${turn:-0}; turn=$((${turn:-0} + 1))
  loadkeys -q "$1" 2> /dev/null && layout=$1 || { loadkeys -q us; layout=us; }; }

program_age() {
  echo "Program: version $VERSION of $DATE. Days since then:" \
    "$((($(date +%s) - $(date -d "$DATE 0:00" +%s)) / 86400))."; }
warn_when_older() { # a genuine old program can be sent again, only this tells it, every evening
  highest=$(sed -n '3s/^program \([0-9]* [0-9-]*\)$/\1/p' "$home/.saved")
  [ -z "$highest" ] || [ "${highest% *}" -le $VERSION ] || say '' \
    "CAREFUL. This program is OLDER than one that you had before, version ${highest% *} of" \
    "${highest#* }. Somebody may have sent you an old one with a known fault. x switches off."; }

type_words() { # fails when the person wants another Wi-Fi first
  say 'Your first evening? Type  new.  Else type your five words with hyphens between them.' \
    'x switches off, w is another Wi-Fi, k another keyboard.' ''
  until ask_words; do
    case $answer in
      x) gone ;; w) return 1 ;;
      k) keyboard; say "Keyboard: $layout" ;;
      new) words=new; return ;;
      login) ask 'Your login name in the setup:'
        salt=$(printf %s "$answer" | tr -cd 'A-Za-z0-9._-') derived= ;;
    esac
  done; }
look_up() { # the way to the files. 3 when the key could not be made, else like find_places
  [ "$words" = "$derived" ] || { derive "$words" && derived=$words; } || return 3
  find_places; }

restic_read() { timeout 40 $restic -q "$@" --no-cache --no-lock --host home 2> /dev/null; }
newest_place() { # sets "best". One that has just failed is left out when there is another
  best= newest=-1 lost=
  for p in $places; do
    [ "$p" != "$failed" ] || [ "$p" = "$places" ] || continue
    use "$p"; reach || { lost="$lost $(name_of "$p")"; continue; }
    saved=$(restic_read dump latest $which /.saved | sed -n 2p)
    [ "${saved:-0}" -le $newest ] || best=$p newest=${saved:-0}
  done; [ "$best" ] || { failed=; return 1; }; }
show_files() { # x is taken while the files come
  [ $((i % 25)) != 0 ] ||
    printf '\r  %s MB are here. x and Enter switch off. ' "$(du -sm "$home" | cut -f1)"
  ! read -t 0 || { IFS= read -r answer; [ "$answer" != x ] || { kill $job; gone; }; }; }
bring_files() { # all of them or none. A second try writes over what the first one left
  newest_place || return; use "$best"
  # a service of the normal system can have made something here meanwhile
  [ "$emptied" ] || find "$home" -xdev -mindepth 1 -delete; emptied=1
  $restic -q restore latest $which --sparse --no-cache --no-lock --host home --target "$home" \
    > $ours/said 2>&1 &
  job=$!; attend show_files && [ -f "$home/.saved" ] && return
  reach || { note="$note Nothing is lost."; return 1; }
  failed=$best note="$(name_of "$best") does not give all your files.
     Type  old  to get the save before this one."
  ! grep -q 'no space' $ours/said || note='Your files are bigger than the memory of this laptop.
     Type  old  to get the save before this one.'
  return 1; }
older() { # the save before the one that does not come. Every save has its time as a tag
  before=$(for p in $places; do use "$p"; restic_read snapshots --json; done |
    grep -o '"t[0-9]*"' | tr -d 't"' | sort -nu |
    awk -v t="${which#--tag t}" 't && $1 >= t {exit} {b = a; a = $1} END {print t ? a : b}')
  [ "$before" ] || { note='I find no older save.'; return 1; }
  which="--tag t$before" failed= note=; find "$home" -xdev -mindepth 1 -delete; }

why_no_links() {
  if internet; then note='Both link services are gone tonight. Without them the way to your files
     is not known. Your files are not lost, and your words may be right.'
  elif ! joined; then note='The Wi-Fi is gone.'
  else note='The Wi-Fi is joined, but the internet does not answer.
     If this place wants a page in a browser first, take another Wi-Fi.'; fi; }

keyboard; wifi; note= words= failed= which=
while :; do
  if [ -z "$words" ]; then
    title "Net: $(net_state | sed -n 's/.*:connected[^:]*://p' | head -1).  Keyboard: $layout." \
      "$(program_age)" "${note:+>> $note}"
    type_words || { wifi other; note=; continue; }
  fi
  [ "$words" != new ] || exit 0
  title 'A moment ...' # the words do not stay on the screen
  look_up; case $? in
    0) say 'Right words. Fetching your files ...'
      [ -z "$no_answer" ] || say "${no_answer# } does not answer. After a move these may be the" \
        'old files, so look at the date.'
      bring_files && break ;;
    1) note='These words open nothing. Type all five again. Was your login name another one in the
     setup? Then type  login  first.' words=
      [ -z "$changed" ] || note='Your words are right, but somebody changed your links.
     Your files are still at the storage company.'
      [ -z "$no_answer" ] || note="$note
     ${no_answer# } does not answer, so perhaps the words are right."
      continue ;;
    2) why_no_links ;;
    3) note='There is too little free memory to make the key from your words.' ;;
  esac
  until
    title ">> $note"; ask 'Enter to try again, w for another Wi-Fi, x to switch off:'
    case $answer in x) gone ;; w) wifi other; note= ;; old) older ;; esac
  do :; done
done
umask 077
printf "places='%s' key='%s' number=%s salt='%s'\n" "$places" "$key" "$number" "$salt" > $my/key
say '' "Here they are. Last saved: $(head -1 "$home/.saved")."
[ -z "$lost" ] || say "This place does not answer:$lost."
warn_when_older
ask 'Look at the date. Is it right? Then press Enter and log in as always:'
[ "$answer" != x ] || gone
