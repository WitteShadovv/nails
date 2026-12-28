# Saves the hidden home as the person.   save.sh once | last
# In $my/key stand the places with their logins, the key and the number of the way to them.
# In .saved in the hidden home stand the date of the save, the same as a number, and the newest
# program that ever saved.
# link_seed and link_places are only there while a new way is not written to the link services yet.
. /run/second/common.sh; . $ours/words.sh; . $my/key
export TMPDIR=$my # restic writes its pieces there first. Too many programs can fill / and /tmp

watched() { # restic at this place, in UTC so that a save does not tell where the laptop is
  # its notes do not lie in the hidden home, because that can be full
  TZ=UTC RESTIC_PROGRESS_FPS=1 $restic --cache-dir $my/cache "$@" > $my/said 2>&1 9>&- &
  job=$!; attend "$show"; }
show_progress() { # restic tells the percent only when there is much to read
  sent=$(awk 'sub(/.*:/, "") {n += $9} END {printf "%d", n / 1e6}' /proc/net/dev)
  percent=$(grep -o '[0-9.]*%' $my/said | tail -1); percent=${percent:+, ${percent%.*}% is done}
  printf '\r  %s MB are sent%s.  ' $((sent - ${first:=$sent})) "$percent"; }
is_full() { # says the place so? Not when the word only stands in the name of a file
  grep -vE '^(error: |/)' $my/said | grep -qE 'response \((507|413)\)|[Qq]uota'; }

save_to() { # one place. It counts when it opens there the way the next evening opens it
  use "$1"; reach || return
  watched -q unlock --remove-all # left there by a pulled plug. Nobody else uses this place
  watched backup --tag t$now --time "$(date -u -d @$now '+%F %T')" --one-file-system \
    --host home --exclude "$PWD/.cache" .
  case $? in
    0) ;;
    3) # some files were left out. Those that just vanished meanwhile are nothing to tell
      names=$(sed -n 's/^error: .*open \(.*\): permission denied$/\1/p' $my/said | sort -u |
        head -3 | tr '\n' ' ')
      [ -z "$names" ] || missed="NOT SAVED, because you are not allowed to read them: $names
  This makes such a file yours:  cd; sudo chown -R $(id -un) FILE" ;;
    *) note='The files did not all arrive.'
      ! is_full || { make_room "$2" && save_to "$1" again; return; }
      return 1 ;;
  esac
  there=$(timeout 60 $restic -q dump --no-cache --no-lock --host home latest /.saved 2> /dev/null)
  [ "$there" = "$(cat .saved)" ] && watched -q check --no-lock --tag t$now && return
  reach || return
  [ "$2" ] && { note="What arrived at $(name_of "$place") does not open."; return 1; }
  # a piece is missing there. What this laptop has goes there once more
  watched -q repair index; save_to "$1" again; }
make_room() { # the place itself says that it is full. All old saves go but the last
  note="$(name_of "$place") is full, and deleting your old saves did not help. Get more room."
  [ -z "$1" ] && watched -q forget --host home --group-by host --keep-last 1 --prune \
    --max-unused unlimited; }

save_all() { # good when one place has it, "note" says what is wrong with the other
  before=$(sed -n 2p .saved 2> /dev/null) now=$(date +%s) good= bad= missed=
  [ $now -gt "${before:-0}" ] || now=$((before + 1)) # a clock ran ahead, this is still the newest
  # written over in its place, so it also works when the hidden home is full
  highest=$(sed -n '3s/^program //p' .saved 2> /dev/null)
  [ "${highest%% *}" -gt $VERSION ] 2> /dev/null || highest="$VERSION $DATE"
  printf '%s\n%s\nprogram %s\n' "$(date '+%A %d %B, %H:%M')" $now "$highest" 1<> .saved
  [ "$(sed -n 2p .saved)" = $now ] ||
    { note='The hidden home is full. Delete something.'; return 1; }
  for p in $places; do
    note=; if save_to "$p"; then good="$good $p"; else bad="$bad $note"; fi
  done
  note=${bad# }; [ "$good" ] && head -1 .saved > $my/good; }
save() {
  cd "$HOME" || return
  exec 9> $my/lock; flock 9 # one after the other
  [ -s $my/good ] || { head -1 .saved || echo none; } > $my/good 2> /dev/null
  [ "$(stat -f -c %T .)" = tmpfs ] &&
    [ -z "$(find . -xdev -path './Normal files/*' 2> /dev/null | head -1)" ] ||
    { note='Normal files would go along. Take everything out of "Normal files".'; return 1; }
  # The date is the beginning of a save. After a long one a short one follows, so the date is
  # right again and work from the time between comes along.
  save_all && { [ $(($(date +%s) - now)) -lt 60 ] || save_all; }
  result=$?; exec 9>&-; return $result; }
tidy() { # the last 3 saves stay, one a day for 5 days, one a week for 4 weeks
  exec 9> $my/lock; flock 9; result=0
  for p in $places; do
    use "$p"; watched -q forget --host home --group-by host --prune \
      --keep-last 3 --keep-daily 5 --keep-weekly 4 || result=1
  done; exec 9>&-; return $result; }
once() { # every five minutes. It tidies in the first save of the evening and then once an hour
  [ "$places" ] || { echo 'Nothing is saved yet. Open a terminal and type:  sh /run/setup'; return 1; }
  save || { echo "Your hidden files are NOT SAVED since $(cat $my/good). $note"; return 1; }
  [ -z "$missed" ] || { echo "$missed"; return 1; }
  count=$(cat $my/count 2> /dev/null || echo 0); echo $((count + 1)) > $my/count
  [ $((count % 12)) = 0 ] || return 0
  [ -z "$note" ] || { echo "Saved, but only in one of your two places. $note"; return 1; }
  tidy || { echo 'The storage place does not let me tidy up old saves. It fills up.'; return 1; }; }

try_again() { # waits ten seconds or for Enter
  say '' "NOT SAVED YET. $note" 'I try again every ten seconds, the laptop stays on.' "$@" ''
  answer=; stty echo; read -r -t 10 answer; stty -echo; }
write_links() { # the way to link_places, then it is opened once with nothing but the words
  old_places=$places old_number=$number seed=$link_seed; at $number
  put_links "$link_places" || [ "$answer" = one ] ||
    { note="A link service does not answer:$missing. With only one of the two you can go on.
  For that type  one  and press Enter."; return 1; }
  find_places && [ "$places" = "$link_places" ] && [ $number = $old_number ] && return
  places=$old_places number=$old_number
  note='Your words do not lead to your files yet.'; return 1; }
new_place_has_it() {
  for p in $link_places; do case "$good " in *" $p "*) return 0 ;; esac; done
  note="Only the old place has it, but your words lead to the new one. $note"; return 1; }
last() { # at the end of the evening, on a screen of its own
  trap '' INT TSTP QUIT; stty -echo
  [ "$places" ] || { top 'Nothing is saved, this evening is forgotten.'; return; }
  top 'Saving your files. Please wait.'; show=show_progress answer=
  until save && { [ -z "$link_seed" ] || { new_place_has_it && write_links; }; }; do
    try_again "The last good save: $(cat $my/good)." \
      'To give up what came after it, type  off  and press Enter.'
    [ "$answer" != off ] || { top 'Given up. Switching off.'; return; }
  done
  top "Saved: $(cat $my/good)." "${note:+Only in one of your two places. $note}" "$missed"
  [ -z "$note$missed" ] || { say 'Press Enter when you have read this.'; read -r -t 600 answer; }
  say 'The laptop switches itself off now.'; }

case $1 in once | last) $1 ;; esac
