# Saves the hidden home as the person.   save.sh once | last
# In $my/key stand the places with their logins, the key and the way to them, see words.sh.
# In .saved in the hidden home stand the date of the save, the same as a number, and the newest
# program that ever saved.
. /run/second/common.sh; . $ours/words.sh; . $my/key
said=$my/said without="Switch it on again. If you want to go on without it, type in a new terminal:  rm $my/vpn"
# restic writes its pieces there first. Too many programs can fill / and /tmp
export TMPDIR=$my RESTIC_ONLINE=$my/online # the big files that were not here at the login

watched() { # restic at this place, in UTC so that a save does not tell where the laptop is
  ! over 840 || return
  # its notes do not lie in the hidden home, because that can be full
  TZ=UTC RESTIC_PROGRESS_FPS=1 $restic --cache-dir $my/cache "$@" > $said 2>&1 9>&- &
  job=$!; attend look; } 2> /dev/null # the shell would say "Killed"
look() { $show; ! over 840 || kill $job; ! over 900 || kill -9 $job; }
# Another place has all of it already, and its next save must not wait for a slow one. So this one gets
# 14 minutes, and restic one more to end. In the last save it is over when the person says so
over() { # is it, since $1 seconds?
  [ "$since" ] && case ${good# } in '' | "$place"*) false ;;
    *) [ $(($(cut -d. -f1 /proc/uptime) - since)) -ge $1 ] ;; esac; }
show_progress() { # restic tells the percent only when there is much to read. $* is a button for the last save
  # with Tor or a VPN the same bytes go through two devices, so not the sum. lo never leaves the laptop
  sent=$(awk '!/ lo:/ && sub(/.*:/, "") && $9 > n {n = $9} END {printf "%d", n / 1e6}' /proc/net/dev)
  first=${first:-$sent}
  percent=$(grep -o '[0-9.]*%' $said | tail -1)
  tick "${percent%.*}" "Sent so far: $(mb $((sent - first)))" "${good:+$*}"
  [ -z "$*" ] || [ "$answer" != off ] || since=-900; }
is_full() { # says the place so? Not when the word only stands in the name of a file
  grep -vE "^(error: |/|LOST )|$HOME/" $said | grep -qE 'response \((507|413)\)|[Qq]uota'; }

save_to() { # one place. It counts when it opens there the way the next session opens it
  use "$1"; reach || return
  # What a pulled plug has locked. The locks keep the tidying of another laptop away from a save
  watched -q unlock --remove-all || { ! over 840 && reach; } || return
  # A place that missed the last save first gets it from the other one, with all big files
  [ -z "$base" ] || [ "$1" = "$best" ] ||
    { watched -q snapshots --json --no-lock && grep -q "\"$base\"" $said; } || {
    export RESTIC_FROM_REPOSITORY="rest:$best" RESTIC_FROM_PASSWORD="$key"
    use "$best"; ! reach || { use "$1"; watched -q copy --stuck-request-timeout 20s --tag $base; }
    use "$1"; }
  # Something is spoilt there, see screen.sh, and the other place has this save already. What can still
  # be read of those pieces stays, and the rest is sent again now. One try, because each one sends a lot
  list=$(spoilt_at "$1")
  [ -z "$good" ] || [ ! -s $list ] || {
    (cd $my; watched -q repair packs $(cat $list)) && rm $list
    rm -f $my/pack-*; [ ! -e $list ] || ! reach || mv $list $list.stays; }
  # what lies in memory is read every time, because who writes to an open file through memory (mmap)
  # changes no date, see online.go
  # The caches: of ordinary programs, of Flatpak and of snap
  watched backup --tag t$now --time "$(date -u -d @$now '+%F %T')" --one-file-system --host home \
    --exclude "$PWD/.cache" --exclude "$PWD/.var/app/*/cache" --exclude "$PWD/snap/*/*/.cache" .
  case $? in
    0) ;;
    3) # some files were left out. Those that just vanished meanwhile are nothing to tell
      names=$(LC_ALL=C sed -nE '/: (no such file or directory|input.output error|.* is not connected)$/d
        /nodes are not ordered or duplicate$|repository could be damaged/d
        s/^error: .*open (.*): permission denied$/\1/p; t; s/^error: //p' $said | sort -u |
        head -3 | tr '\n' ' ')
      [ -z "$names" ] || missed="NOT SAVED, because you are not allowed to read them: $names
  This makes such a file yours:  cd; sudo chown -R $(id -un) FILE"
      names=$(sed -n 's/^LOST //p' $said | sort -u | head -3 | tr '\n' ' ')
      [ -z "$names" ] || missed="$missed NOT SAVED, because it can not be read now: $names" ;;
    *) note='The files did not all arrive.'
      # something is there and can not be read. Then our restic makes no save, see online.go
      names=$(sed -n 's/^LOST //p' $said | head -1)
      [ -z "$names" ] || note="This can not be read now:
  $names"
      ! is_full || { make_room "$2" && save_to "$1" again; return; }
      [ -z "$names" ] || [ "$2" ] || { save_to "$1" again; return; }
      return 1 ;;
  esac
  watched -q check --no-lock --tag t$now &&
    watched -q dump --no-cache --no-lock --host home latest /.saved && grep -qx $now $said && return
  spoilt=$(sed -n 's/^restic repair snapshots --forget \(.*\)/\1/p' $said)
  reach || return
  [ "$2" ] && { note="$(name_of "$place") gives back something that does not open."; return 1; }
  # a piece is missing there. What this laptop has goes there once more. A save that nobody can read
  # goes away, else restic stops at it each time
  [ -z "$spoilt" ] || watched -q repair snapshots --no-cache --forget $spoilt
  watched -q repair index; save_to "$1" again; }
make_room() { # the place itself says that it is full. All old saves go but the last
  note="$(name_of "$place") is full, and deleting your old saves did not help. Get more room."
  [ "$show" = "${show% *}" ] || [ ! -e $my/new$base ] || base= # at the end nobody opens a big file any more
  # there is no room to move anything, not even a small piece
  [ -z "$1" ] && still=1 forget --keep-last 1 &&
    # now there is a little room to move what is half empty. Nobody knows which step fits, so each one is
    # tried. What came of the others goes again
    { [ -z "$show" ] || { full=1 forget; still=1 forget; }; }; }
forget() { # not the save that the big files come from. Its pieces only move at the end
  # On its own, because "forget --prune" does not even look when no save has to go
  [ $# = 0 ] || watched -q forget --host home --group-by host ${base:+--keep-tag $base} "$@" || return
  # In steps, because a full place has only room for a small one, and one that a slow line cuts off counts
  # for nothing. After "Saved" the last one begins within 20 seconds, nobody shall wait long there
  unused=5% steps=${repack:-${base:+0}}; [ -z "$still" ] || unused=unlimited steps=0
  for size in ${steps:-1T}; do [ $(date +%s) -lt ${tidy_end:-99999999999} ] &&
    watched -q prune --max-unused $unused --max-repack-size $size || [ "$full" ] || return; done; }

save_all() { # good when one place has it, "note" says what is wrong with the other
  before=$(sed -n 2p .saved 2> /dev/null) now=$(date +%s) good= bad= missed= names=
  [ $now -gt "${before:-0}" ] || now=$((before + 1)) # a clock ran ahead, this is still the newest
  # written over in its place, so it also works when the hidden home is full
  highest=$(sed -n '3s/^program //p' .saved 2> /dev/null)
  [ "${highest%% *}" -gt $VERSION ] 2> /dev/null || highest="$VERSION $DATE"
  printf '%s\n%s\nprogram %s\n' "$(date '+%A %d %B, %H:%M')" $now "$highest" 1<> .saved
  [ "$(sed -n 2p .saved)" = $now ] ||
    { note='The hidden home is full. Delete something.'; return 1; }
  for p in $best $places; do
    [ "$p" != "$best" ] || [ -z "$good$bad" ] || continue # the best one comes first and only once
    [ -z "$good" ] || case $show in
      '') since=${since:-$(cut -d. -f1 /proc/uptime)} ;;
      *' '*) top 'Saving your files' 'One place has everything. The other one gets the rest now or next time.' ;; esac
    note=; if save_to "$p"; then good="$good $p"; else
      ! over 840 || note="$(name_of "$p") did not get everything in time."; bad="$bad $note"; fi
    [ ! -e "$(spoilt_at "$p").stays" ] || bad="$bad $(name_of "$p") has spoilt a piece of your files, \
and I can't repair it. Look for another company."
  done
  # what the setup saves counts when it is done
  note=${bad# }; [ "$good" ] && { [ "$begun" ] || head -1 .saved > $my/good; } && : > $my/new$base; }
save() {
  cd "$HOME" || return
  exec 9> $my/lock; flock 9 # one after the other
  [ "$begun" ] || . $my/key # new words can have come while it waited. The setup begins without them
  [ -s $my/good ] || { head -1 .saved || echo none; } > $my/good 2> /dev/null
  [ "$(stat -f -c %T ..)" = tmpfs ] &&
    [ -z "$(find . -xdev -path './Normal files/*' 2> /dev/null | head -1)" ] ||
    { note='Normal files would go along. Take everything out of "Normal files".'; return 1; }
  [ -z "$shows" ] || [ "$(stat -f -c %T .)" = overlayfs ] ||
    { note='Linux does not show your big files any more.'; return 1; }
  # The date is the beginning of a save. After a long one a short one follows, so the date is
  # right again and work from the time between comes along.
  save_all && { [ $(($(date +%s) - now)) -lt 60 ] || save_all; }
  result=$?; exec 9>&-
  [ -d "/proc/${shows:-self}" ] || [ "$result$missed$show" != 0 ] || [ -e $my/told ] || {
    : > $my/told; rm -f $my/unsaved # they are saved, so the next save has nothing to add
    missed='Your files are saved, but the big ones do not open any more in this session,
  because their program has ended. In the next session they open again.'; }
  return $result; }
tidy() { # the last 3 saves stay, one a day for 5 days, one a week for 4 weeks
  exec 9> $my/lock; flock 9; result=0
  for p in $good; do
    use "$p"; forget --keep-last 3 --keep-daily 5 --keep-weekly 4 || result=1
  done; return $result; }
once() { # every five minutes. In the first save of the session and then once an hour it also tidies and
  # brings the link to a service that lacks it
  unsaved=$(cat $my/unsaved 2> /dev/null); echo yes > $my/unsaved
  [ "$places" ] || { echo 'Nothing is saved yet. Finish the setup.
  When its window is gone, open a terminal and type:  sh /run/setup'; return; }
  save || { ! bare || note="$note $without"; echo "Your files are NOT SAVED since $(cat $my/good). $note"; return; }
  if [ "$missed" ]; then echo "$missed"
  else rm $my/unsaved; [ -z "$unsaved" ] || echo 'Now your files are saved.'; fi
  count=$(cat $my/count 2> /dev/null || echo 0); echo $((count + 1)) > $my/count
  [ $((count % 12)) = 0 ] || return 0
  put_links || echo 'Two websites should know the way to your files, and not both do.
  It tries again in an hour.'
  [ -z "$note" ] || echo "Saved, but only in one of your two places. $note"
  tidy || over 840 || echo 'The storage place does not let me tidy up old saves. It is nearly full, or one of them has a hole.'; }

try_again() { # waits ten seconds or for an answer. $1 is one more, $2 a line to read
  top 'Not saved yet' '' ">> $note" 'Leave it on, it tries again by itself. A cable works too.' "$2"
  alone=; ! bare || alone='without:Go on without your VPN'
  choose n10 'Enter tries it now:' ':Try now' ${names:+'rest:Save everything else'} ${alone:+"$alone"} "$1"
  case $answer in rest) export RESTIC_REST=1 ;; without) rm $my/vpn ;; esac; }
last() { # at the end of the session, on a screen of its own
  trap '' INT TSTP QUIT; stty -echo -ixon
  [ "$places" ] || { top 'Nothing is saved' 'This session is forgotten.'; return; }
  show='show_progress off:End now, one place has everything' repack='5M 10M 20M 40M 80M 200M' answer=
  until
    top 'Saving your files' 'Please leave the laptop on. It goes off or restarts by itself when all is saved.'; save
  do
    try_again 'off:Give up' "Your last good save: $(cat $my/good)."
    [ "$answer" = off ] || continue
    top 'Give up what came after your last save?' '' \
      ">> Everything you did since then will be gone. Nobody can bring it back. \
The save stays: $(cat $my/good)."
    # "No" stands where "Give up" was. So a second click there loses nothing
    choose none 'Enter keeps trying:' 'off:Give it up and end' ':No, keep trying'
    [ "$answer" != off ] || { top 'Given up' 'It goes off or restarts now. Your last good save stays.'; return; }
  done
  saved=$(cat $my/good)
  if [ "$missed" ]; then
    top 'Not everything is saved' "Saved: $saved${note:+, only in one of your two places}." \
      ">> Some files are missing in this save. $missed"
  elif [ "$note" ]; then top 'Saved:' "    $saved" ">> Only in one of your two places. $note"
  else top 'Saved:' "    $saved" 'Remember this date. You see it again before your next login.' '' \
    'The laptop empties its memory now. Then it goes off or restarts. That can take a minute.'; fi
  [ -z "$note$missed" ] || [ "$answer$missed" = off ] || choose n600 'Press Enter when you have read this:' ':End now'
  # It tidies while the last page is read, and ends with 1 when that had its time. The page also stands
  # while the memory is emptied, see empty.sh. -k, because restic waits a minute to take its lock away
  show= restic="timeout -k 1 20 $restic"; [ "$note$missed" ] || sleep 4 &
  # A session of some minutes had no save that tidies. Then only what nobody needs goes
  [ "$base" ] || [ -s $my/count ] || for p in $good; do still=1 good=$p; tidy; done
  [ -z "$base" ] || for p in $good; do
    good=$p tidy_end=$(($(date +%s) + 20)); tidy
    # what it moved lies in new pieces. When one of them did not stay, it goes there again
    watched -q check --no-lock --with-cache --tag t$now; [ $? != 1 ] || save_to "$p"; done
  wait; false; }

case $1 in once | last) $1 ;; esac
