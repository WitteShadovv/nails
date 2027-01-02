# Our own screen after the closing and before the login: the net, five words, the hidden files.
# before-login.sh starts it with the home and the name of the person. It ends with 0 when all is
# there. Any other end switches the laptop off.
. /run/second/common.sh; . $ours/words.sh; . $ours/wifi.sh; . $ours/tor.sh; home=$1 salt=$2
trap '' INT TSTP QUIT HUP; layouts=$(cat $ours/keyboards)

gone() { top 'Switching off' 'Nothing was changed.'; exit 1; }
choose_or_off() { choose "$@"; [ "$answer" != off ] || gone; }
keyboard() { # the ones of the desktop, found before the click. "keyboard" takes the next one
  layout=${layouts%% *} layouts="${layouts#* }${layouts%% *} "
  # Debian has none for the text screen, but makes them out of those of the desktop
  loadkeys -q $layout 2> /dev/null || ckbcomp $(awk -v k=$layout '$1 == k {sub("^-$", "", $4); print $2, $4}' \
    /usr/share/systemd/kbd-model-map) 2> /dev/null | loadkeys -q 2> /dev/null || { loadkeys -q us; layout=us; }
  [ "$layouts" = "$layout " ] || other_keys=".keyboard:Keyboard: $layout"; }
sure() { # Enter alone is no answer here. $1 is what stands at "on"
  until choose_or_off none 'Which one?' 'off:Switch off' "on:$1"; [ "$answer" = on ]; do :; done; }

welcome() { # sets "words", the five or "new". Fails when the person wants another Wi-Fi first
  while :; do
    # before the words, because an old program with a fault would already have them after
    days=$((($(date +%s) - $(date -d "$DATE 0:00" +%s)) / 86400)) notice=$note
    [ $days -lt 90 ] || notice="${note:+$note }CAREFUL, this program is old. Switch off and try another Wi-Fi."
    third='.new:First time here?'; [ -z "$tried" ] || third='.login:Another login name'
    # nothing here says what this is, others see it too
    top Welcome 'Type your five words.' "${notice:+>> $notice}" \
      "~Program: version $VERSION of $DATE. Days since then: $days."
    net_name=$(net_state | sed -n 's/^wifi:connected[^:]*:/Wi-Fi: /p; s/^eth.*:connected.*/Cable/p; s/^.*:connected[^:]*://p' | head -1)
    ask_words ':Open my files' ".wifi:${net_name:-No Wi-Fi}" \
      ${derived:+'place:My words are right'} ${other_keys:+"$other_keys"} \
      ".tor:Tor: ${tor:-no}" "$third" '.off:Switch off' && return
    case $answer in
      off) gone ;; wifi) return 1 ;; new) words=new; return ;; keyboard) keyboard ;;
      tor) ask_tor ;;
      place) words=$tried; by_hand && return; words= ;;
      login) top 'Your login name' 'The one that you had when you got your five words. It is on your paper.'
        choose_or_off text 'Your login name in the setup:' ':Go on' 'back:Back' '.off:Switch off'
        case $answer in =?*) ;; *) continue ;; esac
        salt=$(printf %s "${answer#=}" | tr -d " '") derived= hand= words=$tried
        [ -z "$words" ] || return 0 ;;
    esac
  done; }
warn_when_older() { # a genuine old program can be sent again, only this tells it, every session
  highest=$(sed -n '3s/^program \([0-9]* [0-9-]*\)$/\1/p' "$home/.saved")
  [ "$highest" ] && [ "${highest% *}" -gt $VERSION ] || return 0
  top 'This program is OLDER than last time' '' \
    ">> You had one of ${highest#* } before. This one is of $DATE. An old program can \
have known faults, and somebody may have sent it to you on purpose." \
    'It is safer to switch off and to try another Wi-Fi.'
  sure 'Go on all the same'; }
by_hand() { # no link leads to the files, or the company has another address or password now. The person says it
  # when no link knows the place, none says if the setup was made with Tor either
  until [ "$tor$places" ]; do ask_tor 'Did you make the setup with Tor? Your storage company is asked next.'; done; through_tor
  top 'Where are your files?' 'Type the address of your storage place.' \
    ">> You see it when you log in there on another device. \
If your words are right the password is $account"
  choose_or_off text 'The address:' ':Go on' back:Back '.off:Switch off'
  case $answer in =?*) ;; *) return 1 ;; esac # and the page before still says what was wrong
  typed_place "${answer#=}" && use "$address" && reach || return
  timeout 60 $restic -q --no-cache --no-lock cat config > /dev/null 2>&1 ||
    { note='Your words do not open this place.'; return 1; }
  # a new login or a new address of one place. The other one stays, newer files can lie there
  typed=$address; for p in $places; do
    if [ "${p##*@}" = "${address##*@}" ]; then p=$address typed=; else use "$p"; reach; [ "$code" != 404 ] || continue; fi
    set -- "$@" $p; done; set -- $typed "$@"; places=$* note=
  # one that is silent now can still know the real links, and no text ever changes
  hand=$words; [ "$no_answer" ] || locked "$places"; }
look_up() { # the way to the files. 3 when the key could not be made, else like find_places
  [ "$words" != "$hand" ] || return 0; hand= # the key is that of other words from here on
  [ "$words" = "$derived" ] || { derived=; derive "$words" && derived=$words; } || return 3
  find_places; }

newest_place() { # sets "best". One that has just failed is left out when there is another
  best= newest=-1 lost= unasked=
  for p in $places; do
    [ "$p" != "$failed" ] || [ "$p" = "$places" ] || { lost=$(name_of "$p"); continue; }
    use "$p"; reach || { lost=$(name_of "$p"); [ "$code" = 404 ] || unasked=1; continue; }
    restic_read show_files dump latest $which /.saved 3> $my/date
    ! bare || { vpn; through_tor; newest_place; return; } # else the files would come without the VPN
    saved=$(sed -n '2s/^\([0-9]*\)$/\1/p' $my/date)
    [ "$saved" ] || [ "$which" ] || lost=$(name_of "$p")
    [ "${saved:-0}" -le $newest ] || best=$p newest=${saved:-0}
  done; [ "$best" ] || { failed=; return 1; }
  [ $newest -ge ${at_least:-0} ] || [ -z "$failed" ] || { failed=; newest_place; }; } # nobody asked for an older one
show_files() { # off is taken while the files come
  tick '' "Here so far: $(mb $($busybox df -m "$up" | awk 'END {print $3}'))" '.off:Switch off'
  [ "$answer" != off ] || gone; }
# A big file comes when it is opened. Until then its name, size and date lie in memory and say where
# the rest is, in the save that restic shows as a folder. Linux puts both under the home (overlay).
# So a save sees every file, also without internet. If this fails all files come before the login.
lay_names() {
  t=t$newest d=$up/.second net=$ours/net o=metacopy=on,redirect_dir=on
  rm -rf $d; mkdir -m 700 $d; mkdir -p $d/names $d/work $d/work2 $d/all $net
  $restic -q mount --cache-dir $ours/cache --no-lock --stuck-request-timeout 20s \
    --host home --path-template %t $net > $my/shown 2>&1 4>&- 5>&- 6>&- & # not our screen all the time
  shows=$!; echo -1000 2> /dev/null > /proc/$shows/oom_score_adj # full memory does not end it
  until mountpoint -q $net; do sleep .2; kill -0 $shows 2> /dev/null || { # a weak line ended it. One more try
    umount -l $net 2> /dev/null; [ "$1" ] || lay_names again; return; }; done
  mount -t overlay -o lowerdir=$net,upperdir=$d/names,workdir=$d/work,$o o $d/all \
    2>> $my/shown && (exec 2>> $my/shown; cd $d/all &&
    find $t -type f \( -size +1000k ! -path '*/.*' -o -size +50000k \) -exec sh -c '
      for f; do mkdir -p "x/${f%/*}"; mv "$f" "x/$f"; done' - {} +; cd /; umount $d/all)
  # what containers delete (a device 0/0) can not lie in an overlay. Then all files come now
  [ "$(find $net/$t -type c 2>> $my/shown)" ] || mount -t overlay -o \
    "nosuid,nodev,lowerdir=$d/names/x/$t::$net,upperdir=$home,workdir=$d/work2,$o,xino=on" o "$home" 2>> $my/shown
  umount -l $net; }
clear_home() { # a service of the normal system can have made something here meanwhile
  umount -l "$home" 2> /dev/null; shows=
  [ "$(stat -f -c %T "$home")" = tmpfs ] || gone # nothing but memory, whatever lies there
  find "$home" -xdev -mindepth 1 -delete; }
bring_files() { # all of them or none. A second try goes on where the first one ended
  older= whole=; newest_place || return; use "$best"
  top 'Your files are loading' 'Right words. You can leave it alone, the next step waits for you.'
  [ "$begun" = "$best$newest" ] || { clear_home; begun=$best$newest; }
  [ "$shows" ] || lay_names; [ "$(stat -f -c %T "$home")" = overlayfs ] || shows=
  $restic -q restore latest $which --sparse --overwrite if-changed --cache-dir $ours/cache \
    --no-lock --host home --target "$home" > $my/said 2>&1 &
  job=$!; attend show_files && [ -f "$home/.saved" ] && return
  # what was away for a moment is no longer in the list of the place. A new list finds it again
  [ "$1" ] || ! grep -qE ': (Unknown blob|id .* not found in repository)' $my/said || { begun=
    (timeout 60 $restic -q unlock --remove-all; exec $restic -q repair index) > /dev/null 2>&1 &
    job=$!; attend show_files; bring_files again; return; }
  # Files with a piece that the place has lost or spoilt. LINE is any other error, that can pass. In the language C
  # a dot is any byte, also one in the name of an old file that is no UTF-8
  holes=$(LC_ALL=C sed -nE '/: lchown .*: no such file or directory$/d
    s/^ignoring error for (.*): (ReadFull\(|decrypting blob ).*(does not exist|verification failed)$/\1/p; t
    s/^ignoring error for (.*): (Unknown blob|id) [0-9a-f]*( not found in repository)?$/\1/p
    t; s/^ignoring error.*/LINE/p; s/^Summary.*/ENDED/p' $my/said | sort -u)
  case $holes in *LINE* | ENDED | */../*) holes= ;; *ENDED*) ! reach || whole=1 ;; esac
  # When the list of a folder is lost, the folder stays and is empty. Only the home tells the names
  [ -z "$whole" ] || [ "$at_least" != $newest ] || { rm -f "$home/Lost files"; echo "$holes" | LC_ALL=C grep / |
    while IFS= read -r f; do [ -d "$home$f" ] || rm -f "$home$f"; echo "$f" >> "$home/Lost files"; done; return 0; }
  LC_ALL=C sed -n 's/^ignoring error.* from pack \([0-9a-f]*\) failed: .*/\1/p' $my/said | sort -u > "$(spoilt_at "$best")"
  ! grep -q '^ignoring error' $my/said || begun= # a file with a hole has the right size and date
  reach || { note="$note Nothing is lost."; return 1; }
  failed=$best older=1 note="$(name_of "$best") does not give all your files. \
Often it is only a weak Wi-Fi. Nothing is lost there."
  [ -z "$whole" ] || note="$(name_of "$best") has lost a piece of $(echo "$holes" | grep -c /) of your files or folders. \
${lost:+$lost can still have it. }Try again some hours later. When that does not help, open all the others. The file \
Lost files in your home names them then."
  ! grep -q 'no space' $my/said || { begun= failed=
    note='Your files are bigger than the memory of this laptop. Nothing is lost.'
    [ "$shows" ] || older= note="The big files could not stay online this time. \
All files together are bigger than the memory. Nothing is lost."; }
  return 1; }
take_older() { # the save before the one that does not come
  # the times of all saves, the newest last. Each save has its as a tag
  before=$(saves_at "$places" | grep -o '"t[0-9]*"' | tr -d 't"' | sort -nu |
    awk -v t="${which#--tag t}" 't && $1 >= t {exit} {b = a; a = $1} END {print t ? a : b}')
  [ "$before" ] || { ! reach || note='I find no older save.'; return 1; }
  which="--tag t$before" failed= note=; }

why_no_links() {
  if bare; then note='Your VPN is not there.'
  elif internet; then note="Two websites know the way to your files, and neither answers. \
Your files are not lost, and your words may be right. Try again in a few minutes."
  elif ! joined; then note='The Wi-Fi is gone.'
  else note="The Wi-Fi is joined, but the internet does not answer. \
If this place wants a page in a browser first, take another Wi-Fi."; fi; }

keyboard; wifi; tried= note= words= failed= which= begun= shows= older= hand= derived= tor= tor_up= up=${home%/*}
while :; do
  until [ "$words" ] || welcome; do wifi other; done; vpn; through_tor
  [ "$words" != new ] || { clear_home; echo "tor=$tor" > $my/key; exit 0; }
  tried=$words; top 'One moment' 'Your words are being checked.' # they do not stay on the screen
  look_up; case $? in
    0) [ -z "$mark" ] || [ "$tor" ] || { ask_tor "You set up these files with Tor, and now it is off. \
Your storage company was not asked yet. One session without Tor shows it where you are."; continue; }
      bring_files && break
      [ "$code" != 404 ] || [ "$unasked" ] ||
        note="$note There are no files any more. Were these your old words?" ;;
    1) if [ "$changed$pieces" ]; then note="Somebody changed your links, or one of your words is wrong. \
Your files are still at the storage company. When it stays like this, type the storage place."
      elif [ "$no_answer" ]; then
        note="These words open nothing so far. \
${no_answer# } does not answer, so perhaps they are right."
      else
        words= note="These words open nothing. One of them may be wrong, or their order. \
If your login name was another one in the setup, change it first."
        continue
      fi ;;
    2) [ "$tor" != yes ] || ! tunnel || internet || { ask_tor "No answer comes through Tor. Some VPNs do not let it through. \
Without Tor this session goes through your VPN alone."; continue; }; why_no_links ;;
    3) note='There is too little free memory to make the key from your words.' ;;
  esac
  until
    top 'That did not work yet' '' ">> $note"
    choose_or_off none 'Only Enter tries again:' ':Try again' ${older:+'old:Open an older save'} \
      ${whole:+'rest:Open all the others'} "${older:+.}words:Type other words" \
      ${derived:+'.place:Type the storage place'} '.wifi:Another Wi-Fi' '.off:Switch off'
    case $answer in
      wifi) wifi other ;; old) at_least=; take_older ;; rest) at_least=$newest ;; place) by_hand ;;
      words) words= note= which= failed= at_least= ;;
    esac
  do :; done
done
put_links & # to a service that does not have them yet
base=${shows:+t$newest}; keep
# The big files and their numbers. With it a save knows which ones never came, see online.go
{ printf '%s\0' t$newest; find "$home" -type f -size +1000k -printf '%T@ %s %P\0%i\0'; } > $my/online
warn_when_older
saved="    $(head -1 "$home/.saved")"
if [ "$lost" ]; then
  top 'You last saved on' "$saved" ">> $lost gives no files now. Newer ones can lie there. \
When the date is wrong, switch off and try again later. Nothing is lost then." \
    'If you go on with old files, your next save takes the place of the newer ones.'
  sure 'Yes, go to the login'
else
  top 'You last saved on' "$saved" "Is that right? Then log in as always.${shows:+ Big files come when you open them.}" '' \
    "Did you save later than this? Then these are old files, and somebody may have sent \
them to you on purpose. Switch off and try another Wi-Fi."
  choose_or_off none 'Look at the date. When it is right, press Enter and log in as always:' \
    ':Yes, go to the login' 'off:No, switch off'
fi
