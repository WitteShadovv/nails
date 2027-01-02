# Typed by the person in the hidden session.
#   sh /run/setup          the five words and the storage place, once
#   sh /run/setup second   a second place, or another one in its place. The words stay
#   sh /run/setup change   new words and a new storage place. The old ones stay good
#   sh /run/setup empty    in a later session, deletes the files that the old words open
order=$1; set --; . /run/second/save.sh # without an order of its own it saves nothing by itself
[ "$(stat -c %u $my)" = "$(id -u)" ] || { say 'Type this in a new terminal and without sudo.'; exit 1; } # else its notes lock out every save
# Two at once would each write their own key, and the one that ends last would bring the old words back
exec 8> $my/setup; flock -n 8 || { say 'The setup is open in another window already. Go on there.'; exit 1; }
said=$my/said-setup # the save every five minutes runs meanwhile and has notes of its own
trap '' INT TSTP QUIT; trap 'stty echo' EXIT; cd "$HOME" || exit 1
salt=${salt:-$(id -un)} old=$name new= gone= had= two= weak=

hosts() { echo "$1" | sed 's|https://[^ ]*@||g'; } # how the company calls these places
stop() { # "left" says how things stand then. What we began to fill at a new place goes again
  for p in $begun; do case " $had " in *" $p "*) continue ;; esac
    say '' 'Cleaning up ...'; use "$p"
    reach && watched -q --no-lock cat config && delete_all "$p" || left="$left
  At the company delete the new repository too:  $(hosts "$p")"; done
  ! bare || say '' 'Your VPN is not there.' "$without"
  say '' "$left"; exit 1; }
retry() { try_again 'stop:End the setup'; [ "$answer" != stop ] || stop; }
make_key() {
  say 'A moment ...'
  derive "$words" || { say 'There is too little free memory to make the key. Close some programs first.'; stop; }; }
type_words() { until ask_words; do [ "$answer" != stop ] || stop; done; }
# A cloud is new to us, so what goes wrong there must never cost more than one of two places
beside="A cloud can only be your second place. First we need the address that begins with rest: and has a password in it."
look_at() { # $1 is what was pasted. When it is a free place, "place" is its address
  [ "$1" != stop ] || stop
  typed_place "$1" || return
  use "$address"; reach; case $code in
    404) note= ;; 429) ;;
    200) note= had="$had $address" # after a stop they can be ours, or the login of our place is new
      watched -q --no-lock cat config || note='There are files in this place already. Make a new repository.' ;;
    40[13]) note='The storage says: wrong name or password. Copy the whole address again.' ;;
    no*) note="$note $without" ;;
    *) note="The storage does not answer ($code). Is the Wi-Fi on? Try again soon." ;;
  esac; [ "$note" ] || ! is_cloud "$address" || note=$no_cloud
  # one that was emptied can be filled again
  case " $(hosts "$new_places") $([ "$code" = 404 ] || echo "$gone") " in
    *" $(hosts "$place") "* | *" $place "*) note='That is the same place again. It has to be another one.' ;; esac
  [ -z "$note" ] || return 1
  # Who records a connection of the old kind can open it with a quantum computer in some years, and
  # the login is in it. So the same question once more, in the new kind only
  web "$address/config" -I -m 20 --curves X25519MLKEM768 -o /dev/null
  case $? in 0) ;; 35 | 59) weak=">> $(hosts "$place") takes only connections of an old kind. In some years \
somebody who recorded one can perhaps delete your files there, but never read them. With another place you still have them then." ;;
    *) note='The storage does not answer. Try again.'; return 1 ;; esac; }
ask_places() { # sets new_places, one address. Two only for new words of somebody who had two
  note= new_places= no_cloud=$beside
  until
    top "$@" '4. Click New Repository. Take any name and region and the format Restic.' '   Then click Add Repository.' \
      '5. Copy the whole address. It begins with rest:' '6. Come back here, right-click and choose Paste. Press Enter.' \
      '   Ctrl Shift V pastes too. Ctrl V does not work here.' "${note:+>> $note}"
    ask 'The address:'; look_at "$answer"
  do :; done
  no_cloud= new_places=$place; [ -z "$two" ] || ask_second "$two"; }
ask_second() { # one more place beside the one in new_places
  until
    top 'A second place at another company' 'If one company closes your account, the other one still has your files.' '' \
      '1. Make a new account at a cloud with WebDAV, or at a company with restic.' '   Never sync it on this laptop.' \
      '2. Copy the whole address. A cloud shows it in its settings for WebDAV.' \
      '3. Come back here, right-click and choose Paste. Press Enter.' "$1" "${note:+>> $note}"
    ask 'The second address, or only Enter for none:'; [ "$answer" ] || return 0
    look_at "$answer"
  do :; done; new_places="$new_places $place"; }
new_slip() { # draws five words. They have to be typed once, then the key is made from them
  answer=new # always a whole new set. Own words or a single swapped one would be easier to guess
  until [ "$words" ] && [ "$words" = "$chosen" ]; do
    [ "$answer" != new ] || { words=
      chosen=$(shuf -n 5 -r --random-source=/dev/urandom $ours/words.txt | paste -s -d -); }
    top 'Step 1 of 3. Your five words' '' "    $chosen" '' \
      'Write them on paper, just like this. You type them in every session.' \
      "Below them write your login name. You need it on another laptop:  $salt" \
      'If you lose the words, nobody can bring your files back.' "${words:+>> That was not right. Look at your paper. Once more.}"
    ask 'Enter takes these five,  new  draws five others,  stop  ends this:'
    case $answer in new) continue ;; stop) stop ;; esac
    top 'Step 2 of 3. Type them once' 'Look only at your paper.'; type_words
  done; make_key; }

opens() { # is everything at the new places, with nothing but the new words?
  [ -z "$new" ] || begun= left='Perhaps your words lead to the new place already. The next session shows it.'
  put_links || [ "$answer" = one ] || {
    note="Our two websites know the way from your words to your files. No answer from:$missing
  When only one is missing you can go on. For that type  one  and press Enter."; return 1; }
  { [ "$new" ] || derive "$words"; } && find_places && [ "$places" = "$new_places" ] ||
    { note='Your words do not lead to your files yet.'; return 1; }
  for p in ${new:-$places}; do
    use "$p"; reach || return
    note="$(name_of "$p") did not give everything back."
    watched -q check --read-data --no-lock || return
  done; }
# Every save at the place of old words that came along, under the name of their link. "empty" deletes
# a place only when it knows all saves there. Times would not do, a clock can be wrong. A place that gave
# nothing at the login ("lost") can have newer files, so only the saves at the other one count then
ids() { saves_at "$1" | grep -o '"id":"[^"]*"'; }
came_along() {
  [ "$old" ] || return 0
  new_key=$key key=$old_key; mkdir -p .changed; ids "${known:-$in_use}" >> ".changed/$old"; key=$new_key; }
clear_begun() { # a try that was cut off leaves a key file alone, and restic begins nothing beside one
  for kind in snapshots index data; do
    list_of "$1" $kind && ! echo "$list" | grep -qE '[0-9a-f]{64}' || return; done
  delete_all "$1"; }
take() { # saves everything to the new places. Until "keep" all is as it was before
  begun=${new:-$new_places} places=$new_places show=show_progress
  [ "$new" ] || pieces= mark= base= best=
  locked "$places"
  for p in $places; do
    use "$p" # -k, because one that goes silent there holds "init", and restic does not end by itself
    until reach || { [ "$code" = 404 ] && { timeout -k 1 60 $restic -q --no-cache init $same > $said 2>&1 ||
      { clear_begun "$p"
        note="I can not begin a new storage there: $( (echo no answer; grep -vx Killed $said) | tail -n 1)"; false; }; }; }; do retry; done
    # the second one cuts files into the same pieces, so one place can send them to the other
    export RESTIC_FROM_REPOSITORY="rest:$p" RESTIC_FROM_PASSWORD="$key" same=--copy-chunker-params
  done
  until save && [ -z "$note" ]; do retry; done; came=$(head -1 .saved)
  say '' 'Reading it all back with your new words. It takes as long as the saving.'
  show=; until opens; do retry; done
  exec 9> $my/lock; flock 9
  # the old places stay when something was left out with "rest", or when an older save was chosen ("which")
  [ "$which" ] || case $missed in *'read now'*) ;; *) came_along ;; esac
  [ "$new" ] || lost= which=; keep; echo "$came" > $my/good; begun=; exec 9>&-
  # what was made meanwhile. When this one fails, what did not come along is still told
  told=$missed; save || missed=$told; }

first_time() {
  left="Nothing is set up yet, and nothing is saved. Throw the words away. To begin again type  sh /run/setup  for \
new ones. An account that you made can stay. If it does not let you in later, let it send you a mail for a new password."; new_slip
  ask_places 'Step 3 of 3. A place for your files' 'Do this in the browser, one after the other. This window waits for you.' '' \
    '1. Make a new mailbox, for example at proton.me or tuta.com.' '   Write its address on your paper.' \
    '2. With it make an account at borgbase.com. It is free up to 10 GB.' "   The password for borgbase.com:  $account" \
    '   To copy it, double-click it. Then right-click it and choose Copy.' '3. Click the link in their mail and log in.'
  say '' 'Right. Saving, this takes a moment.'; take
  n=org.freedesktop.Notifications; busctl --user call $n /org/freedesktop/Notifications $n \
    CloseNotification $(cat $my/message 2> /dev/null) > /dev/null 2>&1 || : # "Nothing is saved yet"
  top 'Done. Your five words are enough now. It saves every five minutes.' '' 'You can close this window and work.' \
    'If somebody comes, hold the power button until the screen is dark.' 'At the end click Power off and wait for Saved.' \
    'For a second company type  sh /run/setup second' "$missed" "$weak"; }

second() { # the place that the files came from stays, and the words too
  # the login was long ago. Another laptop or a stopped try can have made the line longer since
  say 'A moment ...'; known=$places; find_places || places=$known
  left='Neither of our two websites answers. Type this again later. Nothing has changed.'; [ "$pieces" ] || stop
  left='Nothing has changed.' note= old= new_places=${best:-${places%% *}}
  use "$new_places"; reach || { left="$note In your next session you can type this again, then another one takes its place."
    [ "$places" != "$place" ] || left="$note When it stays like this, type  sh /run/setup change  for another company."; stop; }
  ! is_cloud "$new_places" || no_cloud=$beside
  # not by the login, because the one in the links can be older than the one that was typed before the login
  for p in $places; do [ "$(hosts "$p")" = "$(hosts "$new_places")" ] || gone=$p; done
  ask_second "${gone:+It takes the place of  $(hosts "$gone")}"
  [ "$new_places" != "${new_places% *}" ] || stop
  new=$place; [ "$(hosts "$gone")" != "$(hosts "$new")" ] || gone= # only its login is new
  case " $had " in *" $new "*) gone= ;; esac # our files are there already. Perhaps it is one place with two addresses
  gave_none=$lost; [ -z "$gone" ] || lost= # a place that stays can still have more than we do
  say '' 'Right. Saving everything there too.'; take
  top 'Done. Your files are at both companies now, and your words are the same.' "${gone:+${gave_none:+>> $gave_none \
gave no files at your login. When you miss something it can lie there. Then do not delete it.}}" \
    "${gone:+Delete the old repository there:  $(hosts "$gone")}" "$missed" "$weak"; }

change() {
  left='Nothing has changed. Your old words still open your files.' old_key=$key in_use=$places known=${lost:+$best}
  top 'New words and a new storage place' '' 'First type the words that you have now. To end this type  stop.'
  until type_words; make_key; [ "$key" = "$old_key" ]; do say 'These are not your words of now. Once more.'; done
  left="$left Throw the new words away." old_account=$account; new_slip
  case $in_use in *' '*) two=">> Your old words have two places. With only Enter here the new ones have ONE. For a \
cloud type the same address again." ;; esac
  ask_places 'Step 3 of 3. A new place for your files' '' '1. In the browser go to your storage company.' \
    "2. Log in. Your password there:  $old_account" '   To copy it, double-click it. Then right-click it and choose Copy.' \
    '3. Do not delete the repository that you use now:' "     $(hosts "$in_use")"
  say '' 'Right. Saving everything to the new place.'; take; : > $my/changed
  top 'Done. Your new words are good from now on.' '' \
    '1. Write OLD on the old paper and keep both. It still opens the old files.' \
    '2. In your next session type the new words. Look if your files are there.' \
    '3. Then type  sh /run/setup empty  to delete the old files.' "$missed" "$weak"; }

is_cloud() { case $1 in */backup-????.dav) ;; *) false ;; esac; } # (WebDAV), see typed_place
list_of() { # the files in the folder $2 at the place $1. A cloud is asked its own way. A page of text is
  # no list, and "no such folder" is an answer only when all is gone
  ask=GET; ! is_cloud "$1" || ask=PROPFIND
  ! bare && list=$(web "$1/$2/" -m 20 -w '%{http_code}' -X $ask -H 'Depth: 1') || return
  case $list in '<'*200) false ;; *20[07]) ;; *404) use "$1"; reach; [ "$code" = 404 ] ;; *) false ;; esac; }
delete_all() { # at the place $1. The key files go first, nobody can open the rest without them
  for kind in keys snapshots index data locks; do
    list_of "$1" $kind || return 1
    for file in $(echo "$list" | grep -oE '[0-9a-f]{64}(\.half)?' | sort -u); do
      printf 'url = "%s/%s/%s"\n' "$1" $kind $file; done > $my/list
    [ ! -s $my/list ] ||
      curl -q -sf -m 20 --fail-early -X DELETE -K $my/list > /dev/null 2>&1 || return 1
  done; web "$1/config" -m 20 -X DELETE > /dev/null; use "$1"; reach; [ "$code" = 404 ]; }
is_old() { # never the place in use, and nothing that was saved after the change
  case " $in_use " in *" $1 "*) note='Your files of now are at this place, so it stays.'; return 1 ;; esac
  use "$1"; reach || { [ "$code" = 404 ]; return; }
  if saved=$(ids "$1"); then
    note="$(name_of "$1") has files that did not come along to your new words. Open them with the old words, \
take what you need and delete only this repository at the company yourself:  $(hosts "$1")"
    echo "$saved" | grep -qvxFf ".changed/$name" 2> /dev/null; [ $? = 1 ] # 1 is none, 2 no list
  else # it goes on when no key file is left, because then the deleting was stopped here
    note="$(name_of "$1") has files that these words do not open. They stay."
    list_of "$1" keys && ! echo "$list" | grep -qE '[0-9a-f]{64}'
  fi; }
empty() {
  left='Nothing was deleted.' old_key=$key in_use=$places new_account=$account
  [ ! -e $my/changed ] || { left='Not yet. First open a session with your new words. Then type this there.'; stop; }
  say 'A moment ...'; put_links ||
    { say "One of our two websites does not know your new words yet:$missing" 'Type this again later.'; stop; }
  top 'Type your OLD words. All files that they open are deleted at the company.' \
    'Nobody can bring them back. To end this type  stop.'
  until type_words; make_key; [ "$key" != "$old_key" ] && find_places; do
    say 'These are the words of now, or they open nothing. Type the OLD words.'; done
  say 'Deleting. This can take some minutes.'; kept=
  left='Not all old files are deleted. Keep the old words. You can type this again later.'
  for p in $places; do
    note="$(name_of "$p") did not let me delete everything."; no=$note
    is_old "$p" && { note=$no; delete_all "$p"; } || { say '' "$note"; kept=1; }
  done; [ -z "$kept" ] || stop
  top 'Done. Only your new words open your files now. Three things are left:' '' \
    '1. Log in at the storage company and change your password there.' \
    "     the old one:  $account" "     the new one:  $new_account" \
    '     Is your second place a cloud? Change its password too. Then type' \
    '     sh /run/setup second  and give it the new one.' \
    '2. Delete the empty repository, nothing else:' "     $(hosts "$places")" \
    '     A cloud has a bin. Empty that too.' \
    '3. Tear up the old paper.'; }

case "${places:+done} $order" in
  ' ') first_time ;;
  ' '*) say 'There is no storage place yet. Type:  sh /run/setup' ;;
  'done change') change ;;
  'done second') second ;;
  'done empty') empty ;;
  *) say 'The setup is done. For a second storage place type  sh /run/setup second' \
    'For new words type  sh /run/setup change' 'To delete the files of the old words type  sh /run/setup empty' ;;
esac
