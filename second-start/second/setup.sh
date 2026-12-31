# Typed by the person in the hidden session.
#   sh /run/setup          the five words and the storage place, once
#   sh /run/setup change   new words and a new storage place. The old ones stay good
#   sh /run/setup empty    in a later session, deletes the files that the old words open
order=$1; set --; . /run/second/save.sh # without an order of its own it saves nothing by itself
said=$my/said-setup # the save every five minutes runs meanwhile and has notes of its own
trap '' INT TSTP QUIT; trap 'stty echo' EXIT; stty -echo; cd "$HOME" || exit 1
salt=${salt:-$(id -un)} old=$name

hosts() { echo "$1" | sed 's|https://[^ ]*@||g'; } # how the company calls these places
stop() { # "left" says how things stand then. What we began to fill at a new place goes again
  for p in $begun; do
    say '' 'Cleaning up ...'; use "$p"
    reach && watched -q cat config && delete_all "$p" || left="$left
  At the company delete the new repository too:  $(hosts "$p")"; done
  ! bare || say '' 'Your VPN is not there.' "$without"
  say '' "$left"; exit 1; }
retry() { try_again 'stop:End the setup'; [ "$answer" != stop ] || stop; }
make_key() {
  say 'A moment ...'
  derive "$words" || { say 'There is too little free memory to make the key.'; stop; }; }
type_words() { until ask_words; do [ "$answer" != stop ] || stop; done; }
look_at() { # $1 is what was pasted. When it is a free place, "place" is its address
  address=$(printf %s "$1" | tr -d ' \t\r\n"' | sed 's/^export//; s/^RESTIC_REPOSITORY=//')
  address=${address#rest:} address=${address%/} note=
  case $address in
    stop) stop ;;
    '') note='The field is empty. Copy the address on the storage page, then paste it.' ;;
    *[!A-Za-z0-9:/@._%~-]* | *..*) note='There is a wrong sign in it. Copy it again.' ;;
    https://?*:?*@?*.?*) locked "$new_places $address" || note='This is too long for me.' ;;
    *) note='This is not the address. It begins with rest:https:// and has a password.' ;;
  esac
  [ -z "$note" ] || return 1
  use "$address"; reach; case $code in
    404) note= ;;
    200) note='There are files in this place already. Make a new repository.' ;;
    40[13]) note='The storage says: wrong name or password. Copy the whole address again.' ;;
    no*) note="$note $without" ;;
    *) note="The storage does not answer ($code). Is the Wi-Fi on? Try again soon." ;;
  esac; [ -z "$note" ] || return 1
  # Who records a connection of the old kind can open it with a quantum computer in some years, and
  # the login is in it. So the same question once more, in the new kind only
  web "$address/config" -I -m 20 --curves X25519MLKEM768 -o /dev/null
  case $? in 0) return ;; 35 | 59) ;; *) note='The storage does not answer. Try again.'; return 1 ;; esac
  say '' 'This company takes only connections of an old kind. In some years a quantum' \
    'computer can perhaps find your login there in a recorded one. Then somebody' \
    'could delete your files, but never read them. A second place at another' \
    'company helps.'
  ask 'Enter takes this one all the same,  stop  ends this:'; [ "$answer" != stop ] || stop; }
ask_places() { # sets new_places, one address or two
  note= new_places=
  until
    top "$@" 'Make a new repository of the kind Restic there. Copy its address and paste' \
      'it here with a right click.' "${note:+>> $note}"
    ask 'The address:'; look_at "$answer"
  do :; done
  new_places=$place place=; until [ "$place" ] && [ -z "$note" ]; do
    top 'A second place at another company? If one closes your account, the other is' \
      'enough.' "${note:+>> $note}"
    ask 'The second address, or only Enter:'; [ "$answer" ] || return 0
    look_at "$answer"; [ "$place" != "$new_places" ] || note='That is the same place again.'
  done; new_places="$new_places $place"; }
new_slip() { # draws five words. They have to be typed once, then the key is made from them
  answer=new # always a whole new set. Own words or a single swapped one would be easier to guess
  until [ "$words" ] && [ "$words" = "$chosen" ]; do
    [ "$answer" != new ] || { words=
      chosen=$(shuf -n 5 -r --random-source=/dev/urandom $ours/words.txt | paste -s -d -); }
    top 'Step 1 of 3. Your five words' '' "    $chosen" '' \
      'You type them every session just like this. Keep them on a slip at first.' \
      "On another laptop your login name counts too. Write it on the slip:  $salt" \
      'If you lose the words, nobody can help you.' "${words:+>> That was not right. Once more.}"
    ask 'Enter takes these five,  new  draws five others,  stop  ends this:'
    case $answer in new) continue ;; stop) stop ;; esac
    top 'Step 2 of 3. Type them once from memory'; type_words
  done; make_key; }

opens() { # is everything at the new places, with nothing but the new words?
  put_links "$new_places" || [ "$answer" = one ] || {
    note="A link service does not answer:$missing
  With one of the two you can go on. For that type  one  and press Enter."; return 1; }
  derive "$words" && find_places && [ "$places" = "$new_places" ] ||
    { note='Your words do not lead to your files yet.'; return 1; }
  for p in $places; do
    use "$p"; reach || return
    note="$(name_of "$p") did not give everything back."
    watched -q check --read-data --no-lock || return
  done; }
# Every save at the place of old words that came along, under the name of their link. "empty" deletes
# a place only when it knows all saves there. Times would not do, a clock can be wrong
ids() { for p in $1; do use "$p"; restic_read snapshots --json; done | grep -o '"id":"[^"]*"'; }
came_along() {
  [ "$old" ] || return 0
  new_key=$key key=$old_key; mkdir -p .changed; ids "$in_use" >> ".changed/$old"; key=$new_key; }
take() { # saves everything to the new places. Until "keep" all is as it was before
  begun=$new_places places=$new_places base= best= show=show_progress
  for p in $places; do
    use "$p"
    until reach || { [ "$code" = 404 ] && { timeout 60 $restic -q --no-cache init $same > $said 2>&1 ||
      { note="I can not begin a new storage there: $(tail -n 1 $said)"; false; }; }; }; do retry; done
    # the second one cuts files into the same pieces, so one place can send them to the other
    export RESTIC_FROM_REPOSITORY="rest:$p" RESTIC_FROM_PASSWORD="$key" same=--copy-chunker-params
  done
  until save && [ -z "$note" ]; do retry; done
  say '' 'Reading it all back with your new words. It takes as long as the saving.'
  show=; until opens; do retry; done
  exec 9> $my/lock; flock 9
  case $missed in *'read now'*) ;; *) came_along ;; esac # left out with "rest": the old place stays
  keep; begun=; exec 9>&-
  save; } # what was made meanwhile

first_time() {
  left='Nothing is set up yet. Throw the slip away, the next try has new words.'; new_slip
  ask_places 'Step 3 of 3. A place for your files' '' \
    'Make a mailbox and an account at a company that offers "restic" storage.' \
    "Password for the account:  $account"
  say '' 'Right. Saving, this takes a moment.'; take
  top 'Done. From now on your five words are enough.' '' \
    'It saves by itself. Click Power off when you are done, and wait for Saved.' "$missed"; }

change() {
  left='Nothing has changed. Your old words still open your files.' old_key=$key in_use=$places
  top 'New words and a new storage place. To end this type  stop.' '' \
    'First type the words that you have now.'
  until type_words; make_key; [ "$key" = "$old_key" ]; do say 'These are not your words.'; done
  left="$left
  Throw the new slip away." old_account=$account; new_slip
  ask_places 'Step 3 of 3. A new place for your files' '' \
    "Log in at your storage company. Your password there:  $old_account" \
    'Do not delete the repository that you use now:' "  $(hosts "$in_use")"
  say '' 'Right. Saving everything to the new place.'; take; : > $my/changed
  top 'Done. Your new words are good from now on.' '' \
    'Write OLD on the old slip and keep both. The old words still open the old' \
    'files. Next time type the new words on our screen. When your files are' \
    'there, type  sh /run/setup empty  and the old files are deleted.' "$missed"; }

list_of() { # the files in the folder $2 at the place $1. "No such folder" is an answer only when all is gone
  list=$(web "$1/$2/" -m 20 -w '%{http_code}') || return
  case $list in *200) ;; *404) use "$1"; reach; [ "$code" = 404 ] ;; *) false ;; esac; }
delete_all() { # at the place $1. The key files go first, nobody can open the rest without them
  for kind in keys snapshots index data locks; do
    list_of "$1" $kind || return 1
    for file in $(echo "$list" | grep -oE '[0-9a-f]{64}'); do
      printf 'url = "%s/%s/%s"\n' "$1" $kind $file; done > $my/list
    [ ! -s $my/list ] ||
      curl -q -sf -m 20 --fail-early -X DELETE -K $my/list > /dev/null 2>&1 || return 1
  done; web "$1/config" -m 20 -X DELETE > /dev/null; use "$1"; reach; [ "$code" = 404 ]; }
is_old() { # never the place in use, and nothing that was saved after the change
  case " $in_use " in *" $1 "*) note='Your files of now are at this place.'; return 1 ;; esac
  use "$1"; reach || { [ "$code" = 404 ]; return; }
  if saved=$(ids "$1"); then
    note="$(name_of "$1") has files that did not come along to your new words."
    echo "$saved" | grep -qvxFf ".changed/$name" 2> /dev/null; [ $? = 1 ] # 1 is none, 2 no list
  else # it goes on when no key file is left, because then the deleting was stopped here
    note="$(name_of "$1") has files that these words do not open."
    list=$(web "$1/keys/" -f -m 20) && ! echo "$list" | grep -qE '[0-9a-f]{64}'
  fi; }
empty() {
  left='Nothing was deleted.' old_key=$key in_use=$places new_account=$account
  [ ! -e $my/changed ] || { left='Not yet. First open a session with your new words.'; stop; }
  say 'A moment ...'; put_links "$places" ||
    { say "This link service does not know your new words yet:$missing"; stop; }
  top 'Type your OLD words. All files that they open are deleted at the company.' \
    'To end this type  stop.'
  until type_words; make_key; [ "$key" != "$old_key" ] && find_places; do
    say 'These are the words of now, or they open nothing. Type the OLD words.'; done
  say 'Deleting. This can take some minutes.'; kept=
  left='Not all old files are deleted. Keep the old slip and type this again later.'
  for p in $places; do
    note="$(name_of "$p") did not let me delete everything."
    is_old "$p" && delete_all "$p" || { say '' "$note"; kept=1; }
  done; [ -z "$kept" ] || stop
  top 'Done. Only your new words open your files now. Three things are left:' '' \
    '1. Log in at the storage company and change your password there.' \
    "     the old one:  $account" "     the new one:  $new_account" \
    '2. Delete the empty repository, nothing else:' "     $(hosts "$places")" \
    '3. Tear up the old slip.'; }

case "${places:+done} $order" in
  ' ') first_time ;;
  ' '*) say 'There is no storage place yet. Type:  sh /run/setup' ;;
  'done change') change ;;
  'done empty') empty ;;
  *) say 'The setup is done. For new words or another storage place type' \
    'sh /run/setup change  and in a later session  sh /run/setup empty' ;;
esac
