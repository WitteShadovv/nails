# Typed by the person in the hidden session.
#   sh /run/setup        the five words and the storage place, once
#   sh /run/setup move   another storage place, the words stay the same
order=$1; set --; . /run/second/save.sh # without an order of its own it saves nothing by itself
trap '' INT TSTP QUIT; trap 'stty echo' EXIT; stty -echo; cd "$HOME" || exit 1
salt=${salt:-$(id -un)}

stop() { say '' "$left"; exit 1; } # "left" says how things stand then
retry() { try_again 'x ends this.'; [ "$answer" != x ] || stop; }
make_key() {
  derive "$words" || { say 'There is too little free memory to make the key.'; stop; }; }
type_words() { until ask_words; do [ "$answer" != x ] || stop; done; }
look_at() { # $1 is what was pasted. When it is a free place, "place" is its address
  address=$(printf %s "$1" | tr -d ' \t\r\n"' | sed 's/^export//; s/^RESTIC_REPOSITORY=//')
  address=${address#rest:} address=${address%/} note= key=$own_key
  case $address in
    x) stop ;;
    '') note='The field is empty. Copy the address on the storage page and paste it here.' ;;
    *[!A-Za-z0-9:/@._%~-]* | *..*) note='There is a wrong sign in it. Copy it again.' ;;
    https://?*:?*@?*.?*) [ ${#address} -le 71 ] || note='This address is too long for me.' ;;
    *) note='This is not the address. It begins with rest:https:// and has a password in it.' ;;
  esac
  [ -z "$note" ] || return 1
  code=$(web "$address/config" -I -m 30 -o /dev/null -w '%{http_code}'); use "$address"
  case $code in
    404) ;;
    200) watched -q cat config || # ours, when a setup was broken off
      note='There are other hidden files in this place already. Make a new repository.' ;;
    40[13]) note='The storage says: wrong name or password. Copy the address again, all of it.' ;;
    *) note="The storage does not answer ($code). Is the Wi-Fi on? Try again in a minute." ;;
  esac; [ -z "$note" ]; }
ask_places() { # sets new_places, one address or two
  note=
  until top "$@" "${note:+>> $note}"; ask 'The address:'; look_at "$answer"; do :; done
  new_places=$place place=; until [ "$place" ] && [ -z "$note" ]; do
    top 'A second place at another company? If one closes your account, the other is enough.' \
      "${note:+>> $note}"
    ask 'The second address, or only Enter:'; [ "$answer" ] || return 0
    look_at "$answer"; [ "$place" != "$new_places" ] || note='That is the same place again.'
  done; new_places="$new_places $place"; }

keep() { # in one step, so it is never half written
  printf "places='%s' key='%s' number=%s salt='%s' link_seed='%s' link_places='%s'\n" \
    "$places" "$key" "$number" "$salt" "$link_seed" "$link_places" > $my/key.new &&
    mv $my/key.new $my/key
}
finish() {
  left='The save at the end of this evening goes on with it.' answer=
  until write_links; do retry; done; link_seed= link_places=; keep; }
# Everything goes to the new places first. Stopped before "keep" all is as it was. Stopped after
# it, the last save goes to old and new places and finishes the rest.
go_to() { # $1 number, $2 places
  old=$places places=$2 number=$1 show=show_progress
  for p in $places; do
    use "$p" # restic writes the name of the laptop in the open, so it gets another one
    until reach || unshare -ru sh -c "$ours/busybox hostname home; exec $restic -q init" \
      > /dev/null 2>&1; do retry; done; done
  until save && [ -z "$note" ]; do retry; done
  link_seed=$seed link_places=$places places="${old:+$old }$places"; keep; finish; }

move() {
  left='Nothing has changed.'
  top 'A new storage place. Your words stay the same. x ends this.'; now_used=$places
  while :; do
    type_words; make_key; find_places; case $? in
      0) break ;;
      1) say 'These words open nothing. Once more.' ;;
      2) say 'Both link services are silent, so nobody can look at your words now.'; stop ;;
    esac
  done
  own_key=$key next=$((number + 1)) places=$now_used
  ask_places 'Make the new repository of the kind Restic and paste its address here.'
  say 'Saving everything to the new place.'; go_to $next "$new_places"
  top 'Done. Your words lead to the new place now.'; }
first_time() {
  left='Nothing is set up yet. Throw the slip away, the next try has new words.'
  answer=n # always a whole new set. Own words or a single swapped one would be easier to guess
  until [ "$words" ] && [ "$words" = "$chosen" ]; do
    [ "$answer" != n ] || { words=
      chosen=$(shuf -n 5 -r --random-source=/dev/urandom $ours/words.txt | paste -s -d -); }
    top 'Step 1 of 3. Your five words' '' "    $chosen" '' \
      'You type them every evening just like this. Keep them on a slip until you know them.' \
      "On another laptop your login name counts too. Write it on the slip:  $salt" \
      'If you lose the words, nobody can help you.' "${words:+>> That was not right. Once more.}"
    ask 'Enter takes these five, n draws five new ones:'
    case $answer in [nN]) answer=n; continue ;; x) stop ;; esac
    top 'Step 2 of 3. Type them once from memory'; type_words
  done
  say 'A moment ...'; make_key; own_key=$key
  ask_places 'Step 3 of 3. A place for your files' '' \
    'Make a mailbox and an account at a company that offers "restic" storage.' \
    'There make a new repository of the kind Restic.' \
    "Password for the account:  $account" \
    'Copy the address of the repository and paste it here with a right click.'
  say '' 'Right. Saving, this takes a moment.'; go_to 1 "$new_places"
  top 'Done. From now on your five words are enough.' '' \
    'It saves by itself. Click Power off when you are done, and wait for Saved.'; }

case "${link_seed:+unfinished}${places:+done} $order" in
  unfinished*) say 'Your words do not lead to your files yet. I go on with it.'; finish
    top 'Done. Your five words are enough.' ;;
  'done move') move ;;
  done*) say 'The setup is done. A new storage place:  sh /run/setup move' ;;
  ' move') say 'There is no storage place yet. Type:  sh /run/setup' ;;
  *) first_time ;;
esac
