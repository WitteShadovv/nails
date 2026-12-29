# Five whole words and nothing else. All that a session needs is made from them:
#   name, lock   the name of the link at both services, and what locks the text behind it
#   key          opens the hidden files
#   account      the password at the storage company
# "salt" is the login name in the setup. A new place always gets new words, so each lock is used
# only once.

derive() { # takes a gigabyte of memory for a moment, for everybody who tries out words too
  long=$(printf %s "$1" | $ours/argon2 "hidden files:$salt" -id -m 20 -t 4 -p 4 -l 64 -r) || return
  seed=$(printf %s "$long" | cut -c1-60) key=$(printf %s "$long" | cut -c61-92)
  account=$(printf %s "$long" | cut -c93-124)
  name=$(hash "$seed:name" 28) lock=$(hash "$seed:lock" 64); }
keep() { # what the session needs of them. In one step, so it is never half written
  umask 077
  # and when big files are online: the save they come from, its place, the program that shows them
  for v in places key salt name lock account base best shows; do eval "echo \"$v='\$$v'\""; done \
    > $my/key.new && mv $my/key.new $my/key; }
ask_words() { # sets "words", five of the list as one-two-three-four-five. $@ are the other answers, see
  # choose. Fails at one of these. A blank counts as a hyphen, that lies elsewhere on other keyboards
  words=
  until [ "$words" ]; do
    choose words 'Your five words:' "$@"; set --; answer=$(printf %s "$answer" | tr A-Z a-z)
    case $answer in '') continue ;; off | stop | wifi | keyboard | new | login) return 1 ;; esac
    typed=$(printf %s "$answer" | tr ' ' - | tr -cd 'a-z-' | tr -s - '\n' | sed '/^$/d')
    wrong=$(echo "$typed" | grep -vxFf $ours/words.txt | tr '\n' ' ')
    if [ "$wrong" ]; then say "Not in the list: $wrong" 'Type all five again.'
    elif [ "$(echo "$typed" | wc -l)" != 5 ]; then say 'These are not five. Type all five again.'
    else words=$(printf %s "$typed" | tr '\n' -); fi
  done; }

hash() { printf %s "$1" | sha512sum | cut -c1-"$2"; }
seal() { hash "$lock$1" 20; }; to_hex() { od -An -v -tx1 | tr -d ' \n'; }
from_hex() { printf "$(printf %s "$1" | sed 's/../\\x&/g')" | tr -d ' '; }
mix() { # locks and opens, it is the same step: the text against as many signs made from the lock
  rest=$1 signs=$(hash "$lock:1" 128)$(hash "$lock:2" 128)
  while [ "$rest" ]; do
    printf %02x $((0x${rest%"${rest#??}"} ^ 0x${signs%"${signs#??}"}))
    rest=${rest#??} signs=${signs#??}
  done; }

# The addresses of all places, locked. Always the same length, so nobody sees if it is one or two.
locked() {
  text=$(printf '%-128s' "$(printf %s "$1" | sed 's|https://||g; s/ /,/g')" | to_hex)
  [ ${#text} = 256 ] && text=$(mix "$text") && text=$text$(seal "$text"); }
leads_to() { web "$1/$name" -m 15 -o /dev/null -w '%{redirect_url}'; } # the link at the service $1
put_links() { # gives $1 to both services. A link that is already there counts too
  locked "$1" || return; missing=
  for l in $LINKS; do
    web "$l/create.php?format=simple&shorturl=$name&url=$LINK_END$text" -f -m 15 -o /dev/null ||
      { [ $? = 22 ] && [ "$(leads_to "$l")" = "$LINK_END$text" ]; } || # it says no and is not silent
      missing="$missing ${l#https://}"
  done; [ -z "$missing" ]; }
find_places() { # the places behind these words. 0 found, 1 nothing known, 2 no service answers
  places= no_answer= answered= changed=
  for l in $LINKS; do
    end=$(leads_to "$l") && answered=1 ||
      { no_answer=" ${l#https://}"; continue; }
    end=${end##*/}; case $end in *[!0-9a-f]*) continue ;; esac; [ ${#end} = 276 ] || continue
    text=${end%????????????????????}
    [ "$(seal "$text")" = "${end#"$text"}" ] || { changed=1; continue; }
    text=$(from_hex "$(mix "$text")"); case $text in *[!a-zA-Z0-9:@._~%/,-]*) continue ;; esac
    places=$(printf %s "https://$text" | sed 's|,| https://|g'); return
  done
  [ "$answered" ] && return 1 || return 2; }
