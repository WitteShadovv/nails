# Five whole words and nothing else. All that a session needs is made from them:
#   name, lock   the names of the links are made from the first, and the other one locks their text
#   key          opens the hidden files
#   account      the password at the storage company
# "salt" is the login name in the setup. A new place always gets new words, so each lock is used
# only once.

# the settings of the person for another restic. One of them would count more than our key
unset $(env | sed -n 's/^\(RESTIC_[A-Z_]*\)=.*/\1/p')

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
ask_link() { # sets "end", what the service $1 has under our name. When that is nothing it takes the
  # text $2 first. The folder in its address is a part of the name. So who runs one service does not
  # know our name at the other one and can't put a false text there before us.
  # Fails when the answer is neither empty nor as long as ours, then it is the page of somebody else
  ! bare && end=$(printf 'url = "%s"\ndata = "%s"\n' "$1" "$(hash "$name ${1#*//*/}" 28)$2" |
    curl -q -sS -f -m 15 --max-filesize 276 -K - 2> /dev/null) &&
    case ${#end} in 0 | 276) ;; *) false ;; esac; }
put_links() { # gives $1 to both services. A link that is already there counts too
  locked "$1" || return; missing=
  for l in $LINKS; do
    ask_link "$l" "$text" && [ "$end" = "$text" ] || missing="$missing ${l#https://}"; done
  [ -z "$missing" ]; }
find_places() { # the places behind these words. 0 found, 1 nothing known, 2 no service answers
  places= no_answer= answered= changed=
  for l in $LINKS; do
    ask_link "$l" && answered=1 || { no_answer=" ${l#https://}"; continue; }
    [ "$end" ] || continue
    text=${end%????????????????????}
    [ "$(seal "$text")" = "${end#"$text"}" ] || { changed=1; continue; }
    text=$(from_hex "$(mix "$text")"); case $text in *[!a-zA-Z0-9:@._~%/,-]*) continue ;; esac
    places=$(printf %s "https://$text" | sed 's|,| https://|g'); return
  done
  [ "$answered" ] && return 1 || return 2; }
