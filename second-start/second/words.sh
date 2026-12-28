# Five whole words and nothing else. All that an evening needs is made from them:
#   seed      the names and the locks of the links
#   key       opens the hidden files
#   account   the password at the storage company
# "salt" is the login name in the setup. "number" counts the moves to another storage place. It is
# a part of every name and every lock, so a new place needs no new words and each lock is used once.

derive() { # takes a gigabyte of memory for a moment, for everybody who tries out words too
  long=$(printf %s "$1" | $ours/argon2 "hidden files:$salt" -id -m 20 -t 4 -p 4 -l 64 -r) || return
  seed=$(printf %s "$long" | cut -c1-60) key=$(printf %s "$long" | cut -c61-92)
  account=$(printf %s "$long" | cut -c93-108); }
ask_words() { # sets "words", five of the list as one-two-three-four-five. Fails at an order, that
  # is in "answer". A blank counts as a hyphen, because that lies elsewhere on other keyboards
  words=
  until [ "$words" ]; do
    ask 'Your five words:'; answer=$(printf %s "$answer" | tr A-Z a-z)
    case $answer in '') continue ;; x | w | k | new | login) return 1 ;; esac
    typed=$(printf %s "$answer" | tr ' ' - | tr -cd 'a-z-' | tr -s - '\n' | sed '/^$/d')
    wrong=$(echo "$typed" | grep -vxFf $ours/words.txt | tr '\n' ' ')
    if [ "$wrong" ]; then say "Not in the list: $wrong" 'Type all five again.'
    elif [ "$(echo "$typed" | wc -l)" != 5 ]; then say 'These are not five. Type all five again.'
    else words=$(printf %s "$typed" | tr '\n' -); fi
  done; }

hash() { printf %s "$1" | sha512sum | cut -c1-"$2"; }
at() { name=$(hash "$seed:name:$1" 28) lock=$(hash "$seed:lock:$1" 64); }
seal() { hash "$lock$1" 20; }; to_hex() { od -An -v -tx1 | tr -d ' \n'; }
from_hex() { printf "$(printf %s "$1" | sed 's/../\\x&/g')" | tr -d ' '; }
mix() { # locks and opens, it is the same step: the text against as many signs made from the lock
  left=$1 right=$(hash "$lock:1" 128)$(hash "$lock:2" 128)
  while [ "$left" ]; do
    printf %02x $((0x${left%"${left#??}"} ^ 0x${right%"${right#??}"}))
    left=${left#??} right=${right#??}
  done; }

# The addresses of all places, locked. Always the same length, so nobody sees if it is one or two.
locked() {
  text=$(printf '%-128s' "$(printf %s "$1" | sed 's|https://||g; s/ /,/g')" | to_hex)
  [ ${#text} = 256 ] && text=$(mix "$text") && text=$text$(seal "$text"); }
put_links() { # gives $1 to both services. A link that is already there counts too
  locked "$1" || return; missing=
  for l in $LINKS; do
    curl -sfG -m 15 -o /dev/null "$l/create.php" -d format=simple -d "shorturl=$name" \
      --data-urlencode "url=$LINK_END$text" ||
      [ "$(curl -s -m 15 -o /dev/null -w '%{redirect_url}' "$l/$name")" = "$LINK_END$text" ] ||
      missing="$missing $(name_of "$l")"
  done; [ -z "$missing" ]; }
find_places() { # the newest places of these words. 0 found, 1 nothing known, 2 no service answers
  found= number=0 n=1 hit=1 no_answer= answered= changed=
  while [ "$hit" ]; do
    hit=; at $n
    for l in $LINKS; do
      end=$(curl -s -m 15 -o /dev/null -w '%{redirect_url}' "$l/$name") && answered=1 ||
        { no_answer=" $(name_of "$l")"; continue; }
      end=${end##*/}; case $end in *[!0-9a-f]*) continue ;; esac; [ ${#end} = 276 ] || continue
      text=${end%????????????????????}
      [ "$(seal "$text")" = "${end#"$text"}" ] || { changed=1; continue; }
      text=$(from_hex "$(mix "$text")")
      case $text in *[!a-zA-Z0-9:@._~%/,-]*) ;; *:*@*) found=$text number=$n hit=1; break ;; esac
    done; n=$((n + 1))
  done
  # a link service that did not get this link in the setup gets it now, nobody waits for that
  [ -z "$found" ] || { places=$(printf %s "https://$found" | sed 's|,| https://|g')
    at $number; put_links "$places" & return 0; }
  [ "$answered" ] && return 1 || return 2; }
