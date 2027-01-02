# Five whole words and nothing else. All that a session needs is made from them:
#   name, lock   the names of the links are made from the first, and the other one locks their text
#   key          opens the hidden files
#   account      the password at the storage company
# "salt" is the login name in the setup.

# the settings of the person for another restic. One of them would count more than our key
unset $(env | sed -n 's/^\(RESTIC_[A-Z_]*\)=.*/\1/p')

derive() { # takes a gigabyte of memory for a moment, for everybody who tries out words too
  long=$(printf %s "$1" | $ours/argon2 "hidden files:$salt" -id -m 20 -t 4 -p 4 -l 64 -r) || return
  seed=$(printf %s "$long" | cut -c1-60) key=$(printf %s "$long" | cut -c61-92)
  account=$(printf %s "$long" | cut -c93-124)
  name=$(hash "$seed:links" 28) lock=$(hash "$seed:lock" 64); }
keep() { # what the session needs of them. In one step, so it is never half written
  # and when big files are online: the save they come from, its place, the program that shows them
  for v in places lost pieces key salt name lock account base best shows mark tor which; do eval "echo \"$v='\$$v'\""; done \
    > $my/key.new && mv $my/key.new $my/key; }
ask_words() { # sets "words", five of the list as one-two-three-four-five. $@ are the other answers, see
  # choose. Fails at one of these. A blank counts as a hyphen, that lies elsewhere on other keyboards
  words=
  until [ "$words" ]; do
    choose words 'Your five words:' "$@"; set --; answer=$(printf %s "$answer" | tr A-Z a-z)
    case $answer in '') continue ;; off | stop | wifi | keyboard | new | login | place | tor) return 1 ;; esac
    typed=$(printf %s "$answer" | tr ' ' - | tr -cd 'a-z-' | tr -s - '\n' | sed '/^$/d')
    wrong=$(echo "$typed" | grep -vxFf $ours/words.txt | tr '\n' ' ')
    if [ "$wrong" ]; then say "Not in the list: $wrong" 'Type all five again.'
    elif [ "$(echo "$typed" | wc -l)" != 5 ]; then say 'These are not five. Type all five again.'
    else words=$(printf %s "$typed" | tr '\n' -); fi
  done; }

hash() { printf %s "$1" | sha512sum | cut -c1-"$2"; }
seal() { hash "$lock$pieces$1" 20; }; to_hex() { od -An -v -tx1 | tr -d ' \n'; }
from_hex() { printf "$(printf %s "$1" | sed 's/../\\x&/g')"; }
mix() { # locks and opens, it is the same step: the text $1 against as many signs. They are made from the
  # lock and from the seal $2 of this text, so two texts never have the same signs, whatever comes
  rest=$1 signs=$(hash "$lock$2:1" 128)$(hash "$lock$2:2" 128)
  while [ "$rest" ]; do
    printf %02x $((0x${rest%"${rest#??}"} ^ 0x${signs%"${signs#??}"}))
    rest=${rest#??} signs=${signs#??}
  done; }

# The way to the files is a line: the addresses of all places, a blank, and later others in their place.
# The last ones count. The line is cut into pieces of 128 signs, and a service never changes a piece.
# "pieces" has all of them, locked. n is a + for each piece before this one, in its name. All that stand
# before it are in its seal, so nobody can put the end of one line behind the beginning of another one.
# A comma before the addresses ("mark") says that this was done with Tor, so our page asks for it next time.
locked() { # puts the places $1 behind what stands in "pieces"
  [ "$tor" != yes ] || mark=,
  # the blank before it ends what a cut off line has left there
  line=" $mark$(printf %s "$1" | sed 's|https://||g; s/ /,/g') "
  while [ "$line" ]; do
    n=$(printf %s "$pieces" | tr -cd ' ' | tr ' ' +)
    text=$(printf %-128.128s "$line" | to_hex) end=$(seal "$text"); pieces="$pieces $(mix "$text" $end)$end"
    line=$(printf %s "$line" | cut -c129-)
  done; }
ask_link() { # sets "end", what the service $1 has under our name. When that is nothing it takes the
  # text $2 first. The folder in its address is a part of the name. So who runs one service does not
  # know our name at the other one and can't put a false text there before us.
  # Fails when the answer is neither empty nor as long as ours, then it is the page of somebody else
  ! bare && end=$(printf 'url = "%s"\ndata = "%s"\n' "$1" "$(hash "$name$n ${1#*//*/}" 28)$2" |
    curl -q -sS -f -m 15 --max-filesize 276 -K - 2> /dev/null) &&
    case ${#end} in 0 | 276) ;; *) false ;; esac; }
put_links() { # gives "pieces" to both services. A piece that is already there counts too
  missing=
  for l in $LINKS; do n=
    for text in $pieces; do
      [ -z "$n" ] || sleep 1 # a service takes one new name a second
      ask_link "$l" "$text" && [ "$end" = "$text" ] || { missing="$missing ${l#https://}"; break; }
      n=$n+
    done
  done; [ -z "$missing" ]; }
find_places() { # the places behind these words. 0 found, 1 nothing known, 2 no service answers
  pieces= mark= line= n= next= no_answer= answered= changed= end=1
  while [ "$end" ]; do # until no service has a next piece. One that was silent is not asked again
    for l in $LINKS; do
      case "$no_answer " in *" ${l#https://} "*) continue ;; esac
      ask_link "$l" && answered=1 || { no_answer="$no_answer ${l#https://}" end=; }
      [ "$end" ] || continue
      text=${end%????????????????????}; sealed=${end#"$text"}; text=$(mix "$text" $sealed)
      [ "$(seal "$text")" != "$sealed" ] || break
      changed=1 end=
    done
    [ -z "$end" ] || { pieces="$pieces $end" line=$line$(from_hex "$text") n=$n+; }
  done
  # the last word is this dot, or a piece whose rest is missing
  for p in $line.; do places=$next next=$p; done
  case $places in ,*) mark=, places=${places#,} ;; esac
  case $places in '' | *[!a-zA-Z0-9:@._~%/,-]*) places= ;;
    *) places=$(printf %s "https://$places" | sed 's|,| https://|g'); return ;; esac
  [ "$answered" ] && return 1 || return 2; }

typed_place() { # makes "address" from $1, that was pasted or typed. When it is none, "note" says why
  address=$(printf %s "$1" | tr -d ' \t\r\n"' | sed 's/^export//; s/^RESTIC_REPOSITORY=//')
  address=${address#rest:} address=${address%/}
  none='This is not the address. It begins with rest:https:// and has a password.'; note=$none
  case $address in
    '') note="No address came. ${beside:+Ctrl V does not work here. }Once more." ;;
    *[!A-Za-z0-9:/@._%~-]* | *..*) note='There is a wrong sign in it. Copy it again.' ;;
    https://?*:?*@?*.?*) note= ;;
    *@*) ;;
    https://?*.?*) # a cloud shows address, name and password one by one. It says 401 to the address alone
      use "$address"; reach; case $code in no* | 429) return 1 ;; 000)
        note='No answer from this address. Look at it and at the Wi-Fi.'; return 1 ;; esac
      note=$none; [ "$no_cloud" ] || note='This is a page for the browser. Your cloud has an address for WebDAV, see its settings.'
      [ "$code" = 401 ] || return
      note=$no_cloud; [ -z "$note" ] && login name && who=$signs && login password || return
      note= address=https://$who:$signs@${address#https://}/backup-$(hash "$name" 4).dav ;;
  esac; [ -z "$note" ]; }
login() { # asks for the name or the password there. As %xx, because an @ in it would end it too early
  top "Your $1 there" 'Many clouds want a password only for programs. You make it in their settings.'
  choose text "Your $1:" ':Go on' back:Back
  case $answer in =?*) signs=$(printf %s "${answer#=}" | to_hex | sed 's/../%&/g') ;;
    *) note='Then type the address once more.'; false ;; esac; }
