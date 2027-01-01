# Wi-Fi on our own screen, after the click and before the login. A net that the laptop may join by
# itself needs nothing. A password that only the desktop keeps is typed once. All else is a list.

# A stranger chooses the name of a net. So nothing in it may be an order for our screen, also not
# U+0080 to U+009F, and we never begin a line with it, see harmless in common.sh
# gsm is a SIM card in the laptop, bt the internet of a phone over Bluetooth
net_state() { nmcli -t -f TYPE,STATE,CONNECTION dev | grep -E '^(wifi|ethernet|gsm|bt):' | harmless; }
joined() { net_state | grep -q ':connected'; }
internet() { for l in $LINKS $TOOLS; do curl -q -sI -m 8 -o /dev/null "$l" && return; done; return 1; }

look_around() { # every net once, as SECURITY:NAME, the strongest first
  nmcli -e no -t -f SECURITY,SSID dev wifi list --rescan ${1:-no} | harmless |
    awk '{name = substr($0, index($0, ":") + 1)} name != "" && !had[name]++' | head -8 > $ours/nets
}
saved_for() { # what this laptop knows about the net $1
  for id in $(nmcli -t -f UUID,TYPE con show | sed -n 's/:802-11-wireless$//p'); do
    [ "$(nmcli -e no -g 802-11-wireless.ssid con show "$id")" != "$1" ] || echo "$id"
  done; }
only_desktop() { # its password is kept by the desktop, and that is not open yet
  for id in $(saved_for "$1"); do nmcli -t con show "$id"; done |
    grep -qE '^connection.permissions:.|^802-1.*(key|psk|password)-flags:[1-9]'; }
one_joins_by_itself() {
  while IFS= read -r net; do
    [ -z "$(saved_for "${net#*:}")" ] || only_desktop "${net#*:}" || return 0
  done < $ours/nets; return 1; }

pick_net() { # sets "net"
  look_around yes; late=none; one_joins_by_itself; known=$?
  # it may be joining at this moment, so it looks again by itself
  [ "$tried_net" ] || [ $known != 0 ] || joined || late=n10
  if [ "$note" ]; then set -- 'That Wi-Fi did not work' "$note"
  elif [ $known = 0 ]; then set -- 'Choose your Wi-Fi' 'A cable works too.'
  else set -- 'Choose your Wi-Fi' 'None of the Wi-Fi here lets this laptop in by itself. A cable works too.'; fi
  # on a slow laptop Linux finds the card late
  [ -s $ours/nets ] || { late=n10; set -- 'No Wi-Fi here' 'This laptop sees no Wi-Fi yet. A cable works too.' ''; }
  top "$@" 'A Wi-Fi that opens a web page first works only when you were online in it before. A phone works too.'
  note=; set --; while IFS= read -r net; do set -- "$@" "$(($# + 1)):${net#*:}"; done < $ours/nets
  choose_or_off $late 'Type the number. Enter looks again:' "$@" ':Look again' '.off:Switch off'
  case $answer in [1-8]) net=$(sed -n "${answer}p" $ours/nets) ;; esac; [ "$net" ]; }
# only in memory, the disk keeps what it knows
forget() { for id in $(saved_for "$ssid"); do nmcli con delete "$id" > /dev/null; done; }
pick() { # one try to join. "again" is set when only the password was wrong
  [ "$(nmcli radio wifi)" = enabled ] || nmcli radio wifi on
  [ "$again" ] || pick_net || return 1
  answer= ssid=${net#*:} id=$(saved_for "${net#*:}" | head -1)
  # what the laptop knows is tried once. When that fails the password is asked
  [ -z "$id" ] || [ "$ssid" = "$tried_net" ] || only_desktop "$ssid" || { tried_net=$ssid
    top 'One moment' "Joining \"$ssid\"."; note="\"$ssid\" does not answer."
    nmcli -w 45 con up "$id" > /dev/null 2>&1; return; }
  case $net in
    *802.1X*) note='Only the desktop can join a Wi-Fi that wants a name.'; return 1 ;;
    :*) ;; # an open net
    *) [ "$again" ] || ! only_desktop "$ssid" ||
        again='Only your desktop knows this password. It is not open yet, so type it here once.'
      while
        top 'Wi-Fi password' "For \"$ssid\". It is forgotten when you switch off." "${again:+>> $again}"
        choose_or_off text "Password of \"$ssid\":" ':Join' 'list:Another Wi-Fi' \
          ${other_keys:+"$other_keys"} '.off:Switch off'
        [ "$answer" = keyboard ]
      do keyboard; done
      case $answer in list | =) again= note= tried_net=; return 1 ;; esac ;;
  esac
  top 'One moment' "Joining \"$ssid\"."; again= note="\"$ssid\" does not answer."; forget
  error=$(nmcli -w 45 dev wifi connect "$ssid" ${answer:+password "${answer#=}"} 2>&1) && return
  forget; case $error in
    *ecret* | *assword* | *802-11-wireless-security*) again='That password is not right.' ;;
    *'No network'*) note="\"$ssid\" is not there any more." ;;
    *'not be found'*) # so says a net of the newer kind (WPA3) when the password is wrong
      [ -z "$answer" ] || again='It does not let us in. Is the password right?' ;;
  esac; return 1; }

wifi() { # ends when there is a net. $1 is set when the person wants another one. When that one does not
  # come and the old one is still there, "note" says why
  tor_up= note= again= tried_net= quiet=0 i=0
  if [ "$1" ]; then pick && note= && return
  else # as long as the laptop itself still tries. When nothing here is known, only four looks
    top 'One moment' 'Looking for the internet.'
    # the password that the desktop gave before the click, see start.sh. With it the laptop joins by itself
    IFS= read -r known < $ours/wifi && [ "$known" ] && id=${known%% *} known=${known#* } && nmcli con modify "$id" \
      connection.permissions '' "${known%% *}-flags" 0 "${known%% *}" "${known#* }"; : > $ours/wifi
    while ! joined && [ $quiet -lt 30 ] && [ $i -lt 60 ]; do
      if net_state | grep -q ':connecting'; then quiet=0; else quiet=$((quiet + 1)); fi
      [ $quiet -lt 4 ] || { look_around; [ ! -s $ours/nets ] || one_joins_by_itself || break; }
      printf .; sleep 1; i=$((i + 1)); done
  fi
  while ! joined; do pick && note= && break; done; }

vpn() { # when the normal system had one, nobody is asked before it is there again
  while bare; do
    top 'One moment' 'Your VPN is not there yet.'
    # what found no net before. One by one, else systemctl starts none when a single one refuses it
    for u in $(systemctl list-units --plain --no-legend --state=failed '*.service' | cut -d ' ' -f 1); do
      systemctl --no-block restart $u 2> /dev/null; done
    sed 1d $my/vpn | while read -r id; do # one of a person comes only when that person is there
      nmcli con modify "$id" connection.permissions '' && nmcli -w 20 con up "$id"; done > /dev/null 2>&1
    i=0; while bare && [ $i -lt 20 ]; do sleep 1; i=$((i + 1)); done; bare || return 0
    top 'Your VPN is not there' "It was on when you typed the lines. Without it this Wi-Fi sees the name of \
your storage company, and that company sees where you are."
    choose_or_off none 'Enter looks again:' ':Look again' 'without:Go on without it' \
      '.wifi:Another Wi-Fi' '.off:Switch off'
    case $answer in wifi) wifi other ;; without) rm $my/vpn ;; esac
  done; }
