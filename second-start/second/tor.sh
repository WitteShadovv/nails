# Tor only when the person wants it, for one session. Nobody of the hidden side then asks anything before
# there is a way through it, see tor.nft. The normal system speaks like on every day.
ask_tor() { # sets "tor" to yes or no. Any other answer changes nothing. $1 is what has to be read first
  top Tor 'With Tor no Wi-Fi sees what you open, and no website sees where you are.' "${1:+>> $1}" \
    'The Wi-Fi still sees Tor and this program. Some countries forbid Tor.' \
    'All is slower. Calls and games do not work, and some websites refuse it.'
  choose_or_off none 'Enter takes Tor:' ':Use Tor' 'no:Without Tor' '.wifi:Another Wi-Fi' '.off:Switch off'
  case $answer in
    wifi) wifi other ;; '') tor=yes ;;
    no) tor=no tor_up=; systemctl stop second-start-tor; [ ! -x $ours/nft ] || $ours/nft destroy table inet second ;;
  esac; }
ready() { sed -n 's/.*Bootstrapped \([0-9]*\)%.*/\1/p' /run/second-tor.log | tail -1; } # in percent
through_tor() { # ends when there is a way, or when the person goes on without one
  # Linux itself has to say that the rules are there. "tor_up" alone never opens the way, another Wi-Fi empties it
  until [ "$tor" != yes ] || { [ "$tor_up" ] && $ours/nft list table inet second > /dev/null 2>&1; }; do
    # another Wi-Fi ends a VPN, and Tor would go on without it
    vpn; top 'One moment' 'The way through Tor is getting ready.'
    # few people take it, so it comes only now. It lies beside the tools
    [ -x $ours/nft ] || for t in $TOOLS; do
      timeout 600 curl -qfsS --connect-timeout 20 -y 20 -Y 1000 --max-filesize 9999999 "${t%c}t" 2> /dev/null > $ours/t
      [ "$(sha256sum < $ours/t)" != "$(cat $ours/t.sum)" ] || { $busybox tar xzf $ours/t -C $ours; break; }
    done
    i=0; [ -x $ours/nft ] && systemctl restart second-start-tor || i=40
    until now=$(ready); [ "$now" = 100 ] || [ $i = 40 ]; do # seconds without a step forward
      tick "$now" Tor; sleep 1; [ "$now" = "$(ready)" ] && i=$((i + 1)) || i=0; done
    [ $i != 40 ] && $ours/nft -f $ours/tor.nft && tor_up=1 || { ask_tor "Tor does not answer here. Some Wi-Fis \
block it. Another one often helps, or the internet of a phone. Without Tor your storage company sees where you are."
      continue; }
    # wg-quick drops what comes to the address of its VPN beside the VPN. That is meant for strangers in the Wi-Fi,
    # but the answers of our Tor come that way too, over "lo" from the laptop itself
    ! tunnel || $ours/nft list chains ip 2> /dev/null | awk '/^table/ {t = $3} /chain/ {c = $2}
      /prerouting priority raw/ {print "insert rule ip", t, c, "iifname lo accept"}' | $ours/nft -f - 2> /dev/null
    # Tor brings no signatures of names, and a Linux that wants them would find no name. This comes behind
    # the rules, because a connection to a name service that is open already would go on beside Tor
    printf '[Resolve]\nDNSSEC=no\n' | install -Dm 644 /dev/stdin /run/systemd/resolved.conf.d/zz-second-start.conf
    systemctl try-restart systemd-resolved
  done; }
