# A small Tor network of its own for the stories "tor" and "vpn", four relays with keys that everybody can read. What
# it makes in $out: a folder for each relay, "client", the lines that lead our Tor there, and "house", a
# part of house.sh. Every relay can be the first or the last on a way, and a last one asks the pretended
# internet.
# shellcheck disable=SC2154 # nix sets it
mkdir -p "$out" && cd "$out" || exit
: > none
for n in 1 2 3 4; do
  mkdir -p r$n/keys
  a=203.0.113.1$n
  cat > r$n/torrc << END
DataDirectory /run/tornet/r$n
Nickname r$n
Address $a
SocksPort 0
ORPort $a:9001
ExitRelay 1
ExitPolicy accept *:*
ServerDNSResolvConfFile /run/tornet/names
ServerDNSDetectHijacking 0
AssumeReachable 1
ContactInfo none
END
  [ $n != 4 ] || continue
  # these three also say who is in the network, once every ten seconds
  (cd r$n/keys && echo x | tor-gencert --create-identity-key -m 12 -a $a:7000 --passphrase-fd 0)
  one=$(tor --quiet --list-fingerprint -f none --DataDirectory "$out/r$n" --Address $a --ORPort 9001 \
    --ContactInfo none --DirAuthority "x 127.0.0.1:1 $(printf %040d 0)" | sed 's/^[^ ]* //; s/ //g')
  echo "DirAuthority r$n orport=9001 no-v2 v3ident=$(
    awk '/^fingerprint / {print $2}' r$n/keys/authority_certificate) $a:7000 $one" >> client
  cat >> r$n/torrc << END
DirPort $a:7000
AuthoritativeDirectory 1
V3AuthoritativeDirectory 1
TestingV3AuthInitialVotingInterval 10
TestingV3AuthInitialVoteDelay 4
TestingV3AuthInitialDistDelay 4
V3AuthVotingInterval 20
V3AuthVoteDelay 4
V3AuthDistDelay 4
TestingDirAuthVoteExit *
TestingDirAuthVoteGuard *
END
done
echo TestingTorNetwork 1 >> client
for n in 1 2 3 4; do cat client >> r$n/torrc; done
rm -f r?/lock
cat > house << 'END'
for n in 11 12 13 14; do ip addr add "203.0.113.$n/32" dev lo; done
rm -rf /run/tornet; cp -r "$TORNET" /run/tornet; chmod -R u+w,go-rwx /run/tornet
echo nameserver 192.168.1.1 > /run/tornet/names
for n in 1 2 3 4; do while :; do tor --quiet -f /run/tornet/r$n/torrc; sleep 1; done & done
# The meter: every packet of the laptop that does not go to Tor comes on the serial console, with BESIDE
# before it, but no mere "it arrived". On all cards, because the one of the house goes off and on with
# each new Wi-Fi
tcpdump -l -nn -i any '(ip and src net 192.168.1.0/24 and not src host 192.168.1.1 or ip6 and not src host ::1)
  and not net 203.0.113.8/29 and not udp port 67 and not (icmp6 and ip6[40] >= 130)
  and not (tcp and tcp[13] = 16)' 2> /dev/null |
  while read -r l; do echo "BESIDE $l" > /dev/ttyS0; done &
END
