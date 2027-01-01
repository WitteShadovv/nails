# The access point with its router and name service, around the laptop. "house.sh" takes the cable of the
# emulator and one of the two pretended Wi-Fi cards out of the laptop into a net of its own, and starts
# itself there. It asks the test every two seconds which Wi-Fi there is.
# shellcheck disable=SC2012 # these names are all plain
set -eu
if [ "${1:-}" != inside ]; then
  # when it failed before, both cards have to come back first, or the laptop gets the other one
  ip netns del house 2> /dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    for x in /sys/class/net/*; do
      case $(readlink "$x/device/driver") in */virtio_net) cable=${x##*/} ;; esac
    done
    card=$(ls /sys/class/ieee80211 | sort -V | tail -1)
    [ -n "${cable:-}" ] && [ "$(ls /sys/class/ieee80211 | wc -l)" = 2 ] && break
    sleep 1
  done
  # with this limit Linux leaves out its fast way of sending, which the pretended card has a fault in
  for x in /sys/class/ieee80211/*; do iw phy "${x##*/}" set frag 2346; done
  ip netns add house
  iw phy "$card" set netns name house
  ip link set "$cable" netns house
  exec ip netns exec house bash "$0" inside
fi
card=$(ls /sys/class/net | grep wlan)
cable=$(ls /sys/class/net | grep -vE 'wlan|^lo$|hwsim' | head -1)
ip link set lo up
ip link set "$cable" up
ip addr replace 10.0.2.15/24 dev "$cable"
ip addr flush dev "$card"
ip addr add 192.168.1.1/24 dev "$card"
for n in 2 3 4; do ip addr add "203.0.113.$n/32" dev lo; done # behind the router
# shellcheck source=/dev/null
[ -z "${VPN:-}" ] || . "$TUNNEL"
# shellcheck source=/dev/null
[ -z "${TORNET:-}" ] || . "$TORNET/house"
again() { while :; do "$@"; sleep 1; done; }
# .2 is the pretended internet with every name there is, .3 and .4 are the storage places. This file
# and the log of dnsmasq lie on the disks that are searched for our addresses. So only the second
# storage place has its whole name here
for n in 2 3 4; do
  again socat "TCP-LISTEN:443,bind=203.0.113.$n,fork,reuseaddr" \
    "TCP:10.0.2.2:443$n,connect-timeout=5" &
done
again dnsmasq -k -C /dev/null -u root --pid-file= --leasefile-ro --no-hosts --no-resolv \
  --interface="$card" ${VPN:+--interface=wgh} --bind-interfaces --dhcp-range=192.168.1.100,192.168.1.150,12h \
  --dhcp-option=option:router,192.168.1.1 '--address=/#/203.0.113.2' \
  --address=/repo.example/203.0.113.3 --address=/ef56gh78.repo.example/203.0.113.4 &
old=
while :; do
  new=$(curl -s -m 3 http://10.0.2.2:4431/ || true)
  if [ -n "$new" ] && [ "$new" != "$old" ]; then
    old=$new
    pkill hostapd || true
    sleep 1
    printf '%s\n' "$new" | sed "s/CARD/$card/" > /run/house.conf
    for x in pem users; do sed -n "s/^#$x //p" /run/house.conf > /run/house.$x; done # for a Wi-Fi that wants a name
    hostapd /run/house.conf &
    case $new in *'no tor'*) for n in 1 2 3 4; do # this house blocks it, without an answer
      ip addr del "203.0.113.1$n/32" dev lo; ip route add blackhole "203.0.113.1$n"; done ;; esac
  fi
  sleep 2
done
