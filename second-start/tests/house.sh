# The access point with its router and name service. Runs inside the net of the "house".
# It asks the test every two seconds which Wi-Fi there is.
set -u
card=$(ls /sys/class/net | grep wlan)
cable=$(ls /sys/class/net | grep -vE 'wlan|^lo$|hwsim' | head -1)
ip link set lo up
ip link set "$cable" up
ip addr replace 10.0.2.15/24 dev "$cable"
ip addr flush dev "$card"
for n in 1 2 3 4; do ip addr add "192.168.1.$n/24" dev "$card"; done
again() { while :; do "$@"; sleep 1; done; }
# .2 is the pretended internet with every name there is, .3 and .4 are the storage places. This file
# and the log of dnsmasq lie on the disks that are searched for our addresses. So only the second
# storage place has its whole name here
for n in 2 3 4; do
  again socat "TCP-LISTEN:443,bind=192.168.1.$n,fork,reuseaddr" \
    "TCP:10.0.2.2:443$n,connect-timeout=5" &
done
again dnsmasq -k -C /dev/null -u root --pid-file= --leasefile-ro --no-hosts --no-resolv \
  --interface="$card" --bind-interfaces --dhcp-range=192.168.1.100,192.168.1.150,12h \
  --dhcp-option=option:router,192.168.1.1 '--address=/#/192.168.1.2' \
  --address=/repo.example/192.168.1.3 --address=/ef56gh78.repo.example/192.168.1.4 &
old=
while :; do
  new=$(curl -s -m 3 http://10.0.2.2:4431/ || true)
  if [ -n "$new" ] && [ "$new" != "$old" ]; then
    old=$new
    pkill hostapd || true
    sleep 1
    printf '%s\n' "$new" | sed "s/CARD/$card/" > /run/house.conf
    hostapd /run/house.conf &
  fi
  sleep 2
done
