# The other end of the VPN in the story "vpn", as a part of house.sh, and a meter: every packet of the
# laptop that goes beside the VPN comes on the serial console with OPEN before it, names it asks for too
# shellcheck disable=SC2086 # two keys in one line
set -- $VPN
ip link add wgh type wireguard
echo "$1" | wg set wgh listen-port 51820 private-key /dev/stdin peer "$2" allowed-ips 10.66.0.2/32
ip addr add 10.66.0.1/24 dev wgh; ip link set wgh up
# on all devices, because the card goes off and on again with each new Wi-Fi
tcpdump -l -nn -i any 'ip and src net 192.168.1.0/24 and not src net 192.168.1.0/30 and
  not udp port 51820 and not udp port 67 and not dst net 224.0.0.0/3 and not dst host 192.168.1.255' 2>&1 |
  while read -r l; do echo "OPEN $l" > /dev/ttyS0; done &
