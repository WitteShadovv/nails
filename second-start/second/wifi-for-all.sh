#!/run/second/busybox sh
# started by the network program when a connection is up
. /run/second/common.sh
[ "${2#vpn-}" = up ] && [ "$(nmcli -g connection.permissions con show "$CONNECTION_UUID")" ] ||
  exit 0
nmcli con modify "$CONNECTION_UUID" connection.permissions ''
