#!/run/second/busybox sh
# started by the network program when a connection is up
. /run/second/common.sh
[ "${2#vpn-}" != up ] || [ -z "$(nmcli -g connection.permissions con show "$CONNECTION_UUID")" ] ||
  nmcli con modify "$CONNECTION_UUID" connection.permissions ''
