# Every address the program uses. Only first.sh has three of its own, because it never changes.
# all other files in one, at three places: our own computer, GitHub and GitLab. The program checks it
TOOLS='https://start.nails.run/c https://raw.githubusercontent.com/WitteShadovv/nails-start/main/c
https://gitlab.com/WitteShadovv/nails-start/-/raw/main/c'
# two link services with links/index.php. Each knows the way to the files. For now one company holds both,
# later they are at two. The folders never have the same name, see ask_link in second/words.sh
LINKS='https://start.nails.run/links/ https://nailsrun.uber.space/links2/'

# Does this laptop go out through a VPN? Linux says it itself and nothing is sent. A card has a "device",
# a bridge or a bond has a card below it ("lower"). What has neither is a tunnel
tunnel() {
  out=$(ip route get 1.1.1.1 2> /dev/null | sed -n 's/.* dev \([^ ]*\) .*/\1/p')
  [ "$out" ] && [ -z "$(ls -d "/sys/class/net/$out/device" "/sys/class/net/$out"/lower_* 2> /dev/null)" ]; }
