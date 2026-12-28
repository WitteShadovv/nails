# The first file of the second start. The number in the public line is made from it, so not one
# letter in it may ever change. It fetches the newest program and starts it, but only when two of
# these three keys have signed it.
rm -f "$0"; cd /run || exit
trap 'rm -f a b k s t' EXIT; trap exit INT
echo '  Looking for the program ...'
for place in https://pub.example/b https://pub2.example/b; do
  curl -sfL -m 20 $place | head -c 100000 > a # two signatures and below them the program
  sed '/^-----END/q' a > s; sed '1,/^-----END/d' a > k
  sed '/^-----END/q' k > t; sed '1,/^-----END/d' k > b
  good=0
  for key in 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGauF9r1I0VGoczjGKEJmuPlnpCzNaII8/rym98rITXx' \
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDIANvXNd5ksRQQ/mLt8tiH/fbqGj13JmxMquI70r5bi' \
    'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEPv3NsRcuvUP0I5ExeVE6PrU4JZ66n1B2/AnJgbWA2K'; do
    echo "maker $key" > k
    for signed in s t; do
      ssh-keygen -Y verify -f k -I maker -n second-start -s $signed < b && good=$((good + 1)) && break
    done > /dev/null 2>&1
  done
  [ $good -lt 2 ] || { sh ./b; exit; }
done
echo '  Nothing was started, because no program with the right signatures came. This needs the'
echo '  internet and ssh-keygen. Try again later. Never take another number from a page before you'
echo '  have compared it with a second place.'
# .....bix3fzmnz2pc4baa
