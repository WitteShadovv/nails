#!/bin/sh
# A tool of the makers, no part of the program. Does every public place still give out the right files?
# It asks like a laptop does, changes nothing and knows no secret. It ends with 0 when all is right.
# Whoever holds a place can give this one the right files and a laptop false ones. So it finds
# accidents and clumsy thieves, and not everybody who is after one person.
set -u
here=$(dirname "$(realpath "$0")") bad=0
first=$here/../first.sh
. "$here/../addresses.sh"
FILES='b b2' LEAST=9 # what lies there, the last one is the program, and its version. See CEREMONY.md
ONLY_FIRST=https://nails.run # this place gives out nothing but the first file
DAYS=7 # so long every certificate has to last

wrong() { echo "WRONG  $*"; bad=1; }
get() { curl -qsSfm 120 "$@"; }
command -v openssl > /dev/null || { echo 'openssl is missing, "nix develop" has it'; exit 1; }
d=$(mktemp -d) && cd "$d" || exit
trap 'rm -rf "$d"' EXIT
name=$(b2sum -l96 < "$first" | head -c24 | tr 0-9 l-u)
places=$(printf '%s\n' $TOOLS | sed 's|/c$|/b|') # on day one they are those of first.sh

for place in $places $ONLY_FIRST/b; do
  place=${place%/b} files="$name $FILES c t"
  [ "$place" != $ONLY_FIRST ] || files=$name
  for file in $files; do # curl follows nobody to another address, that answer is a 30x
    code=$(get -o now -w '%{http_code}' -- "$place/$file") && [ "$code" = 200 ] ||
      { wrong "$place/$file does not come, the answer is ${code:-nothing}"; continue; }
    [ -e "$file" ] || cp now "$file"
    cmp -s now "$file" || wrong "$place/$file is another file than at the place before"
  done
done
for service in $LINKS; do # the question for the zeros, see README.md
  [ "$(get -d "$(printf %028d 0)" -- "$service")" = "$(printf %0276d 0)" ] ||
    wrong "$service does not give the zeros"
done
for host in $(printf '%s\n' $places $ONLY_FIRST/ $LINKS | cut -d/ -f3 | sort -u); do
  openssl s_client -connect "$host:443" -servername "$host" < /dev/null 2> /dev/null |
    openssl x509 -noout -checkend $((DAYS * 86400)) > /dev/null 2>&1 ||
    wrong "the certificate of $host can not be read or ends within $DAYS days"
done

for file in $name $FILES c t; do [ -e "$file" ] || exit 1; done # nothing more to look at
[ "$(b2sum -l96 < "$name" | head -c24 | tr 0-9 l-u)" = "$name" ] || wrong 'the first file is another one'
before=$first
for file in $FILES; do
  python3 -I "$here/check-b.py" "$before" "$file" > said || { cat said; wrong "$file"; }
  before=$file
done
version=$(sed -n 's/^VERSION=\([0-9]*\) .*/\1/p' "$file")
[ "${version:-0}" -ge $LEAST ] || wrong "$file is version $version, older than $LEAST"
grep -q "^NAME=$name " "$file" || wrong "$file was built with another first file"
grep -q "^FINGERPRINT=$(sha256sum < c | cut -c 1-64) " "$file" || wrong "c does not belong to $file"
[ "$(tar -xzOf c run/second/t.sum)" = "$(sha256sum < t)" ] || wrong 't does not belong to c'
[ $bad = 0 ] && echo "All right. Version $version at all places."
