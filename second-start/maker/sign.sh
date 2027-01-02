#!/bin/sh
# A tool of the maker, no part of the program. Signs one version with one key.
#   sh sign.sh KEY PROGRAM PURPOSE > KEY.sig
# PURPOSE is second-start for b, second-start-2 for b2 and so on. What was signed once is good for
# ever, so never sign a trial with a real key. Each number is for one file only. They stand beside the
# key in KEY.numbers with their purpose and the hash of the file, keep that list as long as the key.
# The same file can be signed again, because "> KEY.sig" empties the signature when somebody types the
# line twice. Two people who hold a key each do this on their own computers, after a build of their own.
set -eu
no() { printf 'NOT SIGNED. %s\n' "$*" >&2; exit 1; }
[ $# = 3 ] || no 'It wants a key, a program and a purpose: second-start for b, second-start-2 for b2.'
key=$1 file=$2 purpose=$3
echo "$purpose" | grep -qxE 'second-start(-([2-9]|[1-9][0-9]+))?' || no "\"$purpose\" is no purpose."
step=${purpose#second-start} step=${step#-} step=${step:-1}
# another kind would count nowhere, and a quantum computer could sign with it
grep -q '^ssh-mldsa44-ed25519 ' "$key.pub" || no "$key.pub is missing or of an old kind."
[ -f "$file" ] || no "There is no file $file."
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
cat < "$file" > "$d/x" # from here on only this copy counts, nobody can change it while you read
sum=$(sha256sum < "$d/x" | cut -c 1-64)

! grep -q '^-----BEGIN SSH' "$d/x" || no "$file has signatures already. Take the file without them."
[ "$(grep -c '^VERSION=' "$d/x")" = 1 ] || no "$file needs one line with a version."
read -r number day << END
$(sed -n 's/^VERSION=\([1-9][0-9]\{0,8\}\) DATE=\([0-9]\{4\}-[0-9][0-9]-[0-9][0-9]\)$/\1 \2/p' "$d/x")
END
[ "$number" ] || no "The version in $file has to be a number of at most 9 digits with a date behind it."
[ "$(date -ud "$day" +%F 2> /dev/null)" = "$day" ] && [ "$(date -ud "$day" +%s)" -le $(($(date +%s) + 86400)) ] ||
  no "$day is no day, or it is still to come. This computer says that today is $(date -u +%F)."
sh -n "$d/x" || no "$file has a slip in its writing. Signed, it would stop everybody."
set -- $(tail -n 1 "$key.numbers" 2> /dev/null)
last=${1:-0} before=${2:-second-start} between=${3-}
between=${between#-} again=
[ "$number $purpose $sum" != "$last $before ${4-}" ] || again=1
[ "$again" ] || [ "$number" -gt "$last" ] ||
  no "This key has signed version $last already and $file is another file with number $number. Make it with a higher one."
was=${before#second-start} was=${was#-} was=${was:-1}
[ $step -ge $was ] || no "This key signs for $before already, so nothing for $purpose any more."
# a daily key typed for a first one, or the other way round. Its list would lock it for ever
[ $step != 1 ] || ! grep -qF "$(cut -d ' ' -f 2 "$key.pub")" "$d/x" ||
  no 'This key stands in the file itself, so it is a daily one. Take the first key.'
[ "$last" = 0 ] || [ $was -gt 1 ] || [ $step = 1 ] ||
  no "This key has signed for second-start, so it is a first key and signs nothing else. Take the daily one."
# a file in between starts nothing itself, it looks for a program with the next purpose
inner=$(sed -n 's/.* -Y verify .* -n \(second-start[-0-9]*\) .*/\1/p' "$d/x" | sort -u)
[ -z "$inner" ] || [ "$inner" = second-start-$((step + 1)) ] ||
  no "This file in between goes on with $inner, so $purpose is wrong or it was made from a wrong file."
[ $step != $was ] || [ -z "$between" ] || [ "$inner" ] ||
  no "This key has signed a file in between for $purpose. Programs are signed for $between now."

{
  echo "Version $number of $day for $purpose, with the key $key."
  [ -z "$again" ] || echo 'This key has signed the same file before. Once more does no harm.'
  ! ssh-keygen -y -P '' -f "$key" > /dev/null 2>&1 || echo "THE KEY HAS NO PASSWORD. Give it one: ssh-keygen -p -f $key"
  [ "$last" != 0 ] || echo 'This key has no list of numbers. If it has signed before, stop and look for that list.'
  if [ "$inner" ]; then
    echo "This is a file in between. Every program behind it needs $inner and lies at"
    printf '  %s\n' $(sed -n 's/^for place in [^ ]* \(.*\); do$/\1/p' "$d/x")
    [ $step != $was ] || [ -z "$between" ] || [ "$again" ] ||
      echo "It takes the place of version $last. Has it all keys and addresses that changed since then?"
  fi
  echo "sha256 $sum"
  echo 'The other maker has to see the same number. Look at all 64 signs, then type yes.'
} >&2
read -r answer || answer=
[ "$answer" = yes ] || no 'You did not type yes.'
# first.sh knows no other hash on a Linux where openssl checks
seal=$(ssh-keygen -q -Y sign -O hashalg=sha512 -f "$key" -n "$purpose" < "$d/x") ||
  no 'The line before says why. After a wrong password type it all again.'
[ "$again" ] || echo "$number $purpose ${inner:--} $sum" >> "$key.numbers"
echo "$seal"
echo "Signed version $number for $purpose." >&2
