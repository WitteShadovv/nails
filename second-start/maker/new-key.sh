#!/bin/sh
# A tool of the maker, no part of the program. It makes a file in between: the first file once more,
# with other keys or other addresses in it. Two old keys sign it as the last b, and nobody needs new
# words. It looks for b2 beside b, and there only what was signed for "second-start-2" counts, so no
# older file does. From then on b stays as it is and every new version is b2. The next change makes
# b3 out of the last file in between, and so on.
#   DAY=2027-01-31 sh new-key.sh LAST VERSION [ADDRESS ...] [OLD.pub NEW.pub ...] > next
# LAST is the last file in between, with its signatures or without, and first.sh only when there is
# none yet. ADDRESS looks like https://new.example/b . Name all of them, the old ones are not asked any
# more then. Without one they stay. Each maker does this on a computer of their own with the same DAY.
# The same file has to come out, the long number at the end shows it.
set -eu
export LC_ALL=C
no() { printf 'NOT MADE. %s\n' "$*" >&2; exit 1; }
count() { grep -c . || :; }
keys() { grep -o "'ssh-[^']*'" | tr -d \'; }
key_of() { head -n 1 "$1" | cut -d ' ' -f 1,2; } # a second line would run as a command on every laptop
whole() { # and so would any other sign
  body=${1#ssh-mldsa44-ed25519 }
  case $body in *[!A-Za-z0-9+/]*) return 1 ;; esac
  [ "$body" != "$1" ] && [ ${#body} = 1828 ]; }

[ $# -ge 3 ] || no 'How to use it stands in its first lines.'
file=$1 version=$2 day=${DAY:-$(date -u +%F)} change=; shift 2
was=$(sed '/^-----BEGIN/,/^-----END/d' "$file") now=
was() { printf '%s\n' "$was"; }
now() { printf '%s\n' "$now"; } # not echo, that of Ubuntu changes what stands behind a backslash
case $version in '' | 0* | *[!0-9]* | ??????????*) no 'The version is a number of at most 9 digits.' ;; esac
case $day in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) no 'DAY looks like 2027-01-31.' ;; esac

# what has to stand in the file, else this tool and the file do not fit together any more
[ "$(was | grep -c '^for place in [^ ]* https:.*; do$')" = 1 ] ||
  no "In $file there is not one line \"for place in ... https:... ; do\"."
last=$(was | grep -o -- '-n second-start[-0-9]* ' | sort -u)
[ "$(echo "$last" | count)" = 1 ] || no "In $file there is not one purpose \"-n second-start\"."
last=${last#-n second-start} last=${last% } last=${last#-}
n=$((${last:-1} + 1))

places= line=
while case ${1-} in http*:*) ;; *) false ;; esac; do
  case $1 in *[!A-Za-z0-9:/._-]*) no "$1 has a wrong sign in it." ;; esac
  echo "$1" | grep -qxE 'https://[a-z0-9-]+(\.[a-z0-9-]+)+(/[A-Za-z0-9_-][A-Za-z0-9._-]*)*/b[0-9]*' ||
    no "$1 does not look like https://new.example/b , with small letters up to the / and b at its end."
  places="$places $1"; shift
done
[ $(($# % 2)) = 0 ] && [ "$places$*" ] ||
  no 'It needs a new address, or a new key behind each old one.'
places=${places:-$(was | sed -n 's/^for place in [^ ]* \(.*\); do$/\1/p')}
hosts=$(printf '%s\n' $places | cut -d / -f 3 | sort)
[ "$(echo "$hosts" | count)" -gt 1 ] && [ "$(echo "$hosts" | uniq -d)" = '' ] ||
  no 'It needs at least two addresses, each at another computer. One place alone could send an old program and nobody
would be told.'
for place in $places; do line="$line ${place%/*}/b$n"; done

pairs=$(($# / 2))
while [ $# -gt 1 ]; do
  old=$(key_of "$1") new=$(key_of "$2")
  whole "$new" || no "$2 is no whole key of the kind ssh-mldsa44-ed25519."
  was | keys | grep -qxF "$old" || no "The key in $1 is not in $file. Is that the last file in between?"
  change="$change; s|$old|$new|"; shift 2
done
now=$(was | sed "/^VERSION=/d; / # step\$/d; \$ { /^#/d; }$change
  s/ -n second-start[-0-9]* / -n second-start-$n /
  s|^for place in .*|for place in \${P:+\${P%/*}/b$n}$line; do|")
[ "$(now | keys | count)" = 3 ] && # and each pair brings one that was not there before
  [ "$({ was; now; } | keys | sort -u | count)" = $((3 + pairs)) ] ||
  no 'It needs three different keys, each in quotes of its own. One that stands there twice could sign alone.'

# The program behind it wants to know where the first file lay, and it can't see any more that a place
# held back a newer file in between. These two lines are not in first.sh, so they can change
step=$(cat << 'END'
export CAME="${CAME-$OLDPWD}"; n=0 same=0; for w in w*; do n=$((n + 1)); [ "$(sed '1,/^-----END/d' $w | sed '1,/^-----END/d' | sha256sum)" != "$(sha256sum < "$0")" ] || same=$((same + 1)); done # step
END
)
step="$step
[ \$same = \$n ] || echo \"  Only \$same of \$n places answered alike.\$([ \$same -gt 1 ] || echo ' Look at the date of the program below.')\" # step"
now=$(printf '%s\n' "VERSION=$version DATE=$day" "$step" "$now")
{
  echo "Version $version of $day. It goes up as b$last and is signed for second-start${last:+-$last}."
  echo "From then on every program goes up as b$n and is signed for second-start-$n. It is looked for at"
  printf '  %s\n' $line
  echo 'and has to be signed by two of these keys:'
  now | keys | while IFS= read -r key; do
    print=$(printf '%s\n' "$key" | ssh-keygen -lf -) || no 'ssh-keygen says that one of the keys is none.'
    was | keys | grep -qxF "$key" && echo "  as before  $print" || echo "  NEW        $print"
  done
  echo "sha256 $(now | sha256sum | cut -c 1-64)"
} >&2
now
