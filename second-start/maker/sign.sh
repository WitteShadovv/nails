#!/bin/sh
# A tool of the maker, no part of the program. Signs one version with one of the three keys.
#   sh sign.sh KEY PROGRAM > KEY.sig
# What was signed once is good for ever, so never sign a trial with a real key. Each number is signed
# once, the numbers stand beside the key in KEY.numbers. Two people who hold a key each do this on
# their own computers, after a build of their own.
set -eu
key=$1 program=$2
no() { echo "NOT SIGNED. $*" >&2; exit 1; }
number=$(sed -n 's/^VERSION=\([0-9][0-9]*\) DATE=[0-9-]*$/\1/p' "$program")
[ "$number" ] || no "There is no version number in $program."
last=$(tail -n 1 "$key.numbers" 2> /dev/null || echo 0)
[ "$number" -gt "$last" ] ||
  no "This key has signed version $last already, so $number is used. Count up version.sh and build again."
seal=$(ssh-keygen -q -Y sign -f "$key" -n second-start < "$program")
echo "$number" >> "$key.numbers"
echo "$seal"
echo "Signed version $number, $(b2sum -l80 < "$program" | head -c 20). The other one has to see the same." >&2
