# What the parts of the second system share.
ours=/run/second # our programs, for everybody
my=$ours/my      # keys and notes, only for the person. In memory of its own, so never full
restic=$ours/restic busybox=$ours/busybox
PATH=$PATH:$ours/bin # ours come last, but nixos.sh needs them to find the others
. $ours/addresses.sh; . $ours/version.sh; . $ours/nixos.sh; PATH=$PROGRAMS:$PATH

say() { printf '  %s\n' "$@"; }
top() { printf '\033[2J\033[H\n'; say "$@" ''; } # an empty screen with this at its top
ask() { # what was typed before the question does not count, and keys pressed after it do not show
  stty -icanon min 0 time 0; cat > /dev/null; stty icanon echo
  printf '  %s ' "$1"
  until IFS= read -r answer; do sleep .2; done # Ctrl D is no answer
  stty -echo; }

# One storage place. restic and curl never get its login as words of a command, because everybody
# can read those.
use() { place=$1; export RESTIC_REPOSITORY="rest:$1" RESTIC_PASSWORD="$key"; }
web() { a=$1; shift; printf 'url = "%s"\n' "$a" | curl -sS -K - "$@" 2> /dev/null; }
name_of() { echo "$1" | sed 's|^https://||; s|.*@||'; }
reach() { # does this place let us in? If not, "note" says why
  code=$(web "$place/config" -I -m 15 -o /dev/null -w '%{http_code}')
  [ "$code" != 200 ] || return 0
  note="$(name_of "$place") says no ($code). Look at your account there."
  [ "$code" != 000 ] || note="$(name_of "$place") can't be reached."; return 1; }
attend() { # waits for the program "job" and runs $1 every second. Three silent looks end the job
  silent=0 i=0
  while kill -0 $job 2> /dev/null; do
    sleep .2; i=$((i + 1))
    [ $((i % 5)) != 0 ] || ${1:-:}
    [ $((i % 50)) = 0 ] || continue
    if reach; then silent=0; else silent=$((silent + 1)); fi
    [ $silent -lt 3 ] || kill $job
  done
  wait $job; }
