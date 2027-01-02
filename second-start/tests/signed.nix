# In place of the makers: throwaway keys, the first file with them in it, and the program signed the
# way the README tells the makers to do it. "stranger" is somebody else's key.
{
  pkgs,
  files,
  line,
}:
pkgs.runCommandCC "second-start-signed" { nativeBuildInputs = [ pkgs.openssh ]; } ''
  mkdir $out && cd $out
  for k in key1 key2 key3 day1 day2 day3 stranger; do ssh-keygen -q -t mldsa44-ed25519 -N "" -C "" -f $k; done
  cp ${files}/c ${files}/t ${files}/program .
  # the first file with these keys, and with an end that makes a word of its first eight letters. The
  # other sixteen are odd ones, all 24 are checked like in the real one
  awk '/ssh-mldsa44-ed25519 AAAA/ {
      getline key < ("key" ++n ".pub"); sub(/ $/, "", key); sub(/ssh-mldsa44-ed25519 [^'"'"']*/, key)
    } !/^# [.]*[a-z2-7]*$/ {print}' ${files}/a > a
  $CC -O3 -pthread -o $TMPDIR/words ${../maker/words.c}
  $TMPDIR/words a ${../second/words.txt} 1 5 4 8 | sed -n '1s/^[a-u]*  \(# [^ ]*\).*/\1/p' >> a
  # the program knows the name of the first file, to find one that a slip left on the disk
  sed -i "s/^NAME=[a-u]*/NAME=$(b2sum -l96 < a | head -c24 | tr 0-9 l-u)/" program
  # b is a file in between from the first day on, and the program is b2, see maker/CEREMONY.md
  DAY=2026-12-28 sh ${../maker/new-key.sh} a 1 key1.pub day1.pub key2.pub day2.pub key3.pub day3.pub > step
  seal() { for k in $1 $2; do echo yes | sh ${../maker/sign.sh} $k $3 $4; done; cat $3; }
  seal key1 key2 step second-start > b
  seal day1 day2 program second-start-2 > b2
  rm step *.numbers
  ${line}
''
