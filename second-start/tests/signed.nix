# In place of the makers: throwaway keys, the first file with them in it, and the program signed the
# way the README tells the makers to do it. "stranger" is somebody else's key.
{
  pkgs,
  files,
  line,
}:
pkgs.runCommandCC "second-start-signed" { nativeBuildInputs = [ pkgs.openssh ]; } ''
  mkdir $out && cd $out
  for k in key1 key2 key3 stranger; do ssh-keygen -q -t ed25519 -N "" -C "" -f $k; done
  cp ${files}/c ${files}/program .
  # the first file with these keys, and with an end that makes a number of its 20 signs
  awk '/ssh-ed25519 / {
      getline key < ("key" ++n ".pub"); sub(/ssh-ed25519 [^'"'"']*/, key)
    } !/^# [.]*[a-z2-7]*$/ {print}' ${files}/a > a
  $CC -O3 -pthread -o $TMPDIR/number ${../maker/number.c}
  $TMPDIR/number a 1 2 any | sed -n '1s/^[0-9]*  //p' >> a
  for k in key1 key2; do sh ${../maker/sign.sh} $k program > $TMPDIR/$k.sig; done
  cat $TMPDIR/key1.sig $TMPDIR/key2.sig program > b
  rm key?.numbers
  ${line}
''
