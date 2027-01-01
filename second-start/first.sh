# The first file of the second start. The words in the public lines are made from it, so not one
# letter in it may ever change. It asks all three places at once and starts the newest program that
# two of these three keys have signed. After  export P=ADDRESS  it asks that address too. Only this
# one kind of signature counts, it is made to hold against quantum computers too. A Linux that can't
# check it starts nothing.
{ rm -f "$0"; set +Cefu; export LC_ALL=C; d=$(mktemp -d /run/y.XXXXXX) && cd ${d:?} || exit # each run alone
# not rm -r, because a later program could have mounted a disk in here
trap 'trap "" INT HUP TERM QUIT; { rm -f *; rmdir $d; } 2> /dev/null; exit' EXIT INT HUP TERM QUIT
echo '  Looking for the program, for up to 20 seconds ...'
n=0 newest=0
printf '%s %s\n' a 'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAoOxMbvI0bMUW1Acon3KHOKOES0Y56gYmwyIdSoWQML9oMpMvTKIf7xV7PcWnNnbxMMbR/AUP+uHSMgHRz7+LC+tKce+U//lny0vO6X3amnmYKy2t1NFBn1OGw6JiWfU0dZRkSJFrIAEXTJeVrJ/3PkZRRN3iLR26opbhqsnxIf0gs+rrwZWB+HcjcPsF97hQSuepAk+CBvPAfhBZFk1nlphkOncvaEo0oFtMVIAxUGa+MnrpaV1G0QqV1Ff9CbgN3FVdUIpDmi0I/HuOzW3quy5WIV+QAd4B25cjclFJBghcjkbj1/HCK6ABzbVjhfOuohTNAlg53t+vyQDSfF+xlwGmrsWd2n32VZJSAybm4jHjhAS20egGcI0EyBlp2XePcW7vT2tLoCD5lNIBDw5/v8kYOZcQJmdwx/jDX8pRQeFbGa6ZhkvT/NcVS1C97mGHh0PyXKAO52eD3VQfWrSPpgGSYqlk0OBqdPGxBUHNAemjXGaqHktZx41hbXhcfntubRlLe/le9mqWiBHDLLHFlG7UIZbn2zQlCoZAmdVAjeVTaZZyoc5sTQ0u3HaxScDfFTKKOcqNomRE//d0taKIw7TgQQZHePPzdmgICnx0UZv1za0/398jwRYXkuNxz5DIHKb+IZPPJi9QbBqzk5sWgJhDK53IThZA6htEoU3lqo64CTC96WXu6EPFTtP+Cpgpw8Zr7OAiP6KTGqHfg4lKkzoRMhpGCh9O4eZhi4FRCVHSrxaIPQ1df8HUUgyVoPqyuhkfj3MrAGeMT84RSWhQ3nYPmP2Y2e7dXrbtZZJvBsLAaak/ot2dRj3+jYlGLPYy6ZLGo7VM3FX4x/MPt+zPpDX7P9CW1EGmE04fbV6pr0nZKlK6uNxVcbsTyL9CF2mloQlBnil/h4T4JQaitZSuKHPbZATvitFR3aC2rS0mNZNSs6ZBbA0sKJidyXdi1MrWwXHnr0T+L3wGiaSWFavupATu+HnuMfXlCl3Bj8sU6+Kdj5KAnlp5dYrnPjMa3KCcX9jM9muoyBL7pNWMOdwSz06gF4Yg4QMVtm1qSj11sdjjzFZjxmX4llRzMbWfY+R9djZzcAVaBCri6Sv5yTcGj7vV3WHrdifaMGBGD/6zWzCkLu9ga7Vq91Jmh/TTI9v9gJN+X4qq0er4ZtIYMsWFR0JY09mLWZ8ZBQhWPmJk+NBy/lGpcaQWltBmVrfF2ZmN91Bee2zXDgiDFASEjZB3uKsie6FJR2eHtRCS2oC51P/alHRBWGqMhendcwxPw+/dUsk5Q9dn20I2zHNAtCJbUP9TqRv7xKi2sgUYzQxItlIs7BA5YjYch/rn9EdhQYc7n1tCUItpZzRENPdKeHHAIyPngQdzr7QWQLJgeEcVexFix2RhAJDB2R25Re3GmwXyeFFIIh5qkRdpafgSbfKOwpOTAY3YXsBcRG6vh4G2YPmHXHCE89zRY3mB4iLRq1KWjG3UxKRKYW34k36+xVTEgGoX40AbsCRljViCh/KPHJX6AXDCZ+zf7OEXHTYBX7aQ5Ig3Q48R4PBIh4DCGDspuZzZueY+2kPc1S1cSNSfvSqXkF4OSi9Vos+wEFJVj9Xz7uSxcnloS3Ih0DObdQsQqU1jm0ki0sF+J9dGgYPkaPff40qcG0aGE7qBbd7d9cqG0BR5NAm6k/j1IHKV/71RFAYU5ZobUgtgDKTT8W5oO0wMB8MlOQ+m6vd8j7pB7zr9I7AYguAz6wWFBRTN3C8qnXQXewO2aP2oGiHRNBfQ2aPSSlJAiYZcTwRiz0LY0a5W' \
  b 'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVASNghDnooF5dGQxJLv3CE9TekULU51XU05LstU51z167y/bcDr08TU1FdUvjzugVvrPAAlws+PTSOLfSBdMsc0AMeCiBO28UFSDL2YGbmgGJ/XhpF0+pf01gg/pdn/sFxWl/Tls/KMlZhecb6q66RqwYA/YSv2hacmn/ZrR9aFvk4u5y3i58jyEBdQmGFpLpsVF9nOEtfbrgnAtu+TWDLW0QMKA/5EMkZPDQdqO/Xk5E1EYorrIMX5kZrM3bkWPEpYspw20ElKIeNpHfvNvzJT4qt/ORUUa3eP4OG9bRL+HWnhTQ5j823aAHUxviwyGKjPS9pUDAsACx0uOdBo+WIlq0bS8/vW/G7O2gL4e5D57kxLehJJWlAR9jlxAJdAzVSbt/uEklVeXrOvURtCDbLzxwbhGblQmyJXdYmECC11OpX3dr8njT6Wi0fxzuNW1soOW9Oa6auwxxsrfjMva05VUsBTHh1CRTg6MS5Q4zedQ3tw1I40bd/o+8Ho+LU/Q5y7l059ssT9s8RtZ6qEhqc8XW6EjYxuIatrkB8+0NHr//4FABctllqAdHky1A7O8Ehx8x51atr5wQ3d6VZqZCTCJo8mSkKZhjAWX2RZY4UpS7AHTqqUbMeIadthGXdCZNidxHyDKllH8VfMZDuNMRy9QolcMlkkVMFGyhC61o5iHDSr4P8lfNUd8SyA6stPGhmWruzxa/q3CVM69FPVv7t/c3L9btIU/KlJwLfW2GfcfS/eRu4lquZq4zGYhTUcX6980cklC2UdYGsZC9sntepuf880SzmJoWDZJ2/WX24MBgFyYtr/P34MraIgrj3P/M1rz4yDT5zOM7X4tA3E1sIBLbowmhq6CnExPbJnLKw4BEloivBRG4F/PJe7RXf5ANVnzDMSf/mVxVtNGiAA2ywy7q3/Aw2i2C04gAfB0o0Rgb2C+6Qqt5872gl/2Ry2RT7zD8nLmFc/SuuKqV6Qa4GvS9fP8IbKDqzYxSGYeAgASs8KNsuJQrWXSUKPv/27Erm1Ly0zeT8V3i05nez03CcEUIbjUAMKghouVANve3npLtCMa2RAfCQ20sBvwaGpwhgve1F0nglRLvSuNFh7OxlqE+khf/puN5KcNcnkejX+3K08ATfTDc8kaf8VBGkDl7btYKHgoGli1P91icLyQO24odlcXLc2WD6gNXC5qgz27r4UUBxKgyLPXdbvY5x1g7Brf2DWQus0HWDbJIt99/zk9ISYC+JlHJtRS8T5sJDWhk4qGSEyhr9D2hZAfYVUKPefJkTnJoR+kgpr0rK2vYO71eeO6/BqCTvg4LgeNoaHCU3ros/fQ3IuTlTyT+uBiwlMfpEqtw8keXuEWURPnayzuBJBR/9bGpeVAIdSnM7xUCB2S0R9gynBR7G1VeJvCXYuTDD4KJru9X0DT14tiPnGOITi46PtTm/sN3+oPTqtKYDl2XzOMudTEWWJIo24rO0VqNqHOLwz/bWl2100pWl1h6l8Dh6+JZlZTtfRqqjGwG7SFIyFOOLh/EmJxqvzF6rgSDjtBUHzGud4c3QpMMxCn68v5d71UbxnCsLglYtxfQpcua1j9vorCbOD0IP/1feI4729Mtaj9ClRde3GqkOAfxGKorUIdBkwF03ijpVGwoce7o5xIKhkQTEnTzmixIUJOmV5ycFu5siIC1vJP45lfGhAS7040QrhHYGkn2fu/VIo18OVFT8vj5oHhnhujrecDJer1kpW0MhImW/HrUmTiH6xNwhkVo91PkjPgHI/5yOUN92ryZmjQfhZSwRrmII' \
  c 'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAEQZfXwyx8Fi7lRsy7pr1l7LR/yO8BMPDfRXDOzcAWXQRJJN4jwFj8ROaHFiGT6Fq8MEYHD9wmm0i2A/J94mTWxzQHeLYtwT1oZhqUuz0RfMa6pgwTyp8PuY91SGc3lYCGkzpfyFg2bVw3nF9WxxV6+FsKiEPXms0jE/ketqzllJ1dcbKp6a0cHAtG79Dzxq2ShQMI97sQeiGhwX2kZGcxt2YE4g7WVMq4wQyu5+XnWR1cqWFZLktPAD4UxfVr8rC9qK/tSM30V5vNDpS/XfMwq/gAwx2cDF9+gDmpjqpSIO+fs4MWp+HSEK1cUNCprmamsukcHiNVB5cc76CZ0y99cX45NKpN2UGNc8ki0AcUlAS5wro04p1YiTeGkmHwshDc+hEKl5Bjtw0ok16yL6mtePeQfgN/4x5hqlMSNHfcSFpachJsY3xAG+Y+Q08emPR0NO0+sFXPG9aJ+AAscvPECDtNTbJzOmKoeRfgxVsFnymgXZ9yfZ5Ldy76lbbyGLImzAFk1KHBk8WyLDAbnYnH+X+sDf+fE8sdak8H6fTvi/w9Bdi59H5J6gNoet4uqHfkHoZIxTjtIHxGsVEG9xnJp5Wxn7w1FXC3J5EzkWbbTYPWmZJRG/zQWeOviD6h+er05OoN2XEvZEojgKsLk6Hl953vv5D5NPHHkyqOp2YoDAkX2UuVmwzgcqX54Rl8W3Jvip6JIzaZ1f7uJ6LEhXHiZv0L5ZnC/B2IJ6Eb8KHZ+OZNC9nTxTVldRn6Pd+9khG7hy4S7w5Pqbkcmxem8BemxMVicCwN12/6PjQQObLNvbtW/bxgA08kF5QDS03Xa/Kc8CBSKlI8PXg0AZI4NqsterWApfU+jWdrtUYibgo/RsozzYdjPxSTf6+VE9yBJEnaqVuNAmCQAAxBicepTDEFxUhNgprpX4hTNh10B7eKfORHvlFUXT8oUHo9Us3UETjIguxMohgO+I+Bz1Uv5zFNJi4Ac6g+Mst6TXd2w4R5yQiV/5GtG7Enm/ax9nzKNF11uu8rRj4BHlxtjo1kuqfYEHfMzQ3VH+svEx4MrIwJe9Pu8hgOy8Gm1T/30NNWjpY1TNOyIkrvylx8gX0B5B7GgbqdORm8JTh9TqncPazWo1dbMCNhwQKs92odnqta8C30sohMsFuxq+Qx3Mq+uFLQrGMRV1/21Ss68+TxLWIUQ190dQoOWFc/g7phZtOXBblDjTYxofIXBMRL2flT/3oCqz/YeZfuv07n7sVb2RGRkVHsuHsqZzqTmQwa8S9tNg3n4ct//zYLqVT5dZZGiOCrk1xvtzCZI/OXwi9pkeO9gMkqRC8Dy+J//77MMS8V9KMTBDgE/eWM5rvafAAi/OZ/k6sS6FRmHy6iBaoVbBbdoVI5MAYnmrcGLEhHAG40l7l6+m0cLsxXGY8v3dRXPJaSvtuIONQh5XBE1dTz0ePI/kc1Bs8twif+ooFpCgfvyUBGphn878aSGUgeinqIz2wZpv6HQsPJA3C+RF6nOKrZn+DHdLwdC35aBTNlnfzIBVqX2KsdGPlhyjWIsvhoK0s+ukQvXx9cvdfrJIpUEvQGCV8Xxeq1ERsaw52txUtDDPITPWx9LNvkzfLpE3OkzzrmZj532uvtARFM7mwf1QS+7vlplBUc7paA0CSoDjZnH7XgfbqIJ8BW2xNYpYOU+z0dxTMTqDIOYTOkC1BhCizCL8AiuFDWp6xidd+vA/0QvfpQEY+TEU8Mvwos3gU6qouwMacjrnQdszea6zR3h6bZYE8+zGAeo3Ksr+1seeM3G7V' > k
for place in $P https://start.nails.run/b https://raw.githubusercontent.com/WitteShadovv/nails-start/main/b https://gitlab.com/WitteShadovv/nails-start/-/raw/main/b; do
  n=$((n + 1)); timeout -s KILL 20 curl -qsSfLm 19 --proto-redir =https -- "$place" 2> e$n |
    head -c 100000 > w$n &
done; wait
# An ssh-keygen before OpenSSH 10.6 does not know this kind, and only there openssl checks the same
# signature. So this way is closed on every newer Linux, also when the kind is taken out of it one day.
# A signature is two in one, ML-DSA-44 and Ed25519, and both have to be good for the text that RFC 10073
# and PROTOCOL.sshsig make of the program. It gets the words of ssh-keygen, and $8 is the purpose
halves() { kind=COMPSIG-MLDSA44-Ed25519-SHA512
  { printf "SSHSIG\0\0\0\\$(printf %o ${#8})$8\0\0\0\0\0\0\0\6sha512\0\0\0\100"; openssl sha512 -binary; } > h
  { printf "CompositeAlgorithmSignatures2025$kind\0"; openssl sha512 -binary h; } > m
  sed -n "s/^$maker .* //p" k | base64 -d | tail -c 1344 > p
  sed '/^-/d' $signed | base64 -d | tail -c 2484 > s
  # openssl wants these bytes in front of a key of each kind
  { printf '\60\202\5\62\60\13\6\11\140\206\110\1\145\3\4\3\21\3\202\5\41\0'; head -c 1312 p; } > p1
  { printf '\60\52\60\5\6\3\53\145\160\3\41\0'; tail -c 32 p; } > p2
  head -c 2420 s > s1; tail -c 64 s > s2; set -- openssl pkeyutl -verify -rawin -in m -pubin -keyform DER
  "$@" -inkey p1 -sigfile s1 -pkeyopt context-string:$kind && "$@" -inkey p2 -sigfile s2; }
case $(ssh -V 2>&1) in *OpenSSH_10.[0-5]p*) by=halves ;; *) by=ssh-keygen ;; esac # ld.so can say something before it
check() { $by -Y verify -f k -I $maker -n second-start -s $signed; }
for w in w*; do # two signatures and below them the program
  sed '/^-----END/q' $w > x; sed '1,/^-----END/d' $w > u
  sed '/^-----END/q' u > y; sed '1,/^-----END/d' u > v
  good=0
  for maker in a b c; do
    for signed in x y; do # it has to say no to another text, or it says yes to everything
      ! check < x && check < v && good=$((good + 1)) && break
    done > /dev/null 2>&1
  done
  [ $good -ge 2 ] || continue
  version=$(sed -n 's/^VERSION=\([0-9]*\) .*/\1/p' v | head -n 1)
  [ "${version:-0}" -gt $newest ] && newest=$version && mv v z
done
# not when the window was closed meanwhile, because not every sudo tells us that
[ $newest = 0 ] || { [ -t 1 ] && sh ./z; exit; }
# nothing starts from here on, this only looks for the right words. When something came: could this
# Linux check it at all?
! grep -q . w* || { [ $by = halves ] && openssl genpkey -algorithm ML-DSA-44 || ssh-keygen -lf k; } > x 2>&1 || {
  echo '  Nothing was started. This Linux is too old for it, or much too new, or lacks
  a program. It needs ssh-keygen of OpenSSH 10.6 or newer, or OpenSSH 10.0 and
  openssl 3.5, for signatures of the kind ssh-mldsa44-ed25519. It is not the
  internet. Only when it is too new, look for new lines to type and compare
  them with a second place.'
  exit; }
# only the numbers of curl, because its words can hold text of strangers
grep -aohm1 '^curl: ([0-9]*)' e*
echo '  Nothing was started, because no program with the right signatures came. This
  needs the internet, curl and the right time on the clock. Some Wi-Fis want a
  login in the browser first and some block this, so try another one too. Then
  type all public lines again. Only when it does not come for days, look for a
  new address and type  export P=ADDRESS  before the last line. Take only an
  address of letters, digits and  : / . - _  and look at the date of the
  program, a false address can bring an old one. Never type other lines than
  the ones on your paper before you have compared them with a second place.'
exit; } # the shell has read all of it before the first word runs
# gaaa43mnbcrt3yjq
