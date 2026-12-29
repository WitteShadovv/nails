# The first file of the second start. The words in the public lines are made from it, so not one
# letter in it may ever change. It asks both places at once and starts the newest program that two of
# these three keys have signed. After  export P=ADDRESS  it asks that address too. Only this one kind
# of signature counts, it is made to hold against quantum computers too. A Linux that does not know it
# starts nothing. A second way in for that Linux could never be taken out of this file again.
{ rm -f "$0"; set +Cefu; export LC_ALL=C; d=$(mktemp -d /run/y.XXXXXX) && cd ${d:?} || exit # each run alone
# not rm -r, because a later program could have mounted a disk in here
trap 'trap "" INT HUP TERM QUIT; { rm -f *; rmdir $d; } 2> /dev/null; exit' EXIT INT HUP TERM QUIT
echo '  Looking for the program, for up to 20 seconds ...'
n=0 newest=0
printf '%s %s\n' a 'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA4Nbj8mC5TewayS4Ph+Y/BxxRvU/rHyxHcd6ymdVPLaz5rUDdwNF9eIkuYROoSYhqy6UhmZ9sXF8ouj5/GfEJRhXuSWgsZlK7rzphP83CkvKRM+yRE2Nk75yfB/aZlMAL0jBaxjgdAqXGTMbaVxzwDcDaCf5ERvpBmAVmglvNl44DIyuqvaRAkuRMtCr/8Gj9E/g2M5i3AU2gaQM/zUJZvMGUo+XweZAl75rLfx35qnGrHGsWPoSUawL4XVeyKi42qfof1aaf94ZgjiFid5lYUBJ0tEe1QFqRCuzBefCVzNzsmYQ4Da3muVxiIZj9eFDN3tfDzSQJBEPWHiKXQhlJGm92hzQrfPMj6RPUEzVZRLZH28d8BFTzYe6uvl7SIE4LesrR25n35YSZScjARa1oNZsnhsaS7pgR3jyecI7bce+q0MqOAqgJeKfPRvoMH8T2N9hFW3CycTTtM8hH+E7Li0Jd+JCXejytSe9DqXp5BMUKfsC92D2ATqqXGLzAgimINqDWpgVcBEWVU4uu8pFyEzxCz/cx4mIskjALEdG7L5ZyzeWEF/UtGZtUXDzu7RvX0bHqDDuAkwVz+IFn7dI62l21RxBIR095oa4U+Lee1phJLuyA44PugAd2qtyydhlzhPvLXbjKprlWf3zeDJxZ08Pl9jHDCTSypIlQYEjrhQbSxUUWrLKS2uAmyJa+bd71PZRlBr1JLXdPhYOBjLZlLe0SYspSuruOrTSTle6tuwFxjyO5F2DHe5RY4LzaGpA58tGSZjkQc33izrDTTrN3Gc9cQ52Q2YX030woeGKGDr439rPWmbxkqBtFyARxrhtPRNPMRXe5YvxdqwfbBHRVDkdMl8VGt3fmB5uoFWvH0ZGz8v8Iqred8qNAkAuxmvWhS4CKnXDQoWYKvUTmduMN8fcBpPtpeJBJtrV2Ahy7iEVnR6H3SXwJCYXxqNbkK0KBHXBsQqcyQVB+YCW63K3M0paKC1rOPHA6B27JxK25kVkzMJXJNYIDTbR5Ly1znB0w5+KoSuf25srTUodN5kVCgPv2KcWgMDe0v395tRiajEVv8EZqy+N7vnggm9Pl0h0av1CbsmV7fA9IQHqhh9bpo67m0FfOGj9ve3joBKncViYHiOhqtMYIdzH4DV+zH0lwZMCXFgvcWbBOjrJ8tm4ienEGjGlQp0Uwu5LVwlLfczXp2DzNOKyqv0VVhdQJf8lUAlD7TgcINjyRHIyq4louGLWXoPJoMRPldD/7gNC0BABNxB1+ZjKfCuhm9BkWIjXtMA71S+qG4LA9Gwsuxp+qp1yjhwlsR6ZtzrDp8F5FQDJQf1g7g4FhQasOdpjhLEUTzWYTh9AXnXDSDQeowk6Ugw7XR5sCWlQblm7xABsDqYET19DKp0LbEGSmBspg7of2Sszr+6dSJyErLQ31Wt8Jk7I+0SWMEkljYJL9yWVDlMBWFwAFvXx3TbyMI3lidRZpmx0RJvKS1E4dV0d2IGQut2nXTD9bS4MtuX1RfBHj9c1nfcwGYt8rqFL5Q2XGE2AjAwdlLUKEzEQG0voUY5OQHIQtgn8ZluVzubv27SME/RC7ElFLbMxYjt6POEva04v9a2uQ6Jaw9aeEnJm97TGAnHnEBxznR+INOaYvjc/pv5iRL+KlxerOxyY1+FLpJVU/rLPuerY1MdAc0Mta/GPqMJBDWDDxIpxEKk7AkRmHD+mNRBiQgp2Cxoc9WBF+O2E0r0VMy0ZDlMLgaVrIK3XeEE4BBG/BEsT/fqJCrsEm525njsNgJe70BywlbawKBHrW' \
  b 'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVA7zy82xYZaHwFMK0rU412wmY+ZuzUBcqIzfWPaygF/FRdUgy4RSiFxfo3JMVpICWbKZO8c2ks3fNsfIDLaxBVPzs6nb9hEEW7oSLlgmili1M70T5EypNbmCfaVfIKJr5ILybwumI2/U7ZanCiJpJtXwTdrT02XBexLy05TarL3uwwn+5zaNPQsXNmG95VwXh9+URE/Va6y1f0dPSVr2W9F0ERyeZb47osLBQ72mX2N3JeQWaQuyojuoBf+B9lhbQAEf9m3nzEM+iFBzY8dmY0KVxUW/uAsw2zt7OwLnGXcp03bvmdsQ9pTeOfE/KLxGq6IwmUxwAAU+S7FM1koCYjDlnFv12PBGJLkCZG4ZhVBdA7dNvc/E0bvcOFyP21P9XsAbFRau29qPI128XIXqmx6LhaNR0HP1gA73ayKl2MVuqFOTQF/mfg14wEHgiOJZXoAmWIuWciQwHJKEdbTPha7rXBwnPA51yK+Xw53gLMWcwj+PqvNXpG6XyTm/n5mLsMcetr6Lv5FWkiuvBEtj7kUH7m0b+g4sUPGMDMGoZiu7OAi4d6WAeQpKSfUBSxUYIat2Sp20LUwTz63Qq974XM87wrhbLj8skhT/BUcrK6NuTqFrwipS4yHgdeorCFlAicRo8cPOTr43LYdVEchG3Tc8dbo8mY4MLyehH4hfEI/44NyJ6YS/hQn2/iAYHAvJYIt7DWsdwtP6DuGY7ly8vznKTUQeo5ij3OZ3GOTjqiJFjmJ9wtIWZNCzg6q3R8DEitTn3Ze85G3T2yO9r+V3VjL+WFC/qiGiN6u6GpDSXf7Lg6eDkjw90DGY7+b+Or9mzpVHHYxfB8D91IYZhh685eATxB+eRhQ9BTXVVB4yJjS0DAgh0HVXKxfbOdSUg2IQpvzPsLsq0LzuSCxGPaNRNV6rOFgoj171U/DdJo3yOWNeEVXzu8AoX/Gu+FWK0ck3ATPcsr+wa0FqiKisYig3Dis8F30cDrq93nwkERkTPqlwriWy4soO3BEiXoTiBbD5Ot+fs5gWxFlrWxwMIUobO4u/tVuzFM7VRKhUcr3jZYT6gcWz4zK7lSkD8dBRNnH91PyB9ZsMitRK17NQ/WDtnrY2vGTau12v1xR8d2MDtMwO3RZHWBJ53u0S1/eDEWc2Wf0TMN02ntABoWhiO0PXFZ9ko6F0KM69iVr4Og4evID5CTMaqaIgFoQaR5Z824AeM2gU+b8JgSGJ/mGUWyfFR+kYgaLkNZdoITo/MZh4RFexImyu8AW5vUW5jxG4D6EyNZKW1QojQbSmQ7Nh1xChDf89xzqdGix8K2Ro3hBxx/tov5tbHdgPR+3pNENiL01opCM8vdZFiGCkv9e6dKH79BzD2ufcTPBYF1q5O4BQHPumvBXXtbARtApbCqhyIBEB+GikCpKaJ8TXL0EDRGlLnru6v+GvdiAWAulNNjx6i45zD7ynqnCUPeHfK9FPHYWbTo41WmYE/gZR6lKmO5cvOr6AsY8u2Hyp8RrsR3xOsVALI9DcMmZDWvKxCi46ZzeBEseeSFgcYWZapNsTBjfYVuYOpr3vRCXsuA9NWe1jj8q8NKa805uHks6s767LbcHghRYcwDSlgYdllmAudWmU9rbmlaXwPZBBz5MHbMFMuzqHaSxKA9VDJulFhYdl4qEZSjQy4p6LzWtAhE6g+Ynmd+3i/rKaEcFWGrMShS2qZjudCspcUINuoaXzqHQtXsVCmqysJ3GzPgoAjdEdlDPMqkUsHeeMRKW5aD71Nq6QgmqPYF6xMec6Ke/w3CbN9IRVXG' \
  c 'ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAeMgpwuGwCpmKxVuJZz31Ay06Hvr96muTrI2TV7F5rqguq3Ag1GsfKMcoTrukzAm177bSvdzBugsvzbb/c5Kwy0Dpojt3TEk54oYXhMZUVpIP00dzXW2EM4rHFnJavPFLq88yuFcYLuizftSy6/MUmzZ6X0CnGklUsZsUUEkjhz6RhTQ2kt/AVm9Qttps835HYQ1NMQ9cvZq71vHh+oZF34RPxRJ8iamkOWZ78RyE3vHYs/1P+fHDWrn1dSvGl0vTzOHvDJb1T2BN3ESNMGP3HSl//vfpUlT6FNa7gc4IUDaL4BAKKUzCi6iBQzxqnRCE7mSqLFxcCfOBzYz59IeB15pgJlqNBlzUXylHNHvSyGXK/NmzNbt8VVzf7CC+mF5hTuETgeYRJtYpRpt6tNJtybgZ2/GLDyHL3Ed2bwcHsnW+dF1lQgRY71HvHSVhBqGb6w+dDxh9G32q83Heg2IrfggV+n0OEoMIrGgIifRrDpofzadKn0tjjsUmkElQ868/MeeOBX2M65ASElG91oJil1ExDa//R8TfKw986h9d9SEujdNnl2X0aJ53a7V7BlUq4rnZile2Du4oezYywnB5Lnl58olgUsB7MJCayvZ344B4r2DdJplxpFKoc4wyqTjhLjekIvmL5LYduvGw3i+uouqvxeB12JD3DINtwTQO75sNGpMT22I2DQ3mM7RYLWV0uoblMfST8mlICMuGHvhw4Vy67gs5GBa8WifFndqEVjRV5u5qCZWcjErwTfER+7UGYJAh7l0KdUmRjZoLZBl8jnS1r/5SPmHgI/NKKe6Me52qOrNzjvq3EUkqc78EQWrJtLs2IncHBnmMGy0oJKKI9ZLV2aOnLYIMsizE8Qp3YD5++q5flfkIUY6D8Wi8sEp2YfVX2ijRrXQuaWb5aNDzezkiTkup9eKOAtGG4TEbt1lO9qo6j7zvZyGrJC5s6TdUumy8xVgr5Rnc71j2qy8jcOTjQR/LfMSmpIaSkVeeTQyCYTUtfLyCO+UIF1PxGrNL1D5RQeJu1DMerW5sQBLM4/8Rq7GlIypEyFrLYvjmLC1fDa22uaeUpERkeDXadcsVluZ78xX8Wt9bwM+w/xPqm4bKWfHKuUX7YPMnZrVogP+sT6Rv1V4ENks0BFOdG13OD84Ofjt+ZjlCE8W4g0avC953S1ZlgD1GFHk4QFjRcCG4CbRrMA0KRW9Xl38cmiSPsk50z5C1ilyx02xPNqjpekb4NdL6FMCBR1+pYRW5Vp6r/Or1gKFAJUkicxJpH4XDrDyiCH15QsnlVEOdfotg7PZm3Oz7NYn0OL4LgS+8ir0AU5XPrgjFHyGCa7OJCIWmrqUe44D7GAMpcJTMTQcXpW9SPeHqhj1/AHA30gKcXKImqEVVEgeDSW8fXjsksgdlIrQVmcG8Xkidgtk5RT4QxLplNg7zEye9SLSS/hZ55PU18bw5ypsavIgYmkpbSH6jGY6XR0604AaqduPvZ3Y8bGzjfpHBMvF7Y6M1fOm1PK/Pq5hlXRhVA+mNwNSalIvdk1W5UxRpyW77Rd+xJ5lbVCH6WVfb36zwp4PNQoag0ZG7LC1Sa8RrwxAQVJKgbv8OshJnOdnGuIHM7J39zFVmZbLBBrYNK0ivPj3bnBz/8QLmqNFpv3swdqgQIze8WaZ76gyLKm7iqLo2Y1Rj0mD5waUMhoe1Kx0uTl1/c3qL3oMDK8tVENBxmQqtEpB/R59npiM77akfutwaXtiPsoB5ZIgMwA+kRna1zfy8KOjTuBgXSuKA6yokRVivd/Fp8RO6' > k
for place in $P https://start.nails.run/b https://raw.githubusercontent.com/ACCOUNT/REPOSITORY/BRANCH/b; do
  n=$((n + 1)); timeout -s KILL 20 curl -qsSfLm 19 --proto-redir =https -- "$place" 2> e$n |
    head -c 100000 > w$n &
done; wait
check() { ssh-keygen -Y verify -f k -I $maker -n second-start -s $signed; }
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
# nothing starts from here on, this only looks for the right words. When something came: does a key
# made here work?
! grep -q . w* || { ssh-keygen -qt mldsa44-ed25519 -N '' -f t; echo "maker $(cat t.pub)" > k
  ssh-keygen -Y sign -n a -f t < t.pub > s; ssh-keygen -Y verify -f k -I maker -n a -s s < t.pub; } > x 2>&1 || {
  echo '  Nothing was started. This Linux is too old for it, or much too new, or has
  no working ssh-keygen. It has to know the kind of signature with the name
  ssh-mldsa44-ed25519, which came with OpenSSH 10.6. It is not the internet.
  Only when it is too new, look for new lines to type and compare them with a
  second place.'
  exit; }
# only the numbers of curl, because its words can hold text of strangers
grep -aohm1 '^curl: ([0-9]*)' e*
echo '  Nothing was started, because no program with the right signatures came. This
  needs the internet, curl and the right time on the clock. Some Wi-Fis want a
  login in the browser first and some block this, so try another one too. Then
  type all four lines again. Only when it does not come for days, look for
  a new address and type  export P=ADDRESS  behind the first line. Take only
  an address of letters, digits and  : / . - _  and look at the date of the
  program, a false address can bring an old one. Never type other lines than
  the ones on your paper before you have compared them with a second place.'
exit; } # the shell has read all of it before the first word runs
# .......eaaac2mnkdqirp5h
