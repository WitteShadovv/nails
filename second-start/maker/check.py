#!/usr/bin/env python3
"""A tool of the makers and of everybody who wants to check them, no part of the program.

  python3 check.py promise first.sh public-words.txt [HOURS [LETTERS [WORDS]]]
                       writes job.txt, to be published now. It names a public random number of
                       drand that nobody knows for HOURS (24) more. LETTERS is 24, 22 or 20, with
                       fewer it is a trial. WORDS (5) is how many words they may be at most
  python3 check.py random         once it is there, writes that number into job.txt
  python3 check.py check FILE     looks at one hit. Needs job.txt and the list of words beside it

It shares nothing with search.c and words.c, so a mistake in one of them shows here."""

import hashlib
import json
import math
import re
import sys
import time
import urllib.request
from collections import Counter
from functools import cache

# "quicknet" of drand. Both addresses give the same numbers, a new one every 3 seconds
CHAIN = (
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"  # pragma: allowlist secret
)
PLACES = [f"https://{h}/{CHAIN}/public/" for h in ("api.drand.sh", "drand.cloudflare.com")]
GENESIS, PERIOD = 1692803367, 3
SIGNS = str.maketrans("0123456789", "lmnopqrstu")


def date(number):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(GENESIS + (number - 1) * PERIOD))


def b2(data, size=32):
    return hashlib.blake2b(data, digest_size=size).hexdigest()


def read(name):
    with open(name, "rb") as f:
        return f.read()


def job():
    return dict(line.split() for line in read("job.txt").decode().splitlines() if line)


SIGNED = {}  # the signature of each number fetched, see random()


def fetch(number):
    "the random number of this round, the same from both places"
    seen = set()
    for place in PLACES:
        ask = urllib.request.Request(f"{place}{number}", headers={"User-Agent": "curl/8"})
        with urllib.request.urlopen(ask, timeout=30) as answer:
            got = json.load(answer)
        assert got["round"] == int(number), "another round came"
        assert hashlib.sha256(bytes.fromhex(got["signature"])).hexdigest() == got["randomness"]
        seen.add(got["randomness"])
        SIGNED[got["randomness"]] = got["signature"]
    assert len(seen) == 1, "the two places say different numbers"
    return seen.pop()


def promise(file, words, hours=24, letters=24, most=5):
    frozen = read(file)
    assert frozen.endswith(b"\n") and frozen.splitlines()[-1][:1] != b"#", (
        f"{file} has to be without the last line"
    )
    number = int((time.time() + float(hours) * 3600 - GENESIS) // PERIOD) + 1
    assert 8 <= int(letters) <= 24, "24 letters, 22 or 20, or fewer for a trial"
    signs = letters if int(letters) in (20, 22, 24) else 24
    lines = dict(file=file, frozen=b2(frozen), list=words, listed=b2(read(words)))
    lines |= dict(signs=signs, letters=letters, most=most, lanes=16, each=1)
    lines |= dict(bits=depth(average(usable(read(words)), int(letters), int(most))))
    # the rules for good words stand in this file, so it is promised too
    lines |= dict(chain=CHAIN, rules=b2(read(__file__)), round=number)
    text = "".join(f"{k} {v}\n" for k, v in lines.items())
    with open("job.txt", "x", newline="\n") as f:
        f.write(text)
    print(f"{text}\nThe random number comes at {date(number)}. Before that, publish job.txt,")
    print(f"{file}, {words} and this check.py where everybody sees the date.")
    print(f"b2sum -l256 job.txt: {b2(text.encode())}")


def random():
    j = job()
    assert "random" not in j, "job.txt has its random number already"
    wait = GENESIS + (int(j["round"]) - 1) * PERIOD - time.time()
    assert wait < 0, (
        f"The number comes at {date(int(j['round']))}, that is in {wait / 3600:.1f} hours."
    )
    value = fetch(j["round"])
    # The signature stays beside it. With the public key of the chain any BLS tool can show the
    # number years later, also when drand is gone. This file does not check it.
    with open("job.txt", "a", newline="\n") as f:
        f.write(f"random {value}\nsignature {SIGNED[value]}\n")
    print("random", value)


def readings(name, words, before=""):
    "every way to read the name as words, without a double letter where two words meet"
    if not name:
        return [[]]
    ways = []
    for n in range(4, len(name) + 1):
        if name[:n] in words and name[0] != before:
            ways += [[name[:n], *rest] for rest in readings(name[n:], words, name[n - 1])]
    return ways


def usable(listed):
    "the words of the list that are long enough and have only the letters a fingerprint can have"
    words = set(listed.decode().split())
    return {w for w in words if len(w) > 3 and set(w) <= set("abcdeflmnopqrstu")}


def depth(tries):
    """A lane ends at 2^this, about the tries of one hit. A longer one would hold many hits, and whoever
    searches could hide the first ones and choose, or look for a second file with one of these names"""
    return round(math.log2(tries))


def average(words, letters, most):
    "how many tries one hit needs"
    kinds = Counter((len(w), w[0], w[-1]) for w in words)

    @cache
    def ends(n, k, z):  # texts of n letters and k words that end with z
        return sum(
            many
            * (1 if k == 1 else sum(ends(n - m, k - 1, y) for y in "abcdeflmnopqrstu" if y != a))
            for (m, a, last), many in kinds.items()
            if last == z and (m == n if k == 1 else m < n)
        )

    return 16**letters / sum(
        ends(letters, k, z) for k in range(1, most + 1) for z in "abcdeflmnopqrstu"
    )


def check(file):
    j, whole = job(), read(file)
    signs, letters, lanes, most, bits = (
        int(j[k]) for k in ("signs", "letters", "lanes", "most", "bits")
    )
    failed = 0

    def say(good, text):
        nonlocal failed
        failed += not good
        print("  right  " if good else "  WRONG  ", text)

    cut = whole[:-1].rfind(b"\n") + 1
    line = re.fullmatch(
        rb"# drand (\d+) ([0-9a-f]{64}) (\.{0,127})([a-p])([a-p]{15})\n", whole[cut:]
    )
    say(line and len(whole) % 128 == 17, "the last line has the only form there is")
    if not line:
        sys.exit(1)
    say(b2(whole[:cut]) == j["frozen"], "all before it is the file that was promised in job.txt")
    listed = read(j["list"])
    say(b2(listed) == j["listed"], "the list of words is the promised one")
    say(b2(read(__file__)) == j.get("rules"), "this check.py with its rules is the promised one")
    say(
        line[1].decode() == j["round"] and j["chain"] == CHAIN,
        f"the round is the promised one, of {date(int(line[1]))}",
    )
    try:
        say(
            line[2].decode() == fetch(line[1].decode()),
            "both drand services give the number of the line",
        )
    except OSError as e:
        say(False, f"no answer from drand ({e}). Compare by hand: {PLACES[0]}{line[1].decode()}")
    lane = line[4][0] - ord("a")
    say(lane < lanes, f"lane {line[4].decode()} is one of the {lanes}")
    name = b2(whole, signs // 2).translate(SIGNS)
    words = usable(listed)
    ways = readings(name[:letters], words)
    say(
        len(ways) == 1 and len(ways[0]) <= most,
        f"the words: {name} = {ways}",
    )
    number = 0
    for sign in line[5]:
        number = number * 16 + sign - ord("a")
    tries = average(words, letters, most)
    say(
        number >> bits == 0 and bits == depth(tries),
        f"its number is below 2^{bits}, and a lane ends there because one hit needs 2^{math.log2(tries):.1f}",
    )
    print(f"""
Its number in the lane is {number}, 2^{math.log2(number + 1):.1f}.
About {number / tries:.1f} other hits are to be expected before this one. That there is none can
only be seen by doing all {number} tries again. A maker who hides some
could choose from these, and in all {lanes} lanes together from about {2**bits * lanes / tries:.0f}.
A second file with one of those names takes about 2^{signs * 4 - math.log2(max(1, 2**bits * lanes / tries)):.0f} tries.

This also can't show that job.txt was public before the random number was known.
Look for yourself that it stood somewhere with a date before
{date(int(line[1]))}.""")
    sys.exit(failed > 0)


if __name__ == "__main__":
    todo = dict(promise=promise, random=random, check=check).get(
        sys.argv[1] if len(sys.argv) > 1 else ""
    )
    try:
        todo(*sys.argv[2:]) if todo else print(__doc__)
    except AssertionError as e:
        sys.exit(str(e) or "The answer of drand does not fit together.")
