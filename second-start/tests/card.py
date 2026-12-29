"""Tests maker/search.c, card.cl and check.py. It needs an OpenCL device, a processor with pocl will do.
  python3 card.py SEARCH CC WORKFOLDER [NAME...]     SEARCH is the built program
The judge is maker/words.c, unchanged but for the numbers it counts, and Python's own BLAKE2b."""

import contextlib
import importlib.util
import io
import itertools
import os
import pathlib
import random
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
MAKER = HERE.parent / "maker"
SEARCH, CC = (os.path.abspath(sys.argv[1]), sys.argv[2])
WORK = pathlib.Path(sys.argv[3]).resolve()
spec = importlib.util.spec_from_file_location("check", MAKER / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

RANDOM = (
    "98f5c9d787857e9d040b9d6b9bf35b1ed0454dfa026d97d094e4fa60e990daf1"  # pragma: allowlist secret
)
ROUND = 35225846
AL = "abcdeflmnopqrstu"
LIST = pathlib.Path(os.environ.get("LIST", MAKER / "public-words.txt")).resolve()
random.seed(1)


def folder(name, dense=0, frozen=None, **more):
    """A job of its own. "dense" makes a list of so many words with four letters and more with five.
    With it hits of 24 letters are so common that a small test sees many."""
    d = WORK / name
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    text = frozen or (HERE.parent / "first.sh").read_bytes().rsplit(b"\n", 2)[0] + b"\n"
    (d / "first.sh").write_bytes(text)
    shutil.copy(MAKER / "card.cl", d)
    if dense:
        fours = random.sample(["".join(w) for w in itertools.product(AL, repeat=4)], dense)
        more_letters = 60000 - dense  # the programs have room for about 64000 of such words
        fives = random.sample([w + a for w in fours for a in AL], more_letters)
        (d / "words.txt").write_text("".join(f"{w}\n" for w in sorted(fours + fives)))
    else:
        shutil.copy(LIST, d / "words.txt")
    j = dict(file="first.sh", frozen=check.b2(text), list="words.txt", signs=24, letters=24, most=5)
    j |= dict(listed=check.b2((d / "words.txt").read_bytes()), lanes=16, each=10**9, bits=60)
    j |= dict(chain=check.CHAIN, round=ROUND, random=RANDOM)
    j |= dict(rules=check.b2((MAKER / "check.py").read_bytes())) | more
    (d / "job.txt").write_text("".join(f"{k} {v}\n" for k, v in j.items()))
    return d, j


STATE = pathlib.Path("state/word-search")


def stands(d, j, lane, number):
    "writes down that it came to this number of this lane, and the lanes before are done"
    keys = "frozen listed signs letters most lanes each bits round random"
    text = "for " + " ".join(str(j[k]) for k in keys.split()) + "\n"
    for x in AL_LANES:
        at = 2 ** j["bits"] if x < lane else number if x == lane else 0
        text += f"lane {x} {at:19} {0:10}\n"
    (d / STATE).mkdir(parents=True, exist_ok=True)
    (d / STATE / "progress").write_text(text)


def surroundings(d):
    return os.environ | {"XDG_STATE_HOME": str(d / "state")}


def search(d, seconds, fine=True):
    done = subprocess.run(
        [SEARCH, str(seconds)], cwd=d, capture_output=True, text=True, env=surroundings(d)
    )
    assert not fine or done.returncode == 0, done.stdout[-600:] + done.stderr
    return done.stdout + done.stderr


def result(d):
    "the hits as (lane, number, name, words, last line), and how far each lane is"
    hits = []
    for line in (d / STATE / "hits").read_text().splitlines()[1:]:
        _, lane, number, name, words, last = line.split(" ", 5)
        hits.append((lane, int(number), name, words, last))
    lanes = (d / STATE / "progress").read_text().splitlines()[1:]
    return hits, {x.split()[1]: int(x.split()[2]) for x in lanes}


def judge(d, j, lane, begin, end):
    "words.c over the same numbers"
    text = (MAKER / "words.c").read_text()

    def change(old, new):
        nonlocal text
        assert text.count(old) == 1, old
        text = text.replace(old, new)

    text = re.sub(r"enum \{ SIGNS = \d+ \};", f"enum {{ SIGNS = {j['signs']} }};", text)
    change('comment[200] = "# "', f'comment[400] = "# drand {j["round"]} {j["random"]} "')
    change("% 8 || (n + strlen(comment)) % 128 > 104)", "% 128)")
    text = text.replace('first[] = "befpt"', f'first[] = "{AL}"')
    a, b = text.index("  char text[8];"), text.index("  u64 result;")
    text = (
        text[:a]
        + "  char text[8];\n  for (int i = 8; i--; number >>= 4) text[i] = 'a' + (number & 15);\n"
        + text[b:]
    )
    change("n = (u64)time(0) << 28; !stop;", f"n = {begin}ull; n < {end}ull;")
    change("if (!(n & 0xfffffff)) m[place]", "(void)who, m[place]")
    change(
        "letters(n >> 40 << 20 | (u64)(uintptr_t)who)",
        f"letters({ord(lane) - 97}ull << 28 | n >> 32)",
    )
    change("sleep(seconds), stop = 1;", "")
    (d / "judge.c").write_text(text)
    # words.c has no -march=native here, because the test may be built elsewhere than it runs
    subprocess.run([CC, "-O3", "-mavx2", "-pthread", "judge.c", "-o", "judge"], cwd=d, check=True)
    out = subprocess.run(["./judge", "first.sh", "words.txt", "1", "1", str(j["most"]), str(j["letters"])],
                         cwd=d, capture_output=True, text=True, check=True).stdout  # fmt: skip
    hits = []
    for line in out.splitlines():
        name, last, words = line.split("  ")
        number = 0
        for sign in last[-15:]:
            number = number * 16 + ord(sign) - 97
        hits.append((last[-16], number, name, words, last))
    return hits


def test_same_as_words_c():
    "every hit of words.c is there and no other, for 20, 22 and 24 letters and beyond 2^32"
    for name, dense, lane, begin, more in (
        ("24", 12000, "a", 0, dict(most=5)),
        ("24-six", 24000, "p", 0, dict(most=6)),
        ("22", 12000, "c", 2**32 - 2**23, dict(signs=22, letters=22, most=5)),
        ("20", 12000, "h", 7 * 2**32 - 2**22, dict(signs=20, letters=20, most=4)),
        ("20-real", 0, "b", 0, dict(signs=20, letters=8, most=4)),
        ("22-real", 0, "k", 123 * 2**32, dict(signs=22, letters=8, most=4)),
        ("24-real", 0, "o", 2**55, dict(letters=8)),
    ):
        d, j = folder(name, dense, **more)
        stands(d, j, lane, begin)
        search(d, 12)
        hits, lanes = result(d)
        end = lanes[lane]
        right = judge(d, j, lane, begin, end)
        assert end > begin and hits == right, f"{name}: {len(hits)} hits, words.c has {len(right)}"
        beyond = sum(h[1] >> 32 != begin >> 32 for h in hits)
        print(
            f"  {name}: {len(hits)} hits in {end - begin} tries, all the same, {beyond} beyond a multiple of 2^32"
        )
        for hit in random.sample(hits, min(3, len(hits))):
            whole = (d / hit[2]).read_bytes()
            assert whole == (d / "first.sh").read_bytes() + hit[4].encode() + b"\n"
            assert check.b2(whole, j["signs"] // 2).translate(check.SIGNS) == hit[2]
        assert len(hits) > 4, "too few to say anything"


def test_names():
    "the tables of the card keep every name that is made of words, and the rules agree with check.py"
    words = [w for w in LIST.read_text().split() if len(w) > 3 and set(w) <= set(AL)]
    exe = WORK / "names"
    flags = os.environ.get("OPENCL_FLAGS", "").split()
    subprocess.run(
        [CC, "-O2", str(HERE / "names.c"), "-o", str(exe), *flags, "-lOpenCL"], check=True
    )
    for letters, most in (24, 6), (24, 5), (22, 5), (20, 4), (20, 3):
        names = []
        while len(names) < 60000:
            name = ""
            while len(name) < letters:
                name += random.choice(words)
            if len(name) == letters:
                if random.random() < 0.1:  # one wrong letter
                    i = random.randrange(letters)
                    name = name[:i] + random.choice(AL) + name[i + 1 :]
                names.append(name)
        out = subprocess.run([exe, LIST, str(letters), str(most)],
                             input="\n".join(names), capture_output=True, text=True, check=True).stdout  # fmt: skip
        good = 0
        for name, line in zip(names, out.splitlines(), strict=True):
            kept, count = map(int, line.split())
            ways = check.readings(name, set(words))
            want = len(ways[0]) if len(ways) == 1 and len(ways[0]) <= most else 0
            assert count == want, f"{name}: {count}, {ways}"
            assert kept or not want, f"the card would lose {name}"
            good += want > 0
        assert good > 5000
        print(
            f"  {letters} letters, up to {most} words: {good} good names of {len(names)}, none lost"
        )


def test_stop_and_go_on():
    "kill -9 and Ctrl C at any moment leave out nothing, and no hit stands there twice"
    d, j = folder("stop", letters=8)
    sizes, stops = set(), 0
    how = [signal.SIGKILL] * 6 + [signal.SIGINT] * 3 + [signal.SIGTERM]
    for i, kill in enumerate(random.sample(how, len(how))):
        p = subprocess.Popen([SEARCH], cwd=d, stdout=subprocess.PIPE, env=surroundings(d))
        while b"HIT" not in p.stdout.read1():  # so that something is written while it is stopped
            pass
        time.sleep(random.random() * 0.05 if i % 2 else 1 + random.random())
        p.send_signal(kill)
        p.communicate(timeout=20)
        stops += 1
        assert i % 2 or (d / STATE / "progress").exists(), "a hit is written at once"
        if (d / STATE / "progress").exists():
            sizes.add((d / STATE / "progress").stat().st_size)
        if kill == signal.SIGKILL:  # a power cut can also leave half a line and half a new file
            with open(d / STATE / "hits", "a") as f:
                f.write("hit a 99")
            (d / STATE / "progress.new").write_text("for")
    search(d, 5)
    hits, lanes = result(d)
    without, _ = folder("no-stop", letters=8)
    while not (done := result(without)[1]["a"] if (without / STATE).exists() else 0) >= lanes["a"]:
        search(without, 10)
    straight = [h for h in result(without)[0] if h[1] < lanes["a"]]
    assert done and hits == straight == judge(d, j, "a", 0, lanes["a"]), (len(hits), len(straight))
    assert len(sizes) == 1 and max(sizes) < 1200, sizes
    assert sorted(x.name for x in (d / STATE).iterdir()) == ["hits", "progress"]
    print(
        f"  {len(hits)} hits in {lanes['a']} tries after {stops} stops, the same as without a stop"
    )
    print(f"  progress has {max(sizes)} bytes, hits {(d / STATE / 'hits').stat().st_size}")


def test_another_search():
    "the files belong to one search. Another one says what is different and changes nothing"
    d, j = folder("another", letters=9)
    assert str(d / STATE) in search(d, 3)
    old = [(d / STATE / x).read_bytes() for x in ("progress", "hits")]
    for key, value, words in (
        ("round", ROUND + 1, "its round of the random number is another one"),
        ("random", "0" * 64, "its random number is another one"),
        ("letters", 10, "its number of letters is another one"),
        ("lanes", 4, "its number of lanes is another one"),
        ("bits", 50, "its length of a lane is another one"),
    ):
        (d / "job.txt").write_text("".join(f"{k} {v}\n" for k, v in (j | {key: value}).items()))
        assert words in search(d, 3, fine=False), key
    more = LIST.read_text() + "feedcab\n"
    for file, key, text, words in (
        ("words.txt", "listed", more, "its list of words is another one"),
        (
            "first.sh",
            "frozen",
            (d / "first.sh").read_text() + "# \n",
            "its first file is another one",
        ),
    ):
        right = (d / file).read_text()
        (d / file).write_text(text)
        said = j | {key: check.b2(text.encode())}
        (d / "job.txt").write_text("".join(f"{k} {v}\n" for k, v in said.items()))
        assert words in search(d, 3, fine=False), file
        (d / file).write_text(right)
    assert old == [(d / STATE / x).read_bytes() for x in ("progress", "hits")]
    (d / "job.txt").write_text("".join(f"{k} {v}\n" for k, v in j.items()))
    p = subprocess.Popen([SEARCH], cwd=d, stdout=subprocess.PIPE, env=surroundings(d))
    p.stdout.read(200)
    assert "another window" in search(d, 3, fine=False), "two at once would write over each other"
    p.kill()
    p.communicate()


def test_full_disk():
    "a disk that is full or can't be written does not stop the search, and nothing is lost later"
    d, j = folder("full", letters=9)
    (d / "state").mkdir()
    mount = f"mount -t tmpfs -o size=2m t {d}/state"
    fill = f"cat /dev/zero > {d}/state/fill 2> /dev/null; {{ sleep 9; rm {d}/state/fill; }} &"
    keep = f"cp -r {d}/state {d}/kept"
    run = f"XDG_STATE_HOME={d}/state {SEARCH} 80"
    done = subprocess.run(
        ["unshare", "-rm", "sh", "-c", f"{mount}; {fill} {run}; {keep}"], cwd=d, capture_output=True, text=True
    )  # fmt: skip
    assert "No space left on device" in done.stdout and "can be written again" in done.stdout, done
    shutil.rmtree(d / "state")
    (d / "kept").rename(d / "state")
    hits, lanes = result(d)
    assert hits == judge(d, j, "a", 0, lanes["a"]) and len(hits) > 4
    print(f"  full for 9 seconds: all {len(hits)} hits are there")
    d, j = folder("read-only", letters=9)
    (d / "state").write_text("no folder can be made in here\n")
    said = search(d, 6)
    assert "can't be written" in said and "SPEED" in said and "NOT ON THE DISK" in said, said


def test_first_of_each_lane():
    "one hit for each lane, the first one, and then the end"
    d, j = folder("lanes", letters=8, each=1, lanes=16)
    assert "All lanes are done" in search(d, 60)
    hits, _ = result(d)
    assert [h[0] for h in hits] == list(AL_LANES), hits
    for hit in hits[:3]:
        assert judge(d, j, hit[0], 0, hit[1] // 4 * 4 + 4)[0] == hit
    assert "SPEED" not in search(d, 60), "nothing is left to do"


def test_short_lanes():
    "a lane without a hit ends at 2^bits, so all lanes together hold only a few hits"
    bits = check.depth(check.average(check.usable(LIST.read_bytes()), 10, 5))
    d, j = folder("short", letters=10, each=1, bits=bits)
    assert "All lanes are done" in search(d, 300)
    hits, lanes = result(d)
    for lane in AL_LANES:
        first = [h for h in judge(d, j, lane, 0, 2**bits)][:1]
        assert [h for h in hits if h[0] == lane] == first, lane
        assert lanes[lane] == (first[0][1] + 1 if first else 2**bits), lane
    assert 0 < len(hits) < 16, "some lanes have none"
    print(f"  2^{bits} tries in a lane, {len(hits)} of 16 lanes have a hit")


def test_false_card():
    "a card that loses tries or finds others is noticed, and so is another file or another job"
    for old, new in (
        ("if (IN(begins, one)", "if (number % 9 && IN(begins, one)"),
        ("ROUND(10, 2, 8", "ROUND(2, 10, 8"),
        (
            "if (IN(begins, one) && IN(goes_on, two))",
            "if (IN(begins, one) && IN(goes_on, two) || number % 9999 == 0)",
        ),
    ):
        d, _ = folder("false", letters=8)
        text = (d / "card.cl").read_text()
        assert text.count(old) == 1
        (d / "card.cl").write_text(text.replace(old, new))
        assert "CALCULATES WRONG" in search(d, 2, fine=False), new
    d, j = folder("false", letters=8)
    (d / "first.sh").write_bytes((d / "first.sh").read_bytes().replace(b"\n", b"\r\n"))
    assert "not the file" in search(d, 2, fine=False)


def test_check():
    "check.py takes the genuine hit and says no to everything else"
    words = check.usable(LIST.read_bytes())
    d, j = folder(
        "check", letters=10, each=1, lanes=15, bits=check.depth(check.average(words, 10, 5))
    )
    search(d, 60)  # a lane can end without a hit, all 15 don't
    hit = result(d)[0][0]
    os.chdir(d)
    check.fetch = lambda number: RANDOM if int(number) == ROUND else "0" * 64

    def verdict(file):
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                check.check(file)
        except SystemExit as e:
            return e.code == 0

    whole = (d / hit[2]).read_bytes()
    assert verdict(hit[2])
    for bad in (
        whole.replace(b"rm -f", b"rm  f", 1),
        whole[:-17] + b"p" + whole[-16:],
        re.sub(rb"\.([a-p]{16}\n)\Z", rb"\1", whole),
        whole.replace(b"98f5", b"98f6"),
        whole + b"\n",
    ):
        assert bad != whole
        (d / "bad").write_bytes(bad)
        assert not verdict("bad")
    for key, value in (
        ("round", ROUND + 1),
        ("listed", "0" * 64),
        ("frozen", "0" * 64),
        ("rules", "0" * 64),
        ("bits", 60),
    ):
        (d / "job.txt").write_text("".join(f"{k} {v}\n" for k, v in (j | {key: value}).items()))
        assert not verdict(hit[2]), key


AL_LANES = "abcdefghijklmnop"
if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    tests = {k: v for k, v in globals().items() if k.startswith("test_")}
    for name in sys.argv[4:] or tests:
        begun = time.time()
        tests[name]()
        print(f"{name}: passed in {time.time() - begun:.0f} s", flush=True)
