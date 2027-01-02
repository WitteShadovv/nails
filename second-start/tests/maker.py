"""Tests of the maker's tools, see default.nix. Every key here is made for the test and thrown away.
python3 maker.py SOURCE [NAME...]     SOURCE is the folder second-start, or one with older tools"""

import base64
import datetime
import os
import pathlib
import pty
import re
import shutil
import struct
import subprocess
import sys
import time
import traceback

SOURCE = pathlib.Path(sys.argv[1]).resolve()
MAKER, NET, RAN = SOURCE / "maker", pathlib.Path("/run/net"), pathlib.Path("/run/ran")
W = pathlib.Path("/run/work")
KIND = "ssh-mldsa44-ed25519"
OLD_PLACES = re.findall(
    r"^for place in .*?(https:.*); do$", (SOURCE / "first.sh").read_text(), re.M
)[0].split()
NEW_PLACES = "https://new.example/x/b", "https://new2.example/Some-One/x/-/raw/main/b"


def run(command, **more):
    more = {"text": True, "capture_output": True, "cwd": W, "input": ""} | more
    return subprocess.run(command, shell=isinstance(command, str), **more)


def world():
    os.environ |= {"PATH": f"/run/bin:{os.environ['PATH']}", "LC_ALL": "C.UTF-8"}
    run("mount --make-rprivate / && mount -t tmpfs t /run", cwd="/", check=True)
    for folder in W, NET, pathlib.Path("/run/bin"):
        folder.mkdir()
    # instead of the internet: https://NAME/FILE is the file /run/net/NAME/FILE
    curl = f'#!/bin/sh\nfor x; do :; done\ncat "{NET}/${{x#https://}}" 2> /dev/null || exit 22\n'
    pathlib.Path("/run/bin/curl").write_text(curl)
    os.chmod("/run/bin/curl", 0o755)
    names = "one two three day1 day2 day3 day4 new1 new2 new3 stranger"
    make = f'ssh-keygen -q -t {KIND} -N "" -C "key of $k" -f $k || exit'
    run(f"for k in {names}; do {make}; done", check=True)
    keys = iter([public("one"), public("two"), public("three")])
    first = re.sub(
        rf"'{KIND} [^']*'", lambda _: f"'{next(keys)}'", (SOURCE / "first.sh").read_text()
    )
    (W / "first.sh").write_text(first)


def public(key):
    return " ".join((W / f"{key}.pub").read_text().split()[:2])


def new_key(*words, shell="sh", **env):
    "the file in between that comes out, or nothing"
    done = run([*shell.split(), MAKER / "new-key.sh", *map(str, words)], env=os.environ | env)
    assert (done.returncode == 0) == bool(done.stdout), done
    new_key.said = done.stderr
    return done.stdout


def sign(key, text, *purpose, answer="yes\n"):
    "the signature of one maker, or nothing"
    (W / "program").write_text(text)
    done = run(["sh", MAKER / "sign.sh", key, "program", *purpose], input=answer)
    assert (done.returncode == 0) == bool(done.stdout), done
    sign.said = done.stderr
    return done.stdout


def signed(text, *keys, purpose):
    "two signatures and the text below them. They are made without sign.sh, so each number can come twice"
    (W / "text").write_text(text)
    seal = "ssh-keygen -q -Y sign -f {} -n {} < text"
    return "".join(run(seal.format(k, purpose), check=True).stdout for k in keys) + text


def program(word, version, day=datetime.date.today()):
    return f"# a comment\nVERSION={version} DATE={day}\necho {word} >> {RAN}\n"


def starts(**files):
    'what the first file starts when this lies on the net: b and b2 at all places, or only new_b2 = "..."'
    shutil.rmtree(NET, ignore_errors=True)
    hosts = {
        "pub": OLD_PLACES[0],
        "pub2": OLD_PLACES[1],
        "new": NEW_PLACES[0],
        "new2": NEW_PLACES[1],
    }
    for name, text in sorted(files.items(), key=lambda x: "_" in x[0]):  # one place wins over all
        host, _, file = name.rpartition("_")
        for place in [hosts[host]] if host else hosts.values():
            to = NET / (place[8:-1] + file)
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_text(text)
    RAN.unlink(missing_ok=True)
    shutil.copy(W / "first.sh", "/run/first")
    ours, its = pty.openpty()  # first.sh starts nothing without a real screen
    subprocess.run(["timeout", "20", "sh", "first"], cwd="/run", stdin=its, stdout=its, stderr=its)
    os.close(its)
    os.close(ours)
    left = [x for x in os.listdir("/run") if x.startswith("y")]
    assert not left, left
    return RAN.read_text().split() if RAN.exists() else []


def check(*files):
    'what check-b.py says to these files, "" when all is right'
    names = []
    for n, text in enumerate(files):
        names.append(f"file{n}")
        (W / names[-1]).write_text(text)
    done = run([sys.executable, "-I", MAKER / "check-b.py", *names])
    wrong = "".join(x for x in done.stdout.splitlines(True) if "WRONG" in x)
    assert (done.returncode == 0) == (not wrong), done.stdout + done.stderr
    return wrong


FIRST = lambda: (W / "first.sh").read_text()  # noqa: E731


def test_strange_keys():
    "only the first line of a key file counts, and only a whole key"
    kind, key = public("new1").split()
    evil = "'$(id>>/run/evil)'"
    good = new_key("first.sh", 1, "one.pub", "new1.pub", DAY="2027-01-01")
    assert good and public("new1") in good and public("one") not in good

    def file(text):
        (W / "x.pub").write_text(text)
        return "x.pub"

    for shell in "dash", "bash", "busybox sh":

        def makes(old, new, *more):
            return new_key("first.sh", 1, old, new, *more, shell=shell, DAY="2027-01-01")

        assert makes("one.pub", "new1.pub") == good, shell
        for name, text in {
            "a whole key below a doctored one": f"{kind} {key[:900]}{evil}{key[900:]}\n{kind} {key}\n",
            "a doctored one": f"{kind} {key[: 1828 - len(evil)]}{evil}\n",
            "one with \\c": f"{kind} {key[:900]}\\c{key[902:]}\n",
            "a command for sed": f"{kind} {key[:1813]}|;1w/run/evilxx\n",
            "cut": f"{kind} {key[:1820]}\n",
            "too long": f"{kind} {key}AAAA\n",
            "without its kind": f"{key}\n",
            "of an old kind": f"ssh-ed25519 {key}\n",
            "with a Windows line end": f"{kind} {key}\r\n",
            "empty": "",
            "there already": f"{public('two')}\n",
            "the same": f"{public('one')}\n",
        }.items():
            assert not makes("one.pub", file(text)), f"{shell}: {name}"
        assert makes("one.pub", file(f"{kind} {key}\n{kind} {evil}\n")) == good, shell
        assert not makes(file(""), "new1.pub"), "an empty old key"
        assert not makes(file("\n"), "new1.pub"), "an empty line as the old key"
        assert not makes(file(f"{public('one')[:200]}\n"), "new1.pub"), "a piece of the old key"
        assert not makes("new2.pub", "new1.pub"), "an old key that is not in the file"
        assert "Is that the last file in between?" in new_key.said
        assert not makes("one.pub", "new1.pub", "two.pub", "new1.pub"), "the same new key twice"
        assert not makes("one.pub", "new1.pub", "one.pub", "new2.pub"), "the same old key twice"
        assert not makes("one.pub", "new1.pub", "two.pub"), "a pair with one half"
        assert not makes("one.pub", "missing.pub") and not makes("missing.pub", "new1.pub")
    assert not [x for x in os.listdir("/run") if x.startswith("evil")]


def test_addresses():
    "two addresses at two computers, and nothing in them that a shell could take for a command"
    one, two = NEW_PLACES
    text = new_key("first.sh", 1, one, two)
    line = f"/b2}} {one}2 {two}2; do"
    assert line in text and OLD_PLACES[0] not in text, "the old ones are not asked any more"
    for wrong in (
        [one],
        [one, one],
        [one, one.replace("/x/b", "/y/b")],
        [one, two, two],
        [one, one.replace("new.example", "NEW.example")],
        [one, one.replace("new.example", "new.example:443")],
        [one, one.replace("new.example", "new.example.")],
        [one, one.replace("/x/b", "//b")],
        [one, "https://new2.example"],
        [one, "http://new2.example/b"],
        [one, "https://new2.example/b;id"],
        [one, "https://new2.example/$(id)/b"],
        [one, f"https://new2.example/b\n{two}"],
        [one, "https://me@new2.example/b"],
    ):
        assert not new_key("first.sh", 1, *wrong), wrong
    assert not new_key("first.sh", 1), "nothing changes"


def test_same_file():
    "two makers get the same file, whatever their clocks and languages say"
    words = "first.sh", 7, *NEW_PLACES, "one.pub", "new1.pub"
    zones = [new_key(*words, TZ=z, LC_ALL=x) for z, x in (("AAA-14", "C"), ("AAA+12", "C.UTF-8"))]
    now = datetime.datetime.now(datetime.UTC).date()
    assert zones[0] == zones[1] and zones[0].startswith(f"VERSION=7 DATE={now}\n")
    given = {new_key(*words, DAY="2027-01-31", shell=x) for x in ("dash", "bash", "busybox sh")}
    assert len(given) == 1 and given.pop().startswith("VERSION=7 DATE=2027-01-31\n")
    for day in "31.1.2027", "2027-01-31;id", "2027-01-31\nid":
        assert not new_key(*words, DAY=day), day
    for version in "", "0", "01", "1x", "1" * 19, "1\n2":
        assert not new_key("first.sh", version, *NEW_PLACES), version
    assert new_key("first.sh", "9" * 9, *NEW_PLACES)


def test_other_file():
    "it says so when the first file does not look the way it has to"
    text = FIRST()
    for name, old, new in (
        ("no places", "for place in $P ", "for place in"),
        ("no purpose", "-n second-start ", "-n other "),
        ("a second purpose", "done; wait\n", "done; wait # -n second-start-2 \n"),
        ("a key that is cut", public("two"), public("two")[:-4]),
        ("a key more", f"'{public('two')}'", f"'{public('two')}' '{public('new3')}'"),
        ("a key twice", public("two"), public("three")),
        ("a key a second time", f"'{public('two')}'", f"'{public('two')}' '{public('two')}'"),
    ):
        assert old in text, name
        (W / "other.sh").write_text(text.replace(old, new))
        for change in ["one.pub", "new1.pub"], NEW_PLACES:
            assert not new_key("other.sh", 1, *change), name
    # the words at the end of the first file may come later, the same file comes out
    (W / "without").write_text(re.sub(r"# [^\n]+\n\Z", "", text))
    assert (W / "without").read_text() != text
    pair = "one.pub", "new1.pub"
    assert new_key("without", 1, *pair, DAY="2027-01-01") == new_key(
        "first.sh", 1, *pair, DAY="2027-01-01"
    )
    # the last file in between is good with its signatures too, so nobody has to keep both
    between = new_key("first.sh", 1, "one.pub", "new1.pub", DAY="2027-01-01")
    (W / "next").write_text(between)
    (W / "b").write_text(signed(between, "two", "three", purpose="second-start"))
    after = [new_key(x, 2, *NEW_PLACES, DAY="2027-01-02") for x in ("next", "b")]
    assert (
        after[0] == after[1] and " -n second-start-3 " in after[0] and "SIGNATURE" not in after[0]
    )


def test_sign():
    "it shows what it signs, asks, and signs every number once and only for what comes next"
    numbers = W / "day1.numbers"
    numbers.unlink(missing_ok=True)
    four = program("four", 4)
    assert not sign("day1", four), "no purpose"
    for wrong in (
        "",
        "second",
        "second-start-",
        "second-start-1",
        "second-start-2x",
        "second-start\nx",
    ):
        assert not sign("day1", four, wrong), wrong
    for answer in "", "\n", "no\n", "y\n":
        assert not sign("day1", four, "second-start-2", answer=answer), answer
    assert not numbers.exists(), "nothing was signed"
    seal = sign("day1", four, "second-start-2")
    fingerprint = run("sha256sum program").stdout[:64]
    assert fingerprint in sign.said and "no list of numbers" in sign.said
    (W / "sig").write_text(seal)
    known = "ssh-keygen -Y check-novalidate -n second-start-2 -s sig < program"
    assert run(known).returncode == 0
    once = f"4 second-start-2 - {fingerprint}\n"
    assert numbers.read_text() == once
    (W / "sig").write_text(sign("day1", four, "second-start-2"))  # typed twice
    assert run(known).returncode == 0 and "same file before" in sign.said
    assert numbers.read_text() == once
    today = datetime.date.today()
    for name, text in {
        "another file with the same number": program("other", 4),
        "a lower one": program("x", 3),
        "no number": program("x", ""),
        "10 digits": program("x", "1" * 10),
        "a slip in its writing": program("x", 5) + "if\n",
        "one that a shell reads as another one": program("x", "08"),
        "a second line with a version": program("x", 5) + "VERSION=999 DATE=2027-01-01\n",
        "a line that only the laptop sees": program("x", 5) + "VERSION=999 x\n",
        "no day": program("x", 5, ""),
        "no day of the calendar": program("x", 5, "2027-02-30"),
        "a day to come": program("x", 5, today + datetime.timedelta(9)),
        "signatures in it already": signed(program("x", 5), "day1", purpose="second-start-2"),
    }.items():
        assert not sign("day1", text, "second-start-2"), name
    assert not sign("day1", program("x", 5), "second-start"), "an older purpose counts nowhere"
    # files in between
    (W / "next").write_text(new_key("first.sh", 5, "one.pub", "new1.pub"))
    loop = (W / "next").read_text()
    assert not sign("day1", loop, "second-start-2"), "it would start itself for ever"
    assert not sign("day1", loop, "second-start-3"), "it goes on with an older purpose"
    after = new_key("next", 6, *NEW_PLACES)
    assert sign("day1", after, "second-start-2") and "no list" not in sign.said
    assert all(f"  {x}3\n" in sign.said for x in NEW_PLACES), sign.said
    assert "\n6 second-start-2 second-start-3 " in numbers.read_text()
    assert sign("day1", after, "second-start-2") and "takes the place" not in sign.said
    numbers.write_text("4 second-start-2\n6 second-start-2 second-start-3\n")  # an older list
    assert not sign("day1", program("x", 7), "second-start-2"), "a file in between stands there now"
    assert "second-start-3 now" in sign.said, sign.said
    assert sign("day1", new_key("next", 8, *NEW_PLACES), "second-start-2")
    assert "takes the place of version 6" in sign.said, sign.said
    assert sign("day1", program("x", 9), "second-start-3")
    # a first key typed for a daily one. Signed, its list would lock the drawer years later
    (W / "one.numbers").unlink(missing_ok=True)
    assert sign("one", loop, "second-start")
    assert not sign("one", program("x", 10), "second-start-2") and "first key" in sign.said, (
        sign.said
    )
    assert sign("one", new_key("first.sh", 11, "one.pub", "new1.pub"), "second-start")
    (W / "day1.numbers").unlink()
    here = new_key("first.sh", 12, "one.pub", "day1.pub")
    assert not sign("day1", here, "second-start") and "daily one" in sign.said, sign.said
    assert not (W / "day1.numbers").exists()
    run("ssh-keygen -q -t ed25519 -N '' -C '' -f weak")
    assert not sign("weak", program("x", 9), "second-start"), "a key of the old kind counts nowhere"
    run("for x in '' .pub; do cp day2$x locked$x; done; chmod 600 locked", check=True)
    assert sign("locked", program("x", 9), "second-start-2") and "NO PASSWORD" in sign.said
    # with a yes it would ask for the password
    run("rm locked.numbers; ssh-keygen -q -p -P '' -N secret -f locked", check=True)
    sign("locked", program("x", 9), "second-start-2", answer="no\n")
    assert "NO PASSWORD" not in sign.said and "type yes" in sign.said, sign.said


def test_change_while_it_asks():
    "what was shown is signed, also when somebody changes the file before the answer"
    (W / "day2.numbers").unlink(missing_ok=True)
    (W / "program").write_text(program("good", 1))
    tool = ["sh", MAKER / "sign.sh", "day2", "program", "second-start-2"]
    pipes = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    asks = subprocess.Popen(tool, cwd=W, text=True, **pipes)
    said = ""
    while "type yes" not in said:
        line = asks.stderr.readline()
        assert line, f"it did not ask: {said}"
        said += line
    (W / "program").write_text(program("bad", 1))
    (W / "sig").write_text(asks.communicate("yes\n", timeout=20)[0])
    known = "ssh-keygen -Y check-novalidate -n second-start-2 -s sig < {}"
    (W / "good").write_text(program("good", 1))
    assert run(known.format("program")).returncode and not run(known.format("good")).returncode


def test_check_b():
    "a finished b is looked at once more before it goes up"
    b = new_key("first.sh", 1, *(f"{x}.pub" for x in "one day1 two day2 three day3".split()))
    b = signed(b, "one", "two", purpose="second-start")
    good = signed(program("x", 3), "day1", "day3", purpose="second-start-2")
    old = signed(program("x", 2), "day1", "day3", purpose="second-start-2")
    said = check(FIRST()) + check(b) + check(FIRST(), b) + check(b, good, old)
    assert not said, said
    late = datetime.date.today() + datetime.timedelta(9)
    two = "second-start-2"
    for name, words, files in (
        ("one key twice", "two makers", [b, signed(program("x", 3), "day1", "day1", purpose=two)]),
        ("an old key", "two makers", [b, signed(program("x", 3), "day1", "one", purpose=two)]),
        ("a stranger", "two makers", [b, signed(program("x", 3), "day1", "stranger", purpose=two)]),
        ("one signature", "two signatures", [b, signed(program("x", 3), "day1", purpose=two)]),
        ("another purpose", "two makers", [b, signed(program("x", 3), "day1", "day2", purpose="second-start")]),
        ("one letter more", "two makers", [b, good + "#\n"]),
        ("the wrong step", "two makers", [FIRST(), good]),
        ("too big", "a laptop takes", [b, signed(program("x", 3) + "#" * 90000 + "\n", "day1", "day2", purpose=two)]),
        ("not newer", "newer", [b, good, good]),
        ("older", "newer", [b, old, good]),
        ("a day to come", "no day to come", [b, signed(program("x", 3, late), "day1", "day2", purpose=two)]),
        ("no day", "one line with", [b, signed(program("x", 3, "2027-02-30"), "day1", "day2", purpose=two)]),
        ("a big number", "one line with", [b, signed(program("x", "1" * 19), "day1", "day2", purpose=two)]),
        ("two numbers", "one line with", [b, signed(program("x", 3) + "VERSION=9 \n", "day1", "day2", purpose=two)]),
        ("a file in between for the wrong step", "behind it needs", [b, signed(b.split("SIGNATURE-----\n")[-1], "day1", "day2", purpose=two)]),
    ):  # fmt: skip
        said = check(*files)
        assert words in said, f"{name}: {said or 'all right'}"
    one_place = b.replace(OLD_PLACES[1] + "2", OLD_PLACES[0] + "2")
    one_place = signed(
        one_place.split("SIGNATURE-----\n")[-1], "one", "two", purpose="second-start"
    )
    assert "it lies at" in check(FIRST(), one_place)
    # the three places in the first file stay for ever, and a daily key that was stolen has to go
    for old, new in ("/b; do", "/a; do"), (" https://raw", " http://raw"):
        assert old in FIRST() and "WRONG" in check(FIRST().replace(old, new)), new
    pairs = "one.pub", "new1.pub", "two.pub", "day2.pub", "three.pub", "new3.pub"
    again = signed(new_key("first.sh", 8, *pairs), "one", "two", purpose="second-start")
    assert "stands in it any more" in check(FIRST(), again, b)


def test_keys_of_everybody():
    "a key that needs no secret is found, in the first file and in a file in between"
    whole = base64.b64decode(public("two").split()[1])
    head, dice, point = whole[:27], whole[27:-32], whole[-32:]
    other = base64.b64decode(public("three").split()[1])
    zero, small = bytes(1280), (1).to_bytes(32, "little")
    minus = (2**255 - 20).to_bytes(32, "little")  # the point with two steps
    for name, blob, words in (
        ("the first half is zero", head + dice[:32] + zero + point, "anybody can sign"),
        ("a quarter of it is zero", head + dice[:992] + zero[:320] + point, "anybody can sign"),
        ("it is always the same", head + dice[:32] + dice[32:64] * 40 + point, "anybody can sign"),
        ("the point that changes nothing", head + dice + small, "anybody can sign"),
        ("a point with two steps", head + dice + minus, "anybody can sign"),
        ("no point at all", head + dice + (2).to_bytes(32, "little"), "anybody can sign"),
        ("half of it is that of another maker", head + dice + other[-32:], "stands there twice"),
        (
            "another kind inside",
            struct.pack(">I", 19) + b"ssh-mldsa44-ed25518" + whole[23:],
            "whole keys",
        ),
    ):
        key = f"{KIND} {base64.b64encode(blob).decode()}"
        said = check(FIRST().replace(public("two"), key))
        assert words in said, f"{name}: {said or 'all right'}"
    pretended = check((SOURCE / "first.sh").read_text())
    assert not pretended, pretended


def test_words_do_not_repeat():
    "the search for the words never makes the same try twice, also after 2^40 and 2^59 of them"
    text = (MAKER / "words.c").read_text()
    text, two = re.subn(r"time\(0\)", "1", text)  # as if all of it began in one second
    text, one = re.subn(
        r"for \(u64 n = [^;]*; !stop;", "for (u64 n = BEGIN; n < BEGIN + 300000;", text
    )
    assert one == two == 1
    (W / "words.c").write_text(text.replace("sleep(seconds), stop = 1;", ""))
    seen = {}
    for power in 0, 28, 40, 41, 58, 59:
        begin = 2**power if power else 0
        run(f"cc -O2 -pthread -DBEGIN={begin}ull words.c -o words", check=True)
        out = run(
            ["./words", W / "first.sh", SOURCE / "second/words.txt", "3", "0", "4", "5"], check=True
        ).stdout
        lines = [x.split("  ")[1] for x in out.splitlines()]
        assert len(lines) > 9 and len(set(lines)) == len(lines), len(lines)
        for line in lines:
            assert line not in seen, f"{line} at 2^{seen[line]} and at 2^{power}"
            seen[line] = power
    print(f"   {len(seen)} different ones")


def test_typed_lines():
    "the lines of CEREMONY.md that put in the keys and look at the found file, word for word"
    text, d = (MAKER / "CEREMONY.md").read_text(), W / "day"
    shutil.copytree(SOURCE, d / "source")
    first = d / "source/first.sh"
    for old, new in ("one", "A"), ("two", "B"), ("three", "C"):
        shutil.copy(W / f"{old}.pub", d / f"first-{new}.pub")

    def typed(begin):
        lines = re.search(rf"```sh\n( *{re.escape(begin)}.*?)```", text, re.S)[1]
        return run(["bash", "-c", f"M=source/maker\n{lines}"], cwd=d)

    for _ in 1, 2:  # also when somebody types them twice
        typed("for k in A B C")
        keys = [public(x) for x in ("one", "two", "three")]
        assert re.findall("'(ssh-.*?)'", first.read_text()) == keys
        assert first.read_text().endswith(
            "\nexit; } # the shell has read all of it before the first word runs\n"
        )
    shutil.copy(first, d / "first.sh")
    good, last = first.read_text(), "# drand 1 ab\n"
    for name, found in {
        "": good,
        "a letter": good.replace("Looking", "looking"),
        "a line more": good.replace("\n", "\necho x\n", 1),
        "a line less": good.replace("\n", "", 1),
    }.items():
        first.write_text(found + last)
        said = typed("tail -n 1")
        assert said.stdout.startswith(last) and (said.stdout == last) == (not name), name


def test_ceremony():
    "every step of the makers, with the words of the first file never changing"

    def step(before, text, purpose, *makers, now=None):
        "each maker signs, somebody puts it together and looks at it"
        seals = [sign(k, text, purpose) for k in makers]
        assert all(seals), sign.said
        for a, b in zip(seals, seals[1:]):  # so every key that signs has shown that it counts
            said = check(before, a + b + text, *([now] if now else []))
            assert not said, said
        return seals[0] + seals[1] + text

    for old in W.glob("*.numbers"):
        old.unlink()
    # day one: a file in between is the first b, and the first three keys go into a drawer
    pairs = "one.pub", "day1.pub", "two.pub", "day2.pub", "three.pub", "day3.pub"
    b = step(FIRST(), new_key("first.sh", 1, *pairs), "second-start", "one", "two", "three")
    b2 = step(b, program("day-one", 2), "second-start-2", "day1", "day2", "day3")
    assert starts(b=b, b2=b2) == ["day-one"]
    # a normal new version. One place has it already, the other one not yet
    newer = step(b, program("newer", 3), "second-start-2", "day3", "day1", now=b2)
    assert starts(b=b, b2=b2, pub_b2=newer) == ["newer"]
    bad = program("stranger", 99)
    assert starts(b=b, b2=signed(bad, "one", "two", purpose="second-start-2")) == []
    assert starts(b=b, b2=signed(bad, "day1", "one", purpose="second-start-2")) == []
    # one key is lost: day3 is gone, day4 comes. The last file in between is b
    (W / "last").write_text(b)
    lost = step(
        b, new_key("last", 4, "day3.pub", "day4.pub"), "second-start-2", "day1", "day2", now=newer
    )
    b3 = step(lost, program("after-loss", 5), "second-start-3", "day4", "day1", now=lost)
    assert starts(b=b, b2=lost, b3=b3) == ["after-loss"]
    assert starts(b=b, b2=lost, pub2_b2=newer, b3=b3) == ["after-loss"], "one place is late"
    assert not sign("day1", program("x", 6), "second-start-2"), "the word of before"
    # new addresses, the last file in between is b2 now
    (W / "last").write_text(lost)
    moved = step(lost, new_key("last", 6, *NEW_PLACES), "second-start-3", "day1", "day4", now=b3)
    b4 = step(moved, program("moved", 7), "second-start-4", "day2", "day4", now=moved)
    assert starts(b=b, b2=lost, pub_b3=moved, new_b4=b4) == ["moved"]
    # two daily keys are stolen, and the drawer ends them: a new b with three new keys
    theft = signed(program("stranger", 99), "day1", "day2", purpose="second-start-4")
    assert starts(b=b, b2=lost, b3=moved, b4=b4, new2_b4=theft) == ["stranger"], "LOSS"
    pairs = "one.pub", "new1.pub", "two.pub", "new2.pub", "three.pub", "new3.pub"
    drawer = new_key("first.sh", 8, *NEW_PLACES, *pairs)
    healed = step(FIRST(), drawer, "second-start", "one", "three", now=b)
    assert "takes the place of version 1" in sign.said
    b2 = step(healed, program("healed", 9), "second-start-2", "new1", "new2")
    assert starts(
        b=healed, b2=b2, new2_b2=signed(bad, "day1", "day2", purpose="second-start-2")
    ) == ["healed"]


if __name__ == "__main__":
    tests = {k[5:]: v for k, v in globals().items() if k.startswith("test_")}
    if wrong := [x for x in sys.argv[2:] if x not in tests]:
        sys.exit(f"no test has the name {', '.join(wrong)}, so nothing ran")
    world()
    failed = []
    for name in sys.argv[2:] or tests:
        begin = time.time()
        try:
            tests[name]()
            result = "ok"
        except Exception as error:
            line = traceback.extract_tb(error.__traceback__)[1]
            result = f"FAILED: line {line.lineno}, {type(error).__name__} {str(error)[:900]}"
            failed.append(name)
        print(f"{name}: {result} ({time.time() - begin:.0f} s)", flush=True)
    sys.exit(f"failed: {failed}" if failed else print("all passed"))
