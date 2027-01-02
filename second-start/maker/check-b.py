#!/usr/bin/env python3
"""A tool of the makers, no part of the program. It looks at a finished b before it goes up.

  python3 check-b.py BEFORE             only the three keys in first.sh or in a file in between
  python3 check-b.py BEFORE B [NOW]     and B, the two signatures with the version below them

BEFORE is the file that checks B on every laptop: first.sh for b, and b for b2. NOW is the one that is
up there today, B has to be newer. Only ssh-keygen is the same as on the laptops, all else is written
a second time, so a mistake in sign.sh or new-key.sh shows here. It ends with 0 when all is right."""

import base64
import datetime
import re
import struct
import subprocess
import sys
import tempfile

KIND = "ssh-mldsa44-ed25519"
HEAD = struct.pack(">I", len(KIND)) + KIND.encode() + struct.pack(">I", 1344)
P, ORDER = 2**255 - 19, 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
failed = 0


def say(good, text):
    global failed
    failed += not good
    print("  right  " if good else "  WRONG  ", text)
    return good


def add(a, b):
    "two points of the curve Ed25519, as x, y and z"
    (x1, y1, z1), (x2, y2, z2) = a, b
    c, d, z = x1 * x2, y1 * y2, z1 * z2
    f, g = (z * z - D * c * d) % P, (z * z + D * c * d) % P
    return z * f * ((x1 + y1) * (x2 + y2) - c - d) % P, z * g * (c + d) % P, f * g % P


def right_order(half):
    "every honest key lies in one group of points. With some of the others anybody can sign"
    y = int.from_bytes(half, "little") % 2**255
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if y >= P or (x * x - square) % P:
        return False
    here, point, k = (0, 1, 1), (x, y, 1), ORDER
    while k:
        here = add(here, point) if k & 1 else here
        point, k = add(point, point), k >> 1
    return x != 0 and here[0] == 0 and here[1] == here[2]


def like_dice(half):
    """The first half are four rows of 256 numbers below 1,024 behind 32 other bytes. About 226 in a row
    are different ones when it was made honestly. When they are zero anybody can sign"""
    bits = int.from_bytes(half[32:], "little")
    numbers = [bits >> 10 * i & 1023 for i in range(1024)]
    return all(len(set(numbers[i : i + 256])) > 150 for i in range(0, 1024, 256))


def without_signatures(text):
    return re.sub(r"(?ms)^-----BEGIN.*?^-----END[^\n]*\n", "", text)


def look(text, name):
    "the keys, the purpose and the places in first.sh or in a file in between"
    keys = re.findall(r"'(ssh-[^']*)'", text)
    halves = []
    for key in keys:
        try:
            kind, letters = key.split(" ")
            blob = base64.b64decode(letters, validate=True)
        except ValueError:
            kind, blob = "", b""
        if len(blob) == len(HEAD) + 1344 and blob.startswith(HEAD) and kind == KIND:
            halves += [blob[len(HEAD) : -32], blob[-32:]]
    say(len(keys) == 3 and len(halves) == 6, f"{name} has three whole keys of the kind {KIND}")
    say(len(set(halves)) == 6, "no half of a key stands there twice")
    good = all(map(like_dice, halves[::2])) and all(map(right_order, halves[1::2]))
    say(good, "none of them is a key that anybody can sign with")
    purposes = set(re.findall(r" -Y verify .* -n second-start(?:-(\d+))? ", text))
    places = re.findall(r"^for place in \S+ (https:.*); do$", text, re.M)
    if not say(
        len(purposes) == 1 and len(places) == 1, f"{name} has one purpose and one line of places"
    ):
        sys.exit("Is that the right file?")
    return keys, int(purposes.pop() or 1), places[0].split()


def version(text, name):
    lines = re.findall(r"^VERSION=.*", text, re.M)
    form = re.fullmatch(r"VERSION=([1-9]\d{0,8}) DATE=(\d{4}-\d\d-\d\d)", "".join(lines))
    try:
        found = form and (int(form[1]), datetime.date.fromisoformat(form[2]))
    except ValueError:  # no such day
        found = None
    if not say(found, f"{name} has one line with a version, {lines}"):
        sys.exit("DO NOT PUT IT UP.")
    return found


def signers(keys, purpose, signature, program):
    "the makers whose signature this is, asked in the words of first.sh"
    found = []
    for n, key in enumerate(keys):
        with tempfile.TemporaryDirectory() as d:
            for file, text in ("k", f"maker {key}\n"), ("x", signature):
                with open(f"{d}/{file}", "w") as f:
                    f.write(text)
            ask = ["ssh-keygen", "-Y", "verify", "-f", "k", "-I", "maker", "-n", purpose, "-s", "x"]
            done = subprocess.run(ask, cwd=d, input=program.encode("latin-1"), capture_output=True)
        found += [n + 1] if done.returncode == 0 else []
    return found


def main(before, b=None, now=None):
    def read(name):
        with open(name, encoding="latin-1", newline="") as f:  # each byte stays what it is
            return f.read()

    print(f"{before}:")
    keys, step, places = look(without_signatures(read(before)), before)
    end = f"/b{step if step > 1 else ''}"
    good = all(x.startswith("https://") and x.endswith(end) for x in places)
    good &= len({x.split("/")[2] for x in places}) == len(places) > 1
    say(good, f"it asks {' '.join(places)} . Is every letter right?")
    if not b:
        return
    print(f"{b}:")
    whole, limit = read(b), re.search(r"\bhead -c (\d+) > w", read(before))
    say(
        limit and len(whole) <= int(limit[1]),
        f"{len(whole)} signs, a laptop takes {limit and limit[1]}",
    )
    seal = r"(-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]+\n-----END SSH SIGNATURE-----\n)"
    parts = re.fullmatch(f"{seal}{seal}(?s:(.*\n))", whole)  # a blank or CR stops an older Linux
    if not say(parts, "two signatures and something below them"):
        return
    purpose = "second-start" + (f"-{step}" if step > 1 else "")
    hashes = [
        b"\0\0\0\6sha512\0" in base64.b64decode(x.split("-----")[2]) for x in (parts[1], parts[2])
    ]
    say(all(hashes), "both signatures are over sha512, an older Linux takes no other")
    found = [signers(keys, purpose, x, parts[3]) for x in (parts[1], parts[2])]
    say(
        all(found) and found[0] != found[1],
        f"signed for {purpose} by two makers, by key {found[0] or 'of nobody'} and {found[1] or 'of nobody'}",
    )
    number, day = version(parts[3], b)
    say(
        day <= datetime.date.today() + datetime.timedelta(1),
        f"version {number} of {day}, no day to come",
    )
    if now:
        old, old_day = version(without_signatures(read(now)), now)
        say(
            number > old and day >= old_day,
            f"newer than the one of now, version {old} of {old_day}",
        )
    if " -Y verify " in parts[3]:
        print("It is a file in between:")
        inside, inner, places = look(parts[3], b)
        say(inner == step + 1, f"every program behind it needs second-start-{inner}")
        say(
            len({x.split("/")[2] for x in places}) == len(places) > 1,
            f"it lies at {' '.join(places)}",
        )
        if now and step == 1:  # the drawer is opened because the daily keys are not good any more
            daily = set(re.findall(r"'(ssh-[^']*)'", without_signatures(read(now))))
            say(not daily & set(inside), f"no daily key of {now} stands in it any more")
    if not failed:
        print(f"It can go up as b{step if step > 1 else ''}.")


if __name__ == "__main__":
    if not 2 <= len(sys.argv) <= 4:
        sys.exit(__doc__)
    try:
        main(*sys.argv[1:])
    except OSError as e:
        sys.exit(f"{e.filename}: {e.strerror}. Is that the right name?")
    if failed:
        end = "DO NOT PUT IT UP" if len(sys.argv) > 2 else "DO NOT SIGN ANYTHING WITH THESE KEYS"
        sys.exit(f"{end}. What stands behind WRONG has to be so and is not.")
