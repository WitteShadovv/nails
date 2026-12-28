"""Tests of the small parts, see small.nix. Everything here is made up."""

import base64
import hashlib
import itertools
import json
import os
import pty
import random
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import traceback

FILES, CERTS, INTERNET, SOURCE = sys.argv[1:5]


def place(name, word):
    "the address of a made-up storage place with its login, as a company would show it"
    login = f"{name}:{word}"
    return f"https://{login}@{name}.repo.example"


FIRST = place("ab12cd34", "made-up-1")
SECOND = place("ef56gh78", "made-up-2")
HOME, OURS = "/home/alice", "/run/second"
SAVE, SETUP = f"{OURS}/busybox sh {OURS}/save.sh", f"{OURS}/busybox sh {OURS}/setup.sh"


# ---- a world of its own: memory over the folders we use, names, services
def sh(command, **more):
    return subprocess.run(command, shell=True, text=True, capture_output=True, **more).stdout


def world():
    subprocess.run("mount --make-rprivate / && ip link set lo up", shell=True, check=True)
    hosts = "127.0.0.1 localhost pub.example pub2.example l1.example l2.example\n"
    hosts += "127.0.0.3 ab12cd34.repo.example\n127.0.0.4 ef56gh78.repo.example\n"
    for folder in "/run", "/home", "/mnt":
        subprocess.run(["mount", "-t", "tmpfs", "t", folder], check=True)
    os.makedirs("/mnt/net")
    os.makedirs(HOME)
    open("/mnt/hosts", "w").write(hosts)
    subprocess.run("mount --bind /mnt/hosts /etc/hosts", shell=True, check=True)
    subprocess.run(["tar", "xzf", f"{FILES}/c", "-C", "/", "run"], check=True)
    for folder in "bin", "my":
        os.mkdir(f"{OURS}/{folder}")
    os.environ.update(
        HOME=HOME,
        CURL_CA_BUNDLE=f"{CERTS}/ca.crt",
        SSL_CERT_FILE=f"{CERTS}/ca.crt",
        PATH=f"/mnt/stubs:{os.environ['PATH']}",
    )
    os.mkdir("/mnt/stubs")
    for key in "key1", "key2", "key3", "stranger":
        shutil.copy(f"{FILES}/{key}", f"/mnt/{key}")
        os.chmod(f"/mnt/{key}", 0o600)
    stub("nmcli", "echo wifi:connected:Home")  # the net is there
    stub("loadkeys", "true")
    open(f"{OURS}/keyboards", "w").write("de fr\n")
    subprocess.Popen([sys.executable, "-I", INTERNET, "/mnt/net", CERTS, "127.0.0.1", "443"])
    time.sleep(1)


def stub(name, body):
    open(f"/mnt/stubs/{name}", "w").write(f"#!/usr/bin/env bash\n{body}\n")
    os.chmod(f"/mnt/stubs/{name}", 0o755)


server = {}


def place(number, *more, on=True, account=True):
    "a storage place. on: it answers. account: name and password are taken"
    if number in server:
        server[number].kill()
        server.pop(number).wait()
    if not on:
        return
    name = ("ab12cd34", "ef56gh78")[number - 1]
    digest = base64.b64encode(hashlib.sha1(f"made-up-{number}".encode()).digest()).decode()
    open(f"/mnt/users{number}", "w").write(f"{name}:{{SHA}}{digest}\n" if account else "")
    server[number] = subprocess.Popen(
        ["rest-server", "--path", f"/mnt/place{number}", "--htpasswd-file", f"/mnt/users{number}"]
        + ["--listen", f"127.0.0.{number + 2}:443", "--tls", "--tls-cert", f"{CERTS}/cert.pem"]
        + ["--tls-key", f"{CERTS}/key.pem", *more],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.6)


def link_service(name, up):
    if up and os.path.exists(f"/mnt/net/{name}.down"):
        os.remove(f"/mnt/net/{name}.down")
    if not up:
        open(f"/mnt/net/{name}.down", "w").close()


def fresh():
    "nobody has set anything up yet"
    for number in 1, 2:
        place(number, on=False)
        shutil.rmtree(f"/mnt/place{number}", ignore_errors=True)
        place(number)
    for name in "l1", "l2":
        link_service(name, True)
        if os.path.exists(f"/mnt/net/{name}.json"):
            os.remove(f"/mnt/net/{name}.json")
    shutil.rmtree(f"{OURS}/my")
    os.mkdir(f"{OURS}/my")
    open(f"{OURS}/my/key", "w").close()
    empty_home()
    write("f", "hello")


def empty_home():
    sh(f"mount -o remount,size=4G /home; find {HOME} -mindepth 1 -delete")


def write(name, text):
    open(f"{HOME}/{name}", "w").write(text + "\n")


def big(name, megabytes):
    open(f"{HOME}/{name}", "wb").write(os.urandom(int(megabytes * 1e6)))


def saves(number=1):
    return len(os.listdir(f"/mnt/place{number}/snapshots"))


def pieces(number=1):
    "the pieces that hold files at a place, the biggest one last"
    found = [os.path.join(r, f) for r, _, fs in os.walk(f"/mnt/place{number}/data") for f in fs]
    return sorted(found, key=os.path.getsize)


# ---- a person at a terminal
def terminal(command, steps=(), limit=90, plug=None, until=None):
    """Runs a command in a terminal of its own and answers what it asks: steps are (text, answer).
    plug: so many seconds after the last answer everything in this terminal is ended at once."""
    child, file = pty.fork()
    if child == 0:
        os.chdir(HOME)
        os.execvp(f"{OURS}/busybox", ["sh", "-c", command])
    text, looked, steps = "", 0, list(steps)
    end, last = time.time() + limit, time.time()
    while time.time() < end:
        if select.select([file], [], [], 0.02)[0]:
            try:
                text += os.read(file, 65536).decode(errors="replace")
            except OSError:
                break
        if steps and re.search(steps[0][0], text[looked:]):
            time.sleep(0.25)
            answer = steps.pop(0)[1]
            looked = len(text)
            os.write(file, ((answer(text) if callable(answer) else answer) + "\n").encode())
            last = time.time()
        if plug is not None and not steps and time.time() - last > plug:
            break
        if until and until in text:
            break
    subprocess.run(["pkill", "-9", "-s", str(child)])
    os.waitpid(child, 0)
    os.close(file)
    return text.replace("\r", "")


words = []


FIVE = r"\n +([a-z]+(?:-[a-z]+){4})\r?\n"
DRAW, TYPE = "Enter takes these five", "Your five words:"


def slip(text):
    words[:] = re.findall(FIVE, text)[-1].split("-")
    return ""


def type_words():
    return [(TYPE, lambda _: "-".join(words))]


def addresses(first, second=""):
    return [("The address:", f"rest:{first}"), ("second address", second and f"rest:{second}")]


def setup(*where):
    fresh()
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(*where)])
    assert "Done." in text, text[-600:]


def last(*steps, limit=120, env=""):
    "the end of an evening, gives what stands on the last screen"
    text = terminal(f"{env} {SAVE} last", [*steps, ("when you have read this", "")], limit)
    return " ".join(text.split("\033[2J\033[H")[-1].split())


def as_person(order, *steps, limit=60):
    "a save without the rights of root, who may read every file"
    text = terminal(f"setpriv --bounding-set=-all --inh-caps=-all {SAVE} {order}", steps, limit)
    return " ".join(text.split("\033[2J\033[H")[-1].split())


def need(part, text):
    assert part in text, f"no '{part}' in: {text[-600:]}"


def evening(steps=None, limit=90, name="root"):
    """The screen before the login. The files it brings become the home. What before-login.sh does
    in the home before and after it is taken from there."""
    empty_home()
    part = open(f"{SOURCE}/second/before-login.sh").read()
    before = re.search(r'^mkdir -p "\$home.*', part, re.M)[0]
    after = part[part.index("|| exit 1") + 9 : part.index("chmod 700")]
    head = f". {OURS}/common.sh; home={HOME} person=root; "
    print(sh(f"{OURS}/busybox sh -euc '{head}{before}' 2>&1"), end="")
    steps = [*(steps or type_words()), ("Look at the date", "")]
    text = terminal(f"{OURS}/busybox sh {OURS}/screen.sh {HOME} {name}", steps, limit)
    if "Look at the date" in text:
        code = sh(f"{OURS}/busybox sh -euc '{head}{after}' 2>&1; echo rc=$?")
        assert code == "rc=0\n", code
    return text


def text_of(name="f"):
    return open(f"{HOME}/{name}").read().strip() if os.path.exists(f"{HOME}/{name}") else None


def restic(command, where=FIRST):
    key = re.search(r"key='([^']*)'", open(f"{OURS}/my/key").read())[1]
    env = f"RESTIC_REPOSITORY=rest:{where} RESTIC_PASSWORD={key}"
    return sh(f"{env} {OURS}/restic -q --no-cache {command} 2>&1; echo rc=$?")


# ---- the tests
def test_words_and_links():
    "only the right words open a link, and a silent or changed service is told apart"
    fresh()
    head = f". {OURS}/common.sh; . {OURS}/words.sh; salt=alice; "
    head += "derive tulip-agency-gullible-unusual-ajar; "

    def ask(rest):
        return sh(f"{OURS}/busybox sh -c '{head}{rest}'").split()

    find = 'find_places; echo $? $number "$places" changed=$changed silent=$no_answer'
    assert ask(find)[:2] == ["1", "0"]
    assert ask(f'at 1; put_links "{FIRST}"; echo $?') == ["0"]
    assert ask(find)[:3] == ["0", "1", FIRST]
    twice = f'put_links "{FIRST} {SECOND}"; ' * 2
    assert ask(f"at 2; {twice} echo $?") == ["0"]
    assert ask(find)[:4] == ["0", "2", FIRST, SECOND]
    links = json.load(open("/mnt/net/l1.json"))
    assert {len(x) for x in links.values()} == {len("https://example.com/") + 276}, "one length"
    assert ask(f"derive tulip-agency-gullible-ajar-unusual; {find}")[:2] == ["1", "0"]
    link_service("l1", False)
    assert ask(find)[:2] == ["0", "2"] and ask(find).count("l1.example") == 1
    link_service("l2", False)
    assert ask(find)[0] == "2"
    link_service("l1", True)
    link_service("l2", True)
    for name in "l1", "l2":
        changed = {k: v[:40] + ("0" if v[40] != "0" else "1") + v[41:] for k, v in links.items()}
        json.dump(changed, open(f"/mnt/net/{name}.json", "w"))
    assert ask(find)[0] == "1" and "changed=1" in ask(find)


def test_setup_and_next_evening():
    "the words alone bring the files back, and the date of the last screen is the one of the next"
    setup(FIRST)
    write("f", "work")
    said = last()
    date = re.search(r"Saved: (.*?\d\d:\d\d)\.", said)[1]
    blanks = " ".join(words).upper()
    text = evening([(TYPE, "tulip-zzz-ajar"), ("the list: zzz", "K"), ("Keyboard: fr", blanks)])
    assert text_of() == "work", text[-500:]
    assert f"Last saved: {date}." in text, (date, text[-300:])
    shown = text.split("\033[2J\033[H")[-1]
    assert "Right words" in shown and TYPE not in shown, "the words are gone from the screen"
    assert shown.index("Last saved") < shown.index("press Enter"), "the date waits for a reader"
    text = evening([(TYPE, "tulip-agency-gullible-unusual-ajar"), ("open nothing", "x")])
    assert "Switching off" in text and text_of() is None


def test_normal_files_stay_out():
    setup(FIRST)
    os.mkdir(f"{HOME}/Normal files")
    write("Normal files/secret-of-the-day", "normal")
    need("Given up", last(("Normal files would go along", "off")))
    shutil.rmtree(f"{HOME}/Normal files")
    os.mkdir(f"{HOME}/Normal files")
    sh(f"mount --bind /etc '{HOME}/Normal files'")
    need("Saved:", last())
    sh(f"umount '{HOME}/Normal files'")
    assert "hosts" not in restic("ls latest") and "/f\n" in restic("ls latest")


def test_full_place():
    "old saves go when the place is full"
    setup(FIRST)
    for i in range(3):
        big("big", 5)
        need("Saved:", last())
    size = int(sh("du -sb /mnt/place1").split()[0])
    place(1, "--max-size", str(size + 2_000_000))
    big("big", 6)
    write("f", "newest")
    need("Saved:", last())
    assert saves() == 2, saves()
    evening()
    assert text_of() == "newest"
    big("big", 60)
    assert "is full, and deleting your old saves did not help" in terminal(
        f"{SAVE} last", [("NOT SAVED", "off")]
    )


def test_full_memory():
    "programs that fill / and /tmp do not stop the saving"
    setup(FIRST)
    before = saves()
    sh("mount -t tmpfs -o size=2M t /tmp; dd if=/dev/zero of=/tmp/fill bs=1M")
    assert sh("stat -f -c %a /tmp").strip() == "0"
    big("big", 20)
    text = terminal(f"{SAVE} last", [("NOT SAVED", "off")])
    sh("umount /tmp")
    assert "Saved:" in text and saves() == before + 1, text[-500:]
    assert "rc=0" in restic("check")


def test_full_home():
    "a hidden home without any room is saved like every other one"
    setup(FIRST)
    write("f", "work")
    sh(f"mount -o remount,size=40M /home; dd if=/dev/urandom of={HOME}/fill bs=1M")
    assert sh("stat -f -c %a /home").strip() == "0"
    assert re.search(r"Saved: \w+day .*\d\d:\d\d\.", last())
    text = evening()
    assert text_of() == "work", text[-500:]


def test_quota_in_a_name():
    "only the place itself says that it is full, not the name of a file"
    setup(FIRST)
    os.makedirs(f"{HOME}/QuotaManager")
    for i in range(4):
        write("f", f"text {i}")
        need("Saved:", last())
    before = saves()
    os.chmod(f"{HOME}/QuotaManager", 0)
    text = as_person("last", ("when you have read this", ""))
    assert "Saved:" in text and "allowed to read them: QuotaManager" in text, text[-600:]
    assert saves() == before + 1, (before, saves())
    # a place that goes away while a file with this name is sent
    os.rmdir(f"{HOME}/QuotaManager")
    big("quota", 200)
    before = saves()

    def stop():
        while "quota" not in open(f"{OURS}/my/said").read():
            time.sleep(0.05)
        place(1, on=False)

    threading.Thread(target=stop, daemon=True).start()
    timer = threading.Timer(45, lambda: place(1))
    timer.start()
    text = last(limit=150)
    timer.join()
    assert "Saved:" in text and saves() == before + 1, (before, saves(), text[-500:])


def test_not_readable():
    "a file that can not be saved is named during the evening and on the last screen"
    setup(FIRST)
    write("made with sudo", "x")
    write("f", "work")
    os.chmod(f"{HOME}/made with sudo", 0)
    text = as_person("once")
    assert "NOT SAVED" in text and "made with sudo" in text, text
    text = as_person("last", ("when you have read this", ""))
    assert "Saved:" in text and "made with sudo" in text, text[-500:]


def test_links_in_the_home():
    "what the person makes of .config and of a folder setup stays as it is"
    setup(FIRST)
    os.makedirs(f"{HOME}/dotfiles")
    os.makedirs(f"{HOME}/setup")
    os.symlink("dotfiles", f"{HOME}/.config")
    need("Saved:", last())
    text = evening(limit=40)
    assert text_of() == "hello" and os.path.islink(f"{HOME}/.config"), text[-500:]


def test_holes_and_caches():
    "a file with a hole stays small, and only the .cache at the top of the home stays out"
    setup(FIRST)
    with open(f"{HOME}/disk of a virtual computer", "wb") as file:
        file.write(b"boot")
        file.truncate(400_000_000)
    for folder in ".cache", "work/.cache":
        os.makedirs(f"{HOME}/{folder}")
        write(f"{folder}/f", "x")
    need("Saved:", last())
    text = evening()
    file = os.stat(f"{HOME}/disk of a virtual computer")
    assert file.st_size == 400_000_000 and file.st_blocks * 512 < 9_000_000, (file, text[-500:])
    assert text_of("work/.cache/f") == "x" and not os.path.exists(f"{HOME}/.cache/f")


def test_somebody_was_there_first():
    "a service of the normal system made a folder where the save has a link"
    setup(FIRST)
    os.makedirs(f"{HOME}/dotfiles")
    os.symlink("dotfiles", f"{HOME}/.config")
    need("Saved:", last())
    empty_home()
    os.makedirs(f"{HOME}/.config/sync")
    write(".config/sync/list", "x")
    steps = [*type_words(), ("Look at the date|save before this one", "x")]
    text = terminal(f"{OURS}/busybox sh {OURS}/screen.sh {HOME} root", steps)
    assert "Here they are" in text and os.path.islink(f"{HOME}/.config"), text[-500:]


def test_forgotten_setup():
    "who types new and forgets the setup is told so every five minutes"
    fresh()
    need("Nothing is saved yet. Open a terminal and type: sh /run/setup", as_person("once"))


def test_one_link_service():
    "a link service that was silent in the setup gets the link in the next evening"
    fresh()
    link_service("l2", False)
    steps = [(DRAW, slip), *type_words(), *addresses(FIRST), ("type  one", "one")]
    text = terminal(SETUP, steps, 90)
    assert "Done." in text, text[-500:]
    need("Saved:", last())
    link_service("l2", True)
    evening()
    time.sleep(1)
    link_service("l1", False)
    text = evening()
    assert text_of() == "hello" and "l1.example does not answer" in text, text[-500:]
    link_service("l1", True)


def test_older_save():
    "when the newest save does not come, the one before it does"
    setup(FIRST)
    for i in range(3):
        write("f", f"text {i}")
        big(f"big{i}", 3)
        need("Saved:", last())
        time.sleep(1)
    late = [x for x in sorted(pieces(), key=os.path.getmtime) if os.path.getsize(x) > 1e6]
    for x in late[-2:]:  # the big files of the two newest saves are lost at the place
        os.remove(x)
    back = [("save before this one", "old")]
    text = evening([*type_words(), *back * 2])
    assert text_of() == "text 0" and not os.path.exists(f"{HOME}/big1"), (text_of(), text[-600:])
    os.rename("/mnt/place1/data", "/mnt/place1/away")
    text = evening([*type_words(), *back * saves(), ("no older save", "x")])
    assert "Switching off" in text and text_of() is None, text[-600:]
    os.rename("/mnt/place1/away", "/mnt/place1/data")
    evening([*type_words(), *back * 2])
    write("f", "after it")
    need("Saved:", last())
    evening()
    assert text_of() == "after it", "the next save is the newest again"


def test_other_login_name():
    "a new laptop with another login name"
    setup(FIRST)
    steps = [*type_words(), ("Was your login name another", "login"), ("login name in", "root")]
    text = evening([*steps, *type_words()], name="bob")
    assert text_of() == "hello", text[-500:]
    assert "salt='root'" in open(f"{OURS}/my/key").read()
    text = terminal(f"{SETUP} move", [*type_words(), *addresses(SECOND)])
    assert "Done." in text, text[-500:]


def test_wrong_keys():
    "four words are told, Ctrl D ends nothing, too little memory is no wrong word"
    setup(FIRST)
    four = "-".join(words[:4])
    text = evening([(TYPE, "\x04"), (TYPE, four), ("are not five", ""), *type_words()])
    assert text_of() == "hello", text[-500:]
    os.rename(f"{OURS}/argon2", f"{OURS}/real")
    body = f"[ -e /mnt/failed ] || {{ touch /mnt/failed; exit 1; }}; exec {OURS}/real \"$@\""
    open(f"{OURS}/argon2", "w").write(f"#!{OURS}/busybox sh\n{body}\n")
    os.chmod(f"{OURS}/argon2", 0o755)
    text = evening([*type_words(), ("too little free memory", "")])
    os.rename(f"{OURS}/real", f"{OURS}/argon2")
    assert text_of() == "hello", text[-500:]


def test_way_out_of_the_setup():
    "a silent place or silent link services never hold anybody in the setup"
    fresh()
    gone = lambda _: place(1, on=False) or ""  # noqa: E731
    steps = [(DRAW, slip), *type_words(), ("The address:", f"rest:{FIRST}")]
    text = terminal(SETUP, [*steps, ("second address", gone), ("NOT SAVED", "x")])
    assert "Throw the slip away" in text and "Done" not in text, text[-500:]
    assert open(f"{OURS}/my/key").read() == ""
    setup(FIRST)
    link_service("l1", False)
    link_service("l2", False)
    text = terminal(f"{SETUP} move", type_words(), limit=60)
    assert "services are silent" in text and "open nothing" not in text, text[-500:]
    text = terminal(f"{SETUP} last", limit=30)
    assert "switches itself off" not in text and "setup is done" in text, text[-500:]


def test_time_of_the_clock():
    "the date is the one of the clock of the laptop, also in the second round"
    os.environ["TZ"] = "ABC-9"
    setup(FIRST)
    place(1, on=False)
    threading.Timer(15, lambda: place(1)).start()
    said = last()
    now = sh("date +%H")
    del os.environ["TZ"]
    assert re.search(rf"Saved: .* {now.strip()}:\d\d\.", said), (now, said)
    zones = restic("snapshots --json")
    assert "+09:00" not in zones, "the place does not learn where the laptop is"


def test_pulled_plug():
    "whenever the plug is pulled, the last whole save opens and the next one works"
    setup(FIRST)
    whole = "hello"
    for i in range(12):
        big("big", random.choice([0.02, 3, 15]))
        write("f", f"text {i}")
        plug = random.random() * 3
        text = terminal(f"{SAVE} once; echo ALL; {SAVE} once; echo DONE", limit=40, plug=plug)
        evening()
        possible = [f"text {i}"] if "ALL" in text else [whole, f"text {i}"]
        assert text_of() in possible, (i, plug, text_of(), whole)
        whole = text_of()
    need("Saved:", last())
    assert "rc=0" in restic("check")


def test_missing_piece():
    "it says Saved only when the whole save is there, and heals a hole"
    setup(FIRST)
    big("big", 6)
    last()
    os.remove(pieces()[-1])
    write("f", "newest")
    need("Saved:", last())
    evening()
    assert text_of() == "newest" and os.path.getsize(f"{HOME}/big") == 6_000_000


def test_two_places():
    "the other one is enough when the first closes the account or has lost a piece"
    fresh()
    steps = [(DRAW, slip), *type_words(), *addresses(FIRST, FIRST)]
    text = terminal(SETUP, [*steps, ("the same place again", f"rest:{SECOND}")])
    assert "Done." in text
    big("big", 6)
    write("f", "both")
    assert "Only in one" not in last()
    os.remove(pieces()[-1])
    text = evening([*type_words(), ("does not give all your files", "")])
    assert text_of() == "both", text[-500:]
    place(1, account=False)
    text = evening()
    assert text_of() == "both" and "does not answer: ab12cd34.repo.example" in text
    write("f", "second")
    need("Only in one of your two places. ab12cd34.repo.example says no (401)", last())
    place(1)
    evening()
    assert text_of() == "second", "the newest save counts"


def test_broken_setup_and_move():
    "stopped in the middle, the last save finishes the way to the files or says that it can't"
    fresh()
    link_service("l1", False)
    link_service("l2", False)
    steps = [(DRAW, slip), *type_words(), *addresses(FIRST)]
    terminal(SETUP, steps, until="NOT SAVED YET")
    write("f", "after the window was closed")
    link_service("l1", True)
    link_service("l2", True)
    need("Saved:", last())
    evening()
    assert text_of() == "after the window was closed"

    link_service("l2", False)
    move = [*type_words(), *addresses(SECOND)]
    terminal(f"{SETUP} move", move, until="NOT SAVED YET")
    write("f", "after the move")
    link_service("l2", True)
    place(2, on=False)
    need("Given up", last(("Only the old place has it", "off")))
    place(2)
    need("Saved:", last())
    evening()
    assert text_of() == "after the move"
    assert "number=2" in open(f"{OURS}/my/key").read()

    write("f", "both moves")
    text = terminal(f"{SETUP} move", [*type_words(), *addresses(FIRST)], limit=60)
    assert "Done." in text, "back to the first company, its old files are ours"
    evening()
    assert text_of() == "both moves" and "number=3" in open(f"{OURS}/my/key").read()


def test_clock_ahead():
    "an evening with a wrong clock does not hide the later ones"
    setup(FIRST)
    ahead = int(time.time()) + 2 * 86400
    write(".saved", f"in two days\n{ahead}")
    when = sh(f"date -u -d @{ahead} '+%F %T'").strip()
    assert "rc=0" in restic(f"backup --host home --time '{when}' {HOME}/.saved")
    write("f", "clock right again")
    need("Saved:", last())
    evening()
    assert text_of() == "clock right again"


def test_silent_place():
    "silent while it saves: progress is shown and the date is right. While it fetches: a word"
    setup(FIRST)
    big("big", 300)

    def breathe():
        while int(sh("du -sm /mnt/place1/data").split()[0]) < 20:
            time.sleep(0.01)
        for _ in range(14):
            server[1].send_signal(signal.SIGSTOP)
            time.sleep(5)
            server[1].send_signal(signal.SIGCONT)
            time.sleep(0.03)

    threading.Thread(target=breathe, daemon=True).start()
    begin, before = time.time(), saves()
    text = terminal(f"{SAVE} last", limit=200)
    assert "Saved:" in text, text[-500:]
    sent = [int(x) for x in re.findall(r"(\d+) MB are sent", text)]
    assert sent[-1] > 100 and sent == sorted(sent) and len(sent) > 30, sent
    assert time.time() - begin > 60 and saves() == before + 2, (time.time() - begin, saves())
    saved = int(open(f"{HOME}/.saved").read().split("\n")[1])
    assert time.time() - saved < 30, "the date is the one of the end"

    def freeze():
        while not os.path.exists(f"{HOME}/big"):
            time.sleep(0.002)
        server[1].send_signal(signal.SIGSTOP)

    empty_home()
    threading.Thread(target=freeze, daemon=True).start()

    def awake(_):
        server[1].send_signal(signal.SIGCONT)
        return ""

    text = evening([*type_words(), ("can't be reached. Nothing is lost", awake)], limit=150)
    assert "Here they are" in text and os.path.getsize(f"{HOME}/big") == 300_000_000, text[-500:]


def test_stop_while_the_files_come():
    "x and Enter end it at once"
    setup(FIRST)
    big("big", 300)
    need("Saved:", last())

    def slow():  # a pause of the place, so that the files are not there before the x
        while not os.path.exists(f"{HOME}/big"):
            time.sleep(0.002)
        server[1].send_signal(signal.SIGSTOP)
        time.sleep(12)
        server[1].send_signal(signal.SIGCONT)

    empty_home()
    threading.Thread(target=slow, daemon=True).start()
    text = evening([*type_words(), ("MB are here. x and Enter", "x")])
    assert "Switching off" in text and "Here they are" not in text, text[-500:]

# ---- the public line and the first file
RAN = "/run/ran"  # here every program of these tests notes that it ran


def seal(text, key, purpose="second-start"):
    command = ["ssh-keygen", "-q", "-Y", "sign", "-f", f"/mnt/{key}", "-n", purpose]
    return subprocess.run(command, input=text, text=True, capture_output=True, check=True).stdout


def sign(text, *keys, purpose="second-start"):
    "what the makers do with every version: two signatures and the program below them"
    return "".join(seal(text, k, purpose) for k in keys or ("key1", "key2")) + text


def usb_key():
    """A key that lives in a small USB key, and a function that signs with it. Built by hand the way
    such a stick does it, because the computer has none."""
    sh("cd /mnt && openssl genpkey -algorithm ed25519 -out usb")
    public = subprocess.run(
        "openssl pkey -in /mnt/usb -pubout -outform DER", shell=True, capture_output=True
    ).stdout[-32:]

    def pack(*parts):
        return b"".join(struct.pack(">I", len(x)) + x for x in parts)

    kind, app = b"sk-ssh-ed25519@openssh.com", b"ssh:"
    key = pack(kind, public, app)

    def seal(text):
        what = pack(b"second-start", b"", b"sha512")
        data = b"SSHSIG" + what + pack(hashlib.sha512(text.encode()).digest())
        touched = b"\x01" + struct.pack(">I", 5)
        open("/mnt/m", "wb").write(
            hashlib.sha256(app).digest() + touched + hashlib.sha256(data).digest()
        )
        command = "openssl pkeyutl -sign -inkey /mnt/usb -rawin -in /mnt/m"
        raw = subprocess.run(command, shell=True, capture_output=True, check=True).stdout
        whole = b"SSHSIG" + struct.pack(">I", 1) + pack(key) + what
        whole = base64.encodebytes(whole + pack(pack(kind, raw) + touched)).decode()
        frame = "-----%s SSH SIGNATURE-----\n"
        return frame % "BEGIN" + whole + frame % "END"

    return f"{kind.decode()} {base64.b64encode(key).decode()}", seal


def number_of(text):
    return hashlib.blake2b(text.encode(), digest_size=10).hexdigest()


def with_number(text):
    "the same file with an end that gives it a number, as the tool of the maker does it"
    tries = (f"{text}# {n}\n" for n in itertools.count())
    return next(x for x in tries if re.fullmatch(r"1\d{19}", number_of(x)))


LINE = open(f"{FILES}/line").read().strip()
NUMBER = LINE.split("\n")[2][-20:]
OTHER = LINE.replace("l1.example", "l2.example")  # the same number at another link service
WEAK = LINE.replace("./`b2sum 1* -l80`", "1*")  # the same without any check
FIRST_FILE = open(f"{FILES}/a").read()


def net(gone=(), endless=(), silent=(), **files):
    "what lies on the net: a, b, or pub2_b when the second place has another one"
    sh("cd /mnt/net && rm -rf a b c pub pub2 l1 *.down *.endless *.silent stranger")
    for kind, hosts in ("endless", endless), ("silent", silent):
        for host in hosts:
            open(f"/mnt/net/{host}.{kind}", "w").close()
    for name, text in ({"a": FIRST_FILE} | files).items():
        file = f"/mnt/net/{name.replace('_', '/')}"
        os.makedirs(os.path.dirname(file), exist_ok=True)
        open(file, "w").write(text)
    for host in gone:
        link_service(host, False)


def type_line(shell, line, limit=90):
    "gives what ran, what is left in /run and what stood on the screen"
    if os.path.exists(RAN):
        os.remove(RAN)
    before = set(os.listdir("/run"))
    plain = {"bash": ["--norc", "--noprofile", "-i"], "zsh": ["-f", "-i"]}[shell]
    done = subprocess.run(
        [shell, *plain], input=line + "\n", cwd=HOME, text=True, errors="replace",
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=limit,
    )  # fmt: skip
    ran = open(RAN).read().split() if os.path.exists(RAN) else []
    return ran, set(os.listdir("/run")) - before - {"ran"}, done.stdout


def test_number():
    "the number of the first file never changes, and it stands in the README"
    fixed = "16201728133418142010"
    assert number_of(open(f"{SOURCE}/first.sh").read()) == fixed, "first.sh may never change"
    assert fixed in open(f"{SOURCE}/README.md").read()
    assert re.fullmatch(r"1\d{19}", NUMBER) and NUMBER == number_of(FIRST_FILE)


def test_first_file():
    "only what two of the three keys have signed runs, from any place, and /run is empty again"
    one, two = (f"echo {x} >> {RAN}\n" for x in ("one", "two"))
    bad, good = f"echo stranger >> {RAN}\n", sign(one)
    page = "<html><title>404</title>Not here</html>\n"
    both, line = ("pub", "pub2"), LINE
    usb, usb_seal = usb_key()
    with_usb = with_number(re.sub("'ssh-ed25519 [^']*'", f"'{usb}'", FIRST_FILE, count=1))
    usb_line = LINE.replace(NUMBER, number_of(with_usb))
    old = seal(one, "key2")
    cases = [
        ("genuine", line, {"b": good}, "one"),
        ("a new version, the same line", line, {"b": sign(two)}, "two"),
        ("LOSS: the old genuine one again", line, {"b": good}, "one"),
        ("the second key is lost", line, {"b": sign(one, "key1", "key3")}, "one"),
        ("the first key is lost", line, {"b": sign(one, "key3", "key2")}, "one"),
        ("one stolen key", line, {"b": sign(bad, "key1")}, ""),
        ("one stolen key signs twice", line, {"b": sign(bad, "key3", "key3")}, ""),
        ("one stolen key and a stranger", line, {"b": sign(bad, "stranger", "key1")}, ""),
        ("one stolen key, an old signature", line, {"b": seal(bad, "key1") + old + bad}, ""),
        ("the same turned round", line, {"b": old + seal(bad, "key1") + bad}, ""),
        ("not signed", line, {"b": bad}, ""),
        ("signed by a stranger", line, {"b": sign(bad, "stranger", "stranger")}, ""),
        ("signed for something else", line, {"b": sign(one, purpose="file")}, ""),
        ("changed", line, {"b": good.replace("echo one", "echo stranger")}, ""),
        ("something before it", line, {"b": bad + good}, ""),
        ("something between", line, {"b": seal(one, "key1") + bad + old + one}, ""),
        ("something behind it", line, {"b": good + bad}, ""),
        ("three signatures", line, {"b": seal(bad, "stranger") + good}, ""),
        ("cut short", line, {"b": good[:-6]}, ""),
        ("cut in the signature", line, {"b": good[:150]}, ""),
        ("empty", line, {"b": ""}, ""),
        ("error page", line, {"b": page}, ""),
        ("not there", line, {}, ""),
        ("too big", line, {"b": sign("#" * 100000 + "\n" + one)}, ""),
        ("first place gone", OTHER, {"b": good, "gone": ["pub"]}, "one"),
        ("LOSS: that of the first file gone", line, {"b": good, "gone": ["pub"]}, ""),
        ("first link service gone", OTHER, {"b": good, "gone": ["l1"]}, "one"),
        ("error page at the first place", line, {"b": good, "pub_b": page}, "one"),
        ("a stranger at the first place", line, {"b": good, "pub_b": sign(bad, "key1")}, "one"),
        ("the first place never stops", OTHER, {"b": good, "endless": ["pub"]}, "one"),
        ("the first place says nothing", OTHER, {"b": good, "silent": ["pub"]}, "one"),
        ("LOSS: everything gone", OTHER, {"b": good, "gone": both}, ""),
        ("no program at one place, the other gone", line, {"gone": ["pub2"]}, ""),
        ("a stranger's first file", line, {"a": bad, "b": good}, ""),
        ("cut first file", line, {"a": FIRST_FILE[:700], "b": good}, ""),
        ("error page as first file", line, {"a": page, "b": good}, ""),
        ("a USB key", usb_line, {"a": with_usb, "b": usb_seal(one) + old + one}, "one"),
        ("a stolen USB key", usb_line, {"a": with_usb, "b": usb_seal(bad) * 2 + bad}, ""),
        ("a USB key, changed", usb_line, {"a": with_usb, "b": usb_seal(one) + old + bad}, ""),
    ]
    empty_home()
    # the last word is what "sh" is: that of NixOS, Fedora and Arch, and that of Debian and Ubuntu
    for shell, inner in ("bash", "bash"), ("bash", "dash"), ("zsh", "bash"):
        stub("sh", f'exec -a sh {inner} "$@"')
        net(a=bad)
        assert type_line(shell, WEAK)[0] == ["stranger"], "this test sees a stranger who runs"
        sh(f"rm /run/{NUMBER}")
        for name, command, files, right in cases:
            net(**files)
            begin = time.time()
            ran, left, text = type_line(shell, command)
            wait = time.time() - begin
            assert wait < 15 or ("nothing" in name and 19 < wait < 35), f"{name} took {wait:.0f} s"
            print(f"   {shell}, sh is {inner}, {name}: ran {ran or 'nothing'}, left {left or ''}")
            assert ran == right.split(), (shell, name, ran, text)
            if files.get("a", FIRST_FILE)[:20] != FIRST_FILE[:20] or "cut first" in name:
                assert left == {NUMBER}, left  # nobody is there to clean up, only memory holds it
                sh(f"rm /run/{NUMBER}")
            else:
                assert not left and os.listdir(HOME) == [], (shell, name, left)
                told = "Try again later" in text and "second place" in text
                assert right or told or "LOSS" in name, text
    os.remove("/mnt/stubs/sh")
    net()


def test_signing():
    "the tool of the maker signs each number once, and what it makes is what the first file wants"
    tool = f"sh {SOURCE}/maker/sign.sh"
    os.makedirs("/mnt/signing", exist_ok=True)

    def version(number):
        text = f"VERSION={number} DATE=2027-01-01\necho one >> {RAN}\n"
        open("/mnt/signing/program", "w").write(text)

    def signs(key):
        return sh(f"cd /mnt/signing; {tool} /mnt/{key} program > {key}.sig; echo $?") == "0\n"

    version(4)
    assert signs("key1") and signs("key2")
    net(b=sh("cd /mnt/signing; cat key1.sig key2.sig program"))
    assert type_line("bash", LINE)[0] == ["one"]
    assert not signs("key1"), "the same number again"
    version(3)
    assert not signs("key1") and open("/mnt/signing/key1.sig").read() == "", "a lower one"
    assert signs("key3"), "each key has numbers of its own"
    version(5)
    assert signs("key1")
    version("")
    assert not signs("key1"), "no number at all"
    net()


def test_tools():
    "the big file comes from the first place that has the right one"
    start = open(f"{SOURCE}/start.sh").read()
    part = start[start.index("  whole() {") : start.index("  tar xzf tools")]
    good = "tools\n" * 9
    head = f"FINGERPRINT={hashlib.sha256(good.encode()).hexdigest()} SIZE={len(good)}"
    head += "; TOOLS='https://pub.example/c https://pub2.example/c'; no() { echo no; exit; }"
    cases = [
        ({"c": good}, "came"),
        ({"c": good, "gone": ["pub"]}, "came"),
        ({"c": good, "pub_c": good.replace("t", "x")}, "came"),
        ({"c": good, "pub_c": good[:-9]}, "came"),
        ({"c": good, "endless": ["pub"]}, "came"),
        ({"c": good, "silent": ["pub"]}, "came"),
        ({"c": good.replace("t", "x")}, "no"),
        ({"c": good, "gone": ["pub", "pub2"]}, "no"),
    ]
    for files, right in cases:
        net(**files)
        open("/mnt/fetch", "w").write(f"{head}\n{part}\necho came")
        begin = time.time()
        said = sh(f"mkdir -p /mnt/t && cd /mnt/t && rm -f tools; {OURS}/busybox sh /mnt/fetch 2>&1")
        assert said == right + "\n", (files.keys(), said)
        assert time.time() - begin < 40, "a silent place is left after 20 seconds"
    net()


def slips(line):
    "every sign left out, typed twice, swapped, with a neighbour in its place or the wrong Shift"
    rows = "`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./"
    above = "~!@#$%^&*()_+", "QWERTYUIOP{}|", 'ASDFGHJKL:"', "ZXCVBNM<>?"
    found = {}
    for i, sign in enumerate(line):
        start, end = line[:i], line[i + 1 :]
        found |= {start + end: f"no {sign} at {i}", start + sign * 2 + end: f"twice {sign} at {i}"}
        if end:
            found[start + end[0] + sign + end[1:]] = f"{sign}{end[0]} swapped at {i}"
        for here, other in [*zip(rows, above), *zip(above, rows)]:
            at = here.find(sign)
            for near in [*here[max(at - 1, 0) : at + 2], *other[at : at + 1]] if at >= 0 else []:
                found[start + near + end] = f"{near} for {sign} at {i}"
    found.pop(line, None)
    return found


def test_slips():
    "no slip of one key runs a stranger's file, whatever stands on the net"
    # the number of the stranger's file begins with 1 too
    good, bad = f"echo one >> {RAN}\n", with_number(f"echo stranger >> {RAN}\n")
    wrong = slips(LINE)
    start, end = LINE.rsplit("\n", 1)  # and every sign there is, wrong or too much, in the last line
    more = {
        f"{start}\n{end[:i]}{chr(sign)}{end[k:]}": f"{chr(sign)} at {i} of the last line"
        for sign in range(32, 127)
        for i in range(len(end) + 1)
        for k in (i, i + 1)
    }
    more.pop(LINE, None)
    jobs = [(s, x) for s in ("bash", "zsh") for x in wrong]
    many = 5

    def work(part):  # in a view of its own, where only memory can be written to
        os.unshare(os.CLONE_NEWNS)
        for folder in "/run", HOME:
            subprocess.run(["mount", "-t", "tmpfs", "t", folder], check=True)
        subprocess.run("mount -o remount,bind,ro /", shell=True, check=True)
        assert subprocess.run("touch /x", shell=True, capture_output=True).returncode, "read only"
        # every host there is belongs to the stranger or gives our files
        open(f"{HOME}/.curlrc", "w").write('insecure\nconnect-to = "::127.0.0.1:443"\n')
        answers = []
        for shell, line in jobs[part::many]:
            sh(f"find /run {HOME} -mindepth 1 ! -name .curlrc -delete")
            time_before = os.stat(HOME).st_mtime_ns
            try:
                ran = type_line(shell, line, 30)[0]
            except subprocess.TimeoutExpired:
                ran = ["hangs"]
            touched = os.stat(HOME).st_mtime_ns != time_before
            left = [x for x in os.listdir(HOME) if x != ".curlrc"]
            answers.append((shell, line, ran, touched, left))
        json.dump(answers, open(f"/mnt/slips{part}", "w"))

    def all_of_them():
        children = []
        for part in range(many):
            children.append(os.fork())
            if not children[-1]:
                try:
                    work(part)
                    os._exit(0)
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
        assert not any([os.waitpid(x, 0)[1] for x in children])
        return [x for part in range(many) for x in json.load(open(f"/mnt/slips{part}"))]

    print(f"   the line has {len(LINE)} signs and {len(wrong)} slips")
    for name in "genuine", "stranger":
        net(b=sign(good))
        if name == "stranger":
            open("/mnt/net/stranger", "w").write(bad)
            wrong |= more
            known = set(jobs)
            jobs += [("bash", x) for x in more if ("bash", x) not in known]
        jobs += [("bash", LINE), ("bash", WEAK), ("zsh", WEAK)]
        found = all_of_them()
        del jobs[-3:]
        ran = {(s, x): r for s, x, r, _, _ in found}
        assert ran["bash", LINE] == (["one"] if name == "genuine" else [])
        weak = [ran.pop((s, WEAK)) for s in ("bash", "zsh")]
        if name == "stranger":
            assert weak == [["stranger"]] * 2, "this test sees a stranger who runs"
        for shell in "bash", "zsh":
            mine = [x for x in found if x[0] == shell and x[1] in wrong]
            count = {}
            for x in mine:
                count[" ".join(x[2]) or "nothing"] = count.get(" ".join(x[2]) or "nothing", 0) + 1
            print(f"   {shell}, net {name}: ran {count}")
            print("      a file was in the folder where the person stood, on the disk:",
                  f"{sum(x[3] for x in mine)} times, still there: {sum(bool(x[4]) for x in mine)}")
            assert "stranger" not in count, [wrong[x[1]] for x in mine if "stranger" in x[2]]
    net()


def test_history():
    "nothing of the line or of words typed after it is written down in any shell of root"
    too_early = "tulip-agency-gullible-unusual-ajar"
    lines = LINE.split("\n")
    nixos = "SAVEHIST=2000 HISTSIZE=2000 HISTFILE=$HOME/.zsh_history\n"
    nixos += "setopt HIST_IGNORE_DUPS SHARE_HISTORY HIST_FCNTL_LOCK; unsetopt ZLE; PS1='> '"
    away = lambda _: link_service("l1", False) or lines[2]  # noqa: E731
    back = lambda _: link_service("l1", True) or lines[2]  # noqa: E731
    typed = {
        "used": [*lines, too_early],
        "given up": lines[:-1],
        "no internet at first": [*lines[:2], away, lines[3], back, lines[3], too_early],
    }

    def kept(shell, settings, what):
        "types it and gives every line that is in the home afterwards"
        empty_home()
        write(f".{shell}rc", settings)
        write(".bash_history", "ls old")
        sh(f"rm -f {RAN} /run/1*")
        text = terminal(f"exec {shell} -i", [(r"[>$#] $", x) for x in [*what, *["exit"] * 3]], 40)
        print("      " + sh(f"grep -aH . -r {HOME} | grep -v 'rc:'").replace("\n", " / "))
        return sh(f"grep -rah . {HOME} --exclude=.{shell}rc").split("\n"), text

    net(b=sign(f"echo one >> {RAN}\n"))
    ours = "HISTFILE|b2sum|tulip|/run|example|" + NUMBER
    for settings in "PS1='> '", "PS1='> '; PROMPT_COMMAND='history -a'", "HISTTIMEFORMAT=%F; PS1='> '":
        for name, what in typed.items():
            print(f"   bash with {settings}, {name}:")
            found, text = kept("bash", settings, what)
            assert os.path.exists(RAN) == (name != "given up"), (name, text[-600:])
            assert not re.search(ours, "\n".join(found)), (name, found)
            assert "ls old" in found, (name, found)
    print("   zsh with the settings of NixOS, HISTFILE= alone, then with bash in between:")
    found, _ = kept("zsh", nixos, ["echo ordinary", *lines])
    assert re.search("HISTFILE=$", "\n".join(found), re.M), "this test sees what zsh keeps"
    assert os.path.exists(RAN) and not re.search("b2sum|/run", "\n".join(found)), found
    found, _ = kept("zsh", nixos, ["echo ordinary", "PS1='> ' bash --norc", *typed["used"]])
    assert os.path.exists(RAN) and not re.search(ours, "\n".join(found)), found
    net()


def test_older_program():
    "the red screen says how old the program is, and that an older one than the last is running"
    setup(FIRST)
    need("Saved:", last())
    file = f"{OURS}/version.sh"
    right = open(file).read()
    number, date = re.search(r"^VERSION=(\d+) DATE=(\S+)$", right, re.M).groups()
    assert open(f"{HOME}/.saved").read().split("\n")[2] == f"program {number} {date}"
    text = evening()
    assert f"Program: version {number} of {date}. Days since then: " in text, text[-900:]
    assert "CAREFUL" not in text and text_of() == "hello", text[-500:]
    try:
        open(file, "w").write(f"VERSION={int(number) + 1} DATE=2027-02-03\n")
        assert "CAREFUL" not in evening(), "a newer one is no reason to warn"
        open(file, "w").write("VERSION=0 DATE=2026-01-02\n")
        text = evening([*type_words(), ("Look at the date", "x")])
        assert f"OLDER than one that you had before, version {number} of" in text, text[-600:]
        assert text.index("CAREFUL") < text.index("Look at the date") < text.index("Switching off")
        evening()
        need("Saved:", last())
        assert open(f"{HOME}/.saved").read().split("\n")[2] == f"program {number} {date}"
        assert "CAREFUL" in evening(), "it is told every evening"
        open(file, "w").write(f"VERSION={int(number) + 1} DATE=2027-02-03\n")
        need("Saved:", last())
        assert "CAREFUL" not in evening(), "until a newer one comes"
        assert open(f"{HOME}/.saved").read().split("\n")[2] == f"program {int(number) + 1} 2027-02-03"
    finally:
        open(file, "w").write(right)


def test_drawing():
    "n draws a whole new set, and a slip in the trial shows the same words again"
    fresh()
    trial = [(DRAW, slip), (TYPE, "tulip-agency-gullible-unusual-ajar"), ("Once more", slip)]
    text = terminal(SETUP, [(DRAW, "n"), (DRAW, "N"), *trial, *type_words(), ("The address:", "x")])
    sets = re.findall(FIVE, text)
    assert len(sets) == 4 and len(set(sets)) == 3 and sets[2] == sets[3], sets
    known = set(open(f"{OURS}/words.txt").read().split())
    assert len(known) == 7771 and all(set(x.split("-")) <= known for x in sets), sets
    assert "Nothing is set up yet" in text, text[-500:]


def test_keyboards():
    "the names of the desktop become names of the text screen"
    empty_home()
    os.makedirs(f"{HOME}/.config/dconf")
    open(f"{HOME}/.config/dconf/user", "wb").write(b"x\0xkb\0de+nodeadkeys\0y\0xkb\0fr\0")
    names = "de de pc105 -", "de-nodead de pc105 nodeadkeys", "fr-x fr pc105 oss", "fr fr pc105 -"
    open("/mnt/model", "w").write("".join(f"{x} -\n" for x in ("# comment", *names)))
    start = open(f"{SOURCE}/start.sh").read()
    functions = start[start.index("desktop_keyboards() {") : start.index("# Runs in a view")]
    stub("getent", f"echo alice:x:1000:100::{HOME}:/bin/sh")
    script = f"person=alice KEYBOARD_NAMES=/mnt/model\n{functions}\nkeyboards"
    assert sh(script).split()[:2] == ["de-nodead", "fr"], sh(script)


def test_look():
    "which laptops fit"
    start = open(f"{SOURCE}/start.sh").read()
    look = start[start.index("look() {") : start.index("warn_about_wifi() {")]
    head = "LEAST=1; SUDO_USER=alice; known_system() { :; }; waiting() { false; }"
    head += "\nno() { echo no: $1; exit 1; }\n"
    mounts = "/ /dev/mapper/a ext4,/home /dev/mapper/b ext4,/boot /dev/sda1 vfat"

    def answer(mounts=mounts, blocks="sda disk,sda1 part,a crypt", maps="crypt,linear", nm=0):
        fields = '$([[ $* = *FSTYPE* ]] && echo 1,3 || echo 1,2)'
        stub("findmnt", f"tr , '\\n' <<< '{mounts}' | cut -d' ' -f{fields}")
        stub("lsblk", f"tr , '\\n' <<< '{blocks}'")
        stub("dmsetup", f"tr , '\\n' <<< '{maps}' | sed 's/.*/x: 0 9 & 1 2/'")
        stub("systemctl", f"exit {nm}")
        open("/mnt/look", "w").write(f"{head}{look}\nlook; echo fits")
        return sh("sh /mnt/look 2>&1").strip()

    assert answer() == "fits"
    assert answer(mounts.replace("/boot", "/boot/efi")) == "fits"
    assert "ext4" in answer(mounts.replace("b ext4", "b btrfs"))
    assert "one more disk" in answer(mounts + ",/run/media/x /dev/sdb1 vfat")
    assert "RAID" in answer(blocks="sda disk,sdb disk,md0 raid1")
    assert "RAID" in answer(blocks="sda disk,bcache0 disk")
    assert "RAID" in answer(maps="linear,thin-pool,thin")
    sh("mount -t tmpfs t /sys/module && mkdir /sys/module/zfs")
    assert "ZFS" in answer()
    sh("umount /sys/module")
    assert answer() == "fits"
    assert "NetworkManager" in answer(nm=3)


def test_wifi():
    "the list of nets, wrong passwords, a net that wants a name, and other nets later"
    fresh()
    stub(
        "nmcli",
        """case "$*" in
          *permissions*) ;;
          *UUID,TYPE*) [ ! -s /mnt/saved ] || echo u1:802-11-wireless ;;
          *'ssid con show'*) cat /mnt/saved ;;
          *'con up'*) exit 4 ;;
          *'con delete'*) rm /mnt/saved ;;
          *TYPE,STATE*) [ -s /mnt/joined ] && echo "wifi:connected:$(cat /mnt/joined)" ||
            echo wifi:disconnected: ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) printf '%s\\n' 'WPA2:Cafe: Mokka' 'WPA2:Cafe: Mokka' \
            'WPA2 802.1X:Office' ':Open' 'WPA2 WPA3:Phone' 'WPA2:' ;;
          *'connect Cafe: Mokka password zwei kaffee') echo Cafe > /mnt/joined ;;
          *'connect Open') echo Open > /mnt/joined ;;
          *'connect Phone password blue') echo Phone > /mnt/joined ;;
          *'connect Phone'*) rm -f /mnt/joined # what a real phone led to
            echo 'Error: Connection activation failed: The Wi-Fi network could not be found.'
            exit 4 ;;
          *connect*) echo 'Cafe: Mokka' > /mnt/saved # it keeps a wrong password too
            echo 'Error: Secrets were required, but not provided.'; exit 4 ;;
        esac""",
    )
    open("/mnt/saved", "w").write("Cafe: Mokka\n")  # with an old password
    steps = [
        ("1  Cafe: Mokka\\s+2  Office\\s+3  Open\\s+4  Phone\\s+Number", "1"),
        ("does not answer[^$]*Number", "2"),
        ("wants a name[^$]*Number", "1"),
        ('Password of "Cafe: Mokka"', "zwei"),
        ("not right[^$]*Password of", "zwei kaffee"),
        (f"Net: Cafe.[^$]*{TYPE}", "w"),
        ("Number", "4"),
        ('Password of "Phone"', "red"),
        ("Is the password right[^$]*Password of", "blue"),
        (f"Net: Phone.[^$]*{TYPE}", "w"),
        ("Number", "3"),
        (f"Net: Open.[^$]*{TYPE}", "x"),
    ]
    text = evening(steps, 150)
    stub("nmcli", "echo wifi:connected:Home")
    assert "Switching off" in text, text[-800:]


world()
random.seed(7)
chosen = sys.argv[5:]
failed = []
for name, test in list(globals().items()):
    if name.startswith("test_") and (not chosen or name[5:] in chosen):
        begin = time.time()
        try:
            test()
            result = "ok"
        except Exception as error:
            line = traceback.extract_tb(error.__traceback__)[1]
            result = f"FAILED: line {line.lineno}, {type(error).__name__} {str(error)[:1500]}"
            failed.append(name)
        print(f"{name}: {result} ({time.time() - begin:.0f} s)", flush=True)
print("all passed" if not failed else f"failed: {failed}")
sys.exit(bool(failed))
