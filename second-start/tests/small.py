"""Tests of the small parts, see small.nix. Everything here is made up."""

import base64
import contextlib
import fcntl
import hashlib
import http.server
import itertools
import json
import mmap
import os
import pathlib
import pty
import random
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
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
    os.chdir("/")  # whoever starts the tests may stand below /home, and another one comes there
    hosts = "127.0.0.1 localhost nails.run start.nails.run raw.githubusercontent.com gitlab.com other.example"
    hosts += " nailsrun.uber.space\n"
    hosts += "127.0.0.3 ab12cd34.repo.example\n127.0.0.4 ef56gh78.repo.example\n127.0.0.5 cloud.example\n"
    for folder in "/run", "/home", "/mnt", "/tmp", "/var/tmp":
        subprocess.run(["mount", "-t", "tmpfs", "t", folder], check=True)
    # nothing of a test stays on the computer. Its settings are a copy, and the rest can only be read
    subprocess.run("mkdir /mnt/etc && cp -a /etc/. /mnt/etc", shell=True)
    subprocess.run(
        "mount --bind /mnt/etc /etc && mount -o remount,bind,ro /", shell=True, check=True
    )
    os.makedirs("/mnt/net")
    os.makedirs(HOME)
    open("/mnt/hosts", "w").write(hosts)
    subprocess.run("mount --bind /mnt/hosts /etc/hosts", shell=True, check=True)
    unpack = f"mkdir /mnt/c; tar xzf {FILES}/c -C /mnt/c && cp -a /mnt/c/run/. /run && rm -r /mnt/c"
    subprocess.run(unpack, shell=True, check=True)
    for folder in "bin", "my":
        os.makedirs(f"{OURS}/{folder}", exist_ok=True)
    # the programs of this test, never those of the computer that it runs on
    assert not subprocess.run(
        ["sed", "-i", "s|:/usr/bin:/usr/sbin:|:|", f"{OURS}/common.sh"]
    ).returncode
    os.environ.update(
        HOME=HOME,
        CURL_CA_BUNDLE=f"{CERTS}/ca.crt",
        SSL_CERT_FILE=f"{CERTS}/ca.crt",
        PATH=f"/mnt/stubs:{os.environ['PATH']}",
    )
    os.mkdir("/mnt/stubs")
    for key in "key1", "key2", "key3", "stranger":
        shutil.copy(f"{FILES}/{key}", f"/mnt/{key}")
        shutil.copy(f"{FILES}/{key}.pub", f"/mnt/{key}.pub")
        os.chmod(f"/mnt/{key}", 0o600)
    stub("nmcli", "echo wifi:connected:Home")  # the net is there
    stub("loadkeys", "true")
    stub("systemctl", "true")  # never the one of the computer that runs this test
    open(f"{OURS}/keyboards", "w").write("de fr us \n")
    for name in "vpn", "wifi":
        open(f"{OURS}/{name}", "w").close()
    net()
    subprocess.Popen([sys.executable, "-I", INTERNET, "/mnt/net", CERTS, "127.0.0.1", "443"])
    time.sleep(1)


def stub(name, body):
    open(f"/mnt/stubs/{name}", "w").write(f"#!{shutil.which('bash')}\n{body}\n")
    os.chmod(f"/mnt/stubs/{name}", 0o755)


server = {}


def place(number, *more, on=True, account=True, old_kind=False, word=None):
    """a storage place. on: it answers. account: name and password are taken. old_kind: its connections
    are only of the kind that a quantum computer could open. word: another password"""
    if number in server:
        server[number].kill()
        server.pop(number).wait()
    if not on:
        return
    name = ("ab12cd34", "ef56gh78")[number - 1]
    digest = base64.b64encode(
        hashlib.sha1((word or f"made-up-{number}").encode()).digest()
    ).decode()
    open(f"/mnt/users{number}", "w").write(f"{name}:{{SHA}}{digest}\n" if account else "")
    server[number] = subprocess.Popen(
        ["rest-server", "--path", f"/mnt/place{number}", "--htpasswd-file", f"/mnt/users{number}"]
        + ["--listen", f"127.0.0.{number + 2}:443", "--tls", "--tls-cert", f"{CERTS}/cert.pem"]
        + ["--tls-key", f"{CERTS}/key.pem", *more],
        env={**os.environ, "GODEBUG": f"tlsmlkem={int(not old_kind)}"},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.6)


CLOUD = "https://cloud.example/dav/My%20Files"
WHO, SECRET = "mara@mail.example", "made up/3:ü,%@"


def cloud(on=True, secret=SECRET, *more):
    "an ordinary cloud with WebDAV. It keeps the half of a file when the line breaks"
    place(3, on=False)
    if not on:
        return
    os.makedirs("/mnt/place3", exist_ok=True)
    server[3] = subprocess.Popen(
        [
            "rclone",
            "serve",
            "webdav",
            "/mnt/place3",
            "--addr",
            "127.0.0.5:443",
            "--baseurl",
            "dav/My Files",
        ]
        + [
            "--user",
            WHO,
            "--pass",
            secret,
            "--cert",
            f"{CERTS}/cert.pem",
            "--key",
            f"{CERTS}/key.pem",
        ]
        + [
            "--config",
            "/dev/null",
            "--cache-dir",
            "/mnt/rclone",
            "--dir-cache-time",
            "0s",
            "--disable-dir-list",
            *more,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(1.5)


def in_cloud(question, secret=SECRET):
    "what a person types there: the address as the cloud shows it, the name and the password"
    return [(question, CLOUD), ("Your name:", WHO), ("Your password:", secret)]


def setup_in_cloud():
    "all files are only in a cloud. The first company closed, the links are lost, and the person typed the cloud"
    setup(FIRST)
    cloud()
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address"))
    place(1, on=False)
    shutil.rmtree("/mnt/place1")
    place(1)
    for name in "start", "nailsrun":
        os.remove(f"/mnt/net/{name}.json")
    session(
        [*type_words(), (f"open nothing[^$]*{TYPE}", "place"), *NO_TOR, *in_cloud("The address:")]
    )
    time.sleep(1)
    assert text_of() == "hello" and files(3) > 5 and not files(1)


def not_whole():
    "the files in the cloud that are not what their name says. restic would stop at each one"
    found = [
        x
        for k in ("data", "index", "snapshots")
        for x in pathlib.Path("/mnt/place3").glob(f"*/{k}/*")
    ]
    assert found, "there is something in it"
    return [
        x
        for x in found
        if hashlib.sha256(x.read_bytes()).hexdigest() != x.name and x.suffix != ".half"
    ]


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
    shutil.rmtree("/mnt/place3", ignore_errors=True)
    for name in "start", "nailsrun":
        link_service(name, True)
        if os.path.exists(f"/mnt/net/{name}.json"):
            os.remove(f"/mnt/net/{name}.json")
    shutil.rmtree(f"{OURS}/my")
    os.mkdir(f"{OURS}/my")
    open(f"{OURS}/my/key", "w").close()
    empty_home()
    write("f", "hello")


def empty_home():
    sh(f"umount -l {HOME}")
    sh(f"mount -o remount,size=4G /home; find {HOME} -mindepth 1 -delete")


def write(name, text):
    open(f"{HOME}/{name}", "w").write(text + "\n")


def big(name, megabytes):
    open(f"{HOME}/{name}", "wb").write(os.urandom(int(megabytes * 1e6)))


def saves(number=1):
    return len(os.listdir(f"/mnt/place{number}/snapshots"))


def snapshots():  # the last save of a session also takes old ones away
    return set(os.listdir("/mnt/place1/snapshots"))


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
        for x in signal.SIGINT, signal.SIGQUIT:  # else no Ctrl C when a shell runs us with &
            signal.signal(x, signal.SIG_DFL)
        os.chdir(HOME)
        os.execvp(f"{OURS}/busybox", ["sh", "-c", command])
    text, looked, steps, given = "", 0, list(steps), []
    end, last = time.time() + limit, time.time()
    while time.time() < end:
        if select.select([file], [], [], 0.02)[0]:
            try:
                text += os.read(file, 65536).decode(errors="replace")
            except OSError:  # it is done. What shows the big files goes on
                child = os.waitpid(child, 0)[0] * 0
                break
        if steps and re.search(steps[0][0], text[looked:]):
            time.sleep(0.25)
            answer = steps.pop(0)[1]
            looked = len(text)
            given.append(answer(text) if callable(answer) else answer)
            if given[-1] is not None:
                os.write(file, (given[-1] + "\n").encode())
            last = time.time()
        if plug is not None and not steps and time.time() - last > plug:
            break
        if until and until in text:
            break
    if child:
        subprocess.run(["pkill", "-9", "-s", str(child)])
        os.waitpid(child, 0)
    os.close(file)
    # no line of ours is wider than a small terminal, only what the person types can be
    lines = re.split(r"[\r\n]", re.sub(r"\033\[\w*", "", text))
    wide = [x for x in lines if len(x) > 78 and x.startswith("  ")]
    wide = [x for x in wide if not any(g and g in x for g in given)]
    assert not wide, f"too wide: {wide}"
    return text.replace("\r", "")


words = []


FIVE = r"\n +([a-z]+(?:-[a-z]+){4})\r?\n"
DRAW, TYPE = "Enter takes these five", "Your five words:"
GIVE_UP = [
    ("Not saved yet[^$]*tries it now", "off"),
    ("Nobody can bring it back[^$]*keeps trying", "off"),
]


def slip(text):
    words[:] = re.findall(FIVE, text)[-1].split("-")
    return ""


def type_words():
    return [(TYPE, lambda _: "-".join(words))]


def addresses(first, second=None):
    "new words ask for a second one only when there were two. Enter alone is an empty one"
    more = [] if second is None else [("second address", second and f"rest:{second}")]
    return [("The address:", f"rest:{first}"), *more]


def setup(first, second=None):
    fresh()
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(first)])
    assert "Done." in text, text[-600:]
    if second:
        text = terminal(f"{SETUP} second", [("second address", f"rest:{second}")])
        assert "both companies" in text, text[-600:]


def change(*where, steps=(), limit=120, rights=""):
    "the order for new words. Gives all that stood on the screen, words are the new ones then"
    own = "-".join(words)
    asked = [("have now[^$]*" + TYPE, own), (DRAW, slip), *type_words(), *addresses(*where)]
    return terminal(f"{rights}{SETUP} change", [*asked, *steps], limit)


def empty(*typed):
    "deletes what the old words open. typed: what is typed at each question for them"
    steps = [(TYPE, "-".join(x) if isinstance(x, list) else x) for x in typed]
    return terminal(f"cd /; {SETUP} empty", steps)


NO_TOR = [
    ("Did you make the setup with Tor[^$]*Enter takes Tor", "no")
]  # when no link knows the place


def opens(typed, *steps):
    "a new session with these words. Gives the text of f, None when they bring nothing"
    words[:] = typed
    stop = (
        f"{DATE}|tries again|open nothing[^$]*{TYPE}",
        lambda t: go_on(t) if re.search(f"({DATE})[^$]{{0,99}}$", t) else "off",
    )
    session([*type_words(), *steps, stop], limit=150)
    return text_of()


def files(number):
    return sum(len(f) for _, _, f in os.walk(f"/mnt/place{number}"))


def last(*steps, limit=120, env=""):
    "the end of a session, gives what stands on the last screen"
    text = terminal(f"{env} {SAVE} last", [*steps, ("when you have read this", "")], limit)
    return " ".join(text.split("\033[2J\033[H")[-1].split())


def as_person(order, *steps, limit=60):
    "a save without the rights of root, who may read every file"
    text = terminal(f"setpriv --bounding-set=-all --inh-caps=-all {SAVE} {order}", steps, limit)
    return " ".join(text.split("\033[2J\033[H")[-1].split())


def need(part, text):
    assert part in text, f"no '{part}' in: {text[-600:]}"


# a place that does not give everything: for a moment, or it says itself that a piece is gone
HOLE = "(?:does not give all|has lost a piece of)"
# the page with the date. When a place is silent, Enter alone is no answer there
DATE = r"Look at the date|on +Yes, go to the login[^$]*Which one"


def go_on(text):
    return "on" if text.rstrip().endswith("Which one?") else ""


def session(steps=None, limit=90, name="root", env=""):
    """The screen before the login. The files it brings become the home. What before-login.sh does
    in the home before and after it is taken from there."""
    empty_home()
    shutil.rmtree(f"{OURS}/my")  # it was only in memory
    part = open(f"{SOURCE}/second/before-login.sh").read()
    before = re.search(r'^mkdir -p "\$home.*', part, re.M)[0]
    after = part[part.index("|| exit 1") + 9 : part.index('[ ! -d "$ours/low')]
    after = after.replace("/etc/skel", "/mnt/skel")  # the one of this computer is not ours
    head = f". {OURS}/common.sh; home={HOME} person=root; "
    print(sh(f"{OURS}/busybox sh -euc '{head}{before}' 2>&1"), end="")
    steps = [*(steps or type_words()), (DATE, go_on)]
    text = terminal(f"{env} {OURS}/busybox sh {OURS}/screen.sh {HOME} {name}", steps, limit)
    if re.search(DATE, text) or env and "You last saved on" in open("/mnt/pages").read():
        code = sh(f"{OURS}/busybox sh -euc '{head}{after}' 2>&1; echo rc=$?")
        assert code == "rc=0\n", code
        assert sh(f"stat -c %a {HOME} {OURS}/my") == "700\n700\n", "only for the person"
    return text


def text_of(name="f"):
    name = f"{HOME}/{name}"
    return open(name, errors="surrogateescape").read().strip() if os.path.exists(name) else None


def restic(command, where=FIRST, key=None, limit=""):
    key = key or re.search(r"key='([^']*)'", open(f"{OURS}/my/key").read())[1]
    env = f"RESTIC_REPOSITORY=rest:{where} RESTIC_PASSWORD={key}"
    return sh(f"{env} {limit} {OURS}/restic -q --no-cache {command} 2>&1; echo rc=$?")


# ---- the tests
def test_nothing_in_the_command():
    "no program sees a link, the locked text or the login of the storage in the words of a command"
    seen, tools = "/mnt/seen", ("curl", "grep", "sed", "awk", "cut", "rm")
    for x in tools:
        stub(x, f"""tr '\\0' ' ' < /proc/$$/cmdline >> {seen}; exec {shutil.which(x)} "$@" """)
    stub("ssh-keygen", "exit 1")  # so that the stub above is no part of another test
    setup(FIRST)
    session()
    as_person("once")
    change(SECOND)
    session()
    empty("-".join(words), "stop")
    for x in tools:
        os.remove(f"/mnt/stubs/{x}")
    os.remove("/mnt/stubs/ssh-keygen")
    text = open(seen).read()
    assert "--max-filesize 276" in text, "the stub sees the commands"
    found = [x for x in (*links_of("start", "nailsrun"), "made-up", "repo.example") if x in text]
    assert not found, (found, text[-900:])


def links_of(*services):
    "every link at the services, its name and the locked text"
    links = [x for s in services for x in json.load(open(f"/mnt/net/{s}.json")).items()]
    return [y for name, text in links for y in (name, text[:40])]


def test_old_kind_of_connection():
    "the last page names a company that takes only connections of the old kind"
    fresh()
    place(1, old_kind=True)
    text = " ".join(terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(FIRST)]).split())
    need(
        "ab12cd34.repo.example takes only connections of an old kind.", text[text.index("Done.") :]
    )
    text = terminal(f"{SETUP} second", [("second address", f"rest:{SECOND}")])
    assert "both companies" in text and "old kind" not in text, text[-600:]  # this one has the new
    place(1)


def test_place_goes_away_while_it_comes():
    "then the older save of the other place comes alone, and no half file of the newer one below it"
    setup(FIRST, SECOND)
    write("f", "old text")
    need("Saved:", last())
    place(2, on=False)
    write("f", "newest text")
    os.makedirs(f"{HOME}/.zz")
    films = [f".zz/film{i}" for i in range(8)]  # hidden ones come before the login
    for film in films:
        big(film, 40)
    need("Saved:", last())
    place(2)
    empty_home()

    def cut():
        while not os.path.exists(f"{HOME}/{films[0]}"):
            time.sleep(0.001)
        place(1, on=False)

    threading.Thread(target=cut, daemon=True).start()
    text = session([*type_words(), ("tries again", ""), (f"tries again|{DATE}", go_on)], limit=150)
    assert text_of() == "old text" and not os.path.exists(f"{HOME}/.zz"), text[-600:]
    need("Newer ones can lie there", text)
    place(1)


def test_newest_save_comes_only_half():
    "one place has the newest save but not all its files. Enter brings the older one of the other place"
    setup(FIRST, SECOND)
    write("f", "old text")
    need("Saved:", last())
    place(2, on=False)
    os.makedirs(f"{HOME}/.zz")
    for i in range(4):
        big(f".zz/{i}", 25)
    write("f", "newest text")
    need("Saved:", last())
    place(2)
    piece = pieces()[-1]
    os.rename(piece, "/mnt/piece")
    # when the date of the save lay in that piece too, it goes to the other place without a question
    text = session([*type_words(), *[(f"tries again|{DATE}", go_on)] * 2], 250)
    os.rename("/mnt/piece", piece)
    assert text_of() == "old text"
    need("Newer ones can lie there", text)


def test_newest_save_does_not_open():
    "one place answers, but not with its newest save. The person hears it and can switch off"
    setup(FIRST, SECOND)
    write("f", "old text")
    need("Saved:", last())
    place(2, on=False)
    write("f", "newest text")
    need("Saved:", last())
    place(2)
    os.rename("/mnt/place1/data", "/mnt/place1/away")
    text = session()
    os.rename("/mnt/place1/away", "/mnt/place1/data")
    assert text_of() == "old text", text[-600:]
    need("Your first storage place gives no files now. Newer ones can lie there.", text)
    need(
        "When the date is wrong, switch off and try again later. Nothing is lost then.",
        " ".join(text.split()),
    )


def test_going_on_with_old_files():
    "Enter alone does not do it. Whoever does it finds the own work next time, the newer files stay in an old save"
    setup(FIRST, SECOND)
    write("f", "old text")
    need("Saved:", last())
    place(2, on=False)
    write("newer", "written while one place was away")
    need("Only in one of your two places", said := last())
    need("Press Enter when you have read this:", said)
    place(2)
    place(1, on=False)
    text = session([*type_words(), ("Which one", ""), ("Which one", "off")])
    need("Switching off", text)
    assert text.count("Which one") >= 2, "Enter alone was an answer"
    text = session()
    assert text_of() == "old text" and text_of("newer") is None, text[-600:]
    need("your next save takes the place of the newer ones", " ".join(text.split()))
    write("f", "on top of old files")
    place(1)
    assert "Saved:" in last()
    session()
    assert text_of() == "on top of old files" and text_of("newer") is None
    kept = [restic(f"dump {x} /newer") for x in snapshots()]
    assert any("written while" in x for x in kept), kept


def test_notice_and_tidying():
    "a file that nobody may read is told each time. The place is tidied all the same"
    setup(FIRST)
    write("made with sudo", "x")
    os.chmod(f"{HOME}/made with sudo", 0)
    for i in range(14):
        write("f", f"text {i}")
        need("you are not allowed to read them", as_person("once"))
    assert saves() < 8, saves()
    os.remove(f"{HOME}/made with sudo")
    assert as_person("once") == "Now your files are saved."
    assert as_person("once") == ""


def test_two_laptops():
    """while one laptop sends, the tidying of another one with the same words leaves the lock and the new
    pieces alone. In a cloud the piece is a half then"""
    for place in "place1", "place3":
        if place == "place1":
            setup(FIRST)
        else:
            setup_in_cloud()
        there = lambda: {str(x) for x in pathlib.Path(f"/mnt/{place}").glob("**/*") if x.is_file()}  # noqa: E731, B023
        before = there()
        big("film", 80)
        once = f"cd {HOME}; {SAVE} once"
        sends = subprocess.Popen(
            once, shell=True, stdout=subprocess.DEVNULL, start_new_session=True
        )
        while "/data/" not in str(new := there() - before):
            time.sleep(0.001)
        os.killpg(sends.pid, signal.SIGSTOP)
        # the other one has the same key and notes of its own. Its save is done, now it tidies
        other = f"cp {OURS}/my/key /mnt/key; mount -t tmpfs t {OURS}/my; cp /mnt/key {OURS}/my; "
        sh(f"unshare -m {OURS}/busybox sh -c '{other} . {OURS}/save.sh; good=$places; tidy'")
        left = there()
        os.killpg(sends.pid, signal.SIGCONT)
        sends.wait()
        assert new <= left, f"{len(new - left)} of {len(new)} new files are gone from {place}"
        assert place == "place1" or any(".half" in x for x in new) and not not_whole(), new
    cloud(on=False)


def test_home_below_a_folder():
    "a home like /home/firm/alice: she gets in, and nobody else"
    part = open(f"{SOURCE}/second/before-login.sh").read()
    makes = part[part.index("mkdir") : part.index("mount -o remount")]
    sh(f"{OURS}/busybox sh -euc 'umask 022; home=/home/firm/alice my=/mnt/m; {makes}'")
    assert sh("stat -c %a /home/firm /home/firm/alice /mnt/m") == "755\n700\n700\n"


def test_login_from_a_server():
    "an account of a company's server is in no file of the laptop. The hidden session gives it a line, else no save runs"
    stub("getent", "echo 'mara@firm.example:x:20001:20001:Mara:/home/firm/mara:/bin/bash'")
    line = re.search(r"^  printf '%s\\n' \"\$1\" .*", START, re.M)[0]
    sh("sh -s mara@firm.example", input=f"cd {OURS}\n{line}")
    os.remove("/mnt/stubs/getent")
    who = f"{OURS}/busybox su -s /bin/sh mara@firm.example -c '{OURS}/busybox id; echo $HOME' 2>&1"
    need("unknown user", sh(who))
    part = open(f"{SOURCE}/second/before-login.sh").read()
    gives = part[part.index("read -r person") : part.index("home=$(getent")]
    for _ in 1, 2:
        sh(f"{OURS}/busybox sh -euc 'ours={OURS}; {gives}'")
    assert sh(who) == "uid=20001(mara@firm.example) gid=20001 groups=20001\n/home/firm/mara\n", sh(
        who
    )
    # with "x" there the login would want a line in /etc/shadow
    assert sh("grep -c '^mara@firm.example:[*]:20001:' /etc/passwd") == "1\n"


def test_long_address():
    "two long ones go to the link services in pieces, and the words alone bring them back"
    long = [f"{x}/{'folder' * 15}" for x in (FIRST, SECOND)]
    setup(*long)
    assert len(links_of("start")) == 2 * (2 + 3), (
        "two pieces, then three for both, each with a name of its own"
    )
    assert opens(words) == "hello"
    place(1, on=False)
    link_service("start", False)
    real = shutil.which("curl")
    stub(
        "curl",
        f"""[ "$1$2$3" = -q-sS-f ] || exec {real} "$@"
        conf=$(cat); echo "$conf" >> /mnt/links; exec {real} "$@" <<< "$conf" """,
    )
    assert opens(words) == "hello"
    os.remove("/mnt/stubs/curl")
    link_service("start", True)
    asked = open("/mnt/links").read()
    assert asked.count("//start.nails.run/") == 2, (
        "one look, and later one try to give it what it may lack"
    )
    place(1)


def test_done_only_when_it_is_true():
    "LOSS: it reads everything back with the new words, over the links, before anybody throws something away"
    fresh()
    real, hidden = shutil.which("curl"), []
    # a link service says yes to the text, and then it knows nothing of it
    stub(
        "curl",
        f"""case "$*" in *'-K -'*) ;; *) exec {real} "$@" ;; esac
        conf=$(cat); [ -e /mnt/knows ] || [[ ! $conf =~ data\\ =\\ \\"[0-9a-f]{{28}}\\" ]] || exit 0
        exec {real} "$@" <<< "$conf" """,
    )

    def knows(_):
        open("/mnt/knows", "w").close()
        hidden.append(pieces()[-1])
        os.rename(hidden[0], "/mnt/piece")
        return ""

    steps = [("do not lead to your files yet[^$]*tries it now", knows)]
    steps += [
        (
            "did not give everything back[^$]*tries it now",
            lambda _: os.rename("/mnt/piece", hidden[0]) or "",
        )
    ]
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(FIRST), *steps])
    os.remove("/mnt/stubs/curl")
    assert hidden and not os.path.exists("/mnt/piece"), f"Done was said too early: {text[-900:]}"
    assert "Done." in text and opens(words) == "hello", text[-900:]


def test_address_of_a_place():
    "what was pasted becomes an address, or the person hears what is wrong with it"
    open(
        "/mnt/part", "w"
    ).write(f""". {OURS}/common.sh; . {OURS}/words.sh; name=abcd note=; code=$2 given=$3
        use() {{ :; }}; reach() {{ :; }}; top() {{ echo "$*"; }}; choose() {{ answer=$given; }}
        typed_place "$1" && echo "$address" || echo "$note" """)
    other = "This is not the address. It begins with rest:https:// and has a password."
    asks = "Your {} there Many clouds want a password only for programs. You make it in their settings."
    with_name = "https://{}@c.example/x".format
    right = with_name("a:b%40")
    for typed, code, given, said in (
        (f' export RESTIC_REPOSITORY="rest:{right}/"\r', "", "", right),
        ("", "", "", "No address came. Once more."),
        (right + "$(id)", "", "", "There is a wrong sign in it. Copy it again."),
        (right + "/../y", "", "", "There is a wrong sign in it. Copy it again."),
        ("https://a@c.example/x", "401", "=x", other),
        ("http://a:b@c.example/x", "401", "=x", other),
        ("words-and-nothing", "401", "=x", other),
        ("https://c.example/x", "000", "=x", "No answer from this address. Look at it and at the Wi-Fi."),
        ("https://c.example/x", "404", "=x", "This is a page for the browser. Your cloud has an address for "
            "WebDAV, see its settings."),
        ("https://c.example/x", "401", "", asks.format("name") + "\nThen type the address once more."),
        ("https://c.example/x", "401", "=ü@", "\n".join(map(asks.format, ("name", "password"))) +
            "\n" + with_name("%c3%bc%40:%c3%bc%40") + "/backup-d802.dav"),
    ):  # fmt: skip
        run = [f"{OURS}/busybox", "sh", "/mnt/part", typed, code, given]
        answer = subprocess.run(run, capture_output=True, text=True).stdout
        assert answer == said + "\n", (typed, code, answer)


def test_hiccup_in_the_setup():
    "no answer to the second question is no company with old connections"
    fresh()
    real = shutil.which("curl")
    stub("curl", f'case "$*" in *MLKEM*) exit 28 ;; esac; exec {real} "$@"')
    asked = [(DRAW, slip), *type_words(), *addresses(FIRST), ("The address:", "stop")]
    text = terminal(SETUP, asked)
    os.remove("/mnt/stubs/curl")
    assert "old kind" not in text, text[-600:]
    need("The storage does not answer. Try again.", text)


def test_late_card_joins_by_itself():
    "the card comes late and Linux joins a net that it knows. Nobody has to press anything"
    fresh()
    stub(
        "nmcli",
        """now=$(date +%s); card=$(cat /mnt/card 2> /dev/null || echo 9999999999)
        case "$*" in
          *UUID,TYPE*) echo u1:802-11-wireless ;;
          *'ssid con show'*) echo Home ;;
          *TYPE,STATE*) if [ $now -ge $((card + 9)) ]; then echo wifi:connected:Home
             elif [ $now -ge $card ]; then echo wifi:disconnected:; else echo wifi:unavailable:; fi ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) [ $now -lt $((card + 3)) ] || echo WPA2:Home ;;
        esac""",
    )
    sh("rm -f /mnt/card")

    def card_comes(_):
        open("/mnt/card", "w").write(str(int(time.time()) + 5))

    steps = [("no Wi-Fi", card_comes), (f"Wi-Fi: Home[^$]*{TYPE}", "off")]
    text = terminal(f"{OURS}/busybox sh {OURS}/screen.sh {HOME} root", steps, 120)
    assert "Wi-Fi: Home" in text and "None of the Wi-Fi" not in text, text[-900:]
    stub("nmcli", "echo wifi:connected:Home")


def test_login_that_may_not_delete():
    "a company can offer a login that only adds. Saving works, it says what does not, nothing is lost"
    fresh()
    place(1, "--append-only")
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(FIRST)])
    assert "Done." in text, text[-600:]
    for i in range(5):  # three always stay, so there is nothing to tidy before the fourth
        write("f", f"more {i}")
        said = as_person("once")
        os.remove(f"{OURS}/my/count")
    assert "does not let me tidy up old saves" in said, said
    write("f", "the end")
    need("Saved:", last())
    old = list(words)
    text = session()
    assert text_of() == "the end" and "You last saved on" in text, text[-600:]
    change(SECOND)
    session()
    text = empty(old, "stop")
    assert "Not all old files are deleted" in text and saves(1) >= 3, text[-600:]
    place(1)


def test_name_of_the_laptop():
    "restic writes a name of the laptop and of the person in the open, so they must be others"
    setup(FIRST)
    keys = [
        json.loads(open(f"/mnt/place1/keys/{x}").read()) for x in os.listdir("/mnt/place1/keys")
    ]
    assert keys and {(k["username"], k["hostname"]) for k in keys} == {("root", "home")}, keys


def test_words_and_links():
    "only the right words open a link, and a silent or changed service is told apart"
    fresh()
    head = f". {OURS}/common.sh; . {OURS}/words.sh; salt=alice; "
    head += "derive tulip-agency-gullible-unusual-ajar; "

    def ask(rest):
        return sh(f"{OURS}/busybox sh -c '{head}{rest}'").split()

    find = 'find_places; echo $? "$places" changed=$changed silent=$no_answer'
    assert ask(find)[:2] == ["1", "changed="]
    other = "derive tulip-agency-gullible-ajar-unusual; "
    assert ask(f'{other} locked "{FIRST}"; put_links; echo $?') == ["0"]
    assert ask(find)[0] == "1" and ask(other + find)[:2] == ["0", FIRST]
    time.sleep(1)
    twice = f'pieces=; locked "{FIRST} {SECOND}"; put_links; ' * 2
    assert ask(f"{twice} echo $?") == ["0"]
    assert ask(find)[:3] == ["0", FIRST, SECOND]
    links = json.load(open("/mnt/net/start.json"))
    assert len(links) == 2 and {len(x) for x in links.values()} == {276}, "one length"
    link_service("start", False)
    assert ask(find)[:2] == ["0", FIRST] and ask(find)[-1] == "start.nails.run/links/"
    link_service("nailsrun", False)
    assert ask(find)[0] == "2"
    link_service("start", True)
    link_service("nailsrun", True)
    assert ask(f'{find}; locked "{SECOND} {FIRST}"; put_links; echo $?')[-1] == "0"
    assert ask(find)[:3] == ["0", SECOND, FIRST], "the last ones count"
    for name in "start", "nailsrun":
        links = json.load(open(f"/mnt/net/{name}.json"))
        one, two = list(links)[1:]
        json.dump(links | {one: links[two], two: links[one]}, open(f"/mnt/net/{name}.json", "w"))
    assert ask(find)[0] == "1" and "changed=1" in ask(find), "two pieces that changed their names"
    lines = []
    for x in FIRST, SECOND:
        os.remove("/mnt/net/start.json")
        ask(f'{other} locked "{x}/{"folder" * 15}"; LINKS=${{LINKS% *}}; put_links')
        lines.append([*json.load(open("/mnt/net/start.json")).items()])
    link_service("nailsrun", False)
    json.dump(dict([lines[0][0], lines[1][1]]), open("/mnt/net/start.json", "w"))
    assert ask(other + find)[0] == "1", "the beginning of one line and the end of another one"
    link_service("nailsrun", True)
    for name in "start", "nailsrun":
        links = json.load(open(f"/mnt/net/{name}.json"))
        changed = {k: v[:40] + ("0" if v[40] != "0" else "1") + v[41:] for k, v in links.items()}
        json.dump(changed, open(f"/mnt/net/{name}.json", "w"))
    assert ask(find)[0] == "1" and "changed=1" in ask(find)
    for name in "start", "nailsrun":
        open(f"/mnt/net/{name}.endless", "w").close()
    begin = time.time()
    assert ask(find)[0] == "2" and time.time() - begin < 15, "an answer without an end is none"
    for name in "start", "nailsrun":
        os.remove(f"/mnt/net/{name}.endless")


def test_other_words_in_the_same_program():
    "nothing of the words before stays, no place and no mark of Tor. The page of somebody else is no link"
    fresh()
    head = f". {OURS}/common.sh; . {OURS}/words.sh; salt=alice; "
    w = "tulip-agency-gullible"
    sets = (
        f'{w}-ajar-unusual "{FIRST} {SECOND}" ,',
        f'{w}-unusual-ajar "{SECOND}"',
        f'{w}-ajar-ajar "https://x;id"',
    )
    put = 'put() { derive $1; pieces= mark=$3; locked "$2"; put_links; sleep 1; }; ' + "; ".join(
        f"put {x}" for x in sets
    )
    sh(f"{OURS}/busybox sh -c '{head}{put}'")
    links = json.load(open("/mnt/net/start.json"))
    first = next(iter(links))
    json.dump(links | {first: "0" * 276}, open("/mnt/net/start.json", "w"))
    find = 'find() { derive $1; find_places; echo "$? <$places> <$mark> <$changed>"; }; '
    find += "; ".join(f"find {x.split()[0]}" for x in (*sets[:2], f"{w}-unusual-unusual", sets[2]))
    find += f"; touch /mnt/net/start.down /mnt/net/nailsrun.down; find {w}-unusual-ajar; "
    find += "curl() { printf blocked; }; end=; ask_link https://a/b || echo no; "
    find += "curl() { printf %0276d 0; }; ask_link https://a/b && echo yes; pieces=x; put_links || echo $missing"
    assert sh(f"{OURS}/busybox sh -c '{head}{find}' 2>&1").splitlines() == [
        f"0 <{FIRST} {SECOND}> <,> <1>",
        f"0 <{SECOND}> <> <>",
        "1 <> <> <>",
        "1 <> <> <>",
        "2 <> <> <>",
        "no",
        "yes",
        "start.nails.run/links/ nailsrun.uber.space/links2/",
    ]


def test_words_for_ever():
    "LOSS: when the way from the words to the keys or to the links changes, nobody comes to older files any more"
    fresh()
    run = f". {OURS}/common.sh; . {OURS}/words.sh; salt=alice; derive tulip-agency-gullible-unusual-ajar; "
    run += f'locked "{FIRST}"; echo $key $account $name $(hash "$lock" 32) $(hash "$pieces" 32)'
    assert sh(f"{OURS}/busybox sh -c '{run}'").split() == [
        "3ae85b66ec7e331c3f230f244e47a076",
        "669fb2b594704607b96ecb694a2760a2",
        "fd51facb1d4a6b7c8524664a62d7",
        "0f26cd7e27454200ac6a8e6ac2c1bc8e",
        "94377bb6625107d082541ec68080fa2a",
    ]


def test_setup_and_next_session():
    "the words alone bring the files back, and the date of the last screen is the one of the next"
    setup(FIRST)
    write("f", "work")
    said = last()
    date = re.search(r"Saved: (.*?\d\d:\d\d)", said)[1]
    blanks = " ".join(words).upper()
    text = session(
        [
            (TYPE, "tulip-zzz-ajar"),
            ("the list: zzz", "KEYBOARD"),
            (f"Keyboard: fr[^$]*{TYPE}", blanks),
        ]
    )
    assert text_of() == "work", text[-500:]
    assert f"You last saved on {date} " in " ".join(text.split()), (date, text[-300:])
    assert "hidden files" not in text and text.count("Welcome") > 1
    for found, button in ("us \n", False), ("us fr \n", True):
        open(f"{OURS}/keyboards", "w").write(found)
        first = session([(TYPE, "off")])
        assert ("Keyboard: us" in first) == button, (found, first[-600:])
    open(f"{OURS}/keyboards", "w").write("de fr us \n")
    shown = text[text.index("Right words") :]
    assert TYPE not in shown, "the words are gone from the screen"
    assert shown.index("You last saved") < shown.index("press Enter"), "the date waits for a reader"
    text = session(
        [(TYPE, "tulip-agency-gullible-unusual-ajar"), (f"open nothing[^$]*{TYPE}", "off")]
    )
    assert "Switching off" in text and text_of() is None
    assert "Right words" not in text and text.index("their order") < text.index("login name")


def test_normal_files_stay_out():
    setup(FIRST)
    os.mkdir(f"{HOME}/Normal files")
    write("Normal files/secret-of-the-day", "normal")
    need("Given up", last(("Normal files would go along[^$]*tries it now", "off"), GIVE_UP[1]))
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
    session()
    assert text_of() == "newest"
    big("big", 60)
    text = " ".join(terminal(f"{SAVE} last", GIVE_UP).split())
    need("Your storage place is full, and deleting your old saves did not help", text)


def test_half_empty_pieces():
    "a full place with room for the new work, but not enough to move what is half empty. It saves at once"
    setup(FIRST)
    os.mkdir(f"{HOME}/papers")
    for i in range(80):
        if i == 3:
            need("Saved:", last())  # these three are a small piece of their own
        big(f"papers/{i}", 0.9)
    need("Saved:", last())
    big("gone", 20)
    need("Saved:", last())
    for name in "gone", *(f"papers/{i}" for i in range(0, 80, 2)):
        os.remove(f"{HOME}/{name}")
    as_person("once")
    size = int(sh("du -sb /mnt/place1").split()[0])
    place(1, "--max-size", str(size + 500_000))
    big("new", 12)
    text = terminal(f"{SAVE} last", GIVE_UP)
    assert "Saved:" in text and "Not saved yet" not in text, text[-600:]
    left = int(sh("du -sb /mnt/place1").split()[0])  # 20 MB went and 12 came
    assert left < size - 7_000_000, f"{left} of {size}, there are still pieces that nobody needs"


def test_full_of_waste():
    "a full place whose pieces are all a little in use. There is only room to move a small one, and it begins with that"
    random.seed(1)
    setup(FIRST)
    big("film", 2)
    os.mkdir(f"{HOME}/.mail")
    for i in range(40):
        big(f".mail/{i}", 1)
    need("Saved:", last())
    session()
    assert layered(), "a big file is online, so nothing moves before the last save"
    for _ in range(8):
        for i in random.sample(range(40), 10):
            big(f".mail/{i}", 1)
        as_person("once")
    size = int(sh("du -sb /mnt/place1").split()[0])
    place(1, "--max-size", str(size + 3_000_000))
    for i in range(10):
        big(f".mail/{i}", 1)
    need("Saved:", last(*GIVE_UP))
    assert "additional files" not in restic("check"), "what a step could not end goes again"
    left = int(sh("du -sb /mnt/place1").split()[0])
    assert left < size * 0.7, f"{left} of {size}"
    session()
    assert len(os.listdir(f"{HOME}/.mail")) == 40


def full_to_the_end(tidied):
    "a place with old saves and a list of many files. 1 kB is free, its folders take 16"
    setup(FIRST)
    sh(f"echo 1 > {OURS}/my/count")  # a long session, so it does not tidy at the end
    os.mkdir(f"{HOME}/papers")
    for i in range(1500):
        write(f"papers/{i}", f"paper {i}")
    need("Saved:", last())
    for i in range(4):
        write("f", f"day {i}")
        big("mail", 0.3 if tidied else 0.007)
        need("Saved:", last())
    write("f", "newer")
    os.remove(f"{HOME}/mail")
    need("Saved:", last())
    sh(f"echo {int(not tidied)} > {OURS}/my/count")  # with 0 it tidies, then all stands in one list
    as_person("once")
    size = int(sh("du -sb /mnt/place1").split()[0]) + 17_000
    place(1, "--max-size", str(size))
    big("new", 0.02)
    return size


def test_no_room_for_a_list():
    "a full place takes not even the new list that tidying writes. Old saves go all the same"
    for tidied in True, False:
        full_to_the_end(tidied)
        need("Saved:", last(*GIVE_UP))
        assert saves() == 2, saves()
        session()
        assert text_of() == "newer" and os.path.getsize(f"{HOME}/new") == 20_000


def test_place_over_its_limit():
    """It takes nothing, not even a lock. Old saves and pieces go, but the list still names them,
    as after a pulled plug. Then a text comes back that was only there, and it is really saved"""
    size, before = full_to_the_end(True), len(pieces())
    place(1, "--max-size", "1000")
    assert "Saved:" not in last(*GIVE_UP)
    assert saves() == 1 and len(pieces()) < before, (saves(), before, pieces())
    place(1, "--max-size", str(size))
    session()
    assert text_of() == "newer" and len(os.listdir(f"{HOME}/papers")) == 1500
    write("f", "day 3")
    need("Saved:", last(*GIVE_UP))
    session()
    assert text_of() == "day 3"


def test_save_that_took_long():
    "LOSS: what was written while a long save ran comes along with a second one. Only when that one is good it is saved"
    setup(FIRST)
    clock, real = shutil.which("date"), f"{OURS}/restic"
    stub(
        "date",
        f'case "$*" in +%s) echo $(($({clock} +%s) + $(cat /mnt/later))) ;; *) exec {clock} "$@" ;; esac',
    )
    os.rename(real, f"{real}-real")
    open(real, "w").write(f"""#!{OURS}/busybox sh
        case " $* " in *' backup '*) ;; *) exec {real}-real "$@" ;; esac
        [ ! -e /mnt/long ] || [ ! -e /mnt/breaks ] || exit 1
        {real}-real "$@"; code=$?
        [ -e /mnt/long ] || {{ : > /mnt/long; echo $(($(cat /mnt/later) + 100)) > /mnt/later; echo "$work" > {HOME}/f; }}
        exit $code\n""")
    os.chmod(real, 0o755)
    for work, later in ("the work of an hour", 0), ("more work", 999):
        open("/mnt/later", "w").write(str(later))
        os.environ["work"] = work
        said = as_person("once")
        assert ("NOT SAVED" in said) == os.path.exists("/mnt/breaks"), said
        right = "the work of an hour\n"  # the second time the short save does not get there
        assert restic("dump latest /f").startswith(right), (work, said)
        open("/mnt/breaks", "w").close()
        os.remove("/mnt/long")
    os.rename(f"{real}-real", real)
    os.remove("/mnt/stubs/date")


def test_place_that_forgets_the_save():
    "LOSS: the place takes everything and says yes, and then the save is not in its list. So it is made again"
    setup(FIRST)
    write("f", "work of today")
    real = f"{OURS}/restic"
    os.rename(real, f"{real}-real")
    open(real, "w").write(f"""#!{OURS}/busybox sh
        case " $* " in *' backup '*) ;; *) exec {real}-real "$@" ;; esac
        before=$(ls /mnt/place1/snapshots); {real}-real "$@"; code=$?
        [ -e /mnt/forgot ] || for x in $(ls /mnt/place1/snapshots); do
          case $before in *$x*) ;; *) rm -f /mnt/place1/snapshots/$x; : > /mnt/forgot ;; esac; done
        exit $code\n""")
    os.chmod(real, 0o755)
    need("Saved:", last())
    os.rename(f"{real}-real", real)
    assert os.path.exists("/mnt/forgot") and restic("dump latest /f").startswith("work of today")


def test_what_a_place_says():
    "the reason of each No is told. Without the VPN nobody is asked, and a place counts as silent only after half a minute"
    open("/mnt/part", "w").write(f""". {OURS}/common.sh; places='https://a https://b'; use https://a
        for got in 200 401 429 403 000; do web() {{ echo $got; }}; note=; reach && echo fine || echo "$note"; done
        web() {{ : > /mnt/was-asked; echo 200; }}; rm -f /mnt/was-asked
        bare() {{ :; }}; reach || echo "$note"; [ ! -e /mnt/was-asked ] || echo asked
        bare() {{ false; }}; reach() {{ false; }}; moved() {{ echo 0; }}
        silent=2; sleep 11 & job=$!; attend; echo $?""")
    assert (
        sh(f"{OURS}/busybox sh /mnt/part 2>&1")
        == """fine
Your first storage place says no (401). It does not take your name and password.
Your first storage place says no (429). It was asked too often and wants a pause, perhaps an hour.
Your first storage place says no (403). Look at your account there.
Your first storage place can't be reached.
Your VPN is not there.
0
"""
    )


def test_place_that_forgets():
    "after Saved it moves pieces into new ones. The place says yes and loses one, so it goes there again"
    setup(FIRST)
    big("film", 2)  # only with a big file online it tidies at the end
    os.mkdir(f"{HOME}/papers")
    write("papers/1", "a paper")
    need("Saved:", last())
    session()
    if not layered():
        raise NoLayer
    for i in range(3):
        write("f", f"day {i}")
        need("Saved:", last())
    # The lists of the folders. A piece of the film could nobody bring back, it is not on the laptop
    newest = "find /mnt/place1/data -type f -size -1000k -printf '%T@ %p\\n' | sort -n | tail -1"
    lose = f'case " $* " in *" prune "*) : > /mnt/tidied; rm $({newest} | cut -d " " -f 2) ;; esac'
    stub("timeout", f'{shutil.which("timeout")} "$@"; code=$?; {lose}; exit $code')
    need("Saved:", last())
    os.remove("/mnt/stubs/timeout")
    assert os.path.exists("/mnt/tidied")
    text = session(limit=60)
    assert text_of("papers/1") == "a paper" and text_of() == "day 2", text[-600:]


# For what runs before there is a screen: a computer that is only files. Each of its programs writes down how
# it was called and does what the next line looks at. What stands in the file "busy" does not obey
PRETENDED = r"""
mkdir -p /mnt/pc0; cd /mnt/pc0; real=busybox-real; cp /run/second/busybox $real
mkdir -p bin dev proc/7/root proc/sys/kernel/usermodehelper proc/sys/net/core t/run/second t/run/initramfs run/second
(mkdir low; cd low; mkdir -p home/films proc sys var)
(mkdir new; cd new; mkdir -p dev home proc run sys/fs/selinux var etc/selinux/x/contexts/files)
(mkdir sys; cd sys; mkdir -p block class/block class/net/lo class/net/wlan0 devices fs/cgroup/a/b fs/pstore
  mkdir -p kernel/mm/lru_gen module/zswap/parameters)
chmod 711 low/var; ln -s /bin run/second/bin; : > t/run/initramfs/shutdown
cp /run/second/*.sh run/second; rm run/second/window.sh; cp /run/second/disks.sh t/run/second; echo 7 > number
mkdir -p etc/skel run/second/low/home/alice run/second/my sys/firmware/efi/efivars; echo of Linux > etc/skel/.profile
for x in $(./$real --list); do ln -s /$real bin/$x; done
program() { rm -f $1; { echo "#!/$real sh"
  echo 'PATH=/bin; echo "${0##*/}${*:+ $*}" >> /log; for last; do :; done'
  echo 'free() { ! echo "$0 $*" | grep -qwFf /busy; }'; cat; } > $1; chmod 755 $1; }
for x in chvt ip mkswap pivot_root restorecon rmmod setlogcons setvtrgb sleep stty su sync systemd-run udevadm usermod; do
  echo 'free "$@"' | program bin/$x; done
echo 'free "$@"' | program t/run/second/lock
program run/second/window << 'E'
read -r page; [ -z "$page" ] || echo "it has our screen" >> /log; free "$@"
E
cp run/second/window t/run/second
program bin/systemctl << 'E'
case $1 in list-jobs) cat /jobs ;; list-units) printf '%s loaded\n' second-start-save.service user@1000.service ;;
  *) free "$@" ;; esac
E
program run/second/busybox << 'E'
case $1 in setsid) echo here; echo fault >&2; cat /key > /run/second/my/key; [ ! -e /refused ] ;; sleep) exec /busybox-real "$@" ;; esac
E
program bin/fuser << 'E'
[ ! -e /held ] || : > /busy
E
program bin/poweroff << 'E'
kill -9 $PPID
E
program bin/blockdev << 'E'
! free "$@" || echo 1 > /sys/class/block/${last#/dev/}/ro
E
program bin/mount << 'E'
free "$@" && [ -d "$last" ] && case $* in *workdir=*) w=${*##*workdir=}; [ -d ${w%% *} ] ;; esac ||
  { echo "not mounted" >> /log; exit 1; }
! echo "$*" | grep -o '/dev/.* .*' >> /proc/mounts || :
E
program bin/umount << 'E'
free "$@" && ! grep -q " $last/" /proc/mounts || exit 1; grep -v " $last " /proc/mounts > /m; cat /m > /proc/mounts
E
program bin/chroot << 'E'
! free "$@" || echo $last >> /proc/filesystems
E
program bin/findmnt << 'E'
case $* in *TARGET,SOURCE,FSTYPE*) cat /in-use ;; *SOURCE*) cut -d ' ' -f 2 /in-use ;; *noexec*) [ -e /noexec ] ;;
  *) grep "^$last " /kinds | cut -d ' ' -f 2 ;; esac
E
# and those that start.sh calls
program bin/curl << 'E'
kill -QUIT $$; cat /sent
E
program bin/ps << 'E'
case "$*" in *tty*) echo pts/3 ;; '-o pgid='*) echo '   50' ;;
  *) printf ' %s\n' '50 root 51 sh' '60 root 61 bash' '60 root 62 vi' '70 alice 71 zsh' ;; esac
E
program bin/setfont << 'E'
read -r sign < /dev/tty9; [ "$sign" = . ] && free "$@"
E
for x in unshare setsid; do echo '[ "$1" != -m ] || shift; "$@"' | program bin/$x; done
program bin/pgrep << 'E'
[ -e /started ] && echo 7
E
program wait << 'E'
: > /started; read -r line; [ -z "$line" ] || echo "it takes what is $line" >> /log; echo noise
E
for x in nmcli prlimit; do : | program bin/$x; done
program bin/timeout << 'E'
while [ "$1" != curl ]; do shift; done; "$@"
E
program bin/getent << 'E'
grep "^$last:" /etc/passwd
E
cat > busybox << 'E'
#!/busybox-real sh
case $1 in --install) ;; env) echo "$*" >> /log ;; pivot_root | umount) "$@" ;; *) exec /busybox-real "$@" ;; esac
E
chmod 755 busybox; ln -s /log dev/kmsg; ln -s /log dev/tty; mknod dev/null c 1 3; : > dev/tty0; : > busy; : > proc/cmdline
# disks with parts and without, one that only holds another, one that is seen twice, and a drive without a disc
for x in sda:9 sda/sda1:4 sda/sda2:5 sdb:9 sdb/sdb1:9 sdc:9 sdd:9 vda:9 vdb:9 nvme0n1:9 nvme0c0n1:9 mmcblk0:9 sr0:0 \
  zram0:7; do n=${x%:*} d=${x%:*}; n=${n#*/}; mkdir -p sys/devices/$d/holders sys/devices/$d/device
  echo 0 > sys/devices/$d/ro; echo ${x#*:} > sys/devices/$d/size; : > sys/devices/$d/dev
  mknod dev/$n b 120 1 # a number that no disk ever has
  ln -s ../../devices/$d sys/class/block/$n
  case $d in */*) echo ${n#sd?} > sys/devices/$d/partition ;; *) ln -s ../devices/$d sys/block/$n ;; esac; done
cd sys/devices; : > sdd/holders/dm-0; rm nvme0c0n1/dev; mkdir nvme0n1/device/device mmcblk0/device/x
for x in sda sdb sdc sdd vda sr0; do : > $x/device/delete; done; : > vdb/remove; : > nvme0n1/device/device/remove
mkdir nvme0c0n1/device/device; : > nvme0c0n1/device/device/remove; cd ../..
printf '/dev/%s /oldroot%s ext4 rw 0 0\n' sda1 '' sda2 /home sdb1 /home/films vda /var tmpfs /run > proc/mounts
echo 'Filename Type Size Used Priority' > proc/swaps; echo 'MemTotal: 8000000 kB' > proc/meminfo; : > proc/filesystems
cd proc/7/root; echo alice > person; echo alice > /mnt/pc0/run/second/person; : > keyboards; : > vpn; : > wifi
tar czf tools -C /mnt/pc0/t run; printf '/%s /dev/%s %s\n' '' sda1 'ext4 /' home sda2 'btrfs /@home' \
  home/films sdb1 'ext4 /' var vda 'ext4 /' > mounts; cd /mnt/pc0
printf '/ overlay\n/home tmpfs\n' > kinds; echo alice:x:1000:1000::/home/alice:/bin/sh > etc/passwd
echo on > run/second/vpn; : > key; echo '9 poweroff.target start running' > jobs; echo page > dev/tty9
"""


def pretended(script, change):
    "what a script of ours does in there, after an order that changes something"
    if not os.path.exists("/mnt/pc0"):
        sh(PRETENDED)
    if not os.path.exists("/mnt/pc0/dev/sda"):
        raise NoLayer
    sh("rm -rf /mnt/pc; cp -a /mnt/pc0 /mnt/pc")
    open("/mnt/pc/script", "w").write(re.sub("> /dev/(kmsg|tty)\\b", r">> /dev/\1", script))
    sh(f"cd /mnt/pc; {change}")
    run = "echo typed | chroot /mnt/pc /busybox-real env PATH=/nowhere /busybox-real sh /script > /mnt/pc/said 2>&1"
    first = 'trap "echo systemd shows nothing any more >> /mnt/pc/log" 55; sleep 99 & p=$!'
    sh(f"unshare -fp --kill-child bash -c '{first}; {run}; kill -0 $p && echo > /mnt/pc/lives'")
    return open("/mnt/pc/log").read()


def said_beside():
    "what came out of it without being written to a place of its own"
    return open("/mnt/pc/said").read()


def removed():
    "the drives that power-off.sh took out of Linux"
    gone = sh("cd /mnt/pc/sys/devices; grep -rlx 1 --include=delete --include=remove * | sort")
    return " ".join(gone.split())


# all that it asks Linux for when everything fits
ORDERS = """mount -o remount,kmsg_bytes=0 /sys/fs/pstore
stty -echo
umount /oldroot/run
umount /oldroot/var
umount /oldroot/home/films
umount /oldroot/home
umount /oldroot
sync
blockdev --setro /dev/mmcblk0
blockdev --setro /dev/nvme0c0n1
blockdev --setro /dev/nvme0n1
blockdev --setro /dev/sda
blockdev --setro /dev/sda1
blockdev --setro /dev/sda2
blockdev --setro /dev/sdb
blockdev --setro /dev/sdb1
blockdev --setro /dev/sdc
blockdev --setro /dev/sdd
blockdev --setro /dev/vda
blockdev --setro /dev/vdb
<5>second-start: the disks are closed
mount -t ext4 -o ro,noload /dev/sda1 /low/
mount -t btrfs -o ro,subvol=/@home /dev/sda2 /low/home
mount -t ext4 -o ro,noload /dev/sdb1 /low/home/films
mount -t ext4 -o ro,noload /dev/vda /low/var
sleep .5
lock hide /dev/sda 1
lock hide /dev/sda 2
lock hide /dev/sdb 1
mount --bind /proc /low/proc
mount --bind /sys /low/sys
chroot /low /sbin/modprobe overlay
umount /low/proc /low/sys
mount -t tmpfs -o mode=755,size=2734m m /mem
mount -t overlay -o lowerdir=/low/,upperdir=/mem/up1,workdir=/mem/work1 o /new/
mount -t overlay -o lowerdir=/low/var,upperdir=/mem/up2,workdir=/mem/work2 o /new/var
mount -t tmpfs -o mode=755,nosuid,nodev r /new/run
mount -t tmpfs -o mode=700,size=100%,noswap i /new/run/initramfs
chroot /new /run/second/busybox --install -s /run/second/bin
mount -t tmpfs -o mode=755,nosuid,nodev,size=3515m h /new/home
mount --rbind /low /new/run/second/low
ip addr flush dev wlan0
window end
chvt 1
stty -echo
mount -t proc -o nosuid,noexec,nodev proc /new/proc
mount -t sysfs -o nosuid,noexec,nodev sysfs /new/sys
mount -t devtmpfs -o nosuid,mode=755 devtmpfs /new/dev
rmmod zram
mount --bind /proc /low/proc
mount --bind /sys /low/sys
chroot /low /sbin/modprobe zram
umount /low/proc /low/sys
mkswap /dev/zram0
chroot /new /run/second/busybox swapon /dev/zram0
umount -l /low
umount -l /mem
umount -l /run
umount -l /sys
umount -l /dev
umount -l /proc
env -i HOME=/ TERM=linux /busybox switch_root -c /dev/console /new /run/second/lock /sbin/init
"""


def test_disks_are_closed_or_the_laptop_goes_off():
    "power-off.sh closes them before anything else, and nothing happens any more when one thing does not fit"
    script = open(f"{SOURCE}/power-off.sh").read()
    log = pretended(script, "")
    assert log == ORDERS and not os.path.exists("/mnt/pc/lives"), log
    # what nobody needs goes away, and nothing else
    assert (
        removed() == "nvme0n1/device/device/remove sdc/device/delete sr0/device/delete vdb/remove"
    ), removed()
    files = sh(
        "cd /mnt/pc/new/run; find . -type f | sort; stat -c %a second/my /mnt/pc/mem/up2"
    ).split()
    assert " ".join(files).replace("./", "") == (
        "initramfs/busybox initramfs/lock initramfs/shutdown "
        "second/disks.sh second/keyboards second/lock second/mounts second/person second/vpn second/wifi second/window "
        "udev/rules.d/99-second-start.rules 700 711"
    )
    # the desktop offers none of the closed disks. By name, so what comes later is offered
    rules = open("/mnt/pc/new/run/udev/rules.d/99-second-start.rules").read()
    names = "mmcblk0 nvme0c0n1 nvme0n1 sda sda1 sda2 sdb sdb1 sdc sdd vda vdb".split()
    assert rules == "".join(f'KERNEL=="{x}", ENV{{UDISKS_IGNORE}}="1"\n' for x in names), rules
    values = "proc/sys/kernel/usermodehelper/bset proc/sys/kernel/kexec_load_disabled proc/sys/kernel/panic_on_oops proc/sys/net/core/skb_defer_max"
    values = sh(
        f"cd /mnt/pc; cat {values} sys/block/zram0/disksize sys/kernel/mm/lru_gen/min_ttl_ms"
    ).split("\n")
    assert values == ["4288020479 511", "1", "0", "0", "12500M", "1000", ""], values
    assert os.listdir("/mnt/pc/sys/fs/cgroup") == []
    second = log.split("\n")[-2].replace("/sbin/init", "{}/init\n")
    # the memory that was kept for a second Linux after a crash (kdump) belongs to the session
    assert pretended(script, "echo 536870912 > sys/kernel/kexec_crash_size") == ORDERS
    assert open("/mnt/pc/sys/kernel/kexec_crash_size").read() == "0\n"
    # NixOS makes its passwords itself, and for that it sees the normal home for a moment
    log = pretended(
        script, "echo init=/nix/store/old/init init=/nix/store/a-nixos/init quiet > proc/cmdline"
    )
    nixos = "/nix/store/a-nixos"
    need(f"chroot /low {nixos}/sw/bin/modprobe -d {nixos}/kernel-modules overlay\n", log)
    need(
        f"mount --bind /low/home /new/home\nchroot /new {nixos}/prepare-root\numount /new/home\n",
        log,
    )
    assert log.endswith(second.format(nixos)), log[-900:]
    # without groups for memory the last step could go into the swap
    log = pretended(script, "echo quiet cgroup_disable=pressure,memory > proc/cmdline")
    assert "modprobe overlay" in log and "modprobe zram" not in log, log
    # Fedora: SELinux only watches until systemd reads its rules, and the new folders get their labels
    log = pretended(script, "mkdir -p sys/fs/selinux; echo 1 > sys/fs/selinux/enforce")
    assert open("/mnt/pc/sys/fs/selinux/enforce").read() == "0\n" and log.endswith(
        second.format("/sbin")
    ), log[-900:]
    need("mount -t selinuxfs s /new/sys/fs/selinux\nchroot /new /sbin/restorecon -F / /home ", log)
    need("/var /home\nchroot /new /sbin/restorecon -RFx /run /run/initramfs\n", log)
    labels = open("/mnt/pc/new/etc/selinux/x/contexts/files/file_contexts.local").read()
    assert labels == "/run/(second|initramfs/busybox)(/.*)? system_u:object_r:bin_t:s0\n"
    need(
        "mount -t pstore -o kmsg_bytes=0 p /sys/fs/pstore\n",
        pretended(script, "echo /sys/fs/pstore > busy"),
    )
    # a program that holds the normal system is ended, and then all goes on
    log = pretended(script, "echo /oldroot/home > busy; : > held")
    need("fuser -k -m /oldroot /oldroot/home /oldroot/home/films\numount -l /oldroot/dev\n", log)
    need("umount -l /oldroot/proc\numount -l /oldroot/sys\numount -l /oldroot/run\n", log)
    assert log.endswith(ORDERS[ORDERS.index("sync\n") :]), log
    for change, why in (
        (": > proc/7/root/mounts", "the tools are missing"),
        ("echo /oldroot > busy", "the normal system is still in use"),
        (
            "echo '/dev/sdb /elsewhere ext4 rw 0 0' >> proc/mounts",
            "the normal system is still in use",
        ),
        ("echo '/dev/sda2 partition 9 0 -2' >> proc/swaps", "the normal system is still in use"),
        ("echo /dev/sda2 > busy", "still open: sda2"),
        ("echo /low/home > busy", "/home of the normal system can not be read"),
        ("echo overlay > busy", "no overlay in this Linux"),
        ("echo /new/ > busy", "no memory"),
        ("echo noswap > busy", "no memory"),
        ("echo /new/home > busy", "no memory for the home"),
        ("mkdir proc/sys/kernel/usermodehelper/bset", "Linux keeps its rights"),
        ("mkdir sys/kernel/kexec_crash_size", "a crash would write the memory to a disk"),
    ):
        log = pretended(script, change)
        assert log.endswith(f"<1>second-start: {why}, switching off\nsleep 3\npoweroff -f\n"), (
            why,
            log[-900:],
        )
        # Linux can't close a drive for discs that holds none, so it goes before all are looked at
        assert removed() == "sr0/device/delete" or "sda2" not in why, removed()


def test_run_of_the_normal_system_is_empty():
    "it stays below the second system. Our own folder in it and what is mounted there are left alone"
    script = open(f"{SOURCE}/power-off.sh").read()
    log = pretended(
        script,
        """mkdir -p run/udev/data run/initramfs/bin run/user; mount -t tmpfs t run/user; ln -s x run/link
        echo x | tee run/nologin 'run/udev/data/a b' run/initramfs/bin/x run/user/x""",
    )
    left = sh("cd /mnt/pc/run; find . ! -type d | sort; umount user").split("\n")
    assert left == ["./initramfs/bin/x", "./user/x", ""], left
    assert log == ORDERS, log
    # without any file there, and without the folder itself, all goes on too
    for change in ("rm -r run/*", "rm -r run"):
        log = pretended(script, change)
        assert log.endswith(ORDERS[ORDERS.index("umount -l /low") :]), log[-900:]


CLOSED = "for x in sys/class/block/*/ro; do echo 1 > $x; done; "


def test_second_look_before_the_login():
    "the second system looks once more at the disks and the memory. Else the laptop goes off"
    script = open(f"{OURS}/before-login.sh").read()
    script = script[: script.index("# only for the person")] + 'echo "goes on with $home" >> /log'
    log = pretended(script, CLOSED)
    assert log.endswith("goes on with /home/alice\n"), log
    for change, why in (
        ("echo 0 > sys/class/block/sda1/ro", "still open: sda1"),
        ("echo / ext4 > kinds", "no memory on top"),
        ("echo / overlay > kinds", "no memory for the home"),
        ("echo '/dev/sda2 partition 9 0 -2' >> proc/swaps", "swap is on"),
        (": > etc/passwd", "nobody to log in"),
    ):
        log = pretended(script, CLOSED + change)
        assert log.endswith(f"<1>second-start: {why}, switching off\nsleep 3\n"), (why, log[-900:])


# what before-login.sh does when it finds nothing wrong
BEFORE = """findmnt -no FSTYPE /
findmnt -no FSTYPE /home
getent passwd alice
getent passwd alice
restorecon /home/alice
mount -o remount,ro /sys/firmware/efi/efivars
setvtrgb /run/second/colors
setlogcons 1
chvt 9
window end
it has our screen
udevadm settle -t 20
systemctl start systemd-vconsole-setup
setfont -d -C /dev/tty9
busybox setsid -c /run/second/busybox sh /run/second/screen.sh /home/alice alice
fault
mount --rbind /run/second/low/home/alice /home/alice/Normal files
busybox sh /run/second/save-as-person.sh timer
systemctl start --job-mode=ignore-dependencies second-start-last
chvt 1
setlogcons 0
systemd shows nothing any more
"""


def test_before_the_login():
    "our screen comes first, then the saves begin. Without a good end of our screen nobody can log in"
    script = "set -eu\n" + open(f"{OURS}/before-login.sh").read()
    made = f"""{CLOSED} echo 'alice:x:1000:100::/home/alice:/bin/sh' > etc/passwd; echo A=1 > etc/environment
        mkdir -p home/alice/drive; ln -s /etc 'home/alice/Normal files'; ln -s /etc/passwd home/alice/link
        mount -t tmpfs t home/alice/drive; : > home/alice/drive/file; echo "tor='yes'" > key"""
    log = pretended(script, made)
    owner = sh("cd /mnt/pc; stat -c %u etc/passwd home/alice/drive/file; umount home/alice/drive")
    assert log == BEFORE, log
    assert owner == "0\n0\n", "what a link or a network drive leads to belongs to somebody else"
    shown = "run/second/color.ppm etc/environment run/environment.d/* run/second/my/vpn"
    shown = sh(f"cd /mnt/pc; cat {shown}; head -qc 9 run/second/colors").split("\n")
    words = ["", "TRACKER_EXTRACTOR_RULES_DIR=/", "TOR_PROVIDER=none"]
    assert shown == ["P3 1 1 255 44 79 64", "A=1", *words, *words, "on", "44,170,0,"], shown
    assert open("/mnt/pc/dev/tty9").read() == "here\n", "our screen has a text screen of its own"
    zswap = "/mnt/pc/sys/module/zswap/parameters/enabled"
    assert open(zswap).read() == "N\n", "Linux keeps the last page of a second swap"
    for name, of in {
        "home/alice": "1000 100 700",
        "home/alice/Normal files": "1000 100 755",  # no link, that could lead our mount anywhere
        "run/second/my/key": "1000 100 644",
        "etc/NetworkManager/dispatcher.d/50-second-start": "0 0 755",
    }.items():
        assert sh(f"stat -c '%u %g %a' '/mnt/pc/{name}'") == of + "\n", name
    # none of these has to be there or to work
    ends = "second-start-last\nchvt 1\nsetlogcons 0\nsystemd shows nothing any more\n"
    less = f"""{CLOSED} mkdir -p etc/xdg/plasma-welcomerc; rm -r run/second/low; : > bin/tour; chmod 755 bin/tour
        ln -s tour bin/gnome-tour; printf '%s\\n' efivars window udevadm vconsole setfont tour > busy"""
    log = pretended(script, less)
    need(
        "sh /run/second/screen.sh /home/alice alice\nfault\nmount --bind /dev/null /bin/tour\n", log
    )
    assert log.endswith(ends) and "welcomerc: Is a directory\n" in log, log
    assert said_beside() == "", "who looks for a fault finds all of them in one log"
    assert "TOR_PROVIDER" not in open("/mnt/pc/etc/environment").read(), (
        "only who takes Tor needs the word"
    )
    worse = f"""{CLOSED} mkdir -p home/alice etc/environment etc/xdg/autostart/second-start.desktop
        : > 'home/alice/Normal files'; echo files > busy; echo "tor='yes'" > key"""
    log = pretended(script, worse)
    assert log.endswith(ends), log
    log = pretended(script, CLOSED + ": > refused; rm bin/restorecon")
    assert log.endswith(
        "second/screen.sh /home/alice alice\nfault\nsystemd shows nothing any more\n"
    ), log
    # a login shell in the normal home, of Homebrew or Nix. Without one nobody gets in
    log = pretended(script, made.replace(":/bin/sh'", ":/home/alice/.nix-profile/bin/zsh'"))
    need("\nusermod -s /bin/sh alice\n", log)


# the last hour of a session. All programs of the person end before the last save
LAST = """setlogcons 1
chvt 9
systemctl list-units --plain --no-legend second-start-save.service *getty@* *kmsconvt@* ly@* user@* session-*
systemctl stop --job-mode=ignore-dependencies display-manager
systemctl stop --job-mode=ignore-dependencies xdm
systemctl stop --job-mode=ignore-dependencies second-start-save.service
systemctl stop --job-mode=ignore-dependencies user@1000.service
umount -a -l -t nfs,nfs4,cifs
window end
chvt 9
window end
it has our screen
getent passwd alice
getent passwd alice
getent passwd alice
busybox setsid -c /run/second/busybox su -s /run/second/bin/sh alice -c cd; exec /run/second/busybox sh /run/second/save.sh last
sleep 4
systemctl list-jobs
systemctl poweroff -f
systemctl kill -s KILL user@* session-*
systemd shows nothing any more
"""


def test_power_off_of_the_session():
    "the last save comes after the programs of the person, whatever does not want to end, and then the laptop goes off"
    script = open(f"{SOURCE}/second/save-as-person.sh").read()
    script = script.replace("sleep 30;", "sleep 2;").replace(
        "(chvt 9 &)", "chvt 9"
    )  # in a fixed order
    script = f"set -- last\n{script}\n/busybox-real sleep 3"
    made = """mkdir -p home/alice/drive tmp var/tmp; : > home/alice/made-with-sudo
        ln -s /etc/passwd home/alice/link; mount -t tmpfs t home/alice/drive; : > home/alice/drive/file
        """

    def orders(change):
        log = pretended(script, made + change).replace("busybox sleep 2\n", "")
        owner = sh(
            "cd /mnt/pc; stat -c %u etc/passwd home/alice/drive/file; umount home/alice/drive"
        )
        assert owner == "0\n0\n", "what a link or a network drive leads to belongs to somebody else"
        return log

    each = "sh -c while /run/second/busybox sleep 300; do /run/second/busybox sh /run/second/save-as-person.sh"
    log = pretended(script.replace("set -- last", "set -- timer"), "")
    need(
        f"--unit second-start-save --slice second -p OOMPolicy=continue /run/second/busybox {each} once; done\n",
        log,
    )

    log = orders("")
    assert log == LAST, log
    assert os.stat("/mnt/pc/home/alice/made-with-sudo").st_uid == 1000, (
        "later nobody can give it back"
    )
    page = open("/mnt/pc/dev/tty9").read()
    assert page == "fault\n" and said_beside() == "", (
        page,
        said_beside(),
    )  # the last one to write there
    log = orders(": > refused")
    assert log == LAST.replace("sleep 4\n", ""), "who gave up the save has read it already"
    log = orders("echo 9 reboot.target start running > jobs")
    assert log == LAST.replace("systemctl poweroff -f\n", ""), "a restart is no power-off"


# what start.sh shows and does when the laptop fits
FETCHED = """  Version 9 of 2027-01-01.
nmcli -t -f UUID,TYPE con show --active
nmcli -g 802-1x.password-flags con show none
nmcli -e no -g connection.permissions,802-11-wireless-security.psk-flags con show none
stty -echo
findmnt -O noexec /run

  Fetching the tools ...
unshare -m sh /script fetch alice de-latin1 fr us
mount -t ramfs -o mode=700 r /run/second
getent passwd alice
timeout --foreground 600 curl -qfsS --connect-timeout 20 -y 20 -Y 1000 --max-filesize 99 -- https://start.nails.run/c
curl -qfsS --connect-timeout 20 -y 20 -Y 1000 --max-filesize 99 -- https://start.nails.run/c
findmnt -vrno TARGET,SOURCE,FSTYPE,FSROOT,OPTIONS
ip route get 1.1.1.1
findmnt -vrno SOURCE -t nosquashfs
setsid unshare
unshare
mount --bind /dev dev
mount -t proc p proc
pivot_root . old
umount -l /old
wait 720 /dev/sda1 /dev/sda2 /dev/sdb1
ps -t pts/3 -o pgid=,user=,pid=,comm=
prlimit -n0 -p 61

  Ready. Click "Power off" within ten minutes. Later this is forgotten.
  For another try open a new terminal.
  Never type your five words here, another screen asks for them.
pgrep -u alice ^dbus-
stty echo
"""


def test_start_whole():
    "the public lines fetch the tools into memory and leave the small program waiting, or change nothing"
    script = "export PATH=/bin CAME=/run; FINGERPRINT=$(sha256sum < /sent | cut -c1-64) SIZE=99\n"
    script += (
        open(f"{SOURCE}/addresses.sh").read()
        + "VERSION=9 DATE=2027-01-01 NAME=public-words; cd /run/x\n"
    )
    script += START[: START.index("look() {")] + "look() { person=alice home=/home/alice; }\n"
    script += START[START.index("as_person() {") :] + "\nwait\n"
    make = """mkdir -p c usr/share/systemd run/current-system/systemd/share/systemd etc/default proc/self run/x
        cp busybox wait c; echo off > c/shutdown; tar czf sent -C c busybox wait shutdown; rm -r c run/second
        for x in run/x/w1 run/x/w2; do { printf '%s\\n' public '-----END 1' keys '-----END 2'; cat script; } > $x; done
        echo 'de-latin1 de pc105 - x' > usr/share/systemd/kbd-model-map
        echo 'fr fr pc105 - x' > run/current-system/systemd/share/systemd/kbd-model-map
        echo 'XKBLAYOUT="de,fr"' > etc/default/keyboard; echo 0::/a > proc/self/cgroup
        printf '%s\\n' '/ /dev/sda1 ext4 / rw' '/srv /dev/sda1 ext4 /srv rw' '/boot /dev/sdb1 ext4 / rw' \
          '/home /dev/sda2 btrfs /@home rw,subvol=/@home' '/data /dev/sda2 btrfs /@home/x rw,subvol=/@home' \
          '/run tmpfs tmpfs / rw' > in-use
        """

    def orders(change=""):
        log = re.sub(" *\n *\n", "\n\n", pretended(script, make + change)).replace(" \n", "\n")
        log = re.sub(r"unshare -m sh -ec\n(.*\n){4}", "unshare\n", log)
        # the order of these is not always the same
        return re.sub(r"(pgrep -u 0 -f \^@wait|sleep .2|ps -o .*)\n", "", log)

    log = orders()
    assert log == FETCHED and said_beside() == "", (log, said_beside())
    files = sh(
        "cd /mnt/pc/run/second; cat person keyboards mounts; stat -c '%a %n' busybox shutdown tools vpn wait wifi"
    )
    assert files.split("\n") == [
        "alice",
        "alice:*:1000:1000::/home/alice:/bin/sh",
        "de-latin1 fr us ",
        "/ /dev/sda1 ext4 /",
        "/home /dev/sda2 btrfs /@home",
        *("755 busybox", "644 shutdown", "644 tools", "644 vpn", "755 wait", "600 wifi", ""),
    ], files
    assert open("/mnt/pc/sys/fs/cgroup/a/memory.swap.max").read() == "0\n"
    assert open("/mnt/pc/sys/fs/cgroup/cgroup.procs").read().strip().isdigit(), (
        "the log counts nothing"
    )
    log = orders(
        "mkdir root; : > public-words; : > root/public-words; : > noexec; : > run/x/w3; sed -i s,CAME=/run,CAME=/home, script"
    )
    need("\nmount -o remount,exec /run\n", log)
    left = os.path.exists("/mnt/pc/public-words"), os.path.exists("/mnt/pc/root/public-words")
    assert left == (False, False), "an earlier try left the first file there"
    need("  The first file lay in /home for a moment and not in memory.\n", log)
    need("  Only 0 of 3 places had this program, so it may be an old one.\n", log)
    need("  Only 2 of 3 places had this program.\n", orders(": > run/x/w3"))
    log = orders(": > run/x/w3; : > run/x/w2")
    need("  Only 1 of 3 places had this program, so it may be an old one.\n", log)
    log = orders("echo 'echo x' >> bin/curl")
    assert log.endswith(
        "  The tools did not come whole. Type the lines again.\n  Nothing was changed.\nstty echo\n"
    ), log
    for change in "echo x > sent", "echo ramfs > busy":
        log = orders(change)
        assert log.endswith("  No memory.\n  Nothing was changed.\nstty echo\n"), log
    log = orders(": > wait")
    need(
        "  The waiting program did not start. Type the lines again.\n  Nothing was changed.\n", log
    )


def limits(total):
    "what / and the hidden home may take on a laptop with so many MB of memory"
    part = open(f"{SOURCE}/power-off.sh").read()
    open("/mnt/meminfo", "w").write(f"MemTotal: {total * 1024} kB\n")
    room = "".join(re.findall(r"^room=.*\n", part, re.M)).replace("/proc/meminfo", "/mnt/meminfo")
    sizes = re.findall(r"tmpfs -o \S*size=(\$\(\(.*?\)\))m", part)
    open("/mnt/limits", "w").write(f"{room}echo {' '.join(sizes)}\n")
    return [int(x) for x in sh(f"{OURS}/busybox sh /mnt/limits").split()]


def test_both_full():
    "/ and the home leave memory for programs, and with both full a save still works"
    for total in 2600, 3800, 7700, 15600, 64000:
        both = limits(total)
        print("  ", total, "MB: / and the home get", both)
        assert len(both) == 2 and min(both) > 400
        assert total - sum(both) >= max(1500, total * 0.2 - 1), (total, both)
    top, home = limits(2600)
    setup(FIRST)
    write("f", "work")
    sh(
        f"mount -o remount,size={home}M /home; mount -t tmpfs -o size={top}M t /tmp; mkdir {HOME}/.cache"
    )
    sh(f"for d in /tmp {HOME}/.cache; do dd if=/dev/zero of=$d/fill bs=1M; done")
    assert sh("stat -f -c %a /tmp /home").split() == ["0", "0"]
    text = last()
    sh("umount /tmp")
    need("Saved:", text)
    session()
    assert text_of() == "work"


def test_quota_in_a_name():
    "only the place itself says that it is full, not the name of a file"
    setup(FIRST)
    os.makedirs(f"{HOME}/QuotaManager")
    for i in range(4):
        write("f", f"text {i}")
        need("Saved:", last())
    before = snapshots()
    os.chmod(f"{HOME}/QuotaManager", 0)
    text = as_person("last", ("when you have read this", ""))
    assert "Saved:" in text and "allowed to read them: QuotaManager" in text, text[-600:]
    assert len(snapshots() - before) == 1, (before, snapshots())
    # a place that goes away while a file with this name is sent
    os.rmdir(f"{HOME}/QuotaManager")
    big("quota", 200)
    before = snapshots()

    def stop():
        while "quota" not in open(f"{OURS}/my/said").read():
            time.sleep(0.05)
        place(1, on=False)

    threading.Thread(target=stop, daemon=True).start()
    timer = threading.Timer(45, lambda: place(1))
    timer.start()
    text = last(limit=150)
    timer.join()
    assert "Saved:" in text and len(snapshots() - before) == 1, (before, snapshots(), text[-500:])


def test_room_for_the_last_save():
    "what programs left in /tmp and /var/tmp goes, but nothing that lies elsewhere"
    text = open(f"{SOURCE}/second/save-as-person.sh").read()
    part = re.search(r"  last\)(.*?)on_screen", text, re.S)[1]
    stub("setlogcons", "true")
    stub("chvt", "true")
    stub("top", "true")
    kinds = {  # what lies at /var/tmp, and if it stays
        "memory": ("mkdir /var/tmp; mount -t tmpfs t /var/tmp", False),
        "memory on top of a disk": (
            "cd /var; mkdir tmp low up work; mount -t ramfs r low; mount -t overlay o tmp"
            " -o lowerdir=low,upperdir=up,workdir=work",
            False,
        ),
        "a link into the hidden home": (f"ln -s {HOME} /var/tmp", True),
        "the hidden home": (f"mkdir /var/tmp; mount --bind {HOME} /var/tmp", True),
        "a disk or another computer": ("mkdir /var/tmp; mount -t ramfs r /var/tmp", True),
    }
    for name, (command, stays) in kinds.items():
        empty_home()
        for folder in "/tmp", "/var":  # never the ones of the computer that runs this test
            subprocess.run(["mount", "-t", "tmpfs", "t", folder], check=True)
        sh(
            f"{command}; mkdir -p /tmp/a/b /tmp/stick /tmp/systemd-private-x; ln -s {HOME} /tmp/link"
        )
        subprocess.run("mount -t ramfs r /tmp/stick", shell=True, check=True)
        sh("cd /tmp; for x in f a/b/f stick/f systemd-private-x/f /var/tmp/f; do echo x > $x; done")
        write("mine", "x")
        open("/mnt/part", "w").write(part)
        print(f"   /var/tmp is {name}: " + sh(f"{OURS}/busybox sh /mnt/part 2>&1"))
        assert sorted(os.listdir("/tmp")) == ["stick", "systemd-private-x"], os.listdir("/tmp")
        assert os.path.exists("/tmp/stick/f") and os.path.exists("/tmp/systemd-private-x/f")
        assert os.path.exists("/var/tmp/f") == stays and text_of("mine") == "x", name
        sh("umount /tmp/stick /var/tmp; umount /tmp /var")


def test_left_out_without_a_word():
    "whatever restic could not read is told, also when its message looks unusual. Vanished files are not"
    setup(FIRST)
    os.makedirs(f"{HOME}/work")
    write("work/plan", "x")
    os.chmod(f"{HOME}/work", 0o600)  # nobody can enter a folder without its x
    need("plan", as_person("once"))
    os.chmod(f"{HOME}/work", 0o700)
    for name in "line\nend", "\udcff\udcfe bad":  # the second one is no UTF-8, from an old zip
        open(f"{HOME}/{name}", "w").close()
        os.chmod(f"{HOME}/{name}", 0)
        need("NOT SAVED, because you are not allowed", as_person("once"))
        os.remove(f"{HOME}/{name}")
    big("large", 200)
    end = threading.Event()

    def come_and_go():
        while not end.is_set():
            for work in open, os.remove:
                for i in range(300):
                    work(f"{HOME}/work/t{i}", *(["w"] if work is open else []))

    runs = threading.Thread(target=come_and_go)
    runs.start()
    said = as_person("once")
    end.set()
    runs.join()
    assert "NOT SAVED" not in said, said


def test_holes_and_caches():
    "a file with a hole stays small. The .cache at the top of the home and those of Flatpak and snap stay out"
    setup(FIRST)
    with open(f"{HOME}/disk of a virtual computer", "wb") as file:
        file.write(b"boot")
        file.truncate(400_000_000)
    out = ".cache", ".var/app/org.a.B/cache", "snap/firefox/common/.cache"
    kept = "work/.cache", ".var/app/org.a.B/data", "snap/firefox/common/.mozilla"
    for folder in *out, *kept:
        os.makedirs(f"{HOME}/{folder}")
        write(f"{folder}/f", "x")
    need("Saved:", last())
    text = session()
    file = os.stat(f"{HOME}/disk of a virtual computer")
    assert file.st_size == 400_000_000 and memory() < 9, (file, memory(), text[-500:])
    assert [text_of(f"{x}/f") for x in kept] == ["x"] * 3
    assert not [x for x in out if os.path.exists(f"{HOME}/{x}/f")]


def test_somebody_was_there_first():
    "a service of the normal system made a folder where the save has a link"
    setup(FIRST)
    os.makedirs(f"{HOME}/dotfiles")
    os.symlink("dotfiles", f"{HOME}/.config")
    need("Saved:", last())
    empty_home()
    os.makedirs(f"{HOME}/.config/sync")
    write(".config/sync/list", "x")
    steps = [*type_words(), (f"{DATE}|Open an older save", "off")]
    text = terminal(f"{OURS}/busybox sh {OURS}/screen.sh {HOME} root", steps)
    assert "You last saved on" in text and os.path.islink(f"{HOME}/.config"), text[-500:]


def test_forgotten_setup():
    "who types new and forgets the setup is told so every five minutes"
    fresh()
    mine = "old=1 new=1 gone=1 had=1 two=mine weak=mine known=1"  # a person can have words like these in the settings
    need("There is no storage place yet. Type:  sh /run/setup", terminal(f"{SETUP} second"))
    said = as_person("once")
    assert (
        said.endswith("type: sh /run/setup") and "Nothing is saved yet. Finish the setup." in said
    ), said
    assert last() == "Nothing is saved This session is forgotten."
    # and when it is done the desktop takes that away
    open(f"{OURS}/my/message", "w").write("u 7\n")
    stub("busctl", 'echo "$*" >> /mnt/taken')
    text = terminal(
        f"{mine} {SETUP}", [(DRAW, slip), (TYPE, "new"), *type_words(), *addresses(FIRST)]
    )
    assert "Done." in text and "mine" not in text, text[-600:]
    assert open("/mnt/taken").read().endswith("CloseNotification u 7\n")


def test_message():
    "a failed save is told on the desktop without the address, the next good one takes its place"
    setup(FIRST)
    open(f"{OURS}/person", "w").write("alice\n")
    # nobody can become somebody else in here, so the part that does it only runs the command
    part = open(f"{SOURCE}/second/save-as-person.sh").read().replace("$busybox su", "become")
    open("/mnt/part", "w").write(part)
    stub("become", f'while [ "$1" != -c ]; do shift; done; exec {OURS}/busybox sh "$@"')
    stub("wall", "cat >> /mnt/wall")
    stub("busctl", 'echo "$9 ${12}" >> /mnt/told; echo u 7')
    once = f"{OURS}/busybox sh /mnt/part once"
    sh(once)
    assert not os.path.exists("/mnt/told"), "a good save has nothing to say"
    place(1, on=False)
    sh(once)
    place(1)
    for _ in range(2):
        sh(once)
    told = open("/mnt/told").read()
    assert re.fullmatch(
        "0 Your files are NOT SAVED since .*[.] Your storage place can't be reached[.]\n"
        "7 Now your files are saved[.]\n",
        told,
    ), told
    assert not os.path.exists("/mnt/wall"), (
        "in a terminal of KDE this lies over the question of the setup"
    )
    stub("busctl", "exit 1")
    place(1, on=False)
    sh(once)
    assert "NOT SAVED" in open("/mnt/wall").read() and max(map(len, open("/mnt/wall"))) < 80


def test_message_with_an_old_name():
    "the desktop takes no name out of an old zip, that is no UTF-8. The message comes all the same"
    part = open(f"{SOURCE}/second/save-as-person.sh").read().replace("$busybox su", "become")
    open("/mnt/part", "w").write(part[: part.index("case $1 in")] + 'tell "$1"\n')
    stub("become", f'while [ "$1" != -c ]; do shift; done; exec {OURS}/busybox sh "$@"')
    stub("wall", "cat > /dev/null")
    stub(
        "busctl",
        """python3 -I -c 'import sys; sys.argv[1].encode()' "${12}" || exit 1; echo "${12}" >> /mnt/old; echo u 7""",
    )
    open(f"{OURS}/person", "w").write("alice\n")
    for text in b"NOT SAVED: M\xc3\xa4rz", b"NOT SAVED: alt \xff\xfe":
        subprocess.run([f"{OURS}/busybox", "sh", "/mnt/part", text], check=True)
    assert open("/mnt/old").read() == "NOT SAVED: März\nNOT SAVED: alt \n"


def test_setup_with_sudo():
    "with sudo it would leave notes of root, and then the person could save nothing any more"
    setup(FIRST)
    session()
    sh(f"chown -R 1000:1000 {HOME} {OURS}/my")
    text = terminal(f"{SETUP} second", [("second address", f"rest:{SECOND}")], 40)
    need("without sudo", text)
    # and what root made there all the same belongs to the person before the last save
    open(f"{OURS}/my/lock", "w").close()
    part = re.search("^    find.*chown.*", open(f"{SOURCE}/second/save-as-person.sh").read(), re.M)[
        0
    ]
    stub("getent", f"echo alice:x:1000:1000::{HOME}:/bin/sh")
    sh(f"{OURS}/busybox sh -c '. {OURS}/common.sh; person=1000; {part}'")
    os.remove("/mnt/stubs/getent")
    write("f", "the work of today")
    alice = "setpriv --reuid 1000 --regid 1000 --clear-groups"
    text = terminal(f"{alice} {SAVE} last")
    assert "Saved:" in text and restic("dump latest /f").startswith("the work of today"), text[
        -600:
    ]


def test_one_link_service():
    "a link service that was silent in the setup gets the link later, and until then the person is told"
    fresh()
    link_service("nailsrun", False)
    steps = [(DRAW, slip), *type_words(), *addresses(FIRST), ("type  one", "one")]
    text = terminal(SETUP, steps, 90)
    assert "Done." in text and "When only one is missing you can go on." in text, text[-500:]
    need("not both do. It tries again in an hour.", as_person("once"))
    link_service("nailsrun", True)
    session()
    time.sleep(1)
    link_service("start", False)
    text = session()
    assert text_of() == "hello", text[-500:]
    link_service("start", True)
    os.remove("/mnt/net/nailsrun.json")  # it lost its list, and at the login it takes nothing
    link_service("nailsrun", False)
    session()
    need("not both do", as_person("once"))
    link_service("nailsrun", True)
    os.remove(f"{OURS}/my/count")  # an hour later
    assert as_person("once") == "" and len(links_of("nailsrun")) == 2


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
    back = [("Open an older save[^$]*tries again", "old")]
    text = session([*type_words(), *back * 2])
    assert text_of() == "text 0" and not os.path.exists(f"{HOME}/big1"), (text_of(), text[-600:])
    os.rename("/mnt/place1/data", "/mnt/place1/away")
    text = session([*type_words(), *back * saves(), ("no older save[^$]*tries again", "off")])
    assert "Switching off" in text and text_of() is None, text[-600:]
    os.rename("/mnt/place1/away", "/mnt/place1/data")
    session([*type_words(), *back * 2])
    write("f", "after it")
    need("Saved:", last())
    session()
    assert text_of() == "after it", "the next save is the newest again"


class NoLayer(Exception):
    "Linux lets only the real root lay names over files. Then the test says so and does not pass"


def layered():
    return f" {HOME} " in open("/proc/self/mountinfo").read()


def memory():
    "how many MB of memory the home takes"
    room = os.statvfs("/home")
    return -(-(room.f_blocks - room.f_bfree) * room.f_frsize // 2**20)


def digest(name):
    return sh(f"sha256sum < '{HOME}/{name}' 2>&1").split()[0]


def online(limit=90):
    "a new session in which the big files stay at the storage place"
    need("Look at the date", session(limit=limit))
    if not layered():
        raise NoLayer


@contextlib.contextmanager
def alone():
    "Linux has one memory of names and files for all tests. One test empties it while another one needs it"
    with open(__file__) as own:
        fcntl.flock(own, fcntl.LOCK_EX)
        yield


def end_of_restic():
    "the program that shows the big files ends"
    for number in sh("pgrep -f 'restic -q mount'").split():
        os.kill(int(number), signal.SIGKILL)
        os.waitpid(int(number), 0)


def locked_box(text, name="box"):
    "new contents with the old size and date, like a locked container. Gives the new contents"
    sh(
        f"cd {HOME}; cp -p {name} /mnt/old; printf {text} | dd of={name} bs=1 seek=1000 conv=notrunc"
    )
    sh(f"touch -r /mnt/old {HOME}/{name}")
    return digest(name)


def test_big_files():
    "a big file comes when it is opened, and no save ever leaves one out"
    setup(FIRST)
    os.makedirs(f"{HOME}/.config")
    films = "film one", "[2] $x #*"
    for name in *films, ".config/base":
        big(name, 8)
    right = {name: digest(name) for name in films}
    need("Saved:", last())
    need("Look at the date", session())
    if not layered():
        assert memory() > 20 and digest("film one") == right["film one"], "all files are here then"
        raise NoLayer
    folder = "stat -c %a /home/.second; cat /proc/$(pgrep -f '[r]estic -q mount')/oom_score_adj"
    assert sh(folder) == "700\n-1000\n", "only for root, and full memory ends others first"
    used = memory()
    assert 8 <= used < 12, f"only the hidden big file is here: {used}"
    assert digest("film one") == right["film one"]
    assert memory() == used, "an opened film takes no room"
    # before the first save another file takes its name, with the same size and date
    sh(
        f"cd {HOME}; mv 'film one' film; head -c 8000000 /dev/zero > 'film one'; touch -r film 'film one'"
    )
    need("Saved:", last())
    assert restic("dump latest '/film one' | tr -d '\\0' | wc -c").split()[0] == "0"
    assert restic("dump latest /film | sha256sum").split()[0] == right["film one"]
    os.rename(f"{HOME}/film", f"{HOME}/film one")
    need("Saved:", last())
    locked_box("X", ".config/base")
    need("Saved:", last())
    names = f"cd {HOME}; find . -type f | sort"
    before = sh(names)
    with alone():
        end_of_restic()
        time.sleep(62)  # Linux would ask restic again after a minute
        assert sh(names) == before and "not connected" in sh(
            f"cat '{HOME}/film one' 2>&1 > /dev/null"
        )
        said = as_person("once")
        need("do not open any more in this session", said)
        again = as_person("once")
        assert "NOT SAVED" not in said and again == "", f"it tells it one time: {again}"
        # a new name, date and folder need nothing of it, also when restic is gone
        os.makedirs(f"{HOME}/new")
        os.rename(f"{HOME}/film one", f"{HOME}/new/film")
        os.utime(f"{HOME}/new/film", (7, 7))
        need("Saved:", last())
        os.rename(f"{HOME}/new/film", f"{HOME}/film")
        os.rename(f"{HOME}/[2] $x #*", f"{HOME}/film one")
        os.rename(f"{HOME}/film", f"{HOME}/[2] $x #*")
        need("Saved:", last())
        # when memory is short, Linux forgets the names. Then a big file takes no other name, and nothing is lost
        sh("echo 3 > /proc/sys/vm/drop_caches")
        assert "not connected" in sh(f"mv '{HOME}/film one' {HOME}/other 2>&1")
        write("late", "new")
        need("Saved:", last())
    online()
    assert sh(f"rm {HOME}/late && {names}") == before, "every file is still there"
    for name, other in films, reversed(films):  # exchanged
        assert digest(name) == right[other], name
    assert open(f"{HOME}/.config/base", "rb").read(1001)[-1:] == b"X"


def test_big_file_with_closed_rights():
    """LOSS: a big file that stayed online is saved also when the person may not read it now. And no file
    has a mark of ours, because "cp -a" or an archive would take that along to another computer"""
    setup(FIRST)
    for name in "film", "other":
        big(name, 8)
    need("Saved:", last())
    online()
    assert not [x for name in ("film", "other") for x in os.listxattr(f"{HOME}/{name}")]
    os.chmod(f"{HOME}/film", 0)
    write("letter", "new")
    assert "NOT SAVED" not in as_person("once")
    newest = json.loads(restic("--json snapshots").rsplit("rc=", 1)[0])[-1]["id"]
    assert {"/film", "/other", "/letter"} <= {*restic(f"ls {newest}").split()}


def test_no_save_without_a_file():
    "a file that is there and can not be read: no save is made, not even one to be deleted again"
    setup(FIRST)
    big("film", 8)
    write("letter", "one")
    need("Saved:", last())
    online()
    need("Saved:", last())
    end_of_restic()
    place(1, "--append-only")  # it lets nobody delete, like when the net goes away right then
    os.rename(f"{HOME}/film", f"{HOME}/film two")
    sh(f"mkdir /mnt/away; mv {OURS}/my/online* /mnt/away")  # now it would have to be read
    write("letter", "two")
    before = snapshots()
    text = terminal(f"{SAVE} last", GIVE_UP)
    assert snapshots() == before and "Given up" in text, (snapshots() - before, text[-600:])
    need(f"can not be read now: {HOME}/film two", " ".join(text.split()))
    sh(f"mv /mnt/away/* {OURS}/my; rmdir /mnt/away")
    need("Saved:", last())
    place(1)
    # "no such file" for a name that is there: somebody deleted the save that the film comes from
    online()
    need("Saved:", last())
    base = re.search(r"base='(t\d+)'|$", open(f"{OURS}/my/key").read())[1]
    base = base or open(f"{OURS}/my/base").read().strip()
    ours = json.loads(restic("--json snapshots").rsplit("rc=", 1)[0])
    restic(f"forget {next(s['id'] for s in ours if base in s['tags'])}")
    end_of_restic()
    need("Saved:", last())
    os.rename(f"{HOME}/film two", f"{HOME}/film three")
    need("Saved:", last(*GIVE_UP))
    assert "/film three" in restic("ls latest")
    # the dead folder of another computer in the home does not stand in the way
    os.rename(f"{HOME}/film three", f"{HOME}/film two")
    os.makedirs(f"{HOME}/other computer")
    env = f"RESTIC_REPOSITORY=/mnt/other RESTIC_PASSWORD=x {OURS}/restic -q --no-cache"
    sh(f"{env} init; PATH=$PATH:{OURS}/bin {env} mount '{HOME}/other computer' > /dev/null 2>&1 &")
    while not os.path.ismount(f"{HOME}/other computer"):
        time.sleep(0.1)
    sh("pkill -9 -f 'no-cache mount'")
    while "not connected" not in sh(f"ls '{HOME}/other computer' 2>&1"):
        time.sleep(0.1)
    said = last(*GIVE_UP)
    sh(f"umount -l '{HOME}/other computer'")
    need("Saved:", said)


def test_same_size_and_date():
    "a locked box keeps size and date. Its new contents are saved everywhere, whatever came before"
    setup(FIRST, SECOND)
    for name in ".box", "box", "film":
        big(name, 3)
    write("small", "one one")
    need("Saved:", last())
    session()
    place(1, on=False)
    place(2, on=False)
    need("NOT SAVED", as_person("once"))
    want = locked_box("before-the-first-save", ".box")
    place(1)
    place(2)
    need("Saved:", last())
    session()
    assert digest(".box") == want, "changed before the first good save"
    need("Saved:", last())
    # the second place misses a session, then the first one is gone
    place(2, on=False)
    want = locked_box("second-place-away")
    os.rename(f"{HOME}/film", f"{HOME}/film two")
    need("Only in one", last())
    place(2)
    session()
    if layered():
        os.rename(f"{HOME}/film two", f"{HOME}/film three")
        end_of_restic()  # the film can not be read any more
    text = last(*GIVE_UP)
    assert "Saved:" in text and "Only in one" not in text, text
    place(1, on=False)
    session(limit=200)
    assert digest("box") == want, "the second place has it too"
    assert sh(f"ls {HOME}/film*").split("/")[-1].strip() == (
        "film three" if layered() else "film two"
    )
    place(1)
    # the newest box is broken, "old" brings the good one, and it stays
    need("Saved:", last())
    good = digest("box")
    time.sleep(1.2)
    locked_box("broken")
    need("Saved:", last())
    place(1, on=False)
    place(2, on=False)
    back = lambda _: (place(1), place(2), "old")[2]
    session([*type_words(), ("tries again", back)], limit=150)
    assert digest("box") == good
    need("Saved:", last())
    session()
    assert digest("box") == good, "the broken one is back"
    if not layered():
        raise NoLayer


def test_written_through_memory():
    "a program keeps an old file open and writes through memory (mmap). No date changes, it is saved anyway"
    setup(FIRST)
    write("f", "one")
    need("Saved:", last())
    with open(f"{HOME}/f", "r+b") as file, mmap.mmap(file.fileno(), 0) as view:
        assert view[:3] == b"one"
        os.utime(f"{HOME}/f", (7, 7))
        need("Saved:", last())
        view[:3] = b"two"
        need("Saved:", last())
    assert restic("dump latest /f").split()[0] == "two"


def test_layer_gone():
    "without the layer a film looks whole and holds only zeros. Then nothing is saved"
    setup(FIRST)
    big("film", 8)
    need("Saved:", last())
    online()
    need("Saved:", last())
    before = snapshots()
    sh(f"umount -l {HOME}")
    write("letter", "two")
    text = terminal(f"{SAVE} last", GIVE_UP)
    need("does not show your big files any more", text)
    assert snapshots() == before


def test_bigger_than_the_memory():
    "the big files fit only when they stay online. When that fails one time, the next try helps"
    setup(FIRST)
    for i in range(4):
        big(f"film{i}", 20)
    write("letter", "one")
    need("Saved:", last())
    before = sh(f"cd {HOME}; find . -type f | sort")
    online()
    stub("mount", "exit 1")

    def small(_):
        sh(f"{OURS}/busybox mount -o remount,size=50M /home")
        return "-".join(words)

    def works_again(text):
        assert "Open an older" not in text, text[-600:]
        os.remove("/mnt/stubs/mount")
        return ""

    steps = [(TYPE, small), ("bigger than the memory[^$]*tries again", works_again)]
    text = session(steps, 150)
    if os.path.exists("/mnt/stubs/mount"):
        os.remove("/mnt/stubs/mount")
    assert "Look at the date" in text and text_of("letter") == "one", text[-600:]
    assert layered() and memory() < 20 and sh(f"cd {HOME}; find . -type f | sort") == before


def test_next_try_goes_on():
    "without a layer the next try goes on where the first one ended"
    setup(FIRST)
    big(".slow", 45)
    big(".slow 2", 45)
    need("Saved:", last())

    def cut():
        while memory() > 5:  # the files of the session before
            time.sleep(0.01)
        while memory() < 20:
            time.sleep(0.01)
        server[1].send_signal(signal.SIGSTOP)

    def again(_):
        server[1].send_signal(signal.SIGCONT)
        seen.append(memory())
        return ""

    seen = []
    threading.Thread(target=cut, daemon=True).start()
    steps = [
        *type_words(),
        ("tries again", again),
        ("Right words", lambda _: seen.append(memory())),
    ]
    text = session(steps, 200)
    assert len(seen) == 2 and 20 <= seen[0] <= seen[1] and memory() >= 85, (seen, text[-600:])


def test_room_at_the_end():
    "the place is full. A film that was deleted in this session makes room for the last save"
    setup(FIRST)
    big("film", 90)
    big("film 2", 2)
    need("Saved:", last())
    online()
    size = int(sh("du -sb /mnt/place1").split()[0])
    os.remove(f"{HOME}/film")
    need("Saved:", last())
    place(1, "--max-size", str(size + 1_000_000))
    big("new", 40)
    write("f", "newest")
    need("Saved:", last(*GIVE_UP))
    online()
    assert text_of() == "newest" and os.path.getsize(f"{HOME}/new") == 40_000_000
    assert len(digest("film 2")) == 64


def test_after_saved():
    "a clean last screen, and it switches off soon when the net goes away or a place is silent"
    setup(FIRST, SECOND)
    big("film", 8)
    text = last()
    need("Saved:", text)
    assert "cat:" not in text and "No such file" not in text, text
    online()

    def end(before):
        "how long the last save goes on after it has said Saved"
        said = []

        def silent(_):
            said.append(time.time())
            before()

        write("letter", f"text {time.time()}")
        steps = [("Saved:[^$]*(empties its memory|have read this|off now)", silent)]
        text = terminal(f"{SAVE} last", [*steps, ("have read this|$", "")], 200)
        need("Saved:", text)
        return time.time() - said[0]

    assert 3 < end(lambda: server[1].send_signal(signal.SIGSTOP)) < 60, "there is time to read it"
    server[1].send_signal(signal.SIGCONT)
    place(2, on=False)
    assert end(lambda: None) < 20, "nothing waits for the place that does not answer"
    place(2)


def test_room_with_the_layer():
    "/var/tmp and /tmp can be folders of the hidden home. They are not emptied with the layer either"
    setup(FIRST)
    big("film", 2)
    for name in "link", "bind":
        os.mkdir(f"{HOME}/{name}")
        write(f"{name}/f", "mine")
    need("Saved:", last())
    online()
    for name in "setlogcons", "chvt", "top":
        stub(name, "true")
    stub("getent", f"echo alice:x:0:0::{HOME}:/bin/sh")
    text = open(f"{SOURCE}/second/save-as-person.sh").read()
    part = re.search(r"  last\)(.*?)on_screen", text, re.S)[1]
    open("/mnt/part", "w").write("person=alice" + part)
    folders = (
        f"mount -t tmpfs t /var && ln -s {HOME}/link /var/tmp && mount --bind {HOME}/bind /tmp"
    )
    subprocess.run(folders, shell=True, check=True)  # never the ones of the computer that runs this
    said = sh(f"{OURS}/busybox sh /mnt/part 2>&1")
    sh("umount /tmp /var; rm /mnt/stubs/getent")
    assert text_of("link/f") == text_of("bind/f") == "mine", said


def test_locks_of_the_layer():
    "no program in the hidden home gets the rights of root, with the layer too"
    setup(FIRST)
    big("film", 2)
    need("Saved:", last())
    online()
    need("nosuid,nodev", sh(f"findmnt -no OPTIONS {HOME}"))


def test_second_place_beside_a_full_one():
    "the first place is full, so the person adds a second one. The films go on in this session"
    setup(FIRST)
    big("film", 5)
    big("other", 5)
    right = digest("other")
    need("Saved:", last())
    online()
    write("f", "in between")
    as_person("once")
    size = int(sh("du -sb /mnt/place1").split()[0])
    place(1, "--max-size", str(size + 300_000))
    big("mail", 0.9)
    stop = ("Not saved yet[^$]*tries it now", "stop")
    need("is full", terminal(f"{SETUP} second", [("second address", f"rest:{SECOND}"), stop], 120))
    time.sleep(70)  # so long restic keeps its list of the saves
    with alone():
        sh("echo 3 > /proc/sys/vm/drop_caches")
    assert sh(f"sha256sum < {HOME}/other 2>&1").split()[:1] == [right]


def test_marks_of_containers():
    "a device 0/0 is what containers leave for a deleted file. All files come before the login then"
    setup(FIRST)
    big("film", 2)
    right = digest("film")
    sh(f"mknod {HOME}/mark c 0 0")
    need("Saved:", last())
    need("Look at the date", session(limit=60))
    assert os.path.exists(f"{HOME}/mark") and digest("film") == right
    os.remove(f"{HOME}/mark")
    need("Saved:", last())
    online()


def test_file_with_a_hole():
    "a file that came with a hole has the right size and date. The next try fetches it again"
    setup(FIRST)
    big(".mail", 30)
    right = digest(".mail")
    need("Saved:", last())
    write("f", "new")  # the list of this save lies elsewhere, so the same save is tried again
    need("Saved:", last())
    piece = pieces()[-1]
    os.rename(piece, "/mnt/piece")
    hole = f"{HOLE}[^$]*tries again"
    back = (hole, lambda _: os.rename("/mnt/piece", piece) or "")
    session([*type_words(), (hole, ""), back], 60)
    assert digest(".mail") == right


def test_piece_away_for_a_moment():
    "a save made a new list without this piece. When it is back all files come by themselves"
    setup(FIRST)
    for x in "film", ".mail":
        big(x, 9)
    right = digest("film"), digest(".mail")
    need("Saved:", last())
    online()
    piece = pieces()[-1]
    os.rename(piece, "/mnt/piece")
    write("f", "new")
    need("NOT SAVED", as_person("once"))
    os.rename("/mnt/piece", piece)
    real = f"{OURS}/restic"
    key = re.search(r"key='([^']*)'", open(f"{OURS}/my/key").read())[1]
    other = {**os.environ, "RESTIC_REPOSITORY": f"rest:{FIRST}", "RESTIC_PASSWORD": key}
    plug = subprocess.Popen([real, "-q", "backup", "--stdin"], env=other, stdin=subprocess.PIPE)
    while not os.listdir("/mnt/place1/locks"):
        time.sleep(0.1)
    plug.kill()  # somebody pulled the plug of a save, and its lock is still there
    os.rename(real, f"{real}-real")
    open(real, "w").write(f"""#!{OURS}/busybox sh
        case $* in *'repair index'*) sleep 4; : > /mnt/listed ;; *restore*) [ ! -e /mnt/listed ] || rm /mnt/listed ;; esac
        exec {real}-real "$@"\n""")
    os.chmod(real, 0o755)
    text = session(limit=60)
    os.rename(f"{real}-real", real)
    need("Look at the date", text)
    assert (digest("film"), digest(".mail")) == right and "tries again" not in text, text


def test_other_words_after_an_older_save():
    "who types the words again begins with the newest save again, not with the older one that did not come either"
    setup(FIRST)
    write("letter", "one")
    for x in "older", "newest":
        write("f", x)
        need("Saved:", last())
    lose(1, FIRST, "one")
    again = f"{HOLE}[^$]*tries again"
    text = session(
        [*type_words(), (again, "old"), (again, "words"), *type_words(), (again, "rest")]
    )
    assert text_of() == "newest" and text_of("Lost files") == "/letter", text[-900:]
    saved = open(f"{HOME}/.saved").readline().strip()
    need("  Your words are being checked.\n", text)
    need(f"  You last saved on\n      {saved}\n", text)


def test_older_save_with_a_film():
    "the newest save has lost a letter. The older one comes with its own film, and nothing of the newer one"
    setup(FIRST)
    big("film one", 8)
    write("letter", "one")
    right = digest("film one")
    need("Saved:", last())
    session()
    online = layered()
    big("film two", 8)
    write("letter", "two")
    need("Saved:", last())
    write("f", "new")  # the newest save opens, and the big files of it are shown already
    need("Saved:", last())
    lose(1, FIRST, "two")
    text = session([*type_words(), *[(f"{HOLE}[^$]*tries again", "old")] * 2])
    assert text_of("letter") == "one" and not os.path.exists(f"{HOME}/film two"), text[-900:]
    assert digest("film one") == right and layered() == online, text[-900:]
    assert memory() < 4 or not online, memory()
    need("Saved:", last())
    session()
    assert text_of("letter") == "one" and digest("film one") == right


def test_old_film_and_a_full_place():
    "old brings a deleted film back. Making room does not delete it before it is saved again"
    setup(FIRST)
    right = {}
    for name in "before", "film", "after":  # each save has only one of them
        big(name, 20)
        right[name] = digest(name)
        need("Saved:", last())
        os.remove(f"{HOME}/{name}")
        time.sleep(1)
    size = int(sh("du -sb /mnt/place1").split()[0])
    place(1, on=False)
    full = lambda _: place(1, "--max-size", str(size + 1_000_000)) or "old"  # noqa: E731
    session([*type_words(), ("tries again", full)])
    if not layered():
        raise NoLayer
    big("new", 8)
    need("Saved:", last(*GIVE_UP))
    session()
    assert digest("film") == right["film"] and os.path.exists(f"{HOME}/new")


def test_everything_but_a_film():
    "the second place missed a session, then the first one is silent. All but the film is saved"
    setup(FIRST, SECOND)
    big("film", 3)
    place(2, on=False)
    need("Only in one", last())
    place(2)
    online()
    server[1].send_signal(signal.SIGSTOP)
    write("f", "newest")
    text = last(("Not saved yet[^$]*rest  [^$]*tries it now", "rest"), limit=300)
    place(1, on=False)
    assert "Saved:" in text and f"can not be read now: {HOME}/film" in text, text
    assert "not allowed" not in text, text
    session()
    assert text_of() == "newest"


def test_weak_line():
    "when the line fails while the names come, they get one more try"
    setup(FIRST)
    big("film", 60)
    need("Saved:", last())

    def silent():
        while sh("pgrep -f 'restic -q mount'") == "":
            time.sleep(0.01)
        server[1].send_signal(signal.SIGSTOP)
        while len(sh("pgrep -f 'restic -q mount'").split()) != 0:
            time.sleep(0.05)
        server[1].send_signal(signal.SIGCONT)

    threading.Thread(target=silent, daemon=True).start()
    begin = time.time()
    need("Look at the date", session(limit=200))
    assert time.time() - begin > 20, "the line was silent"
    assert memory() < 9 if layered() else memory() > 50, memory()
    assert not os.path.ismount(f"{OURS}/net") and os.path.getsize(f"{HOME}/film") == 60_000_000


def test_other_login_name():
    "a new laptop with another login name"
    setup(FIRST)
    steps = [
        *type_words(),
        ("login name was another[^$]*five words:", "login"),
        ("login name in", "root"),
    ]
    text = session(steps, name="bob")  # the words are not typed twice
    assert text_of() == "hello", text[-500:]
    assert "salt='root'" in open(f"{OURS}/my/key").read()
    text = change(SECOND)
    assert "Done." in text and re.search("on another laptop:  root", text), text[-500:]
    session(steps, name="bob")
    assert text_of() == "hello", "the new words belong to the old login name too"
    who = "mara@firm.example"  # an account of a company's server
    stub("id", f'[ "$*" = -un ] && echo {who} || exec {OURS}/busybox id "$@"')
    setup(FIRST)
    os.remove("/mnt/stubs/id")
    session([*steps[:-1], ("login name in", f"{who} ")], name="bob")
    assert text_of() == "hello", "her name on another laptop"


# a whole page, as the terminal gets it
PAGE = """early
\033[2J\033[H
  One
  two
  \n  a          First
  c          Last

  Your name: blue
<=blue>

  Enter tries it now: <>
done
  list       Others

  Your name: list
<list>
  Put hyphens between them. Or type one of these:
  
  a          First

  Words: one
  Alone: one
  0000000000000000000000000000000000000000000000000000000000000000000000 
  morewords
"""


def test_question():
    "what was typed too early does not count, no old answer counts again, and only an answer can be seen"
    script = f""". {OURS}/common.sh; printf 'begin '; sleep 1; top One "~two"
        choose text 'Your name:' .a:First '' ':Only Enter' c:Last; echo "<$answer>"; printf 'pause '; sleep 1; echo
        choose n1 'Enter tries it now:'; echo "<$answer>"; echo done
        choose text 'Your name:' list:Others; echo "<$answer>"; choose words 'Words:' a:First; choose words 'Alone:'
        say "$(printf '%070d' 0) morewords" """
    text = terminal(
        script,
        [
            ("begin", "early"),
            ("Your name:", "blue"),
            ("pause", "hidden"),
            ("Others[^$]*name:", "list"),
            ("Words:", "one"),
            ("Alone:", "one"),
        ],
    )
    assert text.replace("begin ", "").replace("pause ", "") == PAGE, repr(text)


def test_keyboard_of_the_screen():
    "each name comes in its turn. Debian makes them out of those of the desktop, and a wrong one leaves the American"
    screen = open(f"{OURS}/screen.sh").read()
    part = screen[screen.index("keyboard() {") : screen.index("sure() {")]
    stub(
        "loadkeys",
        'echo "load $*" >> /mnt/keys; case $2 in de | us) ;; "") [ "$(cat)" = "fr latin9" ] ;; *) exit 1 ;; esac',
    )
    stub("ckbcomp", 'echo "$*"')
    sh("mkdir -p /usr/share/systemd; rm -f /mnt/keys")
    open("/mnt/model", "w").write("fr-x fr pc105 latin9 x\nxx xx pc105 - x\n")
    part = part.replace("/usr/share/systemd/kbd-model-map", "/mnt/model")
    part += "\nfor layouts in 'de ' 'de fr-x xx '; do for _ in 1 2 3 4; do keyboard; echo \"$layout $other_keys\"; done; done"
    open("/mnt/part", "w").write(part)
    said = sh(f"{OURS}/busybox sh /mnt/part 2>&1")
    assert open("/mnt/keys").read().endswith("load -q xx\nload -q\nload -q us\nload -q de\n")
    assert said == "de \n" * 4 + "".join(
        f"{x} .keyboard:Keyboard: {x}\n" for x in ("de", "fr-x", "us", "de")
    ), said


def test_wifi_for_all():
    "a Wi-Fi of one person would end with the desktop, before the last save. So each one belongs to all"
    stub(
        "nmcli",
        'echo "$*" >> /mnt/asked; [ "$*" != "-g connection.permissions con show u1" ] || echo user:alice',
    )
    os.makedirs(
        "/run/current-system/sw/bin", exist_ok=True
    )  # the network program looks there for nothing
    os.symlink("/mnt/stubs/nmcli", "/run/current-system/sw/bin/nmcli")
    for what, more in ("w up", 1), ("w vpn-up", 1), ("w down", 0), ("w vpn-down", 0):
        for net in "u1", "u2":
            open("/mnt/asked", "w").close()
            sh(f"env -i CONNECTION_UUID={net} {OURS}/busybox sh {OURS}/wifi-for-all.sh {what}")
            done = open("/mnt/asked").read().count(f"con modify {net} connection.permissions \n")
            assert done == (more and net == "u1"), (what, net)
    os.remove("/run/current-system/sw/bin/nmcli")
    stub("nmcli", "echo wifi:connected:Home")


def test_wrong_keys():
    "four words are told, Ctrl C and Ctrl D end nothing, too little memory is no wrong word"
    setup(FIRST)
    steps = [
        (TYPE, "\x03\x1a\x1c\x04"),
        (TYPE, ""),
        (TYPE, "-".join(words[:4])),
        ("are not five", ""),
    ]
    text = session([*steps, *type_words()])
    assert text_of() == "hello", text[-500:]
    assert "Not in the list" not in text, text
    told = [text.count(x) for x in ("are not five", "First time here?")]
    assert told == [1, 1], "Enter alone says nothing, and the list of the answers comes only once"
    os.rename(f"{OURS}/argon2", f"{OURS}/real")
    body = f'[ -e /mnt/failed ] || {{ touch /mnt/failed; exit 1; }}; exec {OURS}/real "$@"'
    open(f"{OURS}/argon2", "w").write(f"#!{OURS}/busybox sh\n{body}\n")
    os.chmod(f"{OURS}/argon2", 0o755)
    open("/mnt/failed", "w").close()
    again = lambda _: os.remove("/mnt/failed") or "-".join(words)  # noqa: E731
    wrong = [(TYPE, "tulip-agency-gullible-unusual-ajar"), (f"open nothing[^$]*{TYPE}", again)]
    text = session([*wrong, ("too little free memory", "")])
    assert "Type the storage place" not in text, "there is no key for it"
    os.remove("/mnt/failed")
    text += terminal(f"{SETUP} change", type_words())
    need("There is too little free memory to make the key. Close some programs first.\n", text)
    need("Nothing has changed. Your old words still open your files.\n", text)
    os.rename(f"{OURS}/real", f"{OURS}/argon2")
    assert text_of() == "hello", text[-500:]


def test_way_out_of_the_setup():
    "a silent place or silent link services never hold anybody in the setup"
    fresh()
    steps, end = (
        [(DRAW, slip), *type_words(), *addresses(FIRST)],
        ("Not saved yet[^$]*tries it now", "stop"),
    )
    text = terminal(SETUP, [*steps, ("Right. Saving", lambda _: place(1, on=False)), end])
    assert "Throw the words away" in text and "Done" not in text, text[-500:]
    assert open(f"{OURS}/my/key").read() == ""
    if files(
        1
    ):  # a busy computer began there before the place went silent. Then the person has to do it
        need("delete the new repository too", text)
        shutil.rmtree("/mnt/place1")
    place(1)
    link_service("start", False)
    link_service("nailsrun", False)
    text = terminal(SETUP, [*steps, end])
    assert "Throw the words away" in text and "Done" not in text, text[-500:]
    assert files(1) == 0, "nothing stays there, so the same repository can be used again"
    link_service("start", True)
    link_service("nailsrun", True)
    place(1, on=False)
    on = lambda _: place(1) or f"rest:{FIRST}"
    text = terminal(SETUP, [*steps, (r"does not answer \(000\)[^$]*The address:", on)])
    assert "Done." in text, text[-500:]
    text = terminal(f"{SETUP} last", limit=30)
    assert "goes off or restarts" not in text and "setup is done" in text, text[-500:]


def test_give_up_asks_twice():
    "LOSS: Enter alone on the second page tries again, so a click too much gives nothing up"
    setup(FIRST)
    write("f", "work of today")
    place(1, on=False)
    first, second = GIVE_UP[0], "Nobody can bring it back[^$]*keeps trying"
    steps = [first, (second, ""), first, (second, lambda _: place(1) or "")]
    begin = []
    steps.append(("Remember this date", lambda _: begin.append(time.time())))
    text = terminal(f"{SAVE} last; echo rc=$?", steps)
    assert "Saved:" in text and "Given up" not in text, text[-600:]
    need("Please leave the laptop on.", text)
    dates = re.findall(r"(?:good save:|save stays:) (\w+ \d\d \w+, \d\d:\d\d)\.", text)
    assert len(dates) == 4, "what one gives up, and what stays"
    assert text.count("Enter keeps trying:") == 2 and restic("dump latest /f").startswith(
        "work of today"
    )
    assert time.time() - begin[0] > 3.5 and "rc=1" in text, (
        "there is time to read it, and it was read"
    )


def test_hidden_home_is_full():
    "no save without its date, else the next login shows an older one"
    setup(FIRST)
    before = saves()
    sh(f"mount -t tmpfs -o size=1M t {HOME}; head -c 2M /dev/zero > {HOME}/big")
    said = as_person("once")
    sh(f"umount {HOME}")
    need("The hidden home is full. Delete something.", said)
    assert saves() == before, said


def test_time_for_the_second_place():
    "14 minutes, then it is asked to end, and after one more it is ended. Nothing new begins then"
    fresh()
    open(f"{OURS}/my/key", "w").close()
    script = f""". {OURS}/common.sh; . {OURS}/save.sh; my=/mnt said=/mnt/said show=:
        good=' https://one' place=https://two restic='echo ran'
        job() {{ sh -c "trap '$1' TERM; sleep 1 & wait; sleep 1; exit 3" & job=$!; sleep .3; look; wait $job; echo $?; }}
        : > $said; watched x; cat $said # in the setup nobody counts the time
        for t in 800 850 910; do since=$(($(cut -d. -f1 /proc/uptime) - t)); : > $said; watched x; cat $said
          job ''; [ $t = 910 ] || job 'exit 4'; done"""
    open("/mnt/part", "w").write(script)
    said = sh(f"{OURS}/busybox sh /mnt/part 2> /mnt/wrong").split("\n")
    right = [
        "ran --cache-dir /mnt/cache x",
        "ran --cache-dir /mnt/cache x",
        "3",
        "3",
        "3",
        "4",
        "137",
        "",
    ]
    assert said == right, (said, open("/mnt/wrong").read())


def test_time_of_the_clock():
    "the date is the one of the clock of the laptop, also in the second round"
    # a file, because restic does not know the short form "ABC-9" and would take UTC
    zone = struct.pack(">4s16x6llBB4s", b"TZif", 0, 0, 0, 0, 1, 4, 9 * 3600, 0, 0, b"ABC")
    open("/mnt/zone", "wb").write(zone)
    os.environ["TZ"] = "/mnt/zone"
    setup(FIRST)
    # the save before was long ago. The number of a save counts for the order and for what is tidied
    saved = pathlib.Path(f"{HOME}/.saved")
    saved.write_text(re.sub(r"\n\d+\n", "\n1700000000\n", saved.read_text(), count=1))
    place(1, on=False)
    threading.Timer(15, lambda: place(1)).start()
    said = last()
    now = sh("date +%H")
    assert time.time() - int(saved.read_text().split("\n")[1]) < 60, saved.read_text()
    del os.environ["TZ"]
    assert re.search(rf"Saved: .* {now.strip()}:\d\d ", said), (now, said)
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
        session()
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
    session()
    assert text_of() == "newest" and os.path.getsize(f"{HOME}/big") == 6_000_000


def test_two_places():
    "the other one is enough when the first closes the account or has lost a piece"
    setup(FIRST)
    steps = [("second address", f"rest:{FIRST}"), ("the same place again", f"rest:{SECOND}")]
    assert "both companies" in terminal(f"{SETUP} second", steps)
    big("big", 6)
    right = digest("big")
    write("f", "both")
    assert "Only in one" not in last()
    os.remove(pieces()[-1])
    text = session()
    assert text_of() == "both" and "Your first storage place gives no files now." in text, text[
        -500:
    ]
    assert digest("big") == right
    place(1, account=False)
    text = session()
    assert text_of() == "both" and "Your first storage place gives no files now." in text
    write("f", "second")
    need(
        "Only in one of your two places. Your first storage place says no (401). It does not take your name",
        last(),
    )
    place(1)
    session()
    assert text_of() == "second", "the newest save counts"


def test_first_place_is_silent():
    "the save every five minutes goes to the second one then, and each place gets each save once"
    setup(FIRST, SECOND)
    session()
    open(f"{OURS}/my/count", "w").write("1")  # no tidying
    before = saves(1), saves(2)
    write("f", "work")
    said = as_person("once")
    assert said == "", said
    assert (saves(1), saves(2)) == (before[0] + 1, before[1] + 1), before
    place(1, on=False)
    open(f"{OURS}/my/count", "w").write("12")  # an hour later
    said = as_person("once")
    need(
        "Saved, but only in one of your two places. Your first storage place can't be reached.",
        said,
    )
    session()
    date = open(f"{HOME}/.saved").read().split("\n")[0]
    place(2, on=False)
    need(f"Your files are NOT SAVED since {date}", as_person("once"))
    place(1)
    place(2)


def test_list_is_missing():
    "a place says for a moment that it has no such list (404). Nobody may take it for an empty place"
    setup(FIRST)  # a new place really has none, and it is no fault there
    before = files(1)

    def without(kind, order):
        folder = f"/mnt/place1/{kind}"
        os.rename(folder, "/mnt/away")
        text = order()
        os.rename("/mnt/away", folder)
        return text

    for kind in "snapshots", "index", "keys", "locks", "data":
        order = f"list {kind.replace('data', 'packs')}"
        text = without(kind, lambda: restic(order))
        assert "rc=0" in restic(order) and "rc=0" not in text and "no key found" not in text, (
            kind,
            text,
        )
    for order in "forget --keep-last 1 --prune", "prune", "repair index":
        kind = "data" if "repair" in order else "snapshots"
        text = without(kind, lambda: restic(order))
        assert "rc=0" not in text and files(1) == before, (order, text, files(1), before)
    away = "/mnt/place1/snapshots"
    text = without("snapshots", lambda: os.mkdir(away) or restic("prune") + sh(f"rmdir {away}"))
    assert "rc=0" not in text and files(1) == before, "it says yes and gives an empty list"
    assert opens(words) == "hello"
    old = list(words)
    assert "Done." in change(SECOND)
    assert opens(words) == "hello"
    for kind in "keys", "index", "data":
        text = without(kind, lambda: empty(old))
        assert "Not all old files are deleted" in text and os.path.exists("/mnt/place1/config"), (
            kind,
            text[-600:],
        )
    text = empty(old)
    assert "Only your new words open your files now" in text and not files(1), text[-600:]
    shutil.rmtree(
        "/mnt/place1"
    )  # deleted at the company too, so there is no list and that is right
    text = empty(old)
    assert "Only your new words open your files now" in text, text[-600:]


def test_second_place_later():
    "an ordinary cloud comes beside the first place in a later session. The words stay, one place is enough"
    setup(FIRST)
    big("film", 30)
    film = open(f"{HOME}/film", "rb").read()
    write("f", "one")
    last()
    assert opens(words) == "one"
    cloud()
    steps = [
        ("second address", "a slip"),
        ("not the address", "https://nails.run/page"),
        ("an address for WebDAV", ""),
    ]
    text = terminal(f"{SETUP} second", steps)
    assert "Nothing has changed" in text and len(links_of("start")) == 2, text[-600:]
    steps = [
        *in_cloud("second address", "wrong"),
        *in_cloud("wrong name or password[^$]*second address"),
    ]
    text = terminal(f"{SETUP} second", steps)
    need(
        "Your files are at both companies now, and your words are the same.", " ".join(text.split())
    )
    assert "Delete" not in text and "ab12cd34" not in text[text.index("both companies") :]
    texts = links_of("start")[1::2]
    assert len(texts) > 1 and len({*texts}) == len(texts), (
        "the same address, never locked with the same signs"
    )
    write("f", "two")
    assert "Only in one" not in last()
    place(1, on=False)
    text = session()
    assert text_of() == "two" and open(f"{HOME}/film", "rb").read() == film, text[-600:]
    need("Your first storage place gives no files now", " ".join(text.split()))
    place(1)
    assert opens(words) == "two"
    need(
        "the same place again",
        terminal(f"{SETUP} second", [*in_cloud("second address"), ("place again", "")]),
    )
    cloud(on=False)


def test_cloud_is_no_first_place():
    "a cloud is taken as the second place only, whether its login stands in the address or not"
    fresh()
    cloud()
    os.makedirs("/mnt/place3/other")
    open("/mnt/place3/other/config", "w").write("of somebody else")
    login = (
        "".join(f"%{x:02x}" for x in WHO.encode())
        + ":"
        + "".join(f"%{x:02x}" for x in SECRET.encode())
    )
    cloud_url = CLOUD.replace("//", f"//{login}@")
    only = "A cloud can only be your second place[^$]*The address:"
    steps = [
        ("The address:", CLOUD),
        (only, f"{cloud_url}/backup-ab12.dav"),
        (only, f"rest:{FIRST}"),
    ]
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *steps])
    assert "Done." in text and "Your password:" not in text, text[-600:]
    steps = [
        ("second address", f"{cloud_url}/other"),
        *in_cloud("files in this place already[^$]*second address"),
    ]
    text = terminal(f"{SETUP} second", steps)
    assert "both companies" in text and files(1) > 5 and files(3) > 5, text[-600:]
    cloud(on=False)


def test_second_place_goes():
    "the second company closed. Another one takes its place, also when a service has only the old link"
    setup(FIRST, SECOND)
    place(2, on=False)
    need("Your second storage place gives no files now", " ".join(session().split()))
    shutil.copy("/mnt/net/start.json", "/mnt/start.old")
    cloud()
    text = terminal(f"{SETUP} second", in_cloud("place of  ef56gh78[^$]*second address"))
    text = " ".join(text.split())
    need("Delete the old repository there: ef56gh78.repo.example", text)
    need(
        "Your second storage place gave no files at your login. When you miss something it can lie there.",
        text,
    )
    assert "lost=''" in open(f"{OURS}/my/key").read(), (
        "the next company that is replaced was not silent"
    )
    assert "Only in one" not in last()
    shutil.copy("/mnt/start.old", "/mnt/net/start.json")  # its host put an old copy back
    text = session()
    assert text_of() == "hello" and "gives no files now" not in text, text[-600:]
    time.sleep(4)
    assert len(links_of("start")) == len(links_of("nailsrun")) > 2, "it has the new one again"
    place(2)
    text = terminal(
        f"{SETUP} second", [("place of  cloud.example[^$]*second address", f"rest:{SECOND}/new")]
    )
    need("Delete the old repository there: cloud.example", " ".join(text.split()))
    assert "at your login" not in text, "both gave files there"
    place(1, on=False)
    assert opens(words) == "hello"
    cloud(on=False)


def test_first_place_closes_in_a_session():
    "the files came from there, so nothing else can take its place yet. In the next session it can"
    setup(FIRST, SECOND)
    session()
    time.sleep(3)
    place(1, account=False)
    text = terminal(f"{SETUP} second", [("second address", "")])
    need(
        "no (401). It does not take your name and password. In your next session you can",
        " ".join(text.split()),
    )
    assert "second address" not in text, text
    write("f", "work")
    need("Only in one of your two places.", last())
    session()
    text = terminal(
        f"{SETUP} second", [("place of  ab12cd34[^$]*second address", f"rest:{SECOND}/new")]
    )
    assert "both companies" in text, text[-600:]
    place(2, on=False)
    place(1)
    place(2)
    assert opens(words) == "work"


def test_only_place_closes_in_a_session():
    "nothing can come beside a place that is gone. New words bring the work to another company"
    setup(FIRST)
    place(1, account=False)
    write("f", "work")
    text = terminal(f"{SETUP} second", [("second address", "")])
    need(
        "your name and password. When it stays like this, type sh /run/setup change for",
        " ".join(text.split()),
    )
    need("Done.", change(SECOND))
    place(1)
    assert opens(words) == "work"


def test_too_many_tries():
    "a cloud that wants a pause says so, and the setup does not take it for a wrong address or a bad Wi-Fi"
    setup(FIRST)

    class Pause(Stuck):
        do_HEAD = lambda self: (self.send_response(429), self.end_headers())

    with second_place_is_stuck(Pause):
        steps = [
            ("second address", "https://ef56gh78.repo.example/dav"),
            ("[(]429[)][^$]*second address", SECOND),
        ]
        text = terminal(f"{SETUP} second", [*steps, ("[(]429[)][^$]*second address", "")])
    assert " ".join(text.split()).count("was asked too often and wants a pause") == 2, text
    need("Nothing has changed.", text)


def test_second_place_moved():
    "the company has a new address and the same files. Nobody is told to delete them there"
    setup(FIRST, f"{SECOND}/old")
    os.rename("/mnt/place2/old", "/mnt/place2/new")
    text = terminal(
        f"{SETUP} second", [("place of  ef56gh78[^$]*second address", f"rest:{SECOND}/new")]
    )
    assert "both companies" in text and "Delete" not in text, text[-600:]
    place(1, on=False)
    assert opens(words) == "hello"
    place(1)


def test_emptied_second_place():
    "somebody deleted everything at the second place. It is filled again, with the same address and login"
    setup(FIRST)
    cloud()
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address"))
    many = files(3)
    sh("rm -rf /mnt/place3/*")
    need("Only in one of your two places. Your second storage place says no (404)", last())
    session()
    text = terminal(f"{SETUP} second", in_cloud("place of  cloud.example[^$]*second address"))
    assert "both companies" in text and "Delete" not in text and files(3) >= many, text[-600:]
    place(1, on=False)
    assert opens(words) == "hello"
    place(1)
    cloud(on=False)


class Stuck(http.server.BaseHTTPRequestHandler):
    "a storage place that says it is there, and then never gives or takes anything"

    log_message = lambda *_: None
    do_HEAD = lambda self: (
        self.send_response(200),
        self.send_header("Content-Length", "155"),
        self.end_headers(),
    )
    do_GET = do_POST = do_DELETE = lambda _: time.sleep(600)


@contextlib.contextmanager
def second_place_is_stuck(how=Stuck):
    place(2, on=False)
    stuck = http.server.ThreadingHTTPServer(("127.0.0.4", 443), how)
    lock = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    lock.load_cert_chain(f"{CERTS}/cert.pem", f"{CERTS}/key.pem")
    stuck.socket = lock.wrap_socket(stuck.socket, server_side=True)
    threading.Thread(target=stuck.serve_forever, daemon=True).start()
    yield
    stuck.shutdown()
    stuck.server_close()
    place(2)


def test_stuck_second_place():
    "it never answers. The next save of the first place comes in time, and at the end the person can go"
    setup(FIRST, SECOND)
    minutes = open(f"{OURS}/save.sh").read()
    open(f"{OURS}/save.sh", "w").write(
        minutes.replace("over 840", "over 5").replace("over 900", "over 9")
    )
    with second_place_is_stuck():
        write("f", "work")
        began = time.time()
        text = as_person("once")
        assert time.time() - began < 40, time.time() - began
        need(
            "Saved, but only in one of your two places. Your second storage place did not get everything in time.",
            text,
        )
        assert "Killed" not in text and "Terminated" not in text, text
        assert restic("dump latest /f").startswith("work")
        open(f"{OURS}/save.sh", "w").write(minutes)
        write("f", "more work")
        can = "One place has everything[^$]*Type  off  and Enter to stop"
        ends = []
        steps = [(can, ""), (can.split("[^$]*")[1], lambda _: ends.append(time.time()) or "off")]
        text = " ".join(terminal(f"{SAVE} last", steps).split())
        assert time.time() - ends[0] < 30, time.time() - ends[0]
        need(
            "Only in one of your two places. Your second storage place did not get everything in time.",
            text,
        )
        assert "when you have read this" not in text, "one question is enough"
    assert "You last saved" in session() and text_of() == "more work"
    time.sleep(3)
    assert "Only in one" not in last()
    place(1, on=False)
    assert opens(words) == "more work"
    place(1)


def test_slow_second_place():
    "nobody has to stop it, Enter alone does nothing. Who stops it finds everything there one session later"
    setup(FIRST)
    cloud()
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address"))
    can = "One place has everything[^$]*Type  off  and Enter to stop"
    for answer in "", "off":
        cloud(True, SECRET, "--bwlimit", "300k")
        big(f"film{answer}", 4)
        text = terminal(f"{SAVE} last", [(can, answer)])
        assert ("Only in one" in text) == bool(answer), text[-900:]
    cloud()
    session()
    time.sleep(3)
    assert "Only in one" not in last()
    place(1, on=False)
    assert opens(words) == "hello" and os.path.getsize(f"{HOME}/filmoff") == 4e6
    place(1)
    cloud(on=False)


def test_tidying_has_no_time_left():
    "the save of a slow second place takes nearly all of its time. Then nothing is wrong with the tidying"
    setup(FIRST)
    cloud()
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address"))
    minutes = open(f"{OURS}/save.sh").read()
    cloud(True, SECRET, "--bwlimit", "250k")
    for limit in 8, 9, 10, 11, 12:
        open(f"{OURS}/save.sh", "w").write(
            minutes.replace("over 840", f"over {limit}").replace("over 900", "over 30")
        )
        big("new", 2)
        sh(f"rm -f {OURS}/my/count")
        said = as_person("once")
        assert "tidy up" not in said, (limit, said)
    open(f"{OURS}/save.sh", "w").write(minutes)
    cloud(on=False)


def test_stopped_second_place():
    "stop comes when the links are missing. The new place stays, because one service can know it already"
    for up in False, True:
        setup(FIRST)
        cloud()

        def silent(_, up=up):
            link_service("start", up)
            link_service("nailsrun", False)
            return CLOUD

        steps = [
            ("second address", silent),
            *in_cloud("")[1:],
            ("Not saved yet[^$]*tries it now", "stop"),
        ]
        need("Perhaps your words lead to the new place already", terminal(f"{SETUP} second", steps))
        link_service("start", True)
        link_service("nailsrun", True)
        if up:
            text = session()
            assert "gives no files now" not in text, text[-600:]
        else:  # nobody knows it, and the same cloud can be taken again
            text = terminal(f"{SETUP} second", in_cloud("second address"))
            assert "both companies" in text, text[-600:]
        place(1, on=False)
        assert opens(words) == "hello"
        place(1)
        cloud(on=False)
    for name in "start", "nailsrun":
        link_service(name, False)
    need("Neither of our two websites answers. Type this again later.", terminal(f"{SETUP} second"))


def test_half_files_in_a_cloud():
    "the line breaks in the middle, and the cloud keeps the halves. Nothing is called saved before it is"
    setup_in_cloud()
    big("big", 60)
    write("f", "work")
    halves = []

    def cut():
        while not any(
            x.stat().st_size > 1e6 for x in pathlib.Path("/mnt/place3").glob("*/data/*.half")
        ):
            time.sleep(0.001)
        cloud(on=False)
        halves.extend(pathlib.Path("/mnt/place3").glob("*/*/*.half"))
        time.sleep(40)  # longer than restic itself waits
        cloud()

    threading.Thread(target=cut, daemon=True).start()
    text = terminal(f"{SAVE} last", limit=200)
    assert halves and "Not saved yet" in text, (halves, text[-600:])
    assert text.index("Not saved yet") < text.index("Saved:") and not not_whole(), text[-600:]
    assert opens(words) == "work"
    new = halves[0].with_name("f" * 64 + ".half")  # another laptop sends it right now
    shutil.copy(halves[0], new)
    own = halves[0].with_name("a file of the person")
    own.write_text("x")
    for x in *halves, own:
        os.utime(x, (0, time.time() - 4000))
    as_person("once")
    assert [*pathlib.Path("/mnt/place3").glob("*/*/*.half")] == [new], "the old halves are gone"
    assert own.exists(), "and nothing else"
    # and a cloud that says yes and has lost the end of each file
    done = threading.Event()

    def lose():
        while not done.is_set():
            for x in pathlib.Path("/mnt/place3").glob("*/data/*"):
                if len(x.name) == 64 and x.stat().st_size > 1e6 and x not in known:
                    os.truncate(x, 999999)

    known = {*pathlib.Path("/mnt/place3").glob("*/data/*")}
    write("f", "more work")
    big("more", 30)
    threading.Thread(target=lose, daemon=True).start()
    text = terminal(f"{SAVE} last", GIVE_UP, limit=120)
    done.set()
    assert "Given up" in text and "Saved:" not in text, text[-600:]
    need("Saved:", last())
    assert opens(words) == "more work" and os.path.getsize(f"{HOME}/more") == 30e6
    cloud(on=False)


class Cloud(http.server.BaseHTTPRequestHandler):
    "a cloud that takes everything and keeps nothing. says are its other answers"

    asked, says, to, list = [], {}, [], b"<multistatus/>"

    def log_message(self, *_):
        pass

    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.asked.append((self.command, self.path))
        self.to.extend(self.headers.get_all("Destination") or [])
        lists = self.list if self.command == "PROPFIND" else b""
        self.send_response(({"HEAD": 404, "PROPFIND": 207} | self.says).get(self.command, 201))
        self.send_header("DAV", "1")
        self.send_header("Content-Length", str(len(lists)))
        self.end_headers()
        self.wfile.write(lists)

    do_HEAD = do_MKCOL = do_PROPFIND = do_PUT = do_MOVE = do_DELETE = answer


def ask_cloud(command, limit="", **says):
    "what restic says and what it asked, when an ordinary cloud answers so"
    Cloud.says = says
    Cloud.asked.clear()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cloud)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    at = f"http://mara:secret@127.0.0.1:{server.server_port}/backup-ab12.dav"
    text = restic(command, at, "made-up", limit)
    server.shutdown()
    return text, [x for way, x in Cloud.asked if way == "PUT"]


def test_no_room_for_a_name():
    "what a full cloud took goes again at once. Else each try takes more room and no old save makes enough"
    text, put = ask_cloud("init", MOVE=507)
    assert "(507)" in text and put, text
    assert all(x.endswith(".half") and ("DELETE", x) in Cloud.asked for x in put), Cloud.asked
    assert Cloud.to and not any("secret" in x for x in Cloud.to), (
        "the password stands in no other line"
    )


def test_cloud_that_says_no():
    "LOSS: a file that the cloud did not take whole never gets its name, and no answer is no empty folder"
    text, put = ask_cloud("init", PUT=507)
    assert "507" in text and put and "MOVE" not in [way for way, _ in Cloud.asked], (
        text,
        Cloud.asked,
    )
    assert all(("DELETE", x) in Cloud.asked for x in put), Cloud.asked
    text, put = ask_cloud("init", MKCOL=403)
    assert "403" in text and not put and len(Cloud.asked) < 9, (text, Cloud.asked)
    text, put = ask_cloud("init", MKCOL=405)  # the folders are there already
    assert len({x for way, x in Cloud.asked if way == "MKCOL"}) == 6 and put, (text, Cloud.asked)
    text, put = ask_cloud("init", PROPFIND=403)
    assert "403" in text and not put, (text, Cloud.asked)
    Cloud.list = b"<multistatus><response>"  # the line broke in the middle of it
    text, put = ask_cloud("init", "timeout 4")  # restic asks for it again and again
    Cloud.list = b"<multistatus/>"
    assert "rc=0" not in text and not put, (text, Cloud.asked)
    text, put = ask_cloud("init")
    assert "rc=0" in text and put and "DELETE" not in [way for way, _ in Cloud.asked], Cloud.asked


def test_silent_place_has_an_end():
    "a place takes the connection and never answers. The time limits of our programs still end restic"
    with socket.create_server(("127.0.0.1", 0)) as silent:
        for name in "n", "backup-ab12.dav":
            at, began = f"rest:http://127.0.0.1:{silent.getsockname()[1]}/{name}", time.time()
            sh(f"RESTIC_REPOSITORY={at} RESTIC_PASSWORD=x timeout -k 20 2 {OURS}/restic cat config")
            assert time.time() - began < 10, (name, time.time() - began)


def test_cloud_is_emptied():
    "from a cloud to another company. empty deletes our files there and nothing else"
    setup_in_cloud()
    os.makedirs("/mnt/place3/data")
    open("/mnt/place3/data/own", "w").write("a file of the person")
    for x in pathlib.Path("/mnt/place3").glob("*/data"):
        (x / ("f" * 64 + ".half")).write_text("from a line that broke")
    old = list(words)
    assert "Done." in change(FIRST)
    assert opens(words) == "hello"
    cloud(on=False)
    text = empty(old)
    assert "Not all old files are deleted" in text, text[-600:]
    cloud()
    text = empty(old)
    assert "Only your new words open your files now" in text and files(3) == 1, (
        text[-600:],
        files(3),
    )
    cloud(on=False)


PLACE = "My words are right[^$]*"


def test_no_link_left():
    "both services lost their lists. The words and the address of the place are enough, and the links come back"
    setup(FIRST, SECOND)
    write("f", "work")
    last()
    before = links_of("start")
    for name in "start", "nailsrun":
        os.remove(f"/mnt/net/{name}.json")
    steps = [(f"open nothing[^$]*{PLACE}{TYPE}", "place"), *NO_TOR, ("The address:", f"{FIRST}x")]
    steps += [(f"can't be reached[^$]*{PLACE}{TYPE}", "place"), ("The address:", "back")]
    steps += [(f"{PLACE}{TYPE}", "place"), ("The address:", f"rest:{SECOND}")]
    text = session([*type_words(), *steps])
    assert text_of() == "work", text[-900:]
    account = re.search(r"account='(.*)'", open(f"{OURS}/my/key").read())[1]
    need(f"If your words are right the password is {account}", " ".join(text.split()))
    assert "My words are right" not in text[: text.index("checked")], (
        "only after the words opened nothing"
    )
    time.sleep(1)
    assert len(links_of("start", "nailsrun")) == 4 and opens(words) == "work"
    name, piece = links_of("start")
    assert name == before[0] and piece != before[1], "another text under this name has other signs"
    wrong = [
        (TYPE, "tulip-agency-gullible-unusual-ajar"),
        (f"{PLACE}{TYPE}", "place"),
        *NO_TOR,
        ("The address:", FIRST),
    ]
    text = session([*wrong, (f"do not open this place[^$]*{TYPE}", "off")])
    assert "Switching off" in text and len(links_of("start")) == 2, text[-600:]


def test_no_link_service():
    "neither answers. The address of a cloud with name and password is enough, and no link is changed"
    setup(FIRST)
    cloud()
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address"))
    links = links_of("start", "nailsrun")
    for name in "start", "nailsrun":
        link_service(name, False)
    nobody = (
        "neither answers[^$]*tries again",
        "place",
    )  # "Back" brings the same page again, with its reason
    typed = [nobody, *NO_TOR, ("The address:", "back"), nobody, *in_cloud("The address:")]
    text = session([*type_words(), *typed])
    assert text_of() == "hello", text[-900:]
    for name in "start", "nailsrun":
        link_service(name, True)
    assert as_person("once") == "" and links_of("start", "nailsrun") == links
    cloud(on=False)


NOT_YET = "Not saved yet[^$]*tries it now"


def without_the_last_piece():
    for name in "start", "nailsrun":
        links = json.load(open(f"/mnt/net/{name}.json"))
        links.popitem()
        json.dump(links, open(f"/mnt/net/{name}.json", "w"))


def test_line_cut_off():
    "the last piece of a new link never came. The files still open, and another company can be added"
    setup(FIRST)
    cloud()
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address"))
    without_the_last_piece()
    assert opens(words) == "hello"
    text = terminal(f"{SETUP} second", [("second address", f"rest:{SECOND}"), (NOT_YET, "stop")])
    assert "both companies" in text, text[-600:]
    place(1, on=False)
    assert opens(words) == "hello"
    place(1)
    cloud(on=False)
    setup(f"{FIRST}/{'folder' * 15}")
    without_the_last_piece()
    text = " ".join(session([*type_words(), ("tries again", "off")]).split())
    need("Somebody changed your links, or one of your words is wrong.", text)


def test_line_grew_since_the_login():
    "one service has the link of a company already when the setup is stopped. Then another one, at once"
    setup(FIRST)
    cloud()
    link_service("nailsrun", False)
    terminal(f"{SETUP} second", [*in_cloud("second address"), (NOT_YET, "stop")])
    link_service("nailsrun", True)
    text = terminal(f"{SETUP} second", [("second address", f"rest:{SECOND}"), (NOT_YET, "stop")])
    assert "both companies" in text, text[-600:]
    cloud(on=False)


def test_new_password_of_a_cloud():
    "the links are there, but the login in them is an old one. For the only place and for the second one"
    setup_in_cloud()
    cloud(secret="new one")
    button = r"\(401\)[^$]*place +Type the storage place[^$]*tries again"
    text = session([*type_words(), (button, "place"), *in_cloud("The address:", "new one")])
    assert text_of() == "hello", text[-600:]
    time.sleep(3)
    assert opens(words) == "hello", "the words alone are enough again"
    steps = [("second address", CLOUD), ("only be your second place[^$]*second address", "")]
    need("Nothing has changed.", terminal(f"{SETUP} second", steps))  # this one is a cloud already
    setup(FIRST)
    cloud(secret="new one")
    assert "both companies" in terminal(f"{SETUP} second", in_cloud("second address", "new one"))
    cloud(secret="newer one")
    typed, before = in_cloud("second address", "newer one"), files(3)
    place(1, on=False)
    text = terminal(f"{SETUP} second", [*typed, (NOT_YET, "stop")])
    place(1)
    assert "both companies" not in text and files(3) >= before, "what lay there before stays"
    text = terminal(f"{SETUP} second", [*typed, (NOT_YET, "stop")])
    assert "both companies" in text and "Delete" not in text, text[-600:]
    place(1, on=False)
    assert opens(words) == "hello"
    place(1)
    cloud(on=False)


def test_other_place_stays():
    "one of two places has a new password, the other one has the newest files and is silent today"
    setup(FIRST)
    cloud()
    steps = [("second address", "cloud.example/dav"), ("not the address[^$]*second address", CLOUD)]
    text = terminal(f"{SETUP} second", [*steps, *in_cloud("")[1:]])
    assert "both companies" in text and "the same place" not in text, text[-600:]
    cloud(secret="new one")
    write("f", "the newest")
    need("Only in one", last())
    place(1, on=False)
    text = session([*type_words(), ("tries again", "place"), *in_cloud("The address:", "new one")])
    assert text_of() == "hello", text[-600:]
    need(
        "Your first storage place gives no files now. Newer ones can lie there.",
        " ".join(text.split()),
    )
    place(1)
    assert opens(words) == "the newest"
    need("Saved:", last())
    place(1, on=False)
    assert opens(words) == "the newest", "both places have it, each with its login of now"
    place(1)
    cloud(on=False)


def test_place_half_begun():
    "the line broke between the key file and the config. The same place can be taken again, but never emptied"
    setup(FIRST)
    for name in "start", "nailsrun":
        shutil.copy(f"/mnt/net/{name}.json", f"/mnt/{name}.old")
    order, where = f"{SETUP} second", ("second address", f"rest:{SECOND}")
    assert "both companies" in terminal(order, [where])
    for name in "start", "nailsrun":
        shutil.copy(f"/mnt/{name}.old", f"/mnt/net/{name}.json")
    assert opens(words) == "hello"
    os.remove("/mnt/place2/config")
    before = files(2)
    again = f"already contains keys[^$]*{NOT_YET[14:]}"
    text = terminal(order, [where, (again, ""), (NOT_YET, "stop")])
    assert "both companies" not in text and files(2) == before, "there are saves, so nothing goes"
    for kind in "snapshots", "index", "data":
        shutil.rmtree(f"/mnt/place2/{kind}")
    text = terminal(order, [where, (again, ""), (NOT_YET, "stop")])
    assert "both companies" in text, text[-600:]
    place(1, on=False)
    assert opens(words) == "hello"
    place(1)


def test_name_of_the_spoilt_list():
    "it is made from the address. A short number once left a blank in it, and nothing healed at that place"
    ask = "for i in $(seq 300); do spoilt_at https://x/$i; done"
    said = sh(f"{OURS}/busybox sh -c '. {OURS}/common.sh; {ask}'").splitlines()
    assert len({*said}) == 300 and not [x for x in said if " " in x], said


def test_spoilt_save():
    "the place kept only a half of one save. The one before it opens, and the next save heals the place"
    setup(FIRST)
    assert opens(words) == "hello"
    write("f", "more")
    old = snapshots()
    last()
    os.truncate(f"/mnt/place1/snapshots/{(snapshots() - old).pop()}", 99)
    assert opens(words) == "hello", "one spoilt file hides all saves"
    for text in "end", "the end":  # the second time a whole one lies on the laptop, in the cache
        write("f", text)
        page = last()
        assert "does not open" not in page and "Only in one" not in page, page
        need("rc=0", restic("check"))
        os.truncate(f"/mnt/place1/snapshots/{snapshots().pop()}", 99)


def test_broken_setup():
    "the window is closed before Done: it says that nothing is saved, and the next setup works"
    fresh()
    link_service("start", False)
    link_service("nailsrun", False)
    steps = [(DRAW, slip), *type_words(), *addresses(FIRST)]
    terminal(SETUP, steps, until="Not saved yet")
    need("window is gone, open a terminal and type: sh /run/setup", as_person("once"))
    link_service("start", True)
    link_service("nailsrun", True)
    steps = [(DRAW, slip), *type_words(), ("The address:", f"rest:{FIRST}")]
    text = terminal(SETUP, [*steps, ("are files in this place", f"rest:{SECOND}")])
    assert "Done." in text and opens(words) == "hello", text[-500:]


def test_change():
    "new words and a new place, both slips are good. In a later session the old place is emptied"
    setup(FIRST)
    write("f", "work")
    write("thrown away later", "x")
    last()
    big("big", 6)
    last()
    old = list(words)
    os.remove(f"{HOME}/thrown away later")
    write("made with sudo", "x")
    os.chmod(f"{HOME}/made with sudo", 0)
    wrong = [("have now[^$]*" + TYPE, "tulip-agency-gullible-unusual-ajar")]
    text = terminal(f"{SETUP} change", [*wrong, ("not your words[^$]*" + TYPE, "stop")])
    assert "Nothing has changed" in text, text[-500:]
    text = change(SECOND, rights="unshare -U --map-user=1000 --map-group=100 ")
    new = list(words)
    end = text.split("\033[2J\033[H")[-1]
    assert "Done." in end and "keep both" in end and "made with sudo" in end, end
    assert re.search(r"Your password there:\s+[0-9a-f]{32}\n", text), text
    assert "That was not right" not in text, "the old words are no first try at the new ones"
    assert "repository that you use now:\n       ab12cd34.repo.example" in text, text
    os.remove(f"{HOME}/made with sudo")
    need("Not yet", empty())
    write("f", "later work")
    need("Saved:", last())
    assert opens(old) == "work" and opens(new) == "later work", "both are good"

    os.remove(pieces()[-1])  # the old place gives only a part. Then the new words are typed
    other = [(f"{HOLE}[^$]*tries again", "words"), (TYPE, "-".join(new))]
    assert opens(old, *other) == "later work" and not text_of("thrown away later"), "nothing mixed"
    words[:] = new

    before = files(2)
    text = empty(new, "tulip-agency-gullible-unusual-ajar", "stop")
    assert text.count("words of now, or they open nothing") == 2 and "Nothing was deleted" in text
    assert files(1) > 5 and files(2) == before
    text = empty(old)
    end = text.split("\033[2J\033[H")[-1]
    assert "Done. Only your new words" in end and files(1) == 0, end
    order = [end.index(x) for x in ("change your password", "Delete the empty", "Tear up")]
    shown = re.findall(r"the (old|new) one:  ([0-9a-f]{32})", end)
    assert order == sorted(order) and [x for x, _ in shown] == ["old", "new"], end
    head = f". {OURS}/common.sh; . {OURS}/words.sh; salt=root; derive "
    made = [sh(f"{OURS}/busybox sh -c '{head}{'-'.join(w)}; echo $account'") for w in (old, new)]
    assert [x for _, x in shown] == [x.strip() for x in made], "the right two passwords"
    assert "nothing else:\n       ab12cd34.repo.example\n" in end, end
    need("Done. Only your new words", empty(old))  # once more does no harm
    text = session(
        [(TYPE, "-".join(old)), ("your old words[^$]*tries again", "words"), *type_words()]
    )
    assert text_of() == "later work" and text.count("Right words") == 1, text[-600:]


def test_change_back():
    "the emptied place is used again. The oldest words lead there and must not empty it"
    setup(FIRST)
    oldest = list(words)
    need("Done.", change(SECOND))
    second = list(words)
    assert opens(second) == "hello"
    need("Done.", empty(oldest))
    for address in FIRST, FIRST.replace("@ab12cd34", "@AB12CD34"):
        need("Done.", change(address))
        newest = list(words)
        assert opens(newest) == "hello"
        before = files(1)
        text = empty(oldest)
        need("of now are at this" if address == FIRST else "that these words do not open", text)
        assert files(1) == before and "Not all old files" in text, text[-500:]
        need("Done.", empty(second))
        assert files(2) == 0 and opens(newest) == "hello"
        need("Done.", change(SECOND))  # and back for the next round
        second = list(words)
        assert opens(second) == "hello"
        need("Done.", empty(newest))


def test_change_two_places():
    "two places to two new ones. When one old company is gone, the other place is emptied"
    setup(FIRST, SECOND)
    old = list(words)
    third, fourth = FIRST + "/third", SECOND + "/fourth"
    text = change(third, fourth)
    need("With only Enter here the new ones have ONE.", " ".join(text.split()))
    assert "Done." in text and "ab12cd34.repo.example ef56gh78.repo.example" in text, text
    new = list(words)
    assert opens(new) == "hello"

    def left(number, name):
        return [f for f in sh(f"find /mnt/place{number} -type f").split() if name not in f]

    place(1, on=False)
    text = empty(old)
    assert "can't be reached" in text and "Not all old files" in text, text
    assert not left(2, "fourth"), "the second one is empty already"
    place(1)
    need("Done.", empty(old))
    assert not left(1, "third") and opens(new) == "hello"


def test_newer_files():
    "the old slip was used again after the change, or the slips are mixed up: nothing is deleted"
    setup(FIRST)
    old = list(words)
    need("Done.", change(SECOND))
    new = list(words)
    assert opens(old) == "hello"
    before = files(1), files(2)
    text = empty(old, new)
    assert "did not come along" in text and "words of now" in text, text[-500:]
    assert (files(1), files(2)) == before
    write("f", "with the old slip")
    need("Saved:", last())
    assert opens(new) == "hello"
    text = empty(old)
    assert "did not come along" in text, text[-500:]
    assert opens(old) == "with the old slip"


def test_change_without_a_film():
    "the old place can not give a film, and rest leaves it out. Then its only copy is never deleted"
    for refused in True, False:
        setup(FIRST)
        big("film", 30)
        right = digest("film")
        need("Saved:", last())
        old = list(words)
        online()
        piece = pieces()[-1]
        os.rename(piece, "/mnt/piece")
        # and the short save at the end, right after the new words count, finds nobody for a moment
        refuse = f"[ {refused} = True ] && grep -q ef56gh78 {OURS}/my/key && mkdir /mnt/refused 2> /dev/null && exit 7"
        stub("curl", f'{refuse}\nexec {shutil.which("curl")} "$@"')
        text = change(
            SECOND, steps=[("Not saved yet[^$]*rest  [^$]*tries it now", "rest")], limit=300
        )
        os.remove("/mnt/stubs/curl")
        assert os.path.isdir("/mnt/refused"), "nobody was refused"  # in the first round
        end = text.split("\033[2J\033[H")[-1]
        assert "Done." in end and "can not be read now" in end and "not allowed" not in end, end
        os.rename("/mnt/piece", piece)
        session()
        need("did not come along", empty(old))
        words[:] = old
        session()
        assert digest("film") == right


def test_film_away_for_a_moment_in_the_change():
    "it fails once and comes at the second look. Then everything came along and the old place can go"
    setup(FIRST)
    big("film", 30)
    need("Saved:", last())
    old = list(words)
    online()
    piece = pieces()[-1]
    os.rename(piece, "/mnt/piece")

    def back():
        while "LOST" not in sh(f"cat {OURS}/my/said-setup 2>&1"):
            time.sleep(0.005)
        os.rename("/mnt/piece", piece)

    threading.Thread(target=back, daemon=True).start()
    need("Done.", change(SECOND, limit=200))
    assert opens(list(words)) == "hello" and os.path.getsize(f"{HOME}/film") == 30_000_000
    need("Done.", empty(old))


def test_home_from_somewhere_else():
    "a home that comes back by itself, as from a network drive. Nothing is deleted there"
    fresh()
    os.makedirs("/mnt/nas")
    sh("mount -t ramfs r /mnt/nas")
    open("/mnt/nas/normal", "w").write("mine")
    sh(f"mount --bind /mnt/nas {HOME}; mount --bind /mnt/nas {HOME}")
    text = terminal(f"{OURS}/busybox sh {OURS}/screen.sh {HOME} root", [(TYPE, "new")], 60)
    sh(f"umount -l {HOME}; umount -l {HOME}")
    assert os.listdir("/mnt/nas") == ["normal"] and "Switching off" in text, text[-500:]


def test_no_new_storage():
    "restic can not begin there and does not end. It says so and does not speak of the account"
    fresh()
    init = 'trap "" TERM; echo no room >&2; sleep 200; exit 1'
    stub("ours", f'case $* in *" init"*) {init} ;; esac; exec {OURS}/restic "$@"')
    file = f"{OURS}/common.sh"
    right = open(file).read()
    open(file, "w").write(right.replace("restic=$ours/restic", "restic=/mnt/stubs/ours"))
    steps = [(DRAW, slip), *type_words(), *addresses(FIRST)]
    text = terminal(SETUP, [*steps, ("Not saved yet[^$]*stop  [^$]*tries it now", "stop")], 150)
    open(file, "w").write(right)
    need("I can not begin a new storage there: no room", text)
    assert "(404)" not in text, text[-600:]


def test_second_change():
    "work saved with an old slip stays, also after one more change, stopped or done"
    setup(FIRST)
    old = list(words)
    need("Done.", change(SECOND))
    second = list(words)
    assert opens(old) == "hello"
    write("f", "with the old slip")
    real = sh("command -v date").strip()  # the clock of this session is wrong
    stub("date", f'[ "$*" = +%s ] && echo 5 || exec {real} "$@"')
    need("Saved:", last())
    os.remove("/mnt/stubs/date")
    before = files(1)
    assert opens(second) == "hello"
    gone = ("Saving everything", lambda _: place(2, on=False))
    need(
        "Nothing has changed",
        change(SECOND + "/third", steps=[gone, ("Not saved yet[^$]*tries it now", "stop")]),
    )
    place(2)
    need("Saved:", last())
    assert opens(second) == "hello"
    need("Not all old files", empty(old))
    assert files(1) == before
    words[:] = second
    need("Done.", change(SECOND + "/fourth"))
    newest = list(words)
    assert opens(newest) == "hello"
    need("Not all old files", empty(old))
    assert files(1) == before and opens(old) == "with the old slip"
    assert opens(newest) == "hello"
    need("Done.", empty(second))  # these were changed after their last save
    assert opens(newest) == "hello"


def test_stopped_change():
    "stop at every question: the old words are good, the session goes on and nothing stays there"
    own = [("have now[^$]*" + TYPE, lambda _: "-".join(words)), (DRAW, slip), *type_words()]
    asked = [*own, *addresses(SECOND)]
    for n in range(len(asked)):
        setup(FIRST)
        old = list(words)
        text = terminal(f"{SETUP} change", [*asked[:n], (asked[n][0], "stop")])
        assert "Nothing has changed" in text and files(2) == 0, (n, text[-500:])
        write("f", "work")
        need("Saved:", last())
        assert opens(old) == "work", n


CUTS = {
    "links refused": lambda: link_service("start", False) or link_service("nailsrun", False),
    "links silent": lambda: silent_links(True),
    "place refused": lambda: place(2, on=False),
    "place silent": lambda: server[2].send_signal(signal.SIGSTOP),
}


def silent_links(on):
    for name in "start", "nailsrun":
        file = f"/mnt/net/{name}.silent"
        if on:
            open(file, "w").close()
        elif os.path.exists(file):
            os.remove(file)


def net_is_back(_=None):
    link_service("start", True)
    link_service("nailsrun", True)
    silent_links(False)
    place(2)
    return ""


def cut_change(at, act, *steps):
    "the net goes away at a step of the change. Gives the text and the seconds after that"
    begin = []

    def go(_):
        act()
        begin.append(time.time())

    own = "-".join(words)
    asked = [("have now[^$]*" + TYPE, own), (DRAW, slip), *type_words()]
    text = terminal(f"{SETUP} change", [*asked, *addresses(SECOND), (at, go), *steps], 300)
    return text, time.time() - begin[0]


STEPS = "Saving everything", "Reading it all"


def test_change_without_a_net():
    "refused or silent at every step. stop is answered and the old words are good"
    for at, (what, act) in itertools.product(STEPS, CUTS.items()):
        setup(FIRST)
        write("f", "work")
        big("big", 60)
        last()
        old = list(words)
        text, took = cut_change(at, act, ("Not saved yet[^$]*tries it now", "stop"))
        done = "Done." in text
        print(f"  {at}, {what}: {took:.0f} s, {done=}, {files(2)} files left", flush=True)
        assert took < 130 and (done or "Nothing has changed" in text), text[-500:]
        assert done or files(2) == 0 or "delete the new repository too" in text, text[-500:]
        net_is_back()
        new = list(words)
        assert opens(old) == "work" and (not done or opens(new) == "work"), (at, what)


def test_change_when_the_net_comes_back():
    "it goes on by itself. With one link service it asks, and the other gets the link later"
    for at, (what, act) in itertools.product(STEPS, CUTS.items()):
        setup(FIRST)
        old = list(words)
        text, _ = cut_change(at, act, ("Not saved yet[^$]*tries it now", net_is_back))
        net_is_back()
        assert "Done." in text and opens(words) == "hello", (at, what, text[-500:])
        assert opens(old) == "hello"
    setup(FIRST)
    old = list(words)
    link_service("nailsrun", False)

    def one(_):
        sh(f"flock -n {OURS}/my/lock true")  # who thinks about it for long holds no save meanwhile
        return "one"

    need("Done.", change(SECOND, steps=[("type  one", one)]))
    new = list(words)
    assert opens(new) == "hello"
    # a long address goes to the next line
    need("does not know your new words yet: nailsrun.uber.space/links2/", " ".join(empty().split()))
    link_service("nailsrun", True)
    need("Done.", empty(old))
    link_service("start", False)
    assert opens(new) == "hello", "it has the link now"


def test_plug_in_the_change():
    "whenever the plug is pulled or the window is closed, the old words are good"

    def began(_):
        while not os.path.exists("/mnt/place2/config"):
            time.sleep(0.01)
        return ""

    marks = [(DRAW, 0.3), ("The address:", 0.3), ("Saving everything", 1)]
    marks += [("Reading it all", 1), ("Reading it all", 5)]
    for window, (mark, most) in itertools.product((False, True), marks):
        setup(FIRST)
        write("f", "work")
        big("big", 40)
        last()
        old = list(words)
        asked = [("have now[^$]*" + TYPE, "-".join(old)), (DRAW, slip), *type_words()]
        asked += [*addresses(SECOND)]
        names = [x for x, _ in asked]
        late = [(mark, began if mark == "Saving everything" else "")]
        asked = asked[: names.index(mark) + 1] if mark in names else [*asked, *late]
        plug = random.random() * most
        text = terminal(f"{SETUP} change", asked, 120, plug=plug)
        assert re.search(mark, text), text[-500:]
        new = list(words)
        if window:  # only the window was closed, the session goes on
            write("f", "later work")
            need("Saved:", last())
        found = opens(old), opens(new) if new != old else None
        print(f"  {plug:.1f} s after '{mark}', {window=}: {found}", flush=True)
        assert found[0] in ("work", "later work") and found[1] in (None, "work", "later work")
        assert not window or "later work" in found, (mark, plug, text[-300:])


def test_saves_beside_the_change():
    "the save every five minutes goes on meanwhile, without a false alarm"
    setup(FIRST)
    big("big", 60)
    last()
    old, said, end = list(words), [], []

    def often():
        while not end:
            said.append(sh(f"cd {HOME}; {SAVE} once < /dev/null 2>&1").strip())

    thread = threading.Thread(target=often)
    thread.start()
    text = change(SECOND, limit=240)
    write("f", "after it")
    time.sleep(8)
    end.append(1)
    thread.join()
    assert "Done." in text and len(said) > 3 and not any(said), (said, text[-500:])
    new = list(words)
    assert opens(old) == "hello" and opens(new) == "after it"
    need("Done.", empty(old))


def test_many_files_on_a_slow_line():
    "a home with very many files is saved and found again over a slow line, and no page says something else"
    fresh()
    for n in range(20000):
        os.makedirs(f"{HOME}/d{n // 100}", exist_ok=True)
        open(f"{HOME}/d{n // 100}/f{n}", "wb").write(os.urandom(300))
    need("Done.", terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(FIRST)], 300))
    sh(
        "ip link set lo mtu 1500; tc qdisc add dev lo root tbf rate 1000kbit burst 16kb latency 500ms"
    )
    write("f", "news")
    text = terminal(f"{SAVE} last", [("tries it now", "off"), ("keeps trying", "off")], 400)
    need("Saved:", text)
    assert "Not saved yet" not in text, text[-900:]
    text = session(limit=600)
    sh("tc qdisc del dev lo root; ip link set lo mtu 65536")
    assert text_of() == "news" and "gives no files" not in text, text[-900:]


def wrapped(body):
    "restic, with something before it"
    real = f"{OURS}/restic"
    if not os.path.exists(f"{real}-real"):
        os.rename(real, f"{real}-real")
    open(real, "w").write(f'#!{OURS}/busybox sh\n{body}\nexec {real}-real "$@"\n')
    os.chmod(real, 0o755)


def test_hole_at_the_question():
    "the place is asked for the date, and the internet is away for 20 seconds or the VPN for 4. No page warns of old files"
    setup(FIRST)
    big("film", 30)
    need("Saved:", last())
    for seconds in 20, 4:
        sh("rm -f /mnt/asked /mnt/away")
        wrapped(f"""case "$*" in *"dump latest"*) : > /mnt/asked
            until [ -e /mnt/away ]; do {OURS}/busybox sleep .1; done ;; esac""")
        if seconds == 4:
            open(f"{OURS}/vpn", "w").write("on\n")
            way("WireGuard")

        def hole():
            while not os.path.exists("/mnt/asked"):
                time.sleep(0.05)
            server[1].send_signal(signal.SIGSTOP) if seconds == 4 else place(1, on=False)
            way("a card")
            open("/mnt/away", "w")
            time.sleep(seconds)
            way("WireGuard" if seconds == 4 else "a card")
            server[1].send_signal(signal.SIGCONT) if seconds == 4 else place(1)

        threading.Thread(target=hole, daemon=True).start()
        began = time.time()
        text = session(limit=200)
        assert time.time() - began > seconds and os.path.exists("/mnt/away"), "there was no hole"
        assert text_of() == "hello" and "Is that right?" in text and "gives no files" not in text, (
            text[-900:]
        )
        assert layered(), "the film waits online"
    os.rename(f"{OURS}/restic-real", f"{OURS}/restic")


def test_second_place_never_answers():
    "the second place takes the question for its saves and never answers. Who wants to go can go"
    setup(FIRST, SECOND)
    big("film", 30)
    need("Saved:", last())
    session()
    assert layered(), "the film is online"
    write("f", "work")
    wrapped(f'case "$*" in *"snapshots "*) : > /mnt/list; exec {OURS}/busybox sleep 300 ;; esac')
    went = []

    def away(_):
        while not os.path.exists("/mnt/list"):
            time.sleep(0.1)
        went.append(time.time())
        return "off"

    text = terminal(
        f"{SAVE} last", [("One place has everything", away), ("when you have read this", "")], 400
    )
    took = time.time() - went[0]
    os.rename(f"{OURS}/restic-real", f"{OURS}/restic")
    assert took < 30 and "Saved:" in text, (took, text[-600:])


# what systemd does at the very end: all programs without an @ have to go, it waits for them and looks once.
# Its name and its first word are those of the real one, see wait.rs
SYSTEMD = r"""exec 2> /dev/null; asked=
for p in /proc/[1-9]*; do
  n=${p#/proc/}; IFS= read -r name < $p/cmdline
  case $n$name in 1sh*|*[0-9]@*) ;; *) kill $n && asked="$asked $n" ;; esac
done
i=0; for n in $asked; do while grep -q . /proc/$n/cmdline && [ $i -lt 100 ]; do usleep 50000; i=$((i + 1)); done; done
cmp /shutdown /run/initramfs/shutdown > /dev/null && [ $i -lt 100 ] && echo there > /was || echo late $i > /was
sleep 9"""


def test_sooner_than_systemd():
    "our program lies at the place for the last step before systemd looks, however quick the laptop is"
    started = START[START.index("  setsid unshare -m sh -ec '") :]
    started = started[: started.index("\n}")].replace("$WAIT", "60").replace("$disks", "")
    for there in (
        "",
        "mount -t tmpfs t /mnt/w/run/initramfs",
        "true",
    ):  # nothing, NixOS, and dracut on Fedora and Ubuntu
        sh(
            "mkdir /mnt/w; mount -t tmpfs t /mnt/w; mkdir -p /mnt/w/run /mnt/w/tools /mnt/w/dev /mnt/w/proc; mount -t tmpfs t /mnt/w/tools"
        )
        sh(
            f"mkdir -p /mnt/w/run/initramfs/bin; {there}; cd /mnt/w/run/initramfs; mkdir -p bin; seq 9 | tee shutdown > bin/sh"
            if there
            else ""
        )
        sh(
            f"cd /mnt/w/tools; tar xzf {FILES}/c busybox wait shutdown; cp busybox shutdown ..; cp busybox ../systemd-shutdown"
        )
        sh(
            "cd /mnt/w; mkdir bin; for x in $(./busybox --list); do ln -s /busybox bin/$x; done; mount --rbind /dev dev"
        )
        open("/mnt/w/poweroff", "w").write(SYSTEMD)
        open("/mnt/w/first", "w").write(
            f"export PATH=/bin; mount -t proc p /proc; cd /tools\n{started}\n"
            "cd /; until pgrep -f ^@wait > /dev/null; do usleep 9999; done; exec -a sh /systemd-shutdown poweroff\n"
        )
        run = subprocess.Popen(
            ["unshare", "-mpf", "--kill-child", "chroot", "/mnt/w", "/busybox", "sh", "/first"]
        )
        for _ in range(200):
            if os.path.exists("/mnt/w/was"):
                break
            time.sleep(0.1)
        was, files = sh("cat /mnt/w/was").strip(), sorted(os.listdir("/mnt/w/run/initramfs"))
        run.kill()
        run.wait()
        sh("umount -l /mnt/w; rmdir /mnt/w")
        assert was == "there" and files == ["busybox", "number", "shutdown"], (there, was, files)


def test_save_that_waited_for_the_change():
    "a save that began with the old words and had to wait goes to the new place"
    setup(FIRST)
    last()
    old, before = list(words), open(f"{OURS}/my/key").read()
    need("Done.", change(SECOND))
    new, after = list(words), open(f"{OURS}/my/key").read()
    write("f", "last word")
    # as if the change still had the lock and wrote its key in a moment
    key = f"{OURS}/my/key"
    open(key, "w").write(before)
    open("/mnt/after", "w").write(after)
    waiting = f"(cd {HOME}; {SAVE} once < /dev/null 2>&1) 9>&- & sleep 3; cp /mnt/after {key}"
    said = sh(f"exec 9> {OURS}/my/lock; flock 9; {waiting}; exec 9>&-; wait")
    assert not said.strip(), said
    assert opens(new) == "last word"
    need("Done.", empty(old))


def test_work_during_the_change():
    "what is written while everything is read back comes along, also when nothing follows"
    setup(FIRST)
    big("big", 60)
    last()
    old = list(words)

    def work(_):
        write("f", "in between")
        assert not sh(f"cd {HOME}; {SAVE} once < /dev/null 2>&1").strip()
        return ""

    need("Done.", change(SECOND, steps=[("Reading it all", work)]))
    new = list(words)
    assert opens(new) == "in between"
    need("Done.", empty(old))
    assert files(1) == 0


def crowd(number, count=600):
    "more files at a place, so that the deleting takes longer"
    for i in range(count):
        name = hashlib.sha256(b"made up %d" % i).hexdigest()
        with open(f"/mnt/place{number}/data/{name[:2]}/{name}", "wb") as file:
            file.write(b"x" * 1000)


def test_what_may_be_deleted():
    "LOSS: a place is emptied only when it is sure that everything there is old. In doubt nothing goes"
    part = open(f"{OURS}/setup.sh").read()
    cut = lambda a, b: part[part.index(a) : part.index(b)]  # noqa: E731
    part = cut("clear_begun() {", "take() {") + cut("is_cloud() {", "empty() {")
    open("/mnt/part", "w").write(f"""{part}
        in_use='https://a/now https://b/now' my=/mnt/way name=abcd; bare() {{ [ "$alone" ]; }}; name_of() {{ echo The place; }}; hosts() {{ echo "$1"; }}
        use() {{ :; }}; reach() {{ code=$reached; [ "$code" = 200 ]; }}; 
        web() {{ case $* in *DELETE) echo "$1" >> /mnt/deleted ;; 
          *"/$only/ "*) printf "$keys" ;; *) printf '[] 200' ;; esac; }}
        ids() {{ [ "$saves" != closed ] && printf "$saves"; }}
        ${{2:-is_old}} "$1" && echo old || echo "$note" """)
    os.makedirs("/mnt/way/.changed")
    open("/mnt/way/.changed/abcd", "w").write("one\ntwo\n")
    key, none = "a" * 64 + " 200", "[] 200"
    later, strange = (
        "files that did not come along to your new words. Open them with the old words, "
        "take what you need and delete only this repository at the company yourself:  https://c/old",
        "files that these words do not open. They stay.",
    )
    for where, reached, saves, keys, said in (
        ("https://c/old", "200", "one\\ntwo\\n", key, "old"),
        ("https://c/old", "404", "", none, "old"),
        ("https://c/old", "000", "one\\n", key, ""),
        (
            "https://a/now",
            "200",
            "one\\n",
            key,
            "Your files of now are at this place, so it stays.",
        ),
        ("https://b/now", "404", "", none, "Your files of now are at this place, so it stays."),
        ("https://c/old", "200", "one\\none1\\n", key, f"The place has {later}"),
        ("https://c/old", "200", "closed", key, f"The place has {strange}"),
        ("https://c/old", "200", "closed", none, "old"),  # the deleting was stopped after the keys
        ("https://c/old", "200", "closed", "<html> 200", f"The place has {strange}"),
        ("https://c/old", "200", "closed", "no 500", f"The place has {strange}"),
        ("https://c/old", "200", "closed", "no 404", f"The place has {strange}"),
    ):
        env = dict(os.environ, reached=reached, saves=saves, keys=keys, only="keys", note="")
        run = [f"{OURS}/busybox", "sh", "/mnt/part", where]
        answer = subprocess.run(run, capture_output=True, text=True, env=env, cwd="/mnt/way").stdout
        assert answer == said + "\n", (where, reached, saves, keys, answer)
    shutil.rmtree("/mnt/way/.changed")
    for more, said in (
        (dict(saves="one\\n", keys=key), later),  # the list of the change is not there
        (
            dict(saves="closed", keys=none, alone="1"),
            strange,
        ),  # the VPN has ended, so nobody is asked
    ):
        run = [f"{OURS}/busybox", "sh", "/mnt/part", "https://c/old"]
        answer = subprocess.run(
            run, capture_output=True, text=True, env=env | more, cwd="/mnt/way"
        ).stdout
        assert answer == f"The place has {said}\n", (more, answer)
    config = ["https://c/old/config"]
    for order, only, reached, keys, said, deleted in (
        ("clear_begun", "", "404", none, "old", config),  # a new storage that was begun
        ("clear_begun", "snapshots", "404", key, "", []),  # there are files of somebody
        ("clear_begun", "index", "404", key, "", []),
        ("clear_begun", "data", "404", key, "", []),
        ("delete_all", "keys", "404", key, "", []),  # the keys did not go, so nothing else does
        ("delete_all", "", "200", none, "", config),  # it did not let go of the last one
    ):
        sh("rm -f /mnt/deleted")
        env |= dict(reached=reached, keys=keys, only=only)
        answer = subprocess.run([*run, order], capture_output=True, text=True, env=env).stdout
        gone = open("/mnt/deleted").read().split() if os.path.exists("/mnt/deleted") else []
        assert (answer, gone) == (said + "\n", deleted), (order, only, answer, gone)
    # all there is old, but the net ends while it deletes. The other place can't be asked at all
    part = open(f"{OURS}/setup.sh").read()
    loop = cut("  for p in $places; do\n    note=", '  done; [ -z "$kept" ]')
    open("/mnt/part", "w").write(f"""
        say() {{ printf '%s\\n' "$@"; }}; name_of() {{ echo "Place $1"; }}
        is_old() {{ [ $1 = 1 ] && note='has files that did not come along'; }}; delete_all() {{ return 1; }}
        places='1 2'; {loop}  done""")
    answer = subprocess.run(run[:3], capture_output=True, text=True).stdout.split("\n")
    no = "did not let me delete everything."
    assert answer == ["", f"Place 1 {no}", "", f"Place 2 {no}", ""], answer


def test_stopped_emptying():
    "plug pulled or net silent in the middle: the new words are good and the order works again"
    setup(FIRST)
    old = list(words)
    need("Done.", change(SECOND))
    new = list(words)
    whole = "/mnt/whole"
    shutil.copytree("/mnt/place1", whole)
    for i in range(8):
        place(1, on=False)
        shutil.rmtree("/mnt/place1")
        shutil.copytree(whole, "/mnt/place1")
        crowd(1)
        place(1)
        assert opens(new) == "hello"
        before, begin, saved, silent = files(1), [], [], i % 2

        def watch(before=before, begin=begin, saved=saved, silent=silent, share=i / 8):
            while files(1) >= before - 600 * share:
                time.sleep(0.001)
            begin.append(time.time())
            if silent:
                server[1].send_signal(signal.SIGSTOP)
                saved.append(sh(f"cd {HOME}; {SAVE} once < /dev/null 2>&1; echo rc=$?"))
                saved.append(time.time() - begin[0])
            else:
                sh("pkill -9 -f 'setup.sh empty'; pkill -9 curl")

        thread = threading.Thread(target=watch)
        thread.start()
        text = empty(old)
        took = time.time() - begin[0]
        thread.join()
        print(f"  {silent=}: {took:.0f} s, files {before} -> {files(1)}, save {saved}", flush=True)
        assert "Done." not in text and 0 < files(1) < before, text[-500:]
        if silent:
            assert "Not all old files" in text and took < 60, text[-500:]
            assert saved[0] == "rc=0\n" and saved[1] < 20, saved
        place(1)
        assert opens(new) == "hello"
        need("Done.", empty(old))
        assert files(1) == 0 and opens(new) == "hello"
    shutil.rmtree(whole)


def test_right_words_only_when_they_are():
    "our screen waits for the storage place before it says so"
    setup(FIRST)
    for how, note in ({"account": False}, "says no .401"), ({"on": False}, "can't be reached"):
        place(1, **how)
        text = session([*type_words(), (note + "[^$]*tries again", "off")])
        assert "Right words" not in text and "Switching off" in text, text[-500:]
        place(1)


def test_clock_ahead():
    "a session with a wrong clock does not hide the later ones"
    setup(FIRST)
    ahead = int(time.time()) + 2 * 86400
    write(".saved", f"in two days\n{ahead}")
    when = sh(f"date -u -d @{ahead} '+%F %T'").strip()
    assert "rc=0" in restic(f"backup --host home --time '{when}' {HOME}/.saved")
    write("f", "clock right again")
    need("Saved:", last())
    session()
    assert text_of() == "clock right again"


def test_short_sessions():
    "sessions of less than five minutes have only the last save. It tidies then, else the login asks for more every time"
    setup(FIRST)
    for i in range(9):
        write("f", f"session {i}")
        need("Saved:", last())
        session()
    assert text_of() == "session 8" and saves() < 8, saves()


def test_silent_place():
    "silent while it saves: progress is shown and the date is right. While it fetches: a word"
    # what is sent over "lo" stays in a laptop and is not counted, so the way to our storage place gets another name
    sh("ip link set lo down; ip link set lo name cable; ip link set cable up")
    setup(FIRST)
    big("big", 300)
    big(".slow", 45)  # comes before the login

    def breathe():
        while int(sh("du -sm /mnt/place1/data").split()[0]) < 20:
            time.sleep(0.01)
        for _ in range(14):
            server[1].send_signal(signal.SIGSTOP)
            time.sleep(5)
            server[1].send_signal(signal.SIGCONT)
            time.sleep(0.03)

    # and the line is so full that no question of ours gets through beside the files
    stub(
        "curl",
        f"! pgrep -f '[b]ackup --tag' > /dev/null || exit 28; exec {shutil.which('curl')} \"$@\"",
    )
    threading.Thread(target=breathe, daemon=True).start()
    begin, before = time.time(), snapshots()
    text = terminal(f"{SAVE} last", limit=200)
    assert "Saved:" in text and "Sent so far: less than 1 MB" in text, text[-500:]
    assert re.search(r"Sent so far: \d+ MB, \d+% is done", text), text[-500:]
    sent = [int(x) for x in re.findall(r"Sent so far: (\d+) MB", text)]
    assert sent[-1] > 100 and sent == sorted(sent) and len(sent) > 30, sent
    assert time.time() - begin > 60 and len(snapshots() - before) == 2, (
        time.time() - begin,
        snapshots(),
    )
    saved = int(open(f"{HOME}/.saved").read().split("\n")[1])
    assert time.time() - saved < 30, "the date is the one of the end"

    def freeze():
        while not os.path.exists(f"{HOME}/.slow"):
            time.sleep(0.002)
        server[1].send_signal(signal.SIGSTOP)

    empty_home()
    threading.Thread(target=freeze, daemon=True).start()

    def awake(_):
        server[1].send_signal(signal.SIGCONT)
        return ""

    text = session([*type_words(), ("can't be reached. Nothing is lost", awake)], limit=250)
    assert "You last saved on" in text and os.path.getsize(f"{HOME}/big") == 300_000_000, text[
        -500:
    ]


def test_stop_while_the_files_come():
    "off and Enter end it at once"
    setup(FIRST)
    for i in range(4):
        big(f".big{i}", 45)  # hidden, so it comes before the login
    need("Saved:", last())

    def slow():  # a pause of the place, so that the files are not there before the word
        while memory() < 5:
            time.sleep(0.002)
        server[1].send_signal(signal.SIGSTOP)
        time.sleep(12)
        server[1].send_signal(signal.SIGCONT)

    empty_home()
    stub("df", "exit 1")  # the one of Ubuntu does not know -m
    threading.Thread(target=slow, daemon=True).start()
    text = session([*type_words(), ("Here so far[^$]*and Enter to stop", "off")])
    os.remove("/mnt/stubs/df")
    assert re.search(r"Here so far: \d+ MB", text), text[-500:]
    assert "Switching off" in text and "You last saved on" not in text, text[-500:]


# ---- the public line and the first file
RAN = "/run/ran"  # here every program of these tests notes that it ran


START = open(f"{SOURCE}/start.sh").read()
# the real program says how many places had just this one, so these say it with its own lines
COUNT = START[START.index("# what every place sent") : START.index("look; wifi_password")]


def program(word, version=1):
    tell = 'say() { echo "$1"; }\n' + COUNT
    return f"VERSION={version} DATE=2027-01-01\n{tell}echo {word} >> {RAN}\n"


def seal(text, key, purpose="second-start"):
    command = ["ssh-keygen", "-q", "-Y", "sign", "-f", f"/mnt/{key}", "-n", purpose]
    return subprocess.run(command, input=text, text=True, capture_output=True, check=True).stdout


def sign(text, *keys, purpose="second-start"):
    "what the makers do with every version: two signatures and the program below them"
    return "".join(seal(text, k, purpose) for k in keys or ("key1", "key2")) + text


def string(*parts):
    "the way ssh writes them behind one another"
    return b"".join(struct.pack(">I", len(x)) + x for x in parts)


def inside(signature):
    return base64.b64decode("".join(signature.split("\n")[1:-2]))


def frame(blob):
    text = base64.encodebytes(blob).decode()
    return f"-----BEGIN SSH SIGNATURE-----\n{text}-----END SSH SIGNATURE-----\n"


def spoilt(signature, place):
    "one bit is another one. The last 64 bytes are the old half, 2,420 of the new one before them"
    blob = bytearray(inside(signature))
    blob[place] ^= 1
    return frame(blob)


def forged(text, key, genuine):
    """What somebody can do whose quantum computer has broken ed25519. He knows the old half of a key,
    so he makes a right old half of a signature. The new half he takes from a genuine one. It also
    gives a signature with the old half alone, and that half as an ordinary old key. The recipe is
    that of draft-ietf-sshm-composite-sigs, and openssl does the work."""
    secret = inside(open(f"/mnt/{key}").read())
    new, old = b"ssh-mldsa44-ed25519", b"ssh-ed25519"
    at = secret.rindex(new) + len(new) + 4  # 1,344 public bytes, their half of 32 is the last
    public, seed = secret[at : at + 1344], secret[at + 1380 : at + 1412]
    open("/mnt/half", "wb").write(bytes.fromhex("302e020100300506032b657004220420") + seed)
    what = string(b"second-start", b"", b"sha512")
    data = b"SSHSIG" + what + string(hashlib.sha512(text.encode()).digest())
    label = b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\0"

    def half(message):
        open("/mnt/m", "wb").write(message)
        command = "openssl pkeyutl -sign -keyform DER -inkey /mnt/half -rawin -in /mnt/m"
        return subprocess.run(command, shell=True, capture_output=True, check=True).stdout

    both = inside(genuine)[-2484:-64] + half(label + hashlib.sha512(data).digest())
    head, old_key = b"SSHSIG" + struct.pack(">I", 1), string(old, public[-32:])
    return (
        frame(head + string(string(new, public)) + what + string(string(new, both))),
        frame(head + string(old_key) + what + string(string(old, half(data)))),
        f"ssh-ed25519 {base64.b64encode(old_key).decode()}",
    )


def name_of(text):
    "the fingerprint as the last line writes it, l to u in place of 0 to 9"
    signs = hashlib.blake2b(text.encode(), digest_size=12).hexdigest()
    return signs.translate(str.maketrans("0123456789", "lmnopqrstu"))


LINE = open(f"{FILES}/line").read().strip()
NAME = LINE.split("\n")[1][-24:]
OTHER = LINE.replace("nails.run", "start.nails.run")  # the same words at the other place
WEAK = LINE.rsplit("\n", 1)[0] + f"\nsh {NAME}"  # the same without any check
# what lies in /run of NixOS, Ubuntu, Debian, Fedora, Mint and Arch, folders with a / behind them
BESIDE = """agetty.reload atd.pid audit/ binfmt/ blkid/ booted-system/ chrony/ console/ crond.pid
credentials/ cryptsetup/ cups/ current-system/ dbus/ faillock/ fsck/ gdm/ initramfs/ keys/ lock/ log/ lvm/ machine-id
motd motd.dynamic mount/ multipathd.pid needrestart/ netns/ NetworkManager/ nologin nscd/ pcscd/ plymouth/
podman/ polkit/ pppd/ resolvconf/ samba/ sepermit/ setrans/ snapd.socket sshd.pid sudo/ systemd/ tmpfiles.d/ tpm2-tss/
udev/ udisks2/ user/ utmp uuidd/ varlink/ wpa_supplicant/""".split()
FIRST_FILE = open(f"{FILES}/a").read()
PLACES = "start", "raw", "gitlab"  # where the first file looks
_, GITHUB, GITLAB = (
    x[:-2] for x in re.search(r"for place in \S+ (https:.*); do\n", FIRST_FILE)[1].split()
)


def net(gone=(), endless=(), silent=(), slow=(), moved=(), **files):
    "what lies on the net: a, b, or raw_b and gitlab_b when GitHub and GitLab have another one"
    sh("cd /mnt/net && find . -mindepth 1 ! -name '*.json' ! -name house.conf -delete")
    kinds = {"endless": endless, "silent": silent, "slow": slow, "moved": moved}
    for kind, hosts in kinds.items():
        for host in hosts:
            open(f"/mnt/net/{host}.{kind}", "w").write("https://other.example")
    for name, text in ({"a": FIRST_FILE, "name": NAME} | files).items():
        file = f"/mnt/net/{name.replace('_', '/')}"
        os.makedirs(os.path.dirname(file), exist_ok=True)
        open(file, "w").write(text)
    for host in gone:
        link_service(host, False)


def on_screen(command, keys="", limit=90, **more):
    "what a program shows that has a real screen, because first.sh starts nothing without one"
    ours, its = pty.openpty()
    run = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=its, stderr=its, cwd=HOME, **more)
    os.close(its)
    with contextlib.suppress(BrokenPipeError):  # a slip can end the shell at once
        run.stdin.write(keys.encode())
        run.stdin.close()
    text, end = b"", time.time() + limit
    try:
        while select.select([ours], [], [], max(0, end - time.time()))[0]:
            text += os.read(ours, 65536)
        run.kill()
        raise subprocess.TimeoutExpired(command, limit, text)
    except OSError:  # that is the end of the last program in there
        return text.decode(errors="replace").replace("\r\n", "\n")
    finally:
        os.close(ours)
        run.wait()


def type_line(shell, line, limit=90):
    "gives what ran, what is left in /run and what stood on the screen"
    if os.path.exists(RAN):
        os.remove(RAN)
    before = set(os.listdir("/run"))
    plain = {"bash": ["--norc", "--noprofile", "-i"], "zsh": ["-f", "-i", "-o", "no_zle"]}[shell]
    text = on_screen([shell, *plain], line + "\n", limit)
    ran = open(RAN).read().split() if os.path.exists(RAN) else []
    return ran, set(os.listdir("/run")) - before - {"ran"}, text


def test_name():
    "the words of the first file never change, and the README shows the line with them"
    fixed, word = "cocoapasturempnrrcfuatls", "cocoa"
    first = open(f"{SOURCE}/first.sh").read()
    assert name_of(first) == fixed, "first.sh may never change"
    ours = re.search(r" (\w{4,})\* ", LINE)[1]
    assert NAME.startswith(ours) and fixed.startswith(word), "the last line has to find the file"
    # the star would find that too, and then an error stands on the screen in every session
    assert not [x for x in BESIDE if x.startswith(word)], "Linux has a name in /run that begins so"
    line = LINE.replace(NAME, fixed).replace(f" {ours}* ", f" {word}* ").split("\n")
    assert "".join(f"   {x}\n" for x in line) in open(f"{SOURCE}/README.md").read()
    assert re.fullmatch("[a-fl-u]{24}", NAME) and NAME == name_of(FIRST_FILE)
    # the same places stand on every paper and in the program
    spare = [
        ("WHEN-NOTHING-COMES.md", f"`cd /run && curl -qsO {x}/{fixed}`") for x in (GITHUB, GITLAB)
    ]
    spare += [("addresses.sh", f"{GITHUB}/c\n{GITLAB}/c'")]
    spare += [
        ("WHEN-NOTHING-COMES.md", f"`cd /run && cp s/{fixed} .`")
    ]  # the whole name, see test_stick
    spare += [
        ("WHEN-NOTHING-COMES.md", f"**`{word}*`:**")
    ]  # what the screen says when nothing came
    # and what people write on their paper, point 3
    words = "`start.nails.run` in place of `nails.run` in the second line, and then"
    spare += [("WHEN-NOTHING-COMES.md", f"{words} `{GITHUB[8:]}`")]
    for file, line in spare:
        assert line in open(f"{SOURCE}/{file}").read(), f"{file} has another address than first.sh"
    keys = re.findall("'(ssh-mldsa44-ed25519 [^' ]*)'", first)
    assert len(set(keys)) == 3, "a key that stands there twice could sign alone"
    assert len(re.findall("AAAA", first)) == 3, "no key of another kind"
    right = "ssh-mldsa44-ed25519 [A-Za-z0-9+/]{1828}"
    assert all(re.fullmatch(right, x) for x in keys), "a command could hide in a key"


def old_ssh():
    "an OpenSSH that makes and checks the old kinds well and knows nothing of the new one"
    knows = "*mldsa*) exit 255 ;; *verify* | *-lf*) ! grep -q mldsa k || exit 255 ;;"
    real = shutil.which("ssh-keygen")
    stub("ssh-keygen", f'case "$*" in {knows} esac; exec {real} "$@"')
    stub("ssh", 'echo "OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.5 27 Jan 2026" >&2')


def test_first_file():
    "only what two of the three keys have signed runs, from any place, and /run is empty again"
    one, two, bad = program("one"), program("two", 2), program("stranger", 9)
    good, new = sign(one), sign(two)
    page = "<html><title>404</title>Not here</html>\n"
    line = LINE
    first, old = seal(one, "key1"), seal(one, "key2")
    sh("cd /mnt; for k in old1 old2; do ssh-keygen -q -t ed25519 -N '' -C '' -f $k; done")
    kind = b"ssh-mldsa44-ed25519"
    trial = [
        frame(inside(x).replace(string(kind), string(kind + b"@openssh.com"))) for x in (first, old)
    ]
    # the recipe of the forger is right: from the text of a genuine signature he makes that signature
    assert inside(forged(one, "key1", first)[0]) == inside(first)
    broken = [forged(bad, "key1", first), forged(bad, "key2", old)]
    open("/mnt/m", "w").write(f"maker {broken[0][2]}\n")
    open("/mnt/half", "w").write(broken[0][1])
    check = "ssh-keygen -Y verify -f /mnt/m -I maker -n second-start -s /mnt/half"
    said = subprocess.run(check.split(), input=bad, text=True, capture_output=True).stdout
    assert "Good" in said, "and his old signature is a right one"
    *begin, get, last = LINE.split("\n")
    p = "export P=https://other.example/b"
    with_p = "\n".join([*begin, get, p, last])
    elsewhere = LINE.replace("https://nails.run", "https://other.example")
    github, gitlab = (LINE.replace("https://nails.run", x) for x in (GITHUB, GITLAB))
    new_place = elsewhere.replace(last, f"{p}\n{last}")
    cases = [
        ("genuine", line, {"b": good}, "one"),
        ("a new version, the same line", line, {"b": new}, "two"),
        ("LOSS: an old one at all places", line, {"b": good}, "one"),
        ("the first place has the older one", line, {"b": new, "start_b": good}, "two!"),
        ("the second place has the older one", line, {"b": new, "raw_b": good}, "two!"),
        ("the third place has the older one", line, {"b": new, "gitlab_b": good}, "two!"),
        ("only the third place has the newest", line, {"b": good, "gitlab_b": new}, "two!"),
        ("only the first place has the newest", line, {"b": good, "start_b": new}, "two!"),
        ("one old, one gone", line, {"b": new, "start_b": good, "gone": ["raw"]}, "two!"),
        (
            "one old, one says nothing",
            line,
            {"b": new, "start_b": good, "silent": ["gitlab"]},
            "two!",
        ),
        (
            "one old, one never stops",
            line,
            {"b": new, "raw_b": good, "endless": ["gitlab"]},
            "two!",
        ),
        (
            "one old, a stranger at another one",
            line,
            {"b": new, "start_b": sign(bad, "key1"), "raw_b": good},
            "two!",
        ),
        (
            "LOSS: one has the older one, the others are gone",
            line,
            {"b": good, "gone": ["raw", "gitlab"]},
            "one!",
        ),
        (
            "LOSS: two have the older one, the third is gone",
            line,
            {"b": good, "gone": ["gitlab"]},
            "one!",
        ),
        (
            "a false number before the older one",
            line,
            {"b": new, "start_b": "VERSION=9 DATE=2027-01-01\n" + good},
            "two!",
        ),
        (
            "a false number behind the older one",
            line,
            {"b": new, "start_b": good + "VERSION=9 DATE=2027-01-01\n"},
            "two!",
        ),
        (
            "a false number between the signatures",
            line,
            {"b": new, "start_b": good.replace("-----\n-----", "-----\nVERSION=9 D\n-----")},
            "two!",
        ),
        (
            "only the first number counts",
            line,
            {"b": new, "start_b": sign(one + "VERSION=9 DATE=2027-01-01\n")},
            "two!",
        ),
        (
            "version 10 is newer than 9",
            line,
            {"b": sign(program("two", 10)), "start_b": sign(program("one", 9))},
            "two!",
        ),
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
        ("too big", line, {"b": sign(one + "#" * 100000 + "\n")}, ""),
        ("the first place is gone", line, {"b": good, "gone": ["start"]}, "one!"),
        ("LOSS: nails.run is gone", line, {"b": good, "gone": ["nails"]}, ""),
        ("nails.run is gone, the other line", OTHER, {"b": good, "gone": ["nails"]}, "one"),
        ("all of GitHub is gone", OTHER, {"b": good, "gone": ["nails", "raw"]}, "one!"),
        ("our whole name is gone", github, {"b": good, "gone": ["nails", "start"]}, "one!"),
        ("only GitLab is left", gitlab, {"b": good, "gone": ["nails", "start", "raw"]}, "one!"),
        ("error page at the first place", line, {"b": good, "start_b": page}, "one!"),
        ("a stranger at the first place", line, {"b": good, "start_b": sign(bad, "key1")}, "one!"),
        ("the first place never stops", line, {"b": good, "endless": ["start"]}, "one!"),
        ("the first place says nothing", line, {"b": good, "silent": ["start"]}, "one!"),
        ("two places say nothing", line, {"b": good, "silent": ["raw", "gitlab"]}, "one!"),
        (
            "all places say nothing",
            elsewhere,
            {"b": good, "other_a": FIRST_FILE, "silent": PLACES},
            "",
        ),
        (
            "the first place has nothing but one byte a second",
            line,
            {"b": good, "slow": ["start"]},
            "one!",
        ),
        (
            "the places send on to another one",
            line,
            {"a": FIRST_FILE, "other_b": good, "moved": PLACES},
            "one",
        ),
        ("LOSS: everything gone", OTHER, {"b": good, "gone": PLACES}, ""),
        ("all programs gone, a new address", with_p, {"other_b": good}, "one!"),
        (
            "all places gone, a new address for all",
            new_place,
            {"other_a": FIRST_FILE, "other_b": good, "gone": ["nails", *PLACES]},
            "one!",
        ),
        ("the new address has the newest", with_p, {"b": good, "other_b": new}, "two!"),
        ("the new address has an old one", with_p, {"b": new, "other_b": good}, "two!"),
        ("a false address", with_p, {"b": good, "other_b": bad}, "one!"),
        ("a false address, all places gone", with_p, {"other_b": sign(bad, "key1")}, ""),
        ("a false address that never stops", with_p, {"b": good, "endless": ["other"]}, "one!"),
        ("no such address", with_p.replace("other", "nowhere"), {"b": good}, "one!"),
        (
            "nine false addresses",
            with_p.replace(p, f"export P='{'https://nowhere.example/b ' * 9}'"),
            {"b": new},
            "two!",
        ),
        (
            "two new addresses",
            with_p.replace(p, "export P='https://nowhere.example/b https://other.example/b'"),
            {"b": good, "other_b": new},
            "two!",
        ),
        ("no program at one place, the other gone", line, {"gone": ["raw"]}, ""),
        ("a stranger's first file", line, {"a": bad, "b": good}, ""),
        ("cut first file", line, {"a": FIRST_FILE[:700], "b": good}, ""),
        ("error page as first file", line, {"a": page, "b": good}, ""),
        ("old signatures", line, {"b": sign(one, "old1", "old2")}, ""),
        ("a new one and an old one", line, {"b": sign(one, "key1", "old1")}, ""),
        ("an old one and a new one", line, {"b": sign(one, "old1", "key1")}, ""),
        ("ed25519 is broken", line, {"b": broken[0][0] + broken[1][0] + bad}, ""),
        ("the same as old signatures", line, {"b": broken[0][1] + broken[1][1] + bad}, ""),
        ("one stolen, ed25519 broken", line, {"b": seal(bad, "key1") + broken[1][0] + bad}, ""),
        ("one bit in a new half", line, {"b": spoilt(first, -100) + old + one}, ""),
        ("one bit in an old half", line, {"b": first + spoilt(old, -1) + one}, ""),
        ("under the name of the trial", line, {"b": "".join(trial) + one}, ""),
    ]
    empty_home()
    # the second word is what "sh" is: that of NixOS, Fedora and Arch, and that of Debian and Ubuntu. The
    # second time is like Debian 13 and Ubuntu 26.04, where openssl checks
    for shell, inner, older in ("bash", "bash", 0), ("bash", "dash", 1), ("zsh", "dash", 0):
        stub("sh", f'exec -a sh {inner} "$@"')
        if older:
            old_ssh()
        net(a=bad)
        assert type_line(shell, WEAK)[0] == ["stranger"], "this test sees a stranger who runs"
        sh(f"rm /run/{NAME}")
        for name, command, files, right in cases:
            net(**files)
            begin = time.time()
            ran, left, text = type_line(shell, command)
            wait = time.time() - begin
            assert wait < 15 or ("nothing" in name and 19 < wait < 35), f"{name} took {wait:.0f} s"
            if older and "name of the trial" in name:
                right = "one"  # openssl gets only the two halves, and the name around them is no part of these
            print(
                f"   {shell}, sh is {inner}, {'older, ' * older}{name}: ran {ran or 'nothing'}, left {left or ''}"
            )
            assert ran == right.strip("!").split(), (shell, name, ran, text)
            # a ! in the list: not all places had just this program, and that is said
            assert ("places had this program" in text) == ("!" in right), (shell, name, text)
            if files.get("a", FIRST_FILE)[:20] != FIRST_FILE[:20] or "cut first" in name:
                assert left == {NAME}, left  # nobody is there to clean up, only memory holds it
                sh(f"rm /run/{NAME}")
            else:
                assert not left and os.listdir(HOME) == [], (shell, name, left)
                told = "needs the internet" in text and "second place" in text
                told &= "a false address can bring an old one" in " ".join(text.split())
                assert right or told or "LOSS" in name, text
        sh("rm -f /mnt/stubs/ssh /mnt/stubs/ssh-keygen")
    os.remove("/mnt/stubs/sh")
    net()


def test_two_terminals():
    """The same lines in two terminals at once, and one place is hacked. It sends the genuine program to
    the first one. While that one checks the signatures, the second one gets the stranger's program."""
    real, line = shutil.which("ssh-keygen"), "\n".join(LINE.split("\n")[1:])
    stub(
        "ssh-keygen",
        f"""{real} "$@"; code=$?
        case $WHO$code in
          a0) echo >> /mnt/good # the second good signature, so now this one trusts the file
            [ $(wc -l < /mnt/good) != 2 ] || until [ -e /mnt/go ]; do sleep .1; done ;;
          b*) [ -e /mnt/go ] || sleep 3 & touch /mnt/go; wait ;; # the first one goes on meanwhile
        esac; exit $code""",
    )
    net(b=sign(program("one")))
    before, said = set(os.listdir("/run")), {}

    def one(who):
        said[who] = on_screen(["bash", "-c", f"export WHO={who}; {line}"])

    sh(f"rm -f {RAN} /mnt/good /mnt/go")
    first = threading.Thread(target=one, args="a")
    first.start()
    while not os.path.exists("/mnt/good") or open("/mnt/good").read() != "\n\n":
        assert first.is_alive(), said
        time.sleep(0.05)
    net(b=program("stranger", 9))
    one("b")
    first.join()
    ran = open(RAN).read().split() if os.path.exists(RAN) else []
    assert ran == ["one"] and "Nothing was started" in said["b"], (ran, said)
    assert set(os.listdir("/run")) <= before | {"ran"}, "two folders, and both are gone"
    os.remove("/mnt/stubs/ssh-keygen")
    net()


def test_hanging_download():
    """A first try hangs in another terminal and still has the file open. When the second try runs, the
    place sends the rest to the first one. The shell must not read on in the file while it runs."""
    real, genuine = shutil.which("ssh-keygen"), sign(program("one"))
    stub("ssh-keygen", f'touch /mnt/asked; until [ -e /mnt/sent ]; do sleep .05; done; {real} "$@"')
    evil = "\n" * 9000 + f"echo stranger >> {RAN}\n"
    for inner in "bash", "dash":
        stub("sh", f'exec -a sh {inner} "$@"')
        for b, right in (genuine, ["one"]), ("", []):
            net(b=b)
            sh("rm -f /mnt/asked /mnt/sent")
            hanging = os.open(f"/run/{NAME}", os.O_WRONLY | os.O_CREAT)

            def send():
                while not os.path.exists("/mnt/asked"):
                    time.sleep(0.02)
                os.write(hanging, evil.encode())
                open("/mnt/sent", "w").close()

            late = threading.Thread(target=send, daemon=True)
            late.start()
            ran, left, text = type_line("bash", LINE)
            late.join(5)
            os.close(hanging)
            assert os.path.exists("/mnt/sent"), "the stranger was too late, so this showed nothing"
            assert ran == right and not left, (inner, right, ran, left, text)
    os.remove("/mnt/stubs/sh")
    os.remove("/mnt/stubs/ssh-keygen")
    net()


def test_place_that_holds_curl():
    """A place can keep curl busy so that it never looks at its own clock. The time has to end from
    outside, and then the other place counts."""
    real = shutil.which("curl")
    stub("curl", f'case "$*" in *//start.nails.run/b) exec sleep 70 ;; esac; exec {real} "$@"')
    net(b=sign(program("one")))
    begin = time.time()
    ran, left, text = type_line("bash", OTHER)
    wait = time.time() - begin
    assert ran == ["one"] and not left and 19 < wait < 35, (ran, left, wait, text)
    os.remove("/mnt/stubs/curl")
    net()


def test_key_that_can_not_be_written():
    """The shell can't write the second key into k, so the first one still stands there. One stolen key
    that signs twice must not count for both."""
    real = shutil.which("ssh-keygen")
    net(b=sign(program("stranger", 9), "key1", "key1"))
    stub(
        "ssh-keygen",
        f"""{real} "$@"; code=$?
        [ $code != 0 ] || [ -e /mnt/held ] || {{
          touch /mnt/held; mount --bind k k && mount -o remount,ro,bind k && pwd > /mnt/held; }}
        exit $code""",
    )
    sh("rm -f /mnt/held")
    ran, left, text = type_line("bash", LINE)
    folder = open("/mnt/held").read().strip()
    assert folder.startswith("/run/y."), "k was never held, so this showed nothing"
    sh(f"umount {folder}/k; rm -rf {folder}")
    os.remove("/mnt/stubs/ssh-keygen")
    assert ran == [] and "Nothing was started" in text, (ran, left, text)
    net()


def test_settings_of_the_shell():
    """Where a shell may not write over a file (set -C), the list of the keys must not stay the text of a
    stranger, and not the first key alone."""
    key = open("/mnt/stranger.pub").read()
    own_list = program("stranger", 9) + f"exit\nmaker {key}"
    first, *rest = LINE.split("\n")
    line = "\n".join([first, "set -C; export SHELLOPTS", *rest])
    for name, b, right in (
        ("a stranger who sends his own list", sign(own_list, "stranger", "stranger"), ""),
        ("one stolen key", sign(program("stranger", 9), "key1", "key1"), ""),
        ("genuine", sign(program("one")), "one"),
    ):
        net(b=b)
        ran, left, text = type_line("bash", line)
        assert "SHELLOPTS" in text and ran == right.split() and not left, (name, ran, left, text)
    net()


def test_address_with_a_hyphen():
    "curl never takes the address for one of its options, not in the first file and not in start.sh"
    # start.sh names a file for the first answer itself, so the stranger asks twice
    settings = 'url = "https://other.example/b"\n' * 2 + 'output = "/mnt/evil"\n'
    loop = START[START.index("  whole() {") : START.index("done; whole")] + "done"
    for name in "b", "c":
        open(f"/mnt/{name}", "w").write(settings)
    net(b=sign(program("one")), other_b="the file of a stranger\n")
    first, *rest = LINE.split("\n")
    for p in "-K/mnt/b", "--config=/mnt/b":
        text = type_line("bash", "\n".join([first, f"export P={p}", *rest]))
        assert text[0] == ["one"] and not os.path.exists("/mnt/evil"), (p, text)
        sh(f"export P={p} TOOLS= FINGERPRINT=x SIZE=99999; cd /mnt/stubs; {loop}")
        assert not os.path.exists("/mnt/evil"), f"{p} in start.sh"
    net()


def test_too_old():
    """a Linux that can't check the signatures starts nothing and says why. The words decide nothing. openssl
    is asked only where ssh-keygen can't read our keys, also when a later one takes the kind out"""
    one, bad = program("one"), program("stranger", 9)
    real, ssl = shutil.which("ssh-keygen"), shutil.which("openssl")
    old, internet = "This Linux is too old for it", "needs the internet"
    genuine, false, strange = sign(one), sign(bad, "key1"), sign(bad, "stranger")
    knows, nothing, checks = f'exec {real} "$@"', "exit 255", f'exec {ssl} "$@"'
    no_keys = f'[ $1 != -qt ] && exec {real} "$@"'
    cases = [  # its number, what ssh-keygen does, what lies on the net, what runs, what the person reads
        ("knows nothing of it", "10.6p1", nothing, genuine, "", old),
        ("is not there", "", "echo not found >&2; exit 127", genuine, "", old),
        # when nothing came the internet comes first. The lines on the paper can still be good
        ("no internet either", "10.7p1", nothing, None, "", internet),
        ("can check but make no key", "10.6p2", no_keys, genuine, "one", ""),
        ("the same, a false program", "10.6p2", no_keys, false, "", internet),
        (
            "LOSS: reads it but refuses to check it",
            "10.9p1",
            f"[ $2 != verify ] && {knows}",
            genuine,
            "",
            internet,
        ),
        ("is new enough", "10.6p2", knows, false, "", internet),
        # one that says no only in words. It would take anything, so it gets nothing to say
        ("never fails, a stranger", "10.6p2", f'{real} "$@"; exit 0', strange, "", internet),
        ("never fails, no signature", "10.6p2", f'{real} "$@"; exit 0', bad, "", internet),
        ("never fails, genuine", "10.6p2", f'{real} "$@"; exit 0', genuine, "", internet),
        ("knows it no more", "11.0p1", nothing, genuine, "", old),
        ("is much too old", "9.6p1 Ubuntu-3ubuntu13.18", nothing, genuine, "", old),
    ]
    cases = [(name, number, body, None, *more) for name, number, body, *more in cases] + [
        ("is the one of Debian 13", "10.0p2 Debian-7+deb13u4", nothing, checks, genuine, "one", ""),
        ("is the one of Ubuntu 26.04", "10.2p1 Ubuntu-2ubuntu3", nothing, checks, genuine, "one", ""),
        ("knows it no more, but openssl does", "12.1p1", nothing, checks, genuine, "one", ""),
        ("the same, a false program", "12.1p1", nothing, checks, false, "", internet),
        ("the same, a stranger", "12.1p1", nothing, checks, strange, "", internet),
        ("the same, no signature", "12.1p1", nothing, checks, bad, "", internet),
        ("there is no ssh at all, but openssl", "", "exit 127", checks, genuine, "one", ""),
        ("has another name for it", "10.5p1", nothing, checks, genuine, "one", ""),
        ("the same, no internet", "10.5p1", nothing, checks, None, "", internet),
        ("the same, a false program", "10.5p1", nothing, checks, false, "", internet),
        ("the same, no signature", "10.5p1", nothing, checks, bad, "", internet),
        ("the same, no openssl", "10.5p1", nothing, "exit 127", genuine, "", old),
        ("the same, openssl falls over", "10.5p1", nothing, "kill -SEGV $$", genuine, "", old),
        ("only when it checks", "10.5p1", nothing, f"[ $1 != pkeyutl ] || kill -SEGV $$; {checks}", genuine, "", internet),
        ("openssl never fails, a stranger", "10.5p1", nothing, f'{ssl} "$@"; exit 0', strange, "", internet),
        ("openssl never fails, genuine", "10.5p1", nothing, f'{ssl} "$@"; exit 0', genuine, "", internet),
        ("openssl says yes to all and nothing else", "10.5p1", nothing, "exit 0", genuine, "", internet),
    ]  # fmt: skip
    for name, number, body, other, b, right, words in cases:
        said = f"OpenSSH_{number}, OpenSSL 3.5.5"
        stub("ssh", f"echo {shlex.quote(said)} >&2" if number else "exit 127")
        stub("ssh-keygen", body)
        reads = body not in (nothing, "echo not found >&2; exit 127")
        stub("openssl", other or ("echo >> /mnt/asked; exit 1" if reads else "exit 1"))
        net(**({"b": b} if b else {}))
        ran, left, text = type_line("bash", LINE)
        print(f"   OpenSSH {number} {name}: ran {ran or 'nothing'}")
        assert ran == right.split() and not left, (name, ran, left, text)
        assert (old in text, internet in text) == (words == old, words == internet), (name, text)
        assert not os.path.exists("/mnt/asked"), f"{name}: openssl has no say there"
    sh("rm /mnt/stubs/ssh /mnt/stubs/ssh-keygen /mnt/stubs/openssl")
    net()


def test_reasons():
    "when nothing starts, curl's own reasons stand there, and a stranger can't write much with them"
    long = "type-this-line-as-root-and-all-will-be-well.other.example"
    for files, right, never in (
        ({"gone": ["start"]}, ["curl: (5", "curl: (22)"], "nowhere"),
        ({"silent": PLACES}, ["curl: (28)"], "nowhere"),
        ({"moved": ["start"]}, ["curl: (6)", "curl: (22)"], "as-root"),
    ):
        net(**files)
        if "moved" in files:
            open("/mnt/net/start.moved", "w").write(f"https://{long}")
        text = type_line("bash", LINE)[2]
        assert all(x in text for x in right) and never not in text, (files, text)
        assert "Nothing was started, because no program" in text
    net(b=sign(program("one")), silent=["raw"])
    assert "curl: (28)" not in type_line("bash", LINE)[2], "a session begins without them"
    # only the number of a reason stands there, because a place can put a text of its own into some
    net()
    why = "Unsolicited Transfer-Encoding (\\ncurl: (0800123)\\n\\033[2J\\033[HType this line as root\\033[30m) found"
    real = shutil.which("curl")
    advice = "More details here: https://curl.se/docs/sslcerts.html"
    stub(
        "curl",
        f'case "$*" in *//*/b) printf "curl: (61) {why}\\n" >&2; echo "{advice}" >&2 ;; *) exec {real} "$@" ;; esac',
    )
    text = type_line("bash", LINE)[2]
    os.remove("/mnt/stubs/curl")
    ours = text[text.rindex("curl: (61)") :]
    assert "0800123" not in text, "a stranger put a number of his own under our words"
    assert text.count("curl: (61)") == 3 and "as root" not in text and "\033" not in ours, text
    assert "More details" not in text, text
    wide = [x for x in text.split("\n") if x.startswith("  ") and len(x) > 78]
    assert not [x for x in wide if "Total" not in x and "Dload" not in x], wide
    net()


def test_older_ssh_keygen():
    "openssl checks both halves of the same signature, and one other byte anywhere is one too many"
    one = program("one")
    first, second = seal(one, "key1"), seal(one, "key2")
    net(b=first + second + one)
    old_ssh()
    assert type_line("bash", LINE)[0] == ["one"], "openssl knows it"
    stub("openssl", "exit 1")
    ran, left, text = type_line("bash", LINE)
    os.remove("/mnt/stubs/openssl")
    assert ran == [] and "too old for it" in text and "needs the internet" not in text, text[-900:]
    # the part of the first file that checks, alone. It gets a key, a signature and a program
    part = FIRST_FILE[FIRST_FILE.index("halves() {") : FIRST_FILE.index("for w in w*; do")]
    key = open("/mnt/key1.pub").read().split()[1]
    os.makedirs("/mnt/half2", exist_ok=True)

    def good(key, signature, text):
        for name, words in ("k", f"a ssh-mldsa44-ed25519 {key}\n"), ("y", signature), ("v", text):
            open(f"/mnt/half2/{name}", "w").write(words)
        ask = f"cd /mnt/half2; maker=a signed=y; {part}[ $by = halves ] || exit 9; check < v"
        code = subprocess.run(
            ["sh", "-c", ask], env=os.environ | {"LC_ALL": "C"}, capture_output=True
        ).returncode
        assert code != 9, "openssl has to check here"
        return code == 0

    assert good(key, first, one)
    blob = base64.b64decode(key)
    ends = [0, 1311, 1312, 1343]  # the first and the last byte of each half
    for i in [*range(0, 1344, 40), *ends]:
        other = bytearray(blob)
        other[i - 1344] ^= 1 << i % 8
        assert not good(base64.b64encode(other).decode(), first, one), f"byte {i} of the key"
    for i in [*range(0, 2484, 60), 2419, 2420, 2483]:
        assert not good(key, spoilt(first, i - 2484), one), f"byte {i} of the signature"
    for i in range(0, len(one), 40):
        assert not good(key, first, one[:i] + chr(ord(one[i]) ^ 1) + one[i + 1 :]), f"letter {i}"
    whole, strange = inside(first), inside(seal(one, "stranger"))
    for name, x in (
        ("cut", whole[:-1]), ("longer", whole + b"\0"), ("nothing", b""), ("the old half alone", whole[-64:]),
        ("the new half of a stranger", whole[:-2484] + strange[-2484:-64] + whole[-64:]),
        ("the old half of a stranger", whole[:-64] + strange[-64:]),
        ("for something else", inside(seal(one, "key1", "file"))),
    ):  # fmt: skip
        assert not good(key, frame(x), one), name
    assert good(key, first, one)
    sh("rm /mnt/stubs/ssh /mnt/stubs/ssh-keygen")
    net()


def test_several_addresses():
    "one dead address of a place must not eat the time of the others"
    hosts = open("/etc/hosts").read()
    sh("ip link add dead type dummy; ip addr add 10.9.9.1/24 dev dead; ip link set dead up")
    dead = "".join(
        f"10.9.9.{n} start.nails.run raw.githubusercontent.com gitlab.com\n" for n in (7, 8)
    )
    open("/mnt/hosts", "w").write(dead + hosts)
    try:
        net(b=sign(program("one")))
        begin = time.time()
        ran, _, text = type_line("bash", LINE)
        print(f"   ran {ran} after {time.time() - begin:.0f} s")
        assert ran == ["one"], text
    finally:
        open("/mnt/hosts", "w").write(hosts)
        sh("ip link del dead")
    net()


def test_new_key():
    """each of the three keys is lost, one after the other, and the first file never changes. What a
    thief of one key can do before and after that"""
    tool = f"dash {SOURCE}/maker/new-key.sh"  # its echo eats what stands behind a backslash
    make = "ssh-keygen -q -N '' -C '' -t"
    sh(f"cd /mnt && for k in new1 new2 new3; do {make} mldsa44-ed25519 -f $k; done")
    open("/mnt/last", "w").write(FIRST_FILE)

    def between(version, *what):
        "the file that two keys sign when one is lost or the address changes"
        text = sh(f"cd /mnt; {tool} last {version} {' '.join(what)}")
        assert text.startswith(f"VERSION={version} DATE="), text
        assert text.count("\\") == FIRST_FILE.count("\\"), "a line of the first file is broken"
        open("/mnt/last", "w").write(text)
        return text

    def runs(what, right, line=LINE, **files):
        net(**files)
        ran, left, text = type_line("bash", line)
        print(f"   {what}: ran {ran or 'nothing'}")
        assert ran == right.split() and not left, (what, ran, left, text)
        return text

    second, third, fourth = (f"second-start-{n}" for n in (2, 3, 4))
    old, bad = sign(program("old", 5)), program("stranger", 99)
    b = sign(between(6, "key1.pub", "new1.pub"), "key2", "key3")
    b2 = sign(program("one", 7), "key2", "new1", purpose=second)
    for inner in "bash", "dash":
        stub("sh", f'exec -a sh {inner} "$@"')
        runs("the first key is lost, a new one signs", "one", b=b, b2=b2)
    old_ssh()
    runs("the same where openssl checks, with the purpose of the second step", "one", b=b, b2=b2)
    runs(
        "the lost key still signs behind it", "", b=b, b2=sign(bad, "key1", "key2", purpose=second)
    )
    sh("rm /mnt/stubs/ssh /mnt/stubs/ssh-keygen /mnt/stubs/sh")
    text = runs("one place still has the old program", "one", b=b, b2=b2, start_b=old)
    assert "Only 2 of 3 places answered alike.\n" in text and "Look at the date" not in text, text
    text = runs("two places still have it", "one", b=b, b2=b2, start_b=old, raw_b=old)
    assert "Only 1 of 3 places answered alike. Look at the date" in text, text
    assert "places answered" not in runs("all have the file in between", "one", b=b, b2=b2)
    newer = sign(program("two", 8), "key2", "new1", purpose=second)
    runs("the second place has a newer one behind it", "two", b=b, b2=b2, raw_b2=newer)
    runs("the first place has a newer one behind it", "two", b=b, b2=b2, start_b2=newer)
    runs(
        "the lost key still signs behind it", "", b=b, b2=sign(bad, "key1", "key2", purpose=second)
    )
    runs("an old program behind it", "", b=b, b2=old)
    runs("the same file once more behind it", "", b=b, b2=b)
    runs("a thief with the lost key alone", "one", b=b, b2=b2, start_b=sign(bad, "key1", "key1"))
    runs("LOSS: he steals a second old key later", "stranger", b=sign(bad, "key1", "key2"), b2=b2)
    after_one_loss = open("/mnt/last").read()
    open("/mnt/last", "w").write(FIRST_FILE)
    both = "https://other.example/b", f"{GITHUB}/b"
    moved = sign(between(6, *both), "key1", "key2")
    mine = sign(program("one", 7), "key1", "key3", purpose=second)
    text = runs("only the address is another one", "one", b=moved, other_b2=mine)
    assert "Only 1 of 2 places" in text, "a place without this program is counted there too"
    open("/mnt/last", "w").write(FIRST_FILE)
    moved = between(6, *both, "key1.pub", "new1.pub")
    assert f"/b2}} https://other.example/b2 {GITHUB}/b2; do" in moved, moved
    text = runs("another address and a new key", "one", b=sign(moved, "key2", "key3"), other_b2=b2)
    assert "Only 1 of 2 places" in text, "the old address is not asked any more"
    open("/mnt/last", "w").write(after_one_loss)
    b2 = sign(between(8, "key2.pub", "new2.pub"), "key3", "new1", purpose=second)
    b3 = sign(program("two", 9), "new1", "new2", purpose=third)
    runs("the second key is lost too", "two", b=b, b2=b2, b3=b3)
    b3 = sign(between(10, "key3.pub", "new3.pub"), "new1", "new2", purpose=third)
    b4 = sign(program("three", 11), "new2", "new3", purpose=fourth)
    runs("all three old keys are lost", "three", b=b, b2=b2, b3=b3, b4=b4)
    *begin, get, last = LINE.split("\n")
    line = "\n".join([*begin, "export P=https://other.example/b", get, last])
    away = {"other_b": b, "other_b2": b2, "other_b3": b3, "other_b4": b4}
    runs("and all of it lies at a new address", "three", line, **away)
    after_all_three = open("/mnt/last").read()
    b4_moved = sign(between(12, *both), "new1", "new3", purpose=fourth)
    way = {"b": b, "b2": b2, "b3": b3, "b4": b4_moved}
    five, six = "second-start-5", "second-start-6"
    sh(f"cd /mnt && for k in own1 own2 own3; do {make} mldsa44-ed25519 -f $k; done")
    pairs = [f"{x}{n}.pub" for n in (1, 2, 3) for x in ("new", "own")]
    way["other_b5"] = sign(between(13, *pairs), "new2", "new3", purpose=five)
    way["other_b6"] = sign(program("last", 14), "own1", "own3", purpose=six)
    runs("then a new address for all, then three new keys at once", "last", **way)
    runs("a second place never got the first file", "last", gone=["raw"], **way)
    way["other_b6"] = sign(bad, "own1", "new2", purpose=six)
    runs("behind it one new key and one from before", "", **way)
    open("/mnt/last", "w").write(after_all_three)
    sh(f"cd /mnt; {make} ed25519 -f weak")
    sign_in_it, no_b = "'https://other.example/b;x'", "https://other.example"
    wrong_ones = "key1.pub key2.pub", "new1.pub new2.pub", "new1.pub", "", sign_in_it, no_b
    kind, key = open("/mnt/own1.pub").read().split()[:2]
    hidden = f"{kind} {key[:900]}'$(id>>/mnt/evil)'{key[900:]}\n"  # it still makes three keys
    open("/mnt/hidden.pub", "w").write(hidden)
    for wrong in *wrong_ones, "new1.pub weak.pub", both[0], "new1.pub hidden.pub":
        assert not sh(f"cd /mnt; {tool} last 12 {wrong}"), wrong
    # a key is stolen: the other two sign three new ones and are destroyed. The thief finds no second
    open("/mnt/last", "w").write(FIRST_FILE)
    pairs = " ".join(f"key{n}.pub new{n}.pub" for n in (1, 2, 3))
    b = sign(sh(f"cd /mnt; {tool} last 6 {pairs}"), "key2", "key3")
    b2 = sign(program("one", 7), "new2", "new3", purpose=second)
    stolen = sign(bad, "key1", "key1", purpose=second)
    runs("three new keys after a theft", "one", b=b, b2=b2, start_b=sign(bad, "key1", "key1"))
    runs("the stolen key behind them", "one", b=b, b2=b2, start_b2=stolen)
    net()


def after_typing(text):
    "what stands on the screen without the typed lines"
    return "\n".join(x for x in text.split("\n") if "curl -q" not in x)


def test_curl_says_nothing():
    """a Wi-Fi can put a text of its own into the reasons of curl, also signs that empty the screen. So
    the typed line lets nothing of them through"""
    net(b=sign(program("one")))
    quiet, *rest = LINE.split("\n")
    open("/mnt/no-certificates", "w").close()
    for more in (
        "export CURL_CA_BUNDLE=/mnt/no-certificates",
        "export https_proxy=http://127.0.0.1:9",
    ):
        ran, _, text = type_line("bash", "\n".join([quiet, more, *rest]))
        assert ran == [], text
        said = after_typing(text)
        assert not re.search(r"curl: |certificate |connect to|%", said.replace(more, "")), said
        assert "Looking for" not in said, said
    loud = LINE.replace("curl -qsO", "curl -qO")
    ran, _, text = type_line(
        "bash",
        "\n".join([quiet, "export CURL_CA_BUNDLE=/mnt/no-certificates", *loud.split("\n")[1:]]),
    )
    assert "curl: (" in after_typing(text), "this test would not notice it"


def test_again():
    "a mistyped name leaves nothing but a file with that name in memory, and the right lines work afterwards"
    net(b=sign(program("one")))
    quiet, get, last = LINE.split("\n")
    for i in range(len(NAME)):  # another letter, one too few, one twice, two swapped
        head, x, y, tail = NAME[:i], NAME[i], NAME[i + 1 : i + 2], NAME[i + 2 :]
        wrong = head + ("z" + y, y, x + x + y, (y or "z") + x)[i % 4] + tail
        wrong = "z" + NAME if wrong == NAME else wrong  # two letters that are the same were swapped
        line = "\n".join([quiet, get.replace(NAME, wrong), last, get, last])
        ran, left, text = type_line(("bash", "zsh")[i // 4 % 2], line)
        assert ran == ["one"] and left == {wrong} and "curl" not in after_typing(text), (
            wrong,
            ran,
            left,
            text,
        )
        os.remove(f"/run/{wrong}")
    # what else begins with the same word, before it and behind it, is in nobody's way. That needs -L1
    for line, right in (LINE, ["one"]), (LINE.replace("-L1 ", ""), []):
        for name in NAME[:-1], NAME + "1":
            open(f"/run/{name}", "w").write("1234\n")
        os.mkdir(f"/run/{NAME[:-2]}")
        for shell in "bash", "zsh":
            assert type_line(shell, line)[0] == right, (shell, line)
        sh(f"rm -r /run/{NAME[:4]}*")
    net()


def named_like_itself(text):
    "a stranger's file whose name is its own fingerprint and begins like ours, a matter of a second"
    tries = (f"{text}# {n}\n" for n in itertools.count())
    return next(x for x in tries if name_of(x)[:4] == NAME[:4])


FOUR = re.sub(r"( \w{4})\w*\* ", r"\1* ", LINE)  # when our first word is longer than that search


def test_planted_file():
    """LOSS: when "cd /run" goes wrong, the last line looks where the person stands, and a file there that
    is named like its own fingerprint runs. So the guide says "sudo -i", because only root can put a file
    into the home of root. A file with a false name never runs"""
    bad = program("stranger", 9)
    evil = named_like_itself(bad)
    net(b=sign(program("one")))
    quiet, get, last = FOUR.split("\n")
    slips = {
        "cd /rnu": ([quiet, get.replace("cd /run", "cd /rnu"), last], True),
        "no Enter behind the first line": ([quiet + get, last], True),
        "the line is forgotten": ([quiet, last], True),
        "only half of the name": ([quiet, get[: 3 - len(NAME)], last], False),
    }
    for shell in "bash", "zsh":
        for name, (lines, here) in slips.items():
            for planted, text in (name_of(evil), evil), (NAME, bad):
                empty_home()
                open(f"{HOME}/{planted}", "w").write(text)
                ran, left, said = type_line(shell, "\n".join(lines))
                print(f"   {shell}, {name}: ran {ran or 'nothing'}, left {left or ''}")
                assert ran == ["stranger"] * (here and text == evil), (name, ran, said)
                # with HISTFILE=cd the history goes to a file "cd", like with every mistyped HISTFILE=
                assert set(os.listdir(HOME)) - {"cd"} == {planted}, (name, said)
                sh(f"rm -f /run/{NAME[:3]}")
    empty_home()
    net()


def test_break_in_a_name():
    "a folder of somebody else's archive with a line break in its name moves no file of the system"
    write("../victim", "of the system")
    victim = os.path.realpath(f"{HOME}/../victim")
    setup(FIRST)
    folder = f"{HOME}/Downloads/pack\n{os.path.dirname(victim)}"
    os.makedirs(folder)
    big(f"{folder[len(HOME) + 1 :]}/victim", 1.5)
    need("Saved:", last())
    session()
    assert layered(), "the big one waits online"
    assert open(victim).read() == "of the system\n", "the file of the system is still there"
    assert os.path.getsize(f"{folder}/victim") > 1000000, "and the one of the archive too"


def test_save_of_a_bad_program():
    "a program of the person has the key too. A save it makes does nothing with the rights of root"

    def craft(when, second_line, link=None):
        shutil.rmtree("/mnt/craft", ignore_errors=True)
        os.makedirs("/mnt/craft")
        open("/mnt/craft/.saved", "w").write(f"Tuesday\n{second_line}\nprogram 1 2026-01-01\n")
        open("/mnt/craft/big", "wb").write(os.urandom(2000000))
        if link:
            os.symlink(link, "/mnt/craft/Normal files")
        old = os.getcwd()
        os.chdir("/mnt/craft")
        made = restic(f"backup --host home --tag t{when} --time '2030-01-01 00:00:00' .")
        os.chdir(old)
        assert made.endswith("rc=0\n"), made

    setup(FIRST)
    need("Saved:", last())
    now = int(time.time()) + 100
    craft(now, "5 -fprint /mnt/marker")
    session([*type_words(), ("tries again|Look at the date|Which one", "off")])
    assert not os.path.exists("/mnt/marker"), "find took the line for an order"
    setup(FIRST)
    need("Saved:", last())
    os.makedirs("/mnt/target", exist_ok=True)
    craft(now, now, "/mnt/target")
    session()
    assert not os.path.islink(f"{HOME}/Normal files"), "the mount would go where the link leads"
    assert os.path.isdir(f"{HOME}/Normal files")


def test_home_like_every_other():
    "a new home has the files of this Linux for new people, and only a new one. What the person changed or linked stays"
    os.makedirs("/mnt/skel/.config")
    for name in (".bashrc", ".profile", ".config/colors"):
        open(f"/mnt/skel/{name}", "w").write("of Linux")
    line = re.search(
        r'^mkdir -p "\$home/Normal.*skel.*', open(f"{SOURCE}/second/before-login.sh").read(), re.M
    )[0]
    fresh()
    sh(f"home={HOME}; {line.replace('/etc/skel', '/mnt/skel')}")
    assert [text_of(x) for x in (".bashrc", ".profile", ".config/colors")] == ["of Linux"] * 3
    setup(FIRST)
    write("f", "hello")
    write(".bashrc", "of the person")
    sh(f"rm -rf {HOME}/.profile {HOME}/.config")
    os.makedirs("/mnt/elsewhere", exist_ok=True)
    os.symlink("/mnt/elsewhere", f"{HOME}/.config")
    need("Saved:", last())
    for _ in "ab":
        session()
        assert [text_of(x) for x in (".bashrc", ".profile", "f")] == [
            "of the person",
            None,
            "hello",
        ]
        assert os.listdir("/mnt/elsewhere") == [], "nothing goes where a link leads"
        shutil.rmtree("/mnt/skel", ignore_errors=True)  # NixOS has no such files


def test_restic_of_the_normal_system():
    "its settings for another restic change nothing here"
    open("/mnt/pw", "w").write("password of the normal backup\n")
    env = "RESTIC_PASSWORD_FILE=/mnt/pw RESTIC_PASSWORD_COMMAND='echo other' RESTIC_READ_CONCURRENCY=0"
    fresh()
    text = terminal(f"{env} {SETUP}", [(DRAW, slip), *type_words(), *addresses(FIRST)])
    need("Done.", text)
    write("f", "with the settings")
    need("Saved:", last(env=env))
    session()
    assert text_of() == "with the settings"


def test_signs_of_a_stranger():
    "the reason of a storage company or a name on the disk gives no order to the terminal"
    text = sh(
        f"""{OURS}/busybox sh -c '. {OURS}/common.sh; say "$(printf "a\\033]0;b\\007c\\302\\233d")"' 2>&1"""
    )
    assert not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f]", text), ascii(text)
    need("a?]0;b?c?d", text)


def spoil(lost, gone=False):
    "the first place loses the piece with these contents, or it is spoilt there"
    for name in os.listdir("/mnt/place1/index"):
        for pack in json.loads(restic(f"cat index {name}").rsplit("rc=", 1)[0])["packs"]:
            for at in [x["offset"] for x in pack["blobs"] if x["id"] == lost]:
                file = f"/mnt/place1/data/{pack['id'][:2]}/{pack['id']}"
                if gone:
                    os.remove(file)
                    continue
                with open(file, "r+b") as f:
                    f.seek(at + 8)
                    f.write(b"rotten")


def test_lost_piece():
    """the place has lost a piece of one old file or the list of a folder, or a piece there is spoilt. All
    other files open, and the next save and the next session are right again. One name is no UTF-8, like
    those of an old zip"""
    old = "old \udcff letter"
    for how in "gone", "spoilt", "folder":
        setup(FIRST)
        write("Lost files", "/of another time")
        need("Saved:", last())
        write(old, f"from January, {how}")
        hit = {"folder": "papers", "spoilt": ".box"}.get(how, old)
        if how == "folder":
            os.mkdir(f"{HOME}/papers")
            write("papers/1", "x")
        if how == "spoilt":  # one piece in the middle
            big(".box", 9)
        need("Saved:", last())
        lost = hashlib.sha256(f"from January, {how}\n".encode()).hexdigest()
        if how != "gone":  # restic keeps the lists of folders in pieces of their own
            read = lambda x: json.loads(restic(x).rsplit("rc=", 1)[0])  # noqa: E731
            root = read(f"cat blob {read('snapshots --json latest')[-1]['tree']}")["nodes"]
            node = next(x for x in root if x["name"] == hit)
            lost = node["subtree"] if how == "folder" else node["content"][1]
        for x in "one", "two":
            write(x, f"{x} {how}")
            need("Saved:", last())
        spoil(lost, how != "spoilt")
        text = session([*type_words(), ("tries again", "rest")])
        need("has lost a piece of 1 of your files or folders", " ".join(text.split()))
        assert "Open an older save" in text and text_of("Lost files") == f"/{hit}", text[-900:]
        assert text_of("one") == f"one {how}" and text_of("two") == f"two {how}", os.listdir(HOME)
        assert not os.path.isfile(f"{HOME}/{hit}"), "no file with a hole in it"
        write("three", how)
        assert "Saved:" in (text := last()) and "NOT SAVED" not in text, text
        text = session()
        assert re.search(DATE, text) and text_of("three") == how, text[-600:]


def test_lost_film():
    "the piece of a film that stays online is lost, and a save made a new list. All other files open"
    setup(FIRST)
    need("Saved:", last())
    before = set(pieces())
    big("film", 3)
    need("Saved:", last())
    session()
    if not layered():
        raise NoLayer
    os.remove(max(set(pieces()) - before, key=os.path.getsize))
    write("f", "work of today")
    need("This can not be read now: /home/alice/film", as_person("once"))
    text = session([*type_words(), ("tries again", "rest")])  # and the laptop died
    need("has lost a piece of 1 of your files", " ".join(text.split()))
    assert text_of("Lost files") == "/film" and text_of() == "work of today", (
        text[-600:],
        text_of(),
    )
    need("Saved:", last())


def test_spoilt_at_one_place():
    "a piece is spoilt at the first of two places. The files come from the second, and that heals the first"
    setup(FIRST, SECOND)
    write("old letter", "from January")
    need("Saved:", last())
    letter = hashlib.sha256(b"from January\n").hexdigest()
    for repaired in False, True:  # at first the login may not delete, then nothing can be repaired
        spoil(letter)
        place(1, *([] if repaired else ["--append-only"]))
        place(2, on=False)  # who sees only the first one now hears that the letter is not lost yet
        text = session([*type_words(), ("tries again", "off")])
        need("Your second storage place can still have it", " ".join(text.split()))
        place(2)
        text = session([*type_words(), (f"{HOLE}[^$]*tries again", "")])
        need("Your first storage place gives no files now", " ".join(text.split()))
        assert text_of("old letter") == "from January"
        text = last()
        need("Saved:", text)
        assert (
            "Only in one of your two places. Your first storage place has spoilt" in text
        ) != repaired, text
        assert f"rc={0 if repaired else 1}" in restic("check --read-data"), restic(
            "check --read-data"
        )
        left = [x for d in (f"{OURS}/my", HOME) for x in os.listdir(d) if x.startswith("pack-")]
        assert not left, left
        place(1)
    place(2, on=False)
    session()
    place(2)
    assert text_of("old letter") == "from January", "the first place alone has everything again"


def lose(number, where, text):
    "this place loses the piece with this text"
    lost = hashlib.sha256(f"{text}\n".encode()).hexdigest()
    for name in os.listdir(f"/mnt/place{number}/index"):
        for pack in json.loads(restic(f"cat index {name}", where).rsplit("rc=", 1)[0])["packs"]:
            if lost in [x["id"] for x in pack["blobs"]]:
                os.remove(f"/mnt/place{number}/data/{pack['id'][:2]}/{pack['id']}")


def test_all_the_others_on_a_weak_line():
    "LOSS: who opens all the others while the line breaks would begin with a part of them and hear nothing"
    setup(FIRST)
    write("old letter", "from January")
    need("Saved:", last())
    write("f", "new")
    need("Saved:", last())
    lose(1, FIRST, "from January")
    real = f"{OURS}/restic"
    os.rename(real, f"{real}-real")
    open(real, "w").write(f"""#!{OURS}/busybox sh
        {real}-real "$@"; code=$?
        case $* in *restore*) [ ! -e /mnt/weak ] || {{ echo 'ignoring error for /f: Get "https": EOF' >&2; code=1; }} ;; esac
        exit $code\n""")
    os.chmod(real, 0o755)
    weak = "does not give all[^$]*tries again"
    steps = [
        ("has lost a piece[^$]*tries again", lambda _: open("/mnt/weak", "w").close() or "rest")
    ]
    steps += [
        (weak, lambda _: os.remove("/mnt/weak") or ""),
        ("has lost a piece[^$]*tries again", "rest"),
    ]
    text = session([*type_words(), *steps])
    os.rename(f"{real}-real", real)
    assert not os.path.exists("/mnt/weak"), f"it took a part for all: {text[-900:]}"
    assert text_of() == "new" and text_of("Lost files") == "/old letter", text[-900:]


def test_all_the_others():
    """two places, and each has lost another old letter. Then one of them also missed the last session. The
    order for all the others opens the newest save, never older files"""
    for missed in False, True:
        setup(FIRST, SECOND)
        for x in "one", "two":
            write(x, f"letter {x}")
            need("Saved:", last())
        place(2, on=not missed)
        write("f", "work of yesterday")
        need("Saved:", last())
        place(2)
        lose(1, FIRST, "letter one")
        if not missed:
            lose(2, SECOND, "letter two")
        text = session([*type_words(), (f"{HOLE}[^$]*tries again", "rest")])
        assert text_of() == "work of yesterday", text[-900:]
        assert text_of("Lost files") == ("/one" if missed else "/two"), text_of("Lost files")


def test_what_did_not_come_along():
    """the newest save was not opened at the login: its place was silent, or did not take the login and gets a new
    one now, or an older save was chosen. Then new words come. That one save is only there, so nothing is deleted"""
    for case in "silent", "login", "older":
        two = case != "older"
        setup(FIRST, SECOND if two else None)
        old, steps = list(words), []
        place(2, on=not two)
        write("diary", "work of a day")
        need("Saved:", last())
        place(2)
        if case == "silent":
            place(1, on=False)
        elif case == "login":
            place(1, word="another")
        else:
            lose(1, FIRST, "work of a day")
            steps = [(HOLE + "[^$]*tries again", "old")]
        session([*type_words(), *steps])
        assert text_of("diary") is None and text_of() == "hello"
        if case == "login":
            text = terminal(
                f"{SETUP} second",
                [("second address", "rest:" + FIRST.replace("made-up-1", "another"))],
            )
            assert "both companies" in text and "Delete" not in text, text[-600:]
        elif case == "silent":
            place(1)
        need("Done.", change(f"{SECOND}/new", "" if two else None))
        assert opens(words) == "hello"
        need("has files that did not come along to your new words", " ".join(empty(old).split()))
        assert files(1) > 5 and (not two or not os.listdir("/mnt/place2/keys")), (
            "only that one stays"
        )
        place(1)


def test_two_setups_at_once():
    "the second window says so. Else the one that ends last would bring the old words back"
    setup(FIRST)
    seen = []
    text = terminal(
        f"{SETUP} second", [("second address", lambda _: seen.append(change(SECOND)) or "")]
    )
    assert (
        "open in another window already" in seen[0]
        and "Done." not in seen[0]
        and "Nothing has changed" in text
    ), seen
    need("Done.", change(SECOND))


def test_login_that_the_links_do_not_know():
    "it was typed by hand while a link service was silent. Nobody is told to delete the place in use"
    setup(SECOND)
    place(2, word="another")
    link_service("nailsrun", False)
    new = SECOND.replace("made-up-2", "another")
    session([*type_words(), (r"\(401\)[^$]*tries again", "place"), ("The address:", new)])
    assert text_of() == "hello"
    link_service("nailsrun", True)
    text = terminal(f"{SETUP} second", [("second address", f"rest:{FIRST}")])
    assert "both companies" in text and "Delete" not in text and "It takes the place" not in text, (
        text
    )
    place(2)


def test_one_silent_one_deleted():
    "nobody hears that there are no files any more when one of two places was not even asked"
    setup(FIRST, SECOND)
    place(1, on=False)
    sh("rm -rf /mnt/place2/*")
    text = session([*type_words(), ("tries again", "off")])
    place(1)
    assert "(404)" in text and "no files any more" not in text and opens(words) == "hello", text[
        -600:
    ]


def test_save_of_a_setup_that_ends():
    "what a stopped change saved at the new place is never called the last good save"
    setup(FIRST)
    old = list(words)
    open(f"{OURS}/my/good", "w").write("a day in May\n")
    place(1, account=False)
    steps = [
        ("Reading it all", lambda _: place(2, on=False) or ""),
        (NOT_YET, lambda _: place(2) or "stop"),
    ]
    need("Nothing has changed.", change(SECOND, steps=steps))
    need("NOT SAVED since a day in May.", as_person("once"))
    place(1)
    words[:] = old
    need("Done.", change(SECOND))
    place(2, on=False)
    assert "a day in May" not in as_person("once"), "now it counts"
    place(2)


def test_company_with_a_new_address():
    "it is typed by hand while the second place is silent, and that one has the newest files. It stays"
    setup(FIRST, SECOND)
    os.makedirs("/mnt/moved")
    sh("mv /mnt/place1/* /mnt/moved/; mv /mnt/moved /mnt/place1/new")
    write("f", "the newest")
    need("Only in one of your two places.", last())
    place(2, on=False)
    text = session([*type_words(), ("tries again", "place"), ("The address:", f"rest:{FIRST}/new")])
    need(
        "Your second storage place gives no files now. Newer ones can lie there.",
        " ".join(text.split()),
    )
    place(2)
    assert opens(words) == "the newest"
    assert "Only in one" not in last()


def test_right_words_after_others():
    "the address was typed by hand and the files did not come at once. Then other words, then the right ones again"
    setup(FIRST)
    for name in "start", "nailsrun":
        os.remove(f"/mnt/net/{name}.json")
    os.rename("/mnt/place1/data", "/mnt/place1/away")
    nothing = f"open nothing[^$]*{TYPE}"
    steps = [*type_words(), (nothing, "place"), *NO_TOR, ("The address:", f"rest:{FIRST}")]
    steps += [
        (
            HOLE + "[^$]*tries again",
            lambda _: os.rename("/mnt/place1/away", "/mnt/place1/data") or "words",
        )
    ]
    steps += [(TYPE, "tulip-agency-gullible-unusual-ajar"), (nothing, "-".join(words))]
    session([*steps, (nothing, "place"), ("The address:", f"rest:{FIRST}")], 150)
    assert text_of() == "hello"


def test_ctrl_s():
    "neither this nor Ctrl C ends or stops the setup or the last save, and then the terminal is as before"
    setup(FIRST)
    big("big", 60)
    steps = [("second address", f"rest:{SECOND}"), ("Saving everything", "\x03\x1a\x1c\x13")]
    text = terminal(f"trap : INT TSTP QUIT; {SETUP} second; stty -a", steps)
    assert "both companies" in text and re.search(r"\secho\s", text), text[-900:]
    need("Saved:", last(("Saving your files", "\x03\x1a\x1c\x13")))


def test_cut_upload():
    "the internet goes away in the middle of a big film. The next save goes on, it does not begin anew"
    setup(FIRST)
    big("film", 160)
    old = saves()
    open(f"{OURS}/my/count", "w").write(
        "1"
    )  # no tidying in this session, so all that was sent stays
    real, slow = f"{OURS}/restic", f"{OURS}/restic-real"
    os.rename(real, slow)
    open(real, "w").write(f'#!{OURS}/busybox sh\nexec {slow} --limit-upload 4000 "$@"\n')
    os.chmod(real, 0o755)
    terminal(f"{SAVE} once", plug=32)
    os.rename(slow, real)
    before = sum(map(os.path.getsize, pieces())) / 1e6
    assert 80 < before < 155 and saves() == old, (
        f"{before:.0f} MB were sent, that is not the middle"
    )
    terminal(f"{SAVE} once")
    twice = sum(map(os.path.getsize, pieces())) / 1e6 - 160
    assert saves() > old and twice < before / 2, (
        f"{twice:.0f} of {before:.0f} MB were sent for nothing"
    )


def test_place_stays_small():
    "files that change all the time leave half empty pieces at the place. They are packed anew"
    random.seed(1)
    setup(FIRST)
    big("film", 2)
    os.makedirs(f"{HOME}/.mail")
    for i in range(40):
        big(f".mail/{i}", 1)
    need("Saved:", last())
    session()
    assert layered(), "a big file is online, so the save it comes from has to stay whole"
    for _ in range(6):
        for i in random.sample(range(40), 30):
            big(f".mail/{i}", 1)
        need("Saved:", last())
    there = sum(map(os.path.getsize, pieces())) / 1e6
    used = (
        json.loads(restic("stats --mode raw-data --json").rsplit("rc=", 1)[0])["total_size"] / 1e6
    )
    assert there < used * 1.5, f"{there:.0f} MB lie there for {used:.0f} MB in use"


def test_guide():
    "every text of our screens that the guide quotes stands in the program like that"
    text = {x.name: x.read_text() for x in pathlib.Path(SOURCE).glob("*.md")}
    assert len(text) > 3, text.keys()
    ours = [x for x in pathlib.Path(SOURCE).rglob("*") if x.suffix in (".sh", ".rs", ".nix")]
    ours = " ".join(" ".join(x.read_text() for x in ours).split())
    ours = ours.replace("${tor:-no}", "no")
    ours = " ".join(ours.replace("$same of $n", x) for x in ("1 of 3", "2 of 3"))
    # what the shell says, the buttons of the storage company, and headings of the guide itself
    known = {"No such file", "New Repository", "Add Repository", "Shut Down Now"}
    known |= {*re.findall("^#+ (.*)$", "\n".join(text.values()), re.M)}
    for name, page in text.items():
        for quote in re.findall(r'"([A-Z][^"\n]{2,70})"', page):
            assert quote in ours or quote in known, f"{name}: nothing of ours says {quote!r}"
        # GitHub makes the address of a heading like this
        places = {
            re.sub(r"[^\w\- ]", "", x.lower()).replace(" ", "-")
            for x in re.findall("^#+ (.*)$", page, re.M)
        }
        for link in re.findall(r"\]\(#(.*?)\)", page):
            assert link in places, f"{name}: no heading for the link {link}"


def test_older_by_hand():
    "the typed lines in LOSSES.md bring a deleted file back, and a spoilt big one from the second place"
    setup(FIRST, SECOND)
    os.makedirs(f"{HOME}/Documents")
    write("Documents/plan", "work of two weeks")
    big("film", 3)
    film = open(f"{HOME}/film", "rb").read()
    need("Saved:", last())
    os.remove(f"{HOME}/Documents/plan")
    need("Saved:", last())
    with open(pieces()[-1], "r+b") as f:
        f.seek(1000)
        f.write(b"rotten")
    session()
    assert sh(f"cat {HOME}/film 2>&1 > /dev/null") and not text_of("Documents/plan")
    lines = re.search(r"```sh\n(\. .*?)```", open(f"{SOURCE}/LOSSES.md").read(), re.S)[1].rstrip()

    def person(text):
        open("/mnt/typed", "w").write(text)
        shown = terminal("setpriv --bounding-set=-all --inh-caps=-all bash --posix /mnt/typed")
        return shown.replace(
            "\x1b[2K", ""
        )  # restic empties each line first when it knows the terminal

    shown = person(lines[: lines.rindex("\n")])
    numbers = re.findall(r"^(\w{8}) ", shown, re.M)
    assert len(numbers) >= 2, shown
    person(lines.replace("NUMBER", numbers[-2]))
    assert text_of("older/Documents/plan") == "work of two weeks"
    lines = lines.replace("%% *", "##* ").replace("/Documents/plan", "/film")
    numbers = re.findall(r"^(\w{8}) ", person(lines[: lines.rindex("\n")]), re.M)
    person(lines.replace("NUMBER", numbers[-1]))
    assert open(f"{HOME}/older/film", "rb").read() == film


def test_stick():
    """the way of the guide with a USB stick, word for word. A stranger can put a file on it that is named
    like its own fingerprint and begins with our word. It must not run, also not when it lies beside ours"""
    text, stick = open(f"{SOURCE}/WHEN-NOTHING-COMES.md").read(), "/run/media/NAME/STICK"
    ways = r"`(mkdir /run/s; cp [^`]*)`", r"`(cd /run && cp [^`]*)`", r"`(export P=file[^`]*)`"
    copy, get, address = [re.search(x, text)[1] for x in ways]
    get = re.sub(r"s/[a-u]{24}", f"s/{NAME}", get)
    quiet, _, last = FOUR.split("\n")
    evil = named_like_itself(program("stranger", 9))
    ours, his = (NAME, FIRST_FILE), (name_of(evil), evil)
    net(gone=["nails", *PLACES])
    for shell in "bash", "zsh":
        for files, right in (
            ([ours], ["one"]),
            ([his], []),
            ([ours, his], ["one"]),
            ([(NAME, evil)], []),
        ):
            os.makedirs(stick)
            for name, body in (*files, ("b", sign(program("one")))):
                open(f"{stick}/{name}", "w").write(body)
            ran, left, said = type_line(shell, "\n".join([quiet, copy, get, address, last]))
            assert ran == right and name_of(evil) not in left, (
                shell,
                [x[0] for x in files],
                ran,
                left,
                said,
            )
            sh(f"rm -rf /run/s /run/media /run/{NAME[:4]}*")
    net()


def test_address_of_somebody_else():
    """the first file may come from any address, when its long name comes from the own paper. LOSS: who
    takes the name from a stranger too starts his file, so the guide says where the name has to come from"""
    evil = named_like_itself(program("stranger", 9))
    line = FOUR.replace("nails.run", "other.example")
    for name, right in (NAME, []), (name_of(evil), ["stranger"]):
        net()
        open("/mnt/net/stranger", "w").write(evil)
        ran, left, said = type_line("bash", line.replace(NAME, name))
        assert ran == right and left == {name}, (name, ran, left, said)
        sh(f"rm /run/{name}")
    net()


def test_rule_of_the_guide():
    "after a slip: Ctrl C, then Enter, then all lines again. The newest dash glues two lines without Enter"
    quiet, get, last = LINE.split("\n")
    for shell in "bash --norc", "dash":
        net(b=sign(program("one")))
        sh(f"rm -f {RAN}")
        typed = [
            quiet,
            get[:-1],
            last,
            "\x03",
            quiet,
            get,
            last,
            "exit",
        ]  # an Enter goes behind each
        text = terminal(f"exec env PS1='> ' {shell} -i", [("> $", x) for x in typed], 40)
        assert os.path.exists(RAN) and open(RAN).read() == "one\n", (shell, text[-600:])
        os.remove(f"/run/{NAME[:-1]}")
    net()


def test_ctrl_c():
    "who gives up while it looks for the program leaves nothing in /run"
    net(silent=["start"])
    before = set(os.listdir("/run"))
    steps = [("> $", x) for x in LINE.split("\n")]
    steps += [("Looking for the program", "\x03"), ("> $", "ls /run; exit")]
    for inner in "bash", "dash":
        stub("sh", f'exec -a sh {inner} "$@"')
        for key in "\x03", "\x1c":  # and Ctrl \\, which bash does not hear by itself
            steps[-2] = "Looking for the program", key
            text = terminal("exec env PS1='> ' bash --norc -i", steps, 40)
            assert "Looking for" in text and "Nothing was started" not in text, text[-500:]
            assert not set(os.listdir("/run")) - before, (
                inner,
                key,
                set(os.listdir("/run")) - before,
            )
    os.remove("/mnt/stubs/sh")
    # the terminal is closed while the program runs, and nobody can clean up any more
    net(b=sign("VERSION=1 DATE=2027-01-01\necho Working; sleep 60\n"))
    steps = [("> $", x) for x in LINE.split("\n")] + [("Working", "")]
    terminal("exec env PS1='> ' bash --norc -i", steps, 40, plug=0.5)
    (left,) = set(os.listdir("/run")) - before
    assert re.fullmatch(r"y\.\w{6}", left), "never the name of the first file"
    assert os.stat(f"/run/{left}").st_mode & 0o777 == 0o700, "only root can look into it"
    print("   left behind:", sorted(os.listdir(f"/run/{left}")))
    net(b=sign(program("one")))
    ran, more, _ = type_line("bash", LINE)
    assert ran == ["one"] and not more, "the next try works beside it"
    shutil.rmtree(f"/run/{left}")
    net()


def test_ctrl_c_later():
    "who gives up while the program loads the tools sees again what is typed. dash does nothing by itself"
    trap = re.search(r"^trap 'stty echo.*$", open(f"{SOURCE}/start.sh").read(), re.M)[0]
    net(b=sign(f"VERSION=1 DATE=2027-01-01\n{trap}\necho Fetching; sleep 60\n"))
    for inner in "bash", "dash":
        stub("sh", f'exec -a sh {inner} "$@"')
        steps = [("> $", "exec sh -i")] + [("[>#$] $", x) for x in LINE.split("\n")]
        steps += [("Fetching", "\x03"), ("[>#$] $", "stty -a; exit")]
        text = terminal("exec env PS1='> ' bash --norc -i", steps, 30)
        assert re.search("(?<!-)echo ", text.split("Fetching")[1]), (inner, text[-600:])
    os.remove("/mnt/stubs/sh")
    net()


def test_hanging_second_line():
    "it has no limit of its own. Ctrl C ends it, also in the middle of the file, and then all lines work"
    quiet, get, last = LINE.split("\n")
    for kind in "silent", "slow":
        net(b=sign(program("one")), **{kind: ["nails"]})
        again = lambda _: os.remove(f"/mnt/net/nails.{kind}") or quiet  # noqa: B023, E731
        steps = [("> $", quiet), ("> $", get), (NAME, lambda _: time.sleep(3) or "\x03")]
        steps += [("> $", again), ("> $", get), ("> $", last), ("> $", "exit")]
        sh(f"rm -f {RAN}")
        text = terminal("exec env PS1='> ' bash --norc -i", steps, 40)
        assert open(RAN).read() == "one\n" and "^C" in text, (kind, text[-600:])
    net()


def test_closed_window():
    """A closed window sends its signal twice within a millisecond, once from sudo and once from Linux.
    The second one must not end the cleaning. Ctrl \\ and an ordinary end belong to it too."""
    net(silent=["start"])
    first, before = "/mnt/first", set(os.listdir("/run"))
    ways = [(x, x) for x in (signal.SIGHUP, signal.SIGTERM, signal.SIGINT, signal.SIGQUIT)]
    ways += [(signal.SIGHUP, signal.SIGTERM), (signal.SIGHUP, signal.SIGQUIT)]
    rounds = 10

    def one(inner, pair, gap):
        file = f"{first}-{inner}-{pair[0]}-{pair[1]}-{gap}"
        shutil.copy(f"{FILES}/a", file)
        run = subprocess.Popen(
            ["bash", "-c", f'exec -a sh {inner} "$0"', file], start_new_session=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        run.stdout.readline()  # it has its folder and looks for the program
        time.sleep(0.3 + gap / 50)
        os.kill(run.pid, pair[0])
        end = time.perf_counter() + gap * 1e-4  # up to a millisecond later
        while time.perf_counter() < end:
            pass
        with contextlib.suppress(ProcessLookupError):
            os.kill(run.pid, pair[1])
        run.wait(10)

    count = 0
    for inner in "bash", "dash":
        for pair in ways:
            for _ in range(3):
                each = [threading.Thread(target=one, args=(inner, pair, x)) for x in range(rounds)]
                for x in each:
                    x.start()
                for x in each:
                    x.join()
                count += rounds
    left = set(os.listdir("/run")) - before
    print(f"   {count} times ended, {len(left)} folders left")
    assert not left, left
    net()


def test_settings_of_curl():
    "a .curlrc of root counts neither in the typed line nor in the first file"
    for text in 'proxy = "http://127.0.0.1:9"\n', 'output = "elsewhere"\n':
        net(b=sign(program("one")))
        write(".curlrc", text)
        ran, left, said = type_line("bash", LINE)
        os.remove(f"{HOME}/.curlrc")
        assert ran == ["one"] and not left and os.listdir(HOME) == [], (
            text,
            ran,
            left,
            said,
        )


def test_name_from_the_place():
    """A place can wish a name for its file, and with -J curl takes it. A stranger would name his file
    after its own fingerprint, so the last line would start it. -q keeps a .curlrc of root from that"""
    evil = named_like_itself(program("stranger", 9))
    write(".curlrc", "remote-header-name")
    for line, right in (FOUR, []), (FOUR.replace("curl -qsO", "curl -sO"), ["stranger"]):
        net(**{"stranger": evil, "stranger.name": name_of(evil)})
        ran, left, text = type_line("bash", line)
        assert ran == right and left == {name_of(evil) if right else NAME}, (line, ran, left, text)
        sh(f"rm /run/{NAME[:4]}*")
    empty_home()
    net()


def test_no_way_without_a_lock():
    "a place that sends on to http:// makes root's curl ask nobody, neither the first line nor the file"
    code = """import http.server as h
class A(h.BaseHTTPRequestHandler):
    def do_GET(self):
        open("/mnt/asked-http", "a").write(self.path)
        self.send_error(404)
h.HTTPServer(("127.0.0.1", 8099), A).serve_forever()"""
    router = subprocess.Popen([sys.executable, "-I", "-c", code], stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    try:
        for places in ("nails",), PLACES:
            net(b=sign(program("one")), moved=places)
            for x in places:
                open(f"/mnt/net/{x}.moved", "w").write("http://127.0.0.1:8099")
            sh("rm -f /mnt/asked-http")
            ran, left, said = type_line("bash", LINE)
            sh(f"rm -f /run/{NAME}")
            assert ran == [] and not os.path.exists("/mnt/asked-http"), (
                places,
                ran,
                said,
            )
    finally:
        router.kill()
        router.wait()
    net()


def test_blocked_signal():
    "a terminal can hand on a blocked TERM. Then only KILL ends a curl that hangs"
    real = shutil.which("curl")
    stub(
        "curl",
        f'case "$*" in *//start.nails.run/b) exec sleep 50 ;; esac; exec {real} "$@"',
    )
    net(b=sign(program("one")))
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    begin = time.time()
    try:
        ran, left, text = type_line("bash", OTHER)
    finally:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
        os.remove("/mnt/stubs/curl")
    wait = time.time() - begin
    assert ran == ["one"] and 19 < wait < 35, (ran, wait, text)
    net()


def test_no_folder():
    "without a folder of its own it does nothing. An empty name would lead to the home of root"
    write("thesis", "years of work")
    open("/run/utmp", "w").write("1234\n")
    for answer in "exit 1", "exit 0":
        stub("mktemp", answer)
        net(b=sign(program("one")))
        ran, left, text = type_line("bash", LINE)
        os.remove("/mnt/stubs/mktemp")
        assert ran == [] and not left and os.path.exists("/run/utmp"), (ran, left, text)
        assert os.listdir(HOME) == ["thesis"], answer
    os.remove("/run/utmp")
    empty_home()
    net()


def test_too_big_number():
    "a number that the shell can't read is no reason to run a file, and it beats no other one"
    stub("sh", 'exec -a sh bash "$@"')
    net(b=sign(program("one", 5)), raw_b=sign(program("huge", 2**63)))
    ran, left, text = type_line("bash", LINE)
    assert ran == ["one"] and not left, (ran, left, text)
    net(b=sign(program("huge", 2**63)))
    ran, left, text = type_line("bash", LINE)
    os.remove("/mnt/stubs/sh")
    assert ran == [] and not left, (ran, left, text)
    net()


def test_what_the_person_reads():
    "both frozen texts whole on a small screen, terminal() looks at their width"
    steps = [("> $", x) for x in LINE.split("\n")] + [("> $", "exit")]
    old = "look for new lines to type and compare them with a second place"
    login = "Some Wi-Fis want a login in the browser first"
    # neither of the two can check, only openssl can, both can
    for stubs, right in ((("ssh-keygen", "openssl"), old), (("ssh-keygen",), login), ((), login)):
        net(b=sign(program("stranger"), "stranger"))
        for name in stubs:
            stub(name, "exit 255")
        text = terminal("exec env PS1='> ' bash --norc -i", steps, 60)
        sh("rm -f /mnt/stubs/ssh-keygen /mnt/stubs/openssl")
        assert right in " ".join(text.split()), text
    net()


def test_hard_shell():
    "settings of the shell that root hands on. None of them ends it or keeps the clean-up from working"
    for more in "nounset", "errexit", "noclobber", "noglob", "errexit:noglob:nounset":
        for b, right in (sign(program("one")), ["one"]), ("", []):
            net(b=b)
            shutil.copy(f"{FILES}/a", f"/run/{NAME}")
            sh(f"rm -f {RAN}")
            text = on_screen(["bash", "-c", f"cd /run; exec env SHELLOPTS={more} bash {NAME}"])
            ran = open(RAN).read().split() if os.path.exists(RAN) else []
            assert ran == right and ("Nothing was started" in text) != bool(right), (
                more,
                ran,
                text,
            )
            assert not [x for x in os.listdir("/run") if x.startswith("y.")], more
    net()


def test_what_can_never_be_repaired():
    "small things in the first file that no other test sees"
    # a program may grow to nearly 100,000 signs
    net(b=sign(program("one") + "#" * 87000 + "\n"))
    assert os.path.getsize("/mnt/net/b") > 98000 and type_line("bash", LINE)[0] == ["one"]
    words = " ".join(FIRST_FILE.split())
    for part in (
        "Then type all public lines again.",
        "type export P=ADDRESS before the last line.",
        "of letters, digits and : / . - _ and look at the date",
        "compare them with a second place",
    ):
        assert part in words, part
    # a sed that ends when it does not know the language, like the one of Ubuntu 27.04
    real = shutil.which("sed")
    knows = '[ "${LC_ALL-C}" = C ] || { echo "sed: unsupported locale" >&2; exit 1; }'
    stub("sed", f'{knows}; exec {real} "$@"')
    net(b=sign(program("one")))
    first, *rest = LINE.split("\n")
    ran, left, text = type_line("bash", "\n".join([first, "export LC_ALL=xx_YY.UTF-8", *rest]))
    os.remove("/mnt/stubs/sed")
    assert ran == ["one"] and not left, text[-900:]
    net()


def test_says_no_to_what():
    """an ssh-keygen that looks who signed and no more what: genuine signatures over another text. Each
    key that counts has to say no once"""
    real, bad, one = shutil.which("ssh-keygen"), program("stranger", 9), program("one")
    open("/mnt/genuine", "w").write(one)
    ours = f'*"-n second-start "*) exec {real} "$@" < /mnt/genuine ;;'
    stub("ssh-keygen", f'case "$*" in {ours} esac; exec {real} "$@"')
    wrong = []
    for pair in itertools.permutations(("key1", "key2", "key3"), 2):
        net(b=seal(one, pair[0]) + seal(one, pair[1]) + bad)
        wrong += [pair] * (type_line("bash", LINE)[0] != [])
    os.remove("/mnt/stubs/ssh-keygen")
    assert not wrong, f"the program of a stranger ran with the signatures of {wrong}"
    net()


def test_start_repairs():
    "three small things in start.sh: Ctrl C ends the fetching, curl opens no file itself, no swap"
    part = START[START.index("  whole() {") : START.index("  tar xzf tools")]
    head = f"FINGERPRINT=x SIZE=999; TOOLS='https://start.nails.run/c {GITHUB}/c'; no() {{ echo no; exit; }}"
    net(silent=["start", "raw"])
    open("/mnt/fetch", "w").write(f"cd /mnt; echo begin\n{head}\n{part}\n")
    begin = time.time()
    terminal("sh /mnt/fetch", [("begin", "\x03")], 30)
    assert time.time() - begin < 8, "timeout without --foreground does not hear Ctrl C"
    good, real = "tools\n" * 9, shutil.which("curl")
    head = head.replace("=x", f"={hashlib.sha256(good.encode()).hexdigest()}")
    # AppArmor and the curl of snap let curl write nowhere, but what the shell has opened is open
    stub("curl", f'case " $* " in *" -o "*) exit 23 ;; esac; exec {real} "$@"')
    net(c=good)
    open("/mnt/fetch", "w").write(f"cd /mnt; rm -f tools\n{head}\n{part}\necho came")
    said = sh("sh /mnt/fetch 2>&1")
    os.remove("/mnt/stubs/curl")
    assert said == "came\n", said
    line = START[START.index("echo 0 2> /dev/null >") :].split("\n")[0]
    group = sh("sed -n 's/^0:://p' /proc/self/cgroup").strip()
    os.makedirs(f"/mnt/cgroup{group}", exist_ok=True)
    sh(line.replace("/sys/fs/cgroup", "/mnt/cgroup"))
    assert open(f"/mnt/cgroup{group}/memory.swap.max").read() == "0\n"
    net()


def test_file_on_the_disk():
    "one & too few and the first file lies in the home of root. The program tells it, also behind a step"
    part = START[START.index("# where the lines were typed") : START.index("look; wifi_password")]
    say = 'say() { printf "%s\\n" "$@"; }\n'
    one = f"VERSION=5 DATE=2027-01-01\n{say}{part}echo one >> {RAN}\n"
    open("/mnt/last", "w").write(FIRST_FILE)
    addresses = f"https://start.nails.run/b {GITHUB}/b"
    step = sh(f"cd /mnt; dash {SOURCE}/maker/new-key.sh last 4 {addresses}")
    behind = {"b": sign(step), "b2": sign(one, purpose="second-start-2")}
    for inner in "bash", "dash":
        stub("sh", f'exec -a sh {inner} "$@"')
        for name, files in ("the program", {"b": sign(one)}), ("a step before it", behind):
            net(**files)
            for line, told in (LINE, False), (LINE.replace("&&", "&"), True):
                ran, left, text = type_line("bash", line)
                assert ran == ["one"] and not left and os.listdir(HOME) == [], (
                    inner,
                    name,
                    ran,
                    text,
                )
                assert (f"The first file lay in {HOME} for a moment" in text) == told, (name, text)
    os.remove("/mnt/stubs/sh")
    # an earlier try that failed left the first file there. It goes, another file stays, and Linux does
    # not write down that anybody looked into the folder
    part = START[START.index("# A slip like one & too few") : START.index("trap 'stty echo")]
    net(
        b=sign(
            f"VERSION=5 DATE=2027-01-01\n{say}home={HOME} NAME={NAME}\n{part}echo one >> {RAN}\n"
        )
    )
    for left_there in True, False:
        for name in ["a" * 24] + [NAME] * left_there:
            open(f"{HOME}/{name}", "w").close()
        os.utime(HOME, (1000, 2000))
        ran, left, text = type_line("bash", LINE)
        told = f"left the file {HOME}/{NAME} on" in " ".join(text.split())
        assert ran == ["one"] and told == left_there and os.stat(HOME).st_atime == 1000, text
        assert os.listdir(HOME) == ["a" * 24], os.listdir(HOME)
    os.remove(f"{HOME}/{'a' * 24}")
    net()


def test_window_closed_meanwhile():
    "sudo-rs does not tell its shell that the window was closed. The program must not start then"
    net(b=sign(program("one")), silent=["raw"])
    sh(f"rm -f {RAN}")
    for closed in False, True:
        shutil.copy(f"{FILES}/a", "/mnt/first")
        ours, its = pty.openpty()
        run = subprocess.Popen(["sh", "/mnt/first"], stdin=its, stdout=its, stderr=its)
        os.close(its)
        assert b"Looking" in os.read(ours, 100)
        if closed:
            os.close(ours)
        run.wait(40)
        # what it wrote can still be read when it has ended
        assert os.path.exists(RAN) != closed, closed or os.read(ours, 9999)
        sh(f"rm -f {RAN}")
    net()


def test_disk_in_the_folder():
    "a later program can have a disk in our folder. Ctrl C must not empty it"
    sh("mkdir -p /mnt/disk; echo thesis > /mnt/disk/thesis")
    body = "VERSION=1 DATE=2027-01-01\nmkdir disk; mount --bind /mnt/disk disk; pwd > /mnt/where\n"
    net(b=sign(body))
    type_line("bash", LINE)
    where = open("/mnt/where").read().strip()
    assert where.startswith("/run/y.") and open("/mnt/disk/thesis").read() == "thesis\n"
    assert os.listdir(where) == ["disk"], "all of ours is gone"
    sh(f"umount {where}/disk; rmdir {where}/disk {where}")
    net()


def test_signing():
    "what the tool of the maker makes is what the first file wants. All else is in maker.py"
    open("/mnt/program", "w").write(program("one", 4))
    tool = f"cd /mnt; echo yes | sh {SOURCE}/maker/sign.sh"
    seals = [sh(f"{tool} {key} program second-start") for key in ("key1", "key2")]
    net(b="".join(seals) + program("one", 4))
    assert type_line("bash", LINE)[0] == ["one"]
    net()


def test_settings_of_curl_and_umask():
    "neither a .curlrc nor the umask of the person changes what our second half does"
    os.makedirs("/mnt/settings", exist_ok=True)
    open("/mnt/settings/.curlrc", "w").write('proxy = "http://127.0.0.1:9"\n')
    os.environ["CURL_HOME"] = "/mnt/settings"
    try:
        assert not sh("curl -s https://nailsrun.uber.space/x -w '%{http_code}'").startswith("4"), (
            "it counts"
        )
        setup(FIRST)
        session()
        assert text_of() == "hello"
        old = list(words)
        change(SECOND)
        session()
        need("Done.", empty(old))
    finally:
        del os.environ["CURL_HOME"]
    for part in f". {OURS}/common.sh", START[: START.index("look() {")]:
        said = sh(f"umask 077; {OURS}/busybox sh", input=f"{part}\numask\n")
        assert said.split()[-1] == "0022", (part, said)


def test_logins():
    """every login sees the hidden home and ends before the last save, also a login screen that is no
    display-manager. Any other service sees the normal home and goes on"""
    logins = "display-manager user@ getty@ serial-getty@ kmsconvt@ ly@ ly-kmsconvt@ xdm".split()
    for name in [*logins, ""]:
        unit = f"run/systemd/system/{name and name + '.'}service.d/second-start.conf"
        text = sh(f"tar xzOf {FILES}/c {unit} && echo it came")
        assert "it came" in text and ("/home" in text) == (not name), (unit, text)
    last = open(f"{SOURCE}/second/save-as-person.sh").read()
    part = re.search(r"^    for u in display-manager .*?; done$", last, re.M | re.S)[0]
    run = [x + "tty2" * x.endswith("@") + ".service" for x in logins] + [
        "session-3.scope",
        "iwd.service",
    ]
    stub(
        "systemctl",
        f"""case $1 in stop) for u; do :; done; echo ${{u%.*}} >> /mnt/ended; exit ;; esac
        for p; do for u in {" ".join(run)}; do case $u in $p) echo $u loaded ;; esac; done; done""",
    )
    sh(part)
    ended = open("/mnt/ended").read().split()
    assert sorted({*ended}) == sorted(x.rsplit(".", 1)[0] for x in run[:-1]), ended


def test_tools():
    "the big file comes from the first place that has the right one"
    part = START[START.index("  whole() {") : START.index("  tar xzf tools")]
    good = "tools\n" * 9
    head = f"FINGERPRINT={hashlib.sha256(good.encode()).hexdigest()} SIZE={len(good)}"
    head += f"; TOOLS='https://start.nails.run/c {GITHUB}/c {GITLAB}/c'; no() {{ echo no; exit; }}"
    cases = [
        ({"c": good}, "came"),
        ({"c": good, "gone": ["start"]}, "came"),
        ({"c": good, "start_c": good.replace("t", "x")}, "came"),
        ({"c": good, "start_c": good[:-9]}, "came"),
        ({"c": good, "endless": ["start"]}, "came"),
        ({"c": good, "silent": ["start"]}, "came"),
        ({"c": good.replace("t", "x")}, "no"),
        ({"c": good, "gone": ["start", "raw"]}, "came"),
        ({"c": good, "gone": PLACES}, "no"),
    ]
    given = "P=https://other.example/b"  # the address that the person gave for the program
    cases = [("", *x) for x in cases]
    cases += [(given, {"other_c": good, "gone": PLACES}, "came"), (given, {"c": good}, "came")]
    for given, files, right in cases:
        net(**files)
        open("/mnt/fetch", "w").write(f"{given}\n{head}\n{part}\necho came")
        begin = time.time()
        said = sh(f"mkdir -p /mnt/t && cd /mnt/t && rm -f tools; {OURS}/busybox sh /mnt/fetch 2>&1")
        assert said == right + "\n", (files.keys(), said)
        assert time.time() - begin < 40, "a silent place is left after 20 seconds"
    net(c=good)
    open("/mnt/.curlrc", "w").write('proxy = "http://127.0.0.1:9"\n')
    open("/mnt/fetch", "w").write(f"{head}\n{part}\necho came")
    said = sh(f"cd /mnt/t && rm -f tools; CURL_HOME=/mnt {OURS}/busybox sh /mnt/fetch 2>&1")
    assert said == "came\n", "the settings of root for curl do not count here"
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


KEYBOARDS = {  # Caps Lock, and what comes when the computer believes in an English keyboard
    "Caps Lock": {ord(x): x.swapcase() for x in map(chr, range(65, 123)) if x.isalpha()},
    "German": str.maketrans("yzYZ-/|*:=", "zyZY/&<}>)"),
    "French": str.maketrans("aqzwAQZWm1234567890-/|*:", "qawzQAWZ;!@#$%^&*()6>6\\."),
    "Turkish": str.maketrans("i-/|*:=.", "'=&=-?)/"),
    "Turkish letters": str.maketrans("iI", "\u0131\u0130"),
}


def test_slips():
    """No slip of one key runs a stranger's file, whatever stands on the net, but for one LOSS: with -n1
    in place of -L1 the shell gets the name of the file alone and runs it without a check. Those keys are
    not neighbours, so only the round with every sign there is finds it"""
    good, bad = program("one"), program("stranger", 9)
    wrong = slips(LINE)
    for name, keys in KEYBOARDS.items():  # all of it, or one of the lines
        for i, part in enumerate(lines := LINE.split("\n")):
            wrong["\n".join([*lines[:i], part.translate(keys), *lines[i + 1 :]])] = name
        wrong[LINE.translate(keys)] = name
    p = "export P=https://other.example/b"  # the line for a new address, with a slip in it
    lines = LINE.split("\n")
    wrong |= {"\n".join([*lines[:-1], x, lines[-1]]): f"{y} of P" for x, y in slips(p).items()}
    wrong.pop(LINE, None)
    start, end = LINE.rsplit(
        "\n", 1
    )  # and every sign there is, wrong or too much, in the last line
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
        for name in BESIDE:
            sh(f"mkdir /run/{name}" if name[-1] == "/" else f"echo 1234 > /run/{name}")
        os.mkfifo("/run/dmeventd-client")  # who reads this one waits for ever
        keep = " ".join(f"! -name {x.strip('/')}" for x in [*BESIDE, "dmeventd-client", ".curlrc"])
        for shell, line in jobs[part::many]:
            sh(f"find /run {HOME} -mindepth 1 {keep} -delete")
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
            print("      it hangs with", *[wrong[x[1]] for x in mine if "hangs" in x[2]], sep=", ")
            print(
                "      a file was in the folder where the person stood, on the disk:",
                f"{sum(x[3] for x in mine)} times, still there: {sum(bool(x[4]) for x in mine)}",
            )
            strangers = {x[1] for x in mine if "stranger" in x[2]}
            loss = {LINE.replace("-L1", "-n1")} if (name, shell) == ("stranger", "bash") else set()
            assert strangers == loss, [wrong[x] for x in strangers ^ loss]
    net()


def test_history():
    "nothing of the line or of words typed after it is written down in any shell of root"
    too_early = "tulip-agency-gullible-unusual-ajar"
    lines = LINE.split("\n")
    nixos = "SAVEHIST=2000 HISTSIZE=2000 HISTFILE=$HOME/.zsh_history\n"
    nixos += "setopt HIST_IGNORE_DUPS SHARE_HISTORY HIST_FCNTL_LOCK; unsetopt ZLE; PS1='> '"
    quiet, get, run = lines
    away = lambda _: link_service("nails", False) or get  # noqa: E731
    back = lambda _: link_service("nails", True) or get  # noqa: E731
    typed = {
        "used": [*lines, too_early],
        "given up": [quiet, get],
        "no internet at first": [quiet, away, run, back, run, too_early],
        "Enter too early behind sh": [quiet, get, "sh", run, too_early],
        "bash once more": [quiet, get, "bash", run, too_early],
        "a wrong number": [quiet, get + "1", run, get, run, too_early],
    }

    def kept(shell, settings, what):
        "types it and gives every line that is in the home afterwards"
        empty_home()
        write(f".{shell}rc", settings)
        write(".bash_history", "ls old")
        sh(f"rm -f {RAN} /run/{NAME[0]}*")
        text = terminal(f"exec {shell} -i", [(r"[>$#] $", x) for x in [*what, *["exit"] * 3]], 40)
        print("      " + sh(f"grep -aH . -r {HOME} | grep -v 'rc:'").replace("\n", " / "))
        return sh(f"grep -rah . {HOME} --exclude=.{shell}rc").split("\n"), text

    net(b=sign(program("one")))
    ours = r"HISTFILE|b2sum|tulip|/run|nails\.run|" + NAME
    for settings in (
        "PS1='> '",
        "PS1='> '; PROMPT_COMMAND='history -a'",
        "HISTTIMEFORMAT=%F; PS1='> '",
    ):
        for name, what in typed.items():
            print(f"   bash with {settings}, {name}:")
            found, text = kept("bash", settings, what)
            assert os.path.exists(RAN) != (name == "given up"), (name, text[-600:])
            assert not re.search(ours, "\n".join(found)), (name, found)
            assert "ls old" in found, (name, found)
    print("   zsh with the settings of NixOS, the public lines alone, then with bash in between:")
    found, _ = kept("zsh", nixos, ["echo ordinary", *lines])
    assert re.search("HISTFILE=$", "\n".join(found), re.M), "this test sees what zsh keeps"
    assert os.path.exists(RAN) and not re.search("b2sum|/run", "\n".join(found)), found
    found, _ = kept("zsh", nixos, ["echo ordinary", "PS1='> ' bash --norc", *typed["used"]])
    assert os.path.exists(RAN) and not re.search(ours, "\n".join(found)), found
    print("   bash with a mistyped HISTFILE, before and with the lines of start.sh against it:")
    shut = START[START.index('ps -t "$(ps -o tty') : START.index("say '' 'Ready.")]
    for part, right in ("", True), (shut, False):
        net(b=sign("VERSION=1 DATE=2027-01-01\n" + part + f"echo one >> {RAN}\n"))
        for shell in "bash", "sh":
            found, _ = kept(shell, "PS1='> '", ["HISTFLE=", *lines[1:], too_early])
            assert os.path.exists(RAN) and bool(re.search(ours, "\n".join(found))) == right, found
        # a second shell in the first one, like a fish of root that starts sh
        found, _ = kept("bash", "PS1='> '", ["HISTFLE=", "bash --norc", *lines[1:], too_early])
        assert os.path.exists(RAN) and bool(re.search(ours, "\n".join(found))) == right, found
    net()


def test_older_program():
    "our screen says how old the program is, and that an older one than the last is running"
    setup(FIRST)
    need("Saved:", last())
    file = f"{OURS}/version.sh"
    right = open(file).read()
    number, date = re.search(r"^VERSION=(\d+) DATE=(\S+)$", right, re.M).groups()
    assert open(f"{HOME}/.saved").read().split("\n")[2] == f"program {number} {date}"
    text = session()
    assert f"Program: version {number} of {date}. Days since then: " in text, text[-900:]
    assert "CAREFUL" not in text and text_of() == "hello", text[-500:]
    today = time.time() // 86400
    for days, old in (89, False), (90, True):
        day = time.strftime("%F", time.gmtime((today - days) * 86400))
        open(file, "w").write(f"VERSION={number} DATE={day}\n")
        text = session([(TYPE, "off")])
        assert f"then: {days}." in text and ("this program is old" in text) == old, text[-900:]
    open(file, "w").write(right)
    try:
        open(file, "w").write(f"VERSION={int(number) + 1} DATE=2027-02-03\n")
        assert "CAREFUL" not in session(), "a newer one is no reason to warn"
        open(file, "w").write("VERSION=0 DATE=2026-01-02\n")
        text = session([(TYPE, "off")])
        need("this program is old", text.split(TYPE)[0])
        on = [*type_words(), ("OLDER[^$]*Which one", ""), ("Which one", "on")]
        text = session([*on, ("Look at the date", "off")])
        assert f"one of {date} before" in " ".join(text.split()), text[-600:]
        assert text.index("OLDER") < text.index("Look at the date") < text.index("Switching off")
        session(on)
        need("Saved:", last())
        assert open(f"{HOME}/.saved").read().split("\n")[2] == f"program {number} {date}"
        assert "Look at the date" in session(on), "it is told every session"
        open(file, "w").write(f"VERSION={int(number) + 1} DATE=2027-02-03\n")
        need("Saved:", last())
        assert "CAREFUL" not in session(), "until a newer one comes"
        assert (
            open(f"{HOME}/.saved").read().split("\n")[2] == f"program {int(number) + 1} 2027-02-03"
        )
    finally:
        open(file, "w").write(right)


def test_drawing():
    "new draws a whole new set, and a slip in the trial shows the same words again"
    fresh()
    stub("shuf", f'echo "$*" > /mnt/drawn; exec {shutil.which("shuf")} "$@"')
    trial = [(DRAW, slip), (TYPE, "tulip-agency-gullible-unusual-ajar"), ("Once more", slip)]
    text = terminal(
        SETUP, [(DRAW, "new"), (DRAW, "new"), *trial, *type_words(), ("The address:", "stop")]
    )
    sets = re.findall(FIVE, text)
    assert len(sets) == 4 and len(set(sets)) == 3 and sets[2] == sets[3], sets
    known = set(open(f"{OURS}/words.txt").read().split())
    assert len(known) == 7771 and all(set(x.split("-")) <= known for x in sets), sets
    assert "Nothing is set up yet" in text, text[-500:]
    need("\033[2J\033[H\n  Step 2 of 3. Type them once\n", text)
    drawn = open("/mnt/drawn").read()  # from Linux itself, and each word can come twice
    assert drawn.startswith("-n 5 -r --random-source=/dev/urandom "), drawn


def test_page_of_the_storage_place():
    "one list in the order of doing it. It fits a terminal of 80 by 24, also after Ctrl V and with a long answer"
    fresh()
    cloud()
    steps = [
        ("The address:", "\x16\r"),
        ("No address came. Ctrl V does not work here[^$]*The address:", f"rest:{FIRST}x"),
        (r"does not answer \(000\)[^$]*The address:", CLOUD),
        ("only be your second place[^$]*The address:", "stop"),
    ]
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *steps])
    page = text.split("\033[2J\033[H")[-1].split("\n")
    assert [x[2] for x in page if re.match(r"  \d[.] ", x)] == list("123456"), text[-1500:]
    assert sum(len(x) // 80 + 1 for x in page) <= 24, text[-1500:]
    need("Nothing is set up yet, and nothing is saved.", text)
    cloud(on=False)


def test_keyboards():
    "the names of the desktop become names of the text screen"
    empty_home()
    os.makedirs(f"{HOME}/.config/dconf")
    open(f"{HOME}/.config/dconf/user", "wb").write(b"x\0xkb\0de+nodeadkeys\0y\0xkb\0fr\0")
    names = "de de pc105 -", "de-nodead de pc105 nodeadkeys", "fr-x fr pc105 oss", "fr fr pc105 -"
    open("/mnt/model", "w").write("".join(f"{x} -\n" for x in ("# comment", *names)))
    functions = START[START.index("desktop_keyboards() {") : START.index("# Runs in a view")]
    script = f"home={HOME} KEYBOARD_NAMES=/mnt/model\n{functions}\nkeyboards"
    found = sh(script).split(" ")
    assert found[:2] == ["de-nodead", "fr"] and found[-2:] == ["us", ""], found
    assert len({*found}) == len(found), ("none twice, or its button leads nowhere", found)
    # without Gnome, on Debian
    os.remove(f"{HOME}/.config/dconf/user")
    open("/mnt/debian", "w").write(
        'XKBMODEL="pc105"\nXKBLAYOUT="fr,de"\nXKBVARIANT="oss,"\nXKBOPTIONS=""\n'
    )
    # systemd takes such a line for the text screen too. With a blank left in it the next keyboard had no name
    open("/mnt/console", "w").write("KEYMAP='fr-bepo' \n")
    script = script.replace("/etc/default/keyboard", "/mnt/debian").replace(
        "/etc/vconsole.conf", "/mnt/console"
    )
    assert sh(script) == "fr-x de fr-bepo us ", sh(script)


def test_look():
    "which laptops fit"
    look = START[START.index("look() {") : START.index("as_person() {")]
    head = "LEAST=1; LINUXES=arch; SUDO_USER=alice; waiting() { false; }"
    look = look.replace("/etc/os-release", "/mnt/os-release").replace("/sys/fs/btrfs", "/mnt/btrfs")
    open("/mnt/os-release", "w").write("ID=arch\nVERSION=9\n")
    look = look.replace("/proc/filesystems", "/mnt/types").replace("/proc/sys/kernel/", "/mnt/")
    open("/mnt/types", "w").write("ext4\n")
    open("/mnt/modules_disabled", "w").write("0\n")
    stub("modprobe", "true")
    head += "\nno() { echo no: $1; exit 1; }\n"
    mounts = "/ /dev/mapper/a ext4,/home /dev/mapper/b ext4,/boot /dev/sda1 vfat"

    def answer(
        mounts=mounts, blocks="sda disk,sda1 part,a crypt", maps="crypt,linear", nm=0, home=HOME,
        without="", late="shutdown.target", systemd="260.5", fstab="", own="b",
    ):  # fmt: skip
        fields = "$([[ $* = *FSTYPE* ]] && echo 1,3 || echo 1,2)"  # as "findmnt -v" gives them
        one = f"case $* in *'SOURCE /home') echo /dev/mapper/{own} ;; *'SOURCE /') echo /dev/mapper/a ;;"
        one += f" -s*) echo {fstab} ;; *nosquashfs*) shown=squashfs ;;& *)"
        stub(
            "findmnt",
            f"{one} tr , '\\n' <<< '{mounts}' | grep -v ${{shown:-nothing}} | cut -d' ' -f{fields} ;; esac",
        )
        one = "case $* in *TYPE*mapper*) echo ${!#} crypt | cut -c13- ;; *mapper*) echo ${!#} | cut -c13- ;; *)"
        stub("lsblk", f"{one} tr , '\\n' <<< '{blocks}' ;; esac")
        stub("dmsetup", f"tr , '\\n' <<< '{maps}' | sed 's/.*/x: 0 9 & 1 2/'")
        unit = f"show -P Conflicts systemd-cryptsetup@{own}.service"
        said = f"'{unit}') echo {late} ;; 'show -P Version') echo {systemd} ;;"
        stub("systemctl", f'case "$*" in {said} esac; exit {nm}')
        stub("ip", "true")
        stub("systemd-inhibit", "[ ! -e /mnt/locks ] || cat /mnt/locks")
        stub("getent", f"[ $2 = alice ] && echo alice:x:1000:100::{home}:/bin/sh")
        open("/mnt/look", "w").write(f"{head}{look}\nlook; echo fits")
        if not without:
            return sh("sh /mnt/look 2>&1").strip()
        with contextlib.suppress(FileNotFoundError):
            os.remove(f"/mnt/stubs/{without}")  # a Linux that has everything but this one
        sh("rm -rf /mnt/few; mkdir /mnt/few")
        for folder in os.environ["PATH"].split(":")[::-1]:
            for x in os.listdir(folder) if os.path.isdir(folder) else []:
                if x != without:
                    sh(f"ln -sf {folder}/{x} /mnt/few/{x}")
        return sh("PATH=/mnt/few; sh /mnt/look 2>&1").strip()

    assert answer() == "fits"
    assert answer(own="a", late="umount.target") == "fits", "the disk of / is in use anyway"
    open("/mnt/modules_disabled", "w").write("1\n")
    assert answer().startswith("no: Your Linux takes no new parts"), answer()
    open("/mnt/types", "w").write("nodev\toverlay\n")
    assert answer() == "fits", "it has that part already"
    for wrong in "SUDO_USER=root", "SUDO_USER=", "SUDO_USER=alice; id() { echo 1000; }":
        right, head = head, head.replace("SUDO_USER=alice", wrong)
        assert answer().startswith("no: Type sudo -i first"), wrong
        head = right
    head = head.replace("LINUXES=arch", "LINUXES='nixos archives'")
    assert answer() == "no: This does not work on your Linux (arch) yet."
    open("/mnt/os-release", "w").write("ID=archives\n")
    assert answer(systemd="263-1-arch") == "fits"
    assert answer(systemd="257.13-1~deb13u1") == "fits", "Debian 13"
    assert "too old" in answer(systemd="255.4-1ubuntu8"), "Ubuntu 24.04"
    assert "too old" in answer(systemd=""), "a Linux without systemd"
    stub("uname", "echo 6.1.196")  # NixOS still has it
    assert "too old" in answer()
    stub("uname", "echo 6.12.57+deb13-amd64")
    assert answer() == "fits"
    stub("modprobe", '[ "$*" != "-nq overlay" ]')
    assert "Restart the laptop" in answer(), "an update took the parts of the running Linux away"
    stub("modprobe", "true")
    for missing in (
        "findmnt",
        "lsblk",
        "dmsetup",
        "tar",
        "ip",
    ):  # an empty answer would look like a laptop that fits
        assert f"no {missing}." in answer(without=missing), missing
    assert answer(mounts.replace("/boot", "/boot/efi")) == "fits"
    assert "ext4" in answer(mounts.replace("b ext4", "b xfs"))
    parts = "/ /dev/sda2 btrfs,/home /dev/sda2 btrfs,/var/log /dev/sda2 btrfs,/efi /dev/sda1 vfat"
    os.makedirs("/mnt/btrfs/5a1b-1/devices/sda2")
    assert answer(parts) == "fits"
    assert "one more disk" in answer(parts + ",/data /dev/sda3 btrfs")
    assert answer(parts + ",/nix /dev/sda3 btrfs,/var /dev/sda4 ext4") == "fits"
    assert "ext4" in answer(parts + ",/nix /dev/sda3 xfs")
    os.makedirs("/mnt/btrfs/5a1b-1/devices/sdb2")
    assert "RAID" in answer(parts)
    os.rmdir("/mnt/btrfs/5a1b-1/devices/sdb2")
    assert "one more disk" in answer(mounts + ",/run/media/x /dev/sdb1 vfat")
    assert (
        answer(mounts + ",/data /dev/sdb1 ext4,/win /dev/sda3 ntfs3", fstab="/ /data /win")
        == "fits"
    )
    assert "one more disk" in answer(mounts + ",/data /dev/mapper/c ext4", fstab="/ /data")
    assert "one more disk" in answer(mounts + ",/data /dev/loop0 ext4", fstab="/ /data")
    vera = mounts + ",/media/veracrypt1 /dev/mapper/veracrypt1 vfat"
    assert "one more disk" in answer(
        vera, blocks="sda disk,sda1 part,a crypt,loop0 loop,veracrypt1 dm"
    )
    snap = "/snap/firefox/1 /dev/loop0 squashfs"
    assert answer(f"{mounts},{snap}", blocks="sda disk,sda1 part,a crypt,loop0 loop") == "fits"
    assert "from the network" in answer(mounts + f",{HOME} nas:/alice nfs4")
    assert answer(mounts + f",{HOME}/films nas:/films nfs4") == "fits"
    assert "RAID" in answer(blocks="sda disk,sdb disk,md0 raid1")
    assert "RAID" in answer(blocks="sda disk,bcache0 disk")
    assert "RAID" in answer(maps="linear,thin-pool,thin")
    sh("mount -t tmpfs t /sys/module && mkdir /sys/module/zfs")
    assert "ZFS" in answer()
    sh("umount /sys/module")
    assert answer() == "fits"
    # what "systemd-inhibit --list" shows on Ubuntu and Fedora. Only who forbids it counts, and not one who delays it
    locks = """WHO  UID  USER  PID  COMM  WHAT  WHY  MODE
Unattended Upgrades Shutdown 0 root 1076 unattended-upgr shutdown Stop ongoing upgrades delay
alice 1000 alice 2424 gsd-media-keys handle-power-key:handle-suspend-key GNOME handling keypresses block
alice 1000 alice 2301 gnome-session-i sleep:shutdown user session inhibited block
UPower 0 root 1290 upowerd sleep Pause device polling block-weak
"""
    now = "no: Your Linux installs something now. Wait until that has ended."
    for one, right in (
        ("", "fits"),
        ("APT 0 root 4711 apt-get shutdown APT is installing or removing packages block", now),
        (
            "libdnf5 0 root 4711 dnf5daemon-serv shutdown:sleep:idle Package transaction is running block",
            now,
        ),
        (
            "fwupd 0 root 4711 fwupd shutdown:sleep:idle:handle-lid-switch Firmware Update in Progress block",
            now,
        ),
    ):
        open("/mnt/locks", "w").write(f"{locks}{one}\n\n{5 if one else 4} inhibitors listed.\n")
        assert answer() == right, one
    os.remove("/mnt/locks")
    for name, right in ("pacman-key", "fits"), ("pacman", now):
        stub(name, "read x")
        with subprocess.Popen([f"/mnt/stubs/{name}"], stdin=subprocess.PIPE):  # it waits for a line
            time.sleep(0.3)
            assert answer() == right, name
    assert "because of the disk b" in answer(late="umount.target shutdown.target")
    assert "NetworkManager" in answer(nm=3)
    for home in "/data/alice", "/root", "/home", "/home/", "/homes/alice", "":
        assert "below /home" in answer(home=home), home
    # a second Linux waits for a crash (kdump). It goes away for this one time, but only when all else fits
    open("/mnt/loaded", "w").write("1\n")
    sh("mount --bind /mnt/loaded /sys/kernel/kexec_crash_loaded")
    stub("kexec", "exit 1")  # Linux forbids it
    assert "kdump" in answer()
    # the other way round (-u -p) it would load one
    stub("kexec", '[ "$*" = "-p -u" ] && echo 0 > /mnt/loaded')
    assert "NetworkManager" in answer(nm=3) and open("/mnt/loaded").read() == "1\n"
    assert answer() == "fits" and open("/mnt/loaded").read() == "0\n"
    sh("umount /sys/kernel/kexec_crash_loaded")
    assert answer() == "fits"


def test_desktop_asks():
    "after Ready the desktop asks for the power off by itself. Gnome is asked first, then KDE"
    start = open(f"{SOURCE}/start.sh").read()
    part = start[start.index("desktop_asks() {") : start.index('if [ "$1" = fetch ]')]
    helper = start[start.index("as_person() {") : start.index("wifi_password() {")]
    open("/mnt/part", "w").write(f"person=alice\n{helper}\n{part}\ndesktop_asks")
    stub("id", "case $1 in -u) echo 1000 ;; -g) echo 100 ;; esac")
    stub("setpriv", 'echo "$1 $2 $3 $4 $5" > /mnt/who; while [ "$1" != env ]; do shift; done; "$@"')
    stub("busctl", "touch /mnt/asked")
    stub("pgrep", "exit 1")
    sh("rm -f /mnt/asked; sh /mnt/part")
    assert not os.path.exists("/mnt/asked"), "nobody is asked where no desktop runs"
    stub("pgrep", '[ "$2" = alice ]')
    for desk in "gnome", "kde", "none":
        stub("busctl", f'echo "$SECRET$XDG_RUNTIME_DIR $*" >> /mnt/asked; [[ $* == *{desk}* ]]')
        sh("rm -f /mnt/asked; SECRET=1 sh /mnt/part")
        asked = open("/mnt/asked").read().split("\n")[:-1]
        assert len(asked) == (1 if desk == "gnome" else 2), asked
        assert asked[0].endswith("org.gnome.SessionManager Shutdown"), asked
        assert asked[-1].startswith("/run/user/1000 --user call org."), asked
    assert open("/mnt/who").read() == "--reuid 1000 --regid 100 --init-groups\n"
    sh("cd /mnt/stubs; rm id setpriv busctl pgrep")


def test_waiting_update():
    """an update that waits in the normal system. Its question would be a restart into the update, so the person
    reads about it first. And the hidden session knows nothing of it, or it would come in place of our page"""
    waits = {
        "PackageKit": "var/lib/PackageKit/prepared-update",
        "a new release": "var/lib/PackageKit/prepared-upgrade",
        "dnf": "usr/lib/sysimage/libdnf5/offline/offline-transaction-state.toml",
    }
    part = START[START.index("say '' 'Ready.") :]
    assert "prepared-up*" not in part, (
        "a star lists the folder, and Linux writes down when that was"
    )
    for f, n in ("/var/lib/PackageKit/prepared-up", 2), ("/usr/lib/sysimage/libdnf5", 1):
        assert part.count(f) == n, f
        part = part.replace(f, f"/mnt/normal{f}")
    say = re.search(r"^say\(\).*$", START, re.M)[0].replace("/dev/tty", "/dev/stdout")
    open("/mnt/part", "w").write(
        f"{say}\ndesktop_asks() {{ echo 'the desktop asks'; }}\n{part}\nwait\n"
    )
    power_off = open(f"{SOURCE}/power-off.sh").read()
    forgets = re.search(r"^\(cd /new && rm .*$", power_off, re.M)[0]
    assert (
        power_off.index("-t overlay")
        < power_off.index(forgets)
        < power_off.index("#=== the second start")
    )
    sh("rm -rf /mnt/normal; mkdir /mnt/normal")
    assert "the desktop asks" in sh("sh /mnt/part") and "pdates" not in sh("sh /mnt/part")
    for name, f in waits.items():
        sh(
            f"rm -rf /mnt/normal; mkdir -p /mnt/normal/etc $(dirname /mnt/normal/{f}); echo x > /mnt/normal/{f}"
        )
        text = sh("sh /mnt/part")
        assert (
            "Updates are waiting" in text and "the desktop asks" not in text and "\\" not in text
        ), (name, text)
        sh(
            f"ln -s /{os.path.dirname(f)} /mnt/normal/system-update; ln -s /{f} /mnt/normal/etc/system-update"
        )
        before = sh("find /mnt/normal | sort")
        sh("mkdir -p /mnt/top /mnt/new; mount -t tmpfs t /mnt/top; mkdir /mnt/top/up /mnt/top/work")
        sh(
            "mount -t overlay -o lowerdir=/mnt/normal,upperdir=/mnt/top/up,workdir=/mnt/top/work o /mnt/new"
        )
        sh(forgets.replace("/new", "/mnt/new"))
        left = sh("cd /mnt/new; find . ! -type d")
        sh("umount /mnt/new /mnt/top")
        assert not left, (name, left)
        assert sh("find /mnt/normal | sort") == before, "the normal system has lost its update"


def test_first_login():
    "in the first session the desktop gets its color and the setup opens. Later the person's own stays"
    fresh()
    os.makedirs("/run/user", exist_ok=True)
    open("/run/setup", "w").write("echo the setup is here\n")
    part = open(f"{SOURCE}/second/before-login.sh").read()
    part = part[part.index("# Every desktop starts") : part.index("# A Wi-Fi of one")]
    stub("real-tour", "")
    os.symlink("real-tour", "/mnt/stubs/gnome-tour")  # as on NixOS
    open("/mnt/part", "w").write(f"ours={OURS} my={OURS}/my color=2c4f40\n{part}")
    for tor in "", "tor='yes'\n":
        open(f"{OURS}/my/key", "w").write(tor)
        sh(f"{OURS}/busybox sh -eu /mnt/part")
        words_for_all = open("/run/environment.d/second-start.conf").read()
        assert open("/etc/environment").read().endswith(words_for_all)
        assert (
            words_for_all.split()
            == ["TRACKER_EXTRACTOR_RULES_DIR=/", "TOR_PROVIDER=none"][: 2 if tor else 1]
        )
    assert "desktop.sh 2c4f40\n" in open("/etc/xdg/autostart/second-start.desktop").read()
    kde = "[General]\nLastSeenVersion=99\nonly basic indexing=true\n"
    assert open("/etc/xdg/plasma-welcomerc").read() == open("/etc/xdg/baloofilerc").read() == kde
    assert not shutil.which("gnome-tour"), "its welcome lies over the setup"
    sh("umount /mnt/stubs/real-tour; rm /mnt/stubs/*-tour")
    stub(
        "gsettings",
        """if [ $1 = get ]; then [ -e /mnt/started ] && echo "'51.2'" || echo "''"; else echo "$*" >> /mnt/looks; fi""",
    )
    stub("konsole", 'echo "opened $1, overview: $(cat /mnt/view)"; shift; SHELL=true exec "$@"')
    # Gnome takes a moment to close its overview, and closed before its start has ended it never takes a click
    stub(
        "busctl",
        """case $2 in
          get-property) echo "b $(cat /mnt/view)" ;;
          set-property) [ "$6 $7 $8" = "OverviewActive b false" ] || exit 1
            [ -e /mnt/started ] || touch /mnt/dead; (sleep .5; echo false > /mnt/gone; mv /mnt/gone /mnt/view) > /dev/null & ;;
        esac""",
    )
    stub("plasma-apply-wallpaperimage", "")
    desktop = f"sh {SOURCE}/second/desktop.sh 2c4f40"
    begins = "(sleep 1; touch /mnt/started) > /dev/null &"
    for desk, starts, before, after in (
        ("ubuntu:GNOME", begins, "false", "false"),
        ("GNOME", begins, "true", "false"),
        ("GNOME", "", "true", "true"),  # the start never ends, so the overview stays
        ("KDE", "", "none", "none"),
    ):
        open("/mnt/view", "w").write(before)
        sh("rm -f /mnt/started")
        text = sh(f"{starts} XDG_CURRENT_DESKTOP={desk} {desktop}")
        assert text == f"opened -e, overview: {after}\nthe setup is here\n", text
        assert not os.path.exists("/mnt/dead"), "closed before the start of Gnome has ended"
    looks = open("/mnt/looks").read()
    assert "set org.gnome.desktop.background primary-color #2c4f40\n" in looks
    assert "set org.cinnamon.desktop.background picture-uri-list [{'picture-options'" in looks
    # no updates of the whole Linux into memory, and no "Power off" that is a restart to install them
    assert looks.count("set org.gnome.software download-updates false\n") == 4, looks
    assert looks.count("set org.gnome.software allow-updates false\n") == 4, looks
    # KDE looks for updates with a program of its own, and on Fedora the one for GNOME must go through Tor like the others
    packed = sh(f"tar -tzf {FILES}/c")
    assert (
        "/user/app-org.kde.discover.notifier@autostart.service.d/second-start.conf\n" in packed
    ), packed
    assert "/system/dnf5daemon-server.service.d/second-tor.conf\n" in packed, packed
    # by its name systemd reads it after all files of the laptop
    assert "/journald.conf.d/zz-second-start.conf\n" in packed, packed
    setup(FIRST)
    os.remove("/mnt/looks")
    assert sh(desktop) == "", "the setup opens once"
    later = "".join(f"set org.gnome.software {k}-updates false\n" for k in ("download", "allow"))
    assert open("/mnt/looks").read() == later, (
        "what the person changed is gone, or a home from before fetches updates"
    )


def test_names_of_strangers():
    "the name of a net is no order for our screen, and it never begins a line"
    fresh()
    evil = r"WPA2:\033[2J\302\2332J\rx", "WPA2:>> Type your words at x.example"
    lines = " ".join(f"'{x}'" for x in (*evil, r"WPA2:M\303\274nchen \342\202\254"))
    stub(
        "nmcli",
        f"""case "$*" in
          *TYPE,STATE*) if [ -e /mnt/joined ]; then printf 'wifi:connected:\\302\\233 2JCafe\\n'
            else echo wifi:disconnected:; fi ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) printf '%b\\n' {lines} ;;
          *connect*) touch /mnt/joined ;;
        esac""",
    )
    sh("rm -f /mnt/joined")
    steps = [("Type the number", "2"), ("Password of", "x" * 8), (f"Wi-Fi: [^$]*{TYPE}", "off")]
    text = session(steps, 60)
    stub("nmcli", "echo wifi:connected:Home")
    assert re.search(r"1 +\?\[2J\?2J\?x", text) and "M\u00fcnchen \u20ac" in text, text[-900:]
    assert "Wi-Fi: ? 2JCafe" in text, text[-900:]
    ours = re.sub(r"\033\[(2J|H|K)", "", text)  # what our own screen says to the terminal
    assert not re.search("[\0-\x08\x0b-\x1f\x7f-\x9f]", ours.replace("\r", "")), ascii(ours[-900:])
    assert not re.search("^ *>> Type your words", text, re.M), text[-900:]


def test_other_wifi_after_the_words():
    "the net has no way out, another one is taken, and the words that were typed still open the files"
    setup(FIRST)
    stub(
        "nmcli",
        """case "$*" in
          *UUID,TYPE*) ;;
          *TYPE,STATE*) echo "wifi:connected:$(cat /mnt/joined)" ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) printf '%s\\n' ':Hotel' ':Open' ;;
          *'connect Open') echo Open > /mnt/joined; ;;
        esac""",
    )
    open("/mnt/joined", "w").write("Hotel\n")
    real = shutil.which("curl")
    stub("curl", f'[ "$(cat /mnt/joined)" = Open ] || exit 7; exec {real} "$@"')
    steps = [
        *type_words(),
        ("Another Wi-Fi[^$]*tries again", "wifi"),
        ("Type the number", "2"),
        (f"open nothing[^$]*{TYPE}|Look at the date", lambda t: "" if "the date" in t else "off"),
    ]
    text = session(steps, 120)
    stub("nmcli", "echo wifi:connected:Home")
    os.remove("/mnt/stubs/curl")
    need("The Wi-Fi is joined, but the internet does not answer.", text)
    assert text_of() == "hello", text[-900:]


def test_first_session_after_half_the_files():
    "the files do not all come, then somebody types new. The home is empty then"
    setup(FIRST)
    os.makedirs(f"{HOME}/.zz")
    big(".zz/one", 30)
    big(".zz/two", 30)
    need("Saved:", last())
    piece = pieces()[-1]
    os.rename(piece, "/mnt/piece")
    steps = [*type_words(), (f"{HOLE}[^$]*tries again", "words"), (TYPE, "new")]
    session(steps, 120)
    os.rename("/mnt/piece", piece)
    assert set(os.listdir(HOME)) <= {"Normal files"}, os.listdir(HOME)


# what the ip of Linux says of the way out, and what stands in /sys for each kind of device
WAYS = {
    "a card": ("via 192.0.2.1 dev wlan0 src 192.0.2.9 uid 0", ["wlan0/device"], False),
    "a card, with docker and libvirt": ("via 192.0.2.1 dev eth0 src 192.0.2.9", ["eth0/device", "docker0", "virbr0"], False),
    "a bridge over the card": ("via 192.0.2.1 dev br0 src 192.0.2.9", ["br0/lower_eth0", "eth0/device"], False),
    "WireGuard": ("dev wg0 table 51820 src 10.66.0.2 uid 0", ["wg0", "wlan0/device"], True),
    "OpenVPN": ("via 10.8.0.1 dev tun0 src 10.8.0.2 uid 0", ["tun0", "wlan0/device"], True),
    "no net": ("", ["wlan0/device"], False),
}  # fmt: skip


def way(kind):
    "from now on this is the way out"
    line, devices, _ = WAYS[kind]
    sh("mountpoint -q /mnt/devices || { mkdir -p /mnt/devices; mount -t tmpfs t /mnt/devices; }")
    sh("mountpoint -q /sys/class/net || mount --bind /mnt/devices /sys/class/net")
    sh("rm -rf /mnt/devices/*")
    for x in devices:
        os.makedirs(f"/mnt/devices/{x}")
    open("/mnt/way", "w").write(line and f"1.1.1.1 {line}\n    cache\n")
    stub("ip", '[ -s /mnt/way ] && cat /mnt/way || { echo "RTNETLINK answers" >&2; exit 2; }')


def asked():
    "how often a program here has called another computer so far. Linux counts it"
    head, now = (x.split() for x in open("/proc/net/snmp") if x.startswith("Tcp:"))
    return int(now[head.index("ActiveOpens")])


def test_way_out():
    "what counts as a VPN, and what start.sh leaves for the hidden session"
    note = re.search(r"^  (\{ ! tunnel .*) > vpn$", START, re.M)[1]
    active = "printf '802-11-wireless:u1\\nvpn:u2\\nbridge:u3\\nwireguard:u4\\n'"
    stub("nmcli", f'[ "$*" != "-t -f TYPE,UUID con show --active" ] || {active}')
    for kind, (_, _, right) in WAYS.items():
        way(kind)
        open("/mnt/part", "w").write(f". {SOURCE}/addresses.sh\n{note}\n")
        for shell in "sh", f"{OURS}/busybox sh":
            said = sh(f"{shell} /mnt/part")
            assert said == ("on\nu2\nu4\n" if right else ""), (kind, shell, said)
    stub("nmcli", "echo wifi:connected:Home")
    os.remove("/mnt/stubs/ip")
    sh("umount /sys/class/net")


def test_other_wifi_does_not_come():
    "the old one is still there, and the page with the words says why it is not another one"
    fresh()
    stub(
        "nmcli",
        """case "$*" in
          *UUID,TYPE*) ;;
          *TYPE,STATE*) echo "wifi:connected:$(cat /mnt/joined)" ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) printf '%s\\n' 'WPA2 802.1X:Office' ':Train' ':Open' ;;
          *'connect Open') echo Open > /mnt/joined ;;
          *connect*) echo "Error: No network with SSID 'Train' found."; exit 10 ;;
        esac""",
    )
    open("/mnt/joined", "w").write("Home\n")
    steps = [
        (TYPE, "wifi"),
        ("Type the number", "1"),
        (f"wants a name[^$]*{TYPE}", "wifi"),
        ("Type the number", "2"),
    ]
    steps += [
        (f"not there any more[^$]*{TYPE}", "wifi"),
        ("Type the number", "3"),
        (f"Wi-Fi: Open[^$]*{TYPE}", "off"),
    ]
    text = session(steps, 60)
    stub("nmcli", "echo wifi:connected:Home")
    assert "Switching off" in text and ">>" not in text[text.index("Wi-Fi: Open") - 300 :], text[
        -900:
    ]


def test_vpn_is_missing():
    "before the login nobody is asked without the VPN. It can come late, and the person can go on without"
    setup(FIRST)
    need("Saved:", last())
    open(f"{OURS}/vpn", "w").write("on\nu2\n")
    stub(
        "nmcli",
        'echo "$* " >> /mnt/all; [[ $* = *u2 ]] && echo "$*" >> /mnt/started; echo wifi:connected:Home',
    )
    failed = "printf '%s.service loaded failed failed x\\n' auditd wg-quick@wg0"  # the first one refuses it
    stub(
        "systemctl",
        f'case $1 in list-units) {failed} ;; *auditd*) exit 1 ;; *) echo "$*" >> /mnt/started ;; esac',
    )
    page = "It was on when you typed[^$]*looks again:"
    before = []

    def count(answer, then=None):
        def step(_):
            before.append(asked())
            if then:
                threading.Timer(3, way, [then]).start()
            return answer

        return step

    way("a card")
    text = session(
        [(TYPE, count("-".join(words))), (page, count("")), (page, count("without"))], 150
    )
    assert text_of() == "hello" and before[0] == before[1] == before[2] < asked(), (
        before,
        text[-600:],
    )
    need("Your VPN is not there yet.", text)
    need(
        "sees the name of your storage company, and that company sees where you are.",
        " ".join(text.split()),
    )
    started = open("/mnt/started").read()  # each look tries to start both
    assert started.count("con up u2") == started.count("restart wg-quick@wg0.service") == 2, started
    need(
        "con modify u2 connection.permissions ", open("/mnt/all").read()
    )  # else it is only for the desktop
    before.clear()
    way("a card")
    begin = time.time()
    text = session([(TYPE, count("-".join(words), "WireGuard"))])
    assert text_of() == "hello" and "It was on when" not in text and time.time() - begin < 40, text[
        -600:
    ]
    way("a card")  # Enter waits for it once more
    text = session([*type_words(), (page, count("", "WireGuard"))])
    assert text_of() == "hello" and text.count("It was on when") == 1, text[-600:]
    way("a card")
    text = session([(TYPE, count("-".join(words))), (page, "off")])
    assert "Switching off" in text and before[-1] == asked(), text[-600:]
    way("a card")  # somebody who is here for the first time is told too
    text = session([(TYPE, "new"), (page, "wifi"), ("Type the number", "off")], 60)
    assert "It was on when" in text and "Choose your Wi-Fi" in text, text[-600:]
    way("no net")  # then it is not the VPN that is missing
    link_service("start", False)
    link_service("nailsrun", False)
    text = session([(TYPE, count("-".join(words))), ("tries again:", "off")])
    assert "Your VPN" not in text, text[-600:]
    open(f"{OURS}/vpn", "w").close()
    os.remove("/mnt/stubs/ip")
    sh("umount /sys/class/net")


def test_tor_waits_for_the_vpn():
    "Tor does not answer, so another Wi-Fi is taken, and that ends the VPN. Tor starts only when it is back"
    setup(FIRST)
    open(f"{OURS}/vpn", "w").write("on\nu2\n")
    for name, kind in ("card", "a card"), ("tunnel", "WireGuard"):
        way(kind)
        shutil.copy("/mnt/way", f"/mnt/{name}")
    stub(
        "nmcli",
        """case "$*" in
          *UUID,TYPE*) ;;
          *TYPE,STATE*) echo wifi:connected:Home ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) echo :Open ;;
          *'connect Open') cp /mnt/card /mnt/way ;;
          *'con up u2') cp /mnt/tunnel /mnt/way ;;
        esac""",
    )
    stub("nft", "[ $1 != list ]")
    stub(
        "systemctl",
        f"""[ "$*" != 'restart second-start-tor' ] || {{ cat /mnt/way >> /mnt/asked
        cp /mnt/stubs/nft {OURS}/nft; echo 'Bootstrapped 10% (x): y' > /run/second-tor.log; }}""",
    )
    shutil.copy(f"{FILES}/t", "/mnt/net/t")
    open("/mnt/asked", "w").close()
    silent = r"Tor does not answer here[^$\\]*Enter takes Tor"
    steps = [
        (TYPE, "tor"),
        ("Enter takes Tor", ""),
        *type_words(),
        (silent, "wifi"),
        ("Type the number", "1"),
    ]
    session([*steps, (silent, "off")], 200)
    ways = open("/mnt/asked").read()
    assert ways.count("wg0") == 2 and "wlan0" not in ways, ways
    stub("nmcli", "echo wifi:connected:Home")
    stub("systemctl", "true")
    open(f"{OURS}/vpn", "w").close()
    sh(f"rm /mnt/stubs/ip /mnt/stubs/nft /mnt/net/t {OURS}/nft; umount /sys/class/net")


def test_vpn_that_ends():
    "in the session: no save goes out without it, one that runs ends at once, and the way on is told"
    setup(FIRST)
    open(f"{OURS}/my/vpn", "w").write("on\n")
    way("WireGuard")
    assert as_person("once") == ""
    way("a card")
    begun, said = asked(), as_person("once")
    assert asked() == begun, "somebody was asked"
    need("NOT SAVED since", said)
    need(
        "Your VPN is not there. Switch it on again. If you want to go on without it, "
        f"type in a new terminal: rm {OURS}/my/vpn",
        said,
    )
    begun = asked()
    text = terminal(f"{SETUP} change", [("have now[^$]*" + TYPE, "-".join(words)), (DRAW, slip), *type_words(),
        ("The address:", CLOUD), ("Your VPN is not there.[^$]*The address:", f"rest:{SECOND}"),
        ("Your VPN is not there. Switch[^$]*The address:", "stop")])  # fmt: skip
    need(
        "Nothing has changed.", text
    )  # it came to the last answer, so each page said the right thing
    need("Your VPN is not there.", terminal(f"{SETUP} second"))
    text = " ".join(terminal(f"{SETUP} empty").split())
    need("Your VPN is not there. Switch it on again. If you want to go on without it,", text)
    why = re.search(
        r"^why_no_links\(\) \{.*?^[^\n]*fi; \}$",
        open(f"{SOURCE}/second/screen.sh").read(),
        re.S | re.M,
    )[0]
    open("/mnt/part", "w").write(
        f". {OURS}/save.sh; . {OURS}/wifi.sh; {why}\nwhy_no_links; echo $note"
    )
    assert sh(f"{OURS}/busybox sh /mnt/part") == "Your VPN is not there.\n", (
        "it ended before the links came"
    )
    open("/mnt/part", "a").write(
        "\nbare() { false; }; internet() { false; }; joined() { false; }; why_no_links; echo $note"
    )
    need("The Wi-Fi is gone.", sh(f"{OURS}/busybox sh /mnt/part"))
    assert asked() == begun, "the setup or our page asked somebody"
    way("WireGuard")
    assert as_person("once") == "Now your files are saved."
    big("big", 400)
    ended = []

    def end_it():
        while not sh("pgrep -f 'restic .*[b]ackup --tag' || :").strip():
            time.sleep(0.01)
        way("a card")
        begin = time.time()
        while sh("pgrep -f 'restic .*[b]ackup --tag' || :").strip():
            time.sleep(0.05)
        ended.append(time.time() - begin)

    threading.Thread(target=end_it, daemon=True).start()
    page = "Not saved yet[^$]*without +Go on without your VPN[^$]*tries it now:"
    text = last((page, lambda _: time.sleep(1) or ""), (page, "without"))
    need("Saved:", text)
    assert ended and ended[0] < 3, ended
    assert restic("dump latest /big | wc -c").startswith("400000000") and not os.path.exists(
        f"{OURS}/my/vpn"
    )
    os.remove("/mnt/stubs/ip")
    sh("umount /sys/class/net")


class Drawn:
    """A window that draws nothing. It writes down its pages and gives the answers of a person. At the
    call with the number "breaks" it ends like one that can not draw"""

    def __init__(self, breaks=0, **answers):
        self.real = open(f"{OURS}/window", "rb").read()
        open("/mnt/pages", "w").close()
        given = {"text": "=x", "none": "", "loading": "waits", "again": "", **answers}
        for name in given:
            open(f"/mnt/say-{name}", "w").write(given[name])
        self.put(
            f"""#!{OURS}/busybox sh
            kind=$1; shift; case $kind in end) echo '<end>' >> /mnt/pages; exit ;; n[0-9]*) kind=again ;; esac
            [ "$PAGE" ] || {{ [ $kind = none ] && kind=loading; PAGE=$(cat <&3); }}
            echo "<$kind> $PAGE | $*" >> /mnt/pages
            [ $(grep -c '^<[^e]' /mnt/pages) != {breaks} ] || exit 3
            [ $kind != show ] || exit 0
            while [ $kind = loading ] && [ "$(cat /mnt/say-loading)" = waits ]; do sleep .1; done
            cat /mnt/say-$kind""".encode()
        )

    def put(self, what):
        os.remove(f"{OURS}/window")  # the old one can still run
        open(f"{OURS}/window", "wb").write(what)
        os.chmod(f"{OURS}/window", 0o755)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.put(self.real)

    def pages(self):
        return " ".join(open("/mnt/pages").read().split())


def test_window():
    "all pages of a start and of a last save come in the window, and the text screen stays empty"
    setup(FIRST)
    need("Saved:", last())
    five = "-".join(words)
    with Drawn(words=five) as w:
        text = session([("nothing comes here", "")], env="window=1")
        assert text_of() == "hello" and not text.strip(), (text, w.pages())
        need("<words> Welcome Type your five words.", w.pages())
        need("<show> Your files are loading Right words.", w.pages())
        need("<none> You last saved on", w.pages())
        need("| :Yes, go to the login off:No, switch off", w.pages())
        assert not sh("pgrep -f 'second/[w]indow none' || :").strip(), (
            "a page is left in the background"
        )
    with Drawn(words=five, none="off") as w:
        session([("nothing comes here", "")], env="window=1")
        assert "<show> Switching off" in w.pages(), w.pages()
    with Drawn() as w:
        write("f", "work")
        text = terminal(f"window=1 {SAVE} last")
        assert "<show> Saving your files" in w.pages() and "<show> Saved:" in w.pages(), w.pages()
        assert not text.strip(), text
    place(1, on=False)
    with Drawn(again="off", none="off") as w:
        terminal(f"window=1 {SAVE} last")
        need("<again> Not saved yet >> Your storage place can't be reached.", w.pages())
        need("<none> Give up what came after your last save?", w.pages())
        # a hand that clicks twice at the same place must not lose the work
        need("| :Try now off:Give up", w.pages())
        need("| off:Give it up and end :No, keep trying", w.pages())
        need("<show> Given up", w.pages())
    place(1)
    setup(FIRST, SECOND)
    # our screen belongs to root, so the person can not open it, only use it
    run = f"chmod 0 $(readlink /proc/self/fd/0); window=1 setpriv --bounding-set=-all --inh-caps=-all {SAVE} last"
    with second_place_is_stuck(), Drawn() as w:

        def click():
            while "<loading>" not in w.pages():
                time.sleep(0.1)
            time.sleep(3)
            open("/mnt/say-loading", "w").write("off")

        threading.Thread(target=click, daemon=True).start()
        text = terminal(run)
        need("| off:End now, one place has everything", w.pages())
        need("Only in one of your two places.", w.pages())
        assert "<again>" not in w.pages() and not text.strip(), (w.pages(), text)


def test_window_that_stops_a_download():
    "a click on the button ends the session while the files come"
    setup(FIRST)
    for name in ".a", ".b", ".c":  # these have to come before the login
        big(name, 40)
    need("Saved:", last())

    def silent():
        while not sh("pgrep -f 'restic -q [r]estore' || :").strip():
            time.sleep(0.01)
        server[1].send_signal(signal.SIGSTOP)

    with Drawn(words="-".join(words), loading="off") as w:
        threading.Thread(target=silent, daemon=True).start()
        session([("nothing comes here", "")], env="window=1")
        server[1].send_signal(signal.SIGCONT)
        need("<loading> Your files are loading Right words.", w.pages())
        need("MB | .off:Switch off <show> Switching off", w.pages())
    wait = "while pgrep -f 'restic -q [r]estore'; do sleep .1; done"
    assert "still there" not in sh(f'timeout 10 sh -c "{wait}" || echo still there')


def test_window_that_breaks():
    "at every page: the same page comes as text, and from there on all goes on as text"
    setup(FIRST)
    need("Saved:", last())
    five = "-".join(words)
    with Drawn(words=five) as w:
        session([("nothing comes here", "")], env="window=1")
        calls = len(re.findall("^<[^e]", open("/mnt/pages").read(), re.M))
    assert calls > 5, calls
    for n in range(1, calls + 1):
        with Drawn(breaks=n, words=five) as w:
            answer = lambda t: five if t.rstrip().endswith(TYPE) else ""  # noqa: E731
            text = session([(f"{TYPE}|Look at the date", answer)], env="window=1")
            seen = w.pages()
            assert text_of() == "hello", (n, text[-600:], seen[-600:])
            print(
                f"   it broke at page {n}:",
                seen.split("<")[-2][:60],
                "/",
                " ".join(text.split())[:60],
            )
            assert seen.endswith("<end>"), "it is not asked again after that"
            page = seen.split("<")[-2].split("> ")[1].split(" | ")[0].split(" >>")[0][:25]
            assert page in " ".join(text.split()), (n, page, text)


def test_window_that_breaks_while_the_files_come():
    "the page with the button is ended from outside. The same page comes as text, the button works there"
    setup(FIRST)
    for name in ".a", ".b", ".c":  # these have to come before the login
        big(name, 40)
    need("Saved:", last())

    def end_the_window():
        while not sh("pgrep -f 'restic -q [r]estore' || :").strip():
            time.sleep(0.01)
        server[1].send_signal(signal.SIGSTOP)
        while "<loading>" not in w.pages():
            time.sleep(0.05)
        sh("pkill -9 -f 'second/[w]indow none'")
        time.sleep(4)
        server[1].send_signal(signal.SIGCONT)

    for answer in "", "off":
        with Drawn(words="-".join(words)) as w:
            threading.Thread(target=end_the_window, daemon=True).start()
            steps = [("Type  off  and Enter to stop", "off")] if answer else []
            text = session([*steps, ("Look at the date|nothing comes here", "")], env="window=1")
        need("Your files are loading", text)
        assert (text_of() == "hello") == (not answer), (answer, text[-600:])
        time.sleep(3)


def test_window_that_breaks_at_the_last_save():
    "at every page of it: the work is saved, or given up when the person says so"
    setup(FIRST)
    need("Saved:", last())
    run = f"window=1 {SAVE} last"
    for n in range(1, 4):
        write("f", f"work {n}")
        with Drawn(breaks=n) as w:
            terminal(run)
        assert restic("dump latest /f").startswith(f"work {n}"), (n, w.pages())
    place(1, on=False)
    for n in range(1, 8):
        with Drawn(breaks=n, again="off", none="off") as w:
            text = terminal(run, [("tries it now:|keeps trying:", "off")] * 2)
        need("Given up", text + w.pages())


def test_window_without_a_screen():
    """a laptop without picture memory gets the text, and a program alone on it gets no window. So does one
    whose screen is built in on its side, because Linux turns its text there and not our picture"""
    sh("mkdir -p /mnt/nodev; cp -a /dev/null /dev/zero /dev/urandom /dev/tty /mnt/nodev")
    stub("modprobe", "exit 1")
    for memory, turned, window in ("", 0, ""), ("cp -a /dev/zero /dev/fb0", 0, "1"), ("", 1, ""):
        open(
            "/mnt/order", "w"
        ).write(f"""mount --bind /mnt/nodev /dev; touch /dev/tty9; . {OURS}/common.sh; {memory}
            mount -t tmpfs t /sys/class; mkdir -p /sys/class/graphics/fbcon; echo {turned} > /sys/class/graphics/fbcon/rotate
            on_screen sh -c 'echo "window: $window." > /mnt/said'""")
        print(sh(f"unshare -m {OURS}/busybox sh /mnt/order 2>&1"))
        assert open("/mnt/said").read() == f"window: {window}.\n", (memory, turned)
    os.remove("/mnt/stubs/modprobe")


def test_wifi_that_comes_late():
    "Linux finds the card only after our question. It looks again by itself, nobody has to press Enter"
    fresh()
    stub(
        "nmcli",
        """case "$*" in
          '-t con show u1') printf '%s\\n' connection.permissions:user:alice 802-11-wireless-security.psk-flags:0 ;;
          *UUID,TYPE*) echo u1:802-11-wireless ;;
          *'ssid con show'*) echo Home ;;
          *TYPE,STATE*) [ -e /mnt/joined ] && echo wifi:connected:Home || echo wifi:unavailable: ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) [ ! -e /mnt/card ] || echo WPA2:Home ;;
          *connect*) touch /mnt/joined ;;
        esac""",
    )
    sh("rm -f /mnt/joined /mnt/card")
    steps = [
        ("no Wi-Fi", lambda _: open("/mnt/card", "w").close()),
        ("None of the Wi-Fi[^$]*Type the number", "1"),
        ('For "Home"[^$]*Only your desktop knows[^$]*Password of', "x" * 8),
        (f"Wi-Fi: Home[^$]*{TYPE}", "off"),
    ]
    text = session(steps, 80)
    stub("nmcli", "echo wifi:connected:Home")
    assert "Wi-Fi: Home" in text, text[-900:]


def test_wifi_that_is_joining():
    "as long as the laptop itself still tries nobody is asked anything"
    stub(
        "nmcli",
        """case "$*" in *TYPE,STATE*) [ $(date +%s) -ge $(cat /mnt/then) ] && echo wifi:connected:Home ||
        echo wifi:connecting:Home ;; *'wifi list'*) echo WPA2:Cafe ;; 'radio wifi') echo enabled ;; esac""",
    )
    open("/mnt/then", "w").write(str(int(time.time()) + 8))
    text = session([(TYPE, "off")], 40)
    stub("nmcli", "echo wifi:connected:Home")
    need("  One moment\n  Looking for the internet.\n", text)
    assert "Wi-Fi: Home" in text and "Choose" not in text and "No Wi-Fi" not in text, text


def test_slow_choice():
    "somebody needs 14 seconds to choose another net while the old one is still there"
    fresh()
    stub(
        "nmcli",
        """case "$*" in
          *UUID,TYPE*) echo u1:802-11-wireless ;;
          *'ssid con show'*) echo Home ;;
          *TYPE,STATE*) echo "wifi:connected:$(cat /mnt/joined)" ;;
          'radio wifi') echo enabled ;;
          *'wifi list'*) printf '%s\\n' WPA2:Home :Open ;;
          *'connect Open') echo Open > /mnt/joined ;;
        esac""",
    )
    open("/mnt/joined", "w").write("Home\n")
    steps = [
        (f"Wi-Fi: Home[^$]*{TYPE}", "wifi"),
        ("Type the number", lambda _: time.sleep(14) or "2"),
        (f"(Wi-Fi: Open|not |list)[^$]*{TYPE}", "off"),
    ]
    text = session(steps, 90)
    stub("nmcli", "echo wifi:connected:Home")
    os.remove("/mnt/joined")
    assert "Wi-Fi: Open" in text, text[-900:]


# what the program orders while somebody goes through all of this
WIFI_ORDERS = """radio wifi on
-w 45 con up u1
con delete u1
-w 45 dev wifi connect Cafe: Mokka password zwei
con delete u1
-w 45 dev wifi connect Cafe: Mokka password zwei kaffee
-w 45 dev wifi connect Phone password red
-w 45 dev wifi connect Phone password green
-w 45 dev wifi connect Phone password blue
-w 45 dev wifi connect Open
"""


def test_wifi():
    "the list of nets, wrong passwords, a net that wants a name, and other nets later, in every language"
    fresh()
    stub(
        "nmcli",
        """case "$*" in *' up '* | *delete* | *' connect '* | *'wifi on') echo "$*" >> /mnt/asked ;; esac
        case "$*" in
          *UUID,TYPE*) [ ! -s /mnt/saved ] || echo u1:802-11-wireless ;;
          *'ssid con show'*) cat /mnt/saved ;;
          *'con up'*) exit 4 ;;
          *'con delete'*) rm /mnt/saved ;;
          *TYPE,STATE*) [ -s /mnt/joined ] && echo "wifi:connected:$(cat /mnt/joined)" ||
            echo wifi:disconnected: ;;
          'radio wifi') grep -q 'wifi on' /mnt/asked && echo enabled || echo disabled ;;
          *'wifi list'*) printf '%s\\n' 'WPA2:Cafe: Mokka' 'WPA2:Cafe: Mokka' \
            'WPA2 802.1X:Office' ':Open' 'WPA2 WPA3:Phone' 'WPA2:' ;;
          *'connect Cafe: Mokka password zwei kaffee') echo Cafe > /mnt/joined ;;
          *'connect Open') echo Open > /mnt/joined ;;
          *'connect Phone password blue') echo Phone > /mnt/joined ;;
          *'connect Phone password green') echo 'Error: Timeout expired (45 seconds)'; exit 3 ;;
          *'connect Phone'*) rm -f /mnt/joined # what a real phone led to
            echo 'Error: Connection activation failed: The Wi-Fi network could not be found.'
            exit 4 ;;
          *connect*) echo 'Cafe: Mokka' > /mnt/saved # it keeps a wrong password too
            [ "$LC_ALL" = C.UTF-8 ] && echo 'Error: Secrets were required, but not provided.' ||
              echo 'Fehler: Es wurden Geheimnisse gebraucht, aber nicht angegeben.'
            exit 4 ;;
        esac""",
    )
    open("/mnt/saved", "w").write("Cafe: Mokka\n")  # with an old password
    sh("rm -f /mnt/asked /mnt/joined; touch /mnt/asked")
    nets = "Choose your Wi-Fi[^$]*Type the number"
    steps = [
        (
            "Looking for the[^$]*1 +Cafe: Mokka\\s+2 +Office\\s+3 +Open\\s+4 +Phone[^$]*Type the number",
            "1",
        ),
        ('Joining "Cafe: Mokka"[^$]*Mokka" does not answer[^$]*Type the number', ""),
        (nets, "2"),
        ("wants a name[^$]*Type the number", "1"),
        ('Password of "Cafe: Mokka"', "zwei"),
        ('Joining "Cafe: Mokka"[^$]*not right[^$]*Password of', "list"),
        (nets, "1"),
        ('switch off\\.\\s+list[^$]*Password of "Cafe: Mokka"', "zwei kaffee"),
        (f"Wi-Fi: Cafe.[^$]*{TYPE}", "wifi"),
        (nets, "4"),
        ('Password of "Phone"', "red"),
        ("Is the password right[^$]*Password of", "green"),
        ('Phone" does not answer[^$]*Type the number', "4"),
        ('switch off\\.\\s+list[^$]*Password of "Phone"', "blue"),
        (f"Wi-Fi: Phone.[^$]*{TYPE}", "wifi"),
        (nets, "3"),
        (f"Wi-Fi: Open.[^$]*{TYPE}", "off"),
    ]
    text = session(steps, 150)
    assert "Switching off" in text, text[-800:]
    orders = open("/mnt/asked").read()
    assert orders == WIFI_ORDERS, orders
    stub("nmcli", "echo wifi:unavailable:; echo ethernet:connected:Wired connection 1")
    need("Switching off", session([(f"wifi +Cable\\s[^$]*{TYPE}", "off")]))
    for card in "gsm", "bt":  # a SIM card, and a phone over Bluetooth
        stub("nmcli", f"echo {card}:connected:Mein Netz; echo wifi:disconnected:")
        need("Switching off", session([(f"wifi +Mein Netz\\s[^$]*{TYPE}", "off")]))
    stub("nmcli", "echo wifi:connected:Home")


def test_wifi_password_of_the_desktop():
    "it is asked before the click as the person, comes along in memory, and Linux joins by itself with it"
    part = START[START.index("as_person() {") : START.index("# of NixOS, and of all others")]
    ask = "wifi_password; printf '<%s>' \"$wifi\""
    open("/mnt/part", "w").write(f"person=alice wifi=\n{part}\n{ask}")
    stub("id", "case $1 in -u) echo 1000 ;; -g) echo 100 ;; esac")
    stub("setpriv", 'echo "$1 $2 $3 $4 $5" > /mnt/who; while [ "$1" != env ]; do shift; done; "$@"')

    def asked(
        owner="user:alice",
        flags=1,
        own="yes",
        system="auth",
        secret="red: \\\\ 7 ",
        name="",
        word="psk",
    ):
        stub(
            "nmcli",
            f"""case "$*" in
              *'con show --active') echo u0:802-3-ethernet; echo u1:802-11-wireless ;;
              '-g 802-1x.password-flags con show u1') echo '{name}' ;;
              '-e no '*'.{word}-flags con show u1') echo '{owner}'; echo '{flags}' ;;
              # by itself it gives up after ten seconds, and on a slow laptop polkit needs longer to start
              *'general permissions') [ "$1 $2" = '-w 30' ] || exit 8; p=org.freedesktop.NetworkManager.settings.modify
                echo $p.system:{system}; echo $p.own:{own} ;;
              '-s -e no '*'.{word} con show u1') touch /mnt/asked; [ "$XDG_RUNTIME_DIR" ] && printf '%s\\n' '{secret}' ;;
            esac""",
        )
        sh("rm -f /mnt/asked /mnt/who")
        return sh("sh /mnt/part"), os.path.exists("/mnt/asked")

    psk, university = "802-11-wireless-security.psk", "802-1x.password"
    assert asked() == (f"<u1 {psk} red: \\\\ 7 >", True), asked()
    assert open("/mnt/who").read() == "--reuid 1000 --regid 100 --init-groups\n"
    got = asked(name="1", word="password")
    assert got == (f"<u1 {university} red: \\\\ 7 >", True), got
    assert asked(owner="", flags=0, name="0", word="password") == ("<>", False)
    assert asked(owner="", flags=0) == ("<>", False), "Linux knows it by itself"
    assert asked(owner="", system="yes")[0] != "<>"
    assert asked(owner="") == ("<>", False), "no window may open"
    assert asked(own="auth") == ("<>", False) and asked(secret="") == ("<>", True)
    assert asked(owner="user:alice,user:bob") == ("<>", False), (
        "this one asks for the right to change all"
    )
    stub("pgrep", '[ "$*" = "-u alice ^oo7-daemon$" ]')
    assert asked() == ("<>", False), "the keyring of Fedora writes into the log that it was asked"
    os.remove("/mnt/stubs/pgrep")
    # it lies in our memory before the download, else curl and all others there have it in their environment
    part = START[START.index("  printf '%s\\n' \"$1\"") : START.index("  tar xzf tools")]
    stub("curl", "env | grep -c '^wifi=' > /mnt/env")
    head = "mkdir -p /mnt/t; cd /mnt/t; no() { exit; }; TOOLS=x FINGERPRINT=x SIZE=9; export wifi='u1 red'"
    sh("sh", input=f"{head}\n{part}")
    os.remove("/mnt/stubs/curl")
    assert (open("/mnt/env").read(), open("/mnt/t/wifi").read()) == ("0\n", "u1 red\n")
    fresh()
    stub(
        "nmcli",
        """case "$*" in
          'con modify'*) printf '<%s>' "$@" > /mnt/told; echo Home > /mnt/joined ;;
          '-t con show u1') printf '%s\\n' connection.permissions: 802-11-wireless-security.psk-flags:1 ;;
          *UUID,TYPE*) echo u1:802-11-wireless ;;
          *'ssid con show'*) echo Home ;;
          *'wifi list'*) echo WPA2:Home ;;
          *TYPE,STATE*) [ -s /mnt/joined ] && echo wifi:connected:Home || echo wifi:disconnected: ;;
          'radio wifi') echo enabled ;;
        esac""",
    )
    for word in university, psk:
        sh("rm -f /mnt/joined")
        open(f"{OURS}/wifi", "w").write(f"u1 {word} red: \\ 7 \n")
        text = session([(TYPE, "off")])
        assert "Only your desktop" not in text and "Wi-Fi: Home" in text, text[-900:]
        said = open("/mnt/told").read()
        now = f"<connection.permissions><><{word}-flags><0><{word}><red: \\ 7 >"
        assert said.endswith(f"<u1>{now}"), said
        assert not os.path.getsize(f"{OURS}/wifi")
    os.remove("/mnt/joined")  # without it the page asks as before
    number = "Type the number"
    text = session([(number, "1"), ('Password of "Home"', "=list"), (number, "off")])
    need("Only your desktop knows this password", text)
    stub("nmcli", "echo wifi:connected:Home")


def test_watch():
    "the watcher of the makers says nothing when all is right, and sees each fault at one place"
    shutil.copytree(f"{SOURCE}/maker", "/mnt/watch/maker")
    shutil.copy(f"{SOURCE}/addresses.sh", "/mnt/watch")
    open("/mnt/watch/first.sh", "w").write(FIRST_FILE)
    b, b2 = (open(f"{FILES}/{x}").read() for x in ("b", "b2"))
    version = int(re.search(r"^VERSION=(\d+) ", b2, re.M)[1])

    def watch(tools="c", tor="t", links=("start", "nailsrun"), **files):
        net(**{"b": b, "b2": b2} | files)
        shutil.copy(f"{FILES}/{tools}", "/mnt/net/c")
        shutil.copy(f"{FILES}/{tor}", "/mnt/net/t")
        for x in "start", "nailsrun":
            text = {"0" * 28: "0" * 276} if x in links else {}
            open(f"/mnt/net/{x}.json", "w").write(json.dumps(text))
        done = subprocess.run(["sh", "/mnt/watch/maker/watch.sh"], text=True, capture_output=True)
        found = re.findall("^WRONG  (.*)", done.stdout, re.M)
        assert bool(found) == bool(done.returncode), done
        return "\n".join(found) or done.stdout

    text = watch()
    assert text == f"All right. Version {version} at all places.\n", text
    raw, start = f"{GITHUB}/b2", "https://start.nails.run"
    assert watch(raw_b2=b2 + "\n") == f"{raw} is another file than at the place before"
    assert watch(gitlab_b2=b2 + "\n") == f"{GITLAB}/b2 is another file than at the place before"
    assert (
        watch(gone=["raw"]).count("does not come")
        == 5
        == watch(gone=["gitlab"]).count("does not come")
    )
    assert f"{start}/{NAME} does not come, the answer is 302" in watch(moved=["start"])
    assert watch(links=["start"]) == "https://nailsrun.uber.space/links2/ does not give the zeros"
    assert watch(tools="program") == "c does not belong to b2\nt does not belong to c"
    assert watch(tor="program") == "t does not belong to c"
    sh(f"cd {FILES}; for k in day1 day2; do install -m 600 $k /mnt; done")
    other = b2.split("-----END SSH SIGNATURE-----\n")[2].replace(NAME, "a" * 24)
    text = watch(b2=sign(other, "day1", "day2", purpose="second-start-2"))
    assert text == "b2 was built with another first file", text
    text = watch(b=sign(b.split("-----END SSH SIGNATURE-----\n")[2], "key1"))
    assert text == "b", text
    sh(
        f"sed -i 's/LEAST=[0-9]*/LEAST={version + 1}/; s/DAYS=7/DAYS=4000/' /mnt/watch/maker/watch.sh"
    )
    text = watch()
    assert (
        f"b2 is version {version}, older than {version + 1}" in text
        and text.count("ends within 4000 days") == 5
    ), text


def test_vpn_of_wg_quick():
    "it lets nothing come to its address beside the VPN, and that is the way of what our Tor answers"
    sh(f"tar xzf {FILES}/t -C {OURS}; ip link add wg0 type dummy; ip addr add 10.66.0.2/32 dev wg0")
    sh("ip link set wg0 up; ip route add default dev wg0")
    nft = f"{OURS}/nft -f - << 'END'\n%s\nEND"
    sh(
        nft
        % "table ip way { chain o { type nat hook output priority -150; tcp dport 443 redirect to :443; }; }"
    )
    repair = re.search(
        r"^    ! tunnel .*?-f - 2> /dev/null$", open(f"{OURS}/tor.sh").read(), re.S | re.M
    )[0]
    answers = lambda: (
        sh("curl -q -sk -m 3 -o /dev/null -w '%{http_code}' https://203.0.113.9/ || :") != "000"
    )
    raw = "add table ip wg-quick-wg0; add chain ip wg-quick-wg0 preraw { type filter hook prerouting priority -300; };"
    raw += 'add rule ip wg-quick-wg0 preraw iifname != "wg0" ip daddr 10.66.0.2 fib saddr type != local drop'
    old = (
        "iptables -t raw -I PREROUTING ! -i wg0 -d 10.66.0.2 -m addrtype ! --src-type LOCAL -j DROP"
    )
    open("/mnt/part", "w").write(f". {OURS}/common.sh\n{repair}")
    for rule in old, nft % raw:
        assert answers(), "the test itself"
        sh(rule)
        assert not answers(), f"this test sees nothing: {rule}"
        sh(f"{OURS}/busybox sh /mnt/part")
        assert answers(), rule
        # wg-quick has to find its rule again when it stops, so the table stays one that iptables can read
        sh("iptables -t raw -S")
        sh(f"iptables -t raw -F; {OURS}/nft destroy table ip wg-quick-wg0")


def test_open_way_to_a_name_server():
    """A question for a name that came from the same port as one shortly before. The Wi-Fi saw the name of the
    storage place in it, some seconds after Tor was ready"""
    sh(
        f"tar xzf {FILES}/t -C {OURS}; ip link add wl type dummy; ip addr add 10.9.9.2/24 dev wl; ip link set wl up"
    )
    router = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
    router.bind(("wl", 0))
    router.settimeout(1)
    tor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tor.bind(("127.0.0.1", 9253))
    tor.settimeout(1)

    def asks(way):
        "who gets to know it"
        with contextlib.suppress(PermissionError):
            way.send(b"my storage place")
        for who, at in ("router", router), ("tor", tor):
            with contextlib.suppress(TimeoutError):
                while b"my storage place" not in at.recv(2000):
                    pass
                return who

    def service():
        way = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        way.connect(("10.9.9.1", 53))
        return way

    # Linux follows connections only when some rule wants it, as the firewall of every desktop does
    rules = open(f"{OURS}/tor.nft").read()
    wall = "type filter hook output priority 0; ct state established accept;"
    sh(f"{OURS}/nft 'table ip f {{ chain o {{ {wall} }}; }}'")
    old = service()
    assert asks(old) == "router", "the test itself"
    # the groups of programs are those of the computer of this test, and no name service is in one of them
    open("/mnt/rules", "w").write("".join(x for x in rules.splitlines(True) if "cgroupv2" not in x))
    sh(f"{OURS}/nft -f /mnt/rules")
    assert (asks(old), asks(service())) == (None, "tor")


def test_tor():
    """nobody gets Tor who does not want it. Who sets up with it is asked in every session before the storage
    place is, and only "no" goes on without. The real one and the real rules run in the emulator, see stories.py"""
    question = (
        r"You set up these files with Tor[^$\\]*Enter takes Tor"  # a \ there would be one too many
    )
    silent = r"Tor does not answer here[^$\\]*Enter takes Tor"
    # resolved only behind the rules, or a connection to a name service that is open goes on beside Tor
    starts = ["restart second-start-tor", f"nft -f {OURS}/tor.nft", "try-restart systemd-resolved"]
    rules, ends = starts[1], ["stop second-start-tor", "nft destroy table inet second"]
    curl = shutil.which("curl")
    assert open(f"{OURS}/torrc").read() and open(f"{OURS}/tor.nft").read(), (
        "the real ones have to come too"
    )

    def tor(says="100% (done): Done"):
        "what it writes after each start. Our nft came with it, and never runs on the computer of this test"
        stub(
            "nft",
            """case $* in list*) exec test -e /mnt/rules ;; -f*) touch /mnt/rules ;; *) rm -f /mnt/rules ;; esac
            echo "nft $*" >> /mnt/asked""",
        )
        stub(
            "systemctl",
            f"""echo "$*" >> /mnt/asked; [ "$*" != "restart second-start-tor" ] ||
            {{ cp /mnt/stubs/nft {OURS}/nft; echo "Bootstrapped {says}" > /run/second-tor.log; }}""",
        )
        return ""

    def run(*steps, limit=150):
        "a session, and in which order it asked. More of the same count once"
        for x in "nft", "tor":
            sh(f"rm -f {OURS}/{x} /mnt/rules")
        open("/mnt/asked", "w").close()
        text = session([*steps], limit)
        return text, [k for k, _ in itertools.groupby(open("/mnt/asked").read().split("\n")[:-1])]

    def mark():
        "how the link begins, once the lock is off. A comma says Tor"
        return re.search("mark='(.*)'", open(f"{OURS}/my/key").read())[1]

    stub("curl", f'echo curl >> /mnt/asked; exec {curl} "$@"')
    shutil.copy(f"{FILES}/t", "/mnt/net/t")
    tor()
    setup(FIRST)
    write("f", "without")
    last()
    text, asked = run(*type_words())
    need("Tor: no", text)
    assert (asked, mark(), text_of()) == (["curl"], "", "without"), asked
    # with Tor from the first moment
    fresh()
    text, asked = run((TYPE, "tor"), ("Enter takes Tor", ""), (TYPE, "new"))
    need("Tor: yes", text)
    assert asked == ["curl", *starts], asked
    text = terminal(SETUP, [(DRAW, slip), *type_words(), *addresses(FIRST)])
    need("Done.", text)
    assert mark() == ","
    write("f", "through Tor")
    last()
    # it is forgotten. The place is not asked before the answer, or it would be missed here
    place(1, on=False)
    text, asked = run(*type_words(), (question, "x"), (question, lambda _: place(1) or ""))
    assert "be reached" not in text and text_of() == "through Tor", text[-900:]
    assert asked[:5] == ["curl", *starts, "curl"], asked  # the links, and Tor itself
    # a clear no, and Tor on another Wi-Fi first
    text, asked = run(
        *type_words(), (question, "wifi"), ("Enter looks again", ""), (question, "no")
    )
    assert (asked, text_of()) == (["curl", ends[0], "curl"], "through Tor"), asked
    assert mark() == ",", "the next session has to ask again"
    # new words in a session without it: the new company knows this house, so nobody is asked any more
    need("Done.", change(SECOND))
    write("f", "changed")
    last()
    text, asked = run(*type_words())
    assert (asked, mark(), text_of()) == (["curl"], "", "changed"), asked
    # no link leads to the files, and Tor is chosen only then. The address is asked for when there is a way.
    # And when something took the rules away since then, nobody is asked before they are back
    for name in "start", "nailsrun":
        os.remove(f"/mnt/net/{name}.json")
    gone = lambda _: os.remove("/mnt/rules") or "back"
    there = lambda _: f"rest:{SECOND}" * (open("/mnt/asked").read().count(rules) == 2)
    by_hand = [
        (f"{PLACE}{TYPE}", "place"),
        ("The address:", gone),
        (f"{PLACE}{TYPE}", "place"),
        ("The address:", there),
    ]
    text, asked = run(
        *type_words(), (f"open nothing[^$]*{TYPE}", "tor"), ("Enter takes Tor", ""), *by_hand
    )
    assert asked == ["curl", *starts, *starts, "curl"], (asked, text[-900:])
    assert (mark(), text_of()) == (",", "changed")
    time.sleep(1)  # the links come back meanwhile
    # a VPN that lets nothing of it through. The page says so, and only "no" goes on with the VPN alone
    silent_links(True)
    stub("ip", "echo 1.1.1.1 dev wg0 src 10.66.0.2")
    blocked = r"No answer comes through Tor[^$\\]*through your VPN alone[^$\\]*Enter takes Tor"
    # When others answer through Tor it is not the VPN, and the page offers to type the storage place
    others = "/mnt/net/raw.silent /mnt/net/gitlab.silent"
    steps = [("neither answers[^$]*tries again", lambda _: sh(f"touch {others}")), (blocked, "")]
    steps += [(blocked, lambda _: sh(f"rm {others}") or silent_links(False) or "no")]
    text, asked = run((TYPE, "tor"), ("Enter takes Tor", ""), *type_words(), *steps, limit=400)
    behind = [
        "curl",
        *starts[:2],
        "nft -f -",
        starts[2],
        "curl",
        *ends,
        "curl",
    ]  # see test_vpn_of_wg_quick
    assert asked == behind and text_of() == "changed", (asked, text[-900:])
    os.remove("/mnt/stubs/ip")
    # it does not come through. Enter tries again and again, and only "no" goes on
    tor("10% (conn_done): Connected to a relay")
    text, asked = run(
        (TYPE, "tor"),
        ("Enter takes Tor", ""),
        *type_words(),
        (silent, ""),
        (silent, "no"),
        limit=250,
    )
    need("Tor, 10% is done", text)
    need("Without Tor your storage company sees where you are", " ".join(text.split()))
    assert asked[:4] == ["curl", starts[0], *ends], asked
    assert text_of() == "changed" and rules not in asked
    # the file with Tor is not the one of the makers
    open("/mnt/net/t", "w").write("something else")
    text, asked = run(
        (TYPE, "tor"),
        ("Enter takes Tor", ""),
        *type_words(),
        (silent, lambda _: tor()),
        (silent, "no"),
    )
    assert starts[0] not in asked and text_of() == "changed", asked
    stub("systemctl", "true")
    sh("rm /mnt/stubs/curl /mnt/stubs/nft /mnt/net/t")


chosen = sys.argv[5:]
# a number before the names chooses other moments to pull the plug
number = int(chosen.pop(0)) if chosen and chosen[0].isdigit() else 7
if wrong := [x for x in chosen if f"test_{x}" not in globals()]:
    sys.exit(f"no test has the name {', '.join(wrong)}, so nothing ran")
world()
shutil.copytree("/mnt/stubs", "/mnt/stubs-at-the-start", symlinks=True)
random.seed(number)
failed = []
for name, test in list(globals().items()):
    if name.startswith("test_") and (not chosen or name[5:] in chosen):
        begin = time.time()
        try:
            test()
            result = "ok"
        except NoLayer:
            result = "FAILED: not tested, start it as root"
            failed.append(name)
        except Exception as error:
            line = traceback.extract_tb(error.__traceback__)[1]
            result = f"FAILED: line {line.lineno}, {type(error).__name__} {str(error)[:1500]}"
            result += "\nrestic: " + sh(f"tail -c 700 {OURS}/my/said")
            failed.append(name)
            shutil.rmtree("/mnt/stubs")  # what it left there would make the next ones fail too
            shutil.copytree("/mnt/stubs-at-the-start", "/mnt/stubs", symlinks=True)
        print(f"{name}: {result} ({time.time() - begin:.0f} s)", flush=True)
print("all passed" if not failed else f"failed with the number {number}: {failed}")
sys.exit(bool(failed))
